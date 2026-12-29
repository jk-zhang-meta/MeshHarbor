// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Pseudo-terminals for MeshHarbor SSH interactive sessions (P4).
//!
//! Everything before this ran through [`crate::exec`], which buffers a
//! command's whole output to enforce its ceiling and hands it back when the
//! process ends. That is the right shape for `ssh <node> <command>` and the
//! wrong shape for a shell: an interactive session has to stream both ways,
//! immediately, with no ceiling — the output IS the interaction.
//!
//! So a PTY session deliberately does NOT go through the exec engine, and
//! therefore does not inherit its output cap or its wall-clock timeout. It
//! keeps the parts that still make sense: the identity model ([`crate::exec::RunAs`],
//! via the same `apply_run_as` every other path uses) and process teardown.
//!
//! # Two implementations, one surface
//!
//! The mechanisms have nothing in common — Unix opens a pty pair and `exec`s
//! into the slave; Windows asks the console host for a pseudoconsole and hands
//! it to `CreateProcess` through an attribute list. What they share is the
//! shape the SSH server needs, so both expose exactly:
//!
//! * [`PtyProcess::spawn`] — start a shell on a new terminal, as `run_as`
//! * [`PtyProcess::read`]  — one chunk of output; `Ok(0)` = session over
//! * [`PtyProcess::wait`]  — the exit status, in SSH's unsigned form
//! * [`PtyProcess::kill_group`] / `Drop` — nothing outlives the session
//! * [`PtyHandle::write_all`] / [`PtyHandle::resize`] — the input + control
//!   half, usable from a different task than the output pump
//!
//! `ssh.rs` therefore has ONE code path. Keeping the two platforms behind one
//! surface is deliberate: an interactive session is where a divergence would be
//! least visible and most annoying, and a per-platform SSH handler would have
//! grown two subtly different privilege and teardown stories.

#[cfg(all(unix, feature = "ssh-server"))]
mod unix;
#[cfg(all(unix, feature = "ssh-server"))]
pub use unix::{PtyHandle, PtyProcess};

#[cfg(all(windows, feature = "ssh-server"))]
mod windows;
#[cfg(all(windows, feature = "ssh-server"))]
pub(crate) use windows::SftpJob;
#[cfg(all(windows, feature = "ssh-server"))]
pub use windows::{PtyHandle, PtyProcess};

/// Terminal geometry, in the order SSH sends it.
///
/// Shared because it is the one thing both platforms genuinely agree on, and
/// because the zero-clamp below is a correctness rule rather than an
/// implementation detail.
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinSize {
    pub cols: u16,
    pub rows: u16,
}

/// Outcome of draining PTY output to EOF after child exit / pseudo-console close.
///
/// On Windows 11 24H2+, `ClosePseudoConsole` can return non-blockingly while
/// buffered output continues flushing through the output pipe. Draining until
/// pipe EOF up to a bounded budget returns [`Self::Complete`]; hitting the
/// byte cap returns [`Self::Clipped`], hitting a read error returns
/// [`Self::ReadError`], and hitting the forced-close timeout reports
/// [`Self::IncompleteForcedClose`] truthfully.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyOutputDrainStatus {
    Complete,
    Clipped,
    ReadError,
    IncompleteForcedClose,
}

impl PtyOutputDrainStatus {
    pub const fn is_incomplete(self) -> bool {
        !matches!(self, Self::Complete)
    }
}

/// Bounded EOF drain over a PTY output channel (shared logic tested cross-platform
/// and used by Windows ConPTY 24H2 non-blocking `ClosePseudoConsole` teardown).
pub async fn drain_output_channel_until_eof(
    rx: &mut tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    timeout: std::time::Duration,
    max_bytes: usize,
) -> (Vec<u8>, PtyOutputDrainStatus) {
    let mut collected = Vec::new();
    let mut clipped = false;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return (collected, PtyOutputDrainStatus::IncompleteForcedClose);
        }
        let rem = deadline.saturating_duration_since(now);
        match tokio::time::timeout(rem, rx.recv()).await {
            Ok(Some(Ok(chunk))) => {
                if collected.len() < max_bytes {
                    let take = chunk.len().min(max_bytes - collected.len());
                    collected.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        clipped = true;
                    }
                } else if !chunk.is_empty() {
                    clipped = true;
                }
            }
            Ok(Some(Err(_))) => {
                return (collected, PtyOutputDrainStatus::ReadError);
            }
            Ok(None) => {
                let status = if clipped {
                    PtyOutputDrainStatus::Clipped
                } else {
                    PtyOutputDrainStatus::Complete
                };
                return (collected, status);
            }
            Err(_) => {
                return (collected, PtyOutputDrainStatus::IncompleteForcedClose);
            }
        }
    }
}

#[cfg(feature = "ssh-server")]
impl WinSize {
    /// Clamp to something a terminal can actually be.
    ///
    /// A client may send 0×0 (some do, when the window size is not yet known,
    /// and `ssh` with a piped stdin always does), and a zero-sized terminal
    /// makes full-screen applications misbehave in ways that look like a
    /// meshharbor bug. 80×24 is the conventional fallback.
    pub(crate) fn sane(self) -> Self {
        Self {
            cols: if self.cols == 0 { 80 } else { self.cols },
            rows: if self.rows == 0 { 24 } else { self.rows },
        }
    }
}

#[cfg(test)]
mod drain_tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn drain_output_channel_reports_complete_on_eof_and_incomplete_on_timeout() {
        // Complete EOF case (non-blocking ClosePseudoConsole flushes then closes pipe).
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        tx.send(Ok(b"final-".to_vec())).await.unwrap();
        tx.send(Ok(b"output\n".to_vec())).await.unwrap();
        drop(tx);
        let (buf, status) =
            drain_output_channel_until_eof(&mut rx, Duration::from_millis(200), 4096).await;
        assert_eq!(buf, b"final-output\n");
        assert_eq!(status, PtyOutputDrainStatus::Complete);
        assert!(!status.is_incomplete());

        // Forced-close timeout case (inherited handle holds pipe open past drain budget).
        let (_tx_held, mut rx_held) = tokio::sync::mpsc::channel(8);
        _tx_held.send(Ok(b"partial".to_vec())).await.unwrap();
        let (buf2, status2) =
            drain_output_channel_until_eof(&mut rx_held, Duration::from_millis(30), 4096).await;
        assert_eq!(buf2, b"partial");
        assert_eq!(status2, PtyOutputDrainStatus::IncompleteForcedClose);
        assert!(status2.is_incomplete());

        // Clipped max_bytes case MUST report Clipped (never Complete!).
        let (tx_clip, mut rx_clip) = tokio::sync::mpsc::channel(8);
        tx_clip.send(Ok(b"0123456789".to_vec())).await.unwrap();
        drop(tx_clip);
        let (buf3, status3) =
            drain_output_channel_until_eof(&mut rx_clip, Duration::from_millis(200), 4).await;
        assert_eq!(buf3, b"0123");
        assert_eq!(status3, PtyOutputDrainStatus::Clipped);
        assert!(status3.is_incomplete());

        // Read error case MUST report ReadError (never Complete!).
        let (tx_err, mut rx_err) = tokio::sync::mpsc::channel(8);
        tx_err.send(Ok(b"before-err".to_vec())).await.unwrap();
        tx_err
            .send(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "broken",
            )))
            .await
            .unwrap();
        drop(tx_err);
        let (buf4, status4) =
            drain_output_channel_until_eof(&mut rx_err, Duration::from_millis(200), 4096).await;
        assert_eq!(buf4, b"before-err");
        assert_eq!(status4, PtyOutputDrainStatus::ReadError);
        assert!(status4.is_incomplete());
    }
}

#[cfg(all(test, feature = "ssh-server"))]
mod tests {
    use super::*;

    /// A zero size is what a client sends before it knows its window — and
    /// what `ssh` sends whenever stdin is a pipe rather than a terminal.
    #[test]
    fn a_zero_geometry_falls_back_to_a_usable_terminal() {
        assert_eq!(
            WinSize { cols: 0, rows: 0 }.sane(),
            WinSize { cols: 80, rows: 24 }
        );
        assert_eq!(
            WinSize { cols: 0, rows: 40 }.sane(),
            WinSize { cols: 80, rows: 40 }
        );
        // A real size is never second-guessed.
        assert_eq!(
            WinSize {
                cols: 120,
                rows: 40
            }
            .sane(),
            WinSize {
                cols: 120,
                rows: 40
            }
        );
    }
}
