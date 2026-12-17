// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-90 P3-8-2b — this daemon's own SSH client, for an agent session's ONE
//! command on another device of its organization (the tool `ssh_run`,
//! P3-8-2b-2; the FR-90 spec's §3e "P3-8, `ssh_run`, as designed").
//!
//! The session never holds a key. For each call this daemon:
//! 1. mints an ed25519 key, its private half in this process's memory alone,
//!    dropped when the call ends ([`mint_key`]);
//! 2. asks the server for the target's grant (`rc:ssh.request`), presenting
//!    the vault's ticket (P3-8-1a) beside the key's public half ([`ask`]);
//! 3. refuses an answer that does not echo the ticket, since a server before
//!    P3-8-1b ignored it and answered as the device owner's, and one that
//!    names no host key, since the target could then not be checked
//!    ([`admit`]);
//! 4. dials the target's overlay address ([`OverlayDialer`]), pins its host
//!    key to the answer's, and runs ONE `exec`, which the target holds the
//!    session to anyway (P3-8-2a) ([`exec_one`]);
//! 5. reads the exit status and both streams, each to [`MAX_STREAM`] bytes,
//!    within the call's time.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use russh::keys::ssh_key::{
    PublicKey,
    private::{Ed25519Keypair, PrivateKey},
};
use tokio::io::{AsyncRead, AsyncWrite};

/// The longest command line, in bytes: one line for the target's own shell.
pub const MAX_COMMAND: usize = 8 * 1024;
/// The most of each stream an answer holds, as `vault_exec`'s.
pub const MAX_STREAM: usize = 64 * 1024;
/// The longest a call may ask to run.
pub const MAX_TIMEOUT_SECS: u64 = 300;
/// What a person at the target may take to answer its consent prompt
/// (`consent.rs`'s window), on top of the command's own time.
pub const PROMPT_SECS: u64 = 30;
/// How long the server has to answer the request: a gate decision, one push
/// to the target and its acknowledgement (FR-83), as for `mh ssh`.
pub const ASK_WAIT: Duration = Duration::from_secs(30);

/// What one call ran to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ran {
    /// The command's exit status. `None` when it ended without one: a
    /// signal, or the session ended first.
    pub exit_code: Option<u32>,
    pub stdout: String,
    pub stderr: String,
    /// Either stream was cut at [`MAX_STREAM`].
    pub truncated: bool,
}

/// Why a call did not run, in words a session can act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// The command is not one line within the bound.
    BadCommand(&'static str),
    /// The server refused the request, in its own words.
    Refused(String),
    /// The answer did not echo the ticket presented: a server too old to
    /// hold a session to its ticket would have answered as the device
    /// owner's. Nothing is dialled.
    NotEchoed,
    /// The answer named no host key, so the target could not be checked.
    NoHostKey,
    /// The answer was not whole.
    BadAnswer(&'static str),
    /// The target could not be reached over the overlay.
    Dial(String),
    /// The target presented another host key than the answer named.
    WrongHostKey,
    /// The target did not admit the call's key.
    NotAdmitted,
    /// The SSH session failed, or the server connection dropped.
    Session(String),
    /// The call's time ran out.
    TimedOut,
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadCommand(why) => write!(f, "the command is not one this tool runs: {why}"),
            Self::Refused(why) => write!(f, "the server refused the session: {why}"),
            Self::NotEchoed => f.write_str(
                "the server did not hold the request to this session's ticket (it is too \
                 old to); nothing was run",
            ),
            Self::NoHostKey => f.write_str(
                "the target device publishes no SSH host key, so it cannot be checked; nothing \
                 was run",
            ),
            Self::BadAnswer(why) => write!(f, "the server's answer is not whole: {why}"),
            Self::Dial(why) => write!(f, "the target device could not be reached: {why}"),
            Self::WrongHostKey => f.write_str(
                "the device that answered is not the target: its host key is another; nothing \
                 was run",
            ),
            Self::NotAdmitted => f.write_str("the target device did not admit the session"),
            Self::Session(why) => write!(f, "the SSH session failed: {why}"),
            Self::TimedOut => f.write_str("the command did not finish in its time"),
        }
    }
}

impl std::error::Error for RunError {}

/// Check a command line before anything is asked: not empty, one line, and
/// within [`MAX_COMMAND`]. SSH carries a string, which the target's shell
/// reads (PowerShell on Windows, bash elsewhere); a second line would be a
/// second command.
pub fn check_command(command: &str) -> Result<(), RunError> {
    if command.trim().is_empty() {
        return Err(RunError::BadCommand("it is empty"));
    }
    if command.len() > MAX_COMMAND {
        return Err(RunError::BadCommand("it is longer than 8 KiB"));
    }
    if command.contains(['\n', '\r', '\0']) {
        return Err(RunError::BadCommand("it is more than one line"));
    }
    Ok(())
}

/// The call's key: ed25519, seeded from the OS CSPRNG, as `mh ssh`
/// mints one (`agents/meshharbor-cli/src/sshcmd.rs`), under a comment of its own.
/// Its private half never leaves this process.
pub fn mint_key() -> PrivateKey {
    let seed: [u8; 32] = rand::random();
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    key.set_comment("meshharbor-hive-session");
    key
}

/// A stream an SSH session runs over: an OS socket, or the netstack's.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// How this daemon reaches an overlay address: through the OS's routes on an
/// L3 overlay node, or through its userspace stack on a netstack node.
#[async_trait::async_trait]
pub trait OverlayDialer: Send + Sync {
    async fn dial(&self, address: &str, port: u16) -> Result<Box<dyn Stream>, String>;
}

/// The OS's routes: an overlay with a TUN, where the overlay's addresses
/// route like any other, as `mh proxy` dials them.
pub struct OsDialer;

/// How long a dial may take before it is given up.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// The dialer this daemon's overlay uses: its userspace stack's on a
/// netstack node, the OS's routes on one with a TUN.
pub fn dialer_for(cfg: &crate::config::AgentConfig) -> Arc<dyn OverlayDialer> {
    crate::overlay::netstack_dialer(cfg).unwrap_or_else(|| Arc::new(OsDialer))
}

#[async_trait::async_trait]
impl OverlayDialer for OsDialer {
    async fn dial(&self, address: &str, port: u16) -> Result<Box<dyn Stream>, String> {
        let connect = tokio::net::TcpStream::connect((address, port));
        match tokio::time::timeout(DIAL_TIMEOUT, connect).await {
            Ok(Ok(s)) => {
                tunnel_core::tcp_perf::tune_tcp_stream(&s, false);
                Ok(Box::new(s))
            }
            Ok(Err(e)) => Err(format!("{address}:{port}: {e}")),
            Err(_) => Err(format!("{address}:{port}: no answer in {DIAL_TIMEOUT:?}")),
        }
    }
}

/// The client's side of the handshake: the target's key must be the one the
/// answer named, compared by key data (a comment is not part of a key).
struct Pinned {
    expected: PublicKey,
    /// Set when the target presented another key, so the failure can say so.
    mismatch: Arc<AtomicBool>,
}

impl russh::client::Handler for Pinned {
    type Error = russh::Error;
    async fn check_server_key(&mut self, key: &PublicKey) -> Result<bool, Self::Error> {
        let same = key.key_data() == self.expected.key_data();
        if !same {
            self.mismatch.store(true, Ordering::SeqCst);
        }
        Ok(same)
    }
}

/// Append to a stream's bytes up to [`MAX_STREAM`]; `cut` is set when any
/// is dropped.
fn push_bounded(buf: &mut Vec<u8>, data: &[u8], cut: &mut bool) {
    let room = MAX_STREAM.saturating_sub(buf.len());
    if data.len() > room {
        *cut = true;
    }
    buf.extend_from_slice(&data[..data.len().min(room)]);
}

const SSH_WINDOW_DEFAULT: u32 = 16 * 1024 * 1024;
const SSH_WINDOW_CONSTRAINED: u32 = 4 * 1024 * 1024;
const SSH_MAX_PACKET_DEFAULT: u32 = 65_535;
const SSH_MAX_PACKET_CONSTRAINED: u32 = 32_768;
const SSH_CHANNEL_BUF_DEFAULT: usize = 128;
const SSH_CHANNEL_BUF_CONSTRAINED: usize = 64;

const CIPHERS_HW_AES: &[russh::cipher::Name] = &[
    russh::cipher::AES_256_GCM,
    russh::cipher::AES_128_GCM,
    russh::cipher::CHACHA20_POLY1305,
    russh::cipher::AES_256_CTR,
    russh::cipher::AES_192_CTR,
    russh::cipher::AES_128_CTR,
];

const CIPHERS_SW: &[russh::cipher::Name] = &[
    russh::cipher::CHACHA20_POLY1305,
    russh::cipher::AES_256_GCM,
    russh::cipher::AES_128_GCM,
    russh::cipher::AES_256_CTR,
    russh::cipher::AES_192_CTR,
    russh::cipher::AES_128_CTR,
];

fn preferred_algorithms(hw_aes_gcm: bool) -> russh::Preferred {
    let mut preferred = russh::Preferred::default();
    preferred.cipher = std::borrow::Cow::Borrowed(if hw_aes_gcm {
        CIPHERS_HW_AES
    } else {
        CIPHERS_SW
    });
    preferred
}

fn ssh_client_config() -> russh::client::Config {
    let constrained = tunnel_core::tcp_perf::is_constrained();
    russh::client::Config {
        window_size: if constrained {
            SSH_WINDOW_CONSTRAINED
        } else {
            SSH_WINDOW_DEFAULT
        },
        maximum_packet_size: if constrained {
            SSH_MAX_PACKET_CONSTRAINED
        } else {
            SSH_MAX_PACKET_DEFAULT
        },
        channel_buffer_size: if constrained {
            SSH_CHANNEL_BUF_CONSTRAINED
        } else {
            SSH_CHANNEL_BUF_DEFAULT
        },
        preferred: preferred_algorithms(tunnel_core::tcp_perf::has_hw_aes_gcm()),
        nodelay: true,
        ..Default::default()
    }
}

/// Run ONE command over an SSH session on `stream`, the target's host key
/// pinned to `host_key`, authenticating with `key`, all within `timeout`.
/// The session is ended when the command is, or when the time is.
pub async fn exec_one<S>(
    stream: S,
    host_key: PublicKey,
    key: PrivateKey,
    command: &str,
    timeout: Duration,
) -> Result<Ran, RunError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mismatch = Arc::new(AtomicBool::new(false));
    let handler = Pinned {
        expected: host_key,
        mismatch: mismatch.clone(),
    };
    let run = async move {
        let config = Arc::new(ssh_client_config());
        let mut session = match russh::client::connect_stream(config, stream, handler).await {
            Ok(s) => s,
            Err(_) if mismatch.load(Ordering::SeqCst) => return Err(RunError::WrongHostKey),
            Err(e) => return Err(RunError::Session(e.to_string())),
        };
        let hash = session
            .best_supported_rsa_hash()
            .await
            .map_err(|e| RunError::Session(e.to_string()))?
            .flatten();
        let auth = session
            .authenticate_publickey(
                "meshharbor",
                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), hash),
            )
            .await
            .map_err(|e| RunError::Session(e.to_string()))?;
        if !auth.success() {
            return Err(RunError::NotAdmitted);
        }
        let mut channel = session
            .channel_open_session()
            .await
            .map_err(|e| RunError::Session(e.to_string()))?;
        channel
            .exec(true, command)
            .await
            .map_err(|e| RunError::Session(e.to_string()))?;
        let (mut out, mut err, mut cut) = (Vec::new(), Vec::new(), false);
        let mut exit_code = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { ref data } => push_bounded(&mut out, data, &mut cut),
                russh::ChannelMsg::ExtendedData { ref data, ext: 1 } => {
                    push_bounded(&mut err, data, &mut cut)
                }
                russh::ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                russh::ChannelMsg::Failure => {
                    // The target refused the exec itself; what it said is on
                    // stderr, which arrives before the failure.
                    let why = String::from_utf8_lossy(&err).trim().to_string();
                    return Err(RunError::Session(if why.is_empty() {
                        "the target refused the command".into()
                    } else {
                        why
                    }));
                }
                _ => {}
            }
        }
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
        Ok(Ran {
            exit_code,
            stdout: String::from_utf8_lossy(&out).into_owned(),
            stderr: String::from_utf8_lossy(&err).into_owned(),
            truncated: cut,
        })
    };
    tokio::time::timeout(timeout, run)
        .await
        .map_err(|_| RunError::TimedOut)?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One line, within the bound, not empty: a second line would be a
    /// second command for the target's shell.
    #[test]
    fn a_command_is_one_line_within_its_bound() {
        assert!(check_command("uname -a").is_ok());
        assert!(check_command(&"x".repeat(MAX_COMMAND)).is_ok());
        for bad in ["", "   ", "uname\nwhoami", "uname\r", "a\0b"] {
            assert!(
                matches!(check_command(bad), Err(RunError::BadCommand(_))),
                "{bad:?}"
            );
        }
        assert!(matches!(
            check_command(&"x".repeat(MAX_COMMAND + 1)),
            Err(RunError::BadCommand(_))
        ));
    }

    /// A stream keeps at most its bound, and says when it dropped any.
    #[test]
    fn a_stream_keeps_its_bound_and_says_when_it_cut() {
        let (mut buf, mut cut) = (Vec::new(), false);
        push_bounded(&mut buf, &vec![b'a'; MAX_STREAM - 1], &mut cut);
        assert!(!cut);
        push_bounded(&mut buf, b"bc", &mut cut);
        assert_eq!(buf.len(), MAX_STREAM);
        assert!(cut);
        push_bounded(&mut buf, b"d", &mut cut);
        assert_eq!(buf.len(), MAX_STREAM);
    }

    /// The call's key is ed25519 and new each time.
    #[test]
    fn a_call_mints_a_key_of_its_own() {
        let (a, b) = (mint_key(), mint_key());
        assert_eq!(a.algorithm(), russh::keys::ssh_key::Algorithm::Ed25519);
        assert_ne!(a.public_key().key_data(), b.public_key().key_data());
    }

    #[test]
    fn ssh_client_config_bounds_and_cipher_order() {
        let cfg = ssh_client_config();
        assert!(cfg.maximum_packet_size <= 65_535);
        assert!(cfg.maximum_packet_size >= 32_768);
        assert!(cfg.window_size >= SSH_WINDOW_CONSTRAINED);
        assert!(cfg.channel_buffer_size >= SSH_CHANNEL_BUF_CONSTRAINED);
        assert!(cfg.nodelay);

        let hw = preferred_algorithms(true);
        assert_eq!(
            &hw.cipher[..3],
            &[
                russh::cipher::AES_256_GCM,
                russh::cipher::AES_128_GCM,
                russh::cipher::CHACHA20_POLY1305,
            ]
        );
        let sw = preferred_algorithms(false);
        assert_eq!(
            &sw.cipher[..3],
            &[
                russh::cipher::CHACHA20_POLY1305,
                russh::cipher::AES_256_GCM,
                russh::cipher::AES_128_GCM,
            ]
        );
    }
}
