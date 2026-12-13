// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-70 M1 — the encoder thread.
//!
//! One dedicated OS thread per session owns the encoder and serves a bounded
//! command channel. The pump keeps every decision it makes today; at each
//! decision site a method call becomes a message, and the reply comes back
//! over a oneshot. Nothing about *what* is decided changes — the same frame,
//! the same decision, the same packet, one thread hop later.
//!
//! # Why a thread, not `spawn_blocking`
//!
//! The encode is `!Send`-shaped in practice even where the type is `Send`:
//! Media Foundation wants per-thread COM / `MFStartup`, and a QSV session is
//! thread-affine. Today the FFmpeg pump encodes with `block_in_place` on
//! whichever runtime worker polls it, which both breaks that affinity and
//! holds a worker for the 5–30 ms of every encode — the send task, the
//! control channel and the heartbeats all share that worker. A thread the
//! encoder lives on for the whole session satisfies the affinity by
//! construction and never touches the runtime.
//!
//! # The contract
//!
//! Every command is answered in order, on the thread, before the next one is
//! read: `encode` cannot overtake a `set_bitrate` sent before it, and a
//! `set_bitrate` awaited by the pump has been applied when the await
//! returns — exactly the sequencing the inline encoder gives. Dropping the
//! handle closes the channel; the thread drains what it already holds, drops
//! the encoder ON that thread (destruction where construction affinity says
//! it belongs), and exits. A thread that died (an encoder panic) surfaces as
//! an error on the next command, which the pump's existing error ladder turns
//! into a rebuild — no new failure mode.
//!
//! Generic over [`EncoderOps`] so it unit-tests on the default build with a
//! fake; the FFmpeg encoder implements the trait behind its feature.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};

use anyhow::{Result, anyhow};
use tokio::sync::oneshot;

use crate::capture::Frame;

/// Properties of a built encoder that the pump reads synchronously and often.
/// Stable for the encoder's lifetime (an adoption keeps dims and backend, or
/// is refused), so the handle caches one copy and never asks the thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderCaps {
    pub name: &'static str,
    pub supports_dynamic_bitrate: bool,
    pub reconfig_forces_idr: bool,
    pub chroma444: bool,
}

/// What the thread needs from an encoder. Deliberately the pump's surface and
/// nothing more — every method here has a call site in `media_pump_ffmpeg_dc`.
pub trait EncoderOps: Send + 'static {
    /// A replacement built elsewhere (the background rebuild) that this
    /// encoder may adopt in place.
    type Rebuilt: Send + 'static;
    /// A pure description of how to rebuild this encoder at a new rate.
    type RebuildSpec: Send + 'static;
    /// Counters the heartbeat prints. `Default` is what a dead thread
    /// answers with.
    type Stats: Default + Send + 'static;

    /// How the INLINE path (the switch off) runs `encode_sync`: under
    /// `tokio::task::block_in_place` (the FFmpeg pump, since FR-1 P5) or as
    /// a plain call on the worker (the VP9-444 pump, which never had the
    /// wrapper). The inline path must be today's behaviour verbatim, so each
    /// encoder says which it was.
    const INLINE_BLOCK_IN_PLACE: bool = true;

    fn encode_sync(&mut self, frame: &Frame) -> Result<Vec<crate::encode::EncodedPacket>>;
    fn set_bitrate(&mut self, bps: u32);
    fn request_keyframe(&mut self);
    /// Wire damage-driven ROI rectangles onto the next encoded frame.
    fn set_roi_hints(&mut self, rects: &[crate::capture::DirtyRect], frame_dims: (u32, u32)) {
        let _ = (rects, frame_dims);
    }
    /// Request non-IDR reference invalidation / intra-refresh recovery for a lost frame sequence.
    fn request_reference_invalidation(&mut self, lost_frame_seq: u64) {
        let _ = lost_frame_seq;
        self.request_keyframe();
    }
    /// `true` = adopted (the previous encoder is gone); `false` = refused
    /// (dims/backend no longer match) and `self` is untouched.
    fn adopt_rebuilt(&mut self, rebuilt: Self::Rebuilt) -> bool;
    fn rebuild_spec(&self, bps: u32) -> Option<Self::RebuildSpec>;
    /// FR-70 M2 — the spec for a replacement at NEW dims, and since FR-119 P2b
    /// at a new frame rate (`None` = this backend has no background rebuild,
    /// so the change re-opens inline).
    fn rebuild_spec_at(
        &self,
        width: u32,
        height: u32,
        fps: u32,
        bps: u32,
    ) -> Option<Self::RebuildSpec> {
        let _ = (width, height, fps, bps);
        None
    }
    fn caps(&self) -> EncoderCaps;
    /// The maxrate the encoder is currently configured for.
    fn current_maxrate_bps(&self) -> u32;
    fn rate_stats(&self) -> Self::Stats;
}

enum Cmd<E: EncoderOps> {
    Encode(
        Arc<Frame>,
        oneshot::Sender<Result<Vec<crate::encode::EncodedPacket>>>,
    ),
    /// Replies with the maxrate after the move, so the handle's mirror is
    /// exact the moment the await returns.
    SetBitrate(u32, oneshot::Sender<u32>),
    RequestKeyframe(oneshot::Sender<()>),
    SetRoiHints(Vec<crate::capture::DirtyRect>, (u32, u32), oneshot::Sender<()>),
    RequestReferenceInvalidation(u64, oneshot::Sender<()>),
    Adopt(E::Rebuilt, oneshot::Sender<(bool, u32)>),
    RebuildSpec(u32, oneshot::Sender<Option<E::RebuildSpec>>),
    RebuildSpecAt(u32, u32, u32, u32, oneshot::Sender<Option<E::RebuildSpec>>),
    RateStats(oneshot::Sender<E::Stats>),
    /// An encoder-specific operation the trait does not name (the VP9
    /// pump's `set_speed`), run on the thread in order like the rest.
    With(Box<dyn FnOnce(&mut E) + Send>, oneshot::Sender<()>),
}

/// Depth of the command channel. The pump awaits every command it sends, so
/// one in flight is the steady state; the headroom covers a keyframe request
/// racing an encode from another task without ever blocking a sender.
const CMD_DEPTH: usize = 8;

/// The pump's end of the encoder thread.
pub struct EncoderThread<E: EncoderOps> {
    tx: Option<SyncSender<Cmd<E>>>,
    join: Option<std::thread::JoinHandle<()>>,
    exited: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    caps: EncoderCaps,
    maxrate_bps: u32,
    name: String,
}

impl<E: EncoderOps> EncoderThread<E> {
    /// Move `enc` onto its own thread. `label` names the thread
    /// (`rc-enc-<label>`) so it is recognisable in a debugger or a profiler.
    ///
    /// A spawn failure hands the encoder BACK: the thread is created empty
    /// and receives the encoder only once it exists, so the caller can fall
    /// back to using it inline rather than losing an open it paid for.
    pub fn spawn(enc: E, label: &str) -> std::result::Result<Self, (E, std::io::Error)> {
        let caps = enc.caps();
        let maxrate_bps = enc.current_maxrate_bps();
        let (tx, rx) = std::sync::mpsc::sync_channel::<Cmd<E>>(CMD_DEPTH);
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<E>(1);
        let exited = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let exited_thread = Arc::clone(&exited);
        let name = format!("rc-enc-{label}");
        let join = match std::thread::Builder::new()
            .name(name.clone())
            .spawn(move || {
                // FR-112 P1 — ask for this thread's clock before anything else:
                // threads the encoder creates later (libvpx's workers, at the
                // first encode) inherit it.
                crate::encode::clock::ask_for_this_thread("encoder");
                // The encoder arrives right after the spawn succeeded; a sender
                // dropped without sending means the caller kept it, and this
                // thread simply ends.
                if let Ok(enc) = init_rx.recv() {
                    serve(enc, rx);
                }
                let (lock, cv) = &*exited_thread;
                *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
                cv.notify_all();
            }) {
            Ok(join) => join,
            Err(e) => return Err((enc, e)),
        };
        // Cannot fail: the receiver is alive on the thread we just spawned
        // and the channel holds one slot.
        let _ = init_tx.send(enc);
        Ok(Self {
            tx: Some(tx),
            join: Some(join),
            exited,
            caps,
            maxrate_bps,
            name,
        })
    }

    pub fn caps(&self) -> EncoderCaps {
        self.caps
    }

    pub fn current_maxrate_bps(&self) -> u32 {
        self.maxrate_bps
    }

    /// The thread's name, for logs.
    pub fn thread_name(&self) -> &str {
        &self.name
    }

    fn send(&self, cmd: Cmd<E>) -> Result<()> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| anyhow!("encoder thread already closed"))?;
        // `send` blocks only when CMD_DEPTH commands are queued, which the
        // await-every-command pump never reaches; `try_send` first so a
        // dead thread (disconnected) is reported rather than blocked on.
        match tx.try_send(cmd) {
            Ok(()) => Ok(()),
            Err(TrySendError::Disconnected(_)) => Err(anyhow!("encoder thread is gone")),
            Err(TrySendError::Full(cmd)) => {
                tx.send(cmd).map_err(|_| anyhow!("encoder thread is gone"))
            }
        }
    }

    async fn ask<T>(&self, cmd: Cmd<E>, rx: oneshot::Receiver<T>) -> Result<T> {
        self.send(cmd)?;
        rx.await
            .map_err(|_| anyhow!("encoder thread dropped the command (it died mid-command)"))
    }

    pub async fn encode(&self, frame: Arc<Frame>) -> Result<Vec<crate::encode::EncodedPacket>> {
        let (tx, rx) = oneshot::channel();
        self.ask(Cmd::Encode(frame, tx), rx).await?
    }

    pub async fn set_bitrate(&mut self, bps: u32) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.maxrate_bps = self.ask(Cmd::SetBitrate(bps, tx), rx).await?;
        Ok(())
    }

    pub async fn request_keyframe(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.ask(Cmd::RequestKeyframe(tx), rx).await
    }

    pub async fn set_roi_hints(
        &self,
        rects: &[crate::capture::DirtyRect],
        frame_dims: (u32, u32),
    ) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.ask(Cmd::SetRoiHints(rects.to_vec(), frame_dims, tx), rx)
            .await
    }

    pub async fn request_reference_invalidation(&self, lost_frame_seq: u64) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.ask(Cmd::RequestReferenceInvalidation(lost_frame_seq, tx), rx)
            .await
    }

    pub async fn adopt_rebuilt(&mut self, rebuilt: E::Rebuilt) -> Result<bool> {
        let (tx, rx) = oneshot::channel();
        let (adopted, maxrate) = self.ask(Cmd::Adopt(rebuilt, tx), rx).await?;
        self.maxrate_bps = maxrate;
        Ok(adopted)
    }

    pub async fn rebuild_spec(&self, bps: u32) -> Result<Option<E::RebuildSpec>> {
        let (tx, rx) = oneshot::channel();
        self.ask(Cmd::RebuildSpec(bps, tx), rx).await
    }

    pub async fn rebuild_spec_at(
        &self,
        width: u32,
        height: u32,
        fps: u32,
        bps: u32,
    ) -> Result<Option<E::RebuildSpec>> {
        let (tx, rx) = oneshot::channel();
        self.ask(Cmd::RebuildSpecAt(width, height, fps, bps, tx), rx)
            .await
    }

    pub async fn rate_stats(&self) -> Result<E::Stats> {
        let (tx, rx) = oneshot::channel();
        self.ask(Cmd::RateStats(tx), rx).await
    }

    /// Run `f` on the encoder, on its thread, in order with everything else.
    pub async fn with(&self, f: impl FnOnce(&mut E) + Send + 'static) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.ask(Cmd::With(Box::new(f), tx), rx).await
    }

    /// Has the thread exited (an encoder panic)? The next command would fail
    /// either way; this lets a caller notice without sending one.
    pub fn is_alive(&self) -> bool {
        self.join.as_ref().is_some_and(|j| !j.is_finished())
    }
}

static STUCK_ENCODER_REAPERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Number of dropped encoder threads currently still finishing native
/// `encode_sync` / teardown on background reaper threads (diagnostic).
pub fn active_encoder_reapers() -> usize {
    STUCK_ENCODER_REAPERS.load(std::sync::atomic::Ordering::Relaxed)
}

impl<E: EncoderOps> Drop for EncoderThread<E> {
    fn drop(&mut self) {
        // Close the channel first so the thread's `recv` returns.
        self.tx.take();
        let Some(join) = self.join.take() else {
            return;
        };
        // Fast path: wait up to a tiny grace window (15 ms) for a healthy
        // idle encoder thread to drop its encoder and exit synchronously with
        // zero extra OS thread spawned. If a native driver call inside
        // `encode_sync` is wedged, immediately hand the join off to a reaper
        // thread so Tokio runtime workers and the watchdog are never blocked.
        let (lock, cv) = &*self.exited;
        let done = {
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if *guard {
                true
            } else {
                let (guard, _) = cv
                    .wait_timeout_while(guard, std::time::Duration::from_millis(15), |exited| {
                        !*exited
                    })
                    .unwrap_or_else(|e| e.into_inner());
                *guard
            }
        };
        if done || join.is_finished() {
            let _ = join.join();
            return;
        }
        // Offload the potentially blocking `join()` off Tokio runtime workers:
        // a stalled native driver call inside `encode_sync` survives task
        // cancellation and would otherwise starve runtime heartbeats/watchdog.
        let active = STUCK_ENCODER_REAPERS.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
        if active > 4 {
            tracing::warn!(
                active_reapers = active,
                "encoder thread teardown backlog elevated (stalled native encode calls?)"
            );
        }
        let spawned = std::thread::Builder::new()
            .name("rc-enc-reaper".into())
            .spawn(move || {
                let t0 = std::time::Instant::now();
                let _ = join.join();
                let elapsed = t0.elapsed();
                if elapsed >= std::time::Duration::from_secs(2) {
                    tracing::warn!(
                        elapsed_ms = elapsed.as_millis() as u64,
                        "encoder thread took long to exit after session teardown"
                    );
                }
                STUCK_ENCODER_REAPERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            });
        if spawned.is_err() {
            STUCK_ENCODER_REAPERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

fn serve<E: EncoderOps>(mut enc: E, rx: Receiver<Cmd<E>>) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::Encode(frame, reply) => {
                let _ = reply.send(enc.encode_sync(&frame));
            }
            Cmd::SetBitrate(bps, reply) => {
                enc.set_bitrate(bps);
                let _ = reply.send(enc.current_maxrate_bps());
            }
            Cmd::RequestKeyframe(reply) => {
                enc.request_keyframe();
                let _ = reply.send(());
            }
            Cmd::SetRoiHints(rects, dims, reply) => {
                enc.set_roi_hints(&rects, dims);
                let _ = reply.send(());
            }
            Cmd::RequestReferenceInvalidation(lost_frame_seq, reply) => {
                enc.request_reference_invalidation(lost_frame_seq);
                let _ = reply.send(());
            }
            Cmd::Adopt(rebuilt, reply) => {
                let adopted = enc.adopt_rebuilt(rebuilt);
                let _ = reply.send((adopted, enc.current_maxrate_bps()));
            }
            Cmd::RebuildSpec(bps, reply) => {
                let _ = reply.send(enc.rebuild_spec(bps));
            }
            Cmd::RebuildSpecAt(w, h, fps, bps, reply) => {
                let _ = reply.send(enc.rebuild_spec_at(w, h, fps, bps));
            }
            Cmd::RateStats(reply) => {
                let _ = reply.send(enc.rate_stats());
            }
            Cmd::With(f, reply) => {
                f(&mut enc);
                let _ = reply.send(());
            }
        }
    }
    // `enc` drops here, on this thread.
}

/// An encoder as a pump sees it: inline (today's path, verbatim) or on its
/// own thread, chosen once per open from the `media_thread` switch. One call
/// site per operation on both paths, so the switch is a constructor choice
/// and never a second loop.
pub enum EncoderHandle<E: EncoderOps> {
    /// The encoder is a local of the pump; `encode` runs on the worker
    /// (under `block_in_place` where the pump always did that).
    Inline(E),
    /// FR-70 M1: the encoder lives on `rc-enc-<label>`; every call below is
    /// a message and an awaited reply.
    Threaded(EncoderThread<E>),
}

impl<E: EncoderOps> EncoderHandle<E> {
    /// `threaded` = the `media_thread` switch. A thread that cannot be
    /// spawned hands the encoder back, so the handle falls back to the inline
    /// path with a warning rather than failing an open the session paid for.
    pub fn new(enc: E, threaded: bool, label: &str) -> Self {
        if !threaded {
            return Self::Inline(enc);
        }
        match EncoderThread::spawn(enc, label) {
            Ok(t) => Self::Threaded(t),
            Err((enc, e)) => {
                tracing::warn!(%e, "FR-70 M1: encoder thread unavailable — encoding inline");
                Self::Inline(enc)
            }
        }
    }

    pub fn is_threaded(&self) -> bool {
        matches!(self, Self::Threaded(_))
    }

    fn caps(&self) -> EncoderCaps {
        match self {
            Self::Inline(e) => e.caps(),
            Self::Threaded(t) => t.caps(),
        }
    }

    pub fn name(&self) -> &'static str {
        self.caps().name
    }

    pub fn supports_dynamic_bitrate(&self) -> bool {
        self.caps().supports_dynamic_bitrate
    }

    pub fn reconfig_forces_idr(&self) -> bool {
        self.caps().reconfig_forces_idr
    }

    pub fn chroma444(&self) -> bool {
        self.caps().chroma444
    }

    pub fn current_maxrate_bps(&self) -> u32 {
        match self {
            Self::Inline(e) => e.current_maxrate_bps(),
            Self::Threaded(t) => t.current_maxrate_bps(),
        }
    }

    /// The encode. Inline: exactly as the pump always ran it — under
    /// `block_in_place` where it did (multi-thread runtime only, which the
    /// agent always runs), a plain call where it did not. Threaded: a
    /// message and the awaited reply; the worker is free meanwhile.
    pub async fn encode(
        &mut self,
        frame: &Arc<Frame>,
    ) -> Result<Vec<crate::encode::EncodedPacket>> {
        match self {
            Self::Inline(e) => {
                if E::INLINE_BLOCK_IN_PLACE {
                    tokio::task::block_in_place(|| e.encode_sync(frame))
                } else {
                    e.encode_sync(frame)
                }
            }
            Self::Threaded(t) => t.encode(frame.clone()).await,
        }
    }

    /// Applied when the await returns, on both paths. A dead thread is logged
    /// here and surfaces as the next encode's error, which the pump's ladder
    /// already turns into a rebuild.
    pub async fn set_bitrate(&mut self, bps: u32) {
        match self {
            Self::Inline(e) => e.set_bitrate(bps),
            Self::Threaded(t) => {
                if let Err(e) = t.set_bitrate(bps).await {
                    tracing::warn!(%e, bps, "FR-70 M1: set_bitrate not applied");
                }
            }
        }
    }

    pub async fn request_keyframe(&mut self) {
        match self {
            Self::Inline(e) => e.request_keyframe(),
            Self::Threaded(t) => {
                if let Err(e) = t.request_keyframe().await {
                    tracing::warn!(%e, "FR-70 M1: keyframe request not applied");
                }
            }
        }
    }

    /// Forward per-frame ROI dirty rects to the active encoder (inline or worker thread).
    pub async fn set_roi_hints(
        &mut self,
        rects: &[crate::capture::DirtyRect],
        frame_dims: (u32, u32),
    ) {
        match self {
            Self::Inline(e) => e.set_roi_hints(rects, frame_dims),
            Self::Threaded(t) => {
                if let Err(e) = t.set_roi_hints(rects, frame_dims).await {
                    tracing::warn!(%e, "ROI hints not applied");
                }
            }
        }
    }

    /// Forward `lost_frame_seq` recovery invalidation to the encoder (inline or worker thread).
    pub async fn request_reference_invalidation(&mut self, lost_frame_seq: u64) {
        match self {
            Self::Inline(e) => e.request_reference_invalidation(lost_frame_seq),
            Self::Threaded(t) => {
                if let Err(e) = t.request_reference_invalidation(lost_frame_seq).await {
                    tracing::warn!(%e, "reference invalidation not applied");
                }
            }
        }
    }

    /// `false` on a refused adoption AND on a dead thread — either way the
    /// rebuilt encoder is dropped and the current one keeps serving.
    pub async fn adopt_rebuilt(&mut self, rebuilt: E::Rebuilt) -> bool {
        match self {
            Self::Inline(e) => e.adopt_rebuilt(rebuilt),
            Self::Threaded(t) => t.adopt_rebuilt(rebuilt).await.unwrap_or_else(|e| {
                tracing::warn!(%e, "FR-70 M1: adoption not applied");
                false
            }),
        }
    }

    pub async fn rebuild_spec(&mut self, bps: u32) -> Option<E::RebuildSpec> {
        match self {
            Self::Inline(e) => e.rebuild_spec(bps),
            Self::Threaded(t) => t.rebuild_spec(bps).await.unwrap_or_else(|e| {
                tracing::warn!(%e, "FR-70 M1: rebuild spec unavailable");
                None
            }),
        }
    }

    /// FR-70 M2 — the spec for a replacement at new dims, for the dims
    /// make-before-break, and since FR-119 P2b at a new frame rate; `None`
    /// where the backend cannot rebuild in the background (the pump then
    /// re-opens inline, as it always did).
    pub async fn rebuild_spec_at(
        &mut self,
        width: u32,
        height: u32,
        fps: u32,
        bps: u32,
    ) -> Option<E::RebuildSpec> {
        match self {
            Self::Inline(e) => e.rebuild_spec_at(width, height, fps, bps),
            Self::Threaded(t) => t
                .rebuild_spec_at(width, height, fps, bps)
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(%e, "FR-70 M2: dims rebuild spec unavailable");
                    None
                }),
        }
    }

    pub async fn rate_stats(&mut self) -> E::Stats {
        match self {
            Self::Inline(e) => e.rate_stats(),
            Self::Threaded(t) => t.rate_stats().await.unwrap_or_else(|e| {
                tracing::warn!(%e, "FR-70 M1: rate stats unavailable");
                E::Stats::default()
            }),
        }
    }

    /// An encoder-specific operation the trait does not name, run in order
    /// with everything else (inline: right here).
    pub async fn with(&mut self, f: impl FnOnce(&mut E) + Send + 'static) {
        match self {
            Self::Inline(e) => f(e),
            Self::Threaded(t) => {
                if let Err(e) = t.with(f).await {
                    tracing::warn!(%e, "FR-70 M1: encoder operation not applied");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{Damage, Frame, PixelFormat};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn frame(tag: u8) -> Arc<Frame> {
        Arc::new(Frame {
            width: 2,
            height: 2,
            stride: 8,
            pixel_format: PixelFormat::Bgra,
            data: vec![tag; 16],
            monotonic_us: u64::from(tag) * 33_333,
            monitor: 0,
            damage: Damage::Unknown,
            source: None,
            move_rects: Vec::new(),
            gpu_surface: None,
        })
    }

    /// Records every call in order, on whatever thread it ran.
    struct Fake {
        log: Arc<Mutex<Vec<String>>>,
        maxrate: u32,
        dropped_on: Arc<Mutex<Option<String>>>,
        fail_encode: bool,
        panic_on_encode: bool,
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let name = std::thread::current().name().unwrap_or("?").to_string();
            *self.dropped_on.lock().unwrap() = Some(name);
        }
    }

    impl EncoderOps for Fake {
        type Rebuilt = u32;
        type RebuildSpec = (u32, u32);
        type Stats = usize;

        fn encode_sync(&mut self, frame: &Frame) -> Result<Vec<crate::encode::EncodedPacket>> {
            if self.panic_on_encode {
                panic!("encoder exploded");
            }
            let thread = std::thread::current().name().unwrap_or("?").to_string();
            self.log
                .lock()
                .unwrap()
                .push(format!("encode:{}@{thread}", frame.data[0]));
            if self.fail_encode {
                return Err(anyhow!("hw says no"));
            }
            Ok(vec![crate::encode::EncodedPacket {
                data: vec![frame.data[0]],
                is_keyframe: false,
                duration_us: 33_333,
                qp: None,
            }])
        }
        fn set_bitrate(&mut self, bps: u32) {
            self.maxrate = bps;
            self.log.lock().unwrap().push(format!("rate:{bps}"));
        }
        fn request_keyframe(&mut self) {
            self.log.lock().unwrap().push("idr".into());
        }
        fn set_roi_hints(&mut self, rects: &[crate::capture::DirtyRect], frame_dims: (u32, u32)) {
            self.log
                .lock()
                .unwrap()
                .push(format!("roi:{}:{}x{}", rects.len(), frame_dims.0, frame_dims.1));
        }
        fn request_reference_invalidation(&mut self, lost_frame_seq: u64) {
            self.log
                .lock()
                .unwrap()
                .push(format!("inval:{lost_frame_seq}"));
        }
        fn adopt_rebuilt(&mut self, rebuilt: u32) -> bool {
            self.log.lock().unwrap().push(format!("adopt:{rebuilt}"));
            if rebuilt == 0 {
                return false;
            }
            self.maxrate = rebuilt;
            true
        }
        fn rebuild_spec(&self, bps: u32) -> Option<(u32, u32)> {
            (bps > 0).then_some((self.maxrate, bps))
        }
        fn caps(&self) -> EncoderCaps {
            EncoderCaps {
                name: "fake",
                supports_dynamic_bitrate: true,
                reconfig_forces_idr: false,
                chroma444: false,
            }
        }
        fn current_maxrate_bps(&self) -> u32 {
            self.maxrate
        }
        fn rate_stats(&self) -> usize {
            self.log.lock().unwrap().len()
        }
    }

    fn fake(log: &Arc<Mutex<Vec<String>>>, dropped_on: &Arc<Mutex<Option<String>>>) -> Fake {
        Fake {
            log: log.clone(),
            maxrate: 1_000_000,
            dropped_on: dropped_on.clone(),
            fail_encode: false,
            panic_on_encode: false,
        }
    }

    #[tokio::test]
    async fn commands_run_in_order_on_the_named_thread() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let dropped_on = Arc::new(Mutex::new(None));
        let mut t = EncoderThread::spawn(fake(&log, &dropped_on), "test")
            .ok()
            .expect("spawn");
        assert_eq!(t.caps().name, "fake");
        assert_eq!(t.current_maxrate_bps(), 1_000_000);

        let p = t.encode(frame(7)).await.unwrap();
        assert_eq!(p[0].data, vec![7]);
        t.set_bitrate(500_000).await.unwrap();
        assert_eq!(
            t.current_maxrate_bps(),
            500_000,
            "the mirror is exact after the await"
        );
        t.request_keyframe().await.unwrap();
        let p = t.encode(frame(9)).await.unwrap();
        assert_eq!(p[0].data, vec![9]);
        assert_eq!(
            t.rebuild_spec(250_000).await.unwrap(),
            Some((500_000, 250_000))
        );
        assert_eq!(t.rebuild_spec(0).await.unwrap(), None);
        assert!(t.adopt_rebuilt(750_000).await.unwrap());
        assert_eq!(t.current_maxrate_bps(), 750_000);
        assert!(!t.adopt_rebuilt(0).await.unwrap(), "a refused adoption");
        assert_eq!(t.current_maxrate_bps(), 750_000, "…leaves the mirror alone");
        let n = t.rate_stats().await.unwrap();

        let got = log.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![
                "encode:7@rc-enc-test",
                "rate:500000",
                "idr",
                "encode:9@rc-enc-test",
                "adopt:750000",
                "adopt:0",
            ]
        );
        assert_eq!(n, got.len());
    }

    #[tokio::test]
    async fn dropping_the_handle_destroys_the_encoder_on_its_own_thread() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let dropped_on = Arc::new(Mutex::new(None));
        let t = EncoderThread::spawn(fake(&log, &dropped_on), "drop")
            .ok()
            .expect("spawn");
        assert!(t.is_alive());
        drop(t);
        assert_eq!(dropped_on.lock().unwrap().as_deref(), Some("rc-enc-drop"));
    }

    #[tokio::test]
    async fn an_encode_error_is_the_encoders_error_not_the_threads() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let dropped_on = Arc::new(Mutex::new(None));
        let mut f = fake(&log, &dropped_on);
        f.fail_encode = true;
        let t = EncoderThread::spawn(f, "err").ok().expect("spawn");
        let e = t.encode(frame(1)).await.unwrap_err();
        assert!(e.to_string().contains("hw says no"), "{e}");
        assert!(t.is_alive(), "an error does not kill the thread");
        // And it still answers.
        assert!(t.request_keyframe().await.is_ok());
    }

    #[tokio::test]
    async fn a_dead_thread_surfaces_as_an_error_on_the_next_command() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let dropped_on = Arc::new(Mutex::new(None));
        let mut f = fake(&log, &dropped_on);
        f.panic_on_encode = true;
        let t = EncoderThread::spawn(f, "panic").ok().expect("spawn");
        // Silence the panic's default hook output for this test only.
        let quiet = Arc::new(AtomicBool::new(true));
        let prev = std::panic::take_hook();
        let q = quiet.clone();
        std::panic::set_hook(Box::new(move |info| {
            if !q.load(Ordering::Relaxed) {
                eprintln!("{info}");
            }
        }));
        let first = t.encode(frame(1)).await;
        std::panic::set_hook(prev);
        assert!(
            first.is_err(),
            "the command in flight when the thread died fails"
        );
        // The thread has exited; the handle knows and every later command fails
        // at the send, not by blocking.
        for _ in 0..50 {
            if !t.is_alive() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(!t.is_alive());
        assert!(t.request_keyframe().await.is_err());
        assert!(t.encode(frame(2)).await.is_err());
    }

    /// M1b — an operation the trait does not name (`set_speed` on the VP9
    /// pump) runs on the thread, in order with the commands around it, on
    /// both paths of the handle.
    #[tokio::test]
    async fn with_runs_on_the_encoders_thread_in_order() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let dropped_on = Arc::new(Mutex::new(None));
        let mut h = EncoderHandle::new(fake(&log, &dropped_on), true, "with");
        assert!(h.is_threaded());
        h.set_bitrate(300_000).await;
        h.with(|e| {
            let thread = std::thread::current().name().unwrap_or("?").to_string();
            e.log.lock().unwrap().push(format!("speed@{thread}"));
        })
        .await;
        h.encode(&frame(3)).await.unwrap();
        assert_eq!(
            log.lock().unwrap().clone(),
            vec!["rate:300000", "speed@rc-enc-with", "encode:3@rc-enc-with"]
        );

        // The inline path runs it right here, in the caller's thread.
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut h = EncoderHandle::new(fake(&log, &dropped_on), false, "inline");
        assert!(!h.is_threaded());
        h.with(|e| e.log.lock().unwrap().push("inline-speed".into()))
            .await;
        assert_eq!(log.lock().unwrap().clone(), vec!["inline-speed"]);
        assert_eq!(h.name(), "fake");
    }

    #[tokio::test]
    async fn drop_of_wedged_encoder_does_not_block_caller_beyond_grace() {
        struct Wedged {
            entered: Arc<tokio::sync::Notify>,
            release: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        }
        impl EncoderOps for Wedged {
            type Rebuilt = ();
            type RebuildSpec = ();
            type Stats = ();
            fn encode_sync(
                &mut self,
                _frame: &Frame,
            ) -> Result<Vec<crate::encode::EncodedPacket>> {
                self.entered.notify_one();
                let (lock, cv) = &*self.release;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = cv.wait(released).unwrap();
                }
                Ok(Vec::new())
            }
            fn set_bitrate(&mut self, _bps: u32) {}
            fn request_keyframe(&mut self) {}
            fn adopt_rebuilt(&mut self, _: ()) -> bool {
                false
            }
            fn rebuild_spec(&self, _bps: u32) -> Option<()> {
                None
            }
            fn caps(&self) -> EncoderCaps {
                EncoderCaps {
                    name: "wedged",
                    supports_dynamic_bitrate: false,
                    reconfig_forces_idr: false,
                    chroma444: false,
                }
            }
            fn current_maxrate_bps(&self) -> u32 {
                1_000_000
            }
            fn rate_stats(&self) {}
        }

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let t = EncoderThread::spawn(
            Wedged {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            },
            "wedged",
        )
        .ok()
        .expect("spawn");

        // Trigger a blocking `encode_sync` on the encoder thread, then abort
        // the caller future (simulating session teardown during a GPU hang).
        let enc_task = tokio::spawn(async move {
            let _ = t.encode(frame(1)).await;
        });
        entered.notified().await;
        let t0 = std::time::Instant::now();
        enc_task.abort();
        let _ = enc_task.await;
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(250),
            "dropping wedged EncoderThread must offload join instead of stalling caller"
        );
        assert!(
            active_encoder_reapers() >= 1,
            "reaper thread should be tracking the wedged encoder"
        );

        // Unblock the simulated driver call so the reaper exits cleanly.
        {
            let (lock, cv) = &*release;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        for _ in 0..100 {
            if active_encoder_reapers() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(active_encoder_reapers(), 0);
    }

    #[tokio::test]
    async fn roi_hints_and_reference_invalidation_route_through_encoder_handle() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let dropped_on = Arc::new(Mutex::new(None));
        let rects = vec![crate::capture::DirtyRect {
            x: 10,
            y: 20,
            w: 100,
            h: 80,
        }];

        // Inline handle path.
        let mut inline = EncoderHandle::new(fake(&log, &dropped_on), false, "roi-inline");
        inline.set_roi_hints(&rects, (1920, 1080)).await;
        inline.request_reference_invalidation(42).await;

        // Threaded handle path.
        let mut threaded = EncoderHandle::new(fake(&log, &dropped_on), true, "roi-thread");
        threaded.set_roi_hints(&rects, (1280, 720)).await;
        threaded.request_reference_invalidation(99).await;
        threaded.encode(&frame(5)).await.unwrap();
        drop(threaded);

        let entries = log.lock().unwrap().clone();
        assert_eq!(
            entries,
            vec![
                "roi:1:1920x1080",
                "inval:42",
                "roi:1:1280x720",
                "inval:99",
                "encode:5@rc-enc-roi-thread",
            ]
        );
    }
}
