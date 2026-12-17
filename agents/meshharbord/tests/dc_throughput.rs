// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-119 P0(c) — how many bits per second the vendored webrtc-rs data channel
//! carries, before any codec is involved.
//!
//! High refresh multiplies the bitrate: 4K at 144 fps on a direct path wants on
//! the order of 100 Mbps where 4K at 60 wants 48. The video DC (`video-bytes`)
//! is SCTP over DTLS over ICE in the vendored webrtc-rs, and nothing has measured
//! what that stack can carry. If it cannot carry D2, the transport is the
//! limiter, and a move to webrtc-rs 0.20 becomes a separate decision (FR-119,
//! open decision 3). This measures it.
//!
//! Two `RTCPeerConnection`s in one process, over **real loopback UDP** (kernel
//! sockets, host candidates, mDNS off), so the number is the stack's own
//! ceiling on this machine's CPU, with no network in the way: an upper bound
//! for a LAN path. The sender does what the production send task does
//! (`media_pump_ffmpeg_dc`): it awaits `send` on 16 KiB messages back to back,
//! and SCTP's flow control is what holds it back. The receiver counts bytes.
//!
//! A measurement, not a check: CI runners are too noisy for a throughput
//! assertion, so the test is ignored by default and its numbers go into
//! FR-119's field log with the machine they ran on.
//!
//! ```text
//! cargo test -p meshharbord --release --test dc_throughput -- --ignored --nocapture
//! ```
//!
//! ⚠️ Both peers are `close()`d: dropping a webrtc-rs peer frees nothing
//! (`docs/tunnels.md`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use tokio::sync::Notify;
use webrtc::api::APIBuilder;
use webrtc::api::setting_engine::SettingEngine;
use webrtc::data_channel::RTCDataChannel;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::ice::mdns::MulticastDnsMode;
use webrtc::ice::network_type::NetworkType;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::configuration::RTCConfiguration;

/// The production send task's message size (`SCTP_CHUNK_SIZE` in `peer.rs`).
const CHUNK: usize = 16 * 1024;

async fn loopback_peer_with_rwnd(rwnd: u32, detach: bool) -> Result<Arc<RTCPeerConnection>> {
    let mut setting = SettingEngine::default();
    setting.set_include_loopback_candidate(true);
    setting.set_ice_multicast_dns_mode(MulticastDnsMode::Disabled);
    setting.set_network_types(vec![NetworkType::Udp4]);
    setting.set_sctp_max_receive_buffer_size(rwnd);
    if detach {
        setting.detach_data_channels();
    }
    let api = APIBuilder::new().with_setting_engine(setting).build();
    Ok(Arc::new(
        api.new_peer_connection(RTCConfiguration::default()).await?,
    ))
}

async fn loopback_peer() -> Result<Arc<RTCPeerConnection>> {
    loopback_peer_with_rwnd(meshharbord::files::sctp_rwnd_for_transport(false), false).await
}

/// Offer/answer with every candidate in the SDP (no trickle).
async fn connect(offerer: &RTCPeerConnection, answerer: &RTCPeerConnection) -> Result<()> {
    let offer = offerer.create_offer(None).await?;
    let mut gathered = offerer.gathering_complete_promise().await;
    offerer.set_local_description(offer).await?;
    let _ = gathered.recv().await;
    let offer = offerer
        .local_description()
        .await
        .ok_or_else(|| anyhow!("no local offer"))?;
    answerer.set_remote_description(offer).await?;
    let answer = answerer.create_answer(None).await?;
    let mut gathered = answerer.gathering_complete_promise().await;
    answerer.set_local_description(answer).await?;
    let _ = gathered.recv().await;
    let answer = answerer
        .local_description()
        .await
        .ok_or_else(|| anyhow!("no local answer"))?;
    offerer.set_remote_description(answer).await?;
    Ok(())
}

struct Measured {
    ordered: bool,
    sent_bytes: u64,
    received_bytes: u64,
    secs: f64,
}

impl Measured {
    fn mbps(&self) -> f64 {
        self.received_bytes as f64 * 8.0 / self.secs / 1e6
    }
}

/// Send for `run`, then give the receiver a moment to drain, and report what
/// arrived over the time it took.
async fn measure(ordered: bool, run: Duration) -> Result<Measured> {
    let sender = loopback_peer().await?;
    let receiver = loopback_peer().await?;

    let received = Arc::new(AtomicU64::new(0));
    let first_byte_at = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let last_byte_at = Arc::new(std::sync::Mutex::new(None::<Instant>));
    {
        let received = Arc::clone(&received);
        let first_byte_at = Arc::clone(&first_byte_at);
        let last_byte_at = Arc::clone(&last_byte_at);
        receiver.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
            let received = Arc::clone(&received);
            let first_byte_at = Arc::clone(&first_byte_at);
            let last_byte_at = Arc::clone(&last_byte_at);
            Box::pin(async move {
                dc.on_message(Box::new(move |msg| {
                    let now = Instant::now();
                    first_byte_at.lock().unwrap().get_or_insert(now);
                    *last_byte_at.lock().unwrap() = Some(now);
                    received.fetch_add(msg.data.len() as u64, Ordering::Relaxed);
                    Box::pin(async {})
                }));
            })
        }));
    }

    let dc = sender
        .create_data_channel(
            "video-bytes",
            Some(RTCDataChannelInit {
                ordered: Some(ordered),
                ..Default::default()
            }),
        )
        .await?;
    let opened = Arc::new(Notify::new());
    {
        let opened = Arc::clone(&opened);
        dc.on_open(Box::new(move || {
            opened.notify_one();
            Box::pin(async {})
        }));
    }

    connect(&sender, &receiver).await?;
    tokio::time::timeout(Duration::from_secs(15), opened.notified())
        .await
        .context("the data channel never opened")?;

    let payload = Bytes::from(vec![0xA5u8; CHUNK]);
    let mut sent_bytes = 0u64;
    let started = Instant::now();
    while started.elapsed() < run {
        dc.send(&payload).await?;
        sent_bytes += CHUNK as u64;
    }
    // Let what is in flight land, without counting idle time: the window is
    // first byte to last byte at the receiver.
    let drain_until = Instant::now() + Duration::from_secs(3);
    while received.load(Ordering::Relaxed) < sent_bytes && Instant::now() < drain_until {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let received_bytes = received.load(Ordering::Relaxed);
    let first = (*first_byte_at.lock().unwrap()).unwrap_or(started);
    let last = (*last_byte_at.lock().unwrap()).unwrap_or(started);
    let secs = last
        .saturating_duration_since(first)
        .as_secs_f64()
        .max(1e-3);

    sender.close().await?;
    receiver.close().await?;
    Ok(Measured {
        ordered,
        sent_bytes,
        received_bytes,
        secs,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, not a check: run with --ignored --nocapture (and --release)"]
async fn the_data_channel_ceiling_over_loopback() -> Result<()> {
    for ordered in [true, false] {
        for round in 1..=3 {
            let m = measure(ordered, Duration::from_secs(5)).await?;
            println!(
                "dc_throughput ordered={} round={round}: {:.1} Mbit/s ({} of {} bytes over {:.2} s)",
                m.ordered,
                m.mbps(),
                m.received_bytes,
                m.sent_bytes,
                m.secs
            );
            // The one thing worth asserting anywhere: bytes arrived.
            assert!(m.received_bytes > 0, "nothing arrived");
        }
    }
    Ok(())
}

/// Verify event-driven `on_buffered_amount_low` + `on_close` backpressure with
/// 4 MiB SCTP `a_rwnd` over a real loopback WebRTC DataChannel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_driven_buffered_amount_low_wakes_on_drain_over_4mib_rwnd() -> Result<()> {
    let rwnd = meshharbord::files::sctp_rwnd_for_transport(false);
    assert_eq!(rwnd, 4 * 1024 * 1024);
    assert_eq!(
        meshharbord::files::sctp_rwnd_for_transport(true),
        1024 * 1024
    );

    let sender = loopback_peer_with_rwnd(rwnd, false).await?;
    let receiver = loopback_peer_with_rwnd(rwnd, true).await?;

    let received = Arc::new(AtomicU64::new(0));
    let start_reading = Arc::new(Notify::new());
    {
        let received = Arc::clone(&received);
        let start_reading = Arc::clone(&start_reading);
        receiver.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
            let received = Arc::clone(&received);
            let start_reading = Arc::clone(&start_reading);
            let dc_for_open = Arc::clone(&dc);
            dc.on_open(Box::new(move || {
                let dc = Arc::clone(&dc_for_open);
                let received = Arc::clone(&received);
                let start_reading = Arc::clone(&start_reading);
                Box::pin(async move {
                    let raw = match dc.detach().await {
                        Ok(r) => r,
                        Err(_) => return,
                    };
                    tokio::spawn(async move {
                        // Pause briefly until the sender has pushed past high_bytes so
                        // `on_buffered_amount_low` is guaranteed to trigger on drain.
                        start_reading.notified().await;
                        let mut buf = vec![0u8; 64 * 1024];
                        while let Ok((n, _is_string)) = raw.read_data_channel(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            received.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    });
                })
            }));
            Box::pin(async {})
        }));
    }

    let dc = sender
        .create_data_channel(
            "files",
            Some(RTCDataChannelInit {
                ordered: Some(true),
                ..Default::default()
            }),
        )
        .await?;

    // Race-free registration order: register on_close + low threshold +
    // on_buffered_amount_low BEFORE entering the send/wait loop.
    let drain_notify = Arc::new(Notify::new());
    let low_events = Arc::new(AtomicU64::new(0));
    {
        let notify = Arc::clone(&drain_notify);
        dc.on_close(Box::new(move || {
            let notify = Arc::clone(&notify);
            Box::pin(async move {
                notify.notify_waiters();
            })
        }));
    }
    let high_bytes = 256 * 1024;
    let low_bytes = 64 * 1024;
    dc.set_buffered_amount_low_threshold(low_bytes).await;
    {
        let notify = Arc::clone(&drain_notify);
        let low_events = Arc::clone(&low_events);
        dc.on_buffered_amount_low(Box::new(move || {
            let notify = Arc::clone(&notify);
            let low_events = Arc::clone(&low_events);
            Box::pin(async move {
                low_events.fetch_add(1, Ordering::Relaxed);
                notify.notify_waiters();
            })
        }))
        .await;
    }

    let opened = Arc::new(Notify::new());
    {
        let opened = Arc::clone(&opened);
        dc.on_open(Box::new(move || {
            opened.notify_one();
            Box::pin(async {})
        }));
    }

    connect(&sender, &receiver).await?;
    tokio::time::timeout(Duration::from_secs(10), opened.notified())
        .await
        .context("files data channel never opened")?;

    // Send 6 MiB (> 4 MiB rwnd) while receiver holds off reading until sender's
    // `buffered_amount` rises above `high_bytes`, deterministically exercising
    // real SCTP backpressure and `on_buffered_amount_low` drain wakeups.
    let total_bytes: u64 = 6 * 1024 * 1024;
    let payload = Bytes::from(vec![0x5Au8; CHUNK]);
    let mut sent: u64 = 0;

    let mut released_reader = false;
    while sent < total_bytes {
        if !released_reader && dc.buffered_amount().await > high_bytes {
            released_reader = true;
            let trigger = Arc::clone(&start_reading);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(15)).await;
                trigger.notify_one();
            });
        }
        meshharbord::peer::wait_for_dc_backpressure(
            &dc,
            &drain_notify,
            high_bytes,
            Duration::from_secs(10),
            None,
        )
        .await
        .context("backpressure wait failed on healthy channel")?;
        dc.send(&payload).await?;
        sent += CHUNK as u64;
        if !released_reader && sent >= 5 * 1024 * 1024 {
            released_reader = true;
            start_reading.notify_one();
        }
    }
    if !released_reader {
        start_reading.notify_one();
    }

    let drain_deadline = Instant::now() + Duration::from_secs(10);
    while received.load(Ordering::Relaxed) < total_bytes && Instant::now() < drain_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        received.load(Ordering::Relaxed),
        total_bytes,
        "all 6 MiB must arrive intact over 4 MiB rwnd"
    );
    assert!(
        low_events.load(Ordering::Relaxed) >= 1,
        "expected on_buffered_amount_low to fire at least once during drain"
    );

    let _ = dc.close().await;
    sender.close().await?;
    receiver.close().await?;
    Ok(())
}

/// Verify event-driven backpressure unblocks immediately on channel close
/// without deadlocking or waiting out the stall deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_driven_backpressure_wakes_on_channel_close_without_deadlock() -> Result<()> {
    let sender = loopback_peer_with_rwnd(4 * 1024 * 1024, false).await?;
    // Small rwnd + detached receiver that deliberately pauses reads so sender's
    // SCTP send queue stays above `high_bytes` until close.
    let receiver = loopback_peer_with_rwnd(64 * 1024, true).await?;

    let held_remote_dc = Arc::new(tokio::sync::Mutex::new(None));
    let remote_detached = Arc::new(Notify::new());
    {
        let held = Arc::clone(&held_remote_dc);
        let remote_detached = Arc::clone(&remote_detached);
        receiver.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
            let held = Arc::clone(&held);
            let remote_detached = Arc::clone(&remote_detached);
            let dc_for_open = Arc::clone(&dc);
            dc.on_open(Box::new(move || {
                let dc = Arc::clone(&dc_for_open);
                let held = Arc::clone(&held);
                let remote_detached = Arc::clone(&remote_detached);
                Box::pin(async move {
                    if let Ok(raw) = dc.detach().await {
                        // Keep detached DC alive without reading so receiver's
                        // 64 KiB SCTP rwnd fills and permanently backpressures sender.
                        *held.lock().await = Some(raw);
                        remote_detached.notify_one();
                    }
                })
            }));
            Box::pin(async {})
        }));
    }

    let dc = sender
        .create_data_channel(
            "files",
            Some(RTCDataChannelInit {
                ordered: Some(true),
                ..Default::default()
            }),
        )
        .await?;

    let drain_notify = Arc::new(Notify::new());
    let close_fired = Arc::new(AtomicU64::new(0));
    {
        let notify = Arc::clone(&drain_notify);
        let close_fired = Arc::clone(&close_fired);
        dc.on_close(Box::new(move || {
            let notify = Arc::clone(&notify);
            let close_fired = Arc::clone(&close_fired);
            Box::pin(async move {
                close_fired.fetch_add(1, Ordering::SeqCst);
                notify.notify_waiters();
            })
        }));
    }
    let high_bytes = 64 * 1024;
    let low_bytes = 32 * 1024;
    meshharbord::peer::register_dc_backpressure_low(&dc, &drain_notify, low_bytes).await;

    let opened = Arc::new(Notify::new());
    {
        let opened = Arc::clone(&opened);
        dc.on_open(Box::new(move || {
            opened.notify_one();
            Box::pin(async {})
        }));
    }

    connect(&sender, &receiver).await?;
    tokio::time::timeout(Duration::from_secs(10), opened.notified())
        .await
        .context("sender files data channel never opened")?;
    tokio::time::timeout(Duration::from_secs(10), remote_detached.notified())
        .await
        .context("receiver files data channel never detached")?;

    // Saturate receiver's 64 KiB rwnd + sender's SCTP pending queue (capped at
    // 128 KiB in webrtc-sctp) so `buffered_amount` stays above `high_bytes`
    // (64 KiB) without blocking inside `dc.send` on the pending-queue semaphore.
    let payload = Bytes::from(vec![0xCDu8; CHUNK]);
    for _ in 0..16 {
        if dc.buffered_amount().await > 96 * 1024 {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(100), dc.send(&payload)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => break, // pending_queue full -> buffered_amount already > high_bytes
        }
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
    for _ in 0..16 {
        if dc.buffered_amount().await > high_bytes {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(100), dc.send(&payload)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => break,
        }
    }
    assert!(
        dc.buffered_amount().await > high_bytes,
        "expected sender buffered_amount > {high_bytes} when receiver is stalled"
    );

    let wait_started = Instant::now();
    let dc_for_wait = Arc::clone(&dc);
    let notify_for_wait = Arc::clone(&drain_notify);
    let wait_task = tokio::spawn(async move {
        meshharbord::peer::wait_for_dc_backpressure(
            &dc_for_wait,
            &notify_for_wait,
            high_bytes,
            Duration::from_secs(10),
            None,
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !wait_task.is_finished(),
        "wait_for_dc_backpressure should still be parked while receiver is stalled"
    );

    // Close ONLY from the remote side so the sender's `read_loop` receives the
    // remote SCTP stream-reset EOF and invokes `dc.on_close` (calling local
    // `dc.close()` in webrtc-rs cancels `read_loop` via `notify_tx` without
    // firing `on_close`), waking `wait_for_dc_backpressure` promptly BEFORE
    // peer teardown and strictly faster than the 250 ms safety poll.
    let close_started = Instant::now();
    if let Some(raw_remote) = held_remote_dc.lock().await.take() {
        let _ = tokio::time::timeout(Duration::from_millis(100), raw_remote.close()).await;
    }

    let wait_res = tokio::time::timeout(Duration::from_millis(150), wait_task)
        .await
        .context("backpressure wait deadlocked or missed immediate on_close wakeup")??;
    let close_wakeup_elapsed = close_started.elapsed();
    let total_wait_elapsed = wait_started.elapsed();
    assert!(
        wait_res.is_err(),
        "backpressure wait must return Err when channel closes"
    );
    assert!(
        close_fired.load(Ordering::SeqCst) >= 1,
        "dc.on_close callback must fire to wake wait_for_dc_backpressure"
    );
    assert!(
        close_wakeup_elapsed < Duration::from_millis(150),
        "close wakeup exceeded 150ms (must beat 250ms safety poll): {:?}",
        close_wakeup_elapsed
    );
    assert!(
        total_wait_elapsed < meshharbord::peer::DC_BACKPRESSURE_SAFETY_WAKE,
        "total wait elapsed {:?} reached/exceeded 250ms safety poll interval",
        total_wait_elapsed
    );

    let _ = tokio::time::timeout(Duration::from_secs(2), receiver.close()).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), sender.close()).await;
    Ok(())
}

/// Verify adaptive X14 download pacing ramps smoothly when clear and yields
/// immediately when interactive `parent_under_load` is set.
#[test]
fn adaptive_x14_pacing_scales_up_when_clear_and_yields_on_parent_load() {
    use meshharbord::peer::{
        AdaptiveDownloadPacer, DC_BACKPRESSURE_LOW_BYTES, X14_DOWNLOAD_ADJUST_INTERVAL,
        X14_DOWNLOAD_BURST_BYTES, X14_DOWNLOAD_INITIAL_RATE_BPS, X14_DOWNLOAD_MAX_RATE_BPS,
        X14_DOWNLOAD_MIN_RATE_BPS, dc_backpressure_watermarks,
    };

    assert_eq!(
        dc_backpressure_watermarks(false),
        (4 * 1024 * 1024, 1024 * 1024)
    );
    assert_eq!(
        dc_backpressure_watermarks(true),
        (512 * 1024, 128 * 1024)
    );

    let mut now = Instant::now();
    let mut pacer = AdaptiveDownloadPacer::new(false, now);
    assert_eq!(pacer.current_rate_bps(), X14_DOWNLOAD_INITIAL_RATE_BPS);
    assert_eq!(pacer.burst_bytes(), X14_DOWNLOAD_BURST_BYTES);

    // Initial burst of 32 KiB sends with zero delay; second 32 KiB waits ~7.8 ms at 4 MiB/s.
    assert_eq!(pacer.take_send_delay(32 * 1024, now), Duration::ZERO);
    let second_wait = pacer.take_send_delay(32 * 1024, now);
    assert!(
        second_wait >= Duration::from_millis(7) && second_wait <= Duration::from_millis(9),
        "expected ~7.8ms pacing wait for 32 KiB at 4 MiB/s, got {second_wait:?}"
    );

    // Clean intervals ramp +25% up to 64 MiB/s ceiling.
    for _ in 0..20 {
        let _ = pacer.take_send_delay(32 * 1024, now);
        now += X14_DOWNLOAD_ADJUST_INTERVAL;
        pacer.observe(now, false, 0, false);
    }
    assert_eq!(pacer.current_rate_bps(), X14_DOWNLOAD_MAX_RATE_BPS);

    // Interactive desktop contention (`parent_under_load = true`) cuts immediately by half.
    now += Duration::from_millis(2);
    assert_eq!(
        pacer.observe(now, true, 0, false),
        X14_DOWNLOAD_MAX_RATE_BPS / 2
    );

    // Continued contention cuts down to the 1 MiB/s floor and never drops below.
    for _ in 0..8 {
        now += X14_DOWNLOAD_ADJUST_INTERVAL;
        pacer.observe(now, true, 0, false);
    }
    assert_eq!(pacer.current_rate_bps(), X14_DOWNLOAD_MIN_RATE_BPS);

    // Clearing load recovers rate; persistent DC queue buildup cuts promptly.
    for _ in 0..4 {
        let _ = pacer.take_send_delay(32 * 1024, now);
        now += X14_DOWNLOAD_ADJUST_INTERVAL;
        pacer.observe(now, false, 0, false);
    }
    let before_queue_cut = pacer.current_rate_bps();
    assert!(before_queue_cut > X14_DOWNLOAD_MIN_RATE_BPS);
    let _ = pacer.take_send_delay(32 * 1024, now);
    now += X14_DOWNLOAD_ADJUST_INTERVAL;
    let after_queue_cut = pacer.observe(now, false, DC_BACKPRESSURE_LOW_BYTES + 1024, false);
    assert_eq!(
        after_queue_cut,
        (before_queue_cut / 2).max(X14_DOWNLOAD_MIN_RATE_BPS)
    );
}
