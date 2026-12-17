// Heads up! Before working on this file you should read, at least, RFC 793 and
// the parts of RFC 1122 that discuss TCP, as well as RFC 7323 for some of the TCP options.
// Consult RFC 7414 when implementing a new feature.

use core::fmt::Display;
#[cfg(feature = "async")]
use core::task::Waker;
use core::{fmt, mem};

#[cfg(feature = "async")]
use crate::socket::WakerRegistration;
use crate::socket::{Context, PollAt};
use crate::storage::{Assembler, RingBuffer};
use crate::time::{Duration, Instant};
use crate::wire::{
    IpAddress, IpEndpoint, IpListenEndpoint, IpProtocol, IpRepr, TCP_HEADER_LEN, TcpControl,
    TcpRepr, TcpSeqNumber, TcpTimestampGenerator, TcpTimestampRepr,
};

mod congestion;
#[cfg(feature = "socket-tcp-delivery-rate")]
mod delivery_rate;
#[cfg(any(feature = "socket-tcp-rack", feature = "socket-tcp-tlp"))]
mod recovery;

macro_rules! tcp_trace {
    ($($arg:expr),*) => (net_log!(trace, $($arg),*));
}

/// Error returned by [`Socket::listen`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ListenError {
    InvalidState,
    Unaddressable,
}

impl Display for ListenError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            ListenError::InvalidState => write!(f, "invalid state"),
            ListenError::Unaddressable => write!(f, "unaddressable destination"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ListenError {}

/// Error returned by [`Socket::connect`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ConnectError {
    InvalidState,
    Unaddressable,
}

impl Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            ConnectError::InvalidState => write!(f, "invalid state"),
            ConnectError::Unaddressable => write!(f, "unaddressable destination"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ConnectError {}

/// Error returned by [`Socket::send`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SendError {
    InvalidState,
}

impl Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            SendError::InvalidState => write!(f, "invalid state"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SendError {}

/// Error returned by [`Socket::recv`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RecvError {
    InvalidState,
    Finished,
}

impl Display for RecvError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            RecvError::InvalidState => write!(f, "invalid state"),
            RecvError::Finished => write!(f, "operation finished"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for RecvError {}

/// A TCP socket ring buffer.
pub type SocketBuffer<'a> = RingBuffer<'a, u8>;

/// The state of a TCP socket, according to [RFC 793].
///
/// [RFC 793]: https://tools.ietf.org/html/rfc793
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum State {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            State::Closed => write!(f, "CLOSED"),
            State::Listen => write!(f, "LISTEN"),
            State::SynSent => write!(f, "SYN-SENT"),
            State::SynReceived => write!(f, "SYN-RECEIVED"),
            State::Established => write!(f, "ESTABLISHED"),
            State::FinWait1 => write!(f, "FIN-WAIT-1"),
            State::FinWait2 => write!(f, "FIN-WAIT-2"),
            State::CloseWait => write!(f, "CLOSE-WAIT"),
            State::Closing => write!(f, "CLOSING"),
            State::LastAck => write!(f, "LAST-ACK"),
            State::TimeWait => write!(f, "TIME-WAIT"),
        }
    }
}

/// RFC 6298: (2.1) Until a round-trip time (RTT) measurement has been made for a
/// segment sent between the sender and receiver, the sender SHOULD
/// set RTO <- 1 second,
const RTTE_INITIAL_RTO: u32 = 1000;

// Minimum "safety margin" for the RTO that kicks in when the
// variance gets very low.
const RTTE_MIN_MARGIN: u32 = 5;

/// K, according to RFC 6298
const RTTE_K: u32 = 4;

// RFC 6298 (2.4): Whenever RTO is computed, if it is less than 1 second, then the
// RTO SHOULD be rounded up to 1 second.
const RTTE_MIN_RTO: u32 = 1000;

// RFC 6298 (2.5) A maximum value MAY be placed on RTO provided it is at least 60
// seconds
const RTTE_MAX_RTO: u32 = 60_000;

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct RttEstimator {
    /// true if we have made at least one rtt measurement.
    have_measurement: bool,
    // Using u32 instead of Duration to save space (Duration is i64)
    /// Smoothed RTT
    srtt: u32,
    /// RTT variance.
    rttvar: u32,
    /// Retransmission Time-Out
    rto: u32,
    timestamp: Option<(Instant, TcpSeqNumber)>,
    max_seq_sent: Option<TcpSeqNumber>,
    rto_count: u8,
    /// MESHHARBOR PATCH: the floor `sample` clamps the RTO to (see
    /// `Socket::set_min_rto`), RFC 6298's 1 s unless set.
    min_rto: u32,
    /// MESHHARBOR PATCH: for how long (ms of expired timers) a thin stream's
    /// timeouts keep the RTO instead of doubling it (see
    /// `Socket::set_linear_timeouts`); `0` is RFC 6298's backoff on every
    /// timeout.
    linear_ms: u32,
    /// The timers that have expired since the last RTT sample, summed (ms).
    timed_out_ms: u32,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self {
            have_measurement: false,
            srtt: 0,   // ignored, will be overwritten on first measurement.
            rttvar: 0, // ignored, will be overwritten on first measurement.
            rto: RTTE_INITIAL_RTO,
            timestamp: None,
            max_seq_sent: None,
            rto_count: 0,
            min_rto: RTTE_MIN_RTO,
            linear_ms: 0,
            timed_out_ms: 0,
        }
    }
}

impl RttEstimator {
    fn retransmission_timeout(&self) -> Duration {
        Duration::from_millis(self.rto as _)
    }

    fn sample(&mut self, new_rtt: u32) {
        if self.have_measurement {
            // RFC 6298 (2.3) When a subsequent RTT measurement R' is made, a host MUST set (...)
            let diff = (self.srtt as i32 - new_rtt as i32).unsigned_abs();
            self.rttvar = (self.rttvar * 3 + diff).div_ceil(4);
            self.srtt = (self.srtt * 7 + new_rtt).div_ceil(8);
        } else {
            // RFC 6298 (2.2) When the first RTT measurement R is made, the host MUST set (...)
            self.have_measurement = true;
            self.srtt = new_rtt;
            self.rttvar = new_rtt / 2;
        }

        // RFC 6298 (2.2), (2.3)
        let margin = RTTE_MIN_MARGIN.max(self.rttvar * RTTE_K);
        self.rto = (self.srtt + margin).clamp(self.min_rto, RTTE_MAX_RTO);

        self.rto_count = 0;
        self.timed_out_ms = 0;

        tcp_trace!(
            "rtte: sample={:?} srtt={:?} rttvar={:?} rto={:?}",
            new_rtt,
            self.srtt,
            self.rttvar,
            self.rto
        );
    }

    fn on_send(&mut self, timestamp: Instant, seq: TcpSeqNumber) {
        if self
            .max_seq_sent
            .map(|max_seq_sent| seq > max_seq_sent)
            .unwrap_or(true)
        {
            self.max_seq_sent = Some(seq);
            if self.timestamp.is_none() {
                self.timestamp = Some((timestamp, seq));
                tcp_trace!("rtte: sampling at seq={:?}", seq);
            }
        }
    }

    fn on_ack(&mut self, timestamp: Instant, seq: TcpSeqNumber) -> bool {
        if let Some((sent_timestamp, sent_seq)) = self.timestamp
            && seq >= sent_seq
        {
            self.sample((timestamp - sent_timestamp).total_millis() as u32);
            self.timestamp = None;
            return true;
        }
        false
    }

    /// `thin`: fewer than four segments' worth of data was in flight when the
    /// timer expired.
    fn on_retransmit(&mut self, thin: bool) {
        if self.timestamp.is_some() {
            tcp_trace!("rtte: abort sampling due to retransmit");
        }
        self.timestamp = None;

        // MESHHARBOR PATCH: linear timeouts for a thin stream (Linux's
        // `tcp_thin_linear_timeouts`, by time rather than by count): while
        // the timers expired since the last RTT sample add up to less than
        // `linear_ms`, it resends at the same RTO. Doubling exists to shed
        // load from a congested path, and a stream with almost nothing in
        // flight has none to shed; what doubling does to it is turn a 2 s
        // outage into a 4 s one, because the resend that would cross the
        // healed path is the one the backoff postponed (field, 2026-11-12: an
        // SSH session over a carrier that failed over in 2.3 s resumed at
        // 15 x RTO, 3.5-4.6 s). Past the window, and for anything with more
        // in flight, RFC 6298 (5.5) applies as before.
        let linear = thin && self.timed_out_ms < self.linear_ms;
        self.timed_out_ms = self.timed_out_ms.saturating_add(self.rto);
        if !linear {
            // RFC 6298 (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").  The
            // maximum value discussed in (2.5) above may be used to provide
            // an upper bound to this doubling operation.
            self.rto = (self.rto * 2).min(RTTE_MAX_RTO);
            tcp_trace!("rtte: doubling rto to {:?}", self.rto);
        }

        // RFC 6298: a TCP implementation MAY clear SRTT and RTTVAR after
        // backing off the timer multiple times as it is likely that the current
        // SRTT and RTTVAR are bogus in this situation.  Once SRTT and RTTVAR
        // are cleared, they should be initialized with the next RTT sample
        // taken per (2.2) rather than using (2.3).
        self.rto_count += 1;
        if self.rto_count >= 3 {
            self.rto_count = 0;
            self.have_measurement = false;
            tcp_trace!("rtte: too many retransmissions, clearing srtt, rttvar.");
        }
    }

    /// MESHHARBOR PATCH: a fast retransmit, or entering SACK recovery, is not a
    /// timeout, and RFC 6298 (5.5) backs the timer off only when it expires.
    /// Backing off on every loss event let the RTO climb 1 → 2 → 4 → 8 s
    /// under steady loss, and the third event cleared SRTT, which stopped the
    /// pacer as well. (The field's org-relay leg, 7–10% of data lost on
    /// 2026-10-26, sat in 2.0, 4.8 and 7.9 s silences.) Only the sample in
    /// flight is dropped, since it may time a resend (Karn's algorithm).
    fn on_fast_retransmit(&mut self) {
        if self.timestamp.is_some() {
            tcp_trace!("rtte: abort sampling due to fast retransmit");
        }
        self.timestamp = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum Timer {
    Idle {
        keep_alive_at: Option<Instant>,
    },
    Retransmit {
        expires_at: Instant,
    },
    FastRetransmit,
    ZeroWindowProbe {
        expires_at: Instant,
        delay: Duration,
    },
    Close {
        expires_at: Instant,
    },
}

const ACK_DELAY_DEFAULT: Duration = Duration::from_millis(10);
const CLOSE_DELAY: Duration = Duration::from_millis(10_000);

impl Timer {
    fn new() -> Timer {
        Timer::Idle {
            keep_alive_at: None,
        }
    }

    fn should_keep_alive(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::Idle {
                keep_alive_at: Some(keep_alive_at),
            } if timestamp >= keep_alive_at => true,
            _ => false,
        }
    }

    fn should_retransmit(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::Retransmit { expires_at } if timestamp >= expires_at => true,
            Timer::FastRetransmit => true,
            _ => false,
        }
    }

    fn should_close(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::Close { expires_at } if timestamp >= expires_at => true,
            _ => false,
        }
    }

    fn should_zero_window_probe(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::ZeroWindowProbe { expires_at, .. } if timestamp >= expires_at => true,
            _ => false,
        }
    }

    fn poll_at(&self) -> PollAt {
        match *self {
            Timer::Idle {
                keep_alive_at: Some(keep_alive_at),
            } => PollAt::Time(keep_alive_at),
            Timer::Idle {
                keep_alive_at: None,
            } => PollAt::Ingress,
            Timer::ZeroWindowProbe { expires_at, .. } => PollAt::Time(expires_at),
            Timer::Retransmit { expires_at, .. } => PollAt::Time(expires_at),
            Timer::FastRetransmit => PollAt::Now,
            Timer::Close { expires_at } => PollAt::Time(expires_at),
        }
    }

    fn set_for_idle(&mut self, timestamp: Instant, interval: Option<Duration>) {
        *self = Timer::Idle {
            keep_alive_at: interval.map(|interval| timestamp + interval),
        }
    }

    fn set_keep_alive(&mut self) {
        if let Timer::Idle { keep_alive_at } = self
            && keep_alive_at.is_none()
        {
            *keep_alive_at = Some(Instant::from_millis(0))
        }
    }

    fn rewind_keep_alive(&mut self, timestamp: Instant, interval: Option<Duration>) {
        if let Timer::Idle { keep_alive_at } = self {
            *keep_alive_at = interval.map(|interval| timestamp + interval)
        }
    }

    fn set_for_retransmit(&mut self, timestamp: Instant, delay: Duration) {
        match *self {
            Timer::Idle { .. }
            | Timer::FastRetransmit
            | Timer::Retransmit { .. }
            | Timer::ZeroWindowProbe { .. } => {
                *self = Timer::Retransmit {
                    expires_at: timestamp + delay,
                }
            }
            Timer::Close { .. } => (),
        }
    }

    fn set_for_fast_retransmit(&mut self) {
        *self = Timer::FastRetransmit
    }

    fn set_for_close(&mut self, timestamp: Instant) {
        *self = Timer::Close {
            expires_at: timestamp + CLOSE_DELAY,
        }
    }

    fn set_for_zero_window_probe(&mut self, timestamp: Instant, delay: Duration) {
        *self = Timer::ZeroWindowProbe {
            expires_at: timestamp + delay,
            delay,
        }
    }

    fn rewind_zero_window_probe(&mut self, timestamp: Instant) {
        if let Timer::ZeroWindowProbe { mut delay, .. } = *self {
            delay = (delay * 2).min(Duration::from_millis(RTTE_MAX_RTO as _));
            *self = Timer::ZeroWindowProbe {
                expires_at: timestamp + delay,
                delay,
            }
        }
    }

    fn is_idle(&self) -> bool {
        matches!(self, Timer::Idle { .. })
    }

    fn is_zero_window_probe(&self) -> bool {
        matches!(self, Timer::ZeroWindowProbe { .. })
    }

    fn is_retransmit(&self) -> bool {
        matches!(self, Timer::Retransmit { .. } | Timer::FastRetransmit)
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum AckDelayTimer {
    Idle,
    Waiting(Instant),
    Immediate,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct Tuple {
    local: IpEndpoint,
    remote: IpEndpoint,
}

impl Display for Tuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.local, self.remote)
    }
}

/// A congestion control algorithm.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CongestionControl {
    None,

    #[cfg(feature = "socket-tcp-reno")]
    Reno,

    #[cfg(feature = "socket-tcp-cubic")]
    Cubic,

    #[cfg(feature = "socket-tcp-bbr")]
    Bbr,
}

/// A Transmission Control Protocol socket.
///
/// A TCP socket may passively listen for connections or actively connect to another endpoint.
/// Note that, for listening sockets, there is no "backlog"; to be able to simultaneously
/// accept several connections, as many sockets must be allocated, or any new connection
/// attempts will be reset.
#[derive(Debug)]
pub struct Socket<'a> {
    state: State,
    timer: Timer,
    rtte: RttEstimator,
    assembler: Assembler,
    rx_buffer: SocketBuffer<'a>,
    rx_fin_received: bool,
    tx_buffer: SocketBuffer<'a>,
    /// Interval after which, if no inbound packets are received, the connection is aborted.
    timeout: Option<Duration>,
    /// Interval at which keep-alive packets will be sent.
    keep_alive: Option<Duration>,
    /// The time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    hop_limit: Option<u8>,
    /// Address passed to listen(). Listen address is set when listen() is called and
    /// used every time the socket is reset back to the LISTEN state.
    listen_endpoint: IpListenEndpoint,
    /// Current 4-tuple (local and remote endpoints).
    tuple: Option<Tuple>,
    /// The sequence number corresponding to the beginning of the transmit buffer.
    /// I.e. an ACK(local_seq_no+n) packet removes n bytes from the transmit buffer.
    local_seq_no: TcpSeqNumber,
    /// The sequence number corresponding to the beginning of the receive buffer.
    /// I.e. userspace reading n bytes adds n to remote_seq_no.
    remote_seq_no: TcpSeqNumber,
    /// The last sequence number sent.
    /// I.e. in an idle socket, local_seq_no+tx_buffer.len().
    remote_last_seq: TcpSeqNumber,
    /// The last acknowledgement number sent.
    /// I.e. in an idle socket, remote_seq_no+rx_buffer.len().
    remote_last_ack: Option<TcpSeqNumber>,
    /// The last window length sent.
    remote_last_win: u16,
    /// The sending window scaling factor advertised to remotes which support RFC 1323.
    /// It is zero if the window <= 64KiB and/or the remote does not support it.
    remote_win_shift: u8,
    /// The remote window size, relative to local_seq_no
    /// I.e. we're allowed to send octets until local_seq_no+remote_win_len
    remote_win_len: usize,
    /// The receive window scaling factor for remotes which support RFC 1323, None if unsupported.
    remote_win_scale: Option<u8>,
    /// Whether or not the remote supports selective ACK as described in RFC 2018.
    remote_has_sack: bool,
    /// The maximum number of data octets that the remote side may receive.
    remote_mss: usize,
    /// The timestamp of the last packet received.
    remote_last_ts: Option<Instant>,
    /// The sequence number of the last packet received, used for sACK
    local_rx_last_seq: Option<TcpSeqNumber>,
    /// The ACK number of the last packet received.
    local_rx_last_ack: Option<TcpSeqNumber>,
    /// The number of packets received directly after
    /// each other which have the same ACK number.
    local_rx_dup_acks: u8,

    /// Duration for Delayed ACK. If None no ACKs will be delayed.
    ack_delay: Option<Duration>,
    /// Delayed ack timer. If set, packets containing exclusively
    /// ACK or window updates (ie, no data) won't be sent until expiry.
    ack_delay_timer: AckDelayTimer,

    /// Used for rate-limiting: No more challenge ACKs will be sent until this instant.
    challenge_ack_timer: Instant,

    /// Nagle's Algorithm enabled.
    nagle: bool,

    /// The congestion control algorithm.
    congestion_controller: congestion::AnyController,

    /// MESHHARBOR PATCH: send pacing (see `pacing_rate`). Off unless set.
    pacing: bool,
    /// Bytes the pacer may let out at `pace_at`, refilled at the pacing rate.
    pace_credit: usize,
    pace_at: Option<Instant>,

    /// MESHHARBOR PATCH: SACK loss recovery (see `set_sack_recovery_enabled`).
    sack_recovery: bool,
    /// What the peer has SACKed above `local_seq_no`: sorted, disjoint,
    /// half-open ranges, the lowest first.
    sacked: [Option<(TcpSeqNumber, TcpSeqNumber)>; SACK_SCOREBOARD],
    /// In recovery until `local_seq_no` reaches this (RFC 6675 RecoveryPoint).
    recovery_point: Option<TcpSeqNumber>,
    /// Holes below this were resent in this recovery (RFC 6675 HighRxt).
    rexmit_next: TcpSeqNumber,
    /// Unacknowledged, unSACKed bytes below this are presumed lost.
    lost_edge: TcpSeqNumber,
    /// SND.NXT when the last hole was resent: once data above it is SACKed,
    /// a hole resent before it that is still not SACKed was lost again.
    rexmit_mark: Option<TcpSeqNumber>,

    /// MESHHARBOR PATCH: delivery-rate sampler for BBR, RACK, and TLP.
    #[cfg(feature = "socket-tcp-delivery-rate")]
    delivery_rate: delivery_rate::DeliveryRateSampler,

    /// MESHHARBOR PATCH: RFC 8985 RACK loss detection (opt-in via `set_rack_enabled`).
    #[cfg(feature = "socket-tcp-rack")]
    rack_enabled: bool,
    #[cfg(feature = "socket-tcp-rack")]
    rack: recovery::RackState,

    /// MESHHARBOR PATCH: RFC 8985 Tail Loss Probe (opt-in via `set_tlp_enabled`).
    #[cfg(feature = "socket-tcp-tlp")]
    tlp_enabled: bool,
    #[cfg(feature = "socket-tcp-tlp")]
    tlp: recovery::TlpState,

    /// tsval generator - if some, tcp timestamp is enabled
    tsval_generator: Option<TcpTimestampGenerator>,

    /// 0 if not seen or timestamp not enabled
    last_remote_tsval: u32,

    #[cfg(feature = "async")]
    rx_waker: WakerRegistration,
    #[cfg(feature = "async")]
    tx_waker: WakerRegistration,

    /// If this is set, we will not send a SYN|ACK until this is unset.
    #[cfg(feature = "socket-tcp-pause-synack")]
    synack_paused: bool,
}

const DEFAULT_MSS: usize = 536;

/// MESHHARBOR PATCH: SACKed ranges the sender remembers. A full scoreboard keeps
/// the lowest ranges, which are the ones that locate the next holes.
const SACK_SCOREBOARD: usize = 32;

impl<'a> Socket<'a> {
    #[allow(unused_comparisons)] // small usize platforms always pass rx_capacity check
    /// Create a socket using the given buffers.
    pub fn new<T>(rx_buffer: T, tx_buffer: T) -> Socket<'a>
    where
        T: Into<SocketBuffer<'a>>,
    {
        let (rx_buffer, tx_buffer) = (rx_buffer.into(), tx_buffer.into());
        let rx_capacity = rx_buffer.capacity();

        // From RFC 1323:
        // [...] the above constraints imply that 2 * the max window size must be less
        // than 2**31 [...] Thus, the shift count must be limited to 14 (which allows
        // windows of 2**30 = 1 Gbyte).
        #[cfg(not(target_pointer_width = "16"))] // Prevent overflow
        if rx_capacity > (1 << 30) {
            panic!("receiving buffer too large, cannot exceed 1 GiB")
        }
        let rx_cap_log2 = mem::size_of::<usize>() * 8 - rx_capacity.leading_zeros() as usize;

        Socket {
            state: State::Closed,
            timer: Timer::new(),
            rtte: RttEstimator::default(),
            assembler: Assembler::new(),
            tx_buffer,
            rx_buffer,
            rx_fin_received: false,
            timeout: None,
            keep_alive: None,
            hop_limit: None,
            listen_endpoint: IpListenEndpoint::default(),
            tuple: None,
            local_seq_no: TcpSeqNumber::default(),
            remote_seq_no: TcpSeqNumber::default(),
            remote_last_seq: TcpSeqNumber::default(),
            remote_last_ack: None,
            remote_last_win: 0,
            remote_win_len: 0,
            remote_win_shift: rx_cap_log2.saturating_sub(16) as u8,
            remote_win_scale: None,
            remote_has_sack: false,
            remote_mss: DEFAULT_MSS,
            remote_last_ts: None,
            local_rx_last_ack: None,
            local_rx_last_seq: None,
            local_rx_dup_acks: 0,
            ack_delay: Some(ACK_DELAY_DEFAULT),
            ack_delay_timer: AckDelayTimer::Idle,
            challenge_ack_timer: Instant::from_secs(0),
            nagle: true,
            tsval_generator: None,
            last_remote_tsval: 0,
            congestion_controller: congestion::AnyController::new(),
            pacing: false,
            pace_credit: 0,
            pace_at: None,
            sack_recovery: false,
            sacked: [None; SACK_SCOREBOARD],
            recovery_point: None,
            rexmit_next: TcpSeqNumber::default(),
            lost_edge: TcpSeqNumber::default(),
            rexmit_mark: None,

            #[cfg(feature = "socket-tcp-delivery-rate")]
            delivery_rate: delivery_rate::DeliveryRateSampler::new(),

            #[cfg(feature = "socket-tcp-rack")]
            rack_enabled: false,
            #[cfg(feature = "socket-tcp-rack")]
            rack: recovery::RackState::new(),

            #[cfg(feature = "socket-tcp-tlp")]
            tlp_enabled: false,
            #[cfg(feature = "socket-tcp-tlp")]
            tlp: recovery::TlpState::new(),

            #[cfg(feature = "async")]
            rx_waker: WakerRegistration::new(),
            #[cfg(feature = "async")]
            tx_waker: WakerRegistration::new(),

            #[cfg(feature = "socket-tcp-pause-synack")]
            synack_paused: false,
        }
    }

    /// Enable or disable TCP Timestamp.
    pub fn set_tsval_generator(&mut self, generator: Option<TcpTimestampGenerator>) {
        self.tsval_generator = generator;
    }

    /// Return whether TCP Timestamp is enabled.
    pub fn timestamp_enabled(&self) -> bool {
        self.tsval_generator.is_some()
    }

    /// Set an algorithm for congestion control.
    ///
    /// `CongestionControl::None` indicates that no congestion control is applied.
    /// Options `CongestionControl::Cubic` and `CongestionControl::Reno` are also available.
    /// To use Reno and Cubic, please enable the `socket-tcp-reno` and `socket-tcp-cubic` features
    /// in the `smoltcp` crate, respectively.
    ///
    /// `CongestionControl::Reno` is a classic congestion control algorithm valued for its simplicity.
    /// Despite having a lower algorithmic complexity than `Cubic`,
    /// it is less efficient in terms of bandwidth usage.
    ///
    /// `CongestionControl::Cubic` represents a modern congestion control algorithm designed to
    /// be more efficient and fair compared to `CongestionControl::Reno`.
    /// It is the default choice for Linux, Windows, and macOS.
    /// `CongestionControl::Cubic` relies on double precision (`f64`) floating point operations, which may cause issues in some contexts:
    /// * Small embedded processors (such as Cortex-M0, Cortex-M1, and Cortex-M3) do not have an FPU, and floating point operations consume significant amounts of CPU time and Flash space.
    /// * Interrupt handlers should almost always avoid floating-point operations.
    /// * Kernel-mode code on desktop processors usually avoids FPU operations to reduce the penalty of saving and restoring FPU registers.
    ///
    /// In all these cases, `CongestionControl::Reno` is a better choice of congestion control algorithm.
    pub fn set_congestion_control(&mut self, congestion_control: CongestionControl) {
        use congestion::*;

        self.congestion_controller = match congestion_control {
            CongestionControl::None => AnyController::None(no_control::NoControl),

            #[cfg(feature = "socket-tcp-reno")]
            CongestionControl::Reno => AnyController::Reno(reno::Reno::new()),

            #[cfg(feature = "socket-tcp-cubic")]
            CongestionControl::Cubic => AnyController::Cubic(cubic::Cubic::new()),

            #[cfg(feature = "socket-tcp-bbr")]
            CongestionControl::Bbr => AnyController::Bbr(bbr::Bbr::new()),
        };
        let cc = self.congestion_controller.inner_mut();
        cc.set_mss(self.remote_mss);
        if self.remote_win_len > 0 {
            cc.set_remote_window(self.remote_win_len);
        }
        cc.set_seed(self.local_seq_no.0 as u32);
    }

    /// Return the current congestion control algorithm.
    pub fn congestion_control(&self) -> CongestionControl {
        use congestion::*;

        match self.congestion_controller {
            AnyController::None(_) => CongestionControl::None,

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(_) => CongestionControl::Reno,

            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(_) => CongestionControl::Cubic,

            #[cfg(feature = "socket-tcp-bbr")]
            AnyController::Bbr(_) => CongestionControl::Bbr,
        }
    }

    /// Register a waker for receive operations.
    ///
    /// The waker is woken on state changes that might affect the return value
    /// of `recv` method calls, such as receiving data, or the socket closing.
    ///
    /// Notes:
    ///
    /// - Only one waker can be registered at a time. If another waker was previously registered,
    ///   it is overwritten and will no longer be woken.
    /// - The Waker is woken only once. Once woken, you must register it again to receive more wakes.
    /// - "Spurious wakes" are allowed: a wake doesn't guarantee the result of `recv` has
    ///   necessarily changed.
    #[cfg(feature = "async")]
    pub fn register_recv_waker(&mut self, waker: &Waker) {
        self.rx_waker.register(waker)
    }

    /// Register a waker for send operations.
    ///
    /// The waker is woken on state changes that might affect the return value
    /// of `send` method calls, such as space becoming available in the transmit
    /// buffer, or the socket closing.
    ///
    /// Notes:
    ///
    /// - Only one waker can be registered at a time. If another waker was previously registered,
    ///   it is overwritten and will no longer be woken.
    /// - The Waker is woken only once. Once woken, you must register it again to receive more wakes.
    /// - "Spurious wakes" are allowed: a wake doesn't guarantee the result of `send` has
    ///   necessarily changed.
    #[cfg(feature = "async")]
    pub fn register_send_waker(&mut self, waker: &Waker) {
        self.tx_waker.register(waker)
    }

    /// Return the timeout duration.
    ///
    /// See also the [set_timeout](#method.set_timeout) method.
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Return the ACK delay duration.
    ///
    /// See also the [set_ack_delay](#method.set_ack_delay) method.
    pub fn ack_delay(&self) -> Option<Duration> {
        self.ack_delay
    }

    /// Return whether Nagle's Algorithm is enabled.
    ///
    /// See also the [set_nagle_enabled](#method.set_nagle_enabled) method.
    pub fn nagle_enabled(&self) -> bool {
        self.nagle
    }

    /// Pause sending of SYN|ACK packets.
    ///
    /// When this flag is set, the socket will get stuck in `SynReceived` state without sending
    /// any SYN|ACK packets back, until this flag is unset. This is useful for certain niche TCP
    /// proxy usecases.
    #[cfg(feature = "socket-tcp-pause-synack")]
    pub fn pause_synack(&mut self, pause: bool) {
        self.synack_paused = pause;
    }

    /// Return the current window field value, including scaling according to RFC 1323.
    ///
    /// Used in internal calculations as well as packet generation.
    #[inline]
    fn scaled_window(&self) -> u16 {
        u16::try_from(self.rx_buffer.window() >> self.remote_win_shift).unwrap_or(u16::MAX)
    }

    /// Return the last window field value, including scaling according to RFC 1323.
    ///
    /// Used in internal calculations as well as packet generation.
    ///
    /// Unlike `remote_last_win`, we take into account new packets received (but not acknowledged)
    /// since the last window update and adjust the window length accordingly. This ensures a fair
    /// comparison between the last window length and the new window length we're going to
    /// advertise.
    #[inline]
    fn last_scaled_window(&self) -> Option<u16> {
        let last_ack = self.remote_last_ack?;
        let next_ack = self.remote_seq_no + self.rx_buffer.len();

        let last_win = (self.remote_last_win as usize) << self.remote_win_shift;
        let last_win_adjusted = last_ack + last_win - next_ack;

        Some(u16::try_from(last_win_adjusted >> self.remote_win_shift).unwrap_or(u16::MAX))
    }

    /// Set the timeout duration.
    ///
    /// A socket with a timeout duration set will abort the connection if either of the following
    /// occurs:
    ///
    ///   * After a [connect](#method.connect) call, the remote endpoint does not respond within
    ///     the specified duration;
    ///   * After establishing a connection, there is data in the transmit buffer and the remote
    ///     endpoint exceeds the specified duration between any two packets it sends;
    ///   * After enabling [keep-alive](#method.set_keep_alive), the remote endpoint exceeds
    ///     the specified duration between any two packets it sends.
    pub fn set_timeout(&mut self, duration: Option<Duration>) {
        self.timeout = duration
    }

    /// Set the ACK delay duration.
    ///
    /// By default, the ACK delay is set to 10ms.
    pub fn set_ack_delay(&mut self, duration: Option<Duration>) {
        self.ack_delay = duration
    }

    /// Enable or disable Nagle's Algorithm.
    ///
    /// Also known as "tinygram prevention". By default, it is enabled.
    /// Disabling it is equivalent to Linux's TCP_NODELAY flag.
    ///
    /// When enabled, Nagle's Algorithm prevents sending segments smaller than MSS if
    /// there is data in flight (sent but not acknowledged). In other words, it ensures
    /// at most only one segment smaller than MSS is in flight at a time.
    ///
    /// It ensures better network utilization by preventing sending many very small packets,
    /// at the cost of increased latency in some situations, particularly when the remote peer
    /// has ACK delay enabled.
    pub fn set_nagle_enabled(&mut self, enabled: bool) {
        self.nagle = enabled
    }

    /// MESHHARBOR PATCH: pace data segments at gain × cwnd / srtt instead of
    /// sending each window in one burst. Off by default. Without a congestion
    /// controller there is no rate to pace at, so nothing is paced.
    pub fn set_pacing_enabled(&mut self, enabled: bool) {
        self.pacing = enabled
    }

    /// MESHHARBOR PATCH: the pacing rate in bytes per second, `None` when nothing
    /// is paced (pacing off, no RTT sample yet, or no congestion window).
    /// Rate-based controllers (e.g. BBR) return their exact pacing rate directly
    /// and are NEVER multiplied again by CUBIC/Reno's 125%/200% gain.
    fn pacing_rate(&self) -> Option<u64> {
        if !self.pacing {
            return None;
        }
        let cc = self.congestion_controller.inner();
        if let Some(rate) = cc.pacing_rate_bytes_per_sec() {
            return Some(rate.max(1));
        }
        if !self.rtte.have_measurement {
            return None;
        }
        let cwnd = cc.window();
        if cwnd >= 1 << 32 {
            return None; // `CongestionControl::None`: the window is unbounded
        }
        let gain_pct: u64 = if cc.in_slow_start() { 200 } else { 125 };
        let srtt_us = u64::from(self.rtte.srtt.max(1)) * 1000;
        Some(
            ((cwnd as u128)
                .saturating_mul(gain_pct as u128)
                .saturating_mul(10_000)
                / (srtt_us as u128))
                .max(1)
                .min(u64::MAX as u128) as u64,
        )
    }

    /// MESHHARBOR PATCH: burst quantum cap for the unified token-bucket pacer.
    /// Scales smoothly with pacing rate (`min(1 ms of rate, 64 KiB)`), floored at
    /// `2 * MSS` so a full segment can always be released without rounding livelock.
    fn pace_burst_cap(&self, rate: u64) -> usize {
        let min_burst = (2 * self.remote_mss).max(1);
        let max_burst = (64 * 1024).max(min_burst);
        let scaled = (rate / 1000).min(max_burst as u64) as usize;
        scaled.max(min_burst)
    }

    /// MESHHARBOR PATCH: the pacer's credit at `now`, refilled at `rate` with
    /// microsecond precision up to the burst quantum cap.
    fn pace_credit_at(&self, now: Instant, rate: u64) -> usize {
        let cap = self.pace_burst_cap(rate);
        let refill = match self.pace_at {
            None => cap,
            Some(at) if now > at => {
                let elapsed = (now - at).total_micros() as u128;
                ((rate as u128).saturating_mul(elapsed) / 1_000_000u128)
                    .min(cap as u128) as usize
            }
            Some(_) => 0,
        };
        self.pace_credit.saturating_add(refill).min(cap)
    }

    /// MESHHARBOR PATCH: when the pacer lets a `seg`-byte segment out, if not now.
    fn pace_wait(&self, now: Instant, seg: usize) -> Option<Instant> {
        if seg == 0 {
            return None;
        }
        let rate = self.pacing_rate()?;
        let credit = self.pace_credit_at(now, rate);
        (credit < seg).then(|| {
            let need = (seg - credit) as u128;
            let wait_us = (need.saturating_mul(1_000_000))
                .div_ceil(rate as u128)
                .clamp(1, u64::MAX as u128) as u64;
            now + Duration::from_micros(wait_us)
        })
    }

    /// MESHHARBOR PATCH: enable or disable RFC 8985 RACK loss detection.
    /// Off by default; requires peer SACK support to activate on a connection.
    #[cfg(feature = "socket-tcp-rack")]
    pub fn set_rack_enabled(&mut self, enabled: bool) {
        self.rack_enabled = enabled;
        if !enabled {
            self.rack.reset();
        }
    }

    /// Return whether RFC 8985 RACK loss detection is enabled.
    #[cfg(feature = "socket-tcp-rack")]
    pub fn rack_enabled(&self) -> bool {
        self.rack_enabled
    }

    /// MESHHARBOR PATCH: enable or disable RFC 8985 Tail Loss Probe (TLP).
    /// Off by default.
    #[cfg(feature = "socket-tcp-tlp")]
    pub fn set_tlp_enabled(&mut self, enabled: bool) {
        self.tlp_enabled = enabled;
        if !enabled {
            self.tlp.reset();
        }
    }

    /// Return whether RFC 8985 Tail Loss Probe (TLP) is enabled.
    #[cfg(feature = "socket-tcp-tlp")]
    pub fn tlp_enabled(&self) -> bool {
        self.tlp_enabled
    }

    #[inline]
    fn rack_flag(&self) -> bool {
        #[cfg(feature = "socket-tcp-rack")]
        {
            self.rack_enabled
        }
        #[cfg(not(feature = "socket-tcp-rack"))]
        {
            false
        }
    }

    #[inline]
    fn rack_on(&self) -> bool {
        #[cfg(feature = "socket-tcp-rack")]
        {
            self.rack_enabled && self.remote_has_sack
        }
        #[cfg(not(feature = "socket-tcp-rack"))]
        {
            false
        }
    }

    #[cfg(any(feature = "socket-tcp-rack", feature = "socket-tcp-tlp"))]
    #[inline]
    fn high_tx_seq_or_last(&self) -> TcpSeqNumber {
        #[cfg(feature = "socket-tcp-delivery-rate")]
        if self.delivery_rate.has_tx() {
            return self.delivery_rate.high_tx_seq.max(self.remote_last_seq);
        }
        self.remote_last_seq
    }

    #[cfg(any(feature = "socket-tcp-rack", feature = "socket-tcp-tlp"))]
    #[inline]
    fn effective_srtt_us(&self) -> Option<u64> {
        #[cfg(feature = "socket-tcp-delivery-rate")]
        if let Some(srtt) = self.delivery_rate.srtt_us {
            return Some(srtt);
        }
        self.rtte
            .have_measurement
            .then(|| (u64::from(self.rtte.srtt) * 1000).max(1_000))
    }

    #[cfg(feature = "socket-tcp-tlp")]
    fn update_tlp_timer(&mut self, now: Instant) {
        if !self.tlp_enabled {
            self.tlp.disarm();
            return;
        }
        let active_data_state = matches!(
            self.state,
            State::Established
                | State::FinWait1
                | State::Closing
                | State::CloseWait
                | State::LastAck
        );
        if !active_data_state || self.timer.is_zero_window_probe() || self.remote_win_len == 0 {
            self.tlp.disarm();
            return;
        }
        let tlp_max_end = (self.local_seq_no + self.remote_win_len).min(self.remote_last_seq);
        let eligible_flight = self
            .delivery_rate
            .has_tlp_eligible_flight(self.local_seq_no, tlp_max_end);
        let unsacked = self.delivery_rate.unsacked_bytes();
        let single_segment = unsacked > 0 && unsacked <= self.remote_mss;
        let rack_pending = {
            #[cfg(feature = "socket-tcp-rack")]
            {
                self.rack_on()
                    && (self.rack.reorder_deadline.is_some()
                        || self.delivery_rate.lost_bytes() > 0)
            }
            #[cfg(not(feature = "socket-tcp-rack"))]
            {
                false
            }
        };
        let in_recovery_or_rack = self.recovery_point.is_some() || rack_pending;
        let rto_deadline = match self.timer {
            Timer::Retransmit { expires_at } => Some(expires_at),
            _ => None,
        };
        let max_ack_delay = self
            .ack_delay
            .unwrap_or(ACK_DELAY_DEFAULT)
            .max(ACK_DELAY_DEFAULT);
        let srtt_us = self.effective_srtt_us();
        self.tlp.update_timer(
            now,
            eligible_flight,
            single_segment,
            in_recovery_or_rack,
            srtt_us,
            max_ack_delay,
            rto_deadline,
        );
    }

    #[inline]
    fn rack_should_fire(&self, now: Instant) -> bool {
        #[cfg(feature = "socket-tcp-rack")]
        {
            self.rack_on() && self.rack.should_fire(now)
        }
        #[cfg(not(feature = "socket-tcp-rack"))]
        {
            let _ = now;
            false
        }
    }

    #[inline]
    fn tlp_should_fire(&self, now: Instant) -> bool {
        #[cfg(feature = "socket-tcp-tlp")]
        {
            self.tlp_enabled && self.remote_win_len > 0 && self.tlp.should_fire(now)
        }
        #[cfg(not(feature = "socket-tcp-tlp"))]
        {
            let _ = now;
            false
        }
    }

    fn reset_transport_telemetry(&mut self) {
        self.pace_credit = 0;
        self.pace_at = None;
        self.sack_clear();
        self.congestion_controller.reset();
        #[cfg(feature = "socket-tcp-delivery-rate")]
        self.delivery_rate.reset();
        #[cfg(feature = "socket-tcp-rack")]
        self.rack.reset();
        #[cfg(feature = "socket-tcp-tlp")]
        self.tlp.reset();
    }

    /// MESHHARBOR PATCH: recover losses from the peer's SACK blocks (RFC 6675,
    /// simplified). A loss resends only the holes below the highest SACKed
    /// byte, and SACKed bytes stop counting against the congestion window.
    /// A timeout still resends go-back-N. The receiver side reports up to
    /// three blocks instead of one. Off by default, and inert on a connection
    /// whose handshake did not negotiate SACK.
    pub fn set_sack_recovery_enabled(&mut self, enabled: bool) {
        self.sack_recovery = enabled;
        self.sack_clear();
    }

    /// MESHHARBOR PATCH: the floor under the computed retransmission timeout.
    /// Upstream keeps RFC 6298's 1 s (2.4, a SHOULD); Linux (`TCP_RTO_MIN`)
    /// and gVisor use 200 ms. With 1 s every timeout on a lossy 50 ms path
    /// idles the connection for 20 round trips. The RTO before the first RTT
    /// sample stays 1 s (RFC 6298 2.1), and the floor survives a reset.
    pub fn set_min_rto(&mut self, min: Duration) {
        self.rtte.min_rto = (min.total_millis() as u32).clamp(1, RTTE_MAX_RTO);
    }

    /// MESHHARBOR PATCH: for the first `window` of an outage, let a thin
    /// stream's timeouts (less than four segments' worth in flight) resend at
    /// the same RTO instead of doubling it: Linux's
    /// `tcp_thin_linear_timeouts`, bounded by time where Linux counts six.
    /// Zero (the default) keeps RFC 6298's backoff on every timeout. Survives
    /// a reset.
    pub fn set_linear_timeouts(&mut self, window: Duration) {
        self.rtte.linear_ms = window.total_millis().min(RTTE_MAX_RTO as u64) as u32;
    }

    /// MESHHARBOR PATCH: whether SACK recovery applies to this connection.
    fn sack_on(&self) -> bool {
        self.sack_recovery && self.remote_has_sack
    }

    fn sack_clear(&mut self) {
        self.sacked = [None; SACK_SCOREBOARD];
        self.recovery_point = None;
        self.rexmit_next = self.local_seq_no;
        self.lost_edge = self.local_seq_no;
        self.rexmit_mark = None;
    }

    /// Record one SACK block, clipped to the outstanding data.
    fn sack_add(&mut self, left: TcpSeqNumber, right: TcpSeqNumber) {
        let left = left.max(self.local_seq_no);
        let right = right.min(self.remote_last_seq);
        if left >= right {
            return;
        }
        let mut all = [None; SACK_SCOREBOARD + 1];
        all[..SACK_SCOREBOARD].copy_from_slice(&self.sacked);
        all[SACK_SCOREBOARD] = Some((left, right));
        // Insertion sort by left edge; `None` sorts last.
        for i in 1..all.len() {
            let mut j = i;
            while j > 0
                && match (all[j - 1], all[j]) {
                    (None, Some(_)) => true,
                    (Some((a, _)), Some((b, _))) => b < a,
                    _ => false,
                }
            {
                all.swap(j - 1, j);
                j -= 1;
            }
        }
        let mut merged = [None; SACK_SCOREBOARD];
        let mut n = 0;
        for (l, r) in all.into_iter().flatten() {
            if n > 0
                && let Some((_, prev_r)) = &mut merged[n - 1]
                && l <= *prev_r
            {
                *prev_r = (*prev_r).max(r);
                continue;
            }
            if n < SACK_SCOREBOARD {
                merged[n] = Some((l, r));
                n += 1;
            }
        }
        self.sacked = merged;
    }

    /// Forget what the cumulative ACK now covers.
    fn sack_prune(&mut self) {
        let una = self.local_seq_no;
        let mut kept = [None; SACK_SCOREBOARD];
        let mut n = 0;
        for (l, r) in self.sacked.into_iter().flatten() {
            if r > una {
                kept[n] = Some((l.max(una), r));
                n += 1;
            }
        }
        self.sacked = kept;
    }

    fn sacked_bytes(&self) -> usize {
        self.sacked.into_iter().flatten().map(|(l, r)| r - l).sum()
    }

    /// RFC 6675 `pipe`: the bytes in flight. SACKed bytes have left the
    /// network, and in recovery so have the lost bytes not yet resent. Without
    /// SACK recovery this is every byte sent and not acknowledged, as upstream
    /// counts it.
    fn pipe(&self) -> usize {
        let outstanding = self.remote_last_seq - self.local_seq_no;
        #[cfg(feature = "socket-tcp-rack")]
        if self.rack_on() {
            return self.delivery_rate.in_flight_bytes(self.remote_last_seq);
        }
        if !self.sack_on() {
            return outstanding;
        }
        let mut pipe = outstanding.saturating_sub(self.sacked_bytes());
        if self.recovery_point.is_some() {
            let mut s = self.rexmit_next.max(self.local_seq_no);
            for (l, r) in self.sacked.into_iter().flatten() {
                if s < l.min(self.lost_edge) {
                    pipe = pipe.saturating_sub(l.min(self.lost_edge) - s);
                }
                s = s.max(r);
            }
            if s < self.lost_edge {
                pipe = pipe.saturating_sub(self.lost_edge - s);
            }
        }
        pipe
    }

    /// The congestion window measured from `local_seq_no`, as `seq_to_transmit`
    /// applies it: cwnd plus the outstanding bytes `pipe` does not count.
    fn cwnd_reach(&self) -> usize {
        let outstanding = self.remote_last_seq - self.local_seq_no;
        self.congestion_controller
            .inner()
            .window()
            .saturating_add(outstanding.saturating_sub(self.pipe()))
    }

    /// The next lost bytes to resend in recovery, at most `mss`: the first
    /// unSACKed bytes at or above `rexmit_next` and below `lost_edge`.
    fn next_hole(&self, mss: usize) -> Option<(TcpSeqNumber, usize)> {
        let mut s = self.rexmit_next.max(self.local_seq_no);
        for (l, r) in self.sacked.into_iter().flatten() {
            if s < l {
                break;
            }
            s = s.max(r);
        }
        let end = self
            .sacked
            .into_iter()
            .flatten()
            .map(|(l, _)| l)
            .find(|&l| l > s)
            .unwrap_or(self.lost_edge)
            .min(self.lost_edge);
        (s < end).then(|| (s, (end - s).min(mss)))
    }

    /// The hole eligible to resend (admitted by rwnd and cwnd/first-resend rule), ignoring pacing.
    fn recovery_hole_unpaced(&self, mss: usize) -> Option<(TcpSeqNumber, usize)> {
        if self.remote_win_len == 0 {
            return None;
        }
        let win_right = self.local_seq_no + self.remote_win_len;
        #[cfg(feature = "socket-tcp-rack")]
        if self.rack_on() {
            let (seq, raw_len) = self.delivery_rate.next_lost_hole(self.local_seq_no, mss)?;
            if seq >= win_right {
                return None;
            }
            let len = raw_len.min(win_right - seq);
            if len == 0 {
                return None;
            }
            let first = seq == self.local_seq_no;
            if !first && self.pipe() + len > self.congestion_controller.inner().window() {
                return None;
            }
            return Some((seq, len));
        }
        self.recovery_point?;
        let (seq, raw_len) = self.next_hole(mss)?;
        if seq >= win_right {
            return None;
        }
        let len = raw_len.min(win_right - seq);
        if len == 0 {
            return None;
        }
        let first = seq == self.local_seq_no && self.rexmit_next <= seq;
        if !first && self.pipe() + len > self.congestion_controller.inner().window() {
            return None;
        }
        Some((seq, len))
    }

    /// The hole to resend now, if recovery has one the window and pacer admit. The
    /// first resend of a recovery (or after a partial ACK) is the segment at
    /// `local_seq_no` and goes whatever the window (RFC 6675 step 4.3).
    fn recovery_hole(&self, now: Instant, mss: usize) -> Option<(TcpSeqNumber, usize)> {
        let (seq, len) = self.recovery_hole_unpaced(mss)?;
        if self.pace_wait(now, len).is_some() {
            return None;
        }
        Some((seq, len))
    }

    /// MESHHARBOR PATCH: SACK recovery's part of processing an ACK, after
    /// `local_seq_no` has moved to it. Returns newly inferred loss bytes (approx) for telemetry.
    fn sack_on_ack(&mut self, now: Instant, repr: &TcpRepr, advanced: bool) -> usize {
        let mut newly_lost = 0usize;
        if let Some(point) = self.recovery_point
            && self.local_seq_no >= point
        {
            // Everything outstanding at the loss is acknowledged.
            net_debug!("SACK recovery done");
            self.sack_clear();
            self.congestion_controller
                .inner_mut()
                .on_exit_recovery(now);
        }
        self.sack_prune();
        for (l, r) in repr.sack_ranges.into_iter().flatten() {
            self.sack_add(TcpSeqNumber(l as i32), TcpSeqNumber(r as i32));
        }
        // Outside recovery it tracks SND.UNA, so it never lags it by more
        // than a window (sequence comparison is modulo 2^32).
        self.rexmit_next = if self.recovery_point.is_some() {
            self.rexmit_next.max(self.local_seq_no)
        } else {
            self.local_seq_no
        };
        let high_sacked = self
            .sacked
            .into_iter()
            .flatten()
            .last()
            .map_or(self.local_seq_no, |(_, r)| r);
        // RFC 6675 IsLost(SND.UNA): three duplicate ACKs, or more than two
        // segments SACKed above it.
        if self.recovery_point.is_none()
            && self.remote_last_seq > self.local_seq_no
            && (self.local_rx_dup_acks >= 3 || self.sacked_bytes() > 2 * self.remote_mss)
        {
            net_debug!("entering SACK recovery");
            self.recovery_point = Some(self.remote_last_seq);
            self.rexmit_next = self.local_seq_no;
            // The segment at SND.UNA is lost whatever the SACK blocks say.
            self.lost_edge =
                high_sacked.max((self.local_seq_no + self.remote_mss).min(self.remote_last_seq));
            newly_lost = self.remote_mss;
            self.rtte.on_fast_retransmit();
            self.congestion_controller
                .inner_mut()
                .on_fast_retransmit(now);
        } else if let Some(point) = self.recovery_point {
            // Below the highest SACKed byte a hole is lost. A partial ACK
            // means a resend arrived, so a round trip has passed since the
            // loss: whatever was sent before it and is neither acknowledged
            // nor SACKed is lost too, by the network or by a receiver that had
            // no room to queue it out of order (smoltcp's assembler keeps a
            // few ranges). NewReno would resend one segment per round trip.
            self.lost_edge = if advanced {
                point
            } else {
                self.lost_edge.max(high_sacked)
            }
            .max(self.local_seq_no);
            // A lost resend (RFC 6675 cannot see one; Linux RACK can): data
            // sent after the last resend arrived, so every hole still open
            // below `rexmit_next` was lost again. Walk the holes from
            // SND.UNA once more, as a new congestion event. Without this the
            // sender ran on new data, all SACKed, until an RTO.
            if let Some(mark) = self.rexmit_mark
                && high_sacked > mark
            {
                net_debug!("SACK recovery: a resent hole was lost again");
                self.rexmit_next = self.local_seq_no;
                self.rexmit_mark = None;
                newly_lost = self.remote_mss;
                self.congestion_controller
                    .inner_mut()
                    .on_fast_retransmit(now);
            }
        }
        newly_lost
    }

    /// Return the keep-alive interval.
    ///
    /// See also the [set_keep_alive](#method.set_keep_alive) method.
    pub fn keep_alive(&self) -> Option<Duration> {
        self.keep_alive
    }

    /// Set the keep-alive interval.
    ///
    /// An idle socket with a keep-alive interval set will transmit a "keep-alive ACK" packet
    /// every time it receives no communication during that interval. As a result, three things
    /// may happen:
    ///
    ///   * The remote endpoint is fine and answers with an ACK packet.
    ///   * The remote endpoint has rebooted and answers with an RST packet.
    ///   * The remote endpoint has crashed and does not answer.
    ///
    /// The keep-alive functionality together with the timeout functionality allows to react
    /// to these error conditions.
    pub fn set_keep_alive(&mut self, interval: Option<Duration>) {
        self.keep_alive = interval;
        if self.keep_alive.is_some() {
            // If the connection is idle and we've just set the option, it would not take effect
            // until the next packet, unless we wind up the timer explicitly.
            self.timer.set_keep_alive();
        }
    }

    /// Return the time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    ///
    /// See also the [set_hop_limit](#method.set_hop_limit) method
    pub fn hop_limit(&self) -> Option<u8> {
        self.hop_limit
    }

    /// Set the time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    ///
    /// A socket without an explicitly set hop limit value uses the default [IANA recommended]
    /// value (64).
    ///
    /// # Panics
    ///
    /// This function panics if a hop limit value of 0 is given. See [RFC 1122 § 3.2.1.7].
    ///
    /// [IANA recommended]: https://www.iana.org/assignments/ip-parameters/ip-parameters.xhtml
    /// [RFC 1122 § 3.2.1.7]: https://tools.ietf.org/html/rfc1122#section-3.2.1.7
    pub fn set_hop_limit(&mut self, hop_limit: Option<u8>) {
        // A host MUST NOT send a datagram with a hop limit value of 0
        if let Some(0) = hop_limit {
            panic!("the time-to-live value of a packet must not be zero")
        }

        self.hop_limit = hop_limit
    }

    /// Return the listen endpoint
    #[inline]
    pub fn listen_endpoint(&self) -> IpListenEndpoint {
        self.listen_endpoint
    }

    /// Return the local endpoint, or None if not connected.
    #[inline]
    pub fn local_endpoint(&self) -> Option<IpEndpoint> {
        Some(self.tuple?.local)
    }

    /// Return the remote endpoint, or None if not connected.
    #[inline]
    pub fn remote_endpoint(&self) -> Option<IpEndpoint> {
        Some(self.tuple?.remote)
    }

    /// Return the connection state, in terms of the TCP state machine.
    #[inline]
    pub fn state(&self) -> State {
        self.state
    }

    fn reset(&mut self) {
        let rx_cap_log2 =
            mem::size_of::<usize>() * 8 - self.rx_buffer.capacity().leading_zeros() as usize;

        self.state = State::Closed;
        self.timer = Timer::new();
        // MESHHARBOR PATCH: the RTO floor is configuration, not connection state.
        self.rtte = RttEstimator {
            min_rto: self.rtte.min_rto,
            linear_ms: self.rtte.linear_ms,
            ..RttEstimator::default()
        };
        self.assembler = Assembler::new();
        self.tx_buffer.clear();
        self.rx_buffer.clear();
        self.rx_fin_received = false;
        self.listen_endpoint = IpListenEndpoint::default();
        self.tuple = None;
        self.local_seq_no = TcpSeqNumber::default();
        self.remote_seq_no = TcpSeqNumber::default();
        self.remote_last_seq = TcpSeqNumber::default();
        self.remote_last_ack = None;
        self.remote_last_win = 0;
        self.remote_win_len = 0;
        self.remote_win_scale = None;
        self.remote_win_shift = rx_cap_log2.saturating_sub(16) as u8;
        self.remote_mss = DEFAULT_MSS;
        self.remote_last_ts = None;
        self.ack_delay_timer = AckDelayTimer::Idle;
        self.challenge_ack_timer = Instant::from_secs(0);
        self.reset_transport_telemetry();

        #[cfg(feature = "async")]
        {
            self.rx_waker.wake();
            self.tx_waker.wake();
        }
    }

    /// Start listening on the given endpoint.
    ///
    /// This function returns `Err(Error::InvalidState)` if the socket was already open
    /// (see [is_open](#method.is_open)), and `Err(Error::Unaddressable)`
    /// if the port in the given endpoint is zero.
    pub fn listen<T>(&mut self, local_endpoint: T) -> Result<(), ListenError>
    where
        T: Into<IpListenEndpoint>,
    {
        let local_endpoint = local_endpoint.into();
        if local_endpoint.port == 0 {
            return Err(ListenError::Unaddressable);
        }

        if self.is_open() {
            // If we were already listening to same endpoint there is nothing to do; exit early.
            //
            // In the past listening on an socket that was already listening was an error,
            // however this makes writing an acceptor loop with multiple sockets impossible.
            // Without this early exit, if you tried to listen on a socket that's already listening you'll
            // immediately get an error. The only way around this is to abort the socket first
            // before listening again, but this means that incoming connections can actually
            // get aborted between the abort() and the next listen().
            if matches!(self.state, State::Listen) && self.listen_endpoint == local_endpoint {
                return Ok(());
            } else {
                return Err(ListenError::InvalidState);
            }
        }

        self.reset();
        self.listen_endpoint = local_endpoint;
        self.tuple = None;
        self.set_state(State::Listen);
        Ok(())
    }

    /// Connect to a given endpoint.
    ///
    /// The local port must be provided explicitly. Assuming `fn get_ephemeral_port() -> u16`
    /// allocates a port between 49152 and 65535, a connection may be established as follows:
    ///
    /// ```no_run
    /// # #[cfg(all(
    /// #     feature = "medium-ethernet",
    /// #     feature = "proto-ipv4",
    /// # ))]
    /// # {
    /// # use smoltcp::socket::tcp::{Socket, SocketBuffer};
    /// # use smoltcp::iface::Interface;
    /// # use smoltcp::wire::IpAddress;
    /// #
    /// # fn get_ephemeral_port() -> u16 {
    /// #     49152
    /// # }
    /// #
    /// # let mut socket = Socket::new(
    /// #     SocketBuffer::new(vec![0; 1200]),
    /// #     SocketBuffer::new(vec![0; 1200])
    /// # );
    /// #
    /// # let mut iface: Interface = todo!();
    /// #
    /// socket.connect(
    ///     iface.context(),
    ///     (IpAddress::v4(10, 0, 0, 1), 80),
    ///     get_ephemeral_port()
    /// ).unwrap();
    /// # }
    /// ```
    ///
    /// The local address may optionally be provided.
    ///
    /// This function returns an error if the socket was open; see [is_open](#method.is_open).
    /// It also returns an error if the local or remote port is zero, or if the remote address
    /// is unspecified.
    pub fn connect<T, U>(
        &mut self,
        cx: &mut Context,
        remote_endpoint: T,
        local_endpoint: U,
    ) -> Result<(), ConnectError>
    where
        T: Into<IpEndpoint>,
        U: Into<IpListenEndpoint>,
    {
        let remote_endpoint: IpEndpoint = remote_endpoint.into();
        let local_endpoint: IpListenEndpoint = local_endpoint.into();

        if self.is_open() {
            return Err(ConnectError::InvalidState);
        }
        if remote_endpoint.port == 0 || remote_endpoint.addr.is_unspecified() {
            return Err(ConnectError::Unaddressable);
        }
        if local_endpoint.port == 0 {
            return Err(ConnectError::Unaddressable);
        }

        // If local address is not provided, choose it automatically.
        let local_endpoint = IpEndpoint {
            addr: match local_endpoint.addr {
                Some(addr) => {
                    if addr.is_unspecified() {
                        return Err(ConnectError::Unaddressable);
                    }
                    addr
                }
                None => cx
                    .get_source_address(&remote_endpoint.addr)
                    .ok_or(ConnectError::Unaddressable)?,
            },
            port: local_endpoint.port,
        };

        if local_endpoint.addr.version() != remote_endpoint.addr.version() {
            return Err(ConnectError::Unaddressable);
        }

        self.reset();
        self.tuple = Some(Tuple {
            local: local_endpoint,
            remote: remote_endpoint,
        });
        self.set_state(State::SynSent);

        let seq = Self::random_seq_no(cx);
        self.local_seq_no = seq;
        self.remote_last_seq = seq;
        self.congestion_controller
            .inner_mut()
            .set_seed(seq.0 as u32);
        Ok(())
    }

    #[cfg(test)]
    fn random_seq_no(_cx: &mut Context) -> TcpSeqNumber {
        TcpSeqNumber(10000)
    }

    #[cfg(not(test))]
    fn random_seq_no(cx: &mut Context) -> TcpSeqNumber {
        TcpSeqNumber(cx.rand().rand_u32() as i32)
    }

    /// Close the transmit half of the full-duplex connection.
    ///
    /// Note that there is no corresponding function for the receive half of the full-duplex
    /// connection; only the remote end can close it. If you no longer wish to receive any
    /// data and would like to reuse the socket right away, use [abort](#method.abort).
    pub fn close(&mut self) {
        match self.state {
            // In the LISTEN state there is no established connection.
            State::Listen => self.set_state(State::Closed),
            // In the SYN-SENT state the remote endpoint is not yet synchronized and, upon
            // receiving an RST, will abort the connection.
            State::SynSent => self.set_state(State::Closed),
            // In the SYN-RECEIVED, ESTABLISHED and CLOSE-WAIT states the transmit half
            // of the connection is open, and needs to be explicitly closed with a FIN.
            State::SynReceived | State::Established => self.set_state(State::FinWait1),
            State::CloseWait => self.set_state(State::LastAck),
            // In the FIN-WAIT-1, FIN-WAIT-2, CLOSING, LAST-ACK, TIME-WAIT and CLOSED states,
            // the transmit half of the connection is already closed, and no further
            // action is needed.
            State::FinWait1
            | State::FinWait2
            | State::Closing
            | State::TimeWait
            | State::LastAck
            | State::Closed => (),
        }
    }

    /// Aborts the connection, if any.
    ///
    /// This function instantly closes the socket. One reset packet will be sent to the remote
    /// endpoint.
    ///
    /// In terms of the TCP state machine, the socket may be in any state and is moved to
    /// the `CLOSED` state.
    pub fn abort(&mut self) {
        self.set_state(State::Closed);
    }

    /// Return whether the socket is passively listening for incoming connections.
    ///
    /// In terms of the TCP state machine, the socket must be in the `LISTEN` state.
    #[inline]
    pub fn is_listening(&self) -> bool {
        match self.state {
            State::Listen => true,
            _ => false,
        }
    }

    /// Return whether the socket is open.
    ///
    /// This function returns true if the socket will process incoming or dispatch outgoing
    /// packets. Note that this does not mean that it is possible to send or receive data through
    /// the socket; for that, use [can_send](#method.can_send) or [can_recv](#method.can_recv).
    ///
    /// In terms of the TCP state machine, the socket must not be in the `CLOSED`
    /// or `TIME-WAIT` states.
    #[inline]
    pub fn is_open(&self) -> bool {
        match self.state {
            State::Closed => false,
            State::TimeWait => false,
            _ => true,
        }
    }

    /// Return whether a connection is active.
    ///
    /// This function returns true if the socket is actively exchanging packets with
    /// a remote endpoint. Note that this does not mean that it is possible to send or receive
    /// data through the socket; for that, use [can_send](#method.can_send) or
    /// [can_recv](#method.can_recv).
    ///
    /// If a connection is established, [abort](#method.close) will send a reset to
    /// the remote endpoint.
    ///
    /// In terms of the TCP state machine, the socket must not be in the `CLOSED`, `TIME-WAIT`,
    /// or `LISTEN` state.
    #[inline]
    pub fn is_active(&self) -> bool {
        match self.state {
            State::Closed => false,
            State::TimeWait => false,
            State::Listen => false,
            _ => true,
        }
    }

    /// Return whether the transmit half of the full-duplex connection is open.
    ///
    /// This function returns true if it's possible to send data and have it arrive
    /// to the remote endpoint. However, it does not make any guarantees about the state
    /// of the transmit buffer, and even if it returns true, [send](#method.send) may
    /// not be able to enqueue any octets.
    ///
    /// In terms of the TCP state machine, the socket must be in the `ESTABLISHED` or
    /// `CLOSE-WAIT` state.
    #[inline]
    pub fn may_send(&self) -> bool {
        match self.state {
            State::Established => true,
            // In CLOSE-WAIT, the remote endpoint has closed our receive half of the connection
            // but we still can transmit indefinitely.
            State::CloseWait => true,
            _ => false,
        }
    }

    /// Return whether the receive half of the full-duplex connection is open.
    ///
    /// This function returns true if it's possible to receive data from the remote endpoint.
    /// It will return true while there is data in the receive buffer, and if there isn't,
    /// as long as the remote endpoint has not closed the connection.
    ///
    /// In terms of the TCP state machine, the socket must be in the `ESTABLISHED`,
    /// `FIN-WAIT-1`, or `FIN-WAIT-2` state, or have data in the receive buffer instead.
    #[inline]
    pub fn may_recv(&self) -> bool {
        match self.state {
            State::Established => true,
            // In FIN-WAIT-1/2, we have closed our transmit half of the connection but
            // we still can receive indefinitely.
            State::FinWait1 | State::FinWait2 => true,
            // If we have something in the receive buffer, we can receive that.
            _ if self.can_recv() => true,
            _ => false,
        }
    }

    /// Check whether the transmit half of the full-duplex connection is open
    /// (see [may_send](#method.may_send)), and the transmit buffer is not full.
    #[inline]
    pub fn can_send(&self) -> bool {
        if !self.may_send() {
            return false;
        }

        !self.tx_buffer.is_full()
    }

    /// Return the maximum number of bytes inside the recv buffer.
    #[inline]
    pub fn recv_capacity(&self) -> usize {
        self.rx_buffer.capacity()
    }

    /// Return the maximum number of bytes inside the transmit buffer.
    #[inline]
    pub fn send_capacity(&self) -> usize {
        self.tx_buffer.capacity()
    }

    /// Check whether the receive buffer is not empty.
    #[inline]
    pub fn can_recv(&self) -> bool {
        !self.rx_buffer.is_empty()
    }

    fn send_impl<'b, F, R>(&'b mut self, f: F) -> Result<R, SendError>
    where
        F: FnOnce(&'b mut SocketBuffer<'a>) -> (usize, R),
    {
        if !self.may_send() {
            return Err(SendError::InvalidState);
        }

        let old_length = self.tx_buffer.len();
        let (size, result) = f(&mut self.tx_buffer);
        if size > 0 {
            // The connection might have been idle for a long time, and so remote_last_ts
            // would be far in the past. Unless we clear it here, we'll abort the connection
            // down over in dispatch() by erroneously detecting it as timed out.
            if old_length == 0 {
                self.remote_last_ts = None
            }

            // if remote win is zero and we go from having no data to some data pending to
            // send, start the zero window probe timer.
            if self.remote_win_len == 0 && self.timer.is_idle() {
                let delay = self.rtte.retransmission_timeout();
                tcp_trace!("starting zero-window-probe timer for t+{}", delay);

                // We don't have access to the current time here, so use Instant::ZERO instead.
                // this will cause the first ZWP to be sent immediately, but that's okay.
                self.timer.set_for_zero_window_probe(Instant::ZERO, delay);
            }

            #[cfg(any(test, feature = "verbose"))]
            tcp_trace!(
                "tx buffer: enqueueing {} octets (now {})",
                size,
                old_length + size
            );
        }
        Ok(result)
    }

    /// Call `f` with the largest contiguous slice of octets in the transmit buffer,
    /// and enqueue the amount of elements returned by `f`.
    ///
    /// This function returns `Err(Error::Illegal)` if the transmit half of
    /// the connection is not open; see [may_send](#method.may_send).
    pub fn send<'b, F, R>(&'b mut self, f: F) -> Result<R, SendError>
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        self.send_impl(|tx_buffer| tx_buffer.enqueue_many_with(f))
    }

    /// Enqueue a sequence of octets to be sent, and fill it from a slice.
    ///
    /// This function returns the amount of octets actually enqueued, which is limited
    /// by the amount of free space in the transmit buffer; down to zero.
    ///
    /// See also [send](#method.send).
    pub fn send_slice(&mut self, data: &[u8]) -> Result<usize, SendError> {
        self.send_impl(|tx_buffer| {
            let size = tx_buffer.enqueue_slice(data);
            (size, size)
        })
    }

    fn recv_error_check(&mut self) -> Result<(), RecvError> {
        // We may have received some data inside the initial SYN, but until the connection
        // is fully open we must not dequeue any data, as it may be overwritten by e.g.
        // another (stale) SYN. (We do not support TCP Fast Open.)
        if !self.may_recv() {
            if self.rx_fin_received {
                return Err(RecvError::Finished);
            }
            return Err(RecvError::InvalidState);
        }

        Ok(())
    }

    fn recv_impl<'b, F, R>(&'b mut self, f: F) -> Result<R, RecvError>
    where
        F: FnOnce(&'b mut SocketBuffer<'a>) -> (usize, R),
    {
        self.recv_error_check()?;

        let _old_length = self.rx_buffer.len();
        let (size, result) = f(&mut self.rx_buffer);
        self.remote_seq_no += size;
        if size > 0 {
            #[cfg(any(test, feature = "verbose"))]
            tcp_trace!(
                "rx buffer: dequeueing {} octets (now {})",
                size,
                _old_length - size
            );
        }
        Ok(result)
    }

    /// Call `f` with the largest contiguous slice of octets in the receive buffer,
    /// and dequeue the amount of elements returned by `f`.
    ///
    /// This function errors if the receive half of the connection is not open.
    ///
    /// If the receive half has been gracefully closed (with a FIN packet), `Err(Error::Finished)`
    /// is returned. In this case, the previously received data is guaranteed to be complete.
    ///
    /// In all other cases, `Err(Error::Illegal)` is returned and previously received data (if any)
    /// may be incomplete (truncated).
    pub fn recv<'b, F, R>(&'b mut self, f: F) -> Result<R, RecvError>
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        self.recv_impl(|rx_buffer| rx_buffer.dequeue_many_with(f))
    }

    /// Dequeue a sequence of received octets, and fill a slice from it.
    ///
    /// This function returns the amount of octets actually dequeued, which is limited
    /// by the amount of occupied space in the receive buffer; down to zero.
    ///
    /// See also [recv](#method.recv).
    pub fn recv_slice(&mut self, data: &mut [u8]) -> Result<usize, RecvError> {
        self.recv_impl(|rx_buffer| {
            let size = rx_buffer.dequeue_slice(data);
            (size, size)
        })
    }

    /// Peek at a sequence of received octets without removing them from
    /// the receive buffer, and return a pointer to it.
    ///
    /// This function otherwise behaves identically to [recv](#method.recv).
    pub fn peek(&mut self, size: usize) -> Result<&[u8], RecvError> {
        self.recv_error_check()?;

        let buffer = self.rx_buffer.get_allocated(0, size);
        if !buffer.is_empty() {
            #[cfg(any(test, feature = "verbose"))]
            tcp_trace!("rx buffer: peeking at {} octets", buffer.len());
        }
        Ok(buffer)
    }

    /// Peek at a sequence of received octets without removing them from
    /// the receive buffer, and fill a slice from it.
    ///
    /// This function otherwise behaves identically to [recv_slice](#method.recv_slice).
    pub fn peek_slice(&mut self, data: &mut [u8]) -> Result<usize, RecvError> {
        Ok(self.rx_buffer.read_allocated(0, data))
    }

    /// Return the amount of octets queued in the transmit buffer.
    ///
    /// Note that the Berkeley sockets interface does not have an equivalent of this API.
    pub fn send_queue(&self) -> usize {
        self.tx_buffer.len()
    }

    /// Return the amount of octets queued in the receive buffer. This value can be larger than
    /// the slice read by the next `recv` or `peek` call because it includes all queued octets,
    /// and not only the octets that may be returned as a contiguous slice.
    ///
    /// Note that the Berkeley sockets interface does not have an equivalent of this API.
    pub fn recv_queue(&self) -> usize {
        self.rx_buffer.len()
    }

    fn set_state(&mut self, state: State) {
        if self.state != state {
            tcp_trace!("state={}=>{}", self.state, state);
        }

        self.state = state;

        #[cfg(feature = "async")]
        {
            // Wake all tasks waiting. Even if we haven't received/sent data, this
            // is needed because return values of functions may change depending on the state.
            // For example, a pending read has to fail with an error if the socket is closed.
            self.rx_waker.wake();
            self.tx_waker.wake();
        }
    }

    pub(crate) fn reply(ip_repr: &IpRepr, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        let reply_repr = TcpRepr {
            src_port: repr.dst_port,
            dst_port: repr.src_port,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(0),
            ack_number: None,
            window_len: 0,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_reply_repr = IpRepr::new(
            ip_repr.dst_addr(),
            ip_repr.src_addr(),
            IpProtocol::Tcp,
            reply_repr.buffer_len(),
            64,
        );
        (ip_reply_repr, reply_repr)
    }

    pub(crate) fn rst_reply(ip_repr: &IpRepr, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        debug_assert!(repr.control != TcpControl::Rst);

        let (ip_reply_repr, mut reply_repr) = Self::reply(ip_repr, repr);

        // See https://www.snellman.net/blog/archive/2016-02-01-tcp-rst/ for explanation
        // of why we sometimes send an RST and sometimes an RST|ACK
        reply_repr.control = TcpControl::Rst;
        reply_repr.seq_number = repr.ack_number.unwrap_or_default();
        if repr.control == TcpControl::Syn && repr.ack_number.is_none() {
            reply_repr.ack_number = Some(repr.seq_number + repr.segment_len());
        }

        (ip_reply_repr, reply_repr)
    }

    fn ack_reply(&mut self, ip_repr: &IpRepr, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        let (mut ip_reply_repr, mut reply_repr) = Self::reply(ip_repr, repr);
        reply_repr.timestamp = repr
            .timestamp
            .and_then(|tcp_ts| tcp_ts.generate_reply(self.tsval_generator));

        // From RFC 793:
        // [...] an empty acknowledgment segment containing the current send-sequence number
        // and an acknowledgment indicating the next sequence number expected
        // to be received.
        reply_repr.seq_number = self.remote_last_seq;
        reply_repr.ack_number = Some(self.remote_seq_no + self.rx_buffer.len());
        self.remote_last_ack = reply_repr.ack_number;

        // From RFC 1323:
        // The window field [...] of every outgoing segment, with the exception of SYN
        // segments, is right-shifted by [advertised scale value] bits[...]
        reply_repr.window_len = self.scaled_window();
        self.remote_last_win = reply_repr.window_len;

        // If the remote supports selective acknowledgement, add the option to the outgoing
        // segment.
        if self.remote_has_sack {
            net_debug!("sending sACK option with current assembler ranges");

            // RFC 2018: The first SACK block (i.e., the one immediately following the kind and
            // length fields in the option) MUST specify the contiguous block of data containing
            // the segment which triggered this ACK, unless that segment advanced the
            // Acknowledgment Number field in the header.
            reply_repr.sack_ranges[0] = None;

            let ack = reply_repr.ack_number.unwrap_or(TcpSeqNumber(0));

            if let Some(last_seg_seq) = self.local_rx_last_seq {
                reply_repr.sack_ranges[0] = self
                    .assembler
                    .iter_data()
                    .map(|(left, right)| (ack + left, ack + right))
                    .find(|&(left, right)| left <= last_seg_seq && right >= last_seg_seq)
                    .map(|(left, right)| (left.0 as u32, right.0 as u32));
            }

            if reply_repr.sack_ranges[0].is_none() {
                // The matching segment was removed from the assembler, meaning the acknowledgement
                // number has advanced, or there was no previous sACK.
                //
                // While the RFC says we SHOULD keep a list of reported sACK ranges, and iterate
                // through those, that is currently infeasible. Instead, we offer the range with
                // the lowest sequence number (if one exists) to hint at what segments would
                // most quickly advance the acknowledgement number.
                reply_repr.sack_ranges[0] = self
                    .assembler
                    .iter_data()
                    .map(|(left, right)| (ack + left, ack + right))
                    .next()
                    .map(|(left, right)| (left.0 as u32, right.0 as u32));
            }

            // MESHHARBOR PATCH: with SACK recovery or RACK on, fill the other two blocks
            // with the lowest other ranges (RFC 2018: report as many distinct
            // blocks as fit), so a sender learns several holes per ACK.
            if self.sack_recovery || self.rack_flag() {
                let mut i = 1;
                for range in self
                    .assembler
                    .iter_data()
                    .map(|(left, right)| ((ack + left).0 as u32, (ack + right).0 as u32))
                {
                    if i == reply_repr.sack_ranges.len() {
                        break;
                    }
                    if reply_repr.sack_ranges[0] != Some(range) {
                        reply_repr.sack_ranges[i] = Some(range);
                        i += 1;
                    }
                }
            }
        }

        // Since the sACK option may have changed the length of the payload, update that.
        ip_reply_repr.set_payload_len(reply_repr.buffer_len());
        (ip_reply_repr, reply_repr)
    }

    fn challenge_ack_reply(
        &mut self,
        cx: &mut Context,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        if cx.now() < self.challenge_ack_timer {
            return None;
        }

        // Rate-limit to 1 per second max.
        self.challenge_ack_timer = cx.now() + Duration::from_secs(1);

        Some(self.ack_reply(ip_repr, repr))
    }

    pub(crate) fn accepts(&self, _cx: &mut Context, ip_repr: &IpRepr, repr: &TcpRepr) -> bool {
        if self.state == State::Closed {
            return false;
        }

        // If we're still listening for SYNs and the packet has an ACK or a RST,
        // it cannot be destined to this socket, but another one may well listen
        // on the same local endpoint.
        if self.state == State::Listen
            && (repr.ack_number.is_some() || repr.control == TcpControl::Rst)
        {
            return false;
        }

        if let Some(tuple) = &self.tuple {
            // Reject packets not matching the 4-tuple
            ip_repr.dst_addr() == tuple.local.addr
                && repr.dst_port == tuple.local.port
                && ip_repr.src_addr() == tuple.remote.addr
                && repr.src_port == tuple.remote.port
        } else {
            // We're listening, reject packets not matching the listen endpoint.
            let addr_ok = match self.listen_endpoint.addr {
                Some(addr) => ip_repr.dst_addr() == addr,
                None => true,
            };
            addr_ok && repr.dst_port != 0 && repr.dst_port == self.listen_endpoint.port
        }
    }

    pub(crate) fn process(
        &mut self,
        cx: &mut Context,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        debug_assert!(self.accepts(cx, ip_repr, repr));

        // Consider how much the sequence number space differs from the transmit buffer space.
        let (sent_syn, sent_fin) = match self.state {
            // In SYN-SENT or SYN-RECEIVED, we've just sent a SYN.
            State::SynSent | State::SynReceived => (true, false),
            // In FIN-WAIT-1, LAST-ACK, or CLOSING, we've just sent a FIN.
            State::FinWait1 | State::LastAck | State::Closing => (false, true),
            // In all other states we've already got acknowledgements for
            // all of the control flags we sent.
            _ => (false, false),
        };
        let control_len = (sent_syn as usize) + (sent_fin as usize);

        // Reject unacceptable acknowledgements.
        match (self.state, repr.control, repr.ack_number) {
            // An RST received in response to initial SYN is acceptable if it acknowledges
            // the initial SYN.
            (State::SynSent, TcpControl::Rst, None) => {
                net_debug!("unacceptable RST (expecting RST|ACK) in response to initial SYN");
                return None;
            }
            (State::SynSent, TcpControl::Rst, Some(ack_number)) => {
                if ack_number != self.local_seq_no + 1 {
                    net_debug!("unacceptable RST|ACK in response to initial SYN");
                    return None;
                }
            }
            // Any other RST need only have a valid sequence number.
            (_, TcpControl::Rst, _) => (),
            // The initial SYN cannot contain an acknowledgement.
            (State::Listen, _, None) => (),
            // This case is handled in `accepts()`.
            (State::Listen, _, Some(_)) => unreachable!(),
            // SYN|ACK in the SYN-SENT state must have the exact ACK number.
            (State::SynSent, TcpControl::Syn, Some(ack_number)) => {
                if ack_number != self.local_seq_no + 1 {
                    net_debug!("unacceptable SYN|ACK in response to initial SYN");
                    return Some(Self::rst_reply(ip_repr, repr));
                }
            }
            // TCP simultaneous open.
            // This is required by RFC 9293, which states "A TCP implementation MUST support
            // simultaneous open attempts (MUST-10)."
            (State::SynSent, TcpControl::Syn, None) => (),
            // ACKs in the SYN-SENT state are invalid.
            (State::SynSent, TcpControl::None, Some(ack_number)) => {
                // If the sequence number matches, ignore it instead of RSTing.
                // I'm not sure why, I think it may be a workaround for broken TCP
                // servers, or a defense against reordering. Either way, if Linux
                // does it, we do too.
                if ack_number == self.local_seq_no + 1 {
                    net_debug!(
                        "expecting a SYN|ACK, received an ACK with the right ack_number, ignoring."
                    );
                    return None;
                }

                net_debug!(
                    "expecting a SYN|ACK, received an ACK with the wrong ack_number, sending RST."
                );
                return Some(Self::rst_reply(ip_repr, repr));
            }
            // Anything else in the SYN-SENT state is invalid.
            (State::SynSent, _, _) => {
                net_debug!("expecting a SYN|ACK");
                return None;
            }
            // Every packet after the initial SYN must be an acknowledgement.
            (_, _, None) => {
                net_debug!("expecting an ACK");
                return None;
            }
            // ACK in the SYN-RECEIVED state must have the exact ACK number, or we RST it.
            (State::SynReceived, _, Some(ack_number)) => {
                if ack_number != self.local_seq_no + 1 {
                    net_debug!("unacceptable ACK in response to SYN|ACK");
                    return Some(Self::rst_reply(ip_repr, repr));
                }
            }
            // Every acknowledgement must be for transmitted but unacknowledged data.
            (_, _, Some(ack_number)) => {
                let unacknowledged = self.tx_buffer.len() + control_len;

                // Acceptable ACK range (both inclusive)
                let mut ack_min = self.local_seq_no;
                let ack_max = self.local_seq_no + unacknowledged;

                // If we have sent a SYN, it MUST be acknowledged.
                if sent_syn {
                    ack_min += 1;
                }

                if ack_number < ack_min {
                    net_debug!(
                        "duplicate ACK ({} not in {}...{})",
                        ack_number,
                        ack_min,
                        ack_max
                    );
                    return None;
                }

                if ack_number > ack_max {
                    net_debug!(
                        "unacceptable ACK ({} not in {}...{})",
                        ack_number,
                        ack_min,
                        ack_max
                    );
                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }
            }
        }

        let window_start = self.remote_seq_no + self.rx_buffer.len();
        let window_end = if let Some(last_ack) = self.remote_last_ack {
            last_ack + ((self.remote_last_win as usize) << self.remote_win_shift)
        } else {
            window_start
        };
        let segment_start = repr.seq_number;
        let segment_end = repr.seq_number + repr.payload.len();

        let (payload, payload_offset) = match self.state {
            // In LISTEN and SYN-SENT states, we have not yet synchronized with the remote end.
            State::Listen | State::SynSent => (&[][..], 0),
            _ => {
                // https://www.rfc-editor.org/rfc/rfc9293.html#name-segment-acceptability-tests
                let segment_in_window = match (
                    segment_start == segment_end,
                    window_start == window_end,
                ) {
                    (true, _) if segment_end == window_start - 1 => {
                        net_debug!(
                            "received a keep-alive or window probe packet, will send an ACK"
                        );
                        false
                    }
                    (true, true) => {
                        if window_start == segment_start {
                            true
                        } else {
                            net_debug!(
                                "zero-length segment not inside zero-length window, will send an ACK."
                            );
                            false
                        }
                    }
                    (true, false) => {
                        if window_start <= segment_start && segment_start < window_end {
                            true
                        } else {
                            net_debug!("zero-length segment not inside window, will send an ACK.");
                            false
                        }
                    }
                    (false, true) => {
                        net_debug!(
                            "non-zero-length segment with zero receive window, will only send an ACK"
                        );
                        false
                    }
                    (false, false) => {
                        if (window_start <= segment_start && segment_start < window_end)
                            || (window_start < segment_end && segment_end <= window_end)
                        {
                            true
                        } else {
                            net_debug!(
                                "segment not in receive window ({}..{} not intersecting {}..{}), will send challenge ACK",
                                segment_start,
                                segment_end,
                                window_start,
                                window_end
                            );
                            false
                        }
                    }
                };

                if segment_in_window {
                    let overlap_start = window_start.max(segment_start);
                    let overlap_end = window_end.min(segment_end);

                    // the checks done above imply this.
                    debug_assert!(overlap_start <= overlap_end);

                    self.local_rx_last_seq = Some(repr.seq_number);

                    (
                        &repr.payload[overlap_start - segment_start..overlap_end - segment_start],
                        overlap_start - window_start,
                    )
                } else {
                    // If we're in the TIME-WAIT state, restart the TIME-WAIT timeout, since
                    // the remote end may not have realized we've closed the connection.
                    if self.state == State::TimeWait {
                        self.timer.set_for_close(cx.now());
                    }

                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }
            }
        };

        // Compute the amount of acknowledged octets, removing the SYN and FIN bits
        // from the sequence space.
        let mut ack_len = 0;
        let mut ack_of_fin = false;
        let mut ack_all = false;
        let mut rtte_sampled = false;
        if repr.control != TcpControl::Rst
            && let Some(ack_number) = repr.ack_number
        {
            // Sequence number corresponding to the first byte in `tx_buffer`.
            // This normally equals `local_seq_no`, but is 1 higher if we have sent a SYN,
            // as the SYN occupies 1 sequence number "before" the data.
            let tx_buffer_start_seq = self.local_seq_no + (sent_syn as usize);

            if ack_number >= tx_buffer_start_seq {
                ack_len = ack_number - tx_buffer_start_seq;

                // We could've sent data before the FIN, so only remove FIN from the sequence
                // space if all of that data is acknowledged.
                if sent_fin && self.tx_buffer.len() + 1 == ack_len {
                    ack_len -= 1;
                    tcp_trace!("received ACK of FIN");
                    ack_of_fin = true;
                }

                ack_all = self.remote_last_seq <= ack_number;
            }

            rtte_sampled = self.rtte.on_ack(cx.now(), ack_number);
            self.congestion_controller
                .inner_mut()
                .on_ack(cx.now(), ack_len, &self.rtte);
        }
        let _ = rtte_sampled;

        // Disregard control flags we don't care about or shouldn't act on yet.
        let mut control = repr.control;
        control = control.quash_psh();

        // If a FIN is received at the end of the current segment, but
        // we have a hole in the assembler before the current segment, disregard this FIN.
        if control == TcpControl::Fin && window_start < segment_start {
            tcp_trace!(
                "ignoring FIN because we don't have full data yet. window_start={} segment_start={}",
                window_start,
                segment_start
            );
            control = TcpControl::None;
        }

        // Validate and update the state.
        match (self.state, control) {
            // RSTs are not accepted in the LISTEN state.
            (State::Listen, TcpControl::Rst) => return None,

            // RSTs in SYN-RECEIVED flip the socket back to the LISTEN state.
            // Here we need to additionally check `listen_endpoint`, because we want to make sure
            // that SYN-RECEIVED was actually converted from the LISTEN state (another possible
            // reason is TCP simultaneous open).
            (State::SynReceived, TcpControl::Rst) if self.listen_endpoint.port != 0 => {
                tcp_trace!("received RST");
                self.tuple = None;
                self.set_state(State::Listen);
                return None;
            }

            // RSTs in any other state close the socket.
            (_, TcpControl::Rst) => {
                tcp_trace!("received RST");
                self.set_state(State::Closed);
                self.tuple = None;
                self.reset_transport_telemetry();
                return None;
            }

            // SYN packets in the LISTEN state change it to SYN-RECEIVED.
            (State::Listen, TcpControl::Syn) => {
                tcp_trace!("received SYN");
                if let Some(max_seg_size) = repr.max_seg_size {
                    if max_seg_size == 0 {
                        tcp_trace!("received SYNACK with zero MSS, ignoring");
                        return None;
                    }
                    self.congestion_controller
                        .inner_mut()
                        .set_mss(max_seg_size as usize);
                    self.remote_mss = max_seg_size as usize
                }

                self.tuple = Some(Tuple {
                    local: IpEndpoint::new(ip_repr.dst_addr(), repr.dst_port),
                    remote: IpEndpoint::new(ip_repr.src_addr(), repr.src_port),
                });
                self.local_seq_no = Self::random_seq_no(cx);
                self.remote_seq_no = repr.seq_number + 1;
                self.remote_last_seq = self.local_seq_no;
                self.congestion_controller
                    .inner_mut()
                    .set_seed(self.local_seq_no.0 as u32);
                self.remote_has_sack = repr.sack_permitted;
                self.remote_win_scale = repr.window_scale;
                // Remote doesn't support window scaling, don't do it.
                if self.remote_win_scale.is_none() {
                    self.remote_win_shift = 0;
                }
                // Remote doesn't support timestamping, don't do it.
                if repr.timestamp.is_none() {
                    self.tsval_generator = None;
                }
                self.set_state(State::SynReceived);
                self.timer.set_for_idle(cx.now(), self.keep_alive);
            }

            // ACK packets in the SYN-RECEIVED state change it to ESTABLISHED.
            (State::SynReceived, TcpControl::None) => {
                self.set_state(State::Established);
            }

            // FIN packets in the SYN-RECEIVED state change it to CLOSE-WAIT.
            // It's not obvious from RFC 793 that this is permitted, but
            // 7th and 8th steps in the "SEGMENT ARRIVES" event describe this behavior.
            (State::SynReceived, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                self.set_state(State::CloseWait);
            }

            // SYN|ACK packets in the SYN-SENT state change it to ESTABLISHED.
            // SYN packets in the SYN-SENT state change it to SYN-RECEIVED.
            (State::SynSent, TcpControl::Syn) => {
                if repr.ack_number.is_some() {
                    tcp_trace!("received SYN|ACK");
                } else {
                    tcp_trace!("received SYN");
                }
                if let Some(max_seg_size) = repr.max_seg_size {
                    if max_seg_size == 0 {
                        tcp_trace!("received SYNACK with zero MSS, ignoring");
                        return None;
                    }
                    self.remote_mss = max_seg_size as usize;
                    self.congestion_controller
                        .inner_mut()
                        .set_mss(self.remote_mss);
                }

                self.remote_seq_no = repr.seq_number + 1;
                self.remote_last_seq = self.local_seq_no + 1;
                self.remote_last_ack = Some(repr.seq_number);
                self.remote_has_sack = repr.sack_permitted;
                self.remote_win_scale = repr.window_scale;
                // Remote doesn't support window scaling, don't do it.
                if self.remote_win_scale.is_none() {
                    self.remote_win_shift = 0;
                }
                // Remote doesn't support timestamping, don't do it.
                if repr.timestamp.is_none() {
                    self.tsval_generator = None;
                }

                if repr.ack_number.is_some() {
                    self.set_state(State::Established);
                } else {
                    self.set_state(State::SynReceived);
                }
            }

            (State::Established, TcpControl::None) => {}

            // FIN packets in ESTABLISHED state indicate the remote side has closed.
            (State::Established, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                self.set_state(State::CloseWait);
            }

            // ACK packets in FIN-WAIT-1 state change it to FIN-WAIT-2, if we've already
            // sent everything in the transmit buffer. If not, they reset the retransmit timer.
            (State::FinWait1, TcpControl::None) => {
                if ack_of_fin {
                    self.set_state(State::FinWait2);
                }
            }

            // FIN packets in FIN-WAIT-1 state change it to CLOSING, or to TIME-WAIT
            // if they also acknowledge our FIN.
            (State::FinWait1, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                if ack_of_fin {
                    self.set_state(State::TimeWait);
                    self.timer.set_for_close(cx.now());
                } else {
                    self.set_state(State::Closing);
                }
            }

            (State::FinWait2, TcpControl::None) => {}

            // FIN packets in FIN-WAIT-2 state change it to TIME-WAIT.
            (State::FinWait2, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                self.set_state(State::TimeWait);
                self.timer.set_for_close(cx.now());
            }

            // ACK packets in CLOSING state change it to TIME-WAIT.
            (State::Closing, TcpControl::None) => {
                if ack_of_fin {
                    self.set_state(State::TimeWait);
                    self.timer.set_for_close(cx.now());
                }
            }

            (State::CloseWait, TcpControl::None) => {}

            // ACK packets in LAST-ACK state change it to CLOSED.
            (State::LastAck, TcpControl::None) => {
                if ack_of_fin {
                    // Clear the remote endpoint, or we'll send an RST there.
                    self.set_state(State::Closed);
                    self.tuple = None;
                    self.reset_transport_telemetry();
                } else if ack_len == 0 {
                    // Duplicate ACK; our FIN has not been acknowledged.
                    // Per RFC 9293 (3.10.7.4), send a challenge ACK.
                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }
                // Partial ACK: fall through to advance SND.UNA normally.
            }

            _ => {
                net_debug!("unexpected packet {}", repr);
                return None;
            }
        }

        // Update remote state.
        self.remote_last_ts = Some(cx.now());

        // RFC 1323: The window field (SEG.WND) in the header of every incoming segment, with the
        // exception of SYN segments, is left-shifted by Snd.Wind.Scale bits before updating SND.WND.
        let scale = match repr.control {
            TcpControl::Syn => 0,
            _ => self.remote_win_scale.unwrap_or(0),
        };
        let new_remote_win_len = (repr.window_len as usize) << (scale as usize);
        let is_window_update = new_remote_win_len != self.remote_win_len;
        self.remote_win_len = new_remote_win_len;

        self.congestion_controller
            .inner_mut()
            .set_remote_window(new_remote_win_len);

        if ack_len > 0 {
            // Dequeue acknowledged octets.
            debug_assert!(self.tx_buffer.len() >= ack_len);
            tcp_trace!(
                "tx buffer: dequeueing {} octets (now {})",
                ack_len,
                self.tx_buffer.len() - ack_len
            );
            self.tx_buffer.dequeue_allocated(ack_len);

            // There's new room available in tx_buffer, wake the waiting task if any.
            #[cfg(feature = "async")]
            self.tx_waker.wake();
        }

        if let Some(ack_number) = repr.ack_number {
            // TODO: When flow control is implemented,
            // refractor the following block within that implementation

            // Detect and react to duplicate ACKs by:
            // 1. Check if duplicate ACK and change self.local_rx_dup_acks accordingly
            // 2. If exactly 3 duplicate ACKs received, set for fast retransmit
            // 3. Update the last received ACK (self.local_rx_last_ack)
            match self.local_rx_last_ack {
                // Duplicate ACK if payload empty and ACK doesn't move send window ->
                // Increment duplicate ACK count and set for retransmit if we just received
                // the third duplicate ACK
                Some(last_rx_ack)
                    if repr.payload.is_empty()
                        && last_rx_ack == ack_number
                        && ack_number < self.remote_last_seq
                        && !is_window_update =>
                {
                    // Increment duplicate ACK count
                    self.local_rx_dup_acks = self.local_rx_dup_acks.saturating_add(1);

                    // Inform congestion controller of duplicate ACK
                    self.congestion_controller
                        .inner_mut()
                        .on_duplicate_ack(cx.now());

                    net_debug!(
                        "received duplicate ACK for seq {} (duplicate nr {}{})",
                        ack_number,
                        self.local_rx_dup_acks,
                        if self.local_rx_dup_acks == u8::MAX {
                            "+"
                        } else {
                            ""
                        }
                    );

                    // MESHHARBOR PATCH: SACK recovery and RACK enter on their own below.
                    if self.local_rx_dup_acks == 3 && !self.sack_on() && !self.rack_on() {
                        self.timer.set_for_fast_retransmit();
                        net_debug!("started fast retransmit");
                    }
                }
                // No duplicate ACK -> Reset state and update last received ACK
                _ => {
                    if self.local_rx_dup_acks > 0 {
                        self.local_rx_dup_acks = 0;
                        net_debug!("reset duplicate ACK count");
                    }
                    self.local_rx_last_ack = Some(ack_number);
                }
            };
            #[cfg(feature = "socket-tcp-delivery-rate")]
            let prior_in_flight = self.pipe();
            #[cfg(feature = "socket-tcp-delivery-rate")]
            let payload_new_una = if ack_of_fin {
                ack_number - 1
            } else {
                ack_number
            };

            // We've processed everything in the incoming segment, so advance the local
            // sequence number past it.
            self.local_seq_no = ack_number;
            // During retransmission, if an earlier segment got lost but later was
            // successfully received, self.local_seq_no can move past self.remote_last_seq.
            // Do not attempt to retransmit the latter segments; not only this is pointless
            // in theory but also impossible in practice, since they have been already
            // deallocated from the buffer.
            if self.remote_last_seq < self.local_seq_no {
                self.remote_last_seq = self.local_seq_no
            }

            #[cfg(feature = "socket-tcp-delivery-rate")]
            let mut rate_sample = {
                let now = cx.now();
                #[cfg(feature = "socket-tcp-rack")]
                let rack_active = self.rack_on();
                #[cfg(feature = "socket-tcp-rack")]
                let rack = &mut self.rack;
                self.delivery_rate.on_ack(
                    now,
                    payload_new_una,
                    &repr.sack_ranges,
                    prior_in_flight,
                    |s, e, ts, retrans| {
                        #[cfg(feature = "socket-tcp-rack")]
                        if rack_active {
                            rack.on_delivered(now, s, e, ts, retrans);
                        }
                        #[cfg(not(feature = "socket-tcp-rack"))]
                        let _ = (s, e, ts, retrans);
                    },
                )
            };

            // MESHHARBOR PATCH: RFC 8985 RACK loss detection or SACK recovery.
            #[cfg(feature = "socket-tcp-rack")]
            let handled_by_rack = if self.rack_on() {
                if let Some(point) = self.recovery_point
                    && self.local_seq_no >= point
                {
                    net_debug!("RACK loss recovery done");
                    self.recovery_point = None;
                    self.sack_clear();
                    self.rack.on_exit_recovery();
                    self.congestion_controller
                        .inner_mut()
                        .on_exit_recovery(cx.now());
                }
                let srtt_us = self.effective_srtt_us();
                let newly_lost = self.rack.detect_loss(
                    cx.now(),
                    self.local_seq_no,
                    self.remote_last_seq,
                    &mut self.delivery_rate,
                    srtt_us,
                );
                if newly_lost > 0 {
                    rate_sample.losses = newly_lost;
                    if self.recovery_point.is_none() {
                        net_debug!("entering RACK loss recovery");
                        self.recovery_point = Some(self.high_tx_seq_or_last());
                        self.rtte.on_fast_retransmit();
                        self.congestion_controller
                            .inner_mut()
                            .on_fast_retransmit(cx.now());
                    }
                }
                true
            } else {
                false
            };
            #[cfg(not(feature = "socket-tcp-rack"))]
            let handled_by_rack = false;

            if !handled_by_rack && self.sack_on() {
                let sack_losses = self.sack_on_ack(cx.now(), repr, ack_len > 0);
                #[cfg(feature = "socket-tcp-delivery-rate")]
                if sack_losses > 0 {
                    rate_sample.losses = sack_losses;
                }
                #[cfg(not(feature = "socket-tcp-delivery-rate"))]
                let _ = sack_losses;
            }

            #[cfg(feature = "socket-tcp-delivery-rate")]
            {
                let in_flight_now = self.pipe();
                let in_recovery = self.recovery_point.is_some();
                self.congestion_controller.inner_mut().on_rate_sample(
                    &rate_sample,
                    cx.now(),
                    in_flight_now,
                    in_recovery,
                    &self.rtte,
                );
                #[cfg(feature = "socket-tcp-tlp")]
                if self.tlp_enabled {
                    let fresh_rtt = rtte_sampled || rate_sample.rtt_us.is_some();
                    self.tlp
                        .on_ack(self.local_seq_no, fresh_rtt, in_recovery);
                }
            }
        }

        // update last remote tsval
        if let Some(timestamp) = repr.timestamp {
            self.last_remote_tsval = timestamp.tsval;
        }

        // update timers.
        match self.timer {
            Timer::Retransmit { .. } | Timer::FastRetransmit => {
                if ack_all {
                    // RFC 6298: (5.2) ACK of all outstanding data turn off the retransmit timer.
                    self.timer.set_for_idle(cx.now(), self.keep_alive);
                } else if ack_len > 0 {
                    // (5.3) ACK of new data in ESTABLISHED state restart the retransmit timer.
                    let rto = self.rtte.retransmission_timeout();
                    self.timer.set_for_retransmit(cx.now(), rto);
                }
            }
            Timer::Idle { .. } => {
                // any packet on idle refresh the keepalive timer.
                self.timer.set_for_idle(cx.now(), self.keep_alive);
            }
            _ => {}
        }

        // start/stop the Zero Window Probe timer.
        if self.remote_win_len == 0
            && !self.tx_buffer.is_empty()
            && (self.timer.is_idle() || ack_len > 0)
        {
            let delay = self.rtte.retransmission_timeout();
            tcp_trace!("starting zero-window-probe timer for t+{}", delay);
            self.timer.set_for_zero_window_probe(cx.now(), delay);
        }
        if self.remote_win_len != 0 && self.timer.is_zero_window_probe() {
            tcp_trace!("stopping zero-window-probe timer");
            self.timer.set_for_idle(cx.now(), self.keep_alive);
        }

        // MESHHARBOR PATCH: update TLP timer after RTO and ZWP timers are settled.
        #[cfg(feature = "socket-tcp-tlp")]
        if repr.ack_number.is_some() && self.tlp_enabled {
            self.update_tlp_timer(cx.now());
        }

        let payload_len = payload.len();
        if payload_len == 0 {
            return None;
        }

        let assembler_was_empty = self.assembler.is_empty();

        // Try adding payload octets to the assembler.
        let Ok(contig_len) = self
            .assembler
            .add_then_remove_front(payload_offset, payload_len)
        else {
            net_debug!(
                "assembler: too many holes to add {} octets at offset {}",
                payload_len,
                payload_offset
            );
            return None;
        };

        // Place payload octets into the buffer.
        tcp_trace!(
            "rx buffer: receiving {} octets at offset {}",
            payload_len,
            payload_offset
        );
        let len_written = self.rx_buffer.write_unallocated(payload_offset, payload);
        debug_assert!(len_written == payload_len);

        if contig_len != 0 {
            // Enqueue the contiguous data octets in front of the buffer.
            tcp_trace!(
                "rx buffer: enqueueing {} octets (now {})",
                contig_len,
                self.rx_buffer.len() + contig_len
            );
            self.rx_buffer.enqueue_unallocated(contig_len);

            // There's new data in rx_buffer, notify waiting task if any.
            #[cfg(feature = "async")]
            self.rx_waker.wake();
        }

        if !self.assembler.is_empty() {
            // Print the ranges recorded in the assembler.
            tcp_trace!("assembler: {}", self.assembler);
        }

        // Handle delayed acks
        if let Some(ack_delay) = self.ack_delay
            && self.ack_to_transmit()
        {
            self.ack_delay_timer = match self.ack_delay_timer {
                AckDelayTimer::Idle => {
                    tcp_trace!("starting delayed ack timer");
                    AckDelayTimer::Waiting(cx.now() + ack_delay)
                }
                AckDelayTimer::Waiting(_) if self.immediate_ack_to_transmit() => {
                    tcp_trace!("delayed ack timer already started, forcing expiry");
                    AckDelayTimer::Immediate
                }
                timer @ AckDelayTimer::Waiting(_) => {
                    tcp_trace!("waiting until delayed ack timer expires");
                    timer
                }
                AckDelayTimer::Immediate => {
                    tcp_trace!("delayed ack timer already force-expired");
                    AckDelayTimer::Immediate
                }
            };
        }

        // Per RFC 5681, we should send an immediate ACK when either:
        //  1) an out-of-order segment is received, or
        //  2) a segment arrives that fills in all or part of a gap in sequence space.
        if !self.assembler.is_empty() || !assembler_was_empty {
            // Note that we change the transmitter state here.
            // This is fine because smoltcp assumes that it can always transmit zero or one
            // packets for every packet it receives.
            tcp_trace!("ACKing incoming segment");
            Some(self.ack_reply(ip_repr, repr))
        } else {
            None
        }
    }

    fn timed_out(&self, timestamp: Instant) -> bool {
        match (self.remote_last_ts, self.timeout) {
            (Some(remote_last_ts), Some(timeout)) => timestamp >= remote_last_ts + timeout,
            (_, _) => false,
        }
    }

    fn effective_mss(&self, cx: &Context) -> usize {
        let ip_header_len = match self.tuple.unwrap().local.addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) => crate::wire::IPV4_HEADER_LEN,
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => crate::wire::IPV6_HEADER_LEN,
        };
        let local_mss = cx.ip_mtu() - ip_header_len - TCP_HEADER_LEN;
        local_mss.min(self.remote_mss)
    }

    /// Next new-data segment length eligible to transmit (passing rwnd, cwnd, Nagle, and SWS),
    /// ignoring pacing credit. Returns `None` if blocked or nothing unsent.
    fn next_new_data_len_unpaced(&self, effective_mss: usize) -> Option<usize> {
        if !matches!(
            self.state,
            State::Established
                | State::FinWait1
                | State::Closing
                | State::CloseWait
                | State::LastAck
        ) {
            return None;
        }

        let data_in_flight = self.remote_last_seq != self.local_seq_no;

        // max sequence number we can send. MESHHARBOR PATCH: the congestion
        // window bounds the bytes IN FLIGHT, like the remote window, rather
        // than clipping only the space the remote window leaves (upstream
        // `max_send.min(window())` let a sender fill the whole remote window
        // whatever cwnd said, so no controller ever paced anything). Under
        // SACK/RACK recovery the bytes in flight are `pipe`, hence `cwnd_reach`.
        let max_send_seq = self.local_seq_no
            + self
                .remote_win_len
                .min(self.cwnd_reach())
                .min(self.tx_buffer.len());

        // Max amount of octets we can send.
        let max_send = if max_send_seq >= self.remote_last_seq {
            max_send_seq - self.remote_last_seq
        } else {
            0
        };
        if max_send == 0 {
            return None;
        }

        let can_send_full = max_send >= effective_mss;
        let want_fin = matches!(self.state, State::FinWait1 | State::Closing | State::LastAck);

        // Nagle's algorithm.
        if self.nagle && data_in_flight && !can_send_full && !want_fin {
            return None;
        }

        // MESHHARBOR PATCH: sender-side silly-window avoidance against the
        // congestion window (RFC 9293 §3.8.6.2.1).
        if data_in_flight && !can_send_full {
            let unsent = self
                .tx_buffer
                .len()
                .saturating_sub(self.remote_last_seq - self.local_seq_no);
            if unsent > max_send {
                return None;
            }
        }

        Some(max_send.min(effective_mss))
    }

    /// Length of the next segment (either a pending recovery/RACK hole OR new unsent data)
    /// that is eligible to transmit except possibly for pacing credit.
    fn next_paced_segment_len(&self, cx: &Context) -> Option<usize> {
        let effective_mss = self.effective_mss(cx);
        if let Some((_, len)) = self.recovery_hole_unpaced(effective_mss) {
            return Some(len);
        }
        self.next_new_data_len_unpaced(effective_mss)
    }

    fn seq_to_transmit(&self, cx: &mut Context) -> bool {
        let effective_mss = self.effective_mss(cx);

        // Have we sent data that hasn't been ACKed yet?
        let data_in_flight = self.remote_last_seq != self.local_seq_no;

        // If we want to send a SYN and we haven't done so, do it!
        if matches!(self.state, State::SynSent | State::SynReceived) && !data_in_flight {
            return true;
        }

        // MESHHARBOR PATCH: in SACK/RACK recovery a hole the window admits goes first.
        if let Some((_, hole_len)) = self.recovery_hole_unpaced(effective_mss) {
            return self.pace_wait(cx.now(), hole_len).is_none();
        }

        // New data segment admitted by rwnd/cwnd/Nagle/SWS AND pacer credit.
        let can_send = self
            .next_new_data_len_unpaced(effective_mss)
            .is_some_and(|seg_len| self.pace_wait(cx.now(), seg_len).is_none());

        // Do we have to send a FIN?
        let want_fin = matches!(self.state, State::FinWait1 | State::Closing | State::LastAck);

        // Can we actually send the FIN? We can send it if:
        // 1. We have unsent data that fits in the remote window.
        // 2. We have no unsent data.
        // This condition matches only if #2, because #1 is already covered by can_send and we're ORing them.
        let can_fin = want_fin && self.remote_last_seq == self.local_seq_no + self.tx_buffer.len();

        can_send || can_fin
    }

    fn delayed_ack_expired(&self, timestamp: Instant) -> bool {
        match self.ack_delay_timer {
            AckDelayTimer::Idle => true,
            AckDelayTimer::Waiting(t) => t <= timestamp,
            AckDelayTimer::Immediate => true,
        }
    }

    fn ack_to_transmit(&self) -> bool {
        if let Some(remote_last_ack) = self.remote_last_ack {
            remote_last_ack < self.remote_seq_no + self.rx_buffer.len()
        } else {
            false
        }
    }

    /// Return whether to send ACK immediately due to the amount of unacknowledged data.
    ///
    /// RFC 9293 states "An ACK SHOULD be generated for at least every second full-sized segment or
    /// 2*RMSS bytes of new data (where RMSS is the MSS specified by the TCP endpoint receiving the
    /// segments to be acknowledged, or the default value if not specified) (SHLD-19)."
    ///
    /// Note that the RFC above only says "at least 2*RMSS bytes", which is not a hard requirement.
    /// In practice, we follow the Linux kernel's empirical value of sending an ACK for every RMSS
    /// byte of new data. For details, see
    /// <https://elixir.bootlin.com/linux/v6.11.4/source/net/ipv4/tcp_input.c#L5747>.
    fn immediate_ack_to_transmit(&self) -> bool {
        if let Some(remote_last_ack) = self.remote_last_ack {
            remote_last_ack + self.remote_mss < self.remote_seq_no + self.rx_buffer.len()
        } else {
            false
        }
    }

    /// Return whether we should send ACK immediately due to significant window updates.
    ///
    /// ACKs with significant window updates should be sent immediately to let the sender know that
    /// more data can be sent. According to the Linux kernel implementation, "significant" means
    /// doubling the receive window. The Linux kernel implementation can be found at
    /// <https://elixir.bootlin.com/linux/v6.9.9/source/net/ipv4/tcp.c#L1472>.
    fn window_to_update(&self) -> bool {
        match self.state {
            State::SynSent
            | State::SynReceived
            | State::Established
            | State::FinWait1
            | State::FinWait2 => {
                let new_win = self.scaled_window();
                if let Some(last_win) = self.last_scaled_window() {
                    new_win > 0 && new_win / 2 >= last_win
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    pub(crate) fn dispatch<F, E>(&mut self, cx: &mut Context, emit: F) -> Result<(), E>
    where
        F: FnOnce(&mut Context, (IpRepr, TcpRepr)) -> Result<(), E>,
    {
        if self.tuple.is_none() {
            return Ok(());
        }

        // NOTE(unwrap): we check tuple is not None above.
        let tuple = self.tuple.unwrap();

        // Check if the interface still has our source IP address.
        // If not (e.g. the interface's IP changed), reset the socket.
        // We use reset() instead of set_state(Closed) to avoid sending
        // an RST packet with the now-invalid source IP.
        if !cx.has_ip_addr(tuple.local.addr) {
            net_debug!("source IP address no longer available, closing socket");
            self.reset();
            return Ok(());
        }

        if self.remote_last_ts.is_none() {
            // We get here in exactly two cases:
            //  1) This socket just transitioned into SYN-SENT.
            //  2) This socket had an empty transmit buffer and some data was added there.
            // Both are similar in that the socket has been quiet for an indefinite
            // period of time, it isn't anymore, and the local endpoint is talking.
            // So, we start counting the timeout not from the last received packet
            // but from the first transmitted one.
            self.remote_last_ts = Some(cx.now());
        }

        let in_flight_pre = self.pipe();
        self.congestion_controller
            .inner_mut()
            .pre_transmit_with_flight(cx.now(), in_flight_pre);

        // MESHHARBOR PATCH: idle restart handling when resuming data transmission with
        // nothing in flight — notify controller (clears expired ProbeRTT/min_rtt) and
        // clamp stale pacing burst credit so a long idle never unleashes a giant burst.
        if self.remote_last_seq == self.local_seq_no
            && !self.tx_buffer.is_empty()
            && matches!(
                self.state,
                State::Established
                    | State::FinWait1
                    | State::Closing
                    | State::CloseWait
                    | State::LastAck
            )
            && self.pace_at.is_some_and(|at| cx.now() > at)
        {
            self.congestion_controller
                .inner_mut()
                .on_idle_restart(cx.now());
            if let Some(rate) = self.pacing_rate() {
                let restart_cap = (2 * self.remote_mss).max(1);
                if self.pace_credit_at(cx.now(), rate) > restart_cap {
                    self.pace_credit = restart_cap;
                    self.pace_at = Some(cx.now());
                }
            }
        }

        // MESHHARBOR PATCH: RFC 8985 RACK reorder timer expiry marks earlier unsacked
        // transmissions lost WITHOUT rewinding SND.NXT or triggering RTO backoff,
        // and delivers a loss-only RateSample so BBR enters packet conservation and
        // accounts for additional timer-detected losses during recovery.
        #[cfg(feature = "socket-tcp-rack")]
        if self.rack_should_fire(cx.now()) {
            let prior_in_flight = self.pipe();
            let srtt_us = self.effective_srtt_us();
            let newly_lost = self.rack.detect_loss(
                cx.now(),
                self.local_seq_no,
                self.remote_last_seq,
                &mut self.delivery_rate,
                srtt_us,
            );
            if newly_lost > 0 {
                if self.recovery_point.is_none() {
                    net_debug!("entering RACK loss recovery (reorder timer)");
                    self.recovery_point = Some(self.high_tx_seq_or_last());
                    self.rtte.on_fast_retransmit();
                    self.congestion_controller
                        .inner_mut()
                        .on_fast_retransmit(cx.now());
                }
                let loss_sample = delivery_rate::RateSample {
                    losses: newly_lost,
                    prior_in_flight,
                    round_count: self.delivery_rate.round_count,
                    delivered_bytes: self.delivery_rate.delivered_bytes,
                    ..delivery_rate::RateSample::default()
                };
                let in_flight_now = self.pipe();
                let in_recovery = self.recovery_point.is_some();
                self.congestion_controller.inner_mut().on_rate_sample(
                    &loss_sample,
                    cx.now(),
                    in_flight_now,
                    in_recovery,
                    &self.rtte,
                );
            }
            #[cfg(feature = "socket-tcp-tlp")]
            self.update_tlp_timer(cx.now());
        }

        let tlp_due = self.tlp_should_fire(cx.now()) && !self.seq_to_transmit(cx);

        // Check if any state needs to be changed because of a timer.
        if self.timed_out(cx.now()) {
            // If a timeout expires, we should abort the connection.
            net_debug!("timeout exceeded");
            self.set_state(State::Closed);
        } else if tlp_due {
            // Handled below as a Tail Loss Probe (RFC 8985 §7.4):
            // NEVER enters the RTO timeout branch (never rewinds remote_last_seq,
            // never clears SACK scoreboard, never collapses cwnd, never backs off RTO).
        } else if !self.seq_to_transmit(cx) && self.timer.should_retransmit(cx.now()) {
            // If a retransmit timer expired, we should resend data starting at the last ACK.
            net_debug!("retransmitting");
            // MESHHARBOR PATCH: only an expired timer backs the RTO off, not
            // three duplicate ACKs (see `RttEstimator::on_fast_retransmit`).
            let timed_out = matches!(self.timer, Timer::Retransmit { .. });

            // MESHHARBOR PATCH: a thin stream (see `set_linear_timeouts`),
            // judged on what was in flight when the timer expired.
            let thin = self.remote_last_seq - self.local_seq_no < 4 * self.remote_mss;

            // Rewind "last sequence number sent", as if we never
            // had sent them. This will cause all data in the queue
            // to be sent again.
            self.remote_last_seq = self.local_seq_no;
            // MESHHARBOR PATCH: a timeout ends SACK recovery and forgets the
            // scoreboard; the receiver may have reneged (RFC 2018 §8).
            self.sack_clear();
            #[cfg(feature = "socket-tcp-delivery-rate")]
            self.delivery_rate.on_rto_timeout();
            #[cfg(feature = "socket-tcp-rack")]
            self.rack.on_rto();
            #[cfg(feature = "socket-tcp-tlp")]
            self.tlp.on_rto();

            // Clear the `should_retransmit` state. If we can't retransmit right
            // now for whatever reason (like zero window), this avoids an
            // infinite polling loop where `poll_at` returns `Now` but `dispatch`
            // can't actually do anything.
            self.timer.set_for_idle(cx.now(), self.keep_alive);

            // Inform RTTE, so that it can avoid bogus measurements.
            if timed_out {
                self.rtte.on_retransmit(thin);
            } else {
                self.rtte.on_fast_retransmit();
            }

            // If the peer advertised a zero window, arm ZWP so we don't stall after RTO.
            if self.remote_win_len == 0 && !self.tx_buffer.is_empty() {
                let rto = self.rtte.retransmission_timeout();
                self.timer.set_for_zero_window_probe(cx.now(), rto);
            }

            // Inform the congestion controller that we're retransmitting.
            self.congestion_controller
                .inner_mut()
                .on_retransmit(cx.now());
        }

        #[cfg(feature = "socket-tcp-pause-synack")]
        if matches!(self.state, State::SynReceived) && self.synack_paused {
            return Ok(());
        }

        // Decide whether we're sending a packet.
        if self.seq_to_transmit(cx) {
            // If we have data to transmit and it fits into partner's window, do it.
            tcp_trace!("outgoing segment will send data or flags");
        } else if tlp_due {
            tcp_trace!("outgoing segment is tail loss probe");
        } else if self.ack_to_transmit() && self.delayed_ack_expired(cx.now()) {
            // If we have data to acknowledge, do it.
            tcp_trace!("outgoing segment will acknowledge");
        } else if self.window_to_update() {
            // If we have window length increase to advertise, do it.
            tcp_trace!("outgoing segment will update window");
        } else if self.state == State::Closed {
            // If we need to abort the connection, do it.
            tcp_trace!("outgoing segment will abort connection");
        } else if self.timer.should_keep_alive(cx.now()) {
            // If we need to transmit a keep-alive packet, do it.
            tcp_trace!("keep-alive timer expired");
        } else if self.timer.should_zero_window_probe(cx.now()) {
            tcp_trace!("sending zero-window probe");
        } else if self.timer.should_close(cx.now()) {
            // If we have spent enough time in the TIME-WAIT state, close the socket.
            tcp_trace!("TIME-WAIT timer expired");
            self.reset();
            return Ok(());
        } else {
            return Ok(());
        }

        // Construct the lowered IP representation.
        // We might need this to calculate the MSS, so do it early.
        let mut ip_repr = IpRepr::new(
            tuple.local.addr,
            tuple.remote.addr,
            IpProtocol::Tcp,
            0,
            self.hop_limit.unwrap_or(64),
        );

        // Construct the basic TCP representation, an empty ACK packet.
        // We'll adjust this to be more specific as needed.
        let mut repr = TcpRepr {
            src_port: tuple.local.port,
            dst_port: tuple.remote.port,
            control: TcpControl::None,
            seq_number: self.remote_last_seq,
            ack_number: Some(self.remote_seq_no + self.rx_buffer.len()),
            window_len: self.scaled_window(),
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: TcpTimestampRepr::generate_reply_with_tsval(
                self.tsval_generator,
                self.last_remote_tsval,
            ),
            payload: &[],
        };

        let mut is_zero_window_probe = false;
        let effective_mss = self
            .remote_mss
            .min(cx.ip_mtu() - ip_repr.header_len() - TCP_HEADER_LEN);

        // MESHHARBOR PATCH: SACK/RACK recovery resends a hole before any new data.
        let hole_unpaced = self.recovery_hole_unpaced(effective_mss);
        let hole = self.recovery_hole(cx.now(), effective_mss);
        let mut is_hole = false;
        #[allow(unused_mut)]
        let mut is_tlp_new = false;
        #[allow(unused_mut)]
        let mut is_tlp_retrans = false;

        match self.state {
            // We transmit an RST in the CLOSED state. If we ended up in the CLOSED state
            // with a specified endpoint, it means that the socket was aborted.
            State::Closed => {
                repr.control = TcpControl::Rst;
            }

            // We never transmit anything in the LISTEN state.
            State::Listen => return Ok(()),

            // We transmit a SYN in the SYN-SENT state.
            // We transmit a SYN|ACK in the SYN-RECEIVED state.
            State::SynSent | State::SynReceived => {
                repr.control = TcpControl::Syn;
                repr.seq_number = self.local_seq_no;
                // window len must NOT be scaled in SYNs.
                repr.window_len = u16::try_from(self.rx_buffer.window()).unwrap_or(u16::MAX);
                if self.state == State::SynSent {
                    repr.ack_number = None;
                    repr.window_scale = Some(self.remote_win_shift);
                    repr.sack_permitted = true;
                } else {
                    repr.sack_permitted = self.remote_has_sack;
                    repr.window_scale = self.remote_win_scale.map(|_| self.remote_win_shift);
                }
            }

            // MESHHARBOR PATCH: a hole lies below data already sent, so it never
            // carries PSH or FIN.
            State::Established
            | State::FinWait1
            | State::Closing
            | State::CloseWait
            | State::LastAck
                if hole.is_some() =>
            {
                // NOTE(unwrap): the guard checked it.
                let (seq, len) = hole.unwrap();
                repr.seq_number = seq;
                repr.payload = self.tx_buffer.get_allocated(seq - self.local_seq_no, len);
                is_hole = true;
            }

            // MESHHARBOR PATCH: RFC 8985 §7.4 Tail Loss Probe (TLP).
            // Send 1 new segment if unsent data & rwnd permit, else retransmit the
            // highest outstanding segment WITHOUT rewinding SND.NXT or entering RTO.
            #[cfg(feature = "socket-tcp-tlp")]
            State::Established
            | State::FinWait1
            | State::Closing
            | State::CloseWait
            | State::LastAck
                if tlp_due =>
            {
                let win_right_edge = self.local_seq_no + self.remote_win_len;
                let win_limit = if win_right_edge >= self.remote_last_seq {
                    win_right_edge - self.remote_last_seq
                } else {
                    0
                };
                let offset = self.remote_last_seq - self.local_seq_no;
                let unsent = self.tx_buffer.len().saturating_sub(offset);

                if win_limit > 0 && unsent > 0 {
                    let size = win_limit.min(unsent).min(effective_mss);
                    repr.seq_number = self.remote_last_seq;
                    repr.payload = self.tx_buffer.get_allocated(offset, size);
                    if offset + repr.payload.len() == self.tx_buffer.len()
                        && matches!(self.state, State::Established | State::CloseWait)
                        && !repr.payload.is_empty()
                    {
                        repr.control = TcpControl::Psh;
                    }
                    is_tlp_new = true;
                } else if self.remote_win_len > 0
                    && let Some((seq, len)) = self.delivery_rate.highest_unsacked_segment(
                        self.local_seq_no,
                        win_right_edge.min(self.remote_last_seq),
                        effective_mss,
                    )
                {
                    repr.seq_number = seq;
                    repr.payload = self.tx_buffer.get_allocated(seq - self.local_seq_no, len);
                    is_tlp_retrans = true;
                }

                if repr.payload.is_empty() {
                    // Nothing eligible within the advertised receive window; disarm TLP
                    // to prevent any poll spin and fall back to ZWP if rwnd == 0.
                    self.tlp.disarm();
                    if self.remote_win_len == 0
                        && !self.tx_buffer.is_empty()
                        && !self.timer.is_zero_window_probe()
                    {
                        let delay = self.rtte.retransmission_timeout();
                        self.timer.set_for_zero_window_probe(cx.now(), delay);
                    }
                    return Ok(());
                }
            }

            // We transmit data in all states where we may have data in the buffer,
            // or the transmit half of the connection is still open.
            State::Established
            | State::FinWait1
            | State::Closing
            | State::CloseWait
            | State::LastAck => {
                // Extract as much data as the remote side can receive in this packet
                // from the transmit buffer.

                // Right edge of window, ie the max sequence number we're allowed to send.
                let win_right_edge = self.local_seq_no + self.remote_win_len;

                // Max amount of octets we're allowed to send according to the remote window.
                let mut win_limit = if win_right_edge >= self.remote_last_seq {
                    win_right_edge - self.remote_last_seq
                } else {
                    // This can happen if we've sent some data and later the remote side
                    // has shrunk its window so that data is no longer inside the window.
                    // This should be very rare and is strongly discouraged by the RFCs,
                    // but it does happen in practice.
                    // http://www.tcpipguide.com/free/t_TCPWindowManagementIssues.htm
                    0
                };

                // To send a zero-window-probe, force the window limit to at least 1 byte.
                if win_limit == 0 && self.timer.should_zero_window_probe(cx.now()) {
                    win_limit = 1;
                    is_zero_window_probe = true;
                }

                // MESHHARBOR PATCH: and no segment may take the bytes in flight
                // past the congestion window (see `seq_to_transmit`). A
                // zero-window probe is exempt: it is one byte, and the remote
                // window, not cwnd, is what it tests.
                if !is_zero_window_probe {
                    if hole_unpaced.is_some() {
                        // A recovery hole is waiting for pacing credit; don't let new data jump ahead.
                        win_limit = 0;
                    } else {
                        let in_flight = self.remote_last_seq - self.local_seq_no;
                        let cwnd = self.congestion_controller.inner().window();
                        win_limit = win_limit.min(cwnd.saturating_sub(self.pipe()));
                        // MESHHARBOR PATCH: and the pacer's credit. Short of the next
                        // segment it lets no data out, so an ACK sent meanwhile
                        // carries no tinygram. A go-back-N resend is paced too.
                        let unsent = self.tx_buffer.len().saturating_sub(in_flight);
                        if self
                            .pace_wait(cx.now(), win_limit.min(effective_mss).min(unsent))
                            .is_some()
                        {
                            win_limit = 0;
                        }
                        // MESHHARBOR PATCH: and no sliver (see `seq_to_transmit`).
                        if in_flight > 0 && win_limit < effective_mss && unsent > win_limit {
                            win_limit = 0;
                        }
                    }
                }

                // Maximum size we're allowed to send. This can be limited by 3 factors:
                // 1. remote window
                // 2. MSS the remote is willing to accept, probably determined by their MTU
                // 3. MSS we can send, determined by our MTU.
                let size = win_limit.min(effective_mss);

                let offset = self.remote_last_seq - self.local_seq_no;
                repr.payload = self.tx_buffer.get_allocated(offset, size);

                // If we've sent everything we had in the buffer, follow it with the PSH or FIN
                // flags, depending on whether the transmit half of the connection is open.
                if offset + repr.payload.len() == self.tx_buffer.len() {
                    match self.state {
                        State::FinWait1 | State::LastAck | State::Closing => {
                            repr.control = TcpControl::Fin
                        }
                        State::Established | State::CloseWait if !repr.payload.is_empty() => {
                            repr.control = TcpControl::Psh
                        }
                        _ => (),
                    }
                }
            }

            // In FIN-WAIT-2 and TIME-WAIT states we may only transmit ACKs for incoming data or FIN
            State::FinWait2 | State::TimeWait => {}
        }

        // There might be more than one reason to send a packet. E.g. the keep-alive timer
        // has expired, and we also have data in transmit buffer. Since any packet that occupies
        // sequence space will elicit an ACK, we only need to send an explicit packet if we
        // couldn't fill the sequence space with anything.
        let is_keep_alive;
        if self.timer.should_keep_alive(cx.now()) && repr.is_empty() {
            repr.seq_number = repr.seq_number - 1;
            repr.payload = b"\x00"; // RFC 1122 says we should do this
            is_keep_alive = true;
        } else {
            is_keep_alive = false;
        }

        // Trace a summary of what will be sent.
        if is_keep_alive {
            tcp_trace!("sending a keep-alive");
        } else if !repr.payload.is_empty() {
            tcp_trace!(
                "tx buffer: sending {} octets at offset {}",
                repr.payload.len(),
                self.remote_last_seq - self.local_seq_no
            );
        }
        if repr.control != TcpControl::None || repr.payload.is_empty() {
            let flags = match (repr.control, repr.ack_number) {
                (TcpControl::Syn, None) => "SYN",
                (TcpControl::Syn, Some(_)) => "SYN|ACK",
                (TcpControl::Fin, Some(_)) => "FIN|ACK",
                (TcpControl::Rst, Some(_)) => "RST|ACK",
                (TcpControl::Psh, Some(_)) => "PSH|ACK",
                (TcpControl::None, Some(_)) => "ACK",
                _ => "<unreachable>",
            };
            tcp_trace!("sending {}", flags);
        }

        if repr.control == TcpControl::Syn {
            // Fill the MSS option. See RFC 6691 for an explanation of this calculation.
            let max_segment_size = cx.ip_mtu() - ip_repr.header_len() - TCP_HEADER_LEN;
            repr.max_seg_size = Some(max_segment_size as u16);
        }

        // Actually send the packet. If this succeeds, it means the packet is in
        // the device buffer, and its transmission is imminent. If not, we might have
        // a number of problems, e.g. we need neighbor discovery.
        //
        // Bailing out if the packet isn't placed in the device buffer allows us
        // to not waste time waiting for the retransmit timer on packets that we know
        // for sure will not be successfully transmitted.
        ip_repr.set_payload_len(repr.buffer_len());
        emit(cx, (ip_repr, repr))?;

        // We've sent something, whether useful data or a keep-alive packet, so rewind
        // the keep-alive timer.
        self.timer.rewind_keep_alive(cx.now(), self.keep_alive);

        // Reset delayed-ack timer
        match self.ack_delay_timer {
            AckDelayTimer::Idle => {}
            AckDelayTimer::Waiting(_) => {
                tcp_trace!("stop delayed ack timer")
            }
            AckDelayTimer::Immediate => {
                tcp_trace!("stop delayed ack timer (was force-expired)")
            }
        }
        self.ack_delay_timer = AckDelayTimer::Idle;

        // Leave the rest of the state intact if sending a zero-window probe.
        if is_zero_window_probe {
            self.timer.rewind_zero_window_probe(cx.now());
            return Ok(());
        }

        // Leave the rest of the state intact if sending a keep-alive packet, since those
        // carry a fake segment.
        if is_keep_alive {
            return Ok(());
        }

        // Capture flight BEFORE advancing `remote_last_seq` so `pipe_after` never
        // double-counts `repr.payload.len()` when RACK is disabled or SACK unavailable.
        #[cfg(feature = "socket-tcp-delivery-rate")]
        let prior_pipe = self.pipe();

        // We've sent a packet successfully, so we can update the internal state now.
        // MESHHARBOR PATCH: a resent hole or TLP retransmission never rewinds SND.NXT.
        if is_hole {
            if !self.rack_on() {
                self.rexmit_next = repr.seq_number + repr.segment_len();
                self.rexmit_mark = Some(self.remote_last_seq);
            }
            let hole_end = repr.seq_number + repr.segment_len();
            if hole_end > self.remote_last_seq {
                self.remote_last_seq = hole_end;
            }
        } else if !is_tlp_retrans {
            self.remote_last_seq = repr.seq_number + repr.segment_len();
        }
        self.remote_last_ack = repr.ack_number;
        self.remote_last_win = repr.window_len;

        // MESHHARBOR PATCH: commit delivery-rate TX record ONLY AFTER emit succeeds (Invariant 10),
        // and ONLY for actual TCP payload bytes (Invariant 3: SYN/FIN/pure ACKs excluded).
        #[cfg(feature = "socket-tcp-delivery-rate")]
        if !repr.payload.is_empty() {
            let is_retrans = is_hole || is_tlp_retrans;
            if !is_retrans {
                // App-limited detection: ONLY when TX buffer is drained (and not full of in-flight
                // data) despite remaining cwnd, rwnd, and non-recovery capacity.
                let in_flight_after = self.remote_last_seq - self.local_seq_no;
                let remaining_unsent = self.tx_buffer.len().saturating_sub(in_flight_after);
                let tx_has_room = self.tx_buffer.window() >= effective_mss;
                let pipe_after = prior_pipe.saturating_add(repr.payload.len());
                let cwnd = self.congestion_controller.inner().window();
                let win_right = self.local_seq_no + self.remote_win_len;
                let rwnd_avail = win_right > self.remote_last_seq
                    && (win_right - self.remote_last_seq) >= effective_mss;
                let no_recovery = self.recovery_point.is_none() && hole_unpaced.is_none();
                if remaining_unsent < effective_mss
                    && tx_has_room
                    && pipe_after.saturating_add(effective_mss) <= cwnd
                    && rwnd_avail
                    && no_recovery
                {
                    self.delivery_rate.mark_app_limited(pipe_after);
                }
            }
            self.delivery_rate
                .on_transmit(cx.now(), repr.seq_number, repr.payload.len(), is_retrans);
        }

        // MESHHARBOR PATCH: the segment spent the pacer's credit (retransmissions & TLP included).
        if !repr.payload.is_empty()
            && let Some(rate) = self.pacing_rate()
        {
            self.pace_credit = self
                .pace_credit_at(cx.now(), rate)
                .saturating_sub(repr.payload.len());
            self.pace_at = Some(cx.now());
        }

        if repr.segment_len() > 0 {
            if is_tlp_retrans {
                // Karn's algorithm: clear any pending ambiguous RTT timestamp so a TLP
                // retransmission ACK never adds PTO into SRTT or falsely satisfies TLP's
                // fresh-RTT gate.
                self.rtte.on_fast_retransmit();
            } else {
                self.rtte
                    .on_send(cx.now(), repr.seq_number + repr.segment_len());
            }
            self.congestion_controller
                .inner_mut()
                .post_transmit(cx.now(), repr.segment_len());
        }

        if is_tlp_new || is_tlp_retrans {
            // RFC 8985 §7.4: after emitting a TLP probe, record outstanding probe and
            // re-arm RTO so a dropped probe still falls back cleanly to RTO.
            #[cfg(feature = "socket-tcp-tlp")]
            self.tlp.on_probe_sent(self.high_tx_seq_or_last());
            let rto = self.rtte.retransmission_timeout();
            self.timer.set_for_retransmit(cx.now(), rto);
        } else {
            if repr.segment_len() > 0 && !self.timer.is_retransmit() {
                // RFC 6298 (5.1) Every time a packet containing data is sent (including a
                // retransmission), if the timer is not running, start it running
                // so that it will expire after RTO seconds.
                let rto = self.rtte.retransmission_timeout();
                self.timer.set_for_retransmit(cx.now(), rto);
            }
            #[cfg(feature = "socket-tcp-tlp")]
            if !repr.payload.is_empty() && self.tlp_enabled {
                self.update_tlp_timer(cx.now());
            }
        }

        if self.state == State::Closed {
            // When aborting a connection, forget about it after sending a single RST packet.
            self.tuple = None;
            self.reset_transport_telemetry();
            #[cfg(feature = "async")]
            {
                // Wake tx now so that async users can wait for the RST to be sent
                self.tx_waker.wake();
            }
        }

        Ok(())
    }

    #[allow(clippy::if_same_then_else)]
    pub(crate) fn poll_at(&self, cx: &mut Context) -> PollAt {
        // The logic here mirrors the beginning of dispatch() closely.
        let cc_poll_at = self
            .congestion_controller
            .inner()
            .poll_at(cx.now(), self.pipe());

        if self.tuple.is_none() {
            // No one to talk to, nothing to transmit.
            PollAt::Ingress
        } else if self.remote_last_ts.is_none() {
            // Socket stopped being quiet recently, we need to acquire a timestamp.
            PollAt::Now
        } else if self.state == State::Closed {
            // Socket was aborted, we have an RST packet to transmit.
            PollAt::Now
        } else if cc_poll_at == PollAt::Now {
            // Congestion controller needs immediate timer action (e.g. BBR ProbeRTT exit).
            PollAt::Now
        } else if self.rack_should_fire(cx.now()) {
            // RACK reorder timer expired; mark lost segments immediately.
            PollAt::Now
        } else if self.tlp_should_fire(cx.now()) {
            // TLP probe deadline expired; emit probe immediately.
            PollAt::Now
        } else if self.seq_to_transmit(cx) {
            // We have a data or flag packet to transmit.
            PollAt::Now
        } else if self.window_to_update() {
            // The receive window has been raised significantly.
            PollAt::Now
        } else {
            let want_ack = self.ack_to_transmit();

            let delayed_ack_poll_at = match (want_ack, self.ack_delay_timer) {
                (false, _) => PollAt::Ingress,
                (true, AckDelayTimer::Idle) => PollAt::Now,
                (true, AckDelayTimer::Waiting(t)) => PollAt::Time(t),
                (true, AckDelayTimer::Immediate) => PollAt::Now,
            };

            let timeout_poll_at = match (self.remote_last_ts, self.timeout) {
                // If we're transmitting or retransmitting data, we need to poll at the moment
                // when the timeout would expire.
                (Some(remote_last_ts), Some(timeout)) => PollAt::Time(remote_last_ts + timeout),
                // Otherwise we have no timeout.
                (_, _) => PollAt::Ingress,
            };

            // MESHHARBOR PATCH: unified pacing deadline for BOTH new unsent data AND
            // pending recovery/RACK retransmissions. Never schedules when blocked by
            // rwnd/zero-window/cwnd/Nagle/SWS.
            let pace_poll_at = if self.pacing_rate().is_some() {
                match self.next_paced_segment_len(cx) {
                    Some(seg_len) => match self.pace_wait(cx.now(), seg_len) {
                        Some(at) => PollAt::Time(at),
                        None => PollAt::Ingress,
                    },
                    None => PollAt::Ingress,
                }
            } else {
                PollAt::Ingress
            };

            let rack_poll_at = {
                #[cfg(feature = "socket-tcp-rack")]
                {
                    if self.rack_on() {
                        match self.rack.reorder_deadline {
                            Some(dl) if dl > cx.now() => PollAt::Time(dl),
                            _ => PollAt::Ingress,
                        }
                    } else {
                        PollAt::Ingress
                    }
                }
                #[cfg(not(feature = "socket-tcp-rack"))]
                {
                    PollAt::Ingress
                }
            };

            let tlp_poll_at = {
                #[cfg(feature = "socket-tcp-tlp")]
                {
                    if self.tlp_enabled && self.remote_win_len > 0 {
                        match self.tlp.deadline {
                            Some(dl) if dl > cx.now() => PollAt::Time(dl),
                            _ => PollAt::Ingress,
                        }
                    } else {
                        PollAt::Ingress
                    }
                }
                #[cfg(not(feature = "socket-tcp-tlp"))]
                {
                    PollAt::Ingress
                }
            };

            // We wait for the earliest of our timers to fire.
            *[
                self.timer.poll_at(),
                timeout_poll_at,
                delayed_ack_poll_at,
                pace_poll_at,
                rack_poll_at,
                tlp_poll_at,
                cc_poll_at,
            ]
            .iter()
            .min()
            .unwrap_or(&PollAt::Ingress)
        }
    }
}

impl<'a> fmt::Write for Socket<'a> {
    fn write_str(&mut self, slice: &str) -> fmt::Result {
        let slice = slice.as_bytes();
        if self.send_slice(slice) == Ok(slice.len()) {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

// TODO: TCP should work for all features. For now, we only test with the IP feature. We could do
// it for other features as well with rstest, however, this means we have to modify a lot of the
// tests in here, which I didn't had the time for at the moment.
#[cfg(all(test, feature = "medium-ip"))]
mod test {
    use super::*;
    use crate::config::IFACE_MAX_ADDR_COUNT;
    use crate::wire::{IpCidr, IpRepr};
    use std::ops::{Deref, DerefMut};
    use std::vec::Vec;

    // =========================================================================================//
    // Constants
    // =========================================================================================//

    const LOCAL_PORT: u16 = 80;
    const REMOTE_PORT: u16 = 49500;
    const LISTEN_END: IpListenEndpoint = IpListenEndpoint {
        addr: None,
        port: LOCAL_PORT,
    };
    const TUPLE: Tuple = Tuple {
        local: LOCAL_END,
        remote: REMOTE_END,
    };
    const LOCAL_SEQ: TcpSeqNumber = TcpSeqNumber(10000);
    const REMOTE_SEQ: TcpSeqNumber = TcpSeqNumber(-10001);

    cfg_if::cfg_if! {
        if #[cfg(feature = "proto-ipv4")] {
            use crate::wire::Ipv4Address as IpvXAddress;
            use crate::wire::Ipv4Repr as IpvXRepr;
            use IpRepr::Ipv4 as IpReprIpvX;

            const LOCAL_ADDR: IpvXAddress = IpvXAddress::new(192, 168, 1, 1);
            const REMOTE_ADDR: IpvXAddress = IpvXAddress::new(192, 168, 1, 2);
            const OTHER_ADDR: IpvXAddress = IpvXAddress::new(192, 168, 1, 3);

            const BASE_MSS: u16 = 1460;

            const LOCAL_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv4(LOCAL_ADDR),
                port: LOCAL_PORT,
            };
            const REMOTE_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv4(REMOTE_ADDR),
                port: REMOTE_PORT,
            };
        } else {
            use crate::wire::Ipv6Address as IpvXAddress;
            use crate::wire::Ipv6Repr as IpvXRepr;
            use IpRepr::Ipv6 as IpReprIpvX;

            const LOCAL_ADDR: IpvXAddress = IpvXAddress::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
            const REMOTE_ADDR: IpvXAddress = IpvXAddress::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
            const OTHER_ADDR: IpvXAddress = IpvXAddress::new(0xfe80, 0, 0, 0, 0, 0, 0, 3);

            const BASE_MSS: u16 = 1440;

            const LOCAL_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv6(LOCAL_ADDR),
                port: LOCAL_PORT,
            };
            const REMOTE_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv6(REMOTE_ADDR),
                port: REMOTE_PORT,
            };
        }
    }

    const SEND_IP_TEMPL: IpRepr = IpReprIpvX(IpvXRepr {
        src_addr: LOCAL_ADDR,
        dst_addr: REMOTE_ADDR,
        next_header: IpProtocol::Tcp,
        payload_len: 20,
        hop_limit: 64,
    });
    const SEND_TEMPL: TcpRepr<'static> = TcpRepr {
        src_port: REMOTE_PORT,
        dst_port: LOCAL_PORT,
        control: TcpControl::None,
        seq_number: TcpSeqNumber(0),
        ack_number: Some(TcpSeqNumber(0)),
        window_len: 256,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    const _RECV_IP_TEMPL: IpRepr = IpReprIpvX(IpvXRepr {
        src_addr: LOCAL_ADDR,
        dst_addr: REMOTE_ADDR,
        next_header: IpProtocol::Tcp,
        payload_len: 20,
        hop_limit: 64,
    });
    const RECV_TEMPL: TcpRepr<'static> = TcpRepr {
        src_port: LOCAL_PORT,
        dst_port: REMOTE_PORT,
        control: TcpControl::None,
        seq_number: TcpSeqNumber(0),
        ack_number: Some(TcpSeqNumber(0)),
        window_len: 64,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    // =========================================================================================//
    // Helper functions
    // =========================================================================================//

    struct TestSocket {
        socket: Socket<'static>,
        cx: Context,
    }

    impl Deref for TestSocket {
        type Target = Socket<'static>;
        fn deref(&self) -> &Self::Target {
            &self.socket
        }
    }

    impl DerefMut for TestSocket {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.socket
        }
    }

    #[track_caller]
    fn send(
        socket: &mut TestSocket,
        timestamp: Instant,
        repr: &TcpRepr,
    ) -> Option<TcpRepr<'static>> {
        socket.cx.set_now(timestamp);

        let ip_repr = IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: repr.buffer_len(),
            hop_limit: 64,
        });
        net_trace!("send: {}", repr);

        assert!(socket.socket.accepts(&mut socket.cx, &ip_repr, repr));

        match socket.socket.process(&mut socket.cx, &ip_repr, repr) {
            Some((_ip_repr, repr)) => {
                net_trace!("recv: {}", repr);
                Some(repr)
            }
            None => None,
        }
    }

    #[track_caller]
    fn recv<F>(socket: &mut TestSocket, timestamp: Instant, mut f: F)
    where
        F: FnMut(Result<TcpRepr, ()>),
    {
        socket.cx.set_now(timestamp);

        let mut sent = 0;
        let result = socket
            .socket
            .dispatch(&mut socket.cx, |_, (ip_repr, tcp_repr)| {
                assert_eq!(ip_repr.next_header(), IpProtocol::Tcp);
                assert_eq!(ip_repr.src_addr(), LOCAL_ADDR.into());
                assert_eq!(ip_repr.dst_addr(), REMOTE_ADDR.into());
                assert_eq!(ip_repr.payload_len(), tcp_repr.buffer_len());

                net_trace!("recv: {}", tcp_repr);
                sent += 1;
                Ok(f(Ok(tcp_repr)))
            });
        match result {
            Ok(()) => assert_eq!(sent, 1, "Exactly one packet should be sent"),
            Err(e) => f(Err(e)),
        }
    }

    #[track_caller]
    fn recv_nothing(socket: &mut TestSocket, timestamp: Instant) {
        socket.cx.set_now(timestamp);

        let mut fail = false;
        let result: Result<(), ()> = socket.socket.dispatch(&mut socket.cx, |_, _| {
            fail = true;
            Ok(())
        });
        if fail {
            panic!("Should not send a packet")
        }

        assert_eq!(result, Ok(()))
    }

    #[collapse_debuginfo(yes)]
    macro_rules! send {
        ($socket:ident, $repr:expr) =>
            (send!($socket, time 0, $repr));
        ($socket:ident, $repr:expr, $result:expr) =>
            (send!($socket, time 0, $repr, $result));
        ($socket:ident, time $time:expr, $repr:expr) =>
            (send!($socket, time $time, $repr, None));
        ($socket:ident, time $time:expr, $repr:expr, $result:expr) =>
            (assert_eq!(send(&mut $socket, Instant::from_millis($time), &$repr), $result));
    }

    #[collapse_debuginfo(yes)]
    macro_rules! recv {
        ($socket:ident, [$( $repr:expr ),*]) => ({
            $( recv!($socket, Ok($repr)); )*
            recv_nothing!($socket)
        });
        ($socket:ident, time $time:expr, [$( $repr:expr ),*]) => ({
            $( recv!($socket, time $time, Ok($repr)); )*
            recv_nothing!($socket, time $time)
        });
        ($socket:ident, $result:expr) =>
            (recv!($socket, time 0, $result));
        ($socket:ident, time $time:expr, $result:expr) =>
            (recv(&mut $socket, Instant::from_millis($time), |result| {
                // Most of the time we don't care about the PSH flag.
                let result = result.map(|mut repr| {
                    repr.control = repr.control.quash_psh();
                    repr
                });
                assert_eq!(result, $result)
            }));
        ($socket:ident, time $time:expr, $result:expr, exact) =>
            (recv(&mut $socket, Instant::from_millis($time), |repr| assert_eq!(repr, $result)));
    }

    #[collapse_debuginfo(yes)]
    macro_rules! recv_nothing {
        ($socket:ident) => (recv_nothing!($socket, time 0));
        ($socket:ident, time $time:expr) => (recv_nothing(&mut $socket, Instant::from_millis($time)));
    }

    #[collapse_debuginfo(yes)]
    macro_rules! sanity {
        ($socket1:expr, $socket2:expr) => {{
            let (s1, s2) = ($socket1, $socket2);
            assert_eq!(s1.state, s2.state, "state");
            assert_eq!(s1.tuple, s2.tuple, "tuple");
            assert_eq!(s1.local_seq_no, s2.local_seq_no, "local_seq_no");
            assert_eq!(s1.remote_seq_no, s2.remote_seq_no, "remote_seq_no");
            assert_eq!(s1.remote_last_seq, s2.remote_last_seq, "remote_last_seq");
            assert_eq!(s1.remote_last_ack, s2.remote_last_ack, "remote_last_ack");
            assert_eq!(s1.remote_last_win, s2.remote_last_win, "remote_last_win");
            assert_eq!(s1.remote_win_len, s2.remote_win_len, "remote_win_len");
            assert_eq!(s1.timer, s2.timer, "timer");
        }};
    }

    fn socket() -> TestSocket {
        socket_with_buffer_sizes(64, 64)
    }

    fn socket_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let (iface, _, _) = crate::tests::setup(crate::phy::Medium::Ip);

        let rx_buffer = SocketBuffer::new(vec![0; rx_len]);
        let tx_buffer = SocketBuffer::new(vec![0; tx_len]);
        let mut socket = Socket::new(rx_buffer, tx_buffer);
        socket.set_ack_delay(None);
        TestSocket {
            socket,
            cx: iface.inner,
        }
    }

    fn socket_syn_received_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let mut s = socket_with_buffer_sizes(tx_len, rx_len);
        s.state = State::SynReceived;
        s.tuple = Some(TUPLE);
        s.local_seq_no = LOCAL_SEQ;
        s.remote_seq_no = REMOTE_SEQ + 1;
        s.remote_last_seq = LOCAL_SEQ;
        s.remote_win_len = 256;
        s
    }

    fn socket_syn_received() -> TestSocket {
        socket_syn_received_with_buffer_sizes(64, 64)
    }

    fn socket_syn_sent_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let mut s = socket_with_buffer_sizes(tx_len, rx_len);
        s.state = State::SynSent;
        s.tuple = Some(TUPLE);
        s.local_seq_no = LOCAL_SEQ;
        s.remote_last_seq = LOCAL_SEQ;
        s
    }

    fn socket_syn_sent() -> TestSocket {
        socket_syn_sent_with_buffer_sizes(64, 64)
    }

    fn socket_established_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let mut s = socket_syn_received_with_buffer_sizes(tx_len, rx_len);
        s.state = State::Established;
        s.local_seq_no = LOCAL_SEQ + 1;
        s.remote_last_seq = LOCAL_SEQ + 1;
        s.remote_last_ack = Some(REMOTE_SEQ + 1);
        s.remote_last_win = s.scaled_window();
        s
    }

    fn socket_established() -> TestSocket {
        socket_established_with_buffer_sizes(64, 64)
    }

    fn socket_fin_wait_1() -> TestSocket {
        let mut s = socket_established();
        s.state = State::FinWait1;
        s
    }

    fn socket_fin_wait_2() -> TestSocket {
        let mut s = socket_fin_wait_1();
        s.state = State::FinWait2;
        s.local_seq_no = LOCAL_SEQ + 1 + 1;
        s.remote_last_seq = LOCAL_SEQ + 1 + 1;
        s
    }

    fn socket_closing() -> TestSocket {
        let mut s = socket_fin_wait_1();
        s.state = State::Closing;
        s.remote_last_seq = LOCAL_SEQ + 1 + 1;
        s.remote_seq_no = REMOTE_SEQ + 1 + 1;
        s.timer = Timer::Retransmit {
            expires_at: Instant::from_millis_const(1000),
        };
        s
    }

    fn socket_time_wait(from_closing: bool) -> TestSocket {
        let mut s = socket_fin_wait_2();
        s.state = State::TimeWait;
        s.remote_seq_no = REMOTE_SEQ + 1 + 1;
        if from_closing {
            s.remote_last_ack = Some(REMOTE_SEQ + 1 + 1);
        }
        s.timer = Timer::Close {
            expires_at: Instant::from_secs(1) + CLOSE_DELAY,
        };
        s
    }

    fn socket_close_wait() -> TestSocket {
        let mut s = socket_established();
        s.state = State::CloseWait;
        s.remote_seq_no = REMOTE_SEQ + 1 + 1;
        s.remote_last_ack = Some(REMOTE_SEQ + 1 + 1);
        s
    }

    fn socket_last_ack() -> TestSocket {
        let mut s = socket_close_wait();
        s.state = State::LastAck;
        s
    }

    fn socket_recved() -> TestSocket {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
        s
    }

    // =========================================================================================//
    // Tests for the CLOSED state.
    // =========================================================================================//
    #[test]
    fn test_closed_reject() {
        let mut s = socket();
        assert_eq!(s.state, State::Closed);

        let tcp_repr = TcpRepr {
            control: TcpControl::Syn,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
    }

    #[test]
    fn test_closed_reject_after_listen() {
        let mut s = socket();
        s.listen(LOCAL_END).unwrap();
        s.close();

        let tcp_repr = TcpRepr {
            control: TcpControl::Syn,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
    }

    #[test]
    fn test_closed_close() {
        let mut s = socket();
        s.close();
        assert_eq!(s.state, State::Closed);
    }

    // =========================================================================================//
    // Tests for the LISTEN state.
    // =========================================================================================//
    fn socket_listen() -> TestSocket {
        let mut s = socket();
        s.state = State::Listen;
        s.listen_endpoint = LISTEN_END;
        s
    }

    #[test]
    fn test_listen_sack_option() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                sack_permitted: false,
                ..SEND_TEMPL
            }
        );
        assert!(!s.remote_has_sack);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );

        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                sack_permitted: true,
                ..SEND_TEMPL
            }
        );
        assert!(s.remote_has_sack);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_listen_syn_win_scale_buffers() {
        for (buffer_size, shift_amt) in &[
            (64, 0),
            (128, 0),
            (1024, 0),
            (65535, 0),
            (65536, 1),
            (65537, 1),
            (131071, 1),
            (131072, 2),
            (524287, 3),
            (524288, 4),
            (655350, 4),
            (1048576, 5),
        ] {
            let mut s = socket_with_buffer_sizes(64, *buffer_size);
            s.state = State::Listen;
            s.listen_endpoint = LISTEN_END;
            assert_eq!(s.remote_win_shift, *shift_amt);
            send!(
                s,
                TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: REMOTE_SEQ,
                    ack_number: None,
                    window_scale: Some(0),
                    ..SEND_TEMPL
                }
            );
            assert_eq!(s.remote_win_shift, *shift_amt);
            recv!(
                s,
                [TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: LOCAL_SEQ,
                    ack_number: Some(REMOTE_SEQ + 1),
                    max_seg_size: Some(BASE_MSS),
                    window_scale: Some(*shift_amt),
                    window_len: u16::try_from(*buffer_size).unwrap_or(u16::MAX),
                    ..RECV_TEMPL
                }]
            );
        }
    }

    #[test]
    fn test_listen_sanity() {
        let mut s = socket();
        s.listen(LOCAL_PORT).unwrap();
        sanity!(s, socket_listen());
    }

    #[test]
    fn test_listen_validation() {
        let mut s = socket();
        assert_eq!(s.listen(0), Err(ListenError::Unaddressable));
    }

    #[test]
    fn test_listen_twice() {
        let mut s = socket();
        assert_eq!(s.listen(80), Ok(()));
        // multiple calls to listen are okay if its the same local endpoint and the state is still in listening
        assert_eq!(s.listen(80), Ok(()));
        s.set_state(State::SynReceived); // state change, simulate incoming connection
        assert_eq!(s.listen(80), Err(ListenError::InvalidState));
    }

    #[test]
    fn test_listen_syn() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        sanity!(s, socket_syn_received());
    }

    #[test]
    fn test_listen_syn_reject_ack() {
        let mut s = socket_listen();

        let tcp_repr = TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ,
            ack_number: Some(LOCAL_SEQ),
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));

        assert_eq!(s.state, State::Listen);
    }

    #[test]
    fn test_listen_rst() {
        let mut s = socket_listen();
        let tcp_repr = TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ,
            ack_number: None,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
        assert_eq!(s.state, State::Listen);
    }

    #[test]
    fn test_listen_close() {
        let mut s = socket_listen();
        s.close();
        assert_eq!(s.state, State::Closed);
    }

    // =========================================================================================//
    // Tests for the SYN-RECEIVED state.
    // =========================================================================================//

    #[test]
    fn test_syn_received_ack() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        sanity!(s, socket_established());
    }

    #[cfg(feature = "socket-tcp-pause-synack")]
    #[test]
    fn test_syn_paused_ack() {
        let mut s = socket_syn_received();

        s.pause_synack(true);
        recv_nothing!(s);
        assert_eq!(s.state, State::SynReceived);

        s.pause_synack(false);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
    }

    #[test]
    fn test_syn_received_ack_too_low() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ), // wrong
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::SynReceived);
    }

    #[test]
    fn test_syn_received_ack_too_high() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2), // wrong
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ + 2,
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::SynReceived);
    }

    #[test]
    fn test_syn_received_fin() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6 + 1),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::CloseWait);

        let mut s2 = socket_close_wait();
        s2.remote_last_ack = Some(REMOTE_SEQ + 1 + 6 + 1);
        s2.remote_last_win = 58;
        sanity!(s, s2);
    }

    #[test]
    fn test_syn_received_rst() {
        let mut s = socket_syn_received();
        s.listen_endpoint = LISTEN_END;
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Listen);
        assert_eq!(s.listen_endpoint, LISTEN_END);
        assert_eq!(s.tuple, None);
    }

    #[test]
    fn test_syn_received_no_window_scaling() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                window_scale: None,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_scale: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.remote_win_shift, 0);
        assert_eq!(s.remote_win_scale, None);
    }

    #[test]
    fn test_syn_received_window_scaling() {
        for scale in 0..14 {
            let mut s = socket_listen();
            send!(
                s,
                TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: REMOTE_SEQ,
                    ack_number: None,
                    window_scale: Some(scale),
                    ..SEND_TEMPL
                }
            );
            assert_eq!(s.state(), State::SynReceived);
            assert_eq!(s.tuple, Some(TUPLE));
            recv!(
                s,
                [TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: LOCAL_SEQ,
                    ack_number: Some(REMOTE_SEQ + 1),
                    max_seg_size: Some(BASE_MSS),
                    window_scale: Some(0),
                    ..RECV_TEMPL
                }]
            );
            send!(
                s,
                TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number: Some(LOCAL_SEQ + 1),
                    window_scale: None,
                    ..SEND_TEMPL
                }
            );
            assert_eq!(s.remote_win_scale, Some(scale));
        }
    }

    #[test]
    fn test_syn_received_close() {
        let mut s = socket_syn_received();
        s.close();
        assert_eq!(s.state, State::FinWait1);
    }

    // =========================================================================================//
    // Tests for the SYN-SENT state.
    // =========================================================================================//

    #[test]
    fn test_connect_validation() {
        let mut s = socket();
        assert_eq!(
            s.socket
                .connect(&mut s.cx, REMOTE_END, (IpvXAddress::UNSPECIFIED, 0)),
            Err(ConnectError::Unaddressable)
        );
        assert_eq!(
            s.socket
                .connect(&mut s.cx, REMOTE_END, (IpvXAddress::UNSPECIFIED, 1024)),
            Err(ConnectError::Unaddressable)
        );
        assert_eq!(
            s.socket
                .connect(&mut s.cx, (IpvXAddress::UNSPECIFIED, 0), LOCAL_END),
            Err(ConnectError::Unaddressable)
        );
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END)
            .expect("Connect failed with valid parameters");
        assert_eq!(s.tuple, Some(TUPLE));
    }

    #[test]
    fn test_connect() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tuple, Some(TUPLE));
    }

    #[test]
    fn test_connect_unspecified_local() {
        let mut s = socket();
        assert_eq!(s.socket.connect(&mut s.cx, REMOTE_END, 80), Ok(()));
    }

    #[test]
    fn test_connect_specified_local() {
        let mut s = socket();
        assert_eq!(
            s.socket.connect(&mut s.cx, REMOTE_END, (REMOTE_ADDR, 80)),
            Ok(())
        );
    }

    #[test]
    fn test_connect_twice() {
        let mut s = socket();
        assert_eq!(s.socket.connect(&mut s.cx, REMOTE_END, 80), Ok(()));
        assert_eq!(
            s.socket.connect(&mut s.cx, REMOTE_END, 80),
            Err(ConnectError::InvalidState)
        );
    }

    #[test]
    fn test_syn_sent_sanity() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket.connect(&mut s.cx, REMOTE_END, LOCAL_END).unwrap();
        sanity!(s, socket_syn_sent());
    }

    #[test]
    fn test_syn_sent_syn_ack() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s, time 1000);
        assert_eq!(s.state, State::Established);
        sanity!(s, socket_established());
    }

    #[test]
    fn test_syn_sent_syn_received_ack() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );

        // A SYN packet changes the SYN-SENT state to SYN-RECEIVED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynReceived);

        // The socket will then send a SYN|ACK packet.
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s);

        // The socket may retransmit the SYN|ACK packet.
        recv!(
            s,
            time 1001,
            Ok(TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                ..RECV_TEMPL
            })
        );

        // An ACK packet changes the SYN-RECEIVED state to ESTABLISHED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::None,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        sanity!(s, socket_established());
    }

    #[test]
    fn test_syn_sent_syn_ack_not_incremented() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ), // WRONG
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_syn_received_rst() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );

        // A SYN packet changes the SYN-SENT state to SYN-RECEIVED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynReceived);

        // A RST packet changes the SYN-RECEIVED state to CLOSED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_syn_sent_rst() {
        let mut s = socket_syn_sent();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_syn_sent_rst_no_ack() {
        let mut s = socket_syn_sent();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_rst_bad_ack() {
        let mut s = socket_syn_sent();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ,
                ack_number: Some(TcpSeqNumber(1234)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_bad_ack() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::None, // Unexpected
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1), // Correct
                ..SEND_TEMPL
            }
        );

        // It should trigger no response and change no state
        recv!(s, []);
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_bad_ack_seq_1() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::None,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ), // WRONG
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ, // matching the ack_number of the unexpected ack
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );

        // It should trigger a RST, and change no state
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_bad_ack_seq_2() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::None,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 123456), // WRONG
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ + 123456, // matching the ack_number of the unexpected ack
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );

        // It should trigger a RST, and change no state
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_close() {
        let mut s = socket();
        s.close();
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_syn_sent_sack_option() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                sack_permitted: true,
                ..SEND_TEMPL
            }
        );
        assert!(s.remote_has_sack);

        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                sack_permitted: false,
                ..SEND_TEMPL
            }
        );
        assert!(!s.remote_has_sack);
    }

    #[test]
    fn test_syn_sent_win_scale_buffers() {
        for (buffer_size, shift_amt) in &[
            (64, 0),
            (128, 0),
            (1024, 0),
            (65535, 0),
            (65536, 1),
            (65537, 1),
            (131071, 1),
            (131072, 2),
            (524287, 3),
            (524288, 4),
            (655350, 4),
            (1048576, 5),
        ] {
            let mut s = socket_with_buffer_sizes(64, *buffer_size);
            s.local_seq_no = LOCAL_SEQ;
            assert_eq!(s.remote_win_shift, *shift_amt);
            s.socket.connect(&mut s.cx, REMOTE_END, LOCAL_END).unwrap();
            recv!(
                s,
                [TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: LOCAL_SEQ,
                    ack_number: None,
                    max_seg_size: Some(BASE_MSS),
                    window_scale: Some(*shift_amt),
                    window_len: u16::try_from(*buffer_size).unwrap_or(u16::MAX),
                    sack_permitted: true,
                    ..RECV_TEMPL
                }]
            );
        }
    }

    #[test]
    fn test_syn_sent_syn_ack_no_window_scaling() {
        let mut s = socket_syn_sent_with_buffer_sizes(1048576, 1048576);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                // scaling does NOT apply to the window value in SYN packets
                window_len: 65535,
                window_scale: Some(5),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.remote_win_shift, 5);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: None,
                window_len: 42,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_win_shift, 0);
        assert_eq!(s.remote_win_scale, None);
        assert_eq!(s.remote_win_len, 42);
    }

    #[test]
    fn test_syn_sent_syn_ack_window_scaling() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(7),
                window_len: 42,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_win_scale, Some(7));
        // scaling does NOT apply to the window value in SYN packets
        assert_eq!(s.remote_win_len, 42);
    }

    // =========================================================================================//
    // Tests for the ESTABLISHED state.
    // =========================================================================================//

    #[test]
    fn test_established_recv() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.rx_buffer.dequeue_many(6), &b"abcdef"[..]);
    }

    #[test]
    fn test_peek_slice() {
        const BUF_SIZE: usize = 10;

        let send_buf = b"0123456";

        let mut s = socket_established_with_buffer_sizes(BUF_SIZE, BUF_SIZE);

        // Populate the recv buffer
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &send_buf[..],
                ..SEND_TEMPL
            }
        );

        // Peek into the recv buffer
        let mut peeked_buf = [0u8; BUF_SIZE];
        let actually_peeked = s.peek_slice(&mut peeked_buf[..]).unwrap();
        let mut recv_buf = [0u8; BUF_SIZE];
        let actually_recvd = s.recv_slice(&mut recv_buf[..]).unwrap();
        assert_eq!(
            &mut peeked_buf[..actually_peeked],
            &mut recv_buf[..actually_recvd]
        );
    }

    #[test]
    fn test_peek_slice_buffer_wrap() {
        const BUF_SIZE: usize = 10;

        let send_buf = b"0123456789";

        let mut s = socket_established_with_buffer_sizes(BUF_SIZE, BUF_SIZE);

        let _ = s.rx_buffer.enqueue_slice(&send_buf[..8]);
        let _ = s.rx_buffer.dequeue_many(6);
        let _ = s.rx_buffer.enqueue_slice(&send_buf[..5]);

        let mut peeked_buf = [0u8; BUF_SIZE];
        let actually_peeked = s.peek_slice(&mut peeked_buf[..]).unwrap();
        let mut recv_buf = [0u8; BUF_SIZE];
        let actually_recvd = s.recv_slice(&mut recv_buf[..]).unwrap();
        assert_eq!(
            &mut peeked_buf[..actually_peeked],
            &mut recv_buf[..actually_recvd]
        );
    }

    fn setup_rfc2018_cases() -> (TestSocket, Vec<u8>) {
        // This is a utility function used by the tests for RFC 2018 cases. It configures a socket
        // in a particular way suitable for those cases.
        //
        // RFC 2018: Assume the left window edge is 5000 and that the data transmitter sends [...]
        // segments, each containing 500 data bytes.
        let mut s = socket_established_with_buffer_sizes(4000, 4000);
        s.remote_has_sack = true;

        // create a segment that is 500 bytes long
        let mut segment: Vec<u8> = Vec::with_capacity(500);

        // move the last ack to 5000 by sending ten of them
        for _ in 0..50 {
            segment.extend_from_slice(b"abcdefghij")
        }
        for offset in (0..5000).step_by(500) {
            send!(
                s,
                TcpRepr {
                    seq_number: REMOTE_SEQ + 1 + offset,
                    ack_number: Some(LOCAL_SEQ + 1),
                    payload: &segment,
                    ..SEND_TEMPL
                }
            );
            recv!(
                s,
                [TcpRepr {
                    seq_number: LOCAL_SEQ + 1,
                    ack_number: Some(REMOTE_SEQ + 1 + offset + 500),
                    window_len: 3500,
                    ..RECV_TEMPL
                }]
            );
            s.recv(|data| {
                assert_eq!(data.len(), 500);
                assert_eq!(data, segment.as_slice());
                (500, ())
            })
            .unwrap();
        }
        assert_eq!(s.remote_last_win, 3500);
        (s, segment)
    }

    #[test]
    fn test_established_rfc2018_cases() {
        // This test case verifies the exact scenarios described on pages 8-9 of RFC 2018. Please
        // ensure its behavior does not deviate from those scenarios.

        let (mut s, segment) = setup_rfc2018_cases();
        // RFC 2018:
        //
        // Case 2: The first segment is dropped but the remaining 7 are received.
        //
        // Upon receiving each of the last seven packets, the data receiver will return a TCP ACK
        // segment that acknowledges sequence number 5000 and contains a SACK option specifying one
        // block of queued data:
        //
        //   Triggering   ACK      Left Edge  Right Edge
        //   Segment
        //
        //   5000         (lost)
        //   5500         5000     5500       6000
        //   6000         5000     5500       6500
        //   6500         5000     5500       7000
        //   7000         5000     5500       7500
        //   7500         5000     5500       8000
        //   8000         5000     5500       8500
        //   8500         5000     5500       9000
        //
        for offset in (500..3500).step_by(500) {
            send!(
                s,
                TcpRepr {
                    seq_number: REMOTE_SEQ + 1 + offset + 5000,
                    ack_number: Some(LOCAL_SEQ + 1),
                    payload: &segment,
                    ..SEND_TEMPL
                },
                Some(TcpRepr {
                    seq_number: LOCAL_SEQ + 1,
                    ack_number: Some(REMOTE_SEQ + 1 + 5000),
                    window_len: 4000,
                    sack_ranges: [
                        Some((
                            REMOTE_SEQ.0 as u32 + 1 + 5500,
                            REMOTE_SEQ.0 as u32 + 1 + 5500 + offset as u32
                        )),
                        None,
                        None
                    ],
                    ..RECV_TEMPL
                })
            );
        }
    }

    #[test]
    fn test_established_sack_no_overflow_on_near_max_seqnumber() {
        let mut s = socket_established();
        s.remote_has_sack = true;
        s.remote_seq_no = TcpSeqNumber(-4);
        s.remote_last_ack = Some(TcpSeqNumber(-4));

        // Send an out-of-order segment 10 bytes past the expected sequence,
        // creating a 10-byte hole at the front of the assembler.
        send!(
            s,
            TcpRepr {
                seq_number: TcpSeqNumber(-4 + 10),
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"AAAAAAAAAA"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(TcpSeqNumber(-4)),
                window_len: 64,
                sack_ranges: [
                    Some(((-4_i32 + 10) as u32, (-4_i32 + 20) as u32,)),
                    None,
                    None,
                ],
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_established_sliding_window_recv() {
        let mut s = socket_established();
        // Update our scaling parameters for a TCP with a scaled buffer.
        assert_eq!(s.rx_buffer.len(), 0);
        s.rx_buffer = SocketBuffer::new(vec![0; 262143]);
        s.assembler = Assembler::new();
        s.remote_win_scale = Some(0);
        s.remote_last_win = 65535;
        s.remote_win_shift = 2;

        // Create a TCP segment that will mostly fill an IP frame.
        let mut segment: Vec<u8> = Vec::with_capacity(1400);
        for _ in 0..100 {
            segment.extend_from_slice(b"abcdefghijklmn")
        }
        assert_eq!(segment.len(), 1400);

        // Send the frame
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &segment,
                ..SEND_TEMPL
            }
        );

        // Ensure that the received window size is shifted right by 2.
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1400),
                window_len: 65185,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_send() {
        let mut s = socket_established();
        // First roundtrip after establishing.
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.tx_buffer.len(), 6);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
        // Second roundtrip.
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
    }

    #[test]
    fn test_established_send_no_ack_send() {
        let mut s = socket_established();
        s.set_nagle_enabled(false);
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_send_buf_gt_win() {
        let mut data = [0; 32];
        for (i, elem) in data.iter_mut().enumerate() {
            *elem = i as u8
        }

        let mut s = socket_established();
        s.remote_win_len = 16;
        s.send_slice(&data[..]).unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &data[0..16],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_send_window_shrink() {
        let mut s = socket_established();

        // 6 octets fit on the remote side's window, so we send them.
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.tx_buffer.len(), 6);

        println!(
            "local_seq_no={} remote_win_len={} remote_last_seq={}",
            s.local_seq_no, s.remote_win_len, s.remote_last_seq
        );

        // - Peer doesn't ack them yet
        // - Sends data so we need to reply with an ACK
        // - ...AND and sends a window announcement that SHRINKS the window, so data we've
        //   previously sent is now outside the window. Yes, this is allowed by TCP.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 3,
                payload: &b"xyzxyz"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 6);

        println!(
            "local_seq_no={} remote_win_len={} remote_last_seq={}",
            s.local_seq_no, s.remote_win_len, s.remote_last_seq
        );

        // More data should not get sent since it doesn't fit in the window
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 64 - 6,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_receive_partially_outside_window() {
        let mut s = socket_established();

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        // Peer decides to retransmit (perhaps because the ACK was lost)
        // and also pushed data.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"def");
            (3, ())
        })
        .unwrap();
    }

    #[test]
    fn test_established_receive_partially_outside_window_fin() {
        let mut s = socket_established();

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        // Peer decides to retransmit (perhaps because the ACK was lost)
        // and also pushed data, and sent a FIN.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                control: TcpControl::Fin,
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"def");
            (3, ())
        })
        .unwrap();

        // We should accept the FIN, because even though the last packet was partially
        // outside the receive window, there is no hole after adding its data to the assembler.
        assert_eq!(s.state, State::CloseWait);
    }

    #[test]
    fn test_established_send_wrap() {
        let mut s = socket_established();
        let local_seq_start = TcpSeqNumber(i32::MAX - 1);
        s.local_seq_no = local_seq_start + 1;
        s.remote_last_seq = local_seq_start + 1;
        s.send_slice(b"abc").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: local_seq_start + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_established_no_ack() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
    }

    #[test]
    fn test_established_bad_ack() {
        let mut s = socket_established();
        // Already acknowledged data.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(TcpSeqNumber(LOCAL_SEQ.0 - 1)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        // Data not yet transmitted.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 10),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
    }

    #[test]
    fn test_established_bad_seq() {
        let mut s = socket_established();
        // Data outside of receive window.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);

        // Challenge ACKs are rate-limited, we don't get a second one immediately.
        send!(
            s,
            time 100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );

        // If we wait a bit, we do get a new one.
        send!(
            s,
            time 2000,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_established_fin() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::CloseWait);
        sanity!(s, socket_close_wait());
    }

    #[test]
    fn test_established_fin_after_missing() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"123456"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::Established);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6 + 6),
                window_len: 52,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::Established);
    }

    #[test]
    fn test_established_send_fin() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_rst() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_rst_no_ack() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_close() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        sanity!(s, socket_fin_wait_1());
    }

    #[test]
    fn test_established_abort() {
        let mut s = socket_established();
        s.abort();
        assert_eq!(s.state, State::Closed);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_rst_bad_seq() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ, // Wrong seq
                ack_number: None,
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );

        assert_eq!(s.state, State::Established);

        // Send something to advance seq by 1
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1, // correct seq
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        // Send wrong rst again, check that the challenge ack is correctly updated
        // The ack number must be updated even if we don't call dispatch on the socket
        // See https://github.com/smoltcp-rs/smoltcp/issues/338
        send!(
            s,
            time 2000,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ, // Wrong seq
                ack_number: None,
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 2), // this has changed
                window_len: 63,
                ..RECV_TEMPL
            })
        );
    }

    // =========================================================================================//
    // Tests for the FIN-WAIT-1 state.
    // =========================================================================================//

    #[test]
    fn test_fin_wait_1_fin_ack() {
        let mut s = socket_fin_wait_1();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        sanity!(s, socket_fin_wait_2());
    }

    #[test]
    fn test_fin_wait_1_fin_fin() {
        let mut s = socket_fin_wait_1();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);
        sanity!(s, socket_closing());
    }

    #[test]
    fn test_fin_wait_1_fin_with_data_queued() {
        let mut s = socket_established();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef123456").unwrap();
        s.close();
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait1);
    }

    #[test]
    fn test_fin_wait_1_recv() {
        let mut s = socket_fin_wait_1();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait1);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
    }

    #[test]
    fn test_fin_wait_1_close() {
        let mut s = socket_fin_wait_1();
        s.close();
        assert_eq!(s.state, State::FinWait1);
    }

    // =========================================================================================//
    // Tests for the FIN-WAIT-2 state.
    // =========================================================================================//

    #[test]
    fn test_fin_wait_2_fin() {
        let mut s = socket_fin_wait_2();
        send!(s, time 1_000, TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 1),
            ..SEND_TEMPL
        });
        assert_eq!(s.state, State::TimeWait);
        sanity!(s, socket_time_wait(false));
    }

    #[test]
    fn test_fin_wait_2_recv() {
        let mut s = socket_fin_wait_2();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_fin_wait_2_close() {
        let mut s = socket_fin_wait_2();
        s.close();
        assert_eq!(s.state, State::FinWait2);
    }

    // =========================================================================================//
    // Tests for the CLOSING state.
    // =========================================================================================//

    #[test]
    fn test_closing_ack_fin() {
        let mut s = socket_closing();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        send!(s, time 1_000, TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 1),
            ..SEND_TEMPL
        });
        assert_eq!(s.state, State::TimeWait);
        sanity!(s, socket_time_wait(true));
    }

    #[test]
    fn test_closing_close() {
        let mut s = socket_closing();
        s.close();
        assert_eq!(s.state, State::Closing);
    }

    // =========================================================================================//
    // Tests for the TIME-WAIT state.
    // =========================================================================================//

    #[test]
    fn test_time_wait_from_fin_wait_2_ack() {
        let mut s = socket_time_wait(false);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_time_wait_from_closing_no_ack() {
        let mut s = socket_time_wait(true);
        recv!(s, []);
    }

    #[test]
    fn test_time_wait_close() {
        let mut s = socket_time_wait(false);
        s.close();
        assert_eq!(s.state, State::TimeWait);
    }

    #[test]
    fn test_time_wait_retransmit() {
        let mut s = socket_time_wait(false);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        send!(s, time 5_000, TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 1),
            ..SEND_TEMPL
        }, Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(
            s.timer,
            Timer::Close {
                expires_at: Instant::from_secs(5) + CLOSE_DELAY
            }
        );
    }

    #[test]
    fn test_time_wait_timeout() {
        let mut s = socket_time_wait(false);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::TimeWait);
        recv_nothing!(s, time 60_000);
        assert_eq!(s.state, State::Closed);
    }

    // =========================================================================================//
    // Tests for the CLOSE-WAIT state.
    // =========================================================================================//

    #[test]
    fn test_close_wait_ack() {
        let mut s = socket_close_wait();
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );
    }

    #[test]
    fn test_close_wait_close() {
        let mut s = socket_close_wait();
        s.close();
        assert_eq!(s.state, State::LastAck);
        sanity!(s, socket_last_ack());
    }

    // =========================================================================================//
    // Tests for the LAST-ACK state.
    // =========================================================================================//
    #[test]
    fn test_last_ack_fin_ack() {
        let mut s = socket_last_ack();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::LastAck);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_last_ack_ack_not_of_fin() {
        let mut s = socket_last_ack();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::LastAck);

        // A duplicate ACK (ack_number == SND.UNA, not the FIN ACK) must elicit a
        // challenge ACK per RFC 9293 §3.10.7.4 and must keep the state in LAST-ACK.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::LastAck);

        // ACK received of fin: socket should change to Closed.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    // RFC 9293 §3.10.7.4: duplicate ACK in LAST-ACK must elicit a challenge ACK,
    // not be silently dropped.
    #[test]
    fn test_last_ack_duplicate_ack_challenge_ack() {
        let mut s = socket_last_ack();
        // Trigger dispatch so our FIN is sent and remote_last_seq advances.
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::LastAck);

        // Remote re-sends an ACK for SND.UNA (not the FIN).  RFC 9293 requires a
        // challenge ACK in response so the remote can learn the current state.
        let challenge = send(
            &mut s,
            Instant::from_millis(0),
            &TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
        );
        assert_eq!(
            challenge,
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }),
            "expected challenge ACK in response to duplicate ACK in LAST-ACK"
        );
        // State must remain LAST-ACK: we have not received the FIN ACK.
        assert_eq!(s.state, State::LastAck);

        // A second duplicate in the same second is rate-limited; the FIN ACK
        // must still be correctly accepted regardless.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    // A partial ACK in LAST-ACK (ack_len > 0 but not FIN ACK) advances SND.UNA
    // without a challenge ACK; the FIN will be retransmitted by the timer.
    #[test]
    fn test_last_ack_partial_ack_no_challenge_ack() {
        // Build a LAST-ACK socket that has one byte of data still unacknowledged
        // before the FIN.  We manually wire the state so we can send a partial ACK.
        let mut s = socket_last_ack();
        // Push one byte into the tx buffer to simulate data that preceded the FIN.
        let _ = s.tx_buffer.enqueue_slice(b"x");
        // Mark it as already sent (remote_last_seq is past the data byte and the FIN).
        s.remote_last_seq = LOCAL_SEQ + 1 + 1 + 1; // data(1) + FIN(1)

        // Remote ACKs just the data byte, not the FIN (partial ACK).
        // ack_number = local_seq_no + 1  =>  ack_len = 1, ack_of_fin = false.
        // Per RFC 9293, a valid partial ACK should advance SND.UNA normally;
        // no challenge ACK should be emitted.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1), // acks the data byte, not FIN
                ..SEND_TEMPL
            }
        );
        // State remains LAST-ACK; FIN retransmission is handled by the timer.
        assert_eq!(s.state, State::LastAck);
        // SND.UNA has advanced to the partial ACK number.
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1 + 1);
    }

    #[test]
    fn test_last_ack_close() {
        let mut s = socket_last_ack();
        s.close();
        assert_eq!(s.state, State::LastAck);
    }

    // =========================================================================================//
    // Tests for transitioning through multiple states.
    // =========================================================================================//

    #[test]
    fn test_listen() {
        let mut s = socket();
        s.listen(LISTEN_END).unwrap();
        assert_eq!(s.state, State::Listen);
    }

    #[test]
    fn test_three_way_handshake() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_remote_close() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        s.close();
        assert_eq!(s.state, State::LastAck);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_local_close() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_simultaneous_close() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                // due to reordering, this is logically located...
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        // ... at this point
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(s, []);
    }

    #[test]
    fn test_simultaneous_close_combined_fin_ack() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_simultaneous_close_raced() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);

        // Socket receives FIN before it has a chance to send its own FIN
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);

        // FIN + ack-of-FIN
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::Closing);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(s, []);
    }

    #[test]
    fn test_simultaneous_close_raced_with_data() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        assert_eq!(s.state, State::FinWait1);

        // Socket receives FIN before it has a chance to send its own data+FIN
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);

        // data + FIN + ack-of-FIN
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::Closing);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(s, []);
    }

    #[test]
    fn test_fin_with_data() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        )
    }

    #[test]
    fn test_mutual_close_with_data_1() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
    }

    #[test]
    fn test_mutual_close_with_data_2() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::TimeWait);
    }

    // =========================================================================================//
    // Tests for retransmission on packet loss.
    // =========================================================================================//

    #[test]
    fn test_duplicate_seq_ack() {
        let mut s = socket_recved();
        // remote retransmission
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_data_retransmit() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 1050);
        recv!(s, time 2000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_data_retransmit_bursts() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        recv_nothing!(s, time 0);

        recv_nothing!(s, time 50);

        recv!(s, time 1000, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 1500, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        recv_nothing!(s, time 1550);
    }

    #[test]
    fn test_data_retransmit_bursts_half_ack() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        // Acknowledge the first packet
        send!(s, time 5, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        // The second packet should be re-sent.
        recv!(s, time 1500, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);

        recv_nothing!(s, time 1550);
    }

    #[test]
    fn test_retransmit_timer_restart_on_partial_ack() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        // Acknowledge the first packet
        send!(s, time 600, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        // The ACK of the first packet should restart the retransmit timer and delay a retransmission.
        recv_nothing!(s, time 2399);
        // The second packet should be re-sent.
        recv!(s, time 2400, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
    }

    #[test]
    fn test_data_retransmit_bursts_half_ack_close() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();
        s.close();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        // Acknowledge the first packet
        send!(s, time 5, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        // The second packet should be re-sent.
        recv!(s, time 1500, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);

        recv_nothing!(s, time 1550);
    }

    #[test]
    fn test_send_data_after_syn_ack_retransmit() {
        let mut s = socket_syn_received();
        recv!(s, time 50, Ok(TcpRepr {
            control:    TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            max_seg_size: Some(BASE_MSS),
            ..RECV_TEMPL
        }));
        recv!(s, time 1050, Ok(TcpRepr { // retransmit
            control:    TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            max_seg_size: Some(BASE_MSS),
            ..RECV_TEMPL
        }));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        )
    }

    #[test]
    fn test_established_retransmit_for_dup_ack() {
        let mut s = socket_established();
        // Duplicate ACKs do not replace the retransmission timer
        s.send_slice(b"abc").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));
        // Retransmit timer is on because all data was sent
        assert_eq!(s.tx_buffer.len(), 3);
        // ACK nothing new
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // Retransmit
        recv!(s, time 4000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_established_retransmit_reset_after_ack() {
        let mut s = socket_established();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        s.send_slice(b"ABCDEF").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1005, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1015, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1020, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_established_queue_during_retransmission() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef123456ABCDEF").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        })); // this one is dropped
        recv!(s, time 1005, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        })); // this one is received
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        })); // also dropped
        recv!(s, time 3000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        })); // retransmission
        send!(s, time 3005, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            ..SEND_TEMPL
        }); // acknowledgement of both segments
        recv!(s, time 3010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        })); // retransmission of only unacknowledged data
    }

    #[test]
    fn test_close_wait_retransmit_reset_after_ack() {
        let mut s = socket_close_wait();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        s.send_slice(b"ABCDEF").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1005, TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1015, TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1020, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_fin_wait_1_retransmit_reset_after_ack() {
        let mut s = socket_established();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        s.send_slice(b"ABCDEF").unwrap();
        s.close();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1005, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1015, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1020, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        }));
    }

    /// MESHHARBOR PATCH: with data in flight, a window with less than a segment
    /// of room sends nothing until the next ACK, unless the sliver is all
    /// that is left to send. Nagle is off, so it is not what holds it.
    #[test]
    fn test_no_sliver_while_data_is_in_flight() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.set_nagle_enabled(false);
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 9,
            ..SEND_TEMPL
        });
        s.send_slice(b"xxxxxxyyyyyyzzz").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"xxxxxx"[..],
            ..RECV_TEMPL
        }));
        // 3 bytes of room, 9 unsent: no 3-byte segment.
        recv_nothing!(s, time 1000);
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 9,
            ..SEND_TEMPL
        });
        recv!(s, time 1050, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"yyyyyy"[..],
            ..RECV_TEMPL
        }));
        // 3 bytes of room, 3 unsent: the tail goes.
        recv!(s, time 1050, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 12,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"zzz"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_fast_retransmit_after_triple_duplicate_ack() {
        let mut s = socket_established();
        s.remote_mss = 6;

        // Normal ACK of previously received segment
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // Send a long string of text divided into several packets
        // because of previously received "window_len"
        s.send_slice(b"xxxxxxyyyyyywwwwwwzzzzzz").unwrap();
        // This packet is lost
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"xxxxxx"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1005, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"yyyyyy"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (6 * 2),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"wwwwww"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1015, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (6 * 3),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"zzzzzz"[..],
            ..RECV_TEMPL
        }));

        // First duplicate ACK
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        // Second duplicate ACK
        send!(s, time 1055, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        // Third duplicate ACK
        // Should trigger a fast retransmit of dropped packet
        send!(s, time 1060, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // Fast retransmit packet
        recv!(s, time 1100, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"xxxxxx"[..],
            ..RECV_TEMPL
        }));

        recv!(s, time 1105, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"yyyyyy"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1110, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (6 * 2),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"wwwwww"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1115, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (6 * 3),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"zzzzzz"[..],
            ..RECV_TEMPL
        }));

        // After all was send out, enter *normal* retransmission,
        // don't stay in fast retransmission.
        assert!(match s.timer {
            Timer::Retransmit { expires_at, .. } => expires_at > Instant::from_millis(1115),
            _ => false,
        });

        // ACK all received segments
        send!(s, time 1120, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + (6 * 4)),
            ..SEND_TEMPL
        });
    }

    /// MESHHARBOR PATCH: with SACK recovery, the same loss resends only the two
    /// holes, then neither the SACKed segments nor anything else.
    #[test]
    fn test_sack_recovery_resends_only_the_holes() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.remote_has_sack = true;
        s.set_sack_recovery_enabled(true);
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        s.send_slice(b"xxxxxxyyyyyywwwwwwzzzzzz").unwrap();
        for (i, chunk) in [
            &b"xxxxxx"[..],
            &b"yyyyyy"[..],
            &b"wwwwww"[..],
            &b"zzzzzz"[..],
        ]
        .into_iter()
        .enumerate()
        {
            recv!(s, time 1000, Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 * i,
                ack_number: Some(REMOTE_SEQ + 1),
                payload:    chunk,
                ..RECV_TEMPL
            }));
        }
        // x and w are lost; the peer SACKs y, then y and z.
        let block = |from: usize, to: usize| {
            Some((
                (LOCAL_SEQ + 1 + from).0 as u32,
                (LOCAL_SEQ + 1 + to).0 as u32,
            ))
        };
        for sack in [
            [block(6, 12), None, None],
            [block(18, 24), block(6, 12), None],
            [block(18, 24), block(6, 12), None],
        ] {
            send!(s, time 1050, TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                sack_ranges: sack,
                ..SEND_TEMPL
            });
        }
        recv!(s, time 1060, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"xxxxxx"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1060, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 12,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"wwwwww"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 1060);
        assert_eq!(
            s.remote_last_seq,
            LOCAL_SEQ + 1 + 24,
            "SND.NXT never rewound"
        );
        // x arrives: a partial ACK up to w, which is in flight already.
        send!(s, time 1100, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 12),
            sack_ranges: [block(18, 24), None, None],
            ..SEND_TEMPL
        });
        recv_nothing!(s, time 1100);
        send!(s, time 1110, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 24),
            ..SEND_TEMPL
        });
        assert_eq!(
            s.recovery_point, None,
            "recovery ends at the recovery point"
        );
        assert!(s.tx_buffer.is_empty());
    }

    /// MESHHARBOR PATCH: a loss recovered from duplicate ACKs, by SACK recovery
    /// or by the go-back-N fast retransmit, leaves the RTO and SRTT alone.
    #[test]
    fn test_loss_recovery_does_not_back_off_the_rto() {
        let data = b"xxxxxxyyyyyywwwwwwzzzzzz";
        for sack in [true, false] {
            let mut s = socket_established();
            s.remote_mss = 6;
            s.remote_has_sack = sack;
            s.set_sack_recovery_enabled(sack);
            s.rtte.sample(100);
            let rto = s.rtte.rto;
            send!(s, time 0, TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            });
            s.send_slice(data).unwrap();
            for i in 0..4 {
                recv!(s, time 1000, Ok(TcpRepr {
                    seq_number: LOCAL_SEQ + 1 + 6 * i,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload:    &data[6 * i..6 * i + 6],
                    ..RECV_TEMPL
                }));
            }
            // x is lost; the peer acknowledges the rest three times.
            let rest = Some(((LOCAL_SEQ + 1 + 6).0 as u32, (LOCAL_SEQ + 1 + 24).0 as u32));
            for _ in 0..3 {
                send!(s, time 1050, TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number: Some(LOCAL_SEQ + 1),
                    sack_ranges: [if sack { rest } else { None }, None, None],
                    ..SEND_TEMPL
                });
            }
            recv!(s, time 1060, Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload:    &b"xxxxxx"[..],
                ..RECV_TEMPL
            }));
            assert_eq!(
                s.rtte.rto, rto,
                "sack={sack}: a fast retransmit is not a timeout"
            );
            assert!(s.rtte.have_measurement, "sack={sack}: SRTT survives");
        }
    }

    /// MESHHARBOR PATCH: a resent hole that is lost again is resent once data
    /// sent after it is SACKed, not left to the retransmission timeout.
    #[test]
    fn test_sack_recovery_resends_a_lost_resend() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.remote_has_sack = true;
        s.set_sack_recovery_enabled(true);
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        s.send_slice(b"xxxxxxyyyyyy").unwrap();
        for (i, chunk) in [&b"xxxxxx"[..], &b"yyyyyy"[..]].into_iter().enumerate() {
            recv!(s, time 1000, Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 * i,
                ack_number: Some(REMOTE_SEQ + 1),
                payload:    chunk,
                ..RECV_TEMPL
            }));
        }
        let block = |from: usize, to: usize| {
            Some((
                (LOCAL_SEQ + 1 + from).0 as u32,
                (LOCAL_SEQ + 1 + to).0 as u32,
            ))
        };
        for _ in 0..3 {
            send!(s, time 1050, TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                sack_ranges: [block(6, 12), None, None],
                ..SEND_TEMPL
            });
        }
        // x is resent, and this resend is lost too.
        recv!(s, time 1060, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"xxxxxx"[..],
            ..RECV_TEMPL
        }));
        // New data goes out after it, and arrives.
        s.send_slice(b"zzzzzz").unwrap();
        recv!(s, time 1070, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 12,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"zzzzzz"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 1070);
        send!(s, time 1150, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            sack_ranges: [block(6, 18), None, None],
            ..SEND_TEMPL
        });
        // z, sent after the resend, was SACKed: x went missing again.
        recv!(s, time 1160, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"xxxxxx"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 1160);
    }

    /// MESHHARBOR PATCH: with SACK recovery the receiver reports three blocks.
    #[test]
    fn test_sack_recovery_receiver_reports_three_blocks() {
        let mut s = socket_established();
        s.remote_has_sack = true;
        s.set_sack_recovery_enabled(true);
        let mut last = None;
        for off in [4usize, 12, 20] {
            last = send(
                &mut s,
                Instant::from_millis(0),
                &TcpRepr {
                    seq_number: REMOTE_SEQ + 1 + off,
                    ack_number: Some(LOCAL_SEQ + 1),
                    payload: &b"abcd"[..],
                    ..SEND_TEMPL
                },
            );
        }
        let at = |o: usize| (REMOTE_SEQ + 1 + o).0 as u32;
        assert_eq!(
            last.unwrap().sack_ranges,
            [
                Some((at(20), at(24))),
                Some((at(4), at(8))),
                Some((at(12), at(16)))
            ]
        );
    }

    #[test]
    fn test_fast_retransmit_duplicate_detection_with_data() {
        let mut s = socket_established();

        s.send_slice(b"abc").unwrap(); // This is lost
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        // Normal ACK of previously received segment
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // First duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // Second duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );

        assert_eq!(s.local_rx_dup_acks, 2, "duplicate ACK counter is not set");

        // This packet has content, hence should not be detected
        // as a duplicate ACK and should reset the duplicate ACK count
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"xxxxxx"[..],
                ..SEND_TEMPL
            }
        );

        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 3,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is not reset when receiving data"
        );
    }

    #[test]
    fn test_fast_retransmit_duplicate_detection_with_window_update() {
        let mut s = socket_established();

        s.send_slice(b"abc").unwrap(); // This is lost
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        // Normal ACK of previously received segment
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // First duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // Second duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );

        assert_eq!(s.local_rx_dup_acks, 2, "duplicate ACK counter is not set");

        // This packet has a window update, hence should not be detected
        // as a duplicate ACK and should reset the duplicate ACK count
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 400,
                ..SEND_TEMPL
            }
        );

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is not reset when receiving a window update"
        );
    }

    #[test]
    fn test_fast_retransmit_duplicate_detection() {
        let mut s = socket_established();
        s.remote_mss = 6;

        // Normal ACK of previously received segment
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // First duplicate, should not be counted as there is nothing to resend
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is set but wound not transmit data"
        );

        // Send a long string of text divided into several packets
        // because of small remote_mss
        s.send_slice(b"xxxxxxyyyyyywwwwwwzzzzzz").unwrap();

        // This packet is reordered in network
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"xxxxxx"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1005, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"yyyyyy"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (6 * 2),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"wwwwww"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1015, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (6 * 3),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"zzzzzz"[..],
            ..RECV_TEMPL
        }));

        // First duplicate ACK
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        // Second duplicate ACK
        send!(s, time 1055, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        // Reordered packet arrives which should reset duplicate ACK count
        send!(s, time 1060, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + (6 * 3)),
            ..SEND_TEMPL
        });

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is not reset when receiving ACK which updates send window"
        );

        // ACK all received segments
        send!(s, time 1120, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + (6 * 4)),
            ..SEND_TEMPL
        });
    }

    #[test]
    fn test_fast_retransmit_dup_acks_counter() {
        let mut s = socket_established();

        s.send_slice(b"abc").unwrap(); // This is lost
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // A lot of retransmits happen here
        s.local_rx_dup_acks = u8::MAX - 1;

        // Send 3 more ACKs, which could overflow local_rx_dup_acks,
        // but intended behaviour is that we saturate the bounds
        // of local_rx_dup_acks
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        assert_eq!(
            s.local_rx_dup_acks,
            u8::MAX,
            "duplicate ACK count should not overflow but saturate"
        );
    }

    #[test]
    fn test_fast_retransmit_zero_window() {
        let mut s = socket_established();

        send!(s, time 1000, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        s.send_slice(b"abc").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        // 3 dup acks
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 0, // boom
            ..SEND_TEMPL
        });

        // even though we're in "fast retransmit", we shouldn't
        // force-send anything because the remote's window is full.
        recv_nothing!(s);
    }

    #[test]
    fn test_retransmit_exponential_backoff() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));

        let expected_retransmission_instant = s.rtte.retransmission_timeout().total_millis() as i64;
        recv_nothing!(s, time expected_retransmission_instant - 1);
        recv!(s, time expected_retransmission_instant, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));

        // "current time" is expected_retransmission_instant, and we want to wait 2 * retransmission timeout
        let expected_retransmission_instant = 3 * expected_retransmission_instant;

        recv_nothing!(s, time expected_retransmission_instant - 1);
        recv!(s, time expected_retransmission_instant, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_data_retransmit_ack_more_than_expected() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"aaaaaabbbbbbcccccc").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaaaaa"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"bbbbbb"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 12,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"cccccc"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);

        recv_nothing!(s, time 50);

        // retransmit timer expires, we want to retransmit all 3 packets
        // but we only manage to retransmit 2 (due to e.g. lack of device buffer space)
        assert!(s.timer.is_retransmit());
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaaaaa"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"bbbbbb"[..],
            ..RECV_TEMPL
        }));

        // ack first packet.
        send!(
            s,
            time 3000,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );

        // this should keep retransmit timer on, because there's
        // still unacked data.
        assert!(s.timer.is_retransmit());

        // ack all three packets.
        // This might confuse the TCP stack because after the retransmit
        // it "thinks" the 3rd packet hasn't been transmitted yet, but it is getting acked.
        send!(
            s,
            time 3000,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 18),
                ..SEND_TEMPL
            }
        );

        // this should exit retransmit mode.
        assert!(!s.timer.is_retransmit());
        // and consider all data ACKed.
        assert!(s.tx_buffer.is_empty());
        recv_nothing!(s, time 5000);
    }

    #[test]
    fn test_retransmit_fin() {
        let mut s = socket_established();
        s.close();
        recv!(s, time 0, Ok(TcpRepr {
            control: TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));

        recv_nothing!(s, time 999);
        recv!(s, time 1000, Ok(TcpRepr {
            control: TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_retransmit_fin_wait() {
        let mut s = socket_fin_wait_1();
        // we send FIN
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        // remote also sends FIN, does NOT ack ours.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // we ack it
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::None,
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 2),
                ..RECV_TEMPL
            }]
        );

        // we haven't got an ACK for our FIN, we should retransmit.
        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 2),
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 2),
                ..RECV_TEMPL
            }]
        );
    }

    // =========================================================================================//
    // Tests for window management.
    // =========================================================================================//

    #[test]
    fn test_maximum_segment_size() {
        let mut s = socket_listen();
        s.tx_buffer = SocketBuffer::new(vec![0; 32767]);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(1000),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 32767,
                ..SEND_TEMPL
            }
        );
        s.send_slice(&[0; 1200][..]).unwrap();
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &[0; 1000][..],
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_recv_out_of_recv_win() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        s.remote_mss = 32;

        // No ACKs are sent due to the ACK delay.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; 32],
                ..SEND_TEMPL
            }
        );
        recv_nothing!(s);

        // RMSS+1 bytes of data has been received, so ACK is sent without delay.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 33,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; 1],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 34),
                window_len: 31,
                ..RECV_TEMPL
            })
        );

        // This frees up a byte in the receive buffer. However, the remote shouldn't be aware of
        // this since no ACKs are sent.
        s.recv_slice(&mut [0; 1]).unwrap();
        recv_nothing!(s);

        // Now, if the remote wants to send one byte outside of the receive window that we
        // previously advertised, it should not succeed.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 34,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; 32],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 65),
                window_len: 1, // The last byte isn't accepted.
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_close_wait_no_window_update() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[1, 2, 3, 4],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);

        // we ack the FIN, with the reduced window size.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 6),
                window_len: 60,
                ..RECV_TEMPL
            })
        );

        let rx_buf = &mut [0; 32];
        assert_eq!(s.recv_slice(rx_buf), Ok(4));

        // check that we do NOT send a window update even if it has changed.
        recv_nothing!(s);
    }

    #[test]
    fn test_time_wait_no_window_update() {
        let mut s = socket_fin_wait_2();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2),
                payload: &[1, 2, 3, 4],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);

        // we ack the FIN, with the reduced window size.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 6),
                window_len: 60,
                ..RECV_TEMPL
            })
        );

        let rx_buf = &mut [0; 32];
        assert_eq!(s.recv_slice(rx_buf), Ok(4));

        // check that we do NOT send a window update even if it has changed.
        recv_nothing!(s);
    }

    // =========================================================================================//
    // Tests for flow control.
    // =========================================================================================//

    #[test]
    fn test_psh_transmit() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }), exact);
    }

    #[test]
    fn test_psh_receive() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_ack() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"123456"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_zero_window_fin() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        s.ack_delay = None;

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );

        // Even though the sequence space for the FIN itself is outside the window,
        // it is not data, so FIN must be accepted when window full.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[],
                control: TcpControl::Fin,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);

        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 7),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_ack_on_window_growth() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s, time 0);
        s.recv(|buffer| {
            assert_eq!(&buffer[..3], b"abc");
            (3, ())
        })
        .unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 6),
            window_len: 3,
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);
        s.recv(|buffer| {
            assert_eq!(buffer, b"def");
            (buffer.len(), ())
        })
        .unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 6),
            window_len: 6,
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_window_update_with_delay_ack() {
        let mut s = socket_established_with_buffer_sizes(6, 6);
        s.ack_delay = Some(Duration::from_millis(10));

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 5);

        s.recv(|buffer| {
            assert_eq!(&buffer[..2], b"ab");
            (2, ())
        })
        .unwrap();
        recv!(
            s,
            time 5,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 2,
                ..RECV_TEMPL
            })
        );

        s.recv(|buffer| {
            assert_eq!(&buffer[..1], b"c");
            (1, ())
        })
        .unwrap();
        recv_nothing!(s, time 5);

        s.recv(|buffer| {
            assert_eq!(&buffer[..1], b"d");
            (1, ())
        })
        .unwrap();
        recv!(
            s,
            time 5,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 4,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_fill_peer_window() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        recv!(
            s,
            [
                TcpRepr {
                    seq_number: LOCAL_SEQ + 1,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: &b"abcdef"[..],
                    ..RECV_TEMPL
                },
                TcpRepr {
                    seq_number: LOCAL_SEQ + 1 + 6,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: &b"123456"[..],
                    ..RECV_TEMPL
                },
                TcpRepr {
                    seq_number: LOCAL_SEQ + 1 + 6 + 6,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: &b"!@#$%^"[..],
                    ..RECV_TEMPL
                }
            ]
        );
    }

    #[test]
    fn test_announce_window_after_read() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 3,
                ..RECV_TEMPL
            }]
        );
        // Test that `dispatch` updates `remote_last_win`
        assert_eq!(s.remote_last_win, s.rx_buffer.window() as u16);
        s.recv(|buffer| (buffer.len(), ())).unwrap();
        assert!(s.window_to_update());
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 6,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.remote_last_win, s.rx_buffer.window() as u16);
        // Provoke immediate ACK to test that `process` updates `remote_last_win`
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"def"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 6,
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 9),
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.remote_last_win, s.rx_buffer.window() as u16);
        s.recv(|buffer| (buffer.len(), ())).unwrap();
        assert!(s.window_to_update());
    }

    // =========================================================================================//
    // Tests for zero-window probes.
    // =========================================================================================//

    #[test]
    fn test_zero_window_probe_enter_on_win_update() {
        let mut s = socket_established();

        assert!(!s.timer.is_zero_window_probe());

        s.send_slice(b"abcdef123456!@#$%^").unwrap();

        assert!(!s.timer.is_zero_window_probe());

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        assert!(s.timer.is_zero_window_probe());
    }

    #[test]
    fn test_zero_window_probe_enter_on_send() {
        let mut s = socket_established();

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        assert!(!s.timer.is_zero_window_probe());

        s.send_slice(b"abcdef123456!@#$%^").unwrap();

        assert!(s.timer.is_zero_window_probe());
    }

    #[test]
    fn test_zero_window_probe_exit() {
        let mut s = socket_established();

        s.send_slice(b"abcdef123456!@#$%^").unwrap();

        assert!(!s.timer.is_zero_window_probe());

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        assert!(s.timer.is_zero_window_probe());

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 6,
                ..SEND_TEMPL
            }
        );

        assert!(!s.timer.is_zero_window_probe());
    }

    #[test]
    fn test_zero_window_probe_exit_ack() {
        let mut s = socket_established();

        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        send!(
            s,
            time 1010,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2),
                window_len: 6,
                ..SEND_TEMPL
            }
        );

        recv!(
            s,
            time 1010,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"bcdef1"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_probe_backoff_nack_reply() {
        let mut s = socket_established();
        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            time 1100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            time 3100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 6999);
        recv!(
            s,
            time 7000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_probe_backoff_no_reply() {
        let mut s = socket_established();
        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_probe_shift() {
        let mut s = socket_established();

        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        // ack the ZWP byte, but still advertise zero window.
        // this should restart the ZWP timer.
        send!(
            s,
            time 3100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        // ZWP should be sent at 3100+1000 = 4100
        recv_nothing!(s, time 4099);
        recv!(
            s,
            time 4100,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"b"[..],
                ..RECV_TEMPL
            }]
        );
    }

    // =========================================================================================//
    // Tests for timeouts.
    // =========================================================================================//

    #[test]
    fn test_listen_timeout() {
        let mut s = socket_listen();
        s.set_timeout(Some(Duration::from_millis(100)));
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
    }

    #[test]
    fn test_connect_timeout() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        s.set_timeout(Some(Duration::from_millis(100)));
        recv!(s, time 150, Ok(TcpRepr {
            control:    TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: None,
            max_seg_size: Some(BASE_MSS),
            window_scale: Some(0),
            sack_permitted: true,
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::SynSent);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(250))
        );
        recv!(s, time 250, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(TcpSeqNumber(0)),
            window_scale: None,
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_timeout() {
        let mut s = socket_established();
        s.set_timeout(Some(Duration::from_millis(2000)));
        recv_nothing!(s, time 250);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(2250))
        );
        s.send_slice(b"abcdef").unwrap();
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
        recv!(s, time 255, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(1255))
        );
        recv!(s, time 1255, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(2255))
        );
        recv!(s, time 2255, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_keep_alive_timeout() {
        let mut s = socket_established();
        s.set_keep_alive(Some(Duration::from_millis(50)));
        s.set_timeout(Some(Duration::from_millis(100)));
        recv!(s, time 100, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 100);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(150))
        );
        send!(s, time 105, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(155))
        );
        recv!(s, time 155, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 155);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(205))
        );
        recv_nothing!(s, time 200);
        recv!(s, time 205, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 205);
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_fin_wait_1_timeout() {
        let mut s = socket_fin_wait_1();
        s.set_timeout(Some(Duration::from_millis(1000)));
        recv!(s, time 100, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        recv!(s, time 1100, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1 + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_last_ack_timeout() {
        let mut s = socket_last_ack();
        s.set_timeout(Some(Duration::from_millis(1000)));
        recv!(s, time 100, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            ..RECV_TEMPL
        }));
        recv!(s, time 1100, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1 + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_closed_timeout() {
        let mut s = socket_established();
        s.set_timeout(Some(Duration::from_millis(200)));
        s.remote_last_ts = Some(Instant::from_millis(100));
        s.abort();
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
        recv!(s, time 100, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
    }

    // =========================================================================================//
    // Tests for keep-alive.
    // =========================================================================================//

    #[test]
    fn test_responds_to_keep_alive() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_sends_keep_alive() {
        let mut s = socket_established();
        s.set_keep_alive(Some(Duration::from_millis(100)));

        // drain the forced keep-alive packet
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));

        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(100))
        );
        recv_nothing!(s, time 95);
        recv!(s, time 100, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));

        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(200))
        );
        recv_nothing!(s, time 195);
        recv!(s, time 200, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));

        send!(s, time 250, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(350))
        );
        recv_nothing!(s, time 345);
        recv!(s, time 350, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"\x00"[..],
            ..RECV_TEMPL
        }));
    }

    // =========================================================================================//
    // Tests for time-to-live configuration.
    // =========================================================================================//

    #[test]
    fn test_set_hop_limit() {
        let mut s = socket_syn_received();

        s.set_hop_limit(Some(0x2a));
        assert_eq!(
            s.socket.dispatch(&mut s.cx, |_, (ip_repr, _)| {
                assert_eq!(ip_repr.hop_limit(), 0x2a);
                Ok::<_, ()>(())
            }),
            Ok(())
        );

        // assert that user-configurable settings are kept,
        // see https://github.com/smoltcp-rs/smoltcp/issues/601.
        s.reset();
        assert_eq!(s.hop_limit(), Some(0x2a));
    }

    #[test]
    #[should_panic(expected = "the time-to-live value of a packet must not be zero")]
    fn test_set_hop_limit_zero() {
        let mut s = socket_syn_received();
        s.set_hop_limit(Some(0));
    }

    // =========================================================================================//
    // Tests for reassembly.
    // =========================================================================================//

    #[test]
    fn test_out_of_order() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"def"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        s.recv(|buffer| {
            assert_eq!(buffer, b"");
            (buffer.len(), ())
        })
        .unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            })
        );
        s.recv(|buffer| {
            assert_eq!(buffer, b"abcdef");
            (buffer.len(), ())
        })
        .unwrap();
    }

    #[test]
    fn test_buffer_wraparound_rx() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        s.recv(|buffer| {
            assert_eq!(buffer, b"abc");
            (buffer.len(), ())
        })
        .unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"defghi"[..],
                ..SEND_TEMPL
            }
        );
        let mut data = [0; 6];
        assert_eq!(s.recv_slice(&mut data[..]), Ok(6));
        assert_eq!(data, &b"defghi"[..]);
    }

    #[test]
    fn test_buffer_wraparound_tx() {
        let mut s = socket_established();
        s.set_nagle_enabled(false);

        s.tx_buffer = SocketBuffer::new(vec![b'.'; 9]);
        assert_eq!(s.send_slice(b"xxxyyy"), Ok(6));
        assert_eq!(s.tx_buffer.dequeue_many(3), &b"xxx"[..]);
        assert_eq!(s.tx_buffer.len(), 3);

        // "abcdef" not contiguous in tx buffer
        assert_eq!(s.send_slice(b"abcdef"), Ok(6));
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"yyyabc"[..],
                ..RECV_TEMPL
            })
        );
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"def"[..],
                ..RECV_TEMPL
            })
        );
    }

    // =========================================================================================//
    // Tests for graceful vs ungraceful rx close
    // =========================================================================================//

    #[test]
    fn test_rx_close_fin() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::Finished));
    }

    #[test]
    fn test_rx_close_fin_in_fin_wait_1() {
        let mut s = socket_fin_wait_1();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::Finished));
    }

    #[test]
    fn test_rx_close_fin_in_fin_wait_2() {
        let mut s = socket_fin_wait_2();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::Finished));
    }

    #[test]
    fn test_rx_close_fin_with_hole() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"ghi"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 61,
                ..RECV_TEMPL
            })
        );
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        s.recv(|data| {
            assert_eq!(data, b"");
            (0, ())
        })
        .unwrap();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 9,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // Error must be `Illegal` even if we've received a FIN,
        // because we are missing data.
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::InvalidState));
    }

    #[test]
    fn test_rx_close_rst() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::InvalidState));
    }

    #[test]
    fn test_rx_close_rst_with_hole() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"ghi"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 61,
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 9,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::InvalidState));
    }

    // =========================================================================================//
    // Tests for delayed ACK
    // =========================================================================================//

    #[test]
    fn test_delayed_ack() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        // After 10ms, it is sent.
        recv!(s, time 11, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 3),
            window_len: 61,
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_delayed_ack_win() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        // Reading the data off the buffer should cause a window update.
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        // However, no ACK or window update is immediately sent.
        recv_nothing!(s);

        // After 10ms, it is sent.
        recv!(s, time 11, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 3),
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_delayed_ack_reply() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        s.send_slice(&b"xyz"[..]).unwrap();

        // Writing data to the socket causes ACK to not be delayed,
        // because it is immediately sent with the data.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                payload: &b"xyz"[..],
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_delayed_ack_every_rmss() {
        let mut s = socket_established_with_buffer_sizes(DEFAULT_MSS * 2, DEFAULT_MSS * 2);
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; DEFAULT_MSS - 1],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + (DEFAULT_MSS - 1),
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + DEFAULT_MSS,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        // RMSS+1 bytes of data has been received, so ACK is sent without delay.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + (DEFAULT_MSS + 1)),
                window_len: (DEFAULT_MSS - 1) as u16,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_delayed_ack_every_rmss_or_more() {
        let mut s = socket_established_with_buffer_sizes(DEFAULT_MSS * 2, DEFAULT_MSS * 2);
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; DEFAULT_MSS],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + DEFAULT_MSS,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + (DEFAULT_MSS + 1),
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"b"[..],
                ..SEND_TEMPL
            }
        );

        // RMSS+2 bytes of data has been received, so ACK is sent without delay.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + (DEFAULT_MSS + 2)),
                window_len: (DEFAULT_MSS - 2) as u16,
                ..RECV_TEMPL
            })
        );
    }

    // =========================================================================================//
    // Tests for Nagle's Algorithm
    // =========================================================================================//

    #[test]
    fn test_nagle() {
        let mut s = socket_established();
        s.remote_mss = 6;

        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );

        // If there's data in flight, full segments get sent.
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                ..RECV_TEMPL
            }]
        );

        s.send_slice(b"aaabbbccc").unwrap();
        // If there's data in flight, not-full segments don't get sent.
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"aaabbb"[..],
                ..RECV_TEMPL
            }]
        );

        // Data gets ACKd, so there's no longer data in flight
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 6 + 6),
                ..SEND_TEMPL
            }
        );

        // Now non-full segment gets sent.
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 + 6 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"ccc"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_final_packet_in_stream_doesnt_wait_for_nagle() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef0").unwrap();
        s.socket.close();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"0"[..],
            ..RECV_TEMPL
        }), exact);
    }

    // =========================================================================================//
    // Tests for packet filtering.
    // =========================================================================================//

    #[test]
    fn test_doesnt_accept_wrong_port() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();

        let tcp_repr = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            dst_port: LOCAL_PORT + 1,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));

        let tcp_repr = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            src_port: REMOTE_PORT + 1,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
    }

    #[test]
    fn test_doesnt_accept_wrong_ip() {
        let mut s = socket_established();

        let tcp_repr = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        };

        let ip_repr = IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        });
        assert!(s.socket.accepts(&mut s.cx, &ip_repr, &tcp_repr));

        let ip_repr_wrong_src = IpReprIpvX(IpvXRepr {
            src_addr: OTHER_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        });
        assert!(!s.socket.accepts(&mut s.cx, &ip_repr_wrong_src, &tcp_repr));

        let ip_repr_wrong_dst = IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: OTHER_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        });
        assert!(!s.socket.accepts(&mut s.cx, &ip_repr_wrong_dst, &tcp_repr));
    }

    // =========================================================================================//
    // Timer tests
    // =========================================================================================//

    #[test]
    fn test_timer_retransmit() {
        const RTO: Duration = Duration::from_millis(100);
        let mut r = Timer::new();
        assert!(!r.should_retransmit(Instant::from_secs(1)));
        r.set_for_retransmit(Instant::from_millis(1000), RTO);
        assert!(!r.should_retransmit(Instant::from_millis(1000)));
        assert!(!r.should_retransmit(Instant::from_millis(1050)));
        assert!(r.should_retransmit(Instant::from_millis(1101)));
        r.set_for_retransmit(Instant::from_millis(1101), RTO);
        assert!(!r.should_retransmit(Instant::from_millis(1101)));
        assert!(!r.should_retransmit(Instant::from_millis(1150)));
        assert!(!r.should_retransmit(Instant::from_millis(1200)));
        assert!(r.should_retransmit(Instant::from_millis(1301)));
        r.set_for_idle(Instant::from_millis(1301), None);
        assert!(!r.should_retransmit(Instant::from_millis(1350)));
    }

    #[test]
    fn test_rtt_estimator() {
        let mut r = RttEstimator::default();

        let rtos = &[
            6000, 5000, 4252, 3692, 3272, 2956, 2720, 2540, 2408, 2308, 2232, 2176, 2132, 2100,
            2076, 2060, 2048, 2036, 2028, 2024, 2020, 2016, 2012, 2012,
        ];

        for &rto in rtos {
            r.sample(2000);
            assert_eq!(r.retransmission_timeout(), Duration::from_millis(rto));
        }
    }

    /// MESHHARBOR PATCH: only a timeout backs the RTO off; loss events that are
    /// not timeouts keep it and SRTT.
    #[test]
    fn test_rtt_estimator_fast_retransmit_keeps_the_rto() {
        let mut r = RttEstimator::default();
        r.sample(2000);
        for _ in 0..3 {
            r.on_fast_retransmit();
        }
        assert_eq!(r.retransmission_timeout(), Duration::from_millis(6000));
        assert!(r.have_measurement, "three loss events keep SRTT");
        r.on_retransmit(true);
        assert_eq!(r.retransmission_timeout(), Duration::from_millis(12000));
    }

    /// MESHHARBOR PATCH: a thin stream's timeouts keep the RTO while the
    /// expired timers add up to less than `linear_ms`; after that, without
    /// it, and for a stream that is not thin, every timeout doubles it. A new
    /// RTT sample starts the window again.
    #[test]
    fn test_rtt_estimator_linear_timeouts_for_a_thin_stream() {
        let mut r = RttEstimator {
            linear_ms: 12_000,
            ..RttEstimator::default()
        };
        r.sample(2000);
        assert_eq!(r.retransmission_timeout(), Duration::from_millis(6000));
        r.on_retransmit(true);
        r.on_retransmit(true);
        assert_eq!(r.retransmission_timeout(), Duration::from_millis(6000));
        r.on_retransmit(true);
        assert_eq!(r.retransmission_timeout(), Duration::from_millis(12000));
        r.sample(2000);
        r.on_retransmit(true);
        assert_eq!(
            r.retransmission_timeout(),
            Duration::from_millis(6000),
            "a new sample restores the window"
        );

        let mut bulk = RttEstimator {
            linear_ms: 12_000,
            ..RttEstimator::default()
        };
        bulk.sample(2000);
        bulk.on_retransmit(false);
        assert_eq!(bulk.retransmission_timeout(), Duration::from_millis(12000));

        let mut stock = RttEstimator::default();
        stock.sample(2000);
        stock.on_retransmit(true);
        assert_eq!(stock.retransmission_timeout(), Duration::from_millis(12000));
    }

    /// MESHHARBOR PATCH: end to end on a socket: with a linear window of two
    /// RTOs a thin stream resends at RTO, 2 x RTO and 3 x RTO, then backs off.
    #[test]
    fn test_retransmit_linear_then_exponential_backoff() {
        let mut s = socket_established();
        let window = s.rtte.retransmission_timeout() * 2;
        s.set_linear_timeouts(window);
        s.send_slice(b"abcdef").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        let rto = s.rtte.retransmission_timeout().total_millis() as i64;
        for expiry in [rto, 2 * rto, 3 * rto] {
            recv_nothing!(s, time expiry - 1);
            recv!(s, time expiry, Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload:    &b"abcdef"[..],
                ..RECV_TEMPL
            }));
        }
        // The third expiry was past the window: the next one is 2 x RTO on.
        recv_nothing!(s, time 5 * rto - 1);
        recv!(s, time 5 * rto, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
    }

    /// MESHHARBOR PATCH: `set_min_rto` lowers the floor under a computed RTO,
    /// keeps 1 s before the first sample (RFC 6298 2.1), survives a reset.
    #[test]
    fn test_min_rto_floor() {
        let mut s = socket_established();
        s.set_min_rto(Duration::from_millis(200));
        assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(1000));
        s.rtte.sample(50);
        assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(200));
        s.reset();
        s.rtte.sample(50);
        assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(200));
        let mut d = socket_established();
        d.rtte.sample(50);
        assert_eq!(d.rtte.retransmission_timeout(), Duration::from_millis(1000));
    }

    #[test]
    fn test_set_get_congestion_control() {
        let mut s = socket_established();

        #[cfg(feature = "socket-tcp-reno")]
        {
            s.set_congestion_control(CongestionControl::Reno);
            assert_eq!(s.congestion_control(), CongestionControl::Reno);
        }

        #[cfg(feature = "socket-tcp-cubic")]
        {
            s.set_congestion_control(CongestionControl::Cubic);
            assert_eq!(s.congestion_control(), CongestionControl::Cubic);
        }

        #[cfg(feature = "socket-tcp-bbr")]
        {
            s.set_congestion_control(CongestionControl::Bbr);
            assert_eq!(s.congestion_control(), CongestionControl::Bbr);
        }

        s.set_congestion_control(CongestionControl::None);
        assert_eq!(s.congestion_control(), CongestionControl::None);
    }

    // =========================================================================================//
    // Timestamp tests
    // =========================================================================================//

    #[test]
    fn test_tsval_established_connection() {
        let mut s = socket_established();
        s.set_tsval_generator(Some(|| 1));

        assert!(s.timestamp_enabled());

        // First roundtrip after establishing.
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.tx_buffer.len(), 6);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                timestamp: Some(TcpTimestampRepr::new(500, 1)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
        // Second roundtrip.
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                timestamp: Some(TcpTimestampRepr::new(1, 500)),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
    }

    #[test]
    fn test_tsval_disabled_in_remote_client() {
        let mut s = socket_listen();
        s.set_tsval_generator(Some(|| 1));
        assert!(s.timestamp_enabled());
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        assert!(!s.timestamp_enabled());
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_tsval_disabled_in_local_server() {
        let mut s = socket_listen();
        // s.set_timestamp(false); // commented to alert if the default state changes
        assert!(!s.timestamp_enabled());
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                timestamp: Some(TcpTimestampRepr::new(500, 0)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        assert!(!s.timestamp_enabled());
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_tsval_disabled_in_remote_server() {
        let mut s = socket();
        s.set_tsval_generator(Some(|| 1));
        assert!(s.timestamp_enabled());
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                timestamp: None,
                ..SEND_TEMPL
            }
        );
        assert!(!s.timestamp_enabled());
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                timestamp: None,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_tsval_disabled_in_local_client() {
        let mut s = socket();
        // s.set_timestamp(false); // commented to alert if the default state changes
        assert!(!s.timestamp_enabled());
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                timestamp: Some(TcpTimestampRepr::new(500, 0)),
                ..SEND_TEMPL
            }
        );
        assert!(!s.timestamp_enabled());
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                timestamp: None,
                ..RECV_TEMPL
            }]
        );
    }

    // =========================================================================================//
    // Tests for source IP address change.
    // =========================================================================================//

    #[test]
    fn test_established_close_on_src_ip_change() {
        let mut s = socket_established();

        // Verify socket is working normally
        s.send_slice(b"abc").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abc"[..],
                ..RECV_TEMPL
            }]
        );

        // Simulate interface IP change - remove the socket's source IP
        // and add a different one.
        let mut new_addrs = heapless::Vec::<IpCidr, IFACE_MAX_ADDR_COUNT>::new();
        new_addrs.push(IpCidr::new(OTHER_ADDR.into(), 24)).unwrap();
        s.cx.set_ip_addrs(new_addrs);

        // The socket's source IP is no longer on the interface.
        // When dispatch() runs, it should detect this and reset the socket
        // silently (no RST sent, since that would use the invalid source IP).
        s.send_slice(b"def").unwrap();
        recv_nothing!(s);
        assert_eq!(s.state, State::Closed);
    }

    #[cfg(all(
        feature = "socket-tcp-bbr",
        feature = "socket-tcp-rack",
        feature = "socket-tcp-tlp",
    ))]
    #[test]
    fn test_rack_timer_loss_delivers_loss_sample_to_bbr() {
        let mut s = socket_established_with_buffer_sizes(65536, 65536);
        s.remote_mss = 1000;
        s.remote_win_len = 65535;
        s.remote_has_sack = true;
        s.set_nagle_enabled(false);
        s.set_congestion_control(CongestionControl::Bbr);
        s.congestion_controller.inner_mut().set_mss(1000);
        s.set_pacing_enabled(true);
        s.set_sack_recovery_enabled(true);
        s.set_rack_enabled(true);
        s.set_tlp_enabled(true);
        s.set_min_rto(Duration::from_millis(200));

        // Warm up 40ms RTT & 250 KB/s delivery rate (10 segments at t=0, ACKed at t=40ms)
        // so RACK has `min_rtt = 40ms` (`reo_wnd = 10ms`) and BBR paces >700 KB/s.
        let warmup = [0x11u8; 10_000];
        s.send_slice(&warmup).unwrap();
        for i in 0..10usize {
            recv(&mut s, Instant::from_millis(0), |res| {
                let repr = res.unwrap();
                assert_eq!(repr.seq_number, LOCAL_SEQ + 1 + i * 1000);
                assert_eq!(repr.payload.len(), 1000);
            });
        }
        let base = LOCAL_SEQ + 1 + 10_000;
        send!(
            s,
            time 40,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(base),
                window_len: 65535,
                ..SEND_TEMPL
            }
        );

        // Send 4 segments spaced 2ms apart (< 10ms reo_wnd) at t=100,102,104,106ms.
        let burst = [0x22u8; 4000];
        s.send_slice(&burst).unwrap();
        for i in 0..4usize {
            let t = Instant::from_millis(100 + (i as i64) * 2);
            recv(&mut s, t, |res| {
                let repr = res.unwrap();
                assert_eq!(repr.seq_number, base + i * 1000);
                assert_eq!(repr.payload.len(), 1000);
            });
        }

        // SACK only segment 4 at t=146ms: seg 1..3 are within reo_wnd (6ms < 10ms),
        // so RACK arms reorder_deadline at t=100+40+10=150ms instead of marking lost now.
        send!(
            s,
            time 146,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(base),
                window_len: 65535,
                sack_ranges: [
                    Some(((base + 3000).0 as u32, (base + 4000).0 as u32)),
                    None,
                    None,
                ],
                ..SEND_TEMPL
            }
        );
        assert!(s.recovery_point.is_none());
        assert_eq!(s.rack.reorder_deadline, Some(Instant::from_millis(150)));
        let cwnd_before = s.congestion_controller.inner().window();
        if let congestion::AnyController::Bbr(b) = &s.congestion_controller {
            assert!(!b.in_recovery());
        } else {
            panic!("expected BBR controller");
        }

        // At t=150ms RACK reorder timer marks seg 1 lost -> must feed loss-only RateSample
        // to BBR so BBR enters packet conservation immediately and retransmits seg 1.
        recv(&mut s, Instant::from_millis(150), |res| {
            let repr = res.unwrap();
            assert_eq!(repr.seq_number, base);
            assert_eq!(repr.payload.len(), 1000);
        });
        assert!(s.recovery_point.is_some());
        let cwnd_after_first = s.congestion_controller.inner().window();
        if let congestion::AnyController::Bbr(b) = &s.congestion_controller {
            assert!(
                b.in_recovery(),
                "timer-triggered RACK loss must transition BBR into recovery"
            );
            assert!(
                b.packet_conservation(),
                "timer-triggered RACK loss must enable BBR packet conservation"
            );
        } else {
            panic!("expected BBR controller");
        }
        assert!(
            cwnd_after_first < cwnd_before,
            "BBR cwnd must contract into packet conservation on timer loss ({cwnd_after_first} vs {cwnd_before})"
        );
        assert_eq!(cwnd_after_first, 3000); // in_flight (2000: seg 2+3) + 1 MSS (1000)

        // At t=152ms seg 2's reorder timer expires while already in recovery -> must deliver
        // another loss-only RateSample so BBR reduces cwnd by newly_lost (1000).
        recv_nothing!(s, time 152);
        let cwnd_after_second = s.congestion_controller.inner().window();
        assert_eq!(
            cwnd_after_second,
            cwnd_after_first - 1000,
            "additional timer-triggered RACK loss during recovery must account in BBR cwnd"
        );
    }

    #[cfg(all(
        feature = "socket-tcp-bbr",
        feature = "socket-tcp-rack",
        feature = "socket-tcp-tlp",
    ))]
    #[test]
    fn test_tlp_retransmission_does_not_contaminate_rtt_or_fresh_rtt_gate() {
        let mut s = socket_established_with_buffer_sizes(65536, 65536);
        s.remote_mss = 1000;
        s.remote_win_len = 65535;
        s.remote_has_sack = true;
        s.set_nagle_enabled(false);
        s.set_congestion_control(CongestionControl::Bbr);
        s.congestion_controller.inner_mut().set_mss(1000);
        s.set_pacing_enabled(true);
        s.set_sack_recovery_enabled(true);
        s.set_rack_enabled(true);
        s.set_tlp_enabled(true);
        s.set_min_rto(Duration::from_millis(200));

        // Establish 40ms SRTT on segment 1.
        let seg = [0x33u8; 1000];
        s.send_slice(&seg).unwrap();
        recv(&mut s, Instant::from_millis(0), |res| {
            assert_eq!(res.unwrap().seq_number, LOCAL_SEQ + 1);
        });
        let base = LOCAL_SEQ + 1 + 1000;
        send!(
            s,
            time 40,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(base),
                window_len: 65535,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.rtte.srtt, 40);

        // Send tail segment 2 at t=40ms (arming rtte.timestamp and TLP PTO = 2*40+10 = 90ms).
        s.send_slice(&seg).unwrap();
        recv(&mut s, Instant::from_millis(40), |res| {
            let repr = res.unwrap();
            assert_eq!(repr.seq_number, base);
            assert_eq!(repr.payload.len(), 1000);
        });
        assert!(s.rtte.timestamp.is_some());
        assert_eq!(s.tlp.deadline, Some(Instant::from_millis(130)));

        // Segment 2 is dropped; TLP retransmits it at t=130ms -> MUST clear rtte.timestamp!
        recv(&mut s, Instant::from_millis(130), |res| {
            let repr = res.unwrap();
            assert_eq!(repr.seq_number, base);
            assert_eq!(repr.payload.len(), 1000);
        });
        assert!(
            s.rtte.timestamp.is_none(),
            "TLP retransmission must clear pending ambiguous RTT sample (Karn's algorithm)"
        );

        // Probe ACK arrives at t=170ms (130ms after original send):
        // must NOT contaminate SRTT with PTO and must NOT clear TLP's needs_fresh_rtt gate.
        send!(
            s,
            time 170,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(base + 1000),
                window_len: 65535,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.rtte.srtt, 40, "SRTT must not be contaminated by TLP PTO");
        assert!(
            s.tlp.needs_fresh_rtt,
            "ambiguous TLP probe ACK must not falsely satisfy TLP's fresh-RTT gate"
        );

        // Sending segment 3 must keep TLP disarmed until a fresh unambiguous RTT arrives.
        s.send_slice(&seg).unwrap();
        recv(&mut s, Instant::from_millis(170), |res| {
            assert_eq!(res.unwrap().seq_number, base + 1000);
        });
        assert!(s.tlp.deadline.is_none());

        // Fresh ACK for non-retransmitted segment 3 clears needs_fresh_rtt.
        send!(
            s,
            time 210,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(base + 2000),
                window_len: 65535,
                ..SEND_TEMPL
            }
        );
        assert!(!s.tlp.needs_fresh_rtt);
        assert_eq!(s.rtte.srtt, 40);
    }

    #[cfg(feature = "socket-tcp-bbr")]
    #[test]
    fn test_bbr_respects_set_pacing_enabled_false() {
        let mut s = socket_established_with_buffer_sizes(65536, 65536);
        s.remote_mss = 1000;
        s.set_congestion_control(CongestionControl::Bbr);
        s.congestion_controller.inner_mut().set_mss(1000);
        s.rtte.sample(40);
        let rtt = s.rtte;
        s.congestion_controller
            .inner_mut()
            .on_ack(Instant::from_millis(40), 1000, &rtt);

        s.set_pacing_enabled(true);
        assert!(
            s.pacing_rate().is_some(),
            "BBR with pacing enabled must report its pacing rate"
        );

        s.set_pacing_enabled(false);
        assert!(
            s.pacing_rate().is_none(),
            "pacing_rate() must honor set_pacing_enabled(false) even when CC is BBR"
        );
    }

    #[cfg(all(feature = "socket-tcp-bbr", feature = "socket-tcp-rack"))]
    #[test]
    fn test_app_limited_flight_matches_with_rack_on_and_off() {
        let mk = |rack_on: bool, sack_on: bool| {
            let mut s = socket_established_with_buffer_sizes(65536, 65536);
            s.remote_mss = 1000;
            s.remote_win_len = 65535;
            s.remote_has_sack = sack_on;
            s.set_nagle_enabled(false);
            s.set_congestion_control(CongestionControl::Bbr);
            s.congestion_controller.inner_mut().set_mss(1000);
            s.set_pacing_enabled(false);
            s.set_sack_recovery_enabled(sack_on);
            s.set_rack_enabled(rack_on);
            s
        };

        let mut s_rack = mk(true, true);
        let mut s_no_rack = mk(false, true);
        let mut s_no_sack = mk(false, false);

        let seg = [0x55u8; 1000];
        for s in [&mut s_rack, &mut s_no_rack, &mut s_no_sack] {
            s.send_slice(&seg).unwrap();
            recv(s, Instant::from_millis(0), |res| {
                assert_eq!(res.unwrap().payload.len(), 1000);
            });
            assert_eq!(
                s.delivery_rate.app_limited_until, 1000,
                "first draining segment must set app_limited_until == 1000 (no double-count)"
            );
        }

        // Send a second draining segment while the first 1000 bytes are still in flight.
        for s in [&mut s_rack, &mut s_no_rack, &mut s_no_sack] {
            s.send_slice(&seg).unwrap();
            recv(s, Instant::from_millis(5), |res| {
                assert_eq!(res.unwrap().payload.len(), 1000);
            });
            assert_eq!(
                s.delivery_rate.app_limited_until, 2000,
                "second draining segment must set app_limited_until == 2000 (no double-count)"
            );
        }
    }

    #[cfg(all(
        feature = "socket-tcp-bbr",
        feature = "socket-tcp-rack",
        feature = "socket-tcp-tlp",
    ))]
    #[test]
    fn test_rack_hole_and_tlp_respect_shrunken_receive_window() {
        // Part A: RACK lost hole clipped to shrunken rwnd and suppressed at rwnd=0 (falls back to ZWP).
        let mut s = socket_established_with_buffer_sizes(65536, 65536);
        s.remote_mss = 1000;
        s.remote_win_len = 65535;
        s.remote_has_sack = true;
        s.set_nagle_enabled(false);
        s.set_congestion_control(CongestionControl::Bbr);
        s.congestion_controller.inner_mut().set_mss(1000);
        s.set_pacing_enabled(false);
        s.set_sack_recovery_enabled(true);
        s.set_rack_enabled(true);
        s.set_tlp_enabled(true);
        s.set_min_rto(Duration::from_millis(200));

        // Establish 40ms RTT.
        let seg = [0x44u8; 1000];
        s.send_slice(&seg).unwrap();
        recv(&mut s, Instant::from_millis(0), |res| {
            assert_eq!(res.unwrap().seq_number, LOCAL_SEQ + 1);
        });
        let base = LOCAL_SEQ + 1 + 1000;
        send!(
            s,
            time 40,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(base),
                window_len: 65535,
                ..SEND_TEMPL
            }
        );

        // Send 3 segments spaced 15ms apart (> 10ms reo_wnd).
        let burst = [0x45u8; 3000];
        s.send_slice(&burst).unwrap();
        for i in 0..3usize {
            let t = Instant::from_millis(40 + (i as i64) * 15);
            recv(&mut s, t, |res| {
                assert_eq!(res.unwrap().seq_number, base + i * 1000);
            });
        }

        // Peer SACKs seg 3 while shrinking rwnd to 400 bytes -> RACK marks seg 1 & 2 lost,
        // but retransmission MUST be clipped strictly to [base, base + 400).
        send!(
            s,
            time 110,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(base),
                window_len: 400,
                sack_ranges: [
                    Some(((base + 2000).0 as u32, (base + 3000).0 as u32)),
                    None,
                    None,
                ],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.recovery_hole_unpaced(1000), Some((base, 400)));
        recv(&mut s, Instant::from_millis(110), |res| {
            let repr = res.unwrap();
            assert_eq!(repr.seq_number, base);
            assert_eq!(
                repr.payload.len(),
                400,
                "RACK hole dispatch must not exceed shrunken rwnd"
            );
        });

        // Peer shrinks rwnd to 0 -> RACK hole suppressed, TLP disarmed, RTO falls back to ZWP.
        send!(
            s,
            time 115,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(base),
                window_len: 0,
                sack_ranges: [
                    Some(((base + 2000).0 as u32, (base + 3000).0 as u32)),
                    None,
                    None,
                ],
                ..SEND_TEMPL
            }
        );
        assert!(s.recovery_hole_unpaced(1000).is_none());
        assert!(s.tlp.deadline.is_none());
        recv_nothing!(s, time 115);

        // When RTO expires at t=400ms with rwnd=0, socket arms ZeroWindowProbe instead of sending.
        recv_nothing!(s, time 400);
        assert!(s.timer.is_zero_window_probe());
        // Once ZWP fires, a 1-byte persist probe is emitted.
        recv(&mut s, Instant::from_millis(1000), |res| {
            let repr = res.unwrap();
            assert_eq!(repr.seq_number, base);
            assert_eq!(repr.payload.len(), 1);
        });

        // Part B: TLP retransmission clipped to shrunken rwnd and disarmed at rwnd=0.
        let mut t = socket_established_with_buffer_sizes(65536, 65536);
        t.remote_mss = 1000;
        t.remote_win_len = 65535;
        t.remote_has_sack = true;
        t.set_nagle_enabled(false);
        t.set_congestion_control(CongestionControl::Bbr);
        t.congestion_controller.inner_mut().set_mss(1000);
        t.set_pacing_enabled(false);
        t.set_sack_recovery_enabled(true);
        t.set_rack_enabled(true);
        t.set_tlp_enabled(true);
        t.set_min_rto(Duration::from_millis(200));

        t.send_slice(&seg).unwrap();
        recv(&mut t, Instant::from_millis(0), |res| {
            assert_eq!(res.unwrap().seq_number, LOCAL_SEQ + 1);
        });
        send!(
            t,
            time 40,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(base),
                window_len: 65535,
                ..SEND_TEMPL
            }
        );

        // Send 3 segments [base, base+3000).
        t.send_slice(&burst).unwrap();
        for i in 0..3usize {
            recv(&mut t, Instant::from_millis(40), |res| {
                assert_eq!(res.unwrap().seq_number, base + i * 1000);
            });
        }

        // Peer shrinks window to 1500 bytes (win_right = base + 1500).
        send!(
            t,
            time 50,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(base),
                window_len: 1500,
                ..SEND_TEMPL
            }
        );
        let tlp_at = t.tlp.deadline.expect("TLP must arm when in-window flight exists");
        recv(&mut t, tlp_at, |res| {
            let repr = res.unwrap();
            assert_eq!(repr.seq_number, base + 1000);
            assert_eq!(repr.payload.len(), 500);
            assert!(
                repr.seq_number + repr.payload.len() <= base + 1500,
                "TLP retransmission must stay within shrunken receive window"
            );
        });

        // Peer advances ACK and shrinks rwnd to 0 -> TLP disarmed and ZWP armed.
        send!(
            t,
            time 180,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(base + 1000),
                window_len: 0,
                ..SEND_TEMPL
            }
        );
        assert!(t.tlp.deadline.is_none());
        assert!(!t.tlp_should_fire(Instant::from_millis(500)));
        assert!(t.timer.is_zero_window_probe());
    }
}

#[cfg(all(
    test,
    feature = "std",
    feature = "medium-ip",
    feature = "proto-ipv4",
    feature = "socket-tcp-cubic",
    feature = "socket-tcp-bbr",
    feature = "socket-tcp-rack",
    feature = "socket-tcp-tlp",
))]
mod bbr_rack_tlp_sim_tests {
    use super::*;
    use crate::iface::{Config, Interface, SocketSet};
    use crate::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
    use crate::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Packet, TcpPacket};
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;
    use std::boxed::Box;
    use std::cell::RefCell;
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    use std::vec;
    use std::vec::Vec;

    const IP_SENDER: IpAddress = IpAddress::v4(10, 42, 0, 1);
    const IP_RECEIVER: IpAddress = IpAddress::v4(10, 42, 0, 2);

    #[derive(Eq, PartialEq)]
    struct WirePacket {
        deliver_at: Instant,
        order: u64,
        data: Vec<u8>,
    }

    impl Ord for WirePacket {
        fn cmp(&self, other: &Self) -> core::cmp::Ordering {
            (self.deliver_at, self.order).cmp(&(other.deliver_at, other.order))
        }
    }

    impl PartialOrd for WirePacket {
        fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    type DropPredicate = Box<dyn FnMut(usize, &[u8]) -> bool>;

    struct LinkConfig {
        bandwidth_bps: u64,
        one_way_delay_us: u64,
        queue_bytes: usize,
        loss_rate: f64,
        /// Optional reordering: every `reorder_burst` packets, delay packet 0 of the
        /// burst by `reorder_delay_us` so subsequent packets overtake it.
        reorder_every: Option<usize>,
        reorder_delay_us: u64,
        /// Optional ACK compression: hold ACKs until `ack_compress_batch` arrive (or
        /// `ack_compress_max_hold_us` passes), then release them together in 100 us.
        ack_compress_batch: Option<usize>,
        ack_compress_hold_us: u64,
        seed: u64,
    }

    impl Default for LinkConfig {
        fn default() -> Self {
            Self {
                bandwidth_bps: 12_500_000, // 100 Mbps
                one_way_delay_us: 20_000,  // 40 ms RTT
                queue_bytes: 1_048_576,    // 1 MiB bottleneck queue
                loss_rate: 0.0,
                reorder_every: None,
                reorder_delay_us: 0,
                ack_compress_batch: None,
                ack_compress_hold_us: 0,
                seed: 0xB1B2_0001,
            }
        }
    }

    struct SimLink {
        cfg: LinkConfig,
        rng: ChaCha20Rng,
        busy_until: Instant,
        heap: BinaryHeap<Reverse<WirePacket>>,
        pending_compressed: Vec<Vec<u8>>,
        compress_flush_at: Option<Instant>,
        next_order: u64,
        tx_count: usize,
        data_pkt_count: usize,
        dropped_random: usize,
        dropped_queue: usize,
        dropped_filter: usize,
        drop_filter: Option<DropPredicate>,
        max_burst_in_1ms: usize,
        window_1ms_start: Instant,
        window_1ms_bytes: usize,
    }

    impl SimLink {
        fn new(cfg: LinkConfig) -> Self {
            let rng = ChaCha20Rng::seed_from_u64(cfg.seed);
            Self {
                cfg,
                rng,
                busy_until: Instant::ZERO,
                heap: BinaryHeap::new(),
                pending_compressed: Vec::new(),
                compress_flush_at: None,
                next_order: 0,
                tx_count: 0,
                data_pkt_count: 0,
                dropped_random: 0,
                dropped_queue: 0,
                dropped_filter: 0,
                drop_filter: None,
                max_burst_in_1ms: 0,
                window_1ms_start: Instant::ZERO,
                window_1ms_bytes: 0,
            }
        }

        fn with_drop_filter(mut self, f: DropPredicate) -> Self {
            self.drop_filter = Some(f);
            self
        }

        fn tcp_payload_len(pkt: &[u8]) -> usize {
            if let Ok(ip) = Ipv4Packet::new_checked(pkt)
                && let Ok(tcp) = TcpPacket::new_checked(ip.payload())
            {
                return tcp.payload().len();
            }
            0
        }

        fn enqueue(&mut self, now: Instant, data: Vec<u8>) {
            self.tx_count += 1;
            let payload_len = Self::tcp_payload_len(&data);
            if payload_len > 0 {
                self.data_pkt_count += 1;
                if now >= self.window_1ms_start + Duration::from_millis(1) {
                    self.window_1ms_start = now;
                    self.window_1ms_bytes = payload_len;
                } else {
                    self.window_1ms_bytes += payload_len;
                }
                self.max_burst_in_1ms = self.max_burst_in_1ms.max(self.window_1ms_bytes);
            }

            if let Some(ref mut pred) = self.drop_filter
                && pred(self.data_pkt_count, &data)
            {
                self.dropped_filter += 1;
                return;
            }

            // Never randomly drop the 3-way handshake SYN/SYN-ACK so comparisons measure
            // steady transfer rather than handshake luck.
            if self.cfg.loss_rate > 0.0
                && payload_len > 0
                && self.rng.r#gen::<f64>() < self.cfg.loss_rate
            {
                self.dropped_random += 1;
                return;
            }

            // Bottleneck FIFO serialization + bounded tail-drop queue.
            let tx_us = ((data.len() as u128).saturating_mul(1_000_000))
                .div_ceil(self.cfg.bandwidth_bps.max(1) as u128) as u64;
            let backlog_us = if self.busy_until > now {
                (self.busy_until - now).total_micros()
            } else {
                0
            };
            let queued_bytes =
                ((backlog_us as u128 * self.cfg.bandwidth_bps as u128) / 1_000_000u128) as usize;
            if queued_bytes + data.len() > self.cfg.queue_bytes {
                self.dropped_queue += 1;
                return;
            }

            let depart_at = self.busy_until.max(now) + Duration::from_micros(tx_us);
            self.busy_until = depart_at;

            if let Some(batch) = self.cfg.ack_compress_batch {
                self.pending_compressed.push(data);
                if self.compress_flush_at.is_none() {
                    self.compress_flush_at =
                        Some(now + Duration::from_micros(self.cfg.ack_compress_hold_us));
                }
                if self.pending_compressed.len() >= batch {
                    self.flush_compressed(depart_at);
                }
                return;
            }

            let mut extra_delay_us = 0u64;
            if let Some(every) = self.cfg.reorder_every
                && every > 0
                && payload_len > 0
                && self.data_pkt_count % every == 1
            {
                extra_delay_us = self.cfg.reorder_delay_us;
            }

            let deliver_at =
                depart_at + Duration::from_micros(self.cfg.one_way_delay_us + extra_delay_us);
            self.next_order += 1;
            self.heap.push(Reverse(WirePacket {
                deliver_at,
                order: self.next_order,
                data,
            }));
        }

        fn flush_compressed(&mut self, base_depart: Instant) {
            self.compress_flush_at = None;
            let batch = core::mem::take(&mut self.pending_compressed);
            for (i, pkt) in batch.into_iter().enumerate() {
                let deliver_at = base_depart
                    + Duration::from_micros(self.cfg.one_way_delay_us + (i as u64) * 20);
                self.next_order += 1;
                self.heap.push(Reverse(WirePacket {
                    deliver_at,
                    order: self.next_order,
                    data: pkt,
                }));
            }
        }

        fn flush_if_due(&mut self, now: Instant) {
            if let Some(flush_at) = self.compress_flush_at
                && now >= flush_at
            {
                let base = self.busy_until.max(now);
                self.flush_compressed(base);
            }
        }

        fn pop_ready(&mut self, now: Instant) -> Option<Vec<u8>> {
            self.flush_if_due(now);
            if let Some(Reverse(top)) = self.heap.peek()
                && top.deliver_at <= now
            {
                return Some(self.heap.pop().unwrap().0.data);
            }
            None
        }

        fn next_event(&self) -> Option<Instant> {
            let h = self.heap.peek().map(|Reverse(p)| p.deliver_at);
            match (h, self.compress_flush_at) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            }
        }
    }

    struct SimRxToken(Vec<u8>);
    impl RxToken for SimRxToken {
        fn consume<R, F>(self, f: F) -> R
        where
            F: FnOnce(&[u8]) -> R,
        {
            f(&self.0)
        }
    }

    struct SimTxToken<'a>(&'a RefCell<SimLink>, Instant);
    impl<'a> TxToken for SimTxToken<'a> {
        fn consume<R, F>(self, len: usize, f: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut buf = vec![0u8; len];
            let res = f(&mut buf);
            self.0.borrow_mut().enqueue(self.1, buf);
            res
        }
    }

    struct SimDevice<'a> {
        rx: &'a RefCell<SimLink>,
        tx: &'a RefCell<SimLink>,
    }

    impl<'a> Device for SimDevice<'a> {
        type RxToken<'b>
            = SimRxToken
        where
            Self: 'b;
        type TxToken<'b>
            = SimTxToken<'b>
        where
            Self: 'b;

        fn receive(&mut self, timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            let pkt = self.rx.borrow_mut().pop_ready(timestamp)?;
            Some((SimRxToken(pkt), SimTxToken(self.tx, timestamp)))
        }

        fn transmit(&mut self, timestamp: Instant) -> Option<Self::TxToken<'_>> {
            Some(SimTxToken(self.tx, timestamp))
        }

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = 1500;
            caps.checksum = ChecksumCapabilities::ignored();
            caps
        }
    }

    #[derive(Clone, Copy)]
    struct StackProfile {
        cc: CongestionControl,
        pacing: bool,
        sack: bool,
        rack: bool,
        tlp: bool,
        min_rto_ms: u64,
        buf_bytes: usize,
        initial_seq: Option<TcpSeqNumber>,
    }

    impl StackProfile {
        fn bbr_full() -> Self {
            Self {
                cc: CongestionControl::Bbr,
                pacing: true,
                sack: true,
                rack: true,
                tlp: true,
                min_rto_ms: 200,
                buf_bytes: 2 * 1024 * 1024,
                initial_seq: None,
            }
        }

        fn cubic_baseline() -> Self {
            Self {
                cc: CongestionControl::Cubic,
                pacing: true,
                sack: true,
                rack: false,
                tlp: false,
                min_rto_ms: 200,
                buf_bytes: 2 * 1024 * 1024,
                initial_seq: None,
            }
        }
    }

    #[derive(Debug)]
    struct TransferStats {
        bytes_received: usize,
        elapsed_us: u64,
        throughput_mbps: f64,
        throughput_mbs: f64,
        delivered_bytes_sampler: u64,
        rto_count_approx: u32,
        #[allow(dead_code)]
        max_burst_1ms: usize,
        final_rack_reo_wnd_us: u64,
        final_bbr_max_bw: u64,
        final_bbr_cwnd: usize,
        final_bbr_mode: congestion::bbr::BbrMode,
        dropped_random: usize,
        dropped_queue: usize,
    }

    fn configure_socket(sock: &mut Socket<'_>, profile: StackProfile) {
        sock.set_congestion_control(profile.cc);
        sock.set_pacing_enabled(profile.pacing);
        sock.set_sack_recovery_enabled(profile.sack);
        sock.set_rack_enabled(profile.rack);
        sock.set_tlp_enabled(profile.tlp);
        sock.set_min_rto(Duration::from_millis(profile.min_rto_ms));
        sock.set_nagle_enabled(false);
    }

    /// Run a deterministic single-flow bulk transfer with a strict mechanical livelock
    /// detector asserting zero repeated identical states at the same timestamp.
    fn run_transfer(
        profile: StackProfile,
        fwd: SimLink,
        rev: SimLink,
        total_bytes: usize,
        max_sim_duration: Duration,
    ) -> TransferStats {
        let link_fwd = RefCell::new(fwd);
        let link_rev = RefCell::new(rev);
        let mut dev_s = SimDevice {
            rx: &link_rev,
            tx: &link_fwd,
        };
        let mut dev_r = SimDevice {
            rx: &link_fwd,
            tx: &link_rev,
        };

        let mut now = Instant::ZERO;
        let mut iface_s = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_s, now);
        iface_s.update_ip_addrs(|a| a.push(IpCidr::new(IP_SENDER, 24)).unwrap());
        let mut iface_r = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_r, now);
        iface_r.update_ip_addrs(|a| a.push(IpCidr::new(IP_RECEIVER, 24)).unwrap());

        let mut sock_s = Socket::new(
            SocketBuffer::new(vec![0u8; 64 * 1024]),
            SocketBuffer::new(vec![0u8; profile.buf_bytes]),
        );
        configure_socket(&mut sock_s, profile);

        let mut sock_r = Socket::new(
            SocketBuffer::new(vec![0u8; profile.buf_bytes]),
            SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        configure_socket(&mut sock_r, profile);

        sock_r.listen(9000).unwrap();
        sock_s.connect(iface_s.context(), (IP_RECEIVER, 9000), 40000).unwrap();
        if let Some(seq) = profile.initial_seq {
            sock_s.local_seq_no = seq;
            sock_s.remote_last_seq = seq;
            sock_s.congestion_controller.inner_mut().set_seed(seq.0 as u32);
        }

        let mut store_s = [crate::iface::SocketStorage::EMPTY; 1];
        let mut set_s = SocketSet::new(&mut store_s[..]);
        let h_s = set_s.add(sock_s);

        let mut store_r = [crate::iface::SocketStorage::EMPTY; 1];
        let mut set_r = SocketSet::new(&mut store_r[..]);
        let h_r = set_r.add(sock_r);

        let mut sent_total = 0usize;
        let mut recv_total = 0usize;
        let mut data_start: Option<Instant> = None;
        let mut prev_rto = 0u32;
        let mut rto_bumps = 0u32;

        // Mechanical livelock detector: exact state signature at same timestamp must never repeat.
        let mut last_sig: Option<(Instant, usize, usize, usize, usize, i32, i32, usize, usize)> =
            None;
        let mut same_time_iters = 0usize;

        while recv_total < total_bytes {
            assert!(
                now <= Instant::ZERO + max_sim_duration,
                "transfer timed out at t={now}: recv={recv_total}/{total_bytes} sent={sent_total}"
            );

            iface_s.poll(now, &mut dev_s, &mut set_s);
            {
                let s = set_s.get_mut::<Socket>(h_s);
                if s.rtte.rto > prev_rto && prev_rto > 0 {
                    rto_bumps += 1;
                }
                prev_rto = s.rtte.rto;
                if s.state() == State::Established {
                    if data_start.is_none() {
                        data_start = Some(now);
                    }
                    while sent_total < total_bytes && s.can_send() {
                        let rem = total_bytes - sent_total;
                        let n = s
                            .send(|buf| {
                                let k = buf.len().min(rem);
                                for (i, b) in buf[..k].iter_mut().enumerate() {
                                    *b = ((sent_total + i) & 0xff) as u8;
                                }
                                (k, k)
                            })
                            .unwrap();
                        if n == 0 {
                            break;
                        }
                        sent_total += n;
                    }
                }
            }
            iface_s.poll(now, &mut dev_s, &mut set_s);

            iface_r.poll(now, &mut dev_r, &mut set_r);
            {
                let r = set_r.get_mut::<Socket>(h_r);
                while r.can_recv() {
                    let n = r
                        .recv(|buf| {
                            for (i, &b) in buf.iter().enumerate() {
                                assert_eq!(
                                    b,
                                    ((recv_total + i) & 0xff) as u8,
                                    "data corruption at byte {}",
                                    recv_total + i
                                );
                            }
                            (buf.len(), buf.len())
                        })
                        .unwrap();
                    if n == 0 {
                        break;
                    }
                    recv_total += n;
                }
            }
            iface_r.poll(now, &mut dev_r, &mut set_r);

            if recv_total >= total_bytes {
                break;
            }

            let d_s = iface_s.poll_delay(now, &set_s);
            let d_r = iface_r.poll_delay(now, &set_r);
            let mut next_time: Option<Instant> = None;
            for cand in [
                link_fwd.borrow().next_event(),
                link_rev.borrow().next_event(),
                d_s.map(|d| now + d),
                d_r.map(|d| now + d),
            ]
            .into_iter()
            .flatten()
            {
                next_time = Some(next_time.map_or(cand, |cur| cur.min(cand)));
            }

            let next = next_time.expect("simulation stalled with no pending events or timers");

            let sig = {
                let s = set_s.get::<Socket>(h_s);
                let lf = link_fwd.borrow();
                let lr = link_rev.borrow();
                (
                    now,
                    sent_total,
                    recv_total,
                    lf.tx_count,
                    lr.tx_count,
                    s.local_seq_no.0,
                    s.remote_last_seq.0,
                    s.tx_buffer.len(),
                    lf.heap.len() + lr.heap.len(),
                )
            };
            if next <= now {
                same_time_iters += 1;
                assert_ne!(
                    last_sig,
                    Some(sig),
                    "MECHANICAL LIVELOCK: identical state repeated at t={now} with poll_delay=ZERO (d_s={d_s:?}, d_r={d_r:?})"
                );
                assert!(
                    same_time_iters < 4096,
                    "excessive zero-time iterations at t={now} (d_s={d_s:?}, d_r={d_r:?})"
                );
                last_sig = Some(sig);
            } else {
                same_time_iters = 0;
                last_sig = None;
                now = next;
            }
        }

        let start = data_start.unwrap_or(Instant::ZERO);
        let elapsed_us = if now > start {
            (now - start).total_micros().max(1)
        } else {
            1
        };
        let bytes_per_sec = (recv_total as f64) * 1_000_000.0 / (elapsed_us as f64);
        let s = set_s.get::<Socket>(h_s);
        let final_bbr_cwnd = s.congestion_controller.inner().window();
        let (final_bbr_max_bw, final_bbr_mode) = match &s.congestion_controller {
            congestion::AnyController::Bbr(b) => (b.max_bw(), b.mode()),
            _ => (0, congestion::bbr::BbrMode::Startup),
        };
        let lf = link_fwd.borrow();
        TransferStats {
            bytes_received: recv_total,
            elapsed_us,
            throughput_mbps: bytes_per_sec * 8.0 / 1_000_000.0,
            throughput_mbs: bytes_per_sec / (1024.0 * 1024.0),
            delivered_bytes_sampler: s.delivery_rate.delivered_bytes,
            rto_count_approx: rto_bumps,
            max_burst_1ms: lf.max_burst_in_1ms,
            final_rack_reo_wnd_us: s.rack.reo_wnd_us,
            final_bbr_max_bw,
            final_bbr_cwnd,
            final_bbr_mode,
            dropped_random: lf.dropped_random,
            dropped_queue: lf.dropped_queue,
        }
    }

    #[test]
    fn sim_clean_link_bbr_vs_cubic() {
        let bytes = 6 * 1024 * 1024; // 6 MiB on 100 Mbps, 40ms RTT
        let bbr = run_transfer(
            StackProfile::bbr_full(),
            SimLink::new(LinkConfig::default()),
            SimLink::new(LinkConfig::default()),
            bytes,
            Duration::from_secs(10),
        );
        let cubic = run_transfer(
            StackProfile::cubic_baseline(),
            SimLink::new(LinkConfig::default()),
            SimLink::new(LinkConfig::default()),
            bytes,
            Duration::from_secs(10),
        );
        std::eprintln!(
            "[CLEAN 40ms 0% 100Mbps] BBR={:.2} MB/s ({:.1} Mbps, mode={:?}, max_bw={:.2} MB/s, cwnd={}, qdrop={}, rto={}) vs CUBIC={:.2} MB/s ({:.1} Mbps, qdrop={}, rto={}) ratio={:.2}x",
            bbr.throughput_mbs,
            bbr.throughput_mbps,
            bbr.final_bbr_mode,
            bbr.final_bbr_max_bw as f64 / (1024.0 * 1024.0),
            bbr.final_bbr_cwnd,
            bbr.dropped_queue,
            bbr.rto_count_approx,
            cubic.throughput_mbs,
            cubic.throughput_mbps,
            cubic.dropped_queue,
            cubic.rto_count_approx,
            bbr.throughput_mbs / cubic.throughput_mbs
        );
        assert!(
            bbr.throughput_mbs >= 0.95 * cubic.throughput_mbs,
            "BBR ({:.2} MB/s) must be >= 95% of CUBIC ({:.2} MB/s) on clean link",
            bbr.throughput_mbs,
            cubic.throughput_mbs
        );
    }

    #[test]
    fn sim_lossy_7pct_bbr_rack_tlp_vs_cubic() {
        let bytes = 4 * 1024 * 1024; // 4 MiB on 100 Mbps, 40ms RTT, 7% random loss
        let mk_fwd = || {
            SimLink::new(LinkConfig {
                loss_rate: 0.07,
                seed: 0x7777_0001,
                ..LinkConfig::default()
            })
        };
        let mk_rev = || {
            SimLink::new(LinkConfig {
                loss_rate: 0.0,
                seed: 0x7777_0002,
                ..LinkConfig::default()
            })
        };
        let bbr = run_transfer(
            StackProfile::bbr_full(),
            mk_fwd(),
            mk_rev(),
            bytes,
            Duration::from_secs(30),
        );
        let cubic = run_transfer(
            StackProfile::cubic_baseline(),
            mk_fwd(),
            mk_rev(),
            bytes,
            Duration::from_secs(60),
        );
        let ratio = bbr.throughput_mbs / cubic.throughput_mbs;
        std::eprintln!(
            "[LOSS 40ms 7% 100Mbps] BBR+RACK+TLP={:.2} MB/s ({:.1} Mbps, mode={:?}, max_bw={:.2} MB/s, cwnd={}, rdrop={}, qdrop={}, rto={}) vs CUBIC={:.2} MB/s ({:.1} Mbps, rto={}) ratio={:.2}x",
            bbr.throughput_mbs,
            bbr.throughput_mbps,
            bbr.final_bbr_mode,
            bbr.final_bbr_max_bw as f64 / (1024.0 * 1024.0),
            bbr.final_bbr_cwnd,
            bbr.dropped_random,
            bbr.dropped_queue,
            bbr.rto_count_approx,
            cubic.throughput_mbs,
            cubic.throughput_mbps,
            cubic.rto_count_approx,
            ratio
        );
        assert!(
            ratio >= 2.5,
            "BBR+RACK+TLP ({:.2} MB/s) must be >= 2.5x CUBIC ({:.2} MB/s) at 7% loss (got {:.2}x)",
            bbr.throughput_mbs,
            cubic.throughput_mbs,
            ratio
        );
    }

    #[test]
    fn sim_lossy_3pct_and_5pct_bbr_vs_cubic() {
        let bytes = 4 * 1024 * 1024;
        for (pct, seed) in [(0.03, 0x3333_0001u64), (0.05, 0x5555_0001u64)] {
            let mk_fwd = || {
                SimLink::new(LinkConfig {
                    loss_rate: pct,
                    seed,
                    ..LinkConfig::default()
                })
            };
            let bbr = run_transfer(
                StackProfile::bbr_full(),
                mk_fwd(),
                SimLink::new(LinkConfig::default()),
                bytes,
                Duration::from_secs(30),
            );
            let cubic = run_transfer(
                StackProfile::cubic_baseline(),
                mk_fwd(),
                SimLink::new(LinkConfig::default()),
                bytes,
                Duration::from_secs(60),
            );
            let ratio = bbr.throughput_mbs / cubic.throughput_mbs;
            std::eprintln!(
                "[LOSS 40ms {:.0}% 100Mbps] BBR+RACK+TLP={:.2} MB/s ({:.1} Mbps) vs CUBIC={:.2} MB/s ({:.1} Mbps) ratio={:.2}x",
                pct * 100.0,
                bbr.throughput_mbs,
                bbr.throughput_mbps,
                cubic.throughput_mbs,
                cubic.throughput_mbps,
                ratio
            );
            assert!(
                bbr.throughput_mbs > cubic.throughput_mbs * 1.8,
                "at {:.0}% loss BBR ({:.2} MB/s) should strongly outperform CUBIC ({:.2} MB/s)",
                pct * 100.0,
                bbr.throughput_mbs,
                cubic.throughput_mbs
            );
        }
    }

    #[test]
    fn sim_high_bdp_150ms_1pct_loss() {
        let bytes = 6 * 1024 * 1024;
        let mk_fwd = || {
            SimLink::new(LinkConfig {
                bandwidth_bps: 12_500_000, // 100 Mbps -> BDP = 1.875 MB
                one_way_delay_us: 75_000,  // 150 ms RTT
                queue_bytes: 3 * 1024 * 1024,
                loss_rate: 0.01,
                seed: 0x1501_0001,
                ..LinkConfig::default()
            })
        };
        let mk_rev = || {
            SimLink::new(LinkConfig {
                bandwidth_bps: 12_500_000,
                one_way_delay_us: 75_000,
                queue_bytes: 3 * 1024 * 1024,
                loss_rate: 0.0,
                seed: 0x1501_0002,
                ..LinkConfig::default()
            })
        };
        let mut p_bbr = StackProfile::bbr_full();
        p_bbr.buf_bytes = 4 * 1024 * 1024;
        let mut p_cubic = StackProfile::cubic_baseline();
        p_cubic.buf_bytes = 4 * 1024 * 1024;

        let bbr = run_transfer(p_bbr, mk_fwd(), mk_rev(), bytes, Duration::from_secs(30));
        let cubic = run_transfer(p_cubic, mk_fwd(), mk_rev(), bytes, Duration::from_secs(60));
        let ratio = bbr.throughput_mbs / cubic.throughput_mbs;
        std::eprintln!(
            "[HIGH-BDP 150ms 1% 100Mbps] BBR+RACK+TLP={:.2} MB/s ({:.1} Mbps) vs CUBIC={:.2} MB/s ({:.1} Mbps) ratio={:.2}x",
            bbr.throughput_mbs,
            bbr.throughput_mbps,
            cubic.throughput_mbs,
            cubic.throughput_mbps,
            ratio
        );
        assert!(
            bbr.throughput_mbs > cubic.throughput_mbs * 2.0,
            "High-BDP 150ms 1% loss: BBR ({:.2} MB/s) should beat CUBIC ({:.2} MB/s) by >2x",
            bbr.throughput_mbs,
            cubic.throughput_mbs
        );
    }

    #[test]
    fn edge_tlp_recovers_dropped_final_segment_before_rto() {
        // Send 5 full segments (7300 bytes) and drop segment #5 (the final data segment).
        // With 40ms RTT and 200ms min_rto, TLP (PTO = 2*40 + 10 = 90ms) recovers at ~130ms
        // after seg 1..4 ACK, well before 200ms RTO, with zero RTO backoff!
        let total = 5 * 1460;
        let dropped_once = RefCell::new(false);
        let fwd = SimLink::new(LinkConfig::default()).with_drop_filter(Box::new(move |idx, _| {
            if idx == 5 && !*dropped_once.borrow() {
                *dropped_once.borrow_mut() = true;
                return true;
            }
            false
        }));
        let stats = run_transfer(
            StackProfile::bbr_full(),
            fwd,
            SimLink::new(LinkConfig::default()),
            total,
            Duration::from_secs(2),
        );
        assert_eq!(stats.bytes_received, total);
        assert_eq!(stats.rto_count_approx, 0, "TLP must NOT trigger RTO backoff");
        assert!(
            stats.elapsed_us < 190_000,
            "TLP should recover final segment well before 200ms RTO (got {} us)",
            stats.elapsed_us
        );
    }

    #[test]
    fn edge_tlp_and_rack_recover_dropped_final_two_segments() {
        // Drop segments #5 and #6 of a 6-segment burst: TLP probes #6, receiver SACKs #6,
        // RACK immediately detects #5 lost and retransmits it — zero RTO, zero stall!
        let total = 6 * 1460;
        let dropped_5 = RefCell::new(false);
        let dropped_6 = RefCell::new(false);
        let fwd = SimLink::new(LinkConfig::default()).with_drop_filter(Box::new(move |idx, _| {
            if idx == 5 && !*dropped_5.borrow() {
                *dropped_5.borrow_mut() = true;
                return true;
            }
            if idx == 6 && !*dropped_6.borrow() {
                *dropped_6.borrow_mut() = true;
                return true;
            }
            false
        }));
        let stats = run_transfer(
            StackProfile::bbr_full(),
            fwd,
            SimLink::new(LinkConfig::default()),
            total,
            Duration::from_secs(2),
        );
        assert_eq!(stats.bytes_received, total);
        assert_eq!(
            stats.rto_count_approx, 0,
            "TLP + RACK should recover final 2 dropped segments without RTO"
        );
        assert!(
            stats.elapsed_us < 240_000,
            "TLP+RACK 2-tail recovery should finish promptly (got {} us)",
            stats.elapsed_us
        );
    }

    #[test]
    fn edge_dropped_tlp_probe_falls_back_to_rto() {
        // Drop segment #5 AND drop the TLP retransmission (data pkt #6) -> RTO must recover cleanly!
        let total = 5 * 1460;
        let fwd = SimLink::new(LinkConfig::default()).with_drop_filter(Box::new(|idx, _| {
            idx == 5 || idx == 6
        }));
        let stats = run_transfer(
            StackProfile::bbr_full(),
            fwd,
            SimLink::new(LinkConfig::default()),
            total,
            Duration::from_secs(3),
        );
        assert_eq!(stats.bytes_received, total);
        assert!(
            stats.elapsed_us >= 200_000 && stats.elapsed_us < 1_000_000,
            "dropped TLP probe must fall back to RTO cleanly (got {} us)",
            stats.elapsed_us
        );
    }

    #[test]
    fn edge_cumulative_ack_over_sacked_no_double_count() {
        // Drop every 3rd packet for first 6 packets so SACKs cover gaps, then cum-ACK fills all.
        let total = 20 * 1460;
        let dropped = RefCell::new(0usize);
        let fwd = SimLink::new(LinkConfig::default()).with_drop_filter(Box::new(move |idx, _| {
            if (idx == 2 || idx == 5) && *dropped.borrow() < 2 {
                *dropped.borrow_mut() += 1;
                return true;
            }
            false
        }));
        let stats = run_transfer(
            StackProfile::bbr_full(),
            fwd,
            SimLink::new(LinkConfig::default()),
            total,
            Duration::from_secs(3),
        );
        assert_eq!(stats.bytes_received, total);
        // Unique delivered payload bytes MUST equal `total` (never > total from SACK+cum-ACK double count!).
        assert!(
            stats.delivered_bytes_sampler <= total as u64,
            "delivered_bytes ({}) exceeded unique sent bytes ({}) — double counting!",
            stats.delivered_bytes_sampler,
            total
        );
    }

    #[test]
    fn edge_64_packet_reordering_no_rate_inflation_or_livelock() {
        // Delay every 64th packet by 18ms so 64+ subsequent packets overtake it.
        // Verify: zero livelock, RACK adapts reorder window upward, delivery rate not wildly inflated.
        let total = 2 * 1024 * 1024;
        let fwd = SimLink::new(LinkConfig {
            bandwidth_bps: 12_500_000,
            one_way_delay_us: 20_000,
            reorder_every: Some(64),
            reorder_delay_us: 18_000,
            ..LinkConfig::default()
        });
        let stats = run_transfer(
            StackProfile::bbr_full(),
            fwd,
            SimLink::new(LinkConfig::default()),
            total,
            Duration::from_secs(10),
        );
        assert_eq!(stats.bytes_received, total);
        assert!(
            stats.final_rack_reo_wnd_us >= 20_000,
            "RACK should adapt reorder window upward on 64-packet reordering (got {} us)",
            stats.final_rack_reo_wnd_us
        );
        assert!(
            stats.final_bbr_max_bw <= 20_000_000,
            "BBR max_bw ({}) must not wildly inflate above 12.5 MB/s link under reordering",
            stats.final_bbr_max_bw
        );
    }

    #[test]
    fn edge_ack_compression_rate_bounded_by_send_elapsed() {
        // Compress every 16 ACKs into a tight burst every 8ms on a 12.5 MB/s link.
        let total = 2 * 1024 * 1024;
        let rev = SimLink::new(LinkConfig {
            bandwidth_bps: 12_500_000,
            one_way_delay_us: 20_000,
            ack_compress_batch: Some(16),
            ack_compress_hold_us: 8_000,
            ..LinkConfig::default()
        });
        let stats = run_transfer(
            StackProfile::bbr_full(),
            SimLink::new(LinkConfig::default()),
            rev,
            total,
            Duration::from_secs(10),
        );
        assert_eq!(stats.bytes_received, total);
        assert!(
            stats.final_bbr_max_bw <= 18_000_000,
            "ACK compression must NOT inflate BBR max_bw far above 12.5 MB/s (got {} B/s)",
            stats.final_bbr_max_bw
        );
    }

    #[test]
    fn edge_zero_receiver_window_persist_no_livelock() {
        // Receiver stops reading after 16 KiB so its 64 KiB rx_buffer fills completely -> rwnd=0.
        // Hold zero window for 1.5s, then drain everything and finish 256 KiB cleanly with ZERO livelock!
        let link_fwd = RefCell::new(SimLink::new(LinkConfig::default()));
        let link_rev = RefCell::new(SimLink::new(LinkConfig::default()));
        let mut dev_s = SimDevice {
            rx: &link_rev,
            tx: &link_fwd,
        };
        let mut dev_r = SimDevice {
            rx: &link_fwd,
            tx: &link_rev,
        };

        let mut now = Instant::ZERO;
        let mut iface_s = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_s, now);
        iface_s.update_ip_addrs(|a| a.push(IpCidr::new(IP_SENDER, 24)).unwrap());
        let mut iface_r = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_r, now);
        iface_r.update_ip_addrs(|a| a.push(IpCidr::new(IP_RECEIVER, 24)).unwrap());

        let mut sock_s = Socket::new(
            SocketBuffer::new(vec![0u8; 32 * 1024]),
            SocketBuffer::new(vec![0u8; 256 * 1024]),
        );
        configure_socket(&mut sock_s, StackProfile::bbr_full());

        let mut sock_r = Socket::new(
            SocketBuffer::new(vec![0u8; 64 * 1024]),
            SocketBuffer::new(vec![0u8; 32 * 1024]),
        );
        configure_socket(&mut sock_r, StackProfile::bbr_full());

        sock_r.listen(9001).unwrap();
        sock_s.connect(iface_s.context(), (IP_RECEIVER, 9001), 40001).unwrap();

        let mut store_s = [crate::iface::SocketStorage::EMPTY; 1];
        let mut set_s = SocketSet::new(&mut store_s[..]);
        let h_s = set_s.add(sock_s);
        let mut store_r = [crate::iface::SocketStorage::EMPTY; 1];
        let mut set_r = SocketSet::new(&mut store_r[..]);
        let h_r = set_r.add(sock_r);

        let total = 256 * 1024;
        let mut sent = 0usize;
        let mut recvd = 0usize;
        let mut saw_zero_win = false;
        let mut zero_win_since: Option<Instant> = None;
        let mut last_sig = None;

        while recvd < total {
            assert!(now < Instant::from_secs(10), "zero-window recovery stalled");
            iface_s.poll(now, &mut dev_s, &mut set_s);
            {
                let s = set_s.get_mut::<Socket>(h_s);
                if s.state() == State::Established {
                    if s.remote_win_len == 0 && sent > 0 {
                        saw_zero_win = true;
                        zero_win_since.get_or_insert(now);
                    }
                    while sent < total && s.can_send() {
                        let rem = total - sent;
                        let n = s.send(|b| {
                            let k = b.len().min(rem);
                            (k, k)
                        }).unwrap();
                        if n == 0 {
                            break;
                        }
                        sent += n;
                    }
                }
            }
            iface_s.poll(now, &mut dev_s, &mut set_s);

            iface_r.poll(now, &mut dev_r, &mut set_r);
            let allow_drain = match zero_win_since {
                None => recvd < 16 * 1024,
                Some(t0) => now >= t0 + Duration::from_millis(1500),
            };
            if allow_drain {
                let r = set_r.get_mut::<Socket>(h_r);
                while r.can_recv() {
                    let n = r.recv(|b| (b.len(), b.len())).unwrap();
                    if n == 0 {
                        break;
                    }
                    recvd += n;
                }
            }
            iface_r.poll(now, &mut dev_r, &mut set_r);
            if recvd >= total {
                break;
            }

            let d_s = iface_s.poll_delay(now, &set_s);
            let d_r = iface_r.poll_delay(now, &set_r);
            let mut next = [
                link_fwd.borrow().next_event(),
                link_rev.borrow().next_event(),
                d_s.map(|d| now + d),
                d_r.map(|d| now + d),
            ]
            .into_iter()
            .flatten()
            .min()
            .unwrap();
            if let Some(t0) = zero_win_since {
                let wake = t0 + Duration::from_millis(1500);
                if wake > now {
                    next = next.min(wake);
                }
            }

            let sig = {
                let s = set_s.get::<Socket>(h_s);
                (
                    now,
                    sent,
                    recvd,
                    link_fwd.borrow().tx_count,
                    link_rev.borrow().tx_count,
                    s.remote_win_len,
                    s.local_seq_no.0,
                    s.remote_last_seq.0,
                )
            };
            if next <= now {
                assert_ne!(
                    last_sig,
                    Some(sig),
                    "ZERO-WINDOW LIVELOCK at t={now} (d_s={d_s:?}, d_r={d_r:?})"
                );
                last_sig = Some(sig);
            } else {
                last_sig = None;
                now = next;
            }
        }
        assert!(saw_zero_win, "test must actually exercise zero receiver window");
        assert_eq!(recvd, total);
    }

    #[test]
    fn edge_idle_30s_probe_rtt_expired_clean_restart() {
        // Send 512 KiB, go completely idle for 30s (expiring BBR's 10s min_rtt window),
        // then resume sending 512 KiB: must restart cleanly without deadlock, without
        // ProbeRTT stranding, and without a giant accumulated pacing burst.
        let link_fwd = RefCell::new(SimLink::new(LinkConfig::default()));
        let link_rev = RefCell::new(SimLink::new(LinkConfig::default()));
        let mut dev_s = SimDevice {
            rx: &link_rev,
            tx: &link_fwd,
        };
        let mut dev_r = SimDevice {
            rx: &link_fwd,
            tx: &link_rev,
        };

        let mut now = Instant::ZERO;
        let mut iface_s = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_s, now);
        iface_s.update_ip_addrs(|a| a.push(IpCidr::new(IP_SENDER, 24)).unwrap());
        let mut iface_r = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_r, now);
        iface_r.update_ip_addrs(|a| a.push(IpCidr::new(IP_RECEIVER, 24)).unwrap());

        let mut sock_s = Socket::new(
            SocketBuffer::new(vec![0u8; 64 * 1024]),
            SocketBuffer::new(vec![0u8; 1024 * 1024]),
        );
        configure_socket(&mut sock_s, StackProfile::bbr_full());
        let mut sock_r = Socket::new(
            SocketBuffer::new(vec![0u8; 1024 * 1024]),
            SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        configure_socket(&mut sock_r, StackProfile::bbr_full());
        sock_r.listen(9002).unwrap();
        sock_s.connect(iface_s.context(), (IP_RECEIVER, 9002), 40002).unwrap();

        let mut store_s = [crate::iface::SocketStorage::EMPTY; 1];
        let mut set_s = SocketSet::new(&mut store_s[..]);
        let h_s = set_s.add(sock_s);
        let mut store_r = [crate::iface::SocketStorage::EMPTY; 1];
        let mut set_r = SocketSet::new(&mut store_r[..]);
        let h_r = set_r.add(sock_r);

        let phase_bytes = 512 * 1024;
        let mut sent = 0usize;
        let mut recvd = 0usize;
        let mut restart_at = now;

        for phase in 0..2 {
            let target_total = (phase + 1) * phase_bytes;
            let mut last_sig = None;
            while recvd < target_total {
                iface_s.poll(now, &mut dev_s, &mut set_s);
                {
                    let s = set_s.get_mut::<Socket>(h_s);
                    if s.state() == State::Established {
                        while sent < target_total && s.can_send() {
                            let rem = target_total - sent;
                            let n = s
                                .send(|b| {
                                    let k = b.len().min(rem);
                                    (k, k)
                                })
                                .unwrap();
                            if n == 0 {
                                break;
                            }
                            sent += n;
                        }
                    }
                }
                iface_s.poll(now, &mut dev_s, &mut set_s);
                iface_r.poll(now, &mut dev_r, &mut set_r);
                {
                    let r = set_r.get_mut::<Socket>(h_r);
                    while r.can_recv() {
                        let n = r.recv(|b| (b.len(), b.len())).unwrap();
                        if n == 0 {
                            break;
                        }
                        recvd += n;
                    }
                }
                iface_r.poll(now, &mut dev_r, &mut set_r);
                if recvd >= target_total {
                    break;
                }
                let d_s = iface_s.poll_delay(now, &set_s);
                let d_r = iface_r.poll_delay(now, &set_r);
                let next = [
                    link_fwd.borrow().next_event(),
                    link_rev.borrow().next_event(),
                    d_s.map(|d| now + d),
                    d_r.map(|d| now + d),
                ]
                .into_iter()
                .flatten()
                .min()
                .expect("stalled during idle-restart phase");
                let sig = (
                    now,
                    sent,
                    recvd,
                    link_fwd.borrow().tx_count,
                    link_rev.borrow().tx_count,
                );
                if next <= now {
                    assert_ne!(last_sig, Some(sig), "LIVELOCK at t={now}");
                    last_sig = Some(sig);
                } else {
                    last_sig = None;
                    now = next;
                }
            }

            if phase == 0 {
                // Drain final ACKs so sender returns to idle (in_flight == 0).
                loop {
                    let ev = {
                        let a = link_fwd.borrow().next_event();
                        let b = link_rev.borrow().next_event();
                        match (a, b) {
                            (Some(x), Some(y)) => Some(x.min(y)),
                            (x, y) => x.or(y),
                        }
                    };
                    let Some(ev) = ev else { break };
                    now = now.max(ev);
                    iface_s.poll(now, &mut dev_s, &mut set_s);
                    iface_r.poll(now, &mut dev_r, &mut set_r);
                }
                // Advance virtual clock by 30 seconds of complete idle!
                now += Duration::from_secs(30);
                // Reset burst counter right before restart to verify no giant burst on idle wake!
                {
                    let mut lf = link_fwd.borrow_mut();
                    lf.max_burst_in_1ms = 0;
                    lf.window_1ms_start = now;
                    lf.window_1ms_bytes = 0;
                }
                restart_at = now;
            }
        }

        let restart_elapsed_ms = (now - restart_at).total_millis();
        let max_burst = link_fwd.borrow().max_burst_in_1ms;
        assert_eq!(recvd, 2 * phase_bytes);
        assert!(
            restart_elapsed_ms < 1000,
            "idle restart should complete 512 KiB cleanly without deadlock (took {restart_elapsed_ms} ms)"
        );
        // At 12.5 MB/s (12.5 KB/ms), a clean restart burst should stay well under 32 KB in 1ms.
        assert!(
            max_burst <= 36 * 1024,
            "idle restart unleashed giant burst: {max_burst} bytes in 1 ms"
        );
    }

    #[test]
    fn edge_seq_wraparound_delivery_and_bbr() {
        let mut profile = StackProfile::bbr_full();
        profile.initial_seq = Some(TcpSeqNumber((u32::MAX - 2000) as i32));
        let fwd = SimLink::new(LinkConfig {
            loss_rate: 0.03,
            seed: 0xFFFF_1234,
            ..LinkConfig::default()
        });
        let total = 256 * 1024;
        let stats = run_transfer(
            profile,
            fwd,
            SimLink::new(LinkConfig::default()),
            total,
            Duration::from_secs(10),
        );
        assert_eq!(stats.bytes_received, total);
        assert!(
            stats.delivered_bytes_sampler <= total as u64,
            "seq wraparound must not double-count delivered bytes"
        );
    }

    #[test]
    fn edge_competing_bbr_and_cubic_flows() {
        // Two flows (1 BBR+RACK+TLP, 1 CUBIC) sharing a single 100 Mbps / 40ms bottleneck queue.
        let link_fwd = RefCell::new(SimLink::new(LinkConfig {
            bandwidth_bps: 12_500_000,
            one_way_delay_us: 20_000,
            queue_bytes: 512 * 1024,
            loss_rate: 0.0,
            ..LinkConfig::default()
        }));
        let link_rev = RefCell::new(SimLink::new(LinkConfig::default()));
        let mut dev_s = SimDevice {
            rx: &link_rev,
            tx: &link_fwd,
        };
        let mut dev_r = SimDevice {
            rx: &link_fwd,
            tx: &link_rev,
        };

        let mut now = Instant::ZERO;
        let mut iface_s = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_s, now);
        iface_s.update_ip_addrs(|a| a.push(IpCidr::new(IP_SENDER, 24)).unwrap());
        let mut iface_r = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_r, now);
        iface_r.update_ip_addrs(|a| a.push(IpCidr::new(IP_RECEIVER, 24)).unwrap());

        let mut s_bbr = Socket::new(
            SocketBuffer::new(vec![0u8; 64 * 1024]),
            SocketBuffer::new(vec![0u8; 1024 * 1024]),
        );
        configure_socket(&mut s_bbr, StackProfile::bbr_full());
        let mut r_bbr = Socket::new(
            SocketBuffer::new(vec![0u8; 1024 * 1024]),
            SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        configure_socket(&mut r_bbr, StackProfile::bbr_full());
        r_bbr.listen(9100).unwrap();
        s_bbr.connect(iface_s.context(), (IP_RECEIVER, 9100), 41000).unwrap();

        let mut s_cub = Socket::new(
            SocketBuffer::new(vec![0u8; 64 * 1024]),
            SocketBuffer::new(vec![0u8; 1024 * 1024]),
        );
        configure_socket(&mut s_cub, StackProfile::cubic_baseline());
        let mut r_cub = Socket::new(
            SocketBuffer::new(vec![0u8; 1024 * 1024]),
            SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        configure_socket(&mut r_cub, StackProfile::cubic_baseline());
        r_cub.listen(9101).unwrap();
        s_cub.connect(iface_s.context(), (IP_RECEIVER, 9101), 41001).unwrap();

        let mut store_s = [crate::iface::SocketStorage::EMPTY; 2];
        let mut set_s = SocketSet::new(&mut store_s[..]);
        let hs_bbr = set_s.add(s_bbr);
        let hs_cub = set_s.add(s_cub);

        let mut store_r = [crate::iface::SocketStorage::EMPTY; 2];
        let mut set_r = SocketSet::new(&mut store_r[..]);
        let hr_bbr = set_r.add(r_bbr);
        let hr_cub = set_r.add(r_cub);

        let duration = Duration::from_secs(3);
        let mut bbr_recv = 0usize;
        let mut cub_recv = 0usize;
        let mut last_sig = None;

        while now < Instant::ZERO + duration {
            iface_s.poll(now, &mut dev_s, &mut set_s);
            for h in [hs_bbr, hs_cub] {
                let s = set_s.get_mut::<Socket>(h);
                if s.state() == State::Established {
                    while s.can_send() {
                        let n = s.send(|b| (b.len(), b.len())).unwrap();
                        if n == 0 {
                            break;
                        }
                    }
                }
            }
            iface_s.poll(now, &mut dev_s, &mut set_s);

            iface_r.poll(now, &mut dev_r, &mut set_r);
            for (h, acc) in [(hr_bbr, &mut bbr_recv), (hr_cub, &mut cub_recv)] {
                let r = set_r.get_mut::<Socket>(h);
                while r.can_recv() {
                    let n = r.recv(|b| (b.len(), b.len())).unwrap();
                    if n == 0 {
                        break;
                    }
                    *acc += n;
                }
            }
            iface_r.poll(now, &mut dev_r, &mut set_r);

            let d_s = iface_s.poll_delay(now, &set_s);
            let d_r = iface_r.poll_delay(now, &set_r);
            let next = [
                link_fwd.borrow().next_event(),
                link_rev.borrow().next_event(),
                d_s.map(|d| now + d),
                d_r.map(|d| now + d),
            ]
            .into_iter()
            .flatten()
            .min()
            .unwrap();
            let sig = (now, bbr_recv, cub_recv, link_fwd.borrow().tx_count, link_rev.borrow().tx_count);
            if next <= now {
                assert_ne!(last_sig, Some(sig), "COMPETING FLOWS LIVELOCK at t={now}");
                last_sig = Some(sig);
            } else {
                last_sig = None;
                now = next;
            }
        }

        let bbr_mb = bbr_recv as f64 / (1024.0 * 1024.0);
        let cub_mb = cub_recv as f64 / (1024.0 * 1024.0);
        let total_mb = bbr_mb + cub_mb;
        std::eprintln!(
            "[COMPETING 3s 100Mbps 40ms] BBR={bbr_mb:.2} MiB ({:.1}%) vs CUBIC={cub_mb:.2} MiB ({:.1}%)",
            100.0 * bbr_mb / total_mb,
            100.0 * cub_mb / total_mb
        );
        assert!(
            bbr_mb >= 0.15 * total_mb && cub_mb >= 0.15 * total_mb,
            "neither competing flow may starve: BBR={bbr_mb:.2} MiB, CUBIC={cub_mb:.2} MiB"
        );
    }
}
