//! Safe wrappers over the cyclejitter C and C++ libraries.
//!
//! One inner module per header:
//! - [`capture`]: `core/cyclejitter_core.h`, reading a capture packet by packet.
//! - [`dissect`]: `core/cyclejitter_dissect.h`, one frame to its flow key and counters.
//! - [`ml`]: `ml/cyclejitter_ml.h`, periods, jitter, losses, episodes, clusters, ranking.
//!
//! Rules every function here follows:
//! - No raw pointer leaves this module. Slices carry their length, and every
//!   length is checked before it reaches C.
//! - Every status code from C becomes an error. None is ignored.
//! - Output buffers are allocated here and sized from the counts C reports. When
//!   C needs room, the first call only counts and the second call fills.
//! - A panic inside a capture callback never unwinds into C. It is caught, C is
//!   told to stop, and the panic is resumed in Rust after C returns.

use std::ffi::c_int;
use std::fmt;

/// Raw declarations and C-layout structs. Private: callers use the wrappers.
mod sys {
    use super::ml::Params;
    use std::ffi::{c_int, c_void};

    pub const CJ_OK: c_int = 0;
    pub const CJ_BAD_INPUT: c_int = -1;
    pub const CJ_TRUNCATED: c_int = -2;
    pub const CJ_UNSUPPORTED: c_int = -3;

    pub const CJML_OK: i32 = 0;
    pub const CJML_ERR_ARG: i32 = -2;
    pub const CJML_ERR_NODATA: i32 = -3;
    pub const CJML_ERR_DEGEN: i32 = -4;
    pub const CJML_ERR_ALLOC: i32 = -6;

    /// `cj_flow_key` from core/cyclejitter_dissect.h. Field order and types match the C struct.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct RawFlowKey {
        pub protocol: u32,
        pub src_mac: [u8; 6],
        pub dst_mac: [u8; 6],
        pub ethertype: u16,
        pub frame_id: u16,
        pub appid: u16,
        pub src_ip: u32,
        pub dst_ip: u32,
        pub src_port: u16,
        pub dst_port: u16,
        pub connection_id: u32,
        pub unit_id: u8,
        pub function_code: u8,
        pub has_start_address: u8,
        pub start_address: u16,
    }

    /// `cj_frame` from core/cyclejitter_dissect.h.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct RawFrame {
        pub timestamp_seconds: f64,
        pub key: RawFlowKey,
        pub fell_back: u8,
        pub seen_not_analysed: u8,
        pub has_cycle_counter: u8,
        pub cycle_counter_may_be_padded: u8,
        pub cycle_counter: u16,
        pub has_goose_numbers: u8,
        pub st_num: u32,
        pub sq_num: u32,
        pub has_sequence: u8,
        pub sequence: u32,
    }

    /// `cj_capture_summary` from core/cyclejitter_core.h.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct RawCaptureSummary {
        pub untimed_packets: usize,
        pub seen_not_analysed: usize,
    }

    /// `cj_packet_fn` from core/cyclejitter_core.h.
    pub type RawPacketFn =
        unsafe extern "C" fn(*mut c_void, u32, f64, *const u8, usize, usize, c_int) -> c_int;

    /// `cjml_period_result` from ml/cyclejitter_ml.h.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct RawPeriod {
        pub period: f64,
        pub cyclic_share: f64,
        pub silhouette: f64,
        pub centroids: [f64; 3],
        pub cluster_counts: [i32; 3],
        pub k: i32,
        pub cyclic: i32,
    }

    /// `cjml_jitter_result` from ml/cyclejitter_ml.h.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct RawJitter {
        pub p50_dev: f64,
        pub p99_dev: f64,
        pub max_dev: f64,
        pub share_over_25: f64,
        pub share_over_50: f64,
        pub n_used: usize,
        pub p99_frac: f64,
    }

    /// `cjml_losses_result` from ml/cyclejitter_ml.h.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct RawLossTotals {
        pub lost_total: i64,
        pub lost_by_gap: i64,
        pub lost_by_counter: i64,
        pub n_events: usize,
        pub counter_unknown: i64,
    }

    /// `cjml_loss_event` from ml/cyclejitter_ml.h.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct RawLossEvent {
        pub gap_index: usize,
        pub cycles: i32,
        pub lost: i32,
        pub evidence: i32,
    }

    /// `cjml_window_stat` from ml/cyclejitter_ml.h.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct RawWindow {
        pub start: f64,
        pub end: f64,
        pub n_gaps: usize,
        pub med_dev: f64,
        pub losses: i32,
        pub flagged: i32,
    }

    /// `cjml_episode` from ml/cyclejitter_ml.h.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct RawEpisode {
        pub start: f64,
        pub end: f64,
        pub window_first: i32,
        pub window_last: i32,
        pub worst_dev: f64,
        pub losses: i64,
        pub duration: f64,
    }

    /// `cjml_episode_cluster` from ml/cyclejitter_ml.h.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct RawCluster {
        pub start: f64,
        pub end: f64,
        pub n_episodes: i32,
        pub n_flows: i32,
        pub n_devices: i32,
        pub recommendation: i32,
    }

    /// `cjml_flow_metrics` from ml/cyclejitter_ml.h.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct RawFlowMetrics {
        pub cyclic: i32,
        pub period: f64,
        pub p99_dev: f64,
        pub share_over_25: f64,
        pub losses: i64,
    }

    extern "C" {
        pub fn cj_read_capture_summary(
            data: *const u8,
            length: usize,
            callback: Option<RawPacketFn>,
            context: *mut c_void,
            summary: *mut RawCaptureSummary,
        ) -> c_int;

        pub fn cj_dissect_frame(
            link_type: u32,
            packet: *const u8,
            length: usize,
            timestamp_seconds: f64,
            out: *mut RawFrame,
        ) -> c_int;

        pub fn cj_dissect_frame_meta(
            link_type: u32,
            packet: *const u8,
            length: usize,
            original_length: usize,
            fcs_bytes: c_int,
            timestamp_seconds: f64,
            out: *mut RawFrame,
        ) -> c_int;

        pub fn cj_flow_key_equal(a: *const RawFlowKey, b: *const RawFlowKey) -> c_int;

        pub fn cjml_default_params(p: *mut Params);
        pub fn cjml_check_params(p: *const Params) -> i32;

        pub fn cjml_find_period(
            gaps: *const f64,
            n: usize,
            params: *const Params,
            out: *mut RawPeriod,
        ) -> i32;

        pub fn cjml_jitter_stats(
            gaps: *const f64,
            n: usize,
            period: f64,
            params: *const Params,
            out: *mut RawJitter,
        ) -> i32;

        pub fn cjml_counter_deltas(
            counters: *const u32,
            n: usize,
            modulus: u32,
            params: *const Params,
            deltas: *mut i64,
        ) -> i32;

        pub fn cjml_losses(
            gaps: *const f64,
            n: usize,
            period: f64,
            counter_deltas: *const i64,
            params: *const Params,
            out: *mut RawLossTotals,
            events: *mut RawLossEvent,
            events_cap: usize,
            events_written: *mut usize,
        ) -> i32;

        pub fn cjml_episodes(
            gaps: *const f64,
            gap_start: *const f64,
            n: usize,
            period: f64,
            counter_deltas: *const i64,
            params: *const Params,
            windows: *mut RawWindow,
            windows_cap: usize,
            windows_written: *mut usize,
            episodes: *mut RawEpisode,
            episodes_cap: usize,
            episodes_written: *mut usize,
        ) -> i32;

        pub fn cjml_cluster_episodes(
            episodes: *const RawEpisode,
            flow_id: *const i32,
            device_id: *const i32,
            n: usize,
            cluster_of: *mut i32,
            clusters: *mut RawCluster,
            clusters_cap: usize,
            clusters_written: *mut usize,
        ) -> i32;

        pub fn cjml_rank_flows(
            flows: *const RawFlowMetrics,
            n: usize,
            params: *const Params,
            grade: *mut i32,
            order: *mut i32,
        ) -> i32;
    }
}

/// Error from the core (capture and dissect) status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreError {
    /// A pointer or length was rejected by the C library.
    BadInput,
    /// The data ends inside a header that the reader needs.
    Truncated,
    /// The link type or file format is not handled.
    Unsupported,
    /// A status or value outside the documented set (also used for an unknown protocol number).
    Unexpected(i32),
}

impl CoreError {
    /// Maps a nonzero core status code. `CJ_OK` must be handled by the caller.
    fn from_status(status: c_int) -> Self {
        match status {
            sys::CJ_BAD_INPUT => Self::BadInput,
            sys::CJ_TRUNCATED => Self::Truncated,
            sys::CJ_UNSUPPORTED => Self::Unsupported,
            other => Self::Unexpected(other),
        }
    }
}

fn core_status(status: c_int) -> Result<(), CoreError> {
    if status == sys::CJ_OK {
        Ok(())
    } else {
        Err(CoreError::from_status(status))
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadInput => f.write_str("bad input: a pointer or length was rejected"),
            Self::Truncated => f.write_str("truncated: the data ends inside a header"),
            Self::Unsupported => f.write_str("unsupported link type or file format"),
            Self::Unexpected(code) => write!(f, "unexpected status {code} from the C library"),
        }
    }
}

impl std::error::Error for CoreError {}

/// Capture file reading and the packet callback.
pub mod capture {
    use super::{core_status, sys, CoreError};
    use std::any::Any;
    use std::ffi::{c_int, c_void};
    use std::fmt;
    use std::panic::{self, AssertUnwindSafe};

    /// One packet as the capture stored it. `data` is valid only inside the callback.
    #[derive(Debug, Clone, Copy)]
    pub struct Packet<'a> {
        /// Pcap link-type number. Convert with `dissect::LinkType::try_from`.
        pub link_type: u32,
        /// Seconds; NaN for a Simple Packet Block, which has no timestamp.
        pub timestamp_seconds: f64,
        /// The captured bytes, starting at the link-layer header.
        pub data: &'a [u8],
        /// Length before snaplen truncation; never less than `data.len()`.
        pub original_length: usize,
        /// Captured frame check sequence length, or `None` when the capture does not say.
        pub fcs_bytes: Option<u32>,
    }

    /// Counts gathered while reading a whole capture.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CaptureSummary {
        /// Packets without a timestamp (Simple Packet Blocks).
        pub untimed_packets: usize,
        /// Packets the library saw but did not analyse (IPv6 or fragments).
        pub seen_not_analysed: usize,
    }

    /// Failure of a capture read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CaptureError<E> {
        /// A status from the C reader.
        Core(CoreError),
        /// C passed a NULL packet with a nonzero length.
        BadPacket,
        /// The callback returned an error. Parsing stopped there and the partial counts are discarded.
        Callback(E),
    }

    impl<E: fmt::Display> fmt::Display for CaptureError<E> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Core(err) => err.fmt(f),
                Self::BadPacket => f.write_str("the C reader passed a NULL packet"),
                Self::Callback(err) => write!(f, "packet callback failed: {err}"),
            }
        }
    }

    /// Returned to C by the trampoline: 0 continues, anything else stops parsing.
    const CONTINUE: c_int = 0;
    const STOP: c_int = 1;

    enum Fault<E> {
        Callback(E),
        Panic(Box<dyn Any + Send>),
        BadPacket,
    }

    struct State<F, E> {
        callback: F,
        fault: Option<Fault<E>>,
    }

    /// C calls this once per packet. It is the only code that touches `State` during the read.
    ///
    /// # Safety
    /// `context` must be the `*mut State<F, E>` that `read_capture_summary` passed to C,
    /// still alive and not otherwise borrowed. C passes it back unchanged and calls this
    /// function only while `read_capture_summary` is running.
    unsafe extern "C" fn on_packet<F, E>(
        context: *mut c_void,
        link_type: u32,
        timestamp_seconds: f64,
        packet: *const u8,
        length: usize,
        original_length: usize,
        fcs_bytes: c_int,
    ) -> c_int
    where
        F: FnMut(&Packet<'_>) -> Result<(), E>,
    {
        // SAFETY: `context` is the live `State<F, E>` described in this function's contract.
        let state = unsafe { &mut *context.cast::<State<F, E>>() };
        let data: &[u8] = if length == 0 {
            &[]
        } else if packet.is_null() {
            state.fault = Some(Fault::BadPacket);
            return STOP;
        } else {
            // SAFETY: the core header promises the packet view is valid for `length` bytes
            // for the duration of this callback. The pointer is non-null and checked above.
            unsafe { std::slice::from_raw_parts(packet, length) }
        };
        let view = Packet {
            link_type,
            timestamp_seconds,
            data,
            original_length,
            fcs_bytes: u32::try_from(fcs_bytes).ok(),
        };
        match panic::catch_unwind(AssertUnwindSafe(|| (state.callback)(&view))) {
            Ok(Ok(())) => CONTINUE,
            Ok(Err(err)) => {
                state.fault = Some(Fault::Callback(err));
                STOP
            }
            Err(payload) => {
                state.fault = Some(Fault::Panic(payload));
                STOP
            }
        }
    }

    /// Reads every packet of a classic or pcapng capture, calling `callback` once per packet,
    /// and returns the counts. Pass `|_| Ok::<(), Infallible>(())` to count without looking at packets.
    ///
    /// The first `Err` from the callback stops the read and is returned as
    /// `CaptureError::Callback`. A panic in the callback is resumed here, after C has returned.
    pub fn read_capture_summary<F, E>(
        data: &[u8],
        callback: F,
    ) -> Result<CaptureSummary, CaptureError<E>>
    where
        F: FnMut(&Packet<'_>) -> Result<(), E>,
    {
        let mut state = State {
            callback,
            fault: None,
        };
        let mut raw = sys::RawCaptureSummary::default();
        // SAFETY: `data.as_ptr()` is valid for `data.len()` bytes for the whole call. The context
        // is `&mut state`, which outlives the call and is reached only through `on_packet::<F, E>`,
        // the callback passed alongside it. `raw` is a writable, correctly laid-out summary struct.
        let status = unsafe {
            sys::cj_read_capture_summary(
                data.as_ptr(),
                data.len(),
                Some(on_packet::<F, E>),
                (&mut state as *mut State<F, E>).cast::<c_void>(),
                &mut raw,
            )
        };
        match state.fault.take() {
            Some(Fault::Callback(err)) => return Err(CaptureError::Callback(err)),
            Some(Fault::Panic(payload)) => panic::resume_unwind(payload),
            Some(Fault::BadPacket) => return Err(CaptureError::BadPacket),
            None => {}
        }
        core_status(status).map_err(CaptureError::Core)?;
        Ok(CaptureSummary {
            untimed_packets: raw.untimed_packets,
            seen_not_analysed: raw.seen_not_analysed,
        })
    }
}

/// Frame dissection: one captured frame to its flow key and counters.
pub mod dissect {
    use super::{core_status, sys, CoreError};
    use std::ffi::c_int;
    use std::net::Ipv4Addr;

    /// Link types the dissector reads. The numbers are the pcap link-type values.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LinkType {
        Ethernet,
        /// Linux cooked capture, version 1 (16-byte header).
        LinuxCooked,
        /// Linux cooked capture, version 2 (20-byte header).
        LinuxCookedV2,
    }

    impl LinkType {
        fn number(self) -> u32 {
            match self {
                Self::Ethernet => 1,
                Self::LinuxCooked => 113,
                Self::LinuxCookedV2 => 276,
            }
        }
    }

    impl TryFrom<u32> for LinkType {
        type Error = CoreError;

        fn try_from(raw: u32) -> Result<Self, CoreError> {
            match raw {
                1 => Ok(Self::Ethernet),
                113 => Ok(Self::LinuxCooked),
                276 => Ok(Self::LinuxCookedV2),
                _ => Err(CoreError::Unsupported),
            }
        }
    }

    /// The protocol family a frame was read as. `Generic` is the fallback.
    #[repr(u32)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Protocol {
        Generic = 0,
        ProfinetRt = 1,
        EtherCat = 2,
        Goose = 3,
        EthernetIpIo = 4,
        ModbusTcp = 5,
        Udp = 6,
    }

    impl Protocol {
        fn from_raw(raw: u32) -> Result<Self, CoreError> {
            match raw {
                0 => Ok(Self::Generic),
                1 => Ok(Self::ProfinetRt),
                2 => Ok(Self::EtherCat),
                3 => Ok(Self::Goose),
                4 => Ok(Self::EthernetIpIo),
                5 => Ok(Self::ModbusTcp),
                6 => Ok(Self::Udp),
                other => Err(CoreError::Unexpected(other as i32)),
            }
        }
    }

    /// The identity of a conversation. Fields the protocol does not use are zero or `None`.
    /// Equal keys mean the same flow; [`same_flow`] asks the C library for the same answer.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct FlowKey {
        pub protocol: Protocol,
        /// Sender. Zero for Linux cooked captures, which do not store the destination MAC.
        pub src_mac: [u8; 6],
        /// Receiver. Zero for Linux cooked captures and for EtherCAT and GOOSE keys.
        pub dst_mac: [u8; 6],
        /// Generic key only: the EtherType after the VLAN tags.
        pub ethertype: u16,
        /// PROFINET RT frame ID.
        pub frame_id: u16,
        /// GOOSE APPID.
        pub appid: u16,
        pub src_ip: Ipv4Addr,
        pub dst_ip: Ipv4Addr,
        /// UDP only.
        pub src_port: u16,
        /// UDP only.
        pub dst_port: u16,
        /// EtherNet/IP implicit I/O connection ID.
        pub connection_id: u32,
        /// Modbus/TCP unit identifier.
        pub unit_id: u8,
        /// Modbus/TCP function code.
        pub function_code: u8,
        /// Modbus/TCP start address, for the function codes that carry one.
        pub start_address: Option<u16>,
    }

    impl FlowKey {
        fn from_raw(raw: &sys::RawFlowKey) -> Result<Self, CoreError> {
            Ok(Self {
                protocol: Protocol::from_raw(raw.protocol)?,
                src_mac: raw.src_mac,
                dst_mac: raw.dst_mac,
                ethertype: raw.ethertype,
                frame_id: raw.frame_id,
                appid: raw.appid,
                src_ip: Ipv4Addr::from(raw.src_ip),
                dst_ip: Ipv4Addr::from(raw.dst_ip),
                src_port: raw.src_port,
                dst_port: raw.dst_port,
                connection_id: raw.connection_id,
                unit_id: raw.unit_id,
                function_code: raw.function_code,
                start_address: (raw.has_start_address != 0).then_some(raw.start_address),
            })
        }

        fn to_raw(self) -> sys::RawFlowKey {
            sys::RawFlowKey {
                protocol: self.protocol as u32,
                src_mac: self.src_mac,
                dst_mac: self.dst_mac,
                ethertype: self.ethertype,
                frame_id: self.frame_id,
                appid: self.appid,
                src_ip: u32::from(self.src_ip),
                dst_ip: u32::from(self.dst_ip),
                src_port: self.src_port,
                dst_port: self.dst_port,
                connection_id: self.connection_id,
                unit_id: self.unit_id,
                function_code: self.function_code,
                has_start_address: u8::from(self.start_address.is_some()),
                start_address: self.start_address.unwrap_or(0),
            }
        }
    }

    /// PROFINET RT cycle counter. One unit is 31.25 microseconds.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CycleCounter {
        pub value: u16,
        /// True for frames of 64 bytes or less: the counter may be padding, so check it against the timing.
        pub may_be_padded: bool,
    }

    /// GOOSE state number and sequence number. The sequence restarts when the state changes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GooseNumbers {
        pub st_num: u32,
        pub sq_num: u32,
    }

    /// One frame, read.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Frame {
        /// Copied from the capture; NaN when the capture stores none.
        pub timestamp_seconds: f64,
        pub key: FlowKey,
        /// The frame claimed a protocol but its header was cut short or inconsistent; `key` is the coarser fallback.
        pub fell_back: bool,
        /// IPv6 or fragmented IPv4: the frame was seen but not analysed.
        pub seen_not_analysed: bool,
        pub cycle_counter: Option<CycleCounter>,
        pub goose: Option<GooseNumbers>,
        /// EtherNet/IP I/O encapsulation sequence number.
        pub sequence: Option<u32>,
    }

    impl Frame {
        fn from_raw(raw: &sys::RawFrame) -> Result<Self, CoreError> {
            Ok(Self {
                timestamp_seconds: raw.timestamp_seconds,
                key: FlowKey::from_raw(&raw.key)?,
                fell_back: raw.fell_back != 0,
                seen_not_analysed: raw.seen_not_analysed != 0,
                cycle_counter: (raw.has_cycle_counter != 0).then_some(CycleCounter {
                    value: raw.cycle_counter,
                    may_be_padded: raw.cycle_counter_may_be_padded != 0,
                }),
                goose: (raw.has_goose_numbers != 0).then_some(GooseNumbers {
                    st_num: raw.st_num,
                    sq_num: raw.sq_num,
                }),
                sequence: (raw.has_sequence != 0).then_some(raw.sequence),
            })
        }
    }

    fn finish(status: c_int, raw: &sys::RawFrame) -> Result<Frame, CoreError> {
        core_status(status)?;
        Frame::from_raw(raw)
    }

    /// Reads one frame with its FCS length unknown. The flow key is filled in, but the counters
    /// (cycle counter, GOOSE numbers, sequence) are withheld, as the C header requires. Use
    /// [`dissect_frame_meta`] with a known FCS length to read them.
    pub fn dissect_frame(
        link: LinkType,
        packet: &[u8],
        timestamp_seconds: f64,
    ) -> Result<Frame, CoreError> {
        let mut raw = sys::RawFrame::default();
        // SAFETY: `packet.as_ptr()` is valid for `packet.len()` bytes for the call. `raw` is a
        // writable RawFrame; C fills it only on success and we read it only then.
        let status = unsafe {
            sys::cj_dissect_frame(
                link.number(),
                packet.as_ptr(),
                packet.len(),
                timestamp_seconds,
                &mut raw,
            )
        };
        finish(status, &raw)
    }

    /// Reads one frame that was cut by the snap length or has known FCS and original length.
    /// Counters are withheld unless `fcs_bytes` is known and `original_length` is complete.
    /// `original_length` must be at least `packet.len()`, or the result is `BadInput`.
    pub fn dissect_frame_meta(
        link: LinkType,
        packet: &[u8],
        original_length: usize,
        fcs_bytes: Option<u32>,
        timestamp_seconds: f64,
    ) -> Result<Frame, CoreError> {
        let fcs = match fcs_bytes {
            None => -1,
            Some(bytes) => c_int::try_from(bytes).map_err(|_| CoreError::BadInput)?,
        };
        let mut raw = sys::RawFrame::default();
        // SAFETY: `packet.as_ptr()` is valid for `packet.len()` bytes for the call. `fcs` is -1 or a
        // non-negative int. `raw` is a writable RawFrame, read only when C reports success.
        let status = unsafe {
            sys::cj_dissect_frame_meta(
                link.number(),
                packet.as_ptr(),
                packet.len(),
                original_length,
                fcs,
                timestamp_seconds,
                &mut raw,
            )
        };
        finish(status, &raw)
    }

    /// True when both keys name the same flow, decided by `cj_flow_key_equal`.
    pub fn same_flow(a: &FlowKey, b: &FlowKey) -> bool {
        let (a, b) = (a.to_raw(), b.to_raw());
        // SAFETY: both pointers refer to live local RawFlowKey values; C only reads them.
        unsafe { sys::cj_flow_key_equal(&a, &b) == 1 }
    }
}

/// Period finding, jitter, counters, losses, episodes, clusters and ranking.
pub mod ml {
    use super::sys;
    use std::fmt;
    use std::ptr;

    /// Largest input array length the library accepts (`CJML_MAX_N`).
    pub const MAX_LEN: usize = 1 << 24;
    /// Largest number of k-means clusters (`CJML_MAX_K`).
    const MAX_K: usize = 3;

    /// Tunable thresholds, same layout as `cjml_params`. Use `Params::default()` for the documented values.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Params {
        /// Share of gaps at a multiple of the period for a flow to count as cyclic (0.05 to 1.0).
        pub cyclic_share: f64,
        /// Tolerance around a multiple, as a fraction of the period (0.01 to 1.0).
        pub near_tol: f64,
        /// p99 deviation over the period above which a flow is unsteady (0 to 100).
        pub unsteady_p99_frac: f64,
        /// Share of gaps deviating beyond 25 % of the period above which a flow is unsteady (0 to 1).
        pub unsteady_share_frac: f64,
        /// Episode flag: median plus this many MADs (0 to 100).
        pub episode_mads: f64,
        /// Largest gap-to-period multiple considered (1 to 16).
        pub max_multiple: i32,
        /// Largest k-means k tried (1 to 3).
        pub k_max: i32,
        /// Fewest gaps before a period is claimed.
        pub min_gaps: i32,
        /// Cycles per episode window (1 to 100000).
        pub window_cycles: i32,
        /// Largest believable counter jump in cycles; larger jumps are treated as unknown.
        pub counter_max_delta: i64,
    }

    impl Params {
        fn zeroed() -> Self {
            Self {
                cyclic_share: 0.0,
                near_tol: 0.0,
                unsteady_p99_frac: 0.0,
                unsteady_share_frac: 0.0,
                episode_mads: 0.0,
                max_multiple: 0,
                k_max: 0,
                min_gaps: 0,
                window_cycles: 0,
                counter_max_delta: 0,
            }
        }

        /// Checks the ranges in the header. The functions below check again.
        pub fn check(&self) -> Result<(), MlError> {
            // SAFETY: `self` is a live Params with the C layout. C only reads it.
            status(unsafe { sys::cjml_check_params(self) })
        }
    }

    impl Default for Params {
        /// The documented defaults, taken from `cjml_default_params`.
        fn default() -> Self {
            let mut p = Self::zeroed();
            // SAFETY: `p` is a valid, writable Params with the C layout.
            unsafe { sys::cjml_default_params(&mut p) };
            p
        }
    }

    /// Failure of an ML call.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MlError {
        /// An input array is longer than `MAX_LEN`, or paired arrays differ in length.
        BadLength,
        /// A gap, period, parameter, device or flow value is outside its documented domain.
        InvalidValue,
        /// Too little data for a result, for example fewer gaps than `min_gaps`.
        NoData,
        /// The result is undefined for this data (flat or zero-span).
        Degenerate,
        /// The C library could not allocate its working memory.
        OutOfMemory,
        /// A status or value outside the documented set. Indicates a bug on one side of the boundary.
        Internal(i32),
    }

    impl fmt::Display for MlError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::BadLength => write!(f, "an input array is longer than {MAX_LEN} elements or its paired array differs in length"),
                Self::InvalidValue => f.write_str("a value is outside its documented range"),
                Self::NoData => f.write_str("too little data for a result"),
                Self::Degenerate => f.write_str("the result is undefined for this data"),
                Self::OutOfMemory => f.write_str("the C library ran out of memory"),
                Self::Internal(code) => write!(f, "unexpected status {code} from the C library"),
            }
        }
    }

    impl std::error::Error for MlError {}

    fn status(code: i32) -> Result<(), MlError> {
        match code {
            sys::CJML_OK => Ok(()),
            sys::CJML_ERR_ARG => Err(MlError::InvalidValue),
            sys::CJML_ERR_NODATA => Err(MlError::NoData),
            sys::CJML_ERR_DEGEN => Err(MlError::Degenerate),
            sys::CJML_ERR_ALLOC => Err(MlError::OutOfMemory),
            // NULL and CAP cannot occur here: every pointer is non-null and every buffer is sized from the counts C reported.
            other => Err(MlError::Internal(other)),
        }
    }

    fn check_len(len: usize) -> Result<(), MlError> {
        if len > MAX_LEN {
            Err(MlError::BadLength)
        } else {
            Ok(())
        }
    }

    /// `usize` from a C count or index that must not be negative.
    fn to_usize(value: i32) -> Result<usize, MlError> {
        usize::try_from(value).map_err(|_| MlError::Internal(value))
    }

    /// The optional per-gap counter deltas as a pointer for C; NULL means "gap evidence only".
    fn deltas_ptr(deltas: Option<&[i64]>, gaps_len: usize) -> Result<*const i64, MlError> {
        match deltas {
            None => Ok(ptr::null()),
            Some(d) if d.len() == gaps_len => Ok(d.as_ptr()),
            Some(_) => Err(MlError::BadLength),
        }
    }

    /// Result of the period search.
    #[derive(Debug, Clone, PartialEq)]
    pub struct PeriodResult {
        /// Refined period in the input unit (seconds). Zero when the library found none.
        pub period: f64,
        /// Share of gaps at 1 to `max_multiple` times the period.
        pub cyclic_share: f64,
        /// Mean silhouette width of the chosen k (singletons score zero).
        pub silhouette: f64,
        /// Chosen k-means k, 1 to 3.
        pub k: usize,
        /// Ascending cluster centroids, `k` values.
        pub centroids: Vec<f64>,
        /// Members per centroid, `k` values.
        pub cluster_counts: Vec<usize>,
        /// True when `cyclic_share` reaches `params.cyclic_share`.
        pub cyclic: bool,
    }

    /// Jitter summary, same layout as `cjml_jitter_result`. Deviations are absolute, in the input unit.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct JitterStats {
        pub p50_dev: f64,
        pub p99_dev: f64,
        pub max_dev: f64,
        pub share_over_25: f64,
        pub share_over_50: f64,
        pub n_used: usize,
        /// `p99_dev / period`.
        pub p99_frac: f64,
    }

    /// Totals of frames found missing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LossTotals {
        pub lost_total: i64,
        pub lost_by_gap: i64,
        pub lost_by_counter: i64,
        /// Gaps where the counter was unknown and the gap rule was used.
        pub counter_unknown: i64,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LossEvidence {
        /// The gap spans several periods.
        Gap,
        /// The protocol counter jumped.
        Counter,
    }

    /// One gap that hides missing frames.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LossEvent {
        /// Index into the gap array.
        pub gap_index: usize,
        /// The gap spans this many periods.
        pub cycles: usize,
        /// Frames missing here (`cycles - 1`).
        pub lost: usize,
        pub evidence: LossEvidence,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Losses {
        pub totals: LossTotals,
        pub events: Vec<LossEvent>,
    }

    /// One episode window. `med_dev` is NaN when the window holds no gap.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct WindowStat {
        pub start: f64,
        pub end: f64,
        pub n_gaps: usize,
        pub med_dev: f64,
        pub losses: usize,
        pub flagged: bool,
    }

    /// A merged run of flagged windows.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Episode {
        pub start: f64,
        pub end: f64,
        /// Index of the first flagged window in `Episodes::windows`.
        pub window_first: usize,
        /// Index of the last flagged window (inclusive).
        pub window_last: usize,
        /// Worst window median deviation inside the episode.
        pub worst_dev: f64,
        /// Losses summed over the episode.
        pub losses: i64,
        pub duration: f64,
    }

    #[derive(Debug, Clone, PartialEq)]
    pub struct Episodes {
        /// One entry per gap, in gap order.
        pub windows: Vec<WindowStat>,
        pub episodes: Vec<Episode>,
    }

    /// What the cluster is most likely to point at.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Recommendation {
        /// No device id was attached to any episode.
        Unknown,
        /// One device is involved: the device or its cable.
        Device,
        /// Two or more devices: a shared network path.
        Network,
    }

    /// A group of episodes whose time spans overlap across flows.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Cluster {
        pub start: f64,
        pub end: f64,
        pub n_episodes: usize,
        pub n_flows: usize,
        /// Distinct devices; `None` when no episode carried a device id.
        pub n_devices: Option<usize>,
        pub recommendation: Recommendation,
    }

    #[derive(Debug, Clone, PartialEq)]
    pub struct Clustering {
        /// Numbered by their earliest episode start.
        pub clusters: Vec<Cluster>,
        /// Cluster index for each input episode.
        pub cluster_of: Vec<usize>,
    }

    /// Measured values for one flow, as the ranking needs them.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct FlowMetrics {
        pub cyclic: bool,
        pub period: f64,
        pub p99_dev: f64,
        pub share_over_25: f64,
        pub losses: i64,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Grade {
        NotCyclic,
        Healthy,
        Unsteady,
        Losing,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Ranking {
        /// Grade of each input flow, in input order.
        pub grades: Vec<Grade>,
        /// Input indices, worst flow first.
        pub order: Vec<usize>,
    }

    impl PeriodResult {
        fn from_raw(raw: &sys::RawPeriod) -> Result<Self, MlError> {
            let k = to_usize(raw.k)?;
            if !(1..=MAX_K).contains(&k) {
                return Err(MlError::Internal(raw.k));
            }
            let cluster_counts = raw.cluster_counts[..k]
                .iter()
                .map(|&count| to_usize(count))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Self {
                period: raw.period,
                cyclic_share: raw.cyclic_share,
                silhouette: raw.silhouette,
                k,
                centroids: raw.centroids[..k].to_vec(),
                cluster_counts,
                cyclic: raw.cyclic != 0,
            })
        }
    }

    /// Clusters the gaps and finds the fundamental period (method 1).
    /// `gaps` are inter-arrival times in one unit; each must be finite and above zero.
    /// Needs at least `params.min_gaps` values, otherwise `NoData`.
    pub fn find_period(gaps: &[f64], params: &Params) -> Result<PeriodResult, MlError> {
        check_len(gaps.len())?;
        let mut raw = sys::RawPeriod::default();
        // SAFETY: `gaps` is valid for `gaps.len()` reads for the call. `params` is a live Params with
        // the C layout. `raw` is a writable RawPeriod, read only after C reports success.
        let code = unsafe { sys::cjml_find_period(gaps.as_ptr(), gaps.len(), params, &mut raw) };
        status(code)?;
        PeriodResult::from_raw(&raw)
    }

    /// Absolute deviation of each gap from `period`, summarised (method 2).
    pub fn jitter_stats(
        gaps: &[f64],
        period: f64,
        params: &Params,
    ) -> Result<JitterStats, MlError> {
        check_len(gaps.len())?;
        let mut out = JitterStats {
            p50_dev: 0.0,
            p99_dev: 0.0,
            max_dev: 0.0,
            share_over_25: 0.0,
            share_over_50: 0.0,
            n_used: 0,
            p99_frac: 0.0,
        };
        // SAFETY: `gaps` is valid for `gaps.len()` reads. `out` has the C layout of
        // cjml_jitter_result (JitterStats is repr(C)) and is written only by C on success.
        let code = unsafe {
            sys::cjml_jitter_stats(
                gaps.as_ptr(),
                gaps.len(),
                period,
                params,
                (&mut out as *mut JitterStats).cast(),
            )
        };
        status(code)?;
        Ok(out)
    }

    /// Wrapped differences of a protocol counter (method 3 input): `deltas[i]` is the
    /// increment from `counters[i]` to `counters[i + 1]`, modulo `modulus`. Zero or an
    /// impossible jump becomes -1 (unknown). Needs at least two counters.
    pub fn counter_deltas(
        counters: &[u32],
        modulus: u32,
        params: &Params,
    ) -> Result<Vec<i64>, MlError> {
        check_len(counters.len())?;
        if counters.len() < 2 {
            return Err(MlError::NoData);
        }
        let mut deltas = vec![0_i64; counters.len() - 1];
        // SAFETY: `counters` is valid for `counters.len()` reads. `deltas` has room for
        // `counters.len() - 1` values, which is what C writes.
        let code = unsafe {
            sys::cjml_counter_deltas(
                counters.as_ptr(),
                counters.len(),
                modulus,
                params,
                deltas.as_mut_ptr(),
            )
        };
        status(code)?;
        Ok(deltas)
    }

    /// Counts missing frames (method 3). `counter_deltas`, when given, has one value per gap.
    pub fn losses(
        gaps: &[f64],
        period: f64,
        counter_deltas: Option<&[i64]>,
        params: &Params,
    ) -> Result<Losses, MlError> {
        check_len(gaps.len())?;
        let deltas = deltas_ptr(counter_deltas, gaps.len())?;
        let mut totals = sys::RawLossTotals::default();
        // First call: no event buffer, so C only reports how many events there are.
        // SAFETY: `gaps` is valid for `gaps.len()` reads; `deltas` is NULL or valid for
        // `gaps.len()` reads; a NULL events pointer with capacity 0 is accepted by C.
        let code = unsafe {
            sys::cjml_losses(
                gaps.as_ptr(),
                gaps.len(),
                period,
                deltas,
                params,
                &mut totals,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
            )
        };
        status(code)?;

        let mut raw_events = vec![sys::RawLossEvent::default(); totals.n_events];
        let mut written = 0_usize;
        // Second call: the buffer holds exactly the events C counted.
        // SAFETY: as above; `raw_events` is writable for `raw_events.len()` entries, and
        // `written` is a valid out-pointer.
        let code = unsafe {
            sys::cjml_losses(
                gaps.as_ptr(),
                gaps.len(),
                period,
                deltas,
                params,
                &mut totals,
                raw_events.as_mut_ptr(),
                raw_events.len(),
                &mut written,
            )
        };
        status(code)?;
        if written != raw_events.len() {
            return Err(MlError::Internal(written as i32));
        }

        let events = raw_events
            .iter()
            .map(|raw| {
                let evidence = match raw.evidence {
                    0 => LossEvidence::Gap,
                    1 => LossEvidence::Counter,
                    other => return Err(MlError::Internal(other)),
                };
                Ok(LossEvent {
                    gap_index: raw.gap_index,
                    cycles: to_usize(raw.cycles)?,
                    lost: to_usize(raw.lost)?,
                    evidence,
                })
            })
            .collect::<Result<Vec<_>, MlError>>()?;

        Ok(Losses {
            totals: LossTotals {
                lost_total: totals.lost_total,
                lost_by_gap: totals.lost_by_gap,
                lost_by_counter: totals.lost_by_counter,
                counter_unknown: totals.counter_unknown,
            },
            events,
        })
    }

    /// Windows and jitter episodes (method 4). `gap_start[i]` is the arrival time of the
    /// earlier frame of gap `i` and must not decrease. `counter_deltas`, when given, has one value per gap.
    pub fn episodes(
        gaps: &[f64],
        gap_start: &[f64],
        period: f64,
        counter_deltas: Option<&[i64]>,
        params: &Params,
    ) -> Result<Episodes, MlError> {
        check_len(gaps.len())?;
        if gap_start.len() != gaps.len() {
            return Err(MlError::BadLength);
        }
        let deltas = deltas_ptr(counter_deltas, gaps.len())?;

        let mut windows_written = 0_usize;
        let mut episodes_written = 0_usize;
        // First call: NULL buffers, so C reports the window and episode counts only.
        // SAFETY: `gaps` and `gap_start` are valid for `gaps.len()` reads; `deltas` is NULL or
        // valid for `gaps.len()` reads; NULL output buffers with capacity 0 are accepted by C.
        let code = unsafe {
            sys::cjml_episodes(
                gaps.as_ptr(),
                gap_start.as_ptr(),
                gaps.len(),
                period,
                deltas,
                params,
                ptr::null_mut(),
                0,
                &mut windows_written,
                ptr::null_mut(),
                0,
                &mut episodes_written,
            )
        };
        status(code)?;

        let mut raw_windows = vec![sys::RawWindow::default(); windows_written];
        let mut raw_episodes = vec![sys::RawEpisode::default(); episodes_written];
        // Second call: buffers sized to the counts from the first call.
        // SAFETY: as above; each output buffer is writable for its length and the counts are
        // valid out-pointers.
        let code = unsafe {
            sys::cjml_episodes(
                gaps.as_ptr(),
                gap_start.as_ptr(),
                gaps.len(),
                period,
                deltas,
                params,
                raw_windows.as_mut_ptr(),
                raw_windows.len(),
                &mut windows_written,
                raw_episodes.as_mut_ptr(),
                raw_episodes.len(),
                &mut episodes_written,
            )
        };
        status(code)?;
        if windows_written != raw_windows.len() || episodes_written != raw_episodes.len() {
            return Err(MlError::Internal(-1));
        }

        let windows = raw_windows
            .iter()
            .map(|raw| {
                Ok(WindowStat {
                    start: raw.start,
                    end: raw.end,
                    n_gaps: raw.n_gaps,
                    med_dev: raw.med_dev,
                    losses: to_usize(raw.losses)?,
                    flagged: raw.flagged != 0,
                })
            })
            .collect::<Result<Vec<_>, MlError>>()?;
        let episodes = raw_episodes
            .iter()
            .map(|raw| {
                Ok(Episode {
                    start: raw.start,
                    end: raw.end,
                    window_first: to_usize(raw.window_first)?,
                    window_last: to_usize(raw.window_last)?,
                    worst_dev: raw.worst_dev,
                    losses: raw.losses,
                    duration: raw.duration,
                })
            })
            .collect::<Result<Vec<_>, MlError>>()?;

        Ok(Episodes { windows, episodes })
    }

    impl Episode {
        fn to_raw(self) -> Result<sys::RawEpisode, MlError> {
            Ok(sys::RawEpisode {
                start: self.start,
                end: self.end,
                window_first: i32::try_from(self.window_first)
                    .map_err(|_| MlError::InvalidValue)?,
                window_last: i32::try_from(self.window_last).map_err(|_| MlError::InvalidValue)?,
                worst_dev: self.worst_dev,
                losses: self.losses,
                duration: self.duration,
            })
        }
    }

    /// Groups episodes from all flows whose time spans overlap (method 5).
    /// `flow_ids` and `device_ids` run parallel to `episodes`; `None` means the device is unknown.
    pub fn cluster_episodes(
        episodes: &[Episode],
        flow_ids: &[u32],
        device_ids: &[Option<u32>],
    ) -> Result<Clustering, MlError> {
        check_len(episodes.len())?;
        if flow_ids.len() != episodes.len() || device_ids.len() != episodes.len() {
            return Err(MlError::BadLength);
        }
        let raw_episodes = episodes
            .iter()
            .map(|episode| episode.to_raw())
            .collect::<Result<Vec<_>, _>>()?;
        let flows = flow_ids
            .iter()
            .map(|&id| i32::try_from(id).map_err(|_| MlError::InvalidValue))
            .collect::<Result<Vec<_>, _>>()?;
        let devices = device_ids
            .iter()
            .map(|id| match id {
                None => Ok(-1),
                Some(id) => i32::try_from(*id).map_err(|_| MlError::InvalidValue),
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut cluster_of = vec![0_i32; episodes.len()];
        let mut clusters_written = 0_usize;
        // First call: NULL cluster buffer, so C reports the cluster count.
        // SAFETY: the episode, flow and device arrays are valid for `episodes.len()` reads;
        // `cluster_of` is writable for that many entries; a NULL cluster buffer with capacity 0 is accepted.
        let code = unsafe {
            sys::cjml_cluster_episodes(
                raw_episodes.as_ptr(),
                flows.as_ptr(),
                devices.as_ptr(),
                episodes.len(),
                cluster_of.as_mut_ptr(),
                ptr::null_mut(),
                0,
                &mut clusters_written,
            )
        };
        status(code)?;

        let mut raw_clusters = vec![sys::RawCluster::default(); clusters_written];
        // Second call: buffer sized to the count from the first call.
        // SAFETY: as above, with `raw_clusters` writable for its length.
        let code = unsafe {
            sys::cjml_cluster_episodes(
                raw_episodes.as_ptr(),
                flows.as_ptr(),
                devices.as_ptr(),
                episodes.len(),
                cluster_of.as_mut_ptr(),
                raw_clusters.as_mut_ptr(),
                raw_clusters.len(),
                &mut clusters_written,
            )
        };
        status(code)?;
        if clusters_written != raw_clusters.len() {
            return Err(MlError::Internal(clusters_written as i32));
        }

        let clusters = raw_clusters
            .iter()
            .map(|raw| {
                let recommendation = match raw.recommendation {
                    0 => Recommendation::Unknown,
                    1 => Recommendation::Device,
                    2 => Recommendation::Network,
                    other => return Err(MlError::Internal(other)),
                };
                let n_devices = match raw.n_devices {
                    -1 => None,
                    count => Some(to_usize(count)?),
                };
                Ok(Cluster {
                    start: raw.start,
                    end: raw.end,
                    n_episodes: to_usize(raw.n_episodes)?,
                    n_flows: to_usize(raw.n_flows)?,
                    n_devices,
                    recommendation,
                })
            })
            .collect::<Result<Vec<_>, MlError>>()?;
        let cluster_of = cluster_of
            .iter()
            .map(|&index| {
                let index = to_usize(index)?;
                if index < clusters.len() {
                    Ok(index)
                } else {
                    Err(MlError::Internal(index as i32))
                }
            })
            .collect::<Result<Vec<_>, MlError>>()?;

        Ok(Clustering {
            clusters,
            cluster_of,
        })
    }

    impl Grade {
        fn from_raw(raw: i32) -> Result<Self, MlError> {
            match raw {
                0 => Ok(Self::NotCyclic),
                1 => Ok(Self::Healthy),
                2 => Ok(Self::Unsteady),
                3 => Ok(Self::Losing),
                other => Err(MlError::Internal(other)),
            }
        }
    }

    /// Grades each flow and orders them worst first (method 6). `flows` must not be empty.
    pub fn rank_flows(flows: &[FlowMetrics], params: &Params) -> Result<Ranking, MlError> {
        if flows.is_empty() {
            return Err(MlError::NoData);
        }
        check_len(flows.len())?;
        let raw: Vec<sys::RawFlowMetrics> = flows
            .iter()
            .map(|flow| sys::RawFlowMetrics {
                cyclic: i32::from(flow.cyclic),
                period: flow.period,
                p99_dev: flow.p99_dev,
                share_over_25: flow.share_over_25,
                losses: flow.losses,
            })
            .collect();
        let mut grades = vec![0_i32; flows.len()];
        let mut order = vec![0_i32; flows.len()];
        // SAFETY: `raw` is valid for `flows.len()` reads; `grades` and `order` are writable for
        // `flows.len()` entries each.
        let code = unsafe {
            sys::cjml_rank_flows(
                raw.as_ptr(),
                raw.len(),
                params,
                grades.as_mut_ptr(),
                order.as_mut_ptr(),
            )
        };
        status(code)?;

        let grades = grades
            .into_iter()
            .map(Grade::from_raw)
            .collect::<Result<Vec<_>, _>>()?;
        let order = order
            .into_iter()
            .map(|index| {
                let index = to_usize(index)?;
                if index < flows.len() {
                    Ok(index)
                } else {
                    Err(MlError::Internal(index as i32))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Ranking { grades, order })
    }
}

#[cfg(test)]
mod tests {
    use super::capture::{read_capture_summary, CaptureError, Packet};
    use super::dissect::{
        dissect_frame, dissect_frame_meta, same_flow, CycleCounter, LinkType, Protocol,
    };
    use super::ml::{self, Grade, LossEvent, LossEvidence, MlError, Params, Recommendation};
    use super::{sys, CoreError};
    use std::panic::{self, AssertUnwindSafe};

    /// An Ethernet frame carrying PROFINET RT: frame ID after the EtherType, cycle counter 4 bytes before the end.
    fn profinet_frame(frame_id: u16, counter: u16, len: usize, src: [u8; 6]) -> Vec<u8> {
        let mut frame = vec![0_u8; len];
        frame[0..6].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        frame[6..12].copy_from_slice(&src);
        frame[12..14].copy_from_slice(&[0x88, 0x92]);
        frame[14..16].copy_from_slice(&frame_id.to_be_bytes());
        frame[len - 4..len - 2].copy_from_slice(&counter.to_be_bytes());
        frame
    }

    /// Classic little-endian pcap file holding Ethernet packets.
    fn pcap(packets: &[Vec<u8>]) -> Vec<u8> {
        let mut file = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        file.extend_from_slice(&[0; 8]);
        file.extend_from_slice(&65_535_u32.to_le_bytes());
        file.extend_from_slice(&1_u32.to_le_bytes());
        for packet in packets {
            file.extend_from_slice(&[0; 8]);
            file.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            file.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            file.extend_from_slice(packet);
        }
        file
    }

    /// Gaps of about 2 ms with a deterministic +-1 % spread.
    fn gaps(n: usize) -> Vec<f64> {
        (0..n)
            .map(|i| 0.002 * (1.0 + 0.01 * ((i % 7) as f64 - 3.0) / 3.0))
            .collect()
    }

    #[test]
    fn c_struct_sizes_match_the_headers() {
        assert_eq!(std::mem::size_of::<sys::RawFlowKey>(), 48);
        assert_eq!(std::mem::size_of::<sys::RawFrame>(), 80);
        assert_eq!(std::mem::size_of::<sys::RawCaptureSummary>(), 16);
        assert_eq!(std::mem::size_of::<Params>(), 64);
        assert_eq!(std::mem::size_of::<sys::RawPeriod>(), 72);
        assert_eq!(std::mem::size_of::<sys::RawJitter>(), 56);
        assert_eq!(std::mem::size_of::<sys::RawLossTotals>(), 40);
        assert_eq!(std::mem::size_of::<sys::RawLossEvent>(), 24);
        assert_eq!(std::mem::size_of::<sys::RawWindow>(), 40);
        assert_eq!(std::mem::size_of::<sys::RawEpisode>(), 48);
        assert_eq!(std::mem::size_of::<sys::RawCluster>(), 32);
        assert_eq!(std::mem::size_of::<sys::RawFlowMetrics>(), 40);
    }

    #[test]
    fn profinet_frame_gives_key_and_cycle_counter() {
        let packet = profinet_frame(0x8000, 0x1234, 70, [0xa, 0xb, 0xc, 0xd, 0xe, 0xf]);
        let frame = dissect_frame_meta(LinkType::Ethernet, &packet, 70, Some(0), 1.5).unwrap();
        assert_eq!(frame.key.protocol, Protocol::ProfinetRt);
        assert_eq!(frame.key.frame_id, 0x8000);
        assert_eq!(frame.key.src_mac, [0xa, 0xb, 0xc, 0xd, 0xe, 0xf]);
        assert_eq!(frame.key.dst_mac, [1, 2, 3, 4, 5, 6]);
        assert_eq!(frame.timestamp_seconds, 1.5);
        assert_eq!(
            frame.cycle_counter,
            Some(CycleCounter {
                value: 0x1234,
                may_be_padded: false
            })
        );
        assert!(!frame.fell_back);
    }

    #[test]
    fn short_profinet_frame_flags_possible_padding() {
        let packet = profinet_frame(0x8000, 7, 60, [0xa; 6]);
        let frame = dissect_frame_meta(LinkType::Ethernet, &packet, 60, Some(0), 0.0).unwrap();
        assert_eq!(frame.cycle_counter.map(|c| c.may_be_padded), Some(true));
    }

    #[test]
    fn plain_dissect_withholds_counters() {
        let packet = profinet_frame(0x8000, 0x1234, 70, [0xa; 6]);
        let frame = dissect_frame(LinkType::Ethernet, &packet, 0.0).unwrap();
        assert_eq!(frame.key.frame_id, 0x8000);
        assert_eq!(frame.cycle_counter, None);
    }

    #[test]
    fn dissect_rejects_bad_link_types_and_lengths() {
        assert_eq!(LinkType::try_from(105), Err(CoreError::Unsupported));
        assert_eq!(LinkType::try_from(113), Ok(LinkType::LinuxCooked));
        assert_eq!(LinkType::try_from(276), Ok(LinkType::LinuxCookedV2));
        assert_eq!(
            dissect_frame(LinkType::Ethernet, &[0_u8; 4], f64::NAN),
            Err(CoreError::Truncated)
        );
        let packet = profinet_frame(0x8000, 1, 70, [0xa; 6]);
        assert_eq!(
            dissect_frame_meta(LinkType::Ethernet, &packet, 60, None, 0.0),
            Err(CoreError::BadInput)
        );
        assert_eq!(
            dissect_frame_meta(LinkType::Ethernet, &packet, 70, Some(u32::MAX), 0.0),
            Err(CoreError::BadInput)
        );
    }

    #[test]
    fn same_flow_agrees_with_key_equality() {
        let a = dissect_frame(
            LinkType::Ethernet,
            &profinet_frame(0x8000, 1, 70, [0xa; 6]),
            0.0,
        )
        .unwrap()
        .key;
        let b = dissect_frame(
            LinkType::Ethernet,
            &profinet_frame(0x8000, 2, 70, [0xa; 6]),
            0.0,
        )
        .unwrap()
        .key;
        let c = dissect_frame(
            LinkType::Ethernet,
            &profinet_frame(0x8001, 1, 70, [0xa; 6]),
            0.0,
        )
        .unwrap()
        .key;
        assert!(same_flow(&a, &b));
        assert_eq!(same_flow(&a, &b), a == b);
        assert!(!same_flow(&a, &c));
        assert_eq!(same_flow(&a, &c), a == c);
    }

    #[test]
    fn capture_summary_counts_every_packet() {
        let file = pcap(&[
            profinet_frame(0x8000, 1, 70, [0xa; 6]),
            profinet_frame(0x8000, 2, 70, [0xa; 6]),
        ]);
        let mut seen = 0;
        let summary = read_capture_summary(&file, |packet: &Packet<'_>| {
            assert_eq!(packet.link_type, 1);
            assert_eq!(packet.data.len(), 70);
            seen += 1;
            Ok::<(), CoreError>(())
        })
        .unwrap();
        assert_eq!(seen, 2);
        assert_eq!(summary.untimed_packets, 0);
        assert_eq!(summary.seen_not_analysed, 0);
    }

    #[test]
    fn callback_error_stops_the_read() {
        let file = pcap(&[vec![0_u8; 70], vec![0_u8; 70]]);
        let mut seen = 0;
        let result = read_capture_summary(&file, |_: &Packet<'_>| {
            seen += 1;
            Err::<(), &str>("stop")
        });
        assert_eq!(result, Err(CaptureError::Callback("stop")));
        assert_eq!(seen, 1);
    }

    #[test]
    fn callback_panic_is_resumed_in_rust() {
        let file = pcap(&[vec![0_u8; 70]]);
        let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
            read_capture_summary(&file, |_: &Packet<'_>| -> Result<(), ()> {
                panic!("callback panic")
            })
        }));
        let payload = outcome.expect_err("the panic must reach the caller");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"callback panic"));
    }

    #[test]
    fn empty_capture_is_an_error_not_an_empty_summary() {
        let result = read_capture_summary(&[], |_: &Packet<'_>| Ok::<(), CoreError>(()));
        assert!(matches!(result, Err(CaptureError::Core(_))));
    }

    #[test]
    fn period_of_regular_gaps_is_found_and_cyclic() {
        let result = ml::find_period(&gaps(200), &Params::default()).unwrap();
        assert!(result.cyclic);
        assert!(
            (result.period - 0.002).abs() < 1e-4,
            "period {}",
            result.period
        );
        assert_eq!(result.centroids.len(), result.k);
        assert_eq!(result.cluster_counts.len(), result.k);
        assert_eq!(result.cluster_counts.iter().sum::<usize>(), 200);
    }

    #[test]
    fn period_needs_enough_gaps_and_finite_values() {
        assert_eq!(
            ml::find_period(&gaps(3), &Params::default()),
            Err(MlError::NoData)
        );
        assert_eq!(
            ml::find_period(&[], &Params::default()),
            Err(MlError::NoData)
        );
        let mut bad = gaps(20);
        bad[5] = f64::NAN;
        assert_eq!(
            ml::find_period(&bad, &Params::default()),
            Err(MlError::InvalidValue)
        );
    }

    #[test]
    fn jitter_of_regular_gaps_is_small() {
        let gaps = gaps(200);
        let period = ml::find_period(&gaps, &Params::default()).unwrap().period;
        let jitter = ml::jitter_stats(&gaps, period, &Params::default()).unwrap();
        assert_eq!(jitter.n_used, 200);
        assert!(jitter.p99_frac < 0.02, "p99 fraction {}", jitter.p99_frac);
        assert_eq!(jitter.share_over_25, 0.0);
        assert_eq!(jitter.share_over_50, 0.0);
    }

    #[test]
    fn counter_deltas_wrap_and_reject_short_input() {
        let deltas = ml::counter_deltas(&[0, 1, 2, 4, 0], 65_536, &Params::default()).unwrap();
        assert_eq!(deltas, vec![1, 1, 2, 65_532]);
        assert_eq!(
            ml::counter_deltas(&[7], 65_536, &Params::default()),
            Err(MlError::NoData)
        );
        assert_eq!(
            ml::counter_deltas(&[0, 1], 1, &Params::default()),
            Err(MlError::InvalidValue)
        );
    }

    #[test]
    fn counter_jump_gives_a_counted_loss() {
        let mut gaps = gaps(40);
        gaps[10] = 0.004;
        let mut counters: Vec<u32> = (0..41).collect();
        for c in counters.iter_mut().skip(11) {
            *c += 1;
        }
        let deltas = ml::counter_deltas(&counters, 65_536, &Params::default()).unwrap();
        let losses = ml::losses(&gaps, 0.002, Some(&deltas), &Params::default()).unwrap();
        assert_eq!(losses.totals.lost_total, 1);
        assert_eq!(losses.totals.lost_by_counter, 1);
        assert_eq!(
            losses.events,
            vec![LossEvent {
                gap_index: 10,
                cycles: 2,
                lost: 1,
                evidence: LossEvidence::Counter,
            }]
        );
    }

    #[test]
    fn long_gap_without_counter_is_a_gap_loss() {
        let mut gaps = gaps(40);
        gaps[10] = 0.004;
        let losses = ml::losses(&gaps, 0.002, None, &Params::default()).unwrap();
        assert_eq!(losses.totals.lost_by_gap, 1);
        assert_eq!(losses.events.len(), 1);
        assert_eq!(losses.events[0].evidence, LossEvidence::Gap);
    }

    #[test]
    fn losses_reject_mismatched_counter_length() {
        assert_eq!(
            ml::losses(&gaps(10), 0.002, Some(&[1, 1]), &Params::default()),
            Err(MlError::BadLength)
        );
    }

    #[test]
    fn steady_gaps_give_no_episodes() {
        let gaps = vec![0.002; 400];
        let starts: Vec<f64> = (0..400).map(|i| i as f64 * 0.002).collect();
        let result = ml::episodes(&gaps, &starts, 0.002, None, &Params::default()).unwrap();
        assert_eq!(result.windows.len(), 400);
        assert!(result.episodes.is_empty());
    }

    #[test]
    fn disturbed_gaps_form_an_episode() {
        let mut gaps = vec![0.002; 400];
        for gap in &mut gaps[200..230] {
            *gap = 0.003;
        }
        let starts: Vec<f64> = (0..400).map(|i| i as f64 * 0.002).collect();
        let result = ml::episodes(&gaps, &starts, 0.002, None, &Params::default()).unwrap();
        assert!(!result.episodes.is_empty());
        for episode in &result.episodes {
            assert!(episode.start <= episode.end);
            assert!(episode.window_first <= episode.window_last);
            assert!(episode.window_last < result.windows.len());
        }
    }

    #[test]
    fn overlapping_episodes_cluster_across_devices() {
        let episode = |start: f64, end: f64| ml::Episode {
            start,
            end,
            window_first: 0,
            window_last: 0,
            worst_dev: 0.001,
            losses: 0,
            duration: end - start,
        };
        let episodes = [episode(0.0, 2.0), episode(1.0, 3.0), episode(10.0, 11.0)];
        let clustering =
            ml::cluster_episodes(&episodes, &[1, 2, 3], &[Some(10), Some(11), Some(12)]).unwrap();
        assert_eq!(clustering.cluster_of, vec![0, 0, 1]);
        assert_eq!(clustering.clusters.len(), 2);
        assert_eq!(clustering.clusters[0].n_episodes, 2);
        assert_eq!(clustering.clusters[0].n_flows, 2);
        assert_eq!(clustering.clusters[0].n_devices, Some(2));
        assert_eq!(
            clustering.clusters[0].recommendation,
            Recommendation::Network
        );
        assert_eq!(
            clustering.clusters[1].recommendation,
            Recommendation::Device
        );
    }

    #[test]
    fn cluster_without_devices_is_unknown() {
        let episode = ml::Episode {
            start: 0.0,
            end: 1.0,
            window_first: 0,
            window_last: 0,
            worst_dev: 0.0,
            losses: 0,
            duration: 1.0,
        };
        let clustering = ml::cluster_episodes(&[episode], &[1], &[None]).unwrap();
        assert_eq!(clustering.clusters[0].n_devices, None);
        assert_eq!(
            clustering.clusters[0].recommendation,
            Recommendation::Unknown
        );
        assert!(ml::cluster_episodes(&[], &[], &[])
            .unwrap()
            .clusters
            .is_empty());
    }

    #[test]
    fn ranking_puts_losing_flows_first_and_non_cyclic_last() {
        let flow = |cyclic, losses| ml::FlowMetrics {
            cyclic,
            period: 0.002,
            p99_dev: 0.0001,
            share_over_25: 0.0,
            losses,
        };
        let ranking = ml::rank_flows(
            &[flow(true, 0), flow(true, 2), flow(false, 0)],
            &Params::default(),
        )
        .unwrap();
        assert_eq!(
            ranking.grades,
            vec![Grade::Healthy, Grade::Losing, Grade::NotCyclic]
        );
        assert_eq!(ranking.order, vec![1, 0, 2]);
        assert_eq!(
            ml::rank_flows(&[], &Params::default()),
            Err(MlError::NoData)
        );
    }

    #[test]
    fn parameter_check_accepts_defaults_and_rejects_out_of_range() {
        assert_eq!(Params::default().check(), Ok(()));
        let bad = Params {
            cyclic_share: 2.0,
            ..Params::default()
        };
        assert_eq!(bad.check(), Err(MlError::InvalidValue));
    }
}
