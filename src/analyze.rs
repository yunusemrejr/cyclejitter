//! From the bytes of a capture to one results struct.
//!
//! The steps: read every packet, sort it into its conversation, find which
//! conversations keep a rhythm, learn each one's normal period, count lost
//! cycles (from the protocol's own counter when it can be trusted, else from
//! gaps in time), find the stretches that went wrong, and group the stretches
//! that happened together.

use crate::capture::{self, CaptureError};
use crate::ffi::dissect::{self, FlowKey, LinkType, Protocol};
use crate::ffi::ml::{
    self, Episode, FlowMetrics, Grade, JitterStats, LossEvidence, LossTotals, Params, PeriodResult,
    Recommendation,
};
use crate::words::{self, Names};
use plantbench::launch::Sha256;
use plantbench::report::Severity;
use std::collections::{BTreeMap, HashMap};

pub const DEFAULT_MIN_FRAMES: usize = 30;
pub const MIN_FRAMES_FLOOR: usize = 10;
pub const MIN_FRAMES_CEILING: usize = 1_000_000;
/// One unit of the PROFINET RT cycle counter.
pub const TICK_SECONDS: f64 = 31.25e-6;
/// The 16-bit PROFINET counter wraps after this many units (2.048 s).
const COUNTER_WRAP_TICKS: f64 = 65_536.0;
/// The kernel refuses more windows than this; longer flows get no episodes.
pub const MAX_EPISODE_GAPS: usize = 1 << 20;
/// A counter is trusted for a conversation when at least this share of its
/// steps advance by exactly one cycle.
const COUNTER_TRUST_SHARE: f64 = 0.8;
/// An episode counts only when the median deviation of its worst window is at
/// least this share of the period, or when it lost a message. Smaller wobble is
/// statistically unusual for a very steady conversation but harmless.
pub const EPISODE_MIN_SHARE_OF_PERIOD: f64 = 0.05;
/// A conversation with few cycles gets windows of one eighth of its cycles,
/// but never fewer than this many cycles.
pub const SHORT_WINDOW_FLOOR_CYCLES: i32 = 5;
const SHORT_WINDOW_DIVISOR: usize = 8;

#[derive(Clone, Debug)]
pub struct Settings {
    pub min_frames: usize,
    /// Keep only conversations whose description contains this text.
    pub flow_filter: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            min_frames: DEFAULT_MIN_FRAMES,
            flow_filter: None,
        }
    }
}

impl Settings {
    pub fn params(&self) -> Params {
        Params {
            min_gaps: i32::try_from(self.min_frames.saturating_sub(1)).unwrap_or(i32::MAX),
            ..Params::default()
        }
    }
}

/// Why the cycle counter of a conversation did or did not decide the losses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterState {
    /// The protocol of this conversation has no counter the tool reads.
    NotCarried,
    /// Every step advances as the counter should; losses are counted exactly.
    Used,
    /// The capture does not say whether a frame check sequence follows the
    /// data, so the counter's position is unknown and it is not read.
    FcsUnknown,
    /// Frames were cut short by the snap length; the counter may be missing.
    Cut,
    /// The counter could not be read from the frames.
    Unreadable,
    /// The counter does not advance by one cycle per frame; timing is used.
    Inconsistent,
}

pub struct Series {
    /// Arrival time of the earlier frame of each gap, seconds into the recording.
    pub start: Vec<f64>,
    pub gap: Vec<f64>,
}

pub struct LossAt {
    /// When the last frame before the loss arrived, seconds into the recording.
    pub time: f64,
    pub lost: usize,
    pub evidence: LossEvidence,
}

pub struct FlowReport {
    pub key: FlowKey,
    pub names: Names,
    pub device_id: u32,
    pub frames: usize,
    pub first: f64,
    pub last: f64,
    pub period: PeriodResult,
    pub jitter: JitterStats,
    pub losses: LossTotals,
    pub loss_events: Vec<LossAt>,
    pub counter: CounterState,
    /// Frames that arrived late while the counter proves none was lost.
    pub late_frames: usize,
    pub max_gap: f64,
    pub grade: Grade,
    pub episodes: Vec<Episode>,
    /// For each episode, the index into `Analysis::shared`; `None` when no other
    /// conversation had trouble at the same time.
    pub episode_shared: Vec<Option<usize>>,
    /// True when the conversation has too many frames for episode detection.
    pub episodes_skipped: bool,
    /// Kept only for conversations with a problem; drawn in the report.
    pub series: Option<Series>,
}

impl FlowReport {
    pub fn has_problem(&self) -> bool {
        matches!(self.grade, Grade::Unsteady | Grade::Losing)
    }
}

/// Stretches of time in which conversations of the same capture went wrong together.
pub struct SharedProblem {
    pub start: f64,
    pub end: f64,
    /// Indices into `Analysis::flows`, ascending.
    pub flows: Vec<usize>,
    /// Sender addresses, ordered by first appearance.
    pub devices: Vec<String>,
    pub recommendation: Recommendation,
}

#[derive(Default)]
pub struct NotAnalysed {
    /// IPv6 frames and IPv4 fragments.
    pub seen_not_analysed: u64,
    /// Frames the capture stored without a timestamp.
    pub untimed: u64,
    /// Frames cut inside their link header or of an unsupported link type.
    pub unreadable: u64,
    pub unsupported_links: BTreeMap<u32, u64>,
    /// Frames whose protocol header was cut short; read with a coarser identity.
    pub fell_back: u64,
    /// Frames with the same timestamp as the previous frame of their conversation.
    pub coincident: u64,
    /// Frames stored out of time order and sorted back.
    pub out_of_order: u64,
    /// Conversations with fewer frames than `min_frames`.
    pub short_conversations: usize,
    pub short_frames: u64,
    /// Conversations hidden by `--flow`.
    pub filtered_out: usize,
    /// Conversations the kernel could not judge, with the reason.
    pub failed: Vec<(String, String)>,
}

pub struct Input {
    pub file_name: String,
    pub bytes: u64,
    /// 64 lowercase hex digits.
    pub sha256: String,
    pub format: &'static str,
    pub packets: u64,
    pub truncated_packets: u64,
    pub skipped_blocks: u64,
    /// Capture start (the earliest timestamp), nanoseconds since the Unix epoch.
    pub start_unix_ns: u64,
    /// Seconds from the first to the last timestamp.
    pub duration: f64,
}

pub struct Analysis {
    pub input: Input,
    pub settings: Settings,
    pub params: Params,
    /// Conversations with enough frames to judge.
    pub judged: usize,
    pub not_cyclic: usize,
    /// Rhythmic conversations, worst first.
    pub flows: Vec<FlowReport>,
    pub shared: Vec<SharedProblem>,
    pub not_analysed: NotAnalysed,
}

impl Analysis {
    pub fn found_something(&self) -> bool {
        self.flows.iter().any(FlowReport::has_problem)
    }

    pub fn problem_flows(&self) -> impl Iterator<Item = (usize, &FlowReport)> {
        self.flows
            .iter()
            .enumerate()
            .filter(|(_, f)| f.has_problem())
    }

    /// The one sentence that heads the terminal summary and the report.
    pub fn verdict(&self) -> (Severity, String) {
        let cyclic = self.flows.len();
        if cyclic == 0 {
            let text = if self.judged == 0 {
                format!(
                    "No conversation has {} frames or more, so no rhythm could be judged.",
                    self.settings.min_frames
                )
            } else {
                "No rhythmic conversation was found in this recording, so there is nothing to judge."
                    .to_string()
            };
            return (Severity::Note, text);
        }
        let losing = self
            .flows
            .iter()
            .filter(|f| f.grade == Grade::Losing)
            .count();
        let unsteady = self
            .flows
            .iter()
            .filter(|f| f.grade == Grade::Unsteady)
            .count();
        let of = format!("{cyclic} rhythmic {}", plural_conversation(cyclic));
        if losing + unsteady == 0 {
            let all = if cyclic == 1 { "it is" } else { "all are" };
            return (
                Severity::Normal,
                format!("{of} found, {all} steady and no messages were lost."),
            );
        }
        let lost: i64 = self.flows.iter().map(|f| f.losses.lost_total).sum();
        let mut parts = Vec::new();
        if losing > 0 {
            parts.push(format!(
                "{losing} lose{} messages ({} lost in all)",
                if losing == 1 { "s" } else { "" },
                lost
            ));
        }
        if unsteady > 0 {
            parts.push(format!(
                "{unsteady} {} unsteadily",
                if unsteady == 1 { "runs" } else { "run" }
            ));
        }
        let severity = if losing > 0 {
            Severity::Critical
        } else {
            Severity::Warning
        };
        (
            severity,
            format!(
                "{} of {of} have problems: {}.",
                losing + unsteady,
                parts.join(" and ")
            ),
        )
    }
}

fn plural_conversation(n: usize) -> &'static str {
    if n == 1 {
        "conversation"
    } else {
        "conversations"
    }
}

/// One packet's worth of what a conversation needs.
struct Sample {
    time_ns: u64,
    /// The counter the protocol carries, when it could be read.
    counter: Option<u32>,
}

struct RawFlow {
    key: FlowKey,
    names: Names,
    samples: Vec<Sample>,
    /// Frames of a counter-carrying protocol whose counter was held back, by reason.
    fcs_unknown: usize,
    cut: usize,
    unreadable: usize,
}

#[derive(Default)]
struct Scan {
    index: HashMap<FlowKey, usize>,
    flows: Vec<RawFlow>,
    not_analysed: NotAnalysed,
    earliest: Option<u64>,
    latest: u64,
}

fn carries_counter(protocol: Protocol) -> bool {
    matches!(protocol, Protocol::ProfinetRt | Protocol::EthernetIpIo)
}

impl Scan {
    fn take(&mut self, packet: &capture::Packet<'_>) {
        let Some(time_ns) = packet.time_ns else {
            self.not_analysed.untimed += 1;
            return;
        };
        let Ok(link) = LinkType::try_from(packet.link_type) else {
            *self
                .not_analysed
                .unsupported_links
                .entry(packet.link_type)
                .or_insert(0) += 1;
            return;
        };
        let frame = match dissect::dissect_frame_meta(
            link,
            packet.data,
            packet.original_len as usize,
            packet.fcs_bytes.map(u32::from),
            f64::NAN,
        ) {
            Ok(frame) => frame,
            Err(_) => {
                self.not_analysed.unreadable += 1;
                return;
            }
        };
        if frame.seen_not_analysed {
            self.not_analysed.seen_not_analysed += 1;
            return;
        }
        if frame.fell_back {
            self.not_analysed.fell_back += 1;
        }
        self.earliest = Some(self.earliest.map_or(time_ns, |e| e.min(time_ns)));
        self.latest = self.latest.max(time_ns);
        let slot = match self.index.get(&frame.key) {
            Some(&slot) => slot,
            None => {
                self.flows.push(RawFlow {
                    key: frame.key,
                    names: words::describe(&frame.key),
                    samples: Vec::new(),
                    fcs_unknown: 0,
                    cut: 0,
                    unreadable: 0,
                });
                self.index.insert(frame.key, self.flows.len() - 1);
                self.flows.len() - 1
            }
        };
        let flow = &mut self.flows[slot];
        let counter = match (frame.key.protocol, frame.cycle_counter, frame.sequence) {
            (Protocol::ProfinetRt, Some(c), _) => Some(u32::from(c.value)),
            (Protocol::EthernetIpIo, _, Some(s)) => Some(s),
            _ => None,
        };
        if counter.is_none() && carries_counter(frame.key.protocol) {
            if packet.fcs_bytes.is_none() {
                flow.fcs_unknown += 1;
            } else if packet.data.len() < packet.original_len as usize {
                flow.cut += 1;
            } else {
                flow.unreadable += 1;
            }
        }
        flow.samples.push(Sample { time_ns, counter });
    }
}

fn capture_message(bytes: &[u8], error: &CaptureError) -> String {
    match error {
        CaptureError::Empty => "The file is empty. Expected a Wireshark or tcpdump recording (.pcap or .pcapng).".into(),
        CaptureError::NotACapture => {
            let head: Vec<String> = bytes.iter().take(4).map(|b| format!("{b:02x}")).collect();
            format!(
                "The file does not look like a network capture: it starts with {}. Expected a .pcap or .pcapng recording (it starts with d4 c3 b2 a1, a1 b2 c3 d4, 4d 3c b2 a1, a1 b2 3c 4d or 0a 0d 0d 0a).",
                head.join(" ")
            )
        }
        CaptureError::Unsupported(reason) => format!(
            "This capture uses a feature the tool does not read ({reason}). Expected a pcap or pcapng recording from one network interface."
        ),
    }
}

/// Everything learned about one conversation before it is graded.
struct Work {
    flow: FlowReport,
    gaps: Vec<f64>,
    starts: Vec<f64>,
    deltas: Option<Vec<i64>>,
}

enum Verdict {
    Short,
    NotCyclic,
    Cyclic(Box<Work>),
    Failed(String),
}

fn seconds(time_ns: u64, origin_ns: u64) -> f64 {
    (time_ns - origin_ns) as f64 * 1e-9
}

/// Counter steps as whole cycles; -1 where the counter proves nothing.
fn counter_cycles(
    flow: &RawFlow,
    gaps: &[f64],
    period: f64,
    params: &Params,
) -> (CounterState, Option<Vec<i64>>) {
    if !carries_counter(flow.key.protocol) {
        return (CounterState::NotCarried, None);
    }
    if flow.samples.iter().any(|s| s.counter.is_none()) {
        let state = if flow.fcs_unknown > 0 {
            CounterState::FcsUnknown
        } else if flow.cut > 0 {
            CounterState::Cut
        } else {
            CounterState::Unreadable
        };
        return (state, None);
    }
    let profinet = flow.key.protocol == Protocol::ProfinetRt;
    let ticks_per_cycle = if profinet {
        (period / TICK_SECONDS).round().max(1.0) as u64
    } else {
        1
    };
    let modulus: u64 = if profinet { 1 << 16 } else { 1 << 32 };
    let mut cycles = Vec::with_capacity(gaps.len());
    let mut single_steps = 0usize;
    for (pair, gap) in flow.samples.windows(2).zip(gaps) {
        let (a, b) = (
            u64::from(pair[0].counter.unwrap_or(0)),
            u64::from(pair[1].counter.unwrap_or(0)),
        );
        let step = (b + modulus - a) % modulus;
        let elapsed_ticks = gap / TICK_SECONDS;
        let ambiguous = profinet && elapsed_ticks - step as f64 > COUNTER_WRAP_TICKS / 2.0;
        let value = if step == 0 || step % ticks_per_cycle != 0 || ambiguous {
            -1
        } else {
            i64::try_from(step / ticks_per_cycle)
                .ok()
                .filter(|c| *c <= params.counter_max_delta)
                .unwrap_or(-1)
        };
        if value == 1 {
            single_steps += 1;
        }
        cycles.push(value);
    }
    if (single_steps as f64) < COUNTER_TRUST_SHARE * cycles.len() as f64 {
        return (CounterState::Inconsistent, None);
    }
    (CounterState::Used, Some(cycles))
}

fn judge(
    mut raw: RawFlow,
    origin_ns: u64,
    settings: &Settings,
    params: &Params,
) -> (Verdict, u64, u64) {
    let mut out_of_order = 0u64;
    let mut coincident = 0u64;
    out_of_order += raw
        .samples
        .windows(2)
        .filter(|w| w[1].time_ns < w[0].time_ns)
        .count() as u64;
    raw.samples.sort_by_key(|s| s.time_ns);
    let before = raw.samples.len();
    raw.samples.dedup_by_key(|s| s.time_ns);
    coincident += (before - raw.samples.len()) as u64;
    let frames = raw.samples.len();
    if frames < settings.min_frames {
        return (Verdict::Short, out_of_order, coincident);
    }
    let times: Vec<f64> = raw
        .samples
        .iter()
        .map(|s| seconds(s.time_ns, origin_ns))
        .collect();
    let gaps: Vec<f64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    let name = raw.names.title();
    let fail = |why: String| {
        (
            Verdict::Failed(format!("{name}: {why}")),
            out_of_order,
            coincident,
        )
    };
    let period = match ml::find_period(&gaps, params) {
        Ok(period) => period,
        Err(ml::MlError::NoData) => return (Verdict::Short, out_of_order, coincident),
        Err(err) => return fail(err.to_string()),
    };
    if !period.cyclic {
        return (Verdict::NotCyclic, out_of_order, coincident);
    }
    let starts: Vec<f64> = times[..gaps.len()].to_vec();
    let jitter = match ml::jitter_stats(&gaps, period.period, params) {
        Ok(jitter) => jitter,
        Err(err) => return fail(err.to_string()),
    };
    let (counter, deltas) = counter_cycles(&raw, &gaps, period.period, params);
    let losses = match ml::losses(&gaps, period.period, deltas.as_deref(), params) {
        Ok(losses) => losses,
        Err(err) => return fail(err.to_string()),
    };
    let loss_events = losses
        .events
        .iter()
        .map(|e| LossAt {
            time: starts[e.gap_index],
            lost: e.lost,
            evidence: e.evidence,
        })
        .collect();
    let late_frames = deltas.as_ref().map_or(0, |d| {
        d.iter()
            .zip(&gaps)
            .filter(|(c, g)| **c == 1 && **g > period.period * (1.0 + params.near_tol))
            .count()
    });
    let max_gap = gaps.iter().copied().fold(0.0, f64::max);
    let flow = FlowReport {
        key: raw.key,
        names: raw.names,
        device_id: 0,
        frames,
        first: times[0],
        last: times[frames - 1],
        period,
        jitter,
        losses: losses.totals,
        loss_events,
        counter,
        late_frames,
        max_gap,
        grade: Grade::NotCyclic,
        episodes: Vec::new(),
        episode_shared: Vec::new(),
        episodes_skipped: false,
        series: None,
    };
    let work = Work {
        flow,
        gaps,
        starts,
        deltas,
    };
    (Verdict::Cyclic(Box::new(work)), out_of_order, coincident)
}

pub fn analyze(bytes: &[u8], file_name: &str, settings: &Settings) -> Result<Analysis, String> {
    let params = settings.params();
    params
        .check()
        .map_err(|err| format!("The settings are not usable: {err}."))?;
    let mut scan = Scan::default();
    let info = capture::read_capture(bytes, &mut |packet| scan.take(&packet))
        .map_err(|err| capture_message(bytes, &err))?;
    if info.ended_early {
        return Err(format!(
            "The capture ends in the middle of a record, after {} readable packets. It was cut short or is still being written. Expected a complete file: copy or export it again once the recording has stopped.",
            info.packets
        ));
    }
    if info.packets == 0 {
        return Err(
            "The capture holds no packets. Expected a recording with network traffic in it.".into(),
        );
    }
    let Some(origin_ns) = scan.earliest else {
        let unsupported: u64 = scan.not_analysed.unsupported_links.values().sum();
        return Err(if unsupported > 0 {
            let links: Vec<String> = scan
                .not_analysed
                .unsupported_links
                .keys()
                .map(u32::to_string)
                .collect();
            format!(
                "The capture uses link type {}. Expected Ethernet (1) or Linux cooked capture (113 or 276).",
                links.join(", ")
            )
        } else if info.untimed_packets == info.packets {
            "None of the packets in the capture carries a timestamp, so rhythm cannot be judged. Expected a capture with timestamps (record with Wireshark or tcpdump, not with a simple packet export).".to_string()
        } else {
            "No packet in the capture could be read as an Ethernet frame.".to_string()
        });
    };
    let mut not_analysed = std::mem::take(&mut scan.not_analysed);
    let mut raw_flows = std::mem::take(&mut scan.flows);
    if let Some(filter) = &settings.flow_filter {
        let wanted = filter.to_lowercase();
        let before = raw_flows.len();
        let available: Vec<String> = raw_flows
            .iter()
            .filter(|f| f.samples.len() >= settings.min_frames)
            .take(8)
            .map(|f| {
                format!(
                    "{} from {} to {}",
                    f.names.title(),
                    f.names.from,
                    f.names.to
                )
            })
            .collect();
        raw_flows.retain(|f| f.names.search_text().contains(&wanted));
        if raw_flows.is_empty() {
            return Err(format!(
                "No conversation matches --flow \"{filter}\". Expected part of a protocol name, an address or an ID such as \"profinet\" or \"192.168.1.4\".{}",
                if available.is_empty() {
                    String::new()
                } else {
                    format!(" Conversations with enough frames: {}.", available.join("; "))
                }
            ));
        }
        not_analysed.filtered_out = before - raw_flows.len();
    }

    let mut works: Vec<Work> = Vec::new();
    let mut judged = 0usize;
    let mut not_cyclic = 0usize;
    for raw in raw_flows {
        let frames = raw.samples.len();
        let (verdict, out_of_order, coincident) = judge(raw, origin_ns, settings, &params);
        not_analysed.out_of_order += out_of_order;
        not_analysed.coincident += coincident;
        match verdict {
            Verdict::Short => {
                not_analysed.short_conversations += 1;
                not_analysed.short_frames += frames as u64;
            }
            Verdict::NotCyclic => {
                judged += 1;
                not_cyclic += 1;
            }
            Verdict::Cyclic(work) => {
                judged += 1;
                works.push(*work);
            }
            Verdict::Failed(reason) => {
                judged += 1;
                let (name, why) = reason.split_once(": ").unwrap_or(("conversation", &reason));
                not_analysed
                    .failed
                    .push((name.to_string(), why.to_string()));
            }
        }
    }

    let mut flows = Vec::new();
    let mut shared = Vec::new();
    if !works.is_empty() {
        let metrics: Vec<FlowMetrics> = works
            .iter()
            .map(|w| FlowMetrics {
                cyclic: true,
                period: w.flow.period.period,
                p99_dev: w.flow.jitter.p99_dev,
                share_over_25: w.flow.jitter.share_over_25,
                losses: w.flow.losses.lost_total,
            })
            .collect();
        let ranking = ml::rank_flows(&metrics, &params).map_err(|e| e.to_string())?;
        let mut slots: Vec<Option<Work>> = works.into_iter().map(Some).collect();
        for &i in &ranking.order {
            if let Some(mut work) = slots[i].take() {
                work.flow.grade = ranking.grades[i];
                flows.push(finish(work, &params));
            }
        }
        shared = group_episodes(&mut flows);
    }
    Ok(Analysis {
        input: Input {
            file_name: file_name.to_string(),
            bytes: bytes.len() as u64,
            sha256: {
                let mut hash = Sha256::new();
                hash.update(bytes);
                hash.finish_hex()
            },
            format: info.format,
            packets: info.packets,
            truncated_packets: info.truncated_packets,
            skipped_blocks: info.skipped_blocks,
            start_unix_ns: origin_ns,
            duration: seconds(scan.latest, origin_ns),
        },
        settings: settings.clone(),
        params,
        judged,
        not_cyclic,
        flows,
        shared,
        not_analysed,
    })
}

/// Episodes for a conversation with a problem, and the series the report draws.
fn finish(work: Work, params: &Params) -> FlowReport {
    let Work {
        mut flow,
        gaps,
        starts,
        deltas,
    } = work;
    if !flow.has_problem() {
        return flow;
    }
    if gaps.len() > MAX_EPISODE_GAPS {
        flow.episodes_skipped = true;
    } else {
        let mut window = *params;
        let eighth = i32::try_from(gaps.len() / SHORT_WINDOW_DIVISOR).unwrap_or(i32::MAX);
        window.window_cycles = eighth.clamp(SHORT_WINDOW_FLOOR_CYCLES, params.window_cycles);
        let floor = EPISODE_MIN_SHARE_OF_PERIOD * flow.period.period;
        if let Ok(found) = ml::episodes(
            &gaps,
            &starts,
            flow.period.period,
            deltas.as_deref(),
            &window,
        ) {
            flow.episodes = found
                .episodes
                .into_iter()
                .filter(|e| e.losses > 0 || e.worst_dev >= floor)
                .collect();
        }
    }
    flow.series = Some(Series {
        start: starts,
        gap: gaps,
    });
    flow
}

/// Groups the episodes of all conversations by overlap in time.
fn group_episodes(flows: &mut [FlowReport]) -> Vec<SharedProblem> {
    let mut devices: Vec<String> = Vec::new();
    for flow in flows.iter_mut() {
        let name = flow.names.device.clone();
        let id = devices.iter().position(|d| *d == name).unwrap_or_else(|| {
            devices.push(name);
            devices.len() - 1
        });
        flow.device_id = id as u32;
    }
    let mut episodes = Vec::new();
    let mut flow_ids = Vec::new();
    let mut device_ids = Vec::new();
    for (i, flow) in flows.iter().enumerate() {
        for episode in &flow.episodes {
            episodes.push(*episode);
            flow_ids.push(i as u32);
            device_ids.push(Some(flow.device_id));
        }
    }
    if episodes.is_empty() {
        return Vec::new();
    }
    let Ok(clustering) = ml::cluster_episodes(&episodes, &flow_ids, &device_ids) else {
        return Vec::new();
    };
    let mut shared: Vec<SharedProblem> = clustering
        .clusters
        .iter()
        .map(|c| SharedProblem {
            start: c.start,
            end: c.end,
            flows: Vec::new(),
            devices: Vec::new(),
            recommendation: c.recommendation,
        })
        .collect();
    let mut device_seen: Vec<Vec<u32>> = vec![Vec::new(); shared.len()];
    let mut flow_of_cluster: Vec<Vec<usize>> = vec![Vec::new(); shared.len()];
    for (k, &cluster) in clustering.cluster_of.iter().enumerate() {
        let flow = flow_ids[k] as usize;
        if !flow_of_cluster[cluster].contains(&flow) {
            flow_of_cluster[cluster].push(flow);
        }
    }
    let mut renumbered: Vec<Option<usize>> = Vec::with_capacity(shared.len());
    let mut kept = 0usize;
    for flows_in in &flow_of_cluster {
        if flows_in.len() > 1 {
            renumbered.push(Some(kept));
            kept += 1;
        } else {
            renumbered.push(None);
        }
    }
    for (k, &cluster) in clustering.cluster_of.iter().enumerate() {
        let flow = flow_ids[k] as usize;
        if !shared[cluster].flows.contains(&flow) {
            shared[cluster].flows.push(flow);
        }
        let device = flows[flow].device_id;
        if !device_seen[cluster].contains(&device) {
            device_seen[cluster].push(device);
            shared[cluster]
                .devices
                .push(devices[device as usize].clone());
        }
        flows[flow].episode_shared.push(renumbered[cluster]);
    }
    for problem in &mut shared {
        problem.flows.sort_unstable();
    }
    let mut keep = renumbered.iter();
    shared.retain(|_| keep.next().is_some_and(Option::is_some));
    shared
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_make_valid_params() {
        let settings = Settings::default();
        assert!(settings.params().check().is_ok());
        assert_eq!(settings.params().min_gaps, 29);
    }
}
