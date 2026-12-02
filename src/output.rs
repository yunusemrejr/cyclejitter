//! Results as data: the `--json` document and the `--export` table.
//!
//! Nothing here depends on the clock or the machine, so the same recording
//! gives the same bytes.

use crate::analyze::{Analysis, CounterState, FlowReport, SharedProblem};
use crate::ffi::ml::{Grade, LossEvidence, Recommendation};
use crate::json::Json;
use crate::words;
use plantbench::report::Severity;

pub fn grade_name(grade: Grade) -> &'static str {
    match grade {
        Grade::Healthy => "healthy",
        Grade::Unsteady => "unsteady",
        Grade::Losing => "losing",
        Grade::NotCyclic => "not_cyclic",
    }
}

pub fn counter_name(state: CounterState) -> &'static str {
    match state {
        CounterState::NotCarried => "not_carried",
        CounterState::Used => "used",
        CounterState::FcsUnknown => "withheld_fcs_unknown",
        CounterState::Cut => "withheld_frames_cut",
        CounterState::Unreadable => "withheld_unreadable",
        CounterState::Inconsistent => "withheld_inconsistent",
    }
}

fn evidence_name(evidence: LossEvidence) -> &'static str {
    match evidence {
        LossEvidence::Counter => "counter",
        LossEvidence::Gap => "gap",
    }
}

fn recommendation_name(r: Recommendation) -> &'static str {
    match r {
        Recommendation::Network => "network",
        Recommendation::Device => "device",
        Recommendation::Unknown => "unknown",
    }
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::Warning => "warning",
        Severity::Note => "note",
        Severity::Normal => "normal",
    }
}

fn seconds(value: f64) -> Json {
    Json::Num(value, 6)
}

fn flow_json(rank: usize, flow: &FlowReport) -> Json {
    Json::Obj(vec![
        ("rank", Json::uint(rank + 1)),
        ("protocol", Json::str(flow.names.protocol)),
        ("detail", Json::str(flow.names.detail.clone())),
        ("from", Json::str(flow.names.from.clone())),
        ("to", Json::str(flow.names.to.clone())),
        ("device", Json::str(flow.names.device.clone())),
        ("grade", Json::str(grade_name(flow.grade))),
        ("frames", Json::uint(flow.frames)),
        ("first_seconds", seconds(flow.first)),
        ("last_seconds", seconds(flow.last)),
        ("period_seconds", Json::Num(flow.period.period, 9)),
        ("rhythm_share", Json::Num(flow.period.cyclic_share, 4)),
        (
            "jitter",
            Json::Obj(vec![
                (
                    "median_deviation_seconds",
                    Json::Num(flow.jitter.p50_dev, 9),
                ),
                ("p99_deviation_seconds", Json::Num(flow.jitter.p99_dev, 9)),
                ("max_deviation_seconds", Json::Num(flow.jitter.max_dev, 9)),
                (
                    "share_over_25_percent_of_period",
                    Json::Num(flow.jitter.share_over_25, 6),
                ),
                (
                    "share_over_50_percent_of_period",
                    Json::Num(flow.jitter.share_over_50, 6),
                ),
                ("longest_gap_seconds", Json::Num(flow.max_gap, 9)),
            ]),
        ),
        (
            "losses",
            Json::Obj(vec![
                ("total", Json::Int(flow.losses.lost_total)),
                ("by_counter", Json::Int(flow.losses.lost_by_counter)),
                ("by_gap", Json::Int(flow.losses.lost_by_gap)),
                ("late_but_not_lost", Json::uint(flow.late_frames)),
                (
                    "events",
                    Json::Arr(
                        flow.loss_events
                            .iter()
                            .map(|e| {
                                Json::Obj(vec![
                                    ("after_seconds", seconds(e.time)),
                                    ("lost", Json::uint(e.lost)),
                                    ("evidence", Json::str(evidence_name(e.evidence))),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
        ),
        ("counter", Json::str(counter_name(flow.counter))),
        (
            "episodes",
            Json::Arr(
                flow.episodes
                    .iter()
                    .zip(&flow.episode_shared)
                    .map(|(e, shared)| {
                        Json::Obj(vec![
                            ("start_seconds", seconds(e.start)),
                            ("end_seconds", seconds(e.end)),
                            ("worst_deviation_seconds", Json::Num(e.worst_dev, 9)),
                            ("lost", Json::Int(e.losses)),
                            (
                                "shared_problem",
                                shared.map_or(Json::Null, |n| Json::uint(n + 1)),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("episodes_skipped", Json::Bool(flow.episodes_skipped)),
    ])
}

fn shared_json(index: usize, problem: &SharedProblem, a: &Analysis) -> Json {
    Json::Obj(vec![
        ("number", Json::uint(index + 1)),
        ("start_seconds", seconds(problem.start)),
        ("end_seconds", seconds(problem.end)),
        (
            "conversations",
            Json::Arr(problem.flows.iter().map(|&i| Json::uint(i + 1)).collect()),
        ),
        (
            "devices",
            Json::Arr(problem.devices.iter().cloned().map(Json::Str).collect()),
        ),
        (
            "points_to",
            Json::str(recommendation_name(problem.recommendation)),
        ),
        (
            "conversation_names",
            Json::Arr(
                problem
                    .flows
                    .iter()
                    .map(|&i| Json::str(a.flows[i].names.title()))
                    .collect(),
            ),
        ),
    ])
}

pub fn json(a: &Analysis) -> Json {
    let (severity, verdict) = a.verdict();
    let n = &a.not_analysed;
    let p = &a.params;
    Json::Obj(vec![
        ("tool", Json::str("cyclejitter")),
        ("version", Json::str(env!("CARGO_PKG_VERSION"))),
        (
            "input",
            Json::Obj(vec![
                ("file", Json::str(a.input.file_name.clone())),
                ("bytes", Json::Int(a.input.bytes as i64)),
                ("sha256", Json::str(a.input.sha256.clone())),
                ("format", Json::str(a.input.format)),
                ("packets", Json::Int(a.input.packets as i64)),
                (
                    "packets_cut_by_snap_length",
                    Json::Int(a.input.truncated_packets as i64),
                ),
                ("blocks_skipped", Json::Int(a.input.skipped_blocks as i64)),
                (
                    "start_utc",
                    Json::str(words::utc_stamp(a.input.start_unix_ns / 1_000_000_000)),
                ),
                ("duration_seconds", seconds(a.input.duration)),
            ]),
        ),
        (
            "settings",
            Json::Obj(vec![
                ("min_frames", Json::uint(a.settings.min_frames)),
                (
                    "flow_filter",
                    a.settings.flow_filter.clone().map_or(Json::Null, Json::Str),
                ),
                ("rhythm_share", Json::Num(p.cyclic_share, 3)),
                ("tolerance_of_period", Json::Num(p.near_tol, 3)),
                ("largest_multiple", Json::Int(i64::from(p.max_multiple))),
                (
                    "unsteady_p99_share_of_period",
                    Json::Num(p.unsteady_p99_frac, 3),
                ),
                ("unsteady_late_share", Json::Num(p.unsteady_share_frac, 3)),
                ("window_cycles", Json::Int(i64::from(p.window_cycles))),
                ("episode_mads", Json::Num(p.episode_mads, 1)),
            ]),
        ),
        (
            "verdict",
            Json::Obj(vec![
                ("severity", Json::str(severity_name(severity))),
                ("text", Json::str(verdict)),
                ("found_something", Json::Bool(a.found_something())),
            ]),
        ),
        (
            "conversations",
            Json::Obj(vec![
                ("judged", Json::uint(a.judged)),
                ("rhythmic", Json::uint(a.flows.len())),
                ("not_rhythmic", Json::uint(a.not_cyclic)),
                ("too_short", Json::uint(n.short_conversations)),
                ("hidden_by_flow_filter", Json::uint(n.filtered_out)),
            ]),
        ),
        (
            "flows",
            Json::Arr(
                a.flows
                    .iter()
                    .enumerate()
                    .map(|(i, f)| flow_json(i, f))
                    .collect(),
            ),
        ),
        (
            "shared_problems",
            Json::Arr(
                a.shared
                    .iter()
                    .enumerate()
                    .map(|(i, s)| shared_json(i, s, a))
                    .collect(),
            ),
        ),
        (
            "not_analysed",
            Json::Obj(vec![
                ("ipv6_or_fragments", Json::Int(n.seen_not_analysed as i64)),
                ("no_timestamp", Json::Int(n.untimed as i64)),
                ("unreadable", Json::Int(n.unreadable as i64)),
                ("header_cut_short", Json::Int(n.fell_back as i64)),
                ("same_timestamp_as_previous", Json::Int(n.coincident as i64)),
                ("out_of_time_order", Json::Int(n.out_of_order as i64)),
                (
                    "frames_in_too_short_conversations",
                    Json::Int(n.short_frames as i64),
                ),
                (
                    "failed",
                    Json::Arr(
                        n.failed
                            .iter()
                            .map(|(name, why)| {
                                Json::Obj(vec![
                                    ("conversation", Json::str(name.clone())),
                                    ("reason", Json::str(why.clone())),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
        ),
    ])
}

fn csv_field(text: &str) -> String {
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

/// One row per rhythmic conversation, worst first, times in milliseconds.
pub fn csv(a: &Analysis) -> String {
    let mut out = String::from(
        "rank,verdict,protocol,detail,from,to,frames,period_ms,median_deviation_ms,p99_deviation_ms,max_deviation_ms,longest_gap_ms,lost,lost_by_counter,lost_by_gap,counter\n",
    );
    for (i, f) in a.flows.iter().enumerate() {
        let ms = |s: f64| format!("{:.3}", s * 1e3);
        let cells = [
            (i + 1).to_string(),
            grade_name(f.grade).to_string(),
            f.names.protocol.to_string(),
            f.names.detail.clone(),
            f.names.from.clone(),
            f.names.to.clone(),
            f.frames.to_string(),
            ms(f.period.period),
            ms(f.jitter.p50_dev),
            ms(f.jitter.p99_dev),
            ms(f.jitter.max_dev),
            ms(f.max_gap),
            f.losses.lost_total.to_string(),
            f.losses.lost_by_counter.to_string(),
            f.losses.lost_by_gap.to_string(),
            counter_name(f.counter).to_string(),
        ];
        let line: Vec<String> = cells.iter().map(|c| csv_field(c)).collect();
        out.push_str(&line.join(","));
        out.push('\n');
    }
    out
}
