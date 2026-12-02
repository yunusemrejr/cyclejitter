//! The HTML report, built with `plantbench::report`.

use crate::analyze::{self, Analysis, FlowReport, Series};
use crate::ffi::ml::{Grade, Recommendation};
use crate::{meaning, summary, words};
use plantbench::report::{
    Band, Block, Cell, Chart, Finding, LineChart, LineSeries, Marker, Report, Section, Severity,
    Span, Table, XAxis,
};
use plantbench::table::format_timestamp;

/// At most this many findings; further conversations with problems stay in the table.
const MAX_FINDINGS: usize = 8;
/// A chart never carries more points than this per series.
const CHART_BUCKETS: usize = 1_500;
/// The normal band drawn around the period, as a share of the period.
const BAND_SHARE: f64 = 0.10;

fn severity_of(grade: Grade) -> Severity {
    match grade {
        Grade::Losing => Severity::Critical,
        Grade::Unsteady => Severity::Warning,
        Grade::Healthy | Grade::NotCyclic => Severity::Normal,
    }
}

/// Local time of the run, written by the kit. The only value that differs between two runs.
fn generated_stamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(f64::NAN, |d| d.as_secs_f64());
    format_timestamp(now)
}

/// Seconds, or minutes for a recording longer than ten minutes.
struct Clock {
    scale: f64,
    label: &'static str,
}

impl Clock {
    fn for_duration(seconds: f64) -> Self {
        if seconds > 600.0 {
            Self {
                scale: 1.0 / 60.0,
                label: "Minutes into the recording",
            }
        } else {
            Self {
                scale: 1.0,
                label: "Seconds into the recording",
            }
        }
    }
}

type Points = Vec<(f64, f64)>;

/// The longest and shortest gap in each slice of time, so a spike never hides.
fn envelope(series: &Series, clock: &Clock) -> (Points, Points) {
    let n = series.gap.len();
    let step = n.div_ceil(CHART_BUCKETS).max(1);
    let mut longest = Vec::new();
    let mut shortest = Vec::new();
    for (starts, gaps) in series.start.chunks(step).zip(series.gap.chunks(step)) {
        let (mut hi, mut lo) = (0, 0);
        for (i, g) in gaps.iter().enumerate() {
            if *g > gaps[hi] {
                hi = i;
            }
            if *g < gaps[lo] {
                lo = i;
            }
        }
        longest.push((starts[hi] * clock.scale, gaps[hi] * 1e3));
        if step > 1 {
            shortest.push((starts[lo] * clock.scale, gaps[lo] * 1e3));
        }
    }
    (longest, shortest)
}

fn evidence_chart(flow: &FlowReport, series: &Series, clock: &Clock) -> Chart {
    let (longest, shortest) = envelope(series, clock);
    let split = |points: Vec<(f64, f64)>| -> (Vec<f64>, Vec<f64>) { points.into_iter().unzip() };
    let mut lines = Vec::new();
    let single = shortest.is_empty();
    let (x, y) = split(longest);
    lines.push(LineSeries {
        name: if single {
            "Time between messages"
        } else {
            "Longest wait in each slice"
        }
        .into(),
        x,
        y,
        ..Default::default()
    });
    if !single {
        let (x, y) = split(shortest);
        lines.push(LineSeries {
            name: "Shortest wait in each slice".into(),
            x,
            y,
            ..Default::default()
        });
    }
    let period_ms = flow.period.period * 1e3;
    let (first, last) = (flow.first * clock.scale, flow.last * clock.scale);
    let spans = flow
        .episodes
        .iter()
        .map(|e| Span {
            x0: e.start * clock.scale,
            x1: e.end * clock.scale,
            label: if e.losses > 0 { "" } else { "Late" }.into(),
            severity: if e.losses > 0 {
                Severity::Critical
            } else {
                Severity::Warning
            },
        })
        .collect();
    let markers = flow
        .loss_events
        .iter()
        .map(|e| Marker {
            x: e.time * clock.scale,
            label: format!("{} lost", e.lost),
            severity: Severity::Critical,
        })
        .collect();
    Chart::Line(LineChart {
        title: format!("{}: time between messages", flow.names.title()),
        y_label: "Milliseconds".into(),
        x_axis: XAxis::Number(clock.label.into()),
        series: lines,
        bands: vec![Band {
            name: format!(
                "Normal: within {} of the period",
                words::percent(BAND_SHARE)
            ),
            x: vec![first, last],
            lo: vec![period_ms * (1.0 - BAND_SHARE); 2],
            hi: vec![period_ms * (1.0 + BAND_SHARE); 2],
        }],
        markers,
        spans,
        levels: vec![(
            period_ms,
            format!("Normal period {}", words::duration(flow.period.period)),
        )],
    })
}

fn finding(a: &Analysis, index: usize, clock: &Clock) -> Finding {
    let flow = &a.flows[index];
    Finding {
        severity: severity_of(flow.grade),
        title: meaning::title(flow),
        facts: meaning::facts(flow),
        meaning: meaning::meaning(a, index),
        charts: flow
            .series
            .iter()
            .map(|series| evidence_chart(flow, series, clock))
            .collect(),
    }
}

fn table(a: &Analysis) -> Table {
    let rows = a
        .flows
        .iter()
        .map(|f| {
            vec![
                Cell::Mark(severity_of(f.grade), words::grade_word(f.grade).to_string()),
                Cell::Text(f.names.title()),
                Cell::Text(f.names.from.clone()),
                Cell::Text(f.names.to.clone()),
                Cell::Text(words::duration(f.period.period)),
                Cell::Text(words::duration(f.jitter.p99_dev)),
                Cell::Num(f.losses.lost_total as f64, 0),
            ]
        })
        .collect();
    Table {
        headers: [
            "Verdict",
            "Conversation",
            "From",
            "To",
            "Period",
            "1 in 100 off by",
            "Lost",
        ]
        .map(String::from)
        .to_vec(),
        rows,
    }
}

fn together_section(a: &Analysis) -> Option<Section> {
    if a.shared.is_empty() {
        return None;
    }
    let rows = a
        .shared
        .iter()
        .map(|s| {
            vec![
                Cell::Text(format!(
                    "{} to {}",
                    words::duration(s.start),
                    words::duration(s.end)
                )),
                Cell::Text(
                    s.flows
                        .iter()
                        .map(|&i| {
                            format!(
                                "{} from {}",
                                a.flows[i].names.title(),
                                a.flows[i].names.from
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("; "),
                ),
                Cell::Text(summary::likelihood(s.recommendation).to_string()),
            ]
        })
        .collect();
    let any_network = a
        .shared
        .iter()
        .any(|s| s.recommendation == Recommendation::Network);
    Some(Section {
        title: "What went wrong at the same time".into(),
        blocks: vec![
            Block::Table(Table {
                headers: ["When", "Conversations", "More likely"]
                    .map(String::from)
                    .to_vec(),
                rows,
            }),
            Block::Meaning(if any_network {
                "When several devices have trouble in the same moments, the part they share is the likelier cause: the switch, an uplink between switches, or a controller too busy to send on time. A single device with trouble on its own points at that device, its cable or its switch port. These are likelihoods from timing alone, not proof.".into()
            } else {
                "These stretches involve one device only, so that device, its cable or its switch port is the likelier cause. This is a likelihood from timing alone, not proof.".into()
            }),
        ],
    })
}

fn how_it_was_worked_out(a: &Analysis) -> Section {
    let p = &a.params;
    let facts = vec![
        ("Smallest conversation judged".to_string(), format!("{} frames", a.settings.min_frames)),
        (
            "Rhythmic when".to_string(),
            format!(
                "at least {} of the waits lie within {} of 1 to {} times the period",
                words::percent(p.cyclic_share),
                words::percent(p.near_tol),
                p.max_multiple
            ),
        ),
        (
            "Unsteady when".to_string(),
            format!(
                "1 wait in 100 is off by {} of the period or more, or over {} of waits are off by a quarter of it",
                words::percent(p.unsteady_p99_frac),
                words::percent(p.unsteady_share_frac)
            ),
        ),
        ("Lost when".to_string(), "the cycle counter jumps, or a wait is about two to four periods".to_string()),
        (
            "Episode".to_string(),
            format!(
                "windows of {} cycles ({} to {} for short conversations), flagged above the median plus {} MAD or on a loss",
                p.window_cycles,
                analyze::SHORT_WINDOW_FLOOR_CYCLES,
                p.window_cycles,
                p.episode_mads
            ),
        ),
        (
            "Episode kept when".to_string(),
            format!(
                "messages are typically {} or more off the period, or one was lost",
                words::percent(analyze::EPISODE_MIN_SHARE_OF_PERIOD)
            ),
        ),
        (
            "Conversations".to_string(),
            format!(
                "{} judged, {} rhythmic, {} not rhythmic",
                a.judged,
                a.flows.len(),
                a.not_cyclic
            ),
        ),
    ];
    let mut blocks = vec![
        Block::Text("Every frame is sorted into its conversation: the same sender, receiver and protocol identity, such as a PROFINET frame ID, an EtherNet/IP connection or a Modbus unit and function. For each conversation with enough frames, the waits between neighbouring frames are grouped to find the normal period, and a conversation counts as rhythmic when nearly all waits are one to four periods long.".into()),
        Block::Text("Lost messages are counted from the protocol's own cycle counter when the capture allows it, and otherwise from waits of two or more periods. A conversation is steady, unsteady or losing messages by fixed limits. Stretches of trouble are found by sliding a window over the cycles, and stretches in different conversations that overlap in time are grouped.".into()),
        Block::Text("The times in this report are the times the capture stored. They are only as good as the point where the recording was made: a mirror port or a network tap is fine, while timestamps taken by a busy PC add that PC's own timing error.".into()),
        Block::Facts(facts),
    ];
    if let Some(filter) = &a.settings.flow_filter {
        blocks.insert(
            0,
            Block::Text(format!(
                "Only conversations containing \"{filter}\" were looked at; {} others were hidden.",
                a.not_analysed.filtered_out
            )),
        );
    }
    Section {
        title: "How this was worked out".into(),
        blocks,
    }
}

fn glossary(report: Report) -> Report {
    report
        .glossary("conversation", "All frames that share one sender, one receiver and one protocol identity, such as one PROFINET frame ID.")
        .glossary("rhythmic", "A conversation whose messages repeat at a fixed beat: almost every wait is one to four times the same period.")
        .glossary("period", "The normal time between two messages of a rhythmic conversation, found from the capture itself.")
        .glossary("cycle", "One beat of the rhythm: the controller or device sends one message.")
        .glossary("1 in 100 off by", "The deviation of the wait from the period that 99 of every 100 waits stay under.")
        .glossary("lost message", "A message that should have arrived in its cycle and never appeared in the capture.")
        .glossary("episode", "A stretch of consecutive cycles in which timing was clearly worse than usual for that conversation, or in which a message was lost.")
        .glossary("cycle counter", "A number inside every PROFINET RT frame that rises by one cycle per frame, so a jump shows missing frames. One unit is 31.25 microseconds.")
        .glossary("frame check sequence", "Four bytes at the end of an Ethernet frame that many capture tools remove. The cycle counter sits just before them, so it can only be read when the capture says whether they are there.")
        .glossary("MAD", "Median absolute deviation: the typical size of the differences from the median, a spread that ignores extreme values.")
        .glossary("mirror port", "A switch port that gets a copy of the traffic of other ports, so a recorder can listen without sitting in the path.")
        .glossary("TAP", "A small device placed in a cable that passes the traffic on and gives a copy to a recorder.")
}

pub fn report(a: &Analysis) -> Report {
    let (severity, verdict) = a.verdict();
    let end = a.input.start_unix_ns / 1_000_000_000 + a.input.duration.round() as u64;
    let period = format!(
        "{} to {}",
        words::utc_stamp(a.input.start_unix_ns / 1_000_000_000),
        words::utc_stamp(end)
    );
    let mut report = Report::new("cyclejitter", env!("CARGO_PKG_VERSION"))
        .title(&format!("Rhythm check of {}", a.input.file_name))
        .meta("Input", &a.input.file_name)
        .meta("Period", &period)
        .meta("Packets", &a.input.packets.to_string())
        .meta("Generated", &generated_stamp())
        .meta("SHA-256", &a.input.sha256[..12])
        .verdict(severity, &verdict);
    let clock = Clock::for_duration(a.input.duration);
    let problems: Vec<usize> = a.problem_flows().map(|(i, _)| i).collect();
    for &i in problems.iter().take(MAX_FINDINGS) {
        report = report.finding(finding(a, i, &clock));
    }
    if problems.len() > MAX_FINDINGS {
        report = report.section(Section {
            title: "More conversations with problems".into(),
            blocks: vec![Block::Text(format!(
                "{} more conversations have problems; they are in the table below, worst first.",
                problems.len() - MAX_FINDINGS
            ))],
        });
    }
    if let Some(section) = together_section(a) {
        report = report.section(section);
    }
    report = report.section(Section {
        title: "All rhythmic conversations".into(),
        blocks: if a.flows.is_empty() {
            vec![Block::Text(
                "No conversation repeated at a fixed beat.".into(),
            )]
        } else {
            vec![Block::Table(table(a))]
        },
    });
    let notes = summary::notes(a);
    report = report.section(Section {
        title: "Seen but not analysed".into(),
        blocks: if notes.is_empty() {
            vec![Block::Text(
                "Every frame with a timestamp was sorted into a conversation and judged.".into(),
            )]
        } else {
            notes.into_iter().map(Block::Text).collect()
        },
    });
    glossary(report.section(how_it_was_worked_out(a)))
}
