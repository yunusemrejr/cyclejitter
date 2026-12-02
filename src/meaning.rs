//! The words of one finding: its title, its facts and the paragraph that says
//! what it means, written for the conversation it is about.

use crate::analyze::{self, Analysis, CounterState, FlowReport, SharedProblem};
use crate::ffi::dissect::Protocol;
use crate::ffi::ml::{Grade, LossEvidence, Recommendation};
use crate::words::{self, duration};

/// How many loss times are named before "and N more".
const LISTED_TIMES: usize = 4;

pub fn title(flow: &FlowReport) -> String {
    let who = format!("{} from {}", flow.names.title(), flow.names.from);
    match flow.grade {
        Grade::Losing => {
            let lost = flow.losses.lost_total;
            let what = if flow.key.protocol == Protocol::ModbusTcp {
                format!("missed {}", words::count(lost, "poll"))
            } else {
                format!("lost {}", words::count(lost, "message"))
            };
            format!("{who} {what}")
        }
        _ => format!("{who} runs unsteadily"),
    }
}

fn how_counted(flow: &FlowReport) -> &'static str {
    match (flow.losses.lost_by_counter > 0, flow.losses.lost_by_gap > 0) {
        (true, true) => "the cycle counter, and gaps in arrival time where the counter was unclear",
        (true, false) => "the cycle counter inside the frames",
        _ => "gaps in arrival time",
    }
}

pub fn facts(flow: &FlowReport) -> Vec<(String, String)> {
    let mut facts = vec![("Normal period".to_string(), duration(flow.period.period))];
    let lost = flow.losses.lost_total;
    facts.push((
        "Messages lost".to_string(),
        if lost == 0 {
            "none".to_string()
        } else {
            format!("{lost}, counted from {}", how_counted(flow))
        },
    ));
    facts.push((
        "Timing".to_string(),
        format!(
            "1 in 100 arrives up to {} off; longest wait {}",
            duration(flow.jitter.p99_dev),
            duration(flow.max_gap)
        ),
    ));
    facts
}

fn times(list: &[f64]) -> String {
    let mut named: Vec<String> = list
        .iter()
        .take(LISTED_TIMES)
        .map(|t| duration(*t))
        .collect();
    if list.len() > LISTED_TIMES {
        named.push(format!("{} more", list.len() - LISTED_TIMES));
    }
    match named.len() {
        0 => String::new(),
        1 => named.remove(0),
        _ => {
            let last = named.pop().unwrap_or_default();
            format!("{} and {last}", named.join(", "))
        }
    }
}

fn opening(flow: &FlowReport) -> String {
    let period = duration(flow.period.period);
    let n = &flow.names;
    match flow.key.protocol {
        Protocol::ProfinetRt => format!(
            "{} sends a PROFINET real-time frame (frame ID 0x{:04x}) to {} every {period}.",
            n.from, flow.key.frame_id, n.to
        ),
        Protocol::EthernetIpIo => format!(
            "{} sends its EtherNet/IP I/O data (connection 0x{:08x}) to {} every {period}.",
            n.from, flow.key.connection_id, n.to
        ),
        Protocol::ModbusTcp => format!(
            "{} asks {} for data over Modbus/TCP ({}) every {period}.",
            n.from, n.to, n.detail
        ),
        _ => format!(
            "{} sends a {} message to {} every {period}.",
            n.from, n.protocol, n.to
        ),
    }
}

fn together<'a>(a: &'a Analysis, flow: &FlowReport) -> Option<&'a SharedProblem> {
    // The shared stretch that holds the flow's worst episode.
    let worst = flow
        .episodes
        .iter()
        .zip(&flow.episode_shared)
        .max_by(|x, y| x.0.worst_dev.total_cmp(&y.0.worst_dev))?;
    worst.1.map(|i| &a.shared[i])
}

pub fn meaning(a: &Analysis, index: usize) -> String {
    let flow = &a.flows[index];
    let mut text = vec![opening(flow)];
    let modbus = flow.key.protocol == Protocol::ModbusTcp;
    let lost = flow.losses.lost_total;
    if lost > 0 {
        let at: Vec<f64> = flow.loss_events.iter().map(|e| e.time).collect();
        let proof = if flow
            .loss_events
            .iter()
            .all(|e| e.evidence == LossEvidence::Counter)
        {
            "The cycle counter inside the frames jumps where messages are missing, which counts them exactly"
        } else if modbus {
            "A wait of several periods with no request in between shows it"
        } else {
            "Waits of two or more periods between frames show it"
        };
        let missed = if modbus {
            format!(
                "{} {} missed",
                words::count(lost, "poll"),
                if lost == 1 { "was" } else { "were" }
            )
        } else {
            format!("{} did not arrive", words::count(lost, "message"))
        };
        text.push(format!(
            "{missed}, at about {} into the recording. {proof}.",
            times(&at)
        ));
    }
    if flow.late_frames > 0 {
        text.push(format!(
            "{} arrived late although none was missing (the counter shows no gap), so they were delayed, not lost.",
            words::count(flow.late_frames as i64, "message")
        ));
    }
    if flow.grade == Grade::Unsteady {
        text.push(format!(
            "Timing is loose: 1 message in 100 arrives {} or more off its time, and the longest wait between two messages was {} against a normal {}.",
            duration(flow.jitter.p99_dev),
            duration(flow.max_gap),
            duration(flow.period.period)
        ));
    } else {
        text.push(format!(
            "The longest wait between two messages was {} against a normal {}.",
            duration(flow.max_gap),
            duration(flow.period.period)
        ));
    }
    if let Some(worst) = flow
        .episodes
        .iter()
        .max_by(|x, y| x.worst_dev.total_cmp(&y.worst_dev))
    {
        let off = if worst.worst_dev >= analyze::EPISODE_MIN_SHARE_OF_PERIOD * flow.period.period {
            format!(
                ", with messages typically {} off their time",
                duration(worst.worst_dev)
            )
        } else {
            String::new()
        };
        text.push(format!(
            "The worst episode runs from {} to {} into the recording{off}.",
            duration(worst.start),
            duration(worst.end)
        ));
    }
    let first_time = flow
        .episodes
        .first()
        .map_or_else(|| duration(0.0), |e| duration(e.start));
    match together(a, flow) {
        Some(shared) => {
            let others: Vec<String> = shared
                .flows
                .iter()
                .filter(|&&i| a.flows[i].names.device != flow.names.device)
                .map(|&i| {
                    format!(
                        "{} from {}",
                        a.flows[i].names.title(),
                        a.flows[i].names.from
                    )
                })
                .collect();
            text.push(format!(
                "At the same time {} also had trouble ({} devices in all), which makes a shared cause more likely than a fault in one device.",
                others.join(" and "),
                shared.devices.len()
            ));
            text.push(match shared.recommendation {
                Recommendation::Network => "Check first the switch port or uplink that carries these conversations, the load on the controller during that time, and whether another device started or restarted then.".to_string(),
                _ => format!("Check first the cable and switch port of {}, and whether it restarted.", flow.names.device),
            });
        }
        None if !flow.episodes.is_empty() => {
            text.push(format!(
                "No other conversation had trouble in those moments, which points at {} or its cable and switch port more than at the network.",
                flow.names.device
            ));
            text.push(if modbus {
                format!("Check first how quickly {} answers and whether the polling program stopped for a while around {first_time}.", flow.names.to)
            } else {
                format!("Check first the cable and connector of {0}, its switch port, and whether {0} restarted around {first_time}.", flow.names.device)
            });
        }
        None => text.push(if modbus {
            format!(
                "Check first how quickly {} answers and whether the polling program waited on it.",
                flow.names.to
            )
        } else {
            format!(
                "Check first the cable and switch port of {}, and the load on its controller.",
                flow.names.device
            )
        }),
    }
    if let Some(note) = words::counter_note(flow.counter) {
        if flow.counter != CounterState::Used {
            text.push(note.to_string());
        }
    }
    text.join(" ")
}
