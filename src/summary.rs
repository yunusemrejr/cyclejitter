//! The text printed in the terminal.

use crate::analyze::{Analysis, FlowReport};
use crate::ffi::ml::Recommendation;
use crate::words;

pub fn terminal(a: &Analysis) -> String {
    let mut out = String::new();
    out.push_str(&a.verdict().1);
    out.push('\n');
    if !a.flows.is_empty() {
        out.push('\n');
        out.push_str(&table(&a.flows));
    }
    let mut together = String::new();
    for problem in &a.shared {
        together.push_str(&format!(
            "  {} to {}: {} of {} ({}), {}\n",
            words::duration(problem.start),
            words::duration(problem.end),
            words::count(problem.flows.len() as i64, "conversation"),
            words::count(problem.devices.len() as i64, "device"),
            problem.devices.join(", "),
            likelihood(problem.recommendation)
        ));
    }
    if !together.is_empty() {
        out.push_str("\nWent wrong at the same time:\n");
        out.push_str(&together);
    }
    let notes = notes(a);
    if !notes.is_empty() {
        out.push_str("\nNot judged:\n");
        for note in notes {
            out.push_str(&format!("  {note}\n"));
        }
    }
    out
}

/// How likely a shared stretch points at the network or at one device.
pub fn likelihood(recommendation: Recommendation) -> &'static str {
    match recommendation {
        Recommendation::Network => {
            "more likely a shared network path (switch, uplink, load) than one device"
        }
        Recommendation::Device => "more likely this device or its cable",
        Recommendation::Unknown => "cause unclear",
    }
}

fn table(flows: &[FlowReport]) -> String {
    let headers = [
        "Verdict",
        "Period",
        "1 in 100 off by",
        "Lost",
        "Conversation",
    ];
    let rows: Vec<[String; 5]> = flows
        .iter()
        .map(|f| {
            [
                words::grade_word(f.grade).to_string(),
                words::duration(f.period.period),
                words::duration(f.jitter.p99_dev),
                f.losses.lost_total.to_string(),
                format!("{}, {} to {}", f.names.title(), f.names.from, f.names.to),
            ]
        })
        .collect();
    let mut widths = headers.map(|h| h.chars().count());
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: [&str; 5]| {
        let mut text = String::new();
        for (i, cell) in cells.iter().enumerate() {
            if i == 4 {
                text.push_str(cell);
            } else {
                let pad = widths[i].saturating_sub(cell.chars().count());
                text.push_str(cell);
                text.push_str(&" ".repeat(pad + 2));
            }
        }
        text.push('\n');
        text
    };
    let mut out = line(headers);
    for row in &rows {
        out.push_str(&line([&row[0], &row[1], &row[2], &row[3], &row[4]]));
    }
    out
}

fn was(n: u64) -> &'static str {
    if n == 1 {
        "was"
    } else {
        "were"
    }
}

/// Everything seen but not judged, one plain sentence each.
pub fn notes(a: &Analysis) -> Vec<String> {
    let n = &a.not_analysed;
    let mut notes = Vec::new();
    let mut counter_notes: Vec<&str> = Vec::new();
    for flow in &a.flows {
        if let Some(note) = words::counter_note(flow.counter) {
            if !counter_notes.contains(&note) {
                counter_notes.push(note);
            }
        }
    }
    notes.extend(counter_notes.iter().map(|s| (*s).to_string()));
    if n.seen_not_analysed > 0 {
        notes.push(format!(
            "{} of IPv6 or fragmented IPv4 traffic {} seen but not analysed.",
            words::count(n.seen_not_analysed as i64, "frame"),
            was(n.seen_not_analysed)
        ));
    }
    if n.untimed > 0 {
        notes.push(format!(
            "{} had no timestamp and {} left out of the analysis.",
            words::count(n.untimed as i64, "frame"),
            was(n.untimed)
        ));
    }
    if n.unreadable > 0 {
        notes.push(format!(
            "{} could not be read (cut inside the link header, or from an unsupported link type).",
            words::count(n.unreadable as i64, "frame")
        ));
    }
    if n.coincident > 0 {
        notes.push(format!(
            "{} had the same timestamp as the frame before it in its conversation and {} left out of the timing.",
            words::count(n.coincident as i64, "frame"),
            was(n.coincident)
        ));
    }
    if n.out_of_order > 0 {
        notes.push(format!(
            "{} {} stored out of time order and sorted back.",
            words::count(n.out_of_order as i64, "frame"),
            was(n.out_of_order)
        ));
    }
    if n.short_conversations > 0 {
        notes.push(format!(
            "{} with fewer than {} frames ({} in all) were too short to judge.",
            words::count(n.short_conversations as i64, "conversation"),
            a.settings.min_frames,
            words::count(n.short_frames as i64, "frame")
        ));
    }
    for flow in a.flows.iter().filter(|f| f.episodes_skipped) {
        notes.push(format!(
            "{} has more frames than the stretch search can handle; its stretches were not listed.",
            flow.names.title()
        ));
    }
    for (name, why) in &n.failed {
        notes.push(format!("{name} could not be judged: {why}."));
    }
    notes
}
