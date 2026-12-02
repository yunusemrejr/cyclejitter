//! End-to-end tests: the built program on the demo capture, on captures made
//! here, and on files that are not captures.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let dir = std::env::temp_dir().join(format!("cyclejitter-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create scratch folder");
    Scratch(dir)
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cyclejitter"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run cyclejitter")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The part of the JSON that belongs to the conversation whose description contains `needle`.
fn flow<'a>(json: &'a str, needle: &str) -> &'a str {
    json.split("\"rank\":")
        .skip(1)
        .find(|block| block.contains(needle))
        .unwrap_or_else(|| panic!("no conversation containing {needle}"))
}

/// The number after the first `"key":` in `block`.
fn number(block: &str, key: &str) -> f64 {
    let marker = format!("\"{key}\": ");
    let start = block.find(&marker).unwrap_or_else(|| panic!("no {key}")) + marker.len();
    let end = block[start..]
        .find([',', '\n'])
        .map_or(block.len(), |n| start + n);
    block[start..end]
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("{key} is not a number"))
}

fn demo_json(dir: &Path, extra: &[&str]) -> (Output, String) {
    let mut args = vec!["demo", "--json", "--no-open"];
    args.extend_from_slice(extra);
    let out = run(dir, &args);
    let json = text(&out.stdout);
    (out, json)
}

#[test]
fn demo_finds_the_planted_truth() {
    let dir = scratch("truth");
    let (out, json) = demo_json(&dir.0, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(json.contains("\"rhythmic\": 4"));
    for (needle, period) in [
        ("frame ID 0x0030", 0.002),
        ("frame ID 0x0031", 0.004),
        ("connection 0x11223344", 0.010),
        ("Modbus/TCP poll", 1.0),
    ] {
        let found = number(flow(&json, needle), "period_seconds");
        assert!((found - period).abs() < period * 0.01, "{needle}: {found}");
    }
    assert!(flow(&json, "frame ID 0x0030").contains("\"grade\": \"healthy\""));
    let lossy = flow(&json, "frame ID 0x0031");
    assert!(lossy.contains("\"grade\": \"losing\""));
    assert_eq!(number(lossy, "total"), 3.0);
    assert_eq!(number(lossy, "by_counter"), 3.0);
    assert!(lossy.contains("\"counter\": \"used\""));
    let shared = json
        .split("\"shared_problems\"")
        .nth(1)
        .expect("shared problems");
    let start = number(shared, "start_seconds");
    let end = number(shared, "end_seconds");
    assert!(
        start > 19.0 && start < 21.0 && end > 21.0 && end < 23.0,
        "{start} {end}"
    );
    assert!(shared.contains("02:00:00:00:00:02") && shared.contains("192.168.1.3"));
    assert!(shared.contains("\"points_to\": \"network\""));
    let modbus = flow(&json, "Modbus/TCP poll");
    assert!(modbus.contains("\"grade\": \"losing\""));
    let episode_start = number(
        modbus.split("\"episodes\"").nth(1).unwrap(),
        "start_seconds",
    );
    let episode_end = number(modbus.split("\"episodes\"").nth(1).unwrap(), "end_seconds");
    assert!(episode_start <= 41.0 && episode_end >= 41.0);
    assert!((number(modbus, "longest_gap_seconds") - 3.2).abs() < 0.01);
}

#[test]
fn background_traffic_is_never_reported_as_rhythmic() {
    let dir = scratch("background");
    let (_, json) = demo_json(&dir.0, &["--min-frames", "10"]);
    assert!(json.contains("\"rhythmic\": 4"), "{json}");
    assert!(number(&json, "not_rhythmic") >= 1.0);
    assert!(!json.contains("ARP") && !json.contains("\"protocol\": \"UDP\""));
}

#[test]
fn json_is_byte_identical_between_runs() {
    let first = scratch("bytes-a");
    let second = scratch("bytes-b");
    let (_, a) = demo_json(&first.0, &[]);
    let (_, b) = demo_json(&second.0, &[]);
    let (_, again) = demo_json(&first.0, &[]);
    assert!(!a.is_empty());
    assert_eq!(a, b);
    assert_eq!(a, again);
}

#[test]
fn terminal_summary_report_and_no_overwrite() {
    let dir = scratch("report");
    let out = run(&dir.0, &["demo", "--no-open"]);
    let screen = text(&out.stdout);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        screen.starts_with("3 of 4 rhythmic conversations have problems"),
        "{screen}"
    );
    assert!(screen.contains("Went wrong at the same time"));
    let html = fs::read_to_string(dir.0.join("cyclejitter-demo.cyclejitter.html")).expect("report");
    assert!(html.contains("Fable 5.2") && html.contains("lost 3 messages"));
    // A second run keeps the first report and writes the next free name.
    run(&dir.0, &["demo", "--no-open"]);
    assert!(dir.0.join("cyclejitter-demo.cyclejitter-2.html").exists());
    // A named output file that exists is refused and left alone.
    let taken = dir.0.join("taken.html");
    fs::write(&taken, "keep me").unwrap();
    let out = run(
        &dir.0,
        &[
            "cyclejitter-demo.pcapng",
            "--out",
            "taken.html",
            "--no-open",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("never overwritten"));
    assert_eq!(fs::read_to_string(&taken).unwrap(), "keep me");
    // The table export is written once and refused the second time.
    let out = run(
        &dir.0,
        &["cyclejitter-demo.pcapng", "--json", "--export", "t.csv"],
    );
    assert_eq!(out.status.code(), Some(1));
    let csv = fs::read_to_string(dir.0.join("t.csv")).unwrap();
    assert!(csv.starts_with("rank,verdict,protocol") && csv.lines().count() == 5);
    let out = run(
        &dir.0,
        &["cyclejitter-demo.pcapng", "--json", "--export", "t.csv"],
    );
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn flow_filter_narrows_and_reports_no_match() {
    let dir = scratch("filter");
    let (out, json) = demo_json(&dir.0, &["--flow", "MODBUS"]);
    assert!(json.contains("\"rhythmic\": 1"), "{json}");
    assert_eq!(out.status.code(), Some(1));
    let out = run(
        &dir.0,
        &[
            "cyclejitter-demo.pcapng",
            "--flow",
            "nothing-like-this",
            "--no-open",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("No conversation matches"));
}

#[test]
fn version_help_and_usage_errors() {
    let dir = scratch("usage");
    let version = run(&dir.0, &["--version"]);
    assert_eq!(version.status.code(), Some(0));
    assert!(text(&version.stdout).contains("Yunus Emre Vurgun & Fable 5.2"));
    let help = run(&dir.0, &["--help"]);
    let help = text(&help.stdout);
    for part in [
        "USAGE",
        "--min-frames",
        "--flow",
        "--json",
        "--export",
        "--out",
        "--no-open",
        "EXAMPLES",
        "EXIT CODES",
    ] {
        assert!(help.contains(part), "help lacks {part}");
    }
    for args in [
        &["--bogus"][..],
        &["a", "b"],
        &["--min-frames", "2"],
        &["--flow"],
    ] {
        let out = run(&dir.0, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
        assert!(text(&out.stderr).starts_with("cyclejitter: "));
    }
}

#[test]
fn bad_files_are_refused_with_a_message() {
    let dir = scratch("bad");
    let demo = {
        run(&dir.0, &["demo", "--json", "--no-open"]);
        fs::read(dir.0.join("cyclejitter-demo.pcapng")).unwrap()
    };
    let mut classic_header_only = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    classic_header_only.truncate(24);
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("empty", vec![], "is empty"),
        (
            "text",
            b"time,value\n1,2\n".to_vec(),
            "does not look like a network capture",
        ),
        (
            "binary",
            (0..=255u8).cycle().take(5000).collect(),
            "does not look like a network capture",
        ),
        (
            "cut",
            demo[..demo.len() / 2 + 7].to_vec(),
            "ends in the middle of a record",
        ),
        ("headeronly", classic_header_only, "holds no packets"),
    ];
    for (name, bytes, expected) in cases {
        let path = dir.0.join(format!("{name}.pcap"));
        fs::write(&path, &bytes).unwrap();
        let out = run(&dir.0, &[path.to_str().unwrap(), "--no-open"]);
        let message = text(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{name}: {message}");
        assert!(
            message.starts_with("cyclejitter: ") && message.contains(expected),
            "{name}: {message}"
        );
        assert!(!dir.0.join(format!("{name}.cyclejitter.html")).exists());
    }
    let out = run(&dir.0, &["no-such-file.pcap", "--no-open"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("expected a readable capture file"));
}

/// A classic little-endian pcap with microsecond timestamps. `link_word` is the
/// header's link-type field, which also says whether a frame check sequence is kept.
fn pcap(link_word: u32, frames: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0,
    ];
    out.extend(link_word.to_le_bytes());
    for (micros, data) in frames {
        out.extend(((micros / 1_000_000) as u32).to_le_bytes());
        out.extend(((micros % 1_000_000) as u32).to_le_bytes());
        out.extend((data.len() as u32).to_le_bytes());
        out.extend((data.len() as u32).to_le_bytes());
        out.extend(data);
    }
    out
}

fn ethernet(ethertype: u16, id_or_pad: u16, counter: u16) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 0x10, 0x02, 0, 0, 0, 0, 0x01];
    f.extend(ethertype.to_be_bytes());
    f.extend(id_or_pad.to_be_bytes());
    f.extend([0u8; 48]);
    f.extend(counter.to_be_bytes());
    f.extend([0x35, 0x00]);
    f
}

#[test]
fn a_clean_capture_exits_zero() {
    let dir = scratch("clean");
    let frames: Vec<(u64, Vec<u8>)> = (0..300)
        .map(|i| (i * 10_000, ethernet(0x88b5, 0, 0)))
        .collect();
    fs::write(dir.0.join("clean.pcap"), pcap(1, &frames)).unwrap();
    let out = run(&dir.0, &["clean.pcap", "--no-open"]);
    let screen = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{screen}{}", text(&out.stderr));
    assert!(
        screen
            .starts_with("1 rhythmic conversation found, it is steady and no messages were lost."),
        "{screen}"
    );
}

/// A PROFINET flow at 4 ms whose cycle counter advances 128 units per cycle,
/// with cycles 100 and 101 missing from the file.
fn profinet_capture(link_word: u32) -> Vec<u8> {
    let frames: Vec<(u64, Vec<u8>)> = (0..400u64)
        .filter(|i| *i != 100 && *i != 101)
        .map(|i| {
            (
                i * 4_000,
                ethernet(0x8892, 0x8000, ((i * 128) & 0xffff) as u16),
            )
        })
        .collect();
    pcap(link_word, &frames)
}

#[test]
fn profinet_counter_verdict_end_to_end() {
    let dir = scratch("counter");
    // The header says no frame check sequence follows the data: the counter is read.
    fs::write(dir.0.join("known.pcap"), profinet_capture(0x0400_0001)).unwrap();
    let out = run(&dir.0, &["known.pcap", "--json"]);
    let json = text(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{json}");
    let block = flow(&json, "frame ID 0x8000");
    assert_eq!(number(block, "total"), 2.0);
    assert_eq!(number(block, "by_counter"), 2.0);
    assert_eq!(number(block, "by_gap"), 0.0);
    assert!(block.contains("\"counter\": \"used\""));
    // The header says nothing about the frame check sequence: the counter is not
    // guessed, the losses come from the gap, and the report says so.
    fs::write(dir.0.join("unknown.pcap"), profinet_capture(1)).unwrap();
    let out = run(&dir.0, &["unknown.pcap", "--json", "--out", "unknown.html"]);
    let json = text(&out.stdout);
    let block = flow(&json, "frame ID 0x8000");
    assert_eq!(number(block, "by_counter"), 0.0);
    assert_eq!(number(block, "by_gap"), 2.0);
    assert!(block.contains("\"counter\": \"withheld_fcs_unknown\""));
    let html = fs::read_to_string(dir.0.join("unknown.html")).unwrap();
    assert!(html.contains("does not say whether its frames end with a 4-byte frame check sequence"));
}
