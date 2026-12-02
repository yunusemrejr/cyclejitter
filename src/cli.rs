//! The command line: arguments, guided mode, output files and exit codes.

use crate::analyze::{self, Analysis, Settings};
use crate::{demo, output, render, summary};
use plantbench::launch::{self, LaunchMode};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const SUMMARY: &str = "Finds the rhythmic conversations in a network recording and shows which devices talk late, lose messages or stall.";
const DEMO_FILE: &str = "cyclejitter-demo.pcapng";

const HELP: &str =
    "cyclejitter reads a recording of a machine's network traffic (a .pcap or .pcapng
file from Wireshark or tcpdump), finds every conversation that repeats on a fixed
beat, learns each one's normal period, and reports which devices talk late, lose
messages or stall, when, and which problems happened together.

USAGE:
  cyclejitter <capture> [OPTIONS]
  cyclejitter demo [OPTIONS]
  cyclejitter

With no arguments the program asks for a file: drag one onto the window and press
Enter. A file dropped on the program works the same way.

ARGUMENTS:
  <capture>          The recording to analyse (.pcap or .pcapng), or the word
                     demo to write a sample recording with a known answer into
                     this folder and analyse it.

OPTIONS:
  --min-frames <N>   Fewest frames a conversation needs before its rhythm is
                     judged. A whole number from 10 to 1000000. Default: 30.
  --flow <TEXT>      Look only at conversations whose description contains TEXT
                     (not case sensitive), for example profinet, modbus or an
                     address such as 192.168.1.4.
  --json             Print the results as JSON on standard output and nothing
                     else. The same recording always gives the same bytes.
  --export <PATH>    Also write the table of rhythmic conversations as a CSV file
                     that a spreadsheet opens. The file must not exist yet.
  --out <PATH>       Where to write the HTML report. The file must not exist yet.
                     Default: next to the recording, as <name>.cyclejitter.html
                     (a number is added when that name is taken).
  --no-open          Do not open the report in the browser.
  -h, --help         Show this text.
  -V, --version      Show the version and the authors.

EXAMPLES:
  cyclejitter line3.pcapng                      analyse a recording, open the report
  cyclejitter line3.pcapng --flow profinet      only the PROFINET conversations
  cyclejitter line3.pcapng --json > result.json results as data, nothing else on screen
  cyclejitter line3.pcapng --export table.csv   also write a spreadsheet of the conversations
  cyclejitter demo                              write a sample recording and analyse it

Existing files are never overwritten: not the recording, not the report.

EXIT CODES:
  0  ran, nothing wrong found
  1  ran, at least one conversation is unsteady or loses messages
  2  could not run (unreadable or unsuitable file, wrong usage)";

#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    Demo,
    File(PathBuf),
    /// Nothing was named: ask.
    Ask,
}

#[derive(Debug)]
pub struct Options {
    pub target: Target,
    pub settings: Settings,
    pub json: bool,
    pub out: Option<PathBuf>,
    pub export: Option<PathBuf>,
    pub no_open: bool,
}

#[derive(Debug)]
pub enum Parsed {
    Help,
    Version,
    Run(Options),
}

fn usage_error(message: String) -> String {
    format!("{message} Try: cyclejitter --help")
}

/// Reads the value of an option written as `--name value` or `--name=value`.
fn value_of<'a>(
    name: &str,
    inline: Option<&'a str>,
    rest: &mut impl Iterator<Item = &'a String>,
    what: &str,
) -> Result<&'a str, String> {
    match inline.or_else(|| rest.next().map(String::as_str)) {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(usage_error(format!(
            "{name} needs {what}, but nothing was given."
        ))),
    }
}

pub fn parse(args: &[String]) -> Result<Parsed, String> {
    let mut options = Options {
        target: Target::Ask,
        settings: Settings::default(),
        json: false,
        out: None,
        export: None,
        no_open: false,
    };
    let mut rest = args.iter();
    let mut only_files = false;
    while let Some(arg) = rest.next() {
        if only_files || !arg.starts_with('-') || arg == "-" {
            if options.target != Target::Ask {
                return Err(usage_error(format!(
                    "Expected one recording to analyse, but also found \"{arg}\"."
                )));
            }
            options.target = if arg == "demo" {
                Target::Demo
            } else {
                Target::File(PathBuf::from(arg))
            };
            continue;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (arg.as_str(), None),
        };
        match name {
            "--" => only_files = true,
            "-h" | "--help" => return Ok(Parsed::Help),
            "-V" | "--version" => return Ok(Parsed::Version),
            "--json" => options.json = true,
            "--no-open" => options.no_open = true,
            "--min-frames" => {
                let text = value_of(name, inline, &mut rest, "a number of frames")?;
                options.settings.min_frames = text
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (analyze::MIN_FRAMES_FLOOR..=analyze::MIN_FRAMES_CEILING).contains(n))
                    .ok_or_else(|| {
                        usage_error(format!(
                            "--min-frames expects a whole number from {} to {}, but got \"{text}\".",
                            analyze::MIN_FRAMES_FLOOR,
                            analyze::MIN_FRAMES_CEILING
                        ))
                    })?;
            }
            "--flow" => {
                let text = value_of(name, inline, &mut rest, "some text to look for")?;
                options.settings.flow_filter = Some(text.to_string());
            }
            "--out" => {
                options.out = Some(PathBuf::from(value_of(name, inline, &mut rest, "a file path")?));
            }
            "--export" => {
                options.export = Some(PathBuf::from(value_of(name, inline, &mut rest, "a file path")?));
            }
            _ => {
                return Err(usage_error(format!(
                    "Unknown option \"{arg}\". Expected one of --min-frames, --flow, --json, --export, --out, --no-open, --help, --version."
                )))
            }
        }
    }
    Ok(Parsed::Run(options))
}

pub fn run() -> i32 {
    let args: Vec<OsString> = std::env::args_os().collect();
    let text: Vec<String> = args
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let code = match parse(&text) {
        Err(message) => fail(&message),
        Ok(Parsed::Help) => say(&format!("{HELP}\n")),
        Ok(Parsed::Version) => say(&format!("cyclejitter {VERSION}\n{}\n", plantbench::CREDIT)),
        Ok(Parsed::Run(mut options)) => {
            if options.target == Target::Ask {
                let intro = launch::about("cyclejitter", VERSION, SUMMARY);
                match launch::resolve_input(&args, &intro) {
                    LaunchMode::Demo => options.target = Target::Demo,
                    LaunchMode::Path(path) | LaunchMode::Guided(Some(path)) => {
                        options.target = Target::File(path);
                    }
                    LaunchMode::Guided(None) => return 0,
                    LaunchMode::Error(reason) => {
                        return fail(&format!("Could not read your answer: {reason}"));
                    }
                }
            }
            match execute(&options) {
                Ok(code) => code,
                Err(message) => fail(&message),
            }
        }
    };
    if !text.iter().any(|a| a == "--json") {
        launch::pause_if_own_console();
    }
    code
}

fn say(text: &str) -> i32 {
    let _ = io::stdout().lock().write_all(text.as_bytes());
    0
}

fn fail(message: &str) -> i32 {
    eprintln!("cyclejitter: {message}");
    2
}

fn execute(options: &Options) -> Result<i32, String> {
    let path = match &options.target {
        Target::Demo => prepare_demo(Path::new(DEMO_FILE))?,
        Target::File(path) => path.clone(),
        Target::Ask => return Err("Expected a recording to analyse, but none was given.".into()),
    };
    let bytes = fs::read(&path).map_err(|err| {
        format!(
            "{}: expected a readable capture file, but got: {err}.",
            path.display()
        )
    })?;
    let name = path
        .file_name()
        .map_or_else(|| "capture".into(), |n| n.to_string_lossy().into_owned());
    let analysis = analyze::analyze(&bytes, &name, &options.settings)
        .map_err(|message| format!("{}: {message}", path.display()))?;
    let code = i32::from(analysis.found_something());

    let mut written = Vec::new();
    if let Some(export) = &options.export {
        write_new(export, output::csv(&analysis).as_bytes())?;
        written.push(("Table", export.clone()));
    }
    if options.json {
        if let Some(out) = &options.out {
            write_new(out, render_html(&analysis).as_bytes())?;
        }
        say(&output::json(&analysis).render());
        return Ok(code);
    }
    say(&summary::terminal(&analysis));
    let report_path = match &options.out {
        Some(out) => out.clone(),
        None => free_name(&path),
    };
    write_new(&report_path, render_html(&analysis).as_bytes())?;
    written.push(("Report", report_path.clone()));
    for (label, file) in &written {
        println!("{label}: {}", file.display());
    }
    if launch::should_open_browser(options.no_open) {
        if let Err(err) = launch::open_in_browser(&report_path) {
            eprintln!(
                "The report was written but could not be opened ({err}); open the file above yourself."
            );
        }
    }
    Ok(code)
}

fn render_html(analysis: &Analysis) -> String {
    render::report(analysis).render()
}

/// Writes the sample recording, or reuses an earlier copy of the same sample.
fn prepare_demo(path: &Path) -> Result<PathBuf, String> {
    match demo::write_demo(path) {
        Ok(_) => eprintln!("Wrote {}", path.display()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let same = fs::read(path).is_ok_and(|bytes| bytes == demo::demo_bytes());
            if !same {
                return Err(format!(
                    "{} exists and is not the sample recording. Expected a free name: move that file away or run from another folder.",
                    path.display()
                ));
            }
            eprintln!(
                "Using the sample recording that is already in {}",
                path.display()
            );
        }
        Err(err) => return Err(format!("Could not write the sample recording: {err}")),
    }
    Ok(path.to_path_buf())
}

/// `<name>.cyclejitter.html` beside the recording; `-2`, `-3`... when taken.
fn free_name(input: &Path) -> PathBuf {
    let stem = input
        .file_stem()
        .map_or_else(|| "report".into(), |s| s.to_string_lossy().into_owned());
    let candidate = |n: usize| {
        let suffix = if n == 1 {
            String::new()
        } else {
            format!("-{n}")
        };
        input.with_file_name(format!("{stem}.cyclejitter{suffix}.html"))
    };
    (1..)
        .map(candidate)
        .find(|p| !p.exists())
        .unwrap_or_else(|| candidate(1))
}

/// Creates a file that must not exist yet; removes it again when the write fails.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                format!(
                    "{} already exists and is never overwritten. Expected a new name: choose another with --out or --export, or move the old file.",
                    path.display()
                )
            } else {
                format!("Could not create {}: {err}", path.display())
            }
        })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|err| {
            let _ = fs::remove_file(path);
            format!("Could not write {}: {err}", path.display())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn options(list: &[&str]) -> Options {
        match parse(&args(list)) {
            Ok(Parsed::Run(options)) => options,
            other => panic!("expected options, got {other:?}"),
        }
    }

    #[test]
    fn reads_values_in_both_forms() {
        let o = options(&["cap.pcap", "--min-frames=50", "--flow", "Modbus", "--json"]);
        assert_eq!(o.target, Target::File("cap.pcap".into()));
        assert_eq!(o.settings.min_frames, 50);
        assert_eq!(o.settings.flow_filter.as_deref(), Some("Modbus"));
        assert!(o.json && !o.no_open);
        assert_eq!(options(&["demo"]).target, Target::Demo);
        assert_eq!(options(&[]).target, Target::Ask);
        assert_eq!(
            options(&["--", "--odd.pcap"]).target,
            Target::File("--odd.pcap".into())
        );
    }

    #[test]
    fn bad_usage_says_what_was_expected() {
        for (list, needle) in [
            (&["--bogus"][..], "Unknown option \"--bogus\""),
            (&["a", "b"][..], "one recording"),
            (&["--min-frames", "3"][..], "from 10 to 1000000"),
            (&["--min-frames", "many"][..], "\"many\""),
            (&["--flow"][..], "--flow needs"),
            (&["--out"][..], "--out needs"),
            (&["--export="][..], "--export needs"),
        ] {
            let err = parse(&args(list)).unwrap_err();
            assert!(err.contains(needle), "{list:?}: {err}");
            assert!(err.ends_with("Try: cyclejitter --help"));
        }
        assert!(matches!(parse(&args(&["-h"])), Ok(Parsed::Help)));
        assert!(matches!(
            parse(&args(&["a.pcap", "--version"])),
            Ok(Parsed::Version)
        ));
    }
}
