# cyclejitter

cyclejitter reads a recording of a machine's network traffic and shows whether its devices are talking to each other on time.

In technical terms: cycle time, jitter and lost frames of PROFINET RT, EtherNet/IP and Modbus/TCP connections, from a Wireshark capture (pcap or pcapng).

## The problem, explained simply

Musicians in an orchestra stay together because everyone follows the same beat. The devices of a machine do the same: the controller and its sensors, valves and drives exchange a message every few thousandths of a second, always in the same rhythm. When a network switch is overloaded or a cable is starting to fail, some messages arrive late or not at all. The machine stops with a "communication fault", and by the time someone opens the cabinet everything works again. The usual way to investigate is to record the traffic and read through millions of messages by hand. cyclejitter reads the recording, finds every rhythmic conversation in it without being told what to look for, and reports for each one how steady the rhythm is, how many messages were lost, and at what moments.

## What you get

![The report cyclejitter writes for its sample recording](docs/report.png)

- The coloured bar at the top is the verdict, in one sentence.
- Each finding is one conversation with trouble. It says in plain words what happened and what to check first.
- The chart under it shows the time between messages across the whole recording. The grey band is normal, shaded stretches are the episodes, red lines are lost messages.
- Further down: a table of every rhythmic conversation, what went wrong at the same time, and what was seen but not judged.

## Try it in one minute

| System | How |
| --- | --- |
| Windows | Download the `.exe` from the [Releases page](https://github.com/yunusemrejr/cyclejitter/releases/latest) and double-click it. |
| macOS and Linux | `curl -fsSL https://raw.githubusercontent.com/yunusemrejr/cyclejitter/main/install.sh \| sh` |
| Windows, from a terminal | `irm https://raw.githubusercontent.com/yunusemrejr/cyclejitter/main/install.ps1 \| iex` |

The files are not code-signed. Windows SmartScreen shows "More info" and then "Run anyway". On macOS, a file downloaded through a browser may need `xattr -d com.apple.quarantine cyclejitter` before it will start.

Then run:

```
cyclejitter demo
```

The demo writes a one-minute recording of a small machine into the current folder (51,269 packets, always the same bytes) and analyses it. The recording holds four rhythmic conversations: two PROFINET devices (2 ms and 4 ms), an EtherNet/IP connection (10 ms) and a Modbus/TCP poll (1 s), among 201 conversations too short to judge. Planted in it: the 4 ms PROFINET device loses 3 messages, the Modbus poll misses 2, the EtherNet/IP connection runs unsteadily, and around 20 s two devices go wrong together. cyclejitter finds exactly that:

```
3 of 4 rhythmic conversations have problems: 2 lose messages (5 lost in all) and 1 runs unsteadily.

Verdict          Period  1 in 100 off by  Lost  Conversation
losing messages  4 ms    625 µs           3     PROFINET RT frame ID 0x0031, 02:00:00:00:00:02 to 02:00:00:00:00:10
losing messages  1 s     968 ms           2     Modbus/TCP poll unit 1, function 3, start address 256, 192.168.1.4 to 192.168.1.20:502
unsteady         10 ms   1.22 ms          0     EtherNet/IP I/O connection 0x11223344, 192.168.1.3:2222 to 192.168.1.10:2222
steady           2 ms    3.96 µs          0     PROFINET RT frame ID 0x0030, 02:00:00:00:00:01 to 02:00:00:00:00:10

Went wrong at the same time:
  19.7 s to 22.3 s: 2 conversations of 2 devices (02:00:00:00:00:02, 192.168.1.3), more likely a shared network path (switch, uplink, load) than one device

Not judged:
  201 conversations with fewer than 30 frames (214 frames in all) were too short to judge.
Report: cyclejitter-demo.cyclejitter.html
```

## Use it on your own data

You need a recording in `.pcap` or `.pcapng` format. Plug a laptop into a mirror port of the switch (a port that gets a copy of the traffic of other ports) or into a network tap (a small device in the cable that passes traffic on and gives a copy to a recorder), and record with Wireshark or `tcpdump`. A recording of a few minutes around the problem is enough.

```
cyclejitter line3.pcapng
```

You can also drag the file onto the program, or start it without arguments and drag the file into the window. The report opens in the browser and is written next to the recording; existing files are never overwritten.

| Option | What it does |
| --- | --- |
| `--min-frames <N>` | Fewest frames a conversation needs before its rhythm is judged (10 to 1000000, default 30). |
| `--flow <TEXT>` | Look only at conversations whose description contains TEXT, for example `profinet`, `modbus` or an address. |
| `--json` | Print the results as JSON and nothing else. The same recording gives the same bytes. |
| `--export <PATH>` | Also write the table of conversations as a CSV file. |
| `--out <PATH>` | Where to write the HTML report. |
| `--no-open` | Do not open the report. |

The exit code is 0 when nothing was found, 1 when at least one conversation is unsteady or loses messages, and 2 when the program could not run.

## How to read the result

- **Verdict word.** Steady means the rhythm holds. Unsteady means messages often arrive noticeably off their time. Losing messages means at least one message is missing.
- **Period.** The normal time between two messages, learned from the recording itself.
- **1 in 100 off by.** How far off its time the worse one of every hundred messages is. Compare it with the period.
- **Went wrong at the same time.** Several devices in trouble in the same moments point at what they share: the switch, an uplink or an overloaded controller. One device alone points at that device, its cable or its switch port.
- **Not judged.** Conversations too short to judge, traffic the tool does not read, and frames without a usable timestamp.

Start with the first finding, look at the moments it names in your own logs, and check what the finding says to check first.

## How it works

cyclejitter sorts every frame into a conversation: the same sender, receiver and protocol identity (a PROFINET frame ID, an EtherNet/IP connection, a Modbus unit and function). For each conversation with enough frames it measures the waits between neighbouring frames and groups them to find the normal period. A conversation is rhythmic when almost every wait is one to four periods long. The spread of the waits gives the steadiness. Missing messages are counted from the protocol's own cycle counter when the capture allows it, and otherwise from waits of two or more periods. A sliding window over the cycles finds the stretches where timing was clearly worse than usual for that conversation, and stretches in different conversations that overlap in time are grouped. The exact rules and constants are in [docs/how-it-works.md](docs/how-it-works.md).

## What it cannot do

- **A capture taken on the PC itself** carries that PC's own timing error. A busy PC can delay its own timestamps, so a steady device can look late. Record on a mirror port or a tap.
- **A conversation that is cyclic but not exactly periodic**, such as traffic triggered by events, can be called unsteady or left out as not rhythmic although nothing is wrong.
- **A gap in the recording** (the capture tool dropped packets, the laptop was busy) looks like lost messages. cyclejitter cannot tell the two apart.
- **A PROFINET counter** can only be read when the capture says whether frames end with a 4-byte frame check sequence. When it does not say, losses are counted from the wait, and the report says so.
- **IPv6 and fragmented IPv4 traffic** is counted as seen but is not analysed. PROFINET RT, EtherNet/IP implicit I/O and Modbus/TCP get exact identities and plain-words descriptions; EtherCAT, GOOSE, plain UDP and other layer-2 traffic are grouped by sender, receiver and type and judged by their rhythm alone.
- **Two devices behind one address** (a router, a gateway) look like one device.
- **The cause is a likelihood.** Timing alone cannot prove that a switch, not a device, is at fault.

## Can I trust it?

It runs offline, sends nothing anywhere, never writes to plant equipment, and never overwrites a file. The same recording always gives the same results and the same `--json` bytes. Release files carry SHA-256 checksums and build provenance. The code is small enough to read: a Rust application, a C kernel in `core/` and C++ learning code in `ml/`.

Tested: a recording with a planted answer (the demo) whose losses, periods and shared episode must come back exactly; bad files (empty, not a capture, cut in the middle) that must be refused with a message; a clean recording that must give exit code 0; a synthetic PROFINET recording whose counter verdict is checked end to end; and memory-safety checks (sanitizers) of the C and C++ code.

Not tested: recordings from real plants, other capture tools than the formats named above, and recordings over a few million packets. If you get a wrong result, please open an issue.

## Other tools that are close

- **Wireshark** has I/O graphs and protocol analysis for every packet. It shows a rate over time, but you choose the conversation and read the graph yourself.
- **Vendor diagnostic tools** (for example those for PROFINET and EtherNet/IP) know their own devices well and read their counters live, but they cover one protocol and one vendor's view, and a recording from a past incident is not what they are for.

## Build from source

```
git clone https://github.com/yunusemrejr/cyclejitter
cd cyclejitter
cargo build --release
```

You need Rust 1.82 or newer and a C and a C++ compiler.

## The family

- [tripsleuth](https://github.com/yunusemrejr/tripsleuth): after a shutdown, shows which measurements went wrong first.
- [stepdrift](https://github.com/yunusemrejr/stepdrift): finds the step of a machine cycle that is getting slower.
- [swingtune](https://github.com/yunusemrejr/swingtune): recommends how much detail a data archive can leave out for each signal.
- [fit2st](https://github.com/yunusemrejr/fit2st): learns a formula from past data and writes it as controller code.
- [stopsift](https://github.com/yunusemrejr/stopsift): counts running time, cycles and short stops from one signal.
- [taggrammar](https://github.com/yunusemrejr/taggrammar): finds misspelt signal names and matches old names to new ones.
- [trialscout](https://github.com/yunusemrejr/trialscout): suggests the next machine settings to try.
- [tagtwins](https://github.com/yunusemrejr/tagtwins): finds differently named signals that show the same sensor.
- [clockmend](https://github.com/yunusemrejr/clockmend): puts two recordings with disagreeing clocks on one clock.

All ten share one small library, [plantbench](https://github.com/yunusemrejr/plantbench): the file reader, the numerics and the report pages.

## Licence and credits

MIT: do what you want with it. Made by Yunus Emre Vurgun & Fable 5.2.
