# How cyclejitter works

Each step is first said in plain words, then as the exact rule with its constants, then with its limits. The constants live in `src/analyze.rs` (the application) and `ml/cyclejitter_ml.cpp` (the learning code); the default values are in `cjml_default_params`.

## 1. Reading a capture

A network capture records packets and, usually, the time at which each was seen. Cycle jitter is the variation in time between packets in a repeating conversation. Late or missing packets can be evidence of a communication problem, but a capture alone cannot prove its cause.

Capture timestamps reflect the capture point. A network TAP or mirror port can capture traffic, while timestamps recorded on a busy computer can include jitter introduced by that computer.

The reader supports classic pcap files in both byte orders, with microsecond or nanosecond timestamps, and pcapng sections with interface descriptions, enhanced packets, and simple packets. Unknown pcapng blocks are skipped. Obsolete Packet Blocks are rejected rather than silently omitted. A simple packet has no timestamp; it is counted separately, listed in the report as "no timestamp", and cannot contribute to timing analysis. A section with more than 256 interfaces is rejected. Timestamps use double-precision seconds, so sub-microsecond differences can be rounded at modern epoch dates. Capture-side packet drops can resemble network losses and are not separately measured here.

The reader also passes on whether frames still end with their 4-byte frame check sequence (FCS). A classic pcap says so in the link-type word (bit `0x04000000`, length `(word >> 28) * 2` bytes). A pcapng interface says so in its `if_fcslen` option (code 13, in bits). The pcapng options `if_tsresol` (code 9) and `if_tsoffset` (code 14) set the timestamp unit and offset. An empty file, a file that is not a capture, and a file cut in the middle of a record are refused with exit code 2.

## 2. Sorting frames into conversations

In plain words: every frame is filed under the sender, the receiver and what kind of message it is, so that all frames of one repeating exchange end up together.

Rule: the identity of a conversation is the sender, the receiver and a protocol part.

- PROFINET RT: source and destination MAC address and the frame ID.
- EtherNet/IP implicit I/O (UDP port 2222): source and destination address and port, and the connection ID.
- Modbus/TCP (port 502): source and destination address, the unit ID, the function code and the start address.
- EtherCAT and GOOSE: the sender's MAC address (the receiver is not part of the key).
- Plain UDP: source and destination address and port.
- Any other layer-2 frame: source and destination MAC address and the EtherType after any VLAN tags.

A frame with the same timestamp as the previous frame of its conversation is dropped from the timing and counted. A frame stored out of time order is sorted back and counted. IPv6 and fragmented IPv4 are counted as "seen, not analysed". A conversation with fewer than `--min-frames` frames (default 30, allowed 10 to 1,000,000) is too short to judge and is counted with its frames.

Limits: the device is the sender, which is the source MAC address for layer-2 frames and the source IP address otherwise. Two devices behind one address look like one device.

## 3. Finding the period and deciding "rhythmic"

In plain words: the waits between neighbouring frames of a rhythmic conversation cluster around one value, the period. If most waits fit the pattern, the conversation is rhythmic.

Rule: the gaps are the differences between the times of consecutive frames. The period is found by one-dimensional k-means on the gaps, with the number of groups chosen by the silhouette score. A conversation is rhythmic ("cyclic") when at least 80 % of its gaps (`cyclic_share` 0.80) lie within 25 % (`near_tol` 0.25) of 1, 2, 3 or 4 (`max_multiple` 4) times the period. Conversations that are not rhythmic are counted but not reported. The period needs at least `min_frames - 1` gaps (`min_gaps`).

Limits: traffic triggered by events rather than a clock can fail the 80 % rule or pass it by chance.

## 4. Steadiness

In plain words: how far off its time does a message arrive?

Rule: for every gap the deviation is the absolute difference from the period. The report gives the median, the 99th percentile (shown as "1 in 100 off by"), the maximum, and the shares of gaps more than 25 % and 50 % of the period off. A conversation without lost messages is unsteady when the 99th-percentile deviation is above 10 % of the period (`unsteady_p99_frac` 0.10) or more than 2 % of its gaps are more than 25 % of the period off (`unsteady_share_frac` 0.02). Otherwise it is steady.

## 5. Lost messages

In plain words: a missing message leaves a hole, which can be counted either from the message's own cycle number or from the wait.

Rule, by counter. A PROFINET RT frame carries a 16-bit cycle counter in units of 31.25 microseconds, which wraps every 2.048 s. The counter is only read when the FCS length and the full original frame length are known, because it sits just before the FCS. It is trusted for a conversation when at least 80 % of its steps equal exactly one cycle, where one cycle is `round(period / 31.25 µs)` ticks. A step of more than one cycle is a loss of `step / ticks - 1` messages. A step that is wrap-ambiguous or does not fit a whole number of cycles falls back to the gap rule. The EtherNet/IP 32-bit sequence number is read the same way with one tick per cycle.

Rule, by gap. A gap that is `m` times the period (within 25 %), with `m` from 2 to 4, counts as `m - 1` lost messages.

A message that arrives late although the counter shows no jump is counted as late, not lost. When the capture does not say whether the FCS is there, the PROFINET counter is not guessed: losses come from the gap rule and the report says so.

Limits: a gap in the recording itself (the capture tool dropped packets) looks like loss.

## 6. Episodes

In plain words: a stretch of time in which a conversation was clearly worse than its own normal.

Rule: for each conversation that is unsteady or loses messages, a window of `window_cycles` = 50 cycles (at least 5, at most `gaps / 8` for short conversations) slides over the gaps. The window's value is the median deviation from the nearest multiple of the period. A window is flagged when its value is above the median of all windows plus 6 (`episode_mads`) times their median absolute deviation (MAD), or when it holds a lost message. Overlapping flagged windows merge into one episode. An episode is kept when its messages are typically at least 5 % of the period off, or when a message was lost in it. A conversation with more than 2^20 gaps gets no episodes, and the report says so.

## 7. What went wrong at the same time

In plain words: when several devices have trouble in the same moments, what they share is the likelier cause.

Rule: episodes of all conversations whose time spans overlap form one cluster. A cluster with two or more conversations from different devices is shown as shared and points at the network (switch, uplink, load). An episode alone points at its device or its cable and switch port. These are likelihoods from timing, not proof.

## 8. The verdict, the order and the exit code

Conversations are ordered worst first: losing messages, then unsteady, then steady; among equals more lost messages first, then the larger 99th-percentile deviation. The verdict counts the conversations with problems. The exit code is 0 when none has a problem, 1 when at least one does, 2 when the program could not run.

## Output

`--json` writes a document with fixed decimals and fixed key order, so the same recording gives the same bytes. The HTML report adds only the time it was generated, which is not part of `--json`.

## References

- PCAP Capture File Format, IETF draft, https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/
- PCAP Next Generation Capture File Format, IETF draft, https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/
