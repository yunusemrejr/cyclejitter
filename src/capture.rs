use std::fmt;

pub struct Packet<'a> {
    /// Nanoseconds since the Unix epoch; `None` for a pcapng Simple Packet
    /// Block, which carries no timestamp.
    pub time_ns: Option<u64>,
    pub original_len: u32,
    pub link_type: u32,
    /// Length in bytes of the frame check sequence kept at the end of the
    /// frame, when the capture says so (pcapng `if_fcslen`, or the classic
    /// header's FCS flag). `None` means the capture does not say.
    pub fcs_bytes: Option<u8>,
    pub data: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub struct CaptureInfo {
    pub format: &'static str,
    pub packets: u64,
    pub truncated_packets: u64,
    /// Packets that have no timestamp and cannot be placed in time.
    pub untimed_packets: u64,
    pub skipped_blocks: u64,
    pub ended_early: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CaptureError {
    Empty,
    NotACapture,
    Unsupported(String),
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "The capture is empty."),
            Self::NotACapture => write!(f, "The input is not a recognized capture."),
            Self::Unsupported(reason) => write!(f, "Unsupported capture: {reason}."),
        }
    }
}
impl std::error::Error for CaptureError {}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}
impl Endian {
    fn u16(self, b: &[u8], pos: usize) -> Option<u16> {
        let a: [u8; 2] = b.get(pos..pos.checked_add(2)?)?.try_into().ok()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(a),
            Self::Big => u16::from_be_bytes(a),
        })
    }
    fn u32(self, b: &[u8], pos: usize) -> Option<u32> {
        let a: [u8; 4] = b.get(pos..pos.checked_add(4)?)?.try_into().ok()?;
        Some(match self {
            Self::Little => u32::from_le_bytes(a),
            Self::Big => u32::from_be_bytes(a),
        })
    }
}

const MAX_CAPTURED: u32 = 262_144;

fn info(format: &'static str) -> CaptureInfo {
    CaptureInfo {
        format,
        packets: 0,
        truncated_packets: 0,
        untimed_packets: 0,
        skipped_blocks: 0,
        ended_early: false,
    }
}

fn deliver<'a>(
    out: &mut CaptureInfo,
    callback: &mut dyn FnMut(Packet<'a>),
    time_ns: Option<u64>,
    original_len: u32,
    link_type: u32,
    fcs_bytes: Option<u8>,
    data: &'a [u8],
) {
    out.packets += 1;
    if (data.len() as u64) < u64::from(original_len) {
        out.truncated_packets += 1;
    }
    if time_ns.is_none() {
        out.untimed_packets += 1;
    }
    callback(Packet {
        time_ns,
        original_len,
        link_type,
        fcs_bytes,
        data,
    });
}

pub fn read_capture(
    bytes: &[u8],
    on_packet: &mut dyn FnMut(Packet<'_>),
) -> Result<CaptureInfo, CaptureError> {
    if bytes.is_empty() {
        return Err(CaptureError::Empty);
    }
    match bytes.get(..4) {
        Some([0xd4, 0xc3, 0xb2, 0xa1]) => pcap(bytes, on_packet, Endian::Little, false),
        Some([0xa1, 0xb2, 0xc3, 0xd4]) => pcap(bytes, on_packet, Endian::Big, false),
        Some([0x4d, 0x3c, 0xb2, 0xa1]) => pcap(bytes, on_packet, Endian::Little, true),
        Some([0xa1, 0xb2, 0x3c, 0x4d]) => pcap(bytes, on_packet, Endian::Big, true),
        Some([0x0a, 0x0d, 0x0d, 0x0a]) => pcapng(bytes, on_packet),
        _ => Err(CaptureError::NotACapture),
    }
}

fn pcap<'a>(
    bytes: &'a [u8],
    callback: &mut dyn FnMut(Packet<'a>),
    e: Endian,
    nano: bool,
) -> Result<CaptureInfo, CaptureError> {
    let mut out = info("pcap");
    let Some(link_word) = e.u32(bytes, 20) else {
        out.ended_early = true;
        return Ok(out);
    };
    // The top four bits of the link word hold the FCS length in 16-bit words
    // when bit 26 (the F flag) is set; the link type is the low 16 bits.
    let link = link_word & 0xffff;
    let fcs = (link_word & 0x0400_0000 != 0).then(|| ((link_word >> 28) * 2) as u8);
    let mut pos = 24usize;
    while pos < bytes.len() {
        let Some(header_end) = pos.checked_add(16) else {
            out.ended_early = true;
            break;
        };
        let Some(h) = bytes.get(pos..header_end) else {
            out.ended_early = true;
            break;
        };
        let (Some(sec), Some(frac), Some(cap), Some(orig)) =
            (e.u32(h, 0), e.u32(h, 4), e.u32(h, 8), e.u32(h, 12))
        else {
            out.ended_early = true;
            break;
        };
        if cap > MAX_CAPTURED {
            out.ended_early = true;
            break;
        }
        let Some(end) = header_end.checked_add(cap as usize) else {
            out.ended_early = true;
            break;
        };
        let Some(data) = bytes.get(header_end..end) else {
            out.ended_early = true;
            break;
        };
        let time = u64::from(sec) * 1_000_000_000 + u64::from(frac) * if nano { 1 } else { 1_000 };
        deliver(&mut out, callback, Some(time), orig, link, fcs, data);
        pos = end;
    }
    Ok(out)
}

struct Interface {
    link: u32,
    snaplen: u32,
    resolution: u8,
    /// Seconds added to every timestamp of the interface (`if_tsoffset`).
    offset_seconds: i64,
    fcs_bytes: Option<u8>,
}

fn timestamp(raw: u64, resolution: u8, offset_seconds: i64) -> Result<u64, CaptureError> {
    let base: u128 = if resolution & 0x80 != 0 { 2 } else { 10 };
    let exponent = u32::from(resolution & 0x7f);
    let numerator = u128::from(raw) * 1_000_000_000;
    let value = match base.checked_pow(exponent) {
        Some(denominator) => numerator / denominator,
        None => 0,
    };
    let out_of_range = || CaptureError::Unsupported("timestamp exceeds nanosecond range".into());
    let value = i128::try_from(value).map_err(|_| out_of_range())?
        + i128::from(offset_seconds) * 1_000_000_000;
    u64::try_from(value).map_err(|_| out_of_range())
}

fn pcapng<'a>(
    bytes: &'a [u8],
    callback: &mut dyn FnMut(Packet<'a>),
) -> Result<CaptureInfo, CaptureError> {
    let mut out = info("pcapng");
    let mut pos = 0usize;
    let mut endian = None;
    let mut interfaces: Vec<Interface> = Vec::new();
    while pos < bytes.len() {
        let Some(rest) = bytes.get(pos..) else {
            out.ended_early = true;
            break;
        };
        if rest.len() < 12 {
            out.ended_early = true;
            break;
        }
        let section = rest.get(..4) == Some(&[0x0a, 0x0d, 0x0d, 0x0a]);
        if section {
            endian = match rest.get(8..12) {
                Some([0x4d, 0x3c, 0x2b, 0x1a]) => Some(Endian::Little),
                Some([0x1a, 0x2b, 0x3c, 0x4d]) => Some(Endian::Big),
                _ => {
                    return Err(CaptureError::Unsupported(
                        "invalid section byte order".into(),
                    ))
                }
            };
            interfaces.clear();
        }
        let Some(e) = endian else {
            return Err(CaptureError::NotACapture);
        };
        let (Some(kind), Some(length)) = (e.u32(rest, 0), e.u32(rest, 4)) else {
            out.ended_early = true;
            break;
        };
        if length < 12 || length % 4 != 0 {
            out.ended_early = true;
            break;
        }
        let Some(block) = rest.get(..length as usize) else {
            out.ended_early = true;
            break;
        };
        let body_end = block.len() - 4;
        if e.u32(block, body_end) != Some(length) {
            out.ended_early = true;
            break;
        }
        if section {
            if block.len() < 28 {
                out.ended_early = true;
                break;
            }
        } else if kind == 1 {
            if body_end < 16 {
                out.ended_early = true;
                break;
            }
            let (Some(link), Some(snaplen)) = (e.u16(block, 8), e.u32(block, 12)) else {
                out.ended_early = true;
                break;
            };
            let mut resolution = 6;
            let mut offset_seconds = 0i64;
            let mut fcs_bytes = None;
            let mut option = 16usize;
            let mut valid = true;
            while option < body_end {
                let (Some(code), Some(size)) = (e.u16(block, option), e.u16(block, option + 2))
                else {
                    valid = false;
                    break;
                };
                let Some(start) = option.checked_add(4) else {
                    valid = false;
                    break;
                };
                let Some(end) = start.checked_add(usize::from(size)) else {
                    valid = false;
                    break;
                };
                let Some(padded_end) = end.checked_add(3).map(|n| n & !3) else {
                    valid = false;
                    break;
                };
                if padded_end > body_end {
                    valid = false;
                    break;
                }
                if code == 0 {
                    if size != 0 {
                        valid = false;
                    }
                    break;
                }
                if code == 9 {
                    if size != 1 {
                        valid = false;
                        break;
                    }
                    let Some(value) = block.get(start) else {
                        valid = false;
                        break;
                    };
                    resolution = *value;
                }
                if code == 13 && size == 1 {
                    // if_fcslen is a length in bits.
                    fcs_bytes = block
                        .get(start)
                        .filter(|bits| **bits % 8 == 0)
                        .map(|bits| *bits / 8);
                }
                if code == 14 && size == 8 {
                    if let (Some(first), Some(second)) =
                        (e.u32(block, start), e.u32(block, start + 4))
                    {
                        let raw = match e {
                            Endian::Little => (u64::from(second) << 32) | u64::from(first),
                            Endian::Big => (u64::from(first) << 32) | u64::from(second),
                        };
                        offset_seconds = raw as i64;
                    }
                }
                option = padded_end;
            }
            if !valid {
                out.ended_early = true;
                break;
            }
            interfaces.push(Interface {
                link: u32::from(link),
                snaplen,
                resolution,
                offset_seconds,
                fcs_bytes,
            });
        } else if kind == 6 {
            if body_end < 28 {
                out.ended_early = true;
                break;
            }
            let (Some(id), Some(hi), Some(lo), Some(cap), Some(orig)) = (
                e.u32(block, 8),
                e.u32(block, 12),
                e.u32(block, 16),
                e.u32(block, 20),
                e.u32(block, 24),
            ) else {
                out.ended_early = true;
                break;
            };
            if cap > MAX_CAPTURED {
                out.ended_early = true;
                break;
            }
            let Some(end) = 28usize.checked_add(cap as usize) else {
                out.ended_early = true;
                break;
            };
            let Some(padded) = end.checked_add(3).map(|n| n & !3) else {
                out.ended_early = true;
                break;
            };
            if padded > body_end {
                out.ended_early = true;
                break;
            }
            let Some(iface) = interfaces.get(id as usize) else {
                return Err(CaptureError::Unsupported(
                    "packet refers to an unknown interface".into(),
                ));
            };
            let Some(data) = block.get(28..end) else {
                out.ended_early = true;
                break;
            };
            let time = timestamp(
                (u64::from(hi) << 32) | u64::from(lo),
                iface.resolution,
                iface.offset_seconds,
            )?;
            deliver(
                &mut out,
                callback,
                Some(time),
                orig,
                iface.link,
                iface.fcs_bytes,
                data,
            );
        } else if kind == 3 {
            if body_end < 12 {
                out.ended_early = true;
                break;
            }
            let Some(orig) = e.u32(block, 8) else {
                out.ended_early = true;
                break;
            };
            let Some(iface) = interfaces.first() else {
                return Err(CaptureError::Unsupported(
                    "packet refers to an unknown interface".into(),
                ));
            };
            let cap = if iface.snaplen == 0 {
                orig
            } else {
                orig.min(iface.snaplen)
            };
            if cap > MAX_CAPTURED {
                out.ended_early = true;
                break;
            }
            let Some(end) = 12usize.checked_add(cap as usize) else {
                out.ended_early = true;
                break;
            };
            let Some(padded) = end.checked_add(3).map(|n| n & !3) else {
                out.ended_early = true;
                break;
            };
            if padded != body_end {
                out.ended_early = true;
                break;
            }
            let Some(data) = block.get(12..end) else {
                out.ended_early = true;
                break;
            };
            deliver(
                &mut out,
                callback,
                None,
                orig,
                iface.link,
                iface.fcs_bytes,
                data,
            );
        } else {
            out.skipped_blocks += 1;
        }
        let Some(next) = pos.checked_add(length as usize) else {
            out.ended_early = true;
            break;
        };
        pos = next;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn le(v: u32) -> [u8; 4] {
        v.to_le_bytes()
    }
    fn be(v: u32) -> [u8; 4] {
        v.to_be_bytes()
    }
    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let len = (body.len() + 12) as u32;
        let mut b = Vec::new();
        b.extend(le(kind));
        b.extend(le(len));
        b.extend(body);
        b.extend(le(len));
        b
    }
    fn section() -> Vec<u8> {
        block(
            0x0a0d0d0a,
            &[
                0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
        )
    }
    fn idb(link: u8, resolution: Option<u8>) -> Vec<u8> {
        let mut b = vec![link, 0, 0, 0, 0xff, 0xff, 0, 0];
        if let Some(r) = resolution {
            b.extend([9, 0, 1, 0, r, 0, 0, 0, 0, 0, 0, 0]);
        }
        block(1, &b)
    }
    fn epb(id: u32, ts: u32, orig: u32, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(le(id));
        b.extend(le(0));
        b.extend(le(ts));
        b.extend(le(data.len() as u32));
        b.extend(le(orig));
        b.extend(data);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        block(6, &b)
    }
    type Record = (Option<u64>, u32, u32, Vec<u8>);

    fn records(b: &[u8]) -> (CaptureInfo, Vec<Record>) {
        let mut packets = Vec::new();
        let info = read_capture(b, &mut |p| {
            packets.push((p.time_ns, p.original_len, p.link_type, p.data.to_vec()))
        })
        .unwrap();
        (info, packets)
    }
    #[test]
    fn little_pcap_two_and_truncated() {
        let mut b = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ];
        for (s, f, orig, data) in [(1, 2, 3, vec![1, 2, 3]), (4, 5, 5, vec![9, 8])] {
            b.extend(le(s));
            b.extend(le(f));
            b.extend(le(data.len() as u32));
            b.extend(le(orig));
            b.extend(data);
        }
        let (i, p) = records(&b);
        assert_eq!(i.packets, 2);
        assert_eq!(i.truncated_packets, 1);
        assert_eq!(p[0], (Some(1_000_002_000), 3, 1, vec![1, 2, 3]));
        assert_eq!(p[1].0, Some(4_000_005_000));
    }
    #[test]
    fn big_pcap_nanoseconds() {
        let mut b = vec![
            0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0,
            7,
        ];
        for n in [2, 123, 1, 1] {
            b.extend(be(n));
        }
        b.push(42);
        let (_, p) = records(&b);
        assert_eq!(p[0], (Some(2_000_000_123), 1, 7, vec![42]));
    }
    #[test]
    fn pcapng_resolutions_and_sections() {
        let mut b = section();
        b.extend(idb(1, None));
        b.extend(idb(7, Some(9)));
        b.extend(epb(0, 1234, 1, &[42]));
        b.extend(epb(1, 1234, 1, &[43]));
        b.extend(block(99, &[]));
        let (i, p) = records(&b);
        assert_eq!(i.format, "pcapng");
        assert_eq!(i.skipped_blocks, 1);
        assert_eq!(p[0].0, Some(1_234_000));
        assert_eq!(p[1].0, Some(1234));
        assert_eq!(p[1].2, 7);
    }
    #[test]
    fn cut_packet_keeps_previous() {
        let mut b = section();
        b.extend(idb(1, None));
        b.extend(epb(0, 2, 1, &[7]));
        let mut last = epb(0, 3, 1, &[8]);
        last.truncate(20);
        b.extend(last);
        let (i, p) = records(&b);
        assert!(i.ended_early);
        assert_eq!(p.len(), 1);
    }
    #[test]
    fn bad_length_and_inputs() {
        let mut b = section();
        b.extend(le(7));
        b.extend(le(8));
        b.extend(le(8));
        assert!(records(&b).0.ended_early);
        assert_eq!(read_capture(&[], &mut |_| {}), Err(CaptureError::Empty));
        assert_eq!(
            read_capture(&[1, 2, 3, 4], &mut |_| {}),
            Err(CaptureError::NotACapture)
        );
    }
    #[test]
    fn simple_binary_and_new_section() {
        let mut b = section();
        b.extend(idb(1, Some(0x8a)));
        b.extend(epb(0, 1024, 1, &[1]));
        b.extend(block(3, &[3, 0, 0, 0, 7, 8, 9, 0]));
        b.extend(section());
        b.extend(idb(4, None));
        b.extend(epb(0, 1, 1, &[2]));
        let (i, p) = records(&b);
        assert!(!i.ended_early);
        assert_eq!(p[0].0, Some(1_000_000_000));
        assert_eq!(p[1], (None, 3, 1, vec![7, 8, 9]));
        assert_eq!(p[2].2, 4);
    }
    #[test]
    fn big_endian_pcapng_and_limits() {
        fn big_block(kind: u32, body: &[u8]) -> Vec<u8> {
            let len = (body.len() + 12) as u32;
            let mut b = Vec::new();
            b.extend(be(kind));
            b.extend(be(len));
            b.extend(body);
            b.extend(be(len));
            b
        }
        let mut b = big_block(
            0x0a0d0d0a,
            &[
                0x1a, 0x2b, 0x3c, 0x4d, 0, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
        );
        b.extend(big_block(1, &[0, 7, 0, 0, 0, 0, 0xff, 0xff]));
        let mut body = Vec::new();
        for n in [0, 0, 1234, 1, 1] {
            body.extend(be(n));
        }
        body.extend([42, 0, 0, 0]);
        b.extend(big_block(6, &body));
        let (i, p) = records(&b);
        assert!(!i.ended_early);
        assert_eq!(p[0], (Some(1_234_000), 1, 7, vec![42]));
        let mut too_large = Vec::new();
        for n in [0, 0, 0, 262_145, 262_145] {
            too_large.extend(be(n));
        }
        b.extend(big_block(6, &too_large));
        let (i, p) = records(&b);
        assert!(i.ended_early);
        assert_eq!(p.len(), 1);
        let mut invalid = section();
        invalid.extend(le(7));
        invalid.extend(le(13));
        invalid.extend([0; 5]);
        assert!(records(&invalid).0.ended_early);
    }
    #[test]
    fn all_prefixes_are_safe() {
        let mut b = section();
        b.extend(idb(1, Some(9)));
        b.extend(epb(0, 1, 2, &[42]));
        for n in 0..=b.len() {
            let _ = read_capture(&b[..n], &mut |_| {});
        }
    }

    fn idb_with(options: &[u8]) -> Vec<u8> {
        let mut b = vec![1, 0, 0, 0, 0xff, 0xff, 0, 0];
        b.extend(options);
        block(1, &b)
    }
    fn fcs_of(bytes: &[u8]) -> Vec<(Option<u64>, Option<u8>)> {
        let mut seen = Vec::new();
        read_capture(bytes, &mut |p| seen.push((p.time_ns, p.fcs_bytes))).unwrap();
        seen
    }
    #[test]
    fn pcapng_hands_on_fcs_length_and_time_offset() {
        // if_fcslen = 32 bits, if_tsoffset = 2 s, if_tsresol = 9 (nanoseconds).
        let mut options = vec![
            9, 0, 1, 0, 9, 0, 0, 0, 13, 0, 1, 0, 32, 0, 0, 0, 14, 0, 8, 0,
        ];
        options.extend(2u64.to_le_bytes());
        options.extend([0, 0, 0, 0]);
        let mut b = section();
        b.extend(idb_with(&options));
        b.extend(idb(1, None));
        b.extend(epb(0, 5, 1, &[1]));
        b.extend(epb(1, 5, 1, &[1]));
        assert_eq!(
            fcs_of(&b),
            vec![(Some(2_000_000_005), Some(4)), (Some(5_000), None)]
        );
    }
    #[test]
    fn pcapng_fcs_length_zero_means_no_fcs_and_odd_bit_counts_are_unknown() {
        for (bits, want) in [(0u8, Some(0u8)), (16, Some(2)), (12, None)] {
            let mut b = section();
            b.extend(idb_with(&[13, 0, 1, 0, bits, 0, 0, 0]));
            b.extend(epb(0, 1, 1, &[1]));
            assert_eq!(fcs_of(&b)[0].1, want, "{bits} bits");
        }
    }
    #[test]
    fn classic_pcap_fcs_flag_and_masked_link_type() {
        // F flag set, FCS length 2 words (4 bytes), link type Ethernet.
        let link_word: u32 = (2 << 28) | 0x0400_0000 | 1;
        let mut b = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0,
        ];
        b.extend(le(link_word));
        for n in [1, 0, 1, 1] {
            b.extend(le(n));
        }
        b.push(7);
        let mut seen = Vec::new();
        read_capture(&b, &mut |p| seen.push((p.link_type, p.fcs_bytes))).unwrap();
        assert_eq!(seen, vec![(1, Some(4))]);
    }
    #[test]
    fn simple_packet_blocks_are_counted_as_untimed() {
        let mut b = section();
        b.extend(idb(1, None));
        let mut body = le(2).to_vec();
        body.extend([1, 2, 0, 0]);
        b.extend(block(3, &body));
        b.extend(epb(0, 9, 1, &[1]));
        let mut untimed = Vec::new();
        let info = read_capture(&b, &mut |p| untimed.push(p.time_ns)).unwrap();
        assert_eq!(info.untimed_packets, 1);
        assert_eq!(untimed, vec![None, Some(9_000)]);
    }
}
