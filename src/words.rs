//! How times, counts and device names are written for people.

use crate::analyze::CounterState;
use crate::ffi::dissect::{FlowKey, Protocol};
use crate::ffi::ml::Grade;
use std::net::Ipv4Addr;

/// "850 µs", "4 ms", "1.2 s", "13 min 55 s", "1 h 2 min".
pub fn duration(seconds: f64) -> String {
    if !seconds.is_finite() {
        return "unknown".into();
    }
    let sign = if seconds < 0.0 { "-" } else { "" };
    let s = seconds.abs();
    if s == 0.0 {
        return "0 s".into();
    }
    if s < 1e-3 {
        return format!("{sign}{} µs", significant(s * 1e6));
    }
    if s < 1.0 {
        return format!("{sign}{} ms", significant(s * 1e3));
    }
    if s < 60.0 {
        return format!("{sign}{} s", significant(s));
    }
    let whole = s.round() as u64;
    let (h, m, sec) = (whole / 3600, whole % 3600 / 60, whole % 60);
    if h > 0 {
        format!("{sign}{h} h {m} min")
    } else {
        format!("{sign}{m} min {sec} s")
    }
}

/// Three significant digits at most, no trailing zeros: 4, 1.2, 12.5, 125.
fn significant(value: f64) -> String {
    let decimals = if value >= 99.5 {
        0
    } else if value >= 9.95 {
        1
    } else {
        2
    };
    let text = format!("{value:.decimals$}");
    if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        text
    }
}

/// "1 frame", "3 frames".
pub fn count(n: i64, singular: &str) -> String {
    if n == 1 {
        format!("1 {singular}")
    } else {
        format!("{n} {singular}s")
    }
}

/// A share as a percentage: "0.4 %", "12 %".
pub fn percent(share: f64) -> String {
    format!("{} %", significant(share * 100.0))
}

pub fn mac(bytes: [u8; 6]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

const ETHERNET_IP_IO_PORT: u16 = 2222;
const MODBUS_PORT: u16 = 502;

fn endpoint(ip: Ipv4Addr, port: u16) -> String {
    format!("{ip}:{port}")
}

/// Calendar time of the start of a recording, always in UTC.
pub fn utc_stamp(unix_seconds: u64) -> String {
    let days = (unix_seconds / 86_400) as i64;
    let rest = unix_seconds % 86_400;
    // Civil date from a day count (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// What the capture says about one conversation, in words.
pub struct Names {
    pub protocol: &'static str,
    /// Frame ID, connection, unit and similar; empty when there is none.
    pub detail: String,
    pub from: String,
    pub to: String,
    /// The sender: the device whose cable or port is suspected first.
    pub device: String,
}

impl Names {
    /// "PROFINET RT frame ID 0x8000".
    pub fn title(&self) -> String {
        if self.detail.is_empty() {
            self.protocol.to_string()
        } else {
            format!("{} {}", self.protocol, self.detail)
        }
    }

    /// Lower-case text that `--flow` is matched against.
    pub fn search_text(&self) -> String {
        format!("{} {} {}", self.title(), self.from, self.to).to_lowercase()
    }
}

fn ethertype_name(ethertype: u16) -> String {
    match ethertype {
        0x0800 => "IPv4".into(),
        0x0806 => "ARP".into(),
        0x86dd => "IPv6".into(),
        0x88cc => "LLDP".into(),
        other => format!("Ethernet type 0x{other:04x}"),
    }
}

pub fn describe(key: &FlowKey) -> Names {
    let src_mac = mac(key.src_mac);
    let dst_mac = if key.dst_mac == [0; 6] {
        "(not recorded)".to_string()
    } else {
        mac(key.dst_mac)
    };
    match key.protocol {
        Protocol::ProfinetRt => Names {
            protocol: "PROFINET RT",
            detail: format!("frame ID 0x{:04x}", key.frame_id),
            from: src_mac.clone(),
            to: dst_mac,
            device: src_mac,
        },
        Protocol::EtherCat => Names {
            protocol: "EtherCAT",
            detail: String::new(),
            from: src_mac.clone(),
            to: "all devices on the segment".into(),
            device: src_mac,
        },
        Protocol::Goose => Names {
            protocol: "GOOSE",
            detail: format!("APPID 0x{:04x}", key.appid),
            from: src_mac.clone(),
            to: "all subscribers".into(),
            device: src_mac,
        },
        Protocol::EthernetIpIo => Names {
            protocol: "EtherNet/IP I/O",
            detail: format!("connection 0x{:08x}", key.connection_id),
            from: endpoint(key.src_ip, ETHERNET_IP_IO_PORT),
            to: endpoint(key.dst_ip, ETHERNET_IP_IO_PORT),
            device: key.src_ip.to_string(),
        },
        Protocol::ModbusTcp => {
            let mut detail = format!("unit {}, function {}", key.unit_id, key.function_code);
            if let Some(start) = key.start_address {
                detail.push_str(&format!(", start address {start}"));
            }
            Names {
                protocol: "Modbus/TCP poll",
                detail,
                from: key.src_ip.to_string(),
                to: endpoint(key.dst_ip, MODBUS_PORT),
                device: key.src_ip.to_string(),
            }
        }
        Protocol::Udp => Names {
            protocol: "UDP",
            detail: String::new(),
            from: endpoint(key.src_ip, key.src_port),
            to: endpoint(key.dst_ip, key.dst_port),
            device: key.src_ip.to_string(),
        },
        Protocol::Generic => Names {
            protocol: "Other traffic",
            detail: ethertype_name(key.ethertype),
            from: src_mac.clone(),
            to: dst_mac,
            device: src_mac,
        },
    }
}

/// A grade as a plain word.
pub fn grade_word(grade: Grade) -> &'static str {
    match grade {
        Grade::Healthy => "steady",
        Grade::Unsteady => "unsteady",
        Grade::Losing => "losing messages",
        Grade::NotCyclic => "not rhythmic",
    }
}

/// What the report says about a cycle counter that was not used, or None
/// when it was used or the protocol has none.
pub fn counter_note(state: CounterState) -> Option<&'static str> {
    match state {
        CounterState::NotCarried | CounterState::Used => None,
        CounterState::FcsUnknown => Some("The capture does not say whether its frames end with a 4-byte frame check sequence, so the place of the cycle counter inside each frame is unknown. The counter was not read, and lost messages were judged from gaps in arrival time only."),
        CounterState::Cut => Some("The capture keeps only the first part of each frame, so the cycle counter is cut off. Lost messages were judged from gaps in arrival time only."),
        CounterState::Unreadable => Some("The cycle counter could not be read from the frames. Lost messages were judged from gaps in arrival time only."),
        CounterState::Inconsistent => Some("The cycle counter does not advance by one cycle with each frame, so it cannot be trusted. Lost messages were judged from gaps in arrival time only."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_like_people_say_them() {
        assert_eq!(duration(0.000_85), "850 µs");
        assert_eq!(duration(0.004), "4 ms");
        assert_eq!(duration(0.002_048), "2.05 ms");
        assert_eq!(duration(0.0123), "12.3 ms");
        assert_eq!(duration(1.2), "1.2 s");
        assert_eq!(duration(3.2), "3.2 s");
        assert_eq!(duration(60.0), "1 min 0 s");
        assert_eq!(duration(835.0), "13 min 55 s");
        assert_eq!(duration(3_720.0), "1 h 2 min");
        assert_eq!(duration(f64::NAN), "unknown");
    }

    #[test]
    fn counts_and_dates() {
        assert_eq!(count(1, "frame"), "1 frame");
        assert_eq!(count(3, "frame"), "3 frames");
        assert_eq!(utc_stamp(1_700_000_000), "2023-11-14 22:13:20 UTC");
        assert_eq!(utc_stamp(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(percent(0.004), "0.4 %");
    }
}
