/* Yunus Emre Vurgun & Fable 5.2 — MIT licence. */
#ifndef CYCLEJITTER_PLANTED_FIXTURE_HPP
#define CYCLEJITTER_PLANTED_FIXTURE_HPP

/* A seeded, in-memory pcapng capture with the planted answer from the brief.
 * Header-only so each kernel test can include it without a build rule. */
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace cyclejitter {
namespace planted {

constexpr uint32_t kDefaultSeed = 0x43594c4a;
constexpr double kCaptureSeconds = 60.0;
constexpr uint64_t kBaseUnixSeconds = 1700000000ull;
constexpr uint64_t kNanosPerSecond = 1000000000ull;
constexpr double kCycleCounterUnitSeconds = 31.25e-6;

enum class FlowKind : uint8_t { ProfinetRt, EthernetIpIo, ModbusTcp };
enum class FlowIndex : std::size_t {
    ProfinetClean = 0, ProfinetLossy = 1, EthernetIpIo = 2, ModbusPoll = 3
};

struct MacAddress { std::array<uint8_t, 6> octets; };

struct PlantedFlow {
    FlowKind kind = FlowKind::ProfinetRt;
    std::string name;
    std::string device_id;
    MacAddress source_mac;
    MacAddress destination_mac;
    std::array<uint8_t, 4> source_ip{};
    std::array<uint8_t, 4> destination_ip{};
    uint16_t source_port = 0;
    uint16_t destination_port = 0;
    uint16_t frame_id = 0;
    uint16_t counter_step = 0;
    uint32_t connection_id = 0;
    uint16_t unit_id = 0;
    uint8_t function_code = 0;
    uint16_t start_address = 0;
    double period_seconds = 0.0;
    uint64_t frame_count = 0;
    uint64_t lost_frames = 0;
    std::vector<uint32_t> missing_cycle_indices;
    std::vector<double> missing_times_seconds;
    uint32_t baseline_jitter_ns = 0;
    uint32_t burst_jitter_ns = 0;
    double jitter_start_seconds = -1.0;
    double jitter_end_seconds = -1.0;
    double stall_at_seconds = -1.0;
    double stall_gap_start_seconds = -1.0;
    double stall_gap_end_seconds = -1.0;
    double stall_gap_seconds = 0.0;
};

struct PlantedTruth {
    std::array<PlantedFlow, 4> flows;
    uint64_t background_frame_count = 0;
    uint64_t background_arp_count = 0;
    uint64_t background_udp_count = 0;
    uint64_t noncyclic_frame_count = 0;
    uint32_t seed = kDefaultSeed;
    double duration_seconds = kCaptureSeconds;
};

struct PlantedCapture {
    std::vector<uint8_t> bytes;
    PlantedTruth truth;
};

PlantedCapture make_capture(uint32_t seed = kDefaultSeed);

namespace detail {

class Rng {
public:
    explicit Rng(uint32_t seed) : state_(seed ? seed : 1u) {}
    uint32_t next() {
        state_ = state_ * 1664525u + 1013904223u;
        return state_;
    }
    uint64_t next64() { return (uint64_t(next()) << 32) | next(); }
    int64_t symmetric(uint32_t amplitude) {
        return int64_t(next() % (2u * amplitude + 1u)) - int64_t(amplitude);
    }
private:
    uint32_t state_;
};

inline void u16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(uint8_t(x));
    v.push_back(uint8_t(x >> 8));
}
inline void u32(std::vector<uint8_t>& v, uint32_t x) {
    for (unsigned i = 0; i < 4; ++i) v.push_back(uint8_t(x >> (8 * i)));
}
inline void u16be(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(uint8_t(x >> 8));
    v.push_back(uint8_t(x));
}
inline void raw(std::vector<uint8_t>& v, const uint8_t* p, std::size_t n) {
    v.insert(v.end(), p, p + n);
}

inline uint16_t checksum(const uint8_t* p, std::size_t n) {
    uint32_t sum = 0;
    std::size_t i = 0;
    for (; i + 1 < n; i += 2) sum += (uint32_t(p[i]) << 8) | p[i + 1];
    if (i < n) sum += uint32_t(p[i]) << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return uint16_t(~sum & 0xffffu);
}

inline void ethernet(std::vector<uint8_t>& v, const MacAddress& dst,
                     const MacAddress& src, uint16_t ethertype) {
    raw(v, dst.octets.data(), 6);
    raw(v, src.octets.data(), 6);
    u16be(v, ethertype);
}

inline void ipv4(std::vector<uint8_t>& v, const std::array<uint8_t, 4>& src,
                 const std::array<uint8_t, 4>& dst, uint8_t protocol,
                 uint16_t payload_length) {
    const std::size_t at = v.size();
    v.push_back(0x45);
    v.push_back(0);
    u16be(v, uint16_t(20 + payload_length));
    u16be(v, 0);
    u16be(v, 0);
    v.push_back(64);
    v.push_back(protocol);
    u16be(v, 0);
    raw(v, src.data(), 4);
    raw(v, dst.data(), 4);
    const uint16_t c = checksum(v.data() + at, 20);
    v[at + 10] = uint8_t(c >> 8);
    v[at + 11] = uint8_t(c);
}

inline uint16_t transport_checksum(const std::array<uint8_t, 4>& src,
                                   const std::array<uint8_t, 4>& dst,
                                   uint8_t protocol,
                                   const std::vector<uint8_t>& v,
                                   std::size_t begin, std::size_t end) {
    std::vector<uint8_t> pseudo;
    pseudo.reserve(12 + (end - begin));
    raw(pseudo, src.data(), 4);
    raw(pseudo, dst.data(), 4);
    pseudo.push_back(0);
    pseudo.push_back(protocol);
    pseudo.push_back(uint8_t((end - begin) >> 8));
    pseudo.push_back(uint8_t((end - begin) & 0xff));
    pseudo.insert(pseudo.end(), v.begin() + begin, v.begin() + end);
    uint16_t c = checksum(pseudo.data(), pseudo.size());
    return c ? c : 0xffffu;
}

inline void udp(std::vector<uint8_t>& v, const PlantedFlow& flow,
                const uint8_t* data, std::size_t data_length) {
    const std::size_t at = v.size();
    u16be(v, flow.source_port);
    u16be(v, flow.destination_port);
    u16be(v, uint16_t(8 + data_length));
    u16be(v, 0);
    raw(v, data, data_length);
    const uint16_t c = transport_checksum(flow.source_ip, flow.destination_ip, 17,
                                          v, at, v.size());
    v[at + 6] = uint8_t(c >> 8);
    v[at + 7] = uint8_t(c);
}

inline void tcp(std::vector<uint8_t>& v, const PlantedFlow& flow,
                const uint8_t* data, std::size_t data_length,
                uint32_t sequence_number) {
    const std::size_t at = v.size();
    u16be(v, flow.source_port);
    u16be(v, flow.destination_port);
    u32(v, sequence_number);
    u32(v, 0);
    v.push_back(0x50);
    v.push_back(0x18);
    u16be(v, 8192);
    u16be(v, 0);
    u16be(v, 0);
    raw(v, data, data_length);
    const uint16_t c = transport_checksum(flow.source_ip, flow.destination_ip, 6,
                                          v, at, v.size());
    v[at + 16] = uint8_t(c >> 8);
    v[at + 17] = uint8_t(c);
}

inline void block(std::vector<uint8_t>& out, uint32_t type,
                  const std::vector<uint8_t>& body) {
    const uint32_t length = uint32_t(12 + body.size());
    u32(out, type);
    u32(out, length);
    out.insert(out.end(), body.begin(), body.end());
    u32(out, length);
}

struct PendingPacket {
    uint64_t time_ns = 0;
    uint64_t order = 0;
    std::vector<uint8_t> frame;
};

template <class Builder>
void emit_periodic(std::vector<PendingPacket>& packets, PlantedFlow& flow,
                   uint64_t nominal_frames, uint32_t baseline_jitter_ns,
                   uint32_t burst_jitter_ns, Rng& rng, Builder build) {
    const uint64_t period_ns = uint64_t(flow.period_seconds * 1e9 + 0.5);
    uint64_t now_ns = kBaseUnixSeconds * kNanosPerSecond;
    uint64_t emitted = 0;
    flow.baseline_jitter_ns = baseline_jitter_ns;
    flow.burst_jitter_ns = burst_jitter_ns;
    for (uint64_t i = 0; i < nominal_frames; ++i) {
        if (i) {
            const double nominal_seconds = double(i - 1) * flow.period_seconds;
            const bool in_burst = nominal_seconds >= 20.0 && nominal_seconds < 22.0;
            const uint32_t amplitude = in_burst ? burst_jitter_ns : baseline_jitter_ns;
            const int64_t jitter = amplitude ? rng.symmetric(amplitude) : 0;
            now_ns += uint64_t(int64_t(period_ns) + jitter);
        }
        const uint32_t index = uint32_t(i);
        if (std::find(flow.missing_cycle_indices.begin(),
                      flow.missing_cycle_indices.end(), index) !=
            flow.missing_cycle_indices.end()) {
            flow.missing_times_seconds.push_back(double(now_ns - kBaseUnixSeconds * kNanosPerSecond) / 1e9);
            continue;
        }
        std::vector<uint8_t> frame;
        build(emitted, index, uint16_t((uint64_t(index) * flow.counter_step) & 0xffffu),
              uint32_t(emitted + 1), frame);
        PendingPacket packet;
        packet.time_ns = now_ns;
        packet.order = packets.size();
        packet.frame = std::move(frame);
        packets.push_back(std::move(packet));
        ++emitted;
    }
    flow.frame_count = emitted;
}

} // namespace detail

inline PlantedCapture make_capture(uint32_t seed) {
    using namespace detail;
    PlantedCapture out;
    PlantedTruth& truth = out.truth;
    truth.seed = seed;
    Rng rng(seed);

    PlantedFlow& clean = truth.flows[std::size_t(FlowIndex::ProfinetClean)];
    clean.kind = FlowKind::ProfinetRt;
    clean.name = "profinet-clean";
    clean.device_id = "device-a";
    clean.source_mac = MacAddress{{{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}}};
    clean.destination_mac = MacAddress{{{0x02, 0x00, 0x00, 0x00, 0x00, 0x10}}};
    clean.frame_id = 0x0030;
    clean.counter_step = 64;
    clean.period_seconds = 0.002;

    PlantedFlow& lossy = truth.flows[std::size_t(FlowIndex::ProfinetLossy)];
    lossy.kind = FlowKind::ProfinetRt;
    lossy.name = "profinet-lossy";
    lossy.device_id = "device-b";
    lossy.source_mac = MacAddress{{{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}}};
    lossy.destination_mac = MacAddress{{{0x02, 0x00, 0x00, 0x00, 0x00, 0x10}}};
    lossy.frame_id = 0x0031;
    lossy.counter_step = 128;
    lossy.period_seconds = 0.004;
    lossy.missing_cycle_indices = {2500, 5000, 5200};
    lossy.lost_frames = lossy.missing_cycle_indices.size();
    lossy.jitter_start_seconds = 20.0;
    lossy.jitter_end_seconds = 22.0;

    PlantedFlow& io = truth.flows[std::size_t(FlowIndex::EthernetIpIo)];
    io.kind = FlowKind::EthernetIpIo;
    io.name = "ethernetip-io";
    io.device_id = "device-c";
    io.source_mac = MacAddress{{{0x02, 0x00, 0x00, 0x00, 0x00, 0x03}}};
    io.destination_mac = MacAddress{{{0x02, 0x00, 0x00, 0x00, 0x00, 0x10}}};
    io.source_ip = std::array<uint8_t, 4>{{192, 168, 1, 3}};
    io.destination_ip = std::array<uint8_t, 4>{{192, 168, 1, 10}};
    io.source_port = 2222;
    io.destination_port = 2222;
    io.connection_id = 0x11223344u;
    io.period_seconds = 0.010;
    io.jitter_start_seconds = 20.0;
    io.jitter_end_seconds = 22.0;

    PlantedFlow& modbus = truth.flows[std::size_t(FlowIndex::ModbusPoll)];
    modbus.kind = FlowKind::ModbusTcp;
    modbus.name = "modbus-poll";
    modbus.device_id = "device-d";
    modbus.source_mac = MacAddress{{{0x02, 0x00, 0x00, 0x00, 0x00, 0x04}}};
    modbus.destination_mac = MacAddress{{{0x02, 0x00, 0x00, 0x00, 0x00, 0x20}}};
    modbus.source_ip = std::array<uint8_t, 4>{{192, 168, 1, 4}};
    modbus.destination_ip = std::array<uint8_t, 4>{{192, 168, 1, 20}};
    modbus.source_port = 50200;
    modbus.destination_port = 502;
    modbus.unit_id = 1;
    modbus.function_code = 0x03;
    modbus.start_address = 0x0100;
    modbus.period_seconds = 1.0;
    modbus.stall_at_seconds = 41.0;
    modbus.stall_gap_start_seconds = 40.0;
    modbus.stall_gap_end_seconds = 43.2;
    modbus.stall_gap_seconds = 3.2;

    std::vector<PendingPacket> packets;
    packets.reserve(40000);

    emit_periodic(packets, clean, 30000, 4000, 0, rng,
        [&](uint64_t, uint32_t, uint16_t counter, uint32_t, std::vector<uint8_t>& f) {
            ethernet(f, clean.destination_mac, clean.source_mac, 0x8892);
            u16be(f, clean.frame_id);
            f.insert(f.end(), 48, 0);
            u16be(f, counter);
            f.push_back(0x04);
            f.push_back(0x00);
        });

    emit_periodic(packets, lossy, 15000, 4000, 900000, rng,
        [&](uint64_t, uint32_t, uint16_t counter, uint32_t, std::vector<uint8_t>& f) {
            ethernet(f, lossy.destination_mac, lossy.source_mac, 0x8892);
            u16be(f, lossy.frame_id);
            f.insert(f.end(), 48, 0);
            u16be(f, counter);
            f.push_back(0x04);
            f.push_back(0x00);
        });

    emit_periodic(packets, io, 6000, 4000, 1800000, rng,
        [&](uint64_t, uint32_t, uint16_t, uint32_t sequence, std::vector<uint8_t>& f) {
            ethernet(f, io.destination_mac, io.source_mac, 0x0800);
            const uint8_t io_data[4] = {0x10, 0x20, 0x30, 0x40};
            std::vector<uint8_t> cip;
            u16(cip, 2);
            u16(cip, 0x8002);
            u16(cip, 8);
            u32(cip, io.connection_id);
            u32(cip, sequence);
            u16(cip, 0x00b1);
            u16(cip, uint16_t(sizeof(io_data)));
            raw(cip, io_data, sizeof(io_data));
            ipv4(f, io.source_ip, io.destination_ip, 17, uint16_t(8 + cip.size()));
            udp(f, io, cip.data(), cip.size());
        });

    for (uint32_t i = 0; i < 58; ++i) {
        const uint64_t offset_ns = (i <= 40 ? uint64_t(i) * kNanosPerSecond
                                            : (uint64_t(i) * 10 + 22) * 100000000ull);
        std::vector<uint8_t> frame;
        ethernet(frame, modbus.destination_mac, modbus.source_mac, 0x0800);
        std::vector<uint8_t> pdu;
        u16be(pdu, uint16_t(i + 1));
        u16be(pdu, 0);
        u16be(pdu, 6);
        pdu.push_back(modbus.unit_id);
        pdu.push_back(modbus.function_code);
        u16be(pdu, modbus.start_address);
        u16be(pdu, 1);
        ipv4(frame, modbus.source_ip, modbus.destination_ip, 6, uint16_t(20 + pdu.size()));
        tcp(frame, modbus, pdu.data(), pdu.size(), uint32_t(i + 1));
        PendingPacket packet;
        packet.time_ns = kBaseUnixSeconds * kNanosPerSecond + offset_ns;
        packet.order = packets.size();
        packet.frame = std::move(frame);
        packets.push_back(std::move(packet));
    }
    modbus.frame_count = 58;

    for (uint32_t i = 0; i < 60; ++i) {
        const MacAddress source{{{0x02, 0x40, 0x00, 0x00,
                                  uint8_t(i >> 8), uint8_t(i)}}};
        const MacAddress broadcast{{{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}};
        std::array<uint8_t, 4> sender_ip{{192, 168, 2, uint8_t(i + 1)}};
        std::array<uint8_t, 4> target_ip{{192, 168, 3, uint8_t(100 + i % 50)}};
        std::vector<uint8_t> frame;
        ethernet(frame, broadcast, source, 0x0806);
        u16be(frame, 1);
        u16be(frame, 0x0800);
        frame.push_back(6);
        frame.push_back(4);
        u16be(frame, 1);
        raw(frame, source.octets.data(), 6);
        raw(frame, sender_ip.data(), 4);
        const MacAddress unset{{{0, 0, 0, 0, 0, 0}}};
        raw(frame, unset.octets.data(), 6);
        raw(frame, target_ip.data(), 4);
        PendingPacket packet;
        packet.time_ns = kBaseUnixSeconds * kNanosPerSecond + rng.next64() % (60ull * kNanosPerSecond);
        packet.order = packets.size();
        packet.frame = std::move(frame);
        packets.push_back(std::move(packet));
    }

    for (uint32_t i = 0; i < 140; ++i) {
        PlantedFlow background;
        background.source_ip = std::array<uint8_t, 4>{{192, 168, 4, uint8_t(i + 1)}};
        background.destination_ip = std::array<uint8_t, 4>{{192, 168, 5, 10}};
        background.source_port = uint16_t(20000 + i);
        background.destination_port = uint16_t(30000 + (i * 7) % 1000);
        const MacAddress source{{{0x02, 0x50, 0x00, 0x00,
                                  uint8_t(i >> 8), uint8_t(i)}}};
        const MacAddress destination{{{0x02, 0x60, 0x00, 0x00, 0x00, 0x01}}};
        std::vector<uint8_t> data(4 + rng.next() % 32);
        for (auto& b : data) b = uint8_t(rng.next() >> 24);
        std::vector<uint8_t> frame;
        ethernet(frame, destination, source, 0x0800);
        ipv4(frame, background.source_ip, background.destination_ip, 17,
             uint16_t(8 + data.size()));
        udp(frame, background, data.data(), data.size());
        PendingPacket packet;
        packet.time_ns = kBaseUnixSeconds * kNanosPerSecond + rng.next64() % (60ull * kNanosPerSecond);
        packet.order = packets.size();
        packet.frame = std::move(frame);
        packets.push_back(std::move(packet));
    }
    /* One conversation with deliberately irregular inter-arrival times. */
    const uint64_t offsets_ms[] = {0, 1, 4, 12, 32, 82, 202, 502, 1202, 2702, 6202, 14202, 30202, 58202};
    const MacAddress irregular_src{{{0x02, 0x70, 0, 0, 0, 1}}};
    const MacAddress irregular_dst{{{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}};
    for (uint64_t offset : offsets_ms) {
        PendingPacket packet;
        packet.time_ns = kBaseUnixSeconds * kNanosPerSecond + offset * 1000000ull;
        packet.order = packets.size();
        ethernet(packet.frame, irregular_dst, irregular_src, 0x0806);
        u16be(packet.frame, 1); u16be(packet.frame, 0x0800);
        packet.frame.push_back(6); packet.frame.push_back(4); u16be(packet.frame, 1);
        raw(packet.frame, irregular_src.octets.data(), 6);
        const uint8_t sender_ip[] = {192, 168, 6, 1};
        const uint8_t target_mac[] = {0, 0, 0, 0, 0, 0};
        const uint8_t target_ip[] = {192, 168, 6, 2};
        raw(packet.frame, sender_ip, sizeof sender_ip);
        raw(packet.frame, target_mac, sizeof target_mac);
        raw(packet.frame, target_ip, sizeof target_ip);
        packets.push_back(std::move(packet));
    }
    truth.noncyclic_frame_count = sizeof(offsets_ms) / sizeof(offsets_ms[0]);
    truth.background_arp_count = 60 + truth.noncyclic_frame_count;
    truth.background_udp_count = 140;
    truth.background_frame_count = truth.background_arp_count + truth.background_udp_count;

    std::stable_sort(packets.begin(), packets.end(),
        [](const PendingPacket& a, const PendingPacket& b) {
            return a.time_ns < b.time_ns;
        });

    std::vector<uint8_t> body;
    body.reserve(16);
    u32(body, 0x1a2b3c4d);
    u16(body, 1);
    u16(body, 0);
    body.insert(body.end(), 8, 0xff);
    block(out.bytes, 0x0a0d0d0a, body);

    body.clear();
    u16(body, 1);
    u16(body, 0);
    u32(body, 65535);
    u16(body, 9);
    u16(body, 1);
    body.push_back(9);
    body.push_back(0);
    body.push_back(0);
    body.push_back(0);
    u16(body, 0);
    u16(body, 0);
    block(out.bytes, 1, body);

    out.bytes.reserve(out.bytes.size() + packets.size() * 100);
    for (const PendingPacket& packet : packets) {
        const std::size_t padded = (packet.frame.size() + 3u) & ~std::size_t(3u);
        body.clear();
        body.reserve(24 + padded);
        u32(body, 0);
        u32(body, uint32_t(packet.time_ns >> 32));
        u32(body, uint32_t(packet.time_ns & 0xffffffffu));
        u32(body, uint32_t(packet.frame.size()));
        u32(body, uint32_t(packet.frame.size()));
        body.insert(body.end(), packet.frame.begin(), packet.frame.end());
        body.insert(body.end(), padded - packet.frame.size(), 0);
        u16(body, 0);
        u16(body, 0);
        block(out.bytes, 6, body);
    }
    return out;
}

} // namespace planted
} // namespace cyclejitter

#endif
