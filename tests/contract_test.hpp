#ifndef CYCLEJITTER_CONTRACT_TEST_HPP
#define CYCLEJITTER_CONTRACT_TEST_HPP

#include <algorithm>
#include <cstring>

inline void test_contract() {
    using namespace dissect_test;
    cj_frame out;
    cj_frame zero{};
    Bytes short_link(5, 0);
    std::memset(&out, 0xa5, sizeof out);
    assert(dissect(short_link, out) == CJ_TRUNCATED);
    assert(std::memcmp(&out, &zero, sizeof out) == 0);
    std::memset(&out, 0xa5, sizeof out);
    assert(dissect(short_link, out, 999) == CJ_UNSUPPORTED);
    assert(std::memcmp(&out, &zero, sizeof out) == 0);

    Bytes pn = ethernet(kDst, kSrc, 0x8892);
    pn.push_back(0x80);
    assert(dissect(pn, out) == CJ_OK);
    assert(out.timestamp_seconds == 1.25 && out.fell_back && out.key.protocol == CJ_PROTO_GENERIC);
    Bytes ip = ipv4(kDst, kSrc, kClientIp, kServerIp, 17, 16);
    ip.insert(ip.end(), {0, 1, 0, 2});
    assert(dissect(ip, out) == CJ_OK);
    assert(out.timestamp_seconds == 1.25 && out.fell_back && out.key.protocol == CJ_PROTO_GENERIC);
    Bytes cut_udp = ipv4(kDst, kSrc, kClientIp, kServerIp, 17, 20);
    udp(cut_udp, 2222, 2222, 20, Bytes{1});
    assert(dissect(cut_udp, out) == CJ_OK);
    assert(out.timestamp_seconds == 1.25 && out.fell_back && out.key.protocol == CJ_PROTO_UDP);

    auto empty = classic(true, false);
    empty.resize(24);
    Seen seen;
    assert(cj_read_capture(empty.data(), empty.size(), packet, &seen) == CJ_OK && seen.count == 0);
    auto one = classic(true, false);
    assert(cj_read_capture(one.data(), one.size(), packet, &seen) == CJ_OK && seen.count == 1);
    cjml_period_result period{};
    assert(cjml_find_period(nullptr, 0, nullptr, &period) == CJML_ERR_NODATA);
    auto reversed = one;
    reversed.insert(reversed.end(), one.begin() + 24, one.end());
    reversed[43] = 6;
    Seen reversed_seen;
    assert(cj_read_capture(reversed.data(), reversed.size(), packet, &reversed_seen) == CJ_OK);
    assert(reversed_seen.count == 2 && reversed_seen.time == 6.5);
    double backwards[] = {-1.0};
    cjml_jitter_result jitter{};
    assert(cjml_jitter_stats(backwards, 1, 1.0, nullptr, &jitter) == CJML_ERR_ARG);

    auto fixture = cyclejitter::planted::make_capture();
    PlantedSeen found;
    assert(cj_read_capture(fixture.bytes.data(), fixture.bytes.size(), planted_packet, &found) == CJ_OK);
    assert(found.noncyclic_times.size() == fixture.truth.noncyclic_frame_count);
    std::vector<double> irregular_gaps;
    for (size_t i = 1; i < found.noncyclic_times.size(); ++i)
        irregular_gaps.push_back(found.noncyclic_times[i] - found.noncyclic_times[i - 1]);
    assert(cjml_find_period(irregular_gaps.data(), irregular_gaps.size(), nullptr, &period) == CJML_OK);
    assert(!period.cyclic);
    std::vector<cjml_episode> all_episodes;
    std::vector<int32_t> episode_flows;
    for (size_t i = 0; i < 4; ++i) {
        const auto &times = found.times[i];
        std::vector<double> gaps;
        for (size_t j = 1; j < times.size(); ++j) gaps.push_back(times[j] - times[j - 1]);
        assert(cjml_find_period(gaps.data(), gaps.size(), nullptr, &period) == CJML_OK);
        double truth = fixture.truth.flows[i].period_seconds;
        assert(period.cyclic && std::abs(period.period - truth) < truth * 0.01);
        if (i == 0 || i == 3) {
            std::vector<double> sample;
            for (size_t j = 0; j < gaps.size(); ++j) {
                double t = times[j] - double(cyclejitter::planted::kBaseUnixSeconds);
                if (i == 3 || t < 19.0) sample.push_back(gaps[j]);
            }
            assert(cjml_jitter_stats(sample.data(), sample.size(), truth, nullptr, &jitter) == CJML_OK);
            if (i == 0) assert(std::abs(jitter.p50_dev - 0.000002) < 0.000002 * 0.2);
            else assert(std::abs(jitter.p99_dev - 0.968) < 0.968 * 0.2);
        }
        if (i == 1) {
            cjml_losses_result losses{};
            cjml_loss_event events[8]{};
            size_t written = 0;
            assert(found.lossy_counters.size() == times.size());
            std::vector<int64_t> deltas(gaps.size());
            assert(cjml_counter_deltas(found.lossy_counters.data(), found.lossy_counters.size(), 65536, nullptr, deltas.data()) == CJML_OK);
            const int64_t ticks_per_period = std::llround(period.period / cyclejitter::planted::kCycleCounterUnitSeconds);
            for (auto &d : deltas) { if (d > 0) d = d % ticks_per_period == 0 ? d / ticks_per_period : -1; }
            assert(cjml_losses(gaps.data(), gaps.size(), period.period, deltas.data(), nullptr, &losses, events, 8, &written) == CJML_OK);
            assert(losses.lost_total == 3 && losses.lost_by_counter == 3 && written == 3);
            const size_t expected[] = {2499, 4998, 5197};
            for (size_t j = 0; j < 3; ++j) {
                assert(events[j].gap_index == expected[j] && events[j].lost == 1 && events[j].evidence == CJML_EVIDENCE_COUNTER);
                const double missing = fixture.truth.flows[i].missing_times_seconds[j];
                double start = times[events[j].gap_index] - double(cyclejitter::planted::kBaseUnixSeconds);
                double end = times[events[j].gap_index + 1] - double(cyclejitter::planted::kBaseUnixSeconds);
                assert(start < missing && end > missing && missing - start <= truth * 1.01);
            }
        }
        {
            std::vector<double> starts(gaps.size());
            for (size_t j = 0; j < gaps.size(); ++j) starts[j] = times[j] - double(cyclejitter::planted::kBaseUnixSeconds);
            std::vector<int64_t> counters;
            if (i == 1) {
                counters.resize(gaps.size());
                assert(cjml_counter_deltas(found.lossy_counters.data(), found.lossy_counters.size(), 65536, nullptr, counters.data()) == CJML_OK);
                const int64_t ticks = std::llround(period.period / cyclejitter::planted::kCycleCounterUnitSeconds);
                assert(ticks > 0);
                for (auto &d : counters) if (d > 0) d = d % ticks == 0 ? d / ticks : -1;
            }
            std::vector<cjml_episode> episodes(gaps.size()); size_t nw = 0, ne = 0;
            assert(cjml_episodes(gaps.data(), starts.data(), gaps.size(), period.period,
                                 counters.empty() ? nullptr : counters.data(), nullptr,
                                 nullptr, 0, &nw, episodes.data(), episodes.size(), &ne) == CJML_OK);
            for (size_t j = 0; j < ne; ++j) {
                all_episodes.push_back(episodes[j]); episode_flows.push_back(static_cast<int32_t>(i));
            }
        }
        if (i == 1 || i == 2) {
            std::vector<double> burst;
            for (size_t j = 0; j < gaps.size(); ++j) {
                double t = times[j] - double(cyclejitter::planted::kBaseUnixSeconds);
                if (t >= 20.1 && t < 21.9 && gaps[j] < truth * 1.5) burst.push_back(gaps[j]);
            }
            assert(cjml_jitter_stats(burst.data(), burst.size(), truth, nullptr, &jitter) == CJML_OK);
            double expected = fixture.truth.flows[i].burst_jitter_ns * 1e-9 / 2.0;
            assert(std::abs(jitter.p50_dev - expected) < expected * 0.2);
        }
    }
    bool shared = false, stall = false;
    for (size_t i = 0; i < all_episodes.size(); ++i) {
        if (episode_flows[i] == 3 && all_episodes[i].start <= fixture.truth.flows[3].stall_at_seconds &&
            all_episodes[i].end >= fixture.truth.flows[3].stall_at_seconds) stall = true;
        if (episode_flows[i] != 1 || all_episodes[i].end < 20.0 || all_episodes[i].start > 22.0) continue;
        for (size_t j = 0; j < all_episodes.size(); ++j)
            if (episode_flows[j] == 2 && all_episodes[i].start <= all_episodes[j].end &&
                all_episodes[j].start <= all_episodes[i].end &&
                all_episodes[j].end >= 20.0 && all_episodes[j].start <= 22.0) shared = true;
    }
    assert(shared && stall);
}
#endif
