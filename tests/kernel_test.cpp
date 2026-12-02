/* Yunus Emre Vurgun & Fable 5.2 — MIT licence. */
#include "../core/cyclejitter_core.h"
#include "../core/cyclejitter_dissect.h"
#include "planted_fixture.hpp"
#include "learning_test.hpp"
#include "dissect_test.hpp"
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

struct Seen { int count = 0; double time = 0; uint32_t link = 0; };
static int packet(void *ctx, uint32_t link, double time, const uint8_t *data, size_t len, size_t, int) {
    auto &s = *static_cast<Seen *>(ctx); ++s.count; s.link = link; s.time = time;
    assert(len == 3 && data[0] == 1 && data[1] == 2 && data[2] == 3); return 0;
}
static int stop_packet(void *, uint32_t, double, const uint8_t *, size_t, size_t, int) { return 77; }
static void add(std::vector<uint8_t> &v, uint32_t x, unsigned n, bool le) {
    for (unsigned i=0; i<n; ++i) v.push_back(uint8_t(x >> (8 * (le ? i : n-1-i))));
}
static std::vector<uint8_t> classic(bool le, bool ns) {
    std::vector<uint8_t> v; add(v, ns ? 0xa1b23c4d : 0xa1b2c3d4,4,le);
    add(v,2,2,le); add(v,4,2,le); add(v,0,4,le); add(v,0,4,le); add(v,65535,4,le); add(v,1,4,le);
    add(v,7,4,le); add(v,ns ? 500000000 : 500000,4,le); add(v,3,4,le); add(v,3,4,le);
    v.insert(v.end(),{1,2,3}); return v;
}
static std::vector<uint8_t> pcapng(bool le=true) {
    std::vector<uint8_t> v;
    add(v,0x0a0d0d0a,4,le); add(v,28,4,le); add(v,0x1a2b3c4d,4,le); add(v,1,2,le); add(v,0,2,le); add(v,0xffffffff,4,le); add(v,0xffffffff,4,le); add(v,28,4,le);
    add(v,1,4,le); add(v,20,4,le); add(v,1,2,le); add(v,0,2,le); add(v,65535,4,le); add(v,20,4,le);
    add(v,6,4,le); add(v,36,4,le); add(v,0,4,le); add(v,0,4,le); add(v,7500000,4,le); add(v,3,4,le); add(v,3,4,le); v.insert(v.end(),{1,2,3,0}); add(v,36,4,le);
    return v;
}
struct PlantedSeen { size_t pn[2] = {}; size_t io = 0, modbus = 0, background = 0; uint16_t previous = 0; bool have = false; size_t losses = 0; std::vector<double> times[4]; std::vector<double> noncyclic_times; std::vector<uint32_t> lossy_counters; };
static int planted_packet(void *ctx, uint32_t link, double time, const uint8_t *data, size_t len, size_t, int) {
    auto &s = *static_cast<PlantedSeen *>(ctx); cj_frame f{};
    assert(cj_dissect_frame_meta(link, data, len, len, 0, time, &f) == CJ_OK);
    if (f.key.protocol == CJ_PROTO_PROFINET_RT) {
        assert(f.has_cycle_counter);
        if (f.key.frame_id == 0x30) { ++s.pn[0]; s.times[0].push_back(time); }
        else { assert(f.key.frame_id == 0x31); ++s.pn[1]; s.times[1].push_back(time); s.lossy_counters.push_back(f.cycle_counter);
            if (s.have) { unsigned d = uint16_t(f.cycle_counter - s.previous); assert(d % 128 == 0); s.losses += d / 128 - 1; }
            s.previous = f.cycle_counter; s.have = true; }
    } else if (f.key.protocol == CJ_PROTO_ETHERNET_IP_IO) { ++s.io; s.times[2].push_back(time); }
    else if (f.key.protocol == CJ_PROTO_MODBUS_TCP) { ++s.modbus; s.times[3].push_back(time); }
    else {
        ++s.background;
        if (f.key.protocol == CJ_PROTO_GENERIC && f.key.src_mac[0] == 0x02 && f.key.src_mac[1] == 0x70)
            s.noncyclic_times.push_back(time);
    }
    return 0;
}
#include "contract_test.hpp"

static int metadata_packet(void *ctx, uint32_t, double, const uint8_t *, size_t length, size_t original, int fcs) {
    auto *values = static_cast<int *>(ctx); values[0] = static_cast<int>(length);
    values[1] = static_cast<int>(original); values[2] = fcs; return 0;
}

int main() {
    for (int le=0; le<2; ++le) for (int ns=0; ns<2; ++ns) {
        auto v=classic(le,ns); Seen s; assert(cj_read_capture(v.data(),v.size(),packet,&s)==CJ_OK);
        assert(s.count==1 && s.link==1 && std::abs(s.time-7.5)<1e-12);
        auto fcs=v; std::vector<uint8_t> link; add(link,0x14000001u,4,le);
        for(size_t i=0;i<4;++i) fcs[20+i]=link[i];
        Seen fcs_seen; assert(cj_read_capture(fcs.data(),fcs.size(),packet,&fcs_seen)==CJ_OK && fcs_seen.link==1);
        for (size_t n=0; n<v.size(); ++n) { Seen t; int r=cj_read_capture(v.data(),n,packet,&t); if(n!=24) assert(r!=CJ_OK); }
        v[32]=255; Seen t; assert(cj_read_capture(v.data(),v.size(),packet,&t)!=CJ_OK);
    }
    auto v=pcapng(); Seen s; assert(cj_read_capture(v.data(),v.size(),packet,&s)==CJ_OK);
    assert(s.count==1 && s.link==1 && std::abs(s.time-7.5)<1e-12);
    for(size_t n=0;n<v.size();++n) { Seen t; int r=cj_read_capture(v.data(),n,packet,&t); if(n!=28 && n!=48) assert(r!=CJ_OK); }
    v[52]=255; Seen t; assert(cj_read_capture(v.data(),v.size(),packet,&t)!=CJ_OK);
    for (bool le : {false, true}) {
        auto bounded=pcapng(le); std::vector<uint8_t> section_length;
        if(le) { add(section_length,56,4,le); add(section_length,0,4,le); }
        else { add(section_length,0,4,le); add(section_length,56,4,le); }
        for(size_t i=0;i<8;++i) bounded[16+i]=section_length[i];
        Seen bounded_seen; assert(cj_read_capture(bounded.data(),bounded.size(),packet,&bounded_seen)==CJ_OK);
        bounded.resize(48); Seen incomplete; assert(cj_read_capture(bounded.data(),bounded.size(),packet,&incomplete)==CJ_TRUNCATED);
        auto x = pcapng(le);
        std::vector<uint8_t> unknown; add(unknown,0x12345678,4,le); add(unknown,12,4,le); add(unknown,12,4,le);
        x.insert(x.begin()+28,unknown.begin(),unknown.end());
        Seen seen; size_t untimed=99;
        assert(cj_read_capture_count(x.data(),x.size(),packet,&seen,&untimed)==CJ_OK);
        assert(seen.count==1 && untimed==0);
        for (uint32_t bad : {0u, 8u, 0xffffffffu}) {
            auto y=x; std::vector<uint8_t> z; add(z,bad,4,le);
            for (size_t i=0;i<4;++i) y[32+i]=z[i];
            Seen t2; assert(cj_read_capture(y.data(),y.size(),packet,&t2)!=CJ_OK);
        }
        auto opt=pcapng(le);
        std::vector<uint8_t> options; add(options,9,2,le); add(options,1,2,le);
        options.insert(options.end(),{9,0,0,0}); add(options,0,2,le); add(options,0,2,le);
        opt.insert(opt.begin()+44,options.begin(),options.end());
        std::vector<uint8_t> idb_size; add(idb_size,32,4,le);
        for(size_t i=0;i<4;++i) { opt[32+i]=idb_size[i]; opt[56+i]=idb_size[i]; }
        Seen scaled; assert(cj_read_capture(opt.data(),opt.size(),packet,&scaled)==CJ_OK);
        assert(std::abs(scaled.time-0.0075)<1e-12);
        opt[48]=uint8_t(0x80 | 10); Seen binary;
        assert(cj_read_capture(opt.data(),opt.size(),packet,&binary)==CJ_OK);
        assert(std::abs(binary.time-7500000.0/1024.0)<1e-12);
        opt[46]=255; opt[47]=255; Seen invalid;
        assert(cj_read_capture(opt.data(),opt.size(),packet,&invalid)!=CJ_OK);
        auto offset=pcapng(le); std::vector<uint8_t> os;
        add(os,14,2,le); add(os,8,2,le);
        if (le) { add(os,0xfffffffeu,4,le); add(os,0xffffffffu,4,le); }
        else { add(os,0xffffffffu,4,le); add(os,0xfffffffeu,4,le); }
        add(os,0,2,le); add(os,0,2,le);
        offset.insert(offset.begin()+44,os.begin(),os.end());
        std::vector<uint8_t> size36; add(size36,36,4,le);
        for(size_t i=0;i<4;++i) { offset[32+i]=size36[i]; offset[60+i]=size36[i]; }
        Seen shifted; assert(cj_read_capture(offset.data(),offset.size(),packet,&shifted)==CJ_OK);
        assert(std::abs(shifted.time-5.5)<1e-12);
        auto obsolete=pcapng(le); obsolete.resize(48);
        add(obsolete,2,4,le); add(obsolete,12,4,le); add(obsolete,12,4,le);
        Seen old; assert(cj_read_capture(obsolete.data(),obsolete.size(),packet,&old)==CJ_UNSUPPORTED);
        auto many=pcapng(le); many.resize(28);
        std::vector<uint8_t> idb; add(idb,1,4,le); add(idb,20,4,le); add(idb,1,2,le); add(idb,0,2,le); add(idb,65535,4,le); add(idb,20,4,le);
        for (int i=0;i<256;++i) many.insert(many.end(),idb.begin(),idb.end());
        Seen dummy; assert(cj_read_capture(many.data(),many.size(),packet,&dummy)==CJ_OK);
        many.insert(many.end(),idb.begin(),idb.end());
        assert(cj_read_capture(many.data(),many.size(),packet,&dummy)==CJ_UNSUPPORTED);
        auto simple=pcapng(le); simple.resize(48);
        add(simple,3,4,le); add(simple,20,4,le); add(simple,3,4,le);
        simple.insert(simple.end(),{1,2,3,0}); add(simple,20,4,le);
        Seen sp; untimed=0;
        assert(cj_read_capture_count(simple.data(),simple.size(),packet,&sp,&untimed)==CJ_OK);
        assert(sp.count==1 && std::isnan(sp.time) && untimed==1);
    }
    { auto x=pcapng(); size_t count=9;
      assert(cj_read_capture_count(x.data(),x.size(),stop_packet,nullptr,&count)==77 && count==0);
      assert(cj_read_capture_count(x.data(),x.size(),stop_packet,nullptr,nullptr)==CJ_BAD_INPUT); }
    { auto a=pcapng(true), b=pcapng(false); a.insert(a.end(),b.begin(),b.end());
      Seen both; assert(cj_read_capture(a.data(),a.size(),packet,&both)==CJ_OK);
      assert(both.count==2 && std::abs(both.time-7.5)<1e-12); }
    { auto x=classic(true,false); x[0]=0; Seen bad; assert(cj_read_capture(x.data(),x.size(),packet,&bad)==CJ_BAD_INPUT); }
    { uint32_t seed=42; for (size_t n=0;n<256;++n) {
        std::vector<uint8_t> x(n+1); for (auto &b:x) { seed=seed*1664525u+1013904223u; b=uint8_t(seed>>24); }
        Seen bad; assert(cj_read_capture(x.data(),n,packet,&bad)!=CJ_OK);
    }}
    { auto fixture = cyclejitter::planted::make_capture(); PlantedSeen found;
      assert(cj_read_capture(fixture.bytes.data(), fixture.bytes.size(), planted_packet, &found) == CJ_OK);
      assert(found.pn[0] == 30000 && found.pn[1] == 14997 && found.losses == 3);
      assert(found.io == 6000 && found.modbus == 58 && found.background == fixture.truth.background_frame_count);
      for (size_t i=0;i<4;++i) {
          std::vector<double> gaps; const auto &times=found.times[i];
          for (size_t j=1;j<times.size();++j) gaps.push_back(times[j]-times[j-1]);
          cjml_period_result result{};
          assert(cjml_find_period(gaps.data(),gaps.size(),nullptr,&result)==CJML_OK);
          assert(result.cyclic && std::abs(result.period-fixture.truth.flows[i].period_seconds) < fixture.truth.flows[i].period_seconds*0.01);
      } }
    { auto x = classic(true, false); x[36] = 7; int values[3]{};
      assert(cj_read_capture(x.data(), x.size(), metadata_packet, values) == CJ_OK);
      assert(values[0] == 3 && values[1] == 7 && values[2] == -1); }
    { auto x = pcapng(); std::vector<uint8_t> option;
      add(option, 13, 2, true); add(option, 1, 2, true); option.insert(option.end(), {32,0,0,0});
      x.insert(x.begin()+44, option.begin(), option.end()); x[32] = 28; x[52] = 28;
      int values[3]{}; assert(cj_read_capture(x.data(), x.size(), metadata_packet, values) == CJ_OK);
      assert(values[0] == 3 && values[1] == 3 && values[2] == 4); }
    { using namespace dissect_test; auto f = ethernet(kDst, kSrc, 0x8892);
      f.insert(f.end(), {0, 1, 0x12, 0x34, 4, 0, 0xaa, 0xbb, 0xcc, 0xdd}); cj_frame frame{};
      assert(cj_dissect_frame_meta(1, f.data(), f.size(), f.size(), 4, 0, &frame) == CJ_OK && frame.has_cycle_counter && frame.cycle_counter == 0x1234);
      assert(cj_dissect_frame_meta(1, f.data(), f.size()-4, f.size(), 4, 0, &frame) == CJ_OK && !frame.has_cycle_counter);
      assert(cj_dissect_frame_meta(1, f.data(), f.size(), f.size(), -1, 0, &frame) == CJ_OK && !frame.has_cycle_counter); }
    { using namespace dissect_test; auto x = classic(true, false); x.resize(24);
      auto ip6 = ethernet(kDst, kSrc, 0x86dd); ip6.insert(ip6.end(), 40, 0); ip6[14] = 0x60;
      auto frag = ipv4(kDst, kSrc, kClientIp, kServerIp, 17, 0, 0, 0x2000);
      for (const auto &frame : {ip6, frag}) {
          add(x, 1, 4, true); add(x, 0, 4, true); add(x, uint32_t(frame.size()), 4, true);
          add(x, uint32_t(frame.size()), 4, true); x.insert(x.end(), frame.begin(), frame.end());
      }
      int values[3]{}; cj_capture_summary summary{};
      assert(cj_read_capture_summary(x.data(), x.size(), metadata_packet, values, &summary) == CJ_OK);
      assert(summary.seen_not_analysed == 2 && summary.untimed_packets == 0); }
    test_learning();
    test_dissect();
    test_contract();
    std::puts("all kernel tests passed");
}
