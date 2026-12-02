/* Yunus Emre Vurgun & Fable 5.2 — MIT licence. */
#ifndef CYCLEJITTER_LEARNING_TEST_HPP
#define CYCLEJITTER_LEARNING_TEST_HPP
#include "../ml/cyclejitter_ml.h"
#include <cassert>
#include <cmath>
#include <vector>

static void test_learning() {
    std::vector<double> gaps(100, 0.004);
    gaps[20] = 0.008; gaps[60] = 0.008;
    cjml_period_result period{};
    assert(cjml_find_period(gaps.data(),gaps.size(),nullptr,&period)==CJML_OK);
    assert(period.cyclic && std::abs(period.period-0.004)<0.00004);
    { double singleton[] = {1,1,1,1,1,1,1,10};
      cjml_params p; cjml_default_params(&p); p.k_max = 2;
      cjml_period_result r{};
      assert(cjml_find_period(singleton, 8, &p, &r) == CJML_OK);
      assert(r.k == 2 && std::abs(r.silhouette - 0.875) < 1e-12); }
    { std::vector<double> band(100, 1.0);
      band.insert(band.end(), 10, 2.4);
      cjml_period_result r{};
      assert(cjml_find_period(band.data(), band.size(), nullptr, &r) == CJML_OK);
      assert(r.cyclic_share == 1.0); }
    { std::vector<double> edge(10000, 1.0);
      edge.insert(edge.end(), {0.751, 0.749, 4.999, 5.001});
      cjml_params p; cjml_default_params(&p); p.k_max = 1; cjml_period_result r{};
      assert(cjml_find_period(edge.data(), edge.size(), &p, &r) == CJML_OK);
      assert(std::abs(r.cyclic_share - 10002.0 / 10004.0) < 1e-12); }
    cjml_jitter_result jitter{};
    assert(cjml_jitter_stats(gaps.data(),gaps.size(),0.004,nullptr,&jitter)==CJML_OK);
    assert(std::abs(jitter.max_dev-0.004)<1e-12);
    assert(std::abs(jitter.share_over_25-0.02)<1e-12);
    cjml_losses_result losses{}; cjml_loss_event events[4]; size_t count=0;
    assert(cjml_losses(gaps.data(),gaps.size(),0.004,nullptr,nullptr,&losses,events,4,&count)==CJML_OK);
    assert(losses.lost_total==2 && losses.lost_by_gap==2 && count==2);
    uint32_t counters[] = {65534,65535,0,2}; int64_t deltas[3];
    assert(cjml_counter_deltas(counters,4,65536,nullptr,deltas)==CJML_OK);
    assert(deltas[0]==1 && deltas[1]==1 && deltas[2]==2);
    { uint32_t ticks[] = {100, 1300}; int64_t raw[1];
      assert(cjml_counter_deltas(ticks, 2, 65536, nullptr, raw) == CJML_OK);
      assert(raw[0] == 1200); }
    { double g[] = {2.0, 1.3}; double t[] = {0.0, 10.0}; int64_t evidence[] = {1, 2};
      cjml_params p; cjml_default_params(&p); p.window_cycles = 1;
      cjml_losses_result result{}; cjml_window_stat w[2]{}; cjml_episode e[2]{}; size_t nw2 = 0, ne2 = 0;
      assert(cjml_losses(g, 2, 1.0, evidence, &p, &result, nullptr, 0, nullptr) == CJML_OK);
      assert(result.lost_total == 1); assert(result.lost_by_counter == 1); assert(result.lost_by_gap == 0);
      assert(cjml_episodes(g, t, 2, 1.0, evidence, &p, w, 2, &nw2, e, 2, &ne2) == CJML_OK);
      assert(w[1].losses == 1); assert(w[0].losses == 0);
      assert(ne2 == 1); assert(e[0].losses == 1); assert(e[0].start == 10.0); }
    cjml_flow_metrics flows[] = {{1,0.004,0,0,0},{1,0.004,0,0,2},{1,0.004,0.001,0.03,0},{0,0,0,0,0}};
    int32_t grades[4],order[4];
    assert(cjml_rank_flows(flows,4,nullptr,grades,order)==CJML_OK);
    assert(grades[0]==CJML_GRADE_HEALTHY && grades[1]==CJML_GRADE_LOSING && grades[2]==CJML_GRADE_UNSTEADY && order[0]==1 && order[3]==3);
    std::vector<double> edge_gaps(120, 1.0), starts(120);
    for (size_t i = 0; i < starts.size(); ++i) starts[i] = static_cast<double>(i);
    edge_gaps[49] = 2.0; edge_gaps[50] = 2.0;
    std::vector<cjml_window_stat> windows(120);
    std::vector<cjml_episode> found(120);
    size_t nw = 0, ne = 0;
    assert(cjml_episodes(edge_gaps.data(), starts.data(), starts.size(), 1.0, nullptr, nullptr,
                         windows.data(), windows.size(), &nw, found.data(), found.size(), &ne) == CJML_OK);
    assert(nw == 120 && ne == 1 && found[0].start <= 49 && found[0].end > 50 && found[0].losses == 2);
    assert(cjml_find_period(nullptr, 0, nullptr, &period) == CJML_ERR_NODATA);
    { std::vector<double> g(120, 1.0), t(120);
      for (size_t i = 0; i < t.size(); ++i) t[i] = double(i);
      g[10] = 2.0; g[100] = 2.0;
      cjml_params p; cjml_default_params(&p); p.window_cycles = 1;
      cjml_episode episodes[6]{}; int32_t flow[6], device[6], cluster_of[6];
      for (int d = 0; d < 3; ++d) {
          size_t written = 0;
          assert(cjml_episodes(g.data(), t.data(), g.size(), 1.0, nullptr, &p, nullptr, 0, nullptr,
                               episodes + d * 2, 2, &written) == CJML_OK);
          assert(written == 2 && episodes[d*2].start == 10.0 && episodes[d*2+1].start == 100.0);
          flow[d*2] = flow[d*2+1] = d; device[d*2] = device[d*2+1] = d;
      }
      cjml_episode_cluster clusters[6]{}; size_t count_clusters = 0;
      assert(cjml_cluster_episodes(episodes, flow, device, 6, cluster_of, clusters, 6, &count_clusters) == CJML_OK);
      assert(count_clusters == 2);
      for (int d = 0; d < 3; ++d) { assert(cluster_of[d*2] == 0); assert(cluster_of[d*2+1] == 1); }
      assert(clusters[0].n_devices == 3 && clusters[1].n_devices == 3);
      assert(clusters[0].recommendation == CJML_REC_NETWORK && clusters[1].recommendation == CJML_REC_NETWORK); }
}
#endif
