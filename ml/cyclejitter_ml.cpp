/* cyclejitter_ml.cpp - implementation of the learning kernels documented in
 * cyclejitter_ml.h. C++17, no exceptions across the extern "C" boundary,
 * no RTTI needed, deterministic, caller-allocated outputs.
 *
 * Yunus Emre Vurgun & Fable 5.2 - MIT licence.
 *
 * The k-means used here follows the deterministic Lloyd scheme specified in
 * plantbench/include/plb_stats.h (mid-point initialisation, lower-index tie
 * break, farthest-point reseed of empty clusters) and is written locally in
 * ml/ so this stage needs no link against plantbench's C objects.
 */

#include "cyclejitter_ml.h"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <utility>
#include <vector>

namespace {

constexpr double kNaN = std::numeric_limits<double>::quiet_NaN();

bool is_finite(double x) { return std::isfinite(x); }

bool in_range(double x, double low, double high) {
    return is_finite(x) && x >= low && x <= high;
}

/* Nearest multiple m >= 1 of period to g. */
int64_t nearest_multiple(double g, double period) {
    const double r = std::floor(g / period + 0.5);
    if (!is_finite(r) || r < 1.0) return 1;
    if (r > 1e15) return INT64_MAX;  /* defined cast; always fails m <= max_multiple */
    return static_cast<int64_t>(r);
}

/* Return the nearest allowed multiple whose relative band contains g. */
int32_t covered_multiple(double g, double c, double near_tol, int32_t max_multiple) {
    int32_t best = 0;
    double best_distance = std::numeric_limits<double>::infinity();
    for (int32_t m = 1; m <= max_multiple; ++m) {
        const double target = static_cast<double>(m) * c;
        const double d = std::fabs(g - target);
        if (d <= near_tol * target && d < best_distance) { best = m; best_distance = d; }
    }
    return best;
}
bool covered(double g, double c, double near_tol, int32_t max_multiple) {
    return covered_multiple(g, c, near_tol, max_multiple) != 0;
}

/* Counter evidence takes precedence over the gap estimate. */
int32_t loss_cycles(double gap, double period, int64_t counter, const cjml_params &p, int32_t &evidence) {
    evidence = -1;
    if (counter >= 1) {
        if (counter >= 2) { evidence = CJML_EVIDENCE_COUNTER; return static_cast<int32_t>(counter); }
        return 0;
    }
    const int64_t m = nearest_multiple(gap, period);
    if (m >= 2 && m <= p.max_multiple &&
        std::fabs(gap - static_cast<double>(m) * period) <= p.near_tol * period) {
        evidence = CJML_EVIDENCE_GAP; return static_cast<int32_t>(m);
    }
    return 0;
}

/* Deviation of a gap from its nearest multiple, for jitter and episodes. */
double deviation(double g, double period) {
    const int64_t m = nearest_multiple(g, period);
    return std::fabs(g - static_cast<double>(m) * period);
}

/* Quantile of a sorted ascending array, R type 7 (numpy default). */
double quantile_sorted(const double *s, size_t m, double q) {
    if (m == 0) return kNaN;
    if (m == 1) return s[0];
    const double h = q * static_cast<double>(m - 1);
    const size_t lo = static_cast<size_t>(h);
    if (lo + 1 >= m) return s[m - 1];
    const double frac = h - static_cast<double>(lo);
    return s[lo] + frac * (s[lo + 1] - s[lo]);
}

/* Deterministic 1-D Lloyd k-means following the plb_stats.h contract:
 * mid-point initialisation, ties to the lower-numbered cluster, empty
 * clusters reseeded at the point farthest from any centroid (first such
 * point in input order), stop when max centroid movement <= tol.
 * Input is guaranteed finite and non-empty by the caller. Centroids are
 * returned ascending with matching counts; assign maps each point. */
void kmeans_1d(const double *x, size_t n, size_t k, double tol,
               std::vector<double> &centroids, std::vector<int64_t> &counts,
               std::vector<int32_t> &assign) {
    double vmin = x[0], vmax = x[0];
    for (size_t i = 1; i < n; ++i) {
        if (x[i] < vmin) vmin = x[i];
        if (x[i] > vmax) vmax = x[i];
    }
    centroids.assign(k, 0.0);
    for (size_t j = 0; j < k; ++j) {
        centroids[j] = vmin + (vmax - vmin) * (2.0 * static_cast<double>(j) + 1.0) /
                                   (2.0 * static_cast<double>(k));
    }
    assign.assign(n, 0);
    counts.assign(k, 0);

    const size_t max_iter = 100;
    for (size_t iter = 0; iter < max_iter; ++iter) {
        for (size_t j = 0; j < k; ++j) counts[j] = 0;
        for (size_t i = 0; i < n; ++i) {
            size_t best = 0;
            double bestd = std::fabs(x[i] - centroids[0]);
            for (size_t j = 1; j < k; ++j) {
                const double d = std::fabs(x[i] - centroids[j]);
                if (d < bestd) { best = j; bestd = d; }  /* ties: lower j */
            }
            assign[i] = static_cast<int32_t>(best);
            ++counts[best];
        }
        std::vector<double> sum(k, 0.0);
        for (size_t i = 0; i < n; ++i) sum[static_cast<size_t>(assign[i])] += x[i];
        double max_move = 0.0;
        for (size_t j = 0; j < k; ++j) {
            if (counts[j] == 0) continue;
            const double m = sum[j] / static_cast<double>(counts[j]);
            max_move = std::max(max_move, std::fabs(m - centroids[j]));
            centroids[j] = m;
        }
        for (size_t j = 0; j < k; ++j) {
            if (counts[j] != 0) continue;
            size_t far = 0;
            double fard = -1.0;
            for (size_t i = 0; i < n; ++i) {
                double d = std::fabs(x[i] - centroids[0]);
                for (size_t q = 1; q < k; ++q)
                    d = std::min(d, std::fabs(x[i] - centroids[q]));
                if (d > fard) { fard = d; far = i; }
            }
            centroids[j] = x[far];
            max_move = std::max(max_move, fard);
        }
        if (max_move <= tol) break;
    }

    /* Final assignment consistent with the returned centroids. */
    for (size_t j = 0; j < k; ++j) counts[j] = 0;
    for (size_t i = 0; i < n; ++i) {
        size_t best = 0;
        double bestd = std::fabs(x[i] - centroids[0]);
        for (size_t j = 1; j < k; ++j) {
            const double d = std::fabs(x[i] - centroids[j]);
            if (d < bestd) { best = j; bestd = d; }
        }
        assign[i] = static_cast<int32_t>(best);
        ++counts[best];
    }
    /* Sort centroids ascending, carry counts, remap assignments. */
    std::vector<size_t> order(k);
    for (size_t i = 0; i < k; ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        if (centroids[a] != centroids[b]) return centroids[a] < centroids[b];
        return a < b;
    });
    std::vector<double> cs(k);
    std::vector<int64_t> cn(k);
    std::vector<int32_t> remap(k);
    for (size_t i = 0; i < k; ++i) {
        cs[i] = centroids[order[i]];
        cn[i] = counts[order[i]];
        remap[order[i]] = static_cast<int32_t>(i);
    }
    for (size_t i = 0; i < n; ++i) assign[i] = remap[static_cast<size_t>(assign[i])];
    centroids = std::move(cs);
    counts = std::move(cn);
}

/* Exact 1-D silhouette: sorted members and prefix sums make each
 * cluster-distance sweep linear after sorting. Singletons contribute zero. */
double silhouette_centroid(const double *x, size_t n,
                           const std::vector<double> &centroids,
                           const std::vector<int32_t> &assign) {
    const size_t k = centroids.size();
    if (k < 2 || n == 0) return 0.0;
    std::vector<std::pair<double, size_t>> sorted;
    sorted.reserve(n);
    std::vector<size_t> counts(k, 0);
    for (size_t i = 0; i < n; ++i) {
        sorted.push_back({x[i], static_cast<size_t>(assign[i])});
        ++counts[static_cast<size_t>(assign[i])];
    }
    std::sort(sorted.begin(), sorted.end());
    std::vector<double> totals(k, 0.0), left_sum(k, 0.0);
    std::vector<size_t> left_count(k, 0);
    for (const auto &v : sorted) totals[v.second] += v.first;
    double total = 0.0;
    for (const auto &v : sorted) {
        const size_t own = v.second;
        if (counts[own] > 1) {
            double a = 0.0, b = std::numeric_limits<double>::infinity();
            for (size_t j = 0; j < k; ++j) {
                if (!counts[j]) continue;
                const double sum = v.first * static_cast<double>(left_count[j]) - left_sum[j] +
                    (totals[j] - left_sum[j]) - v.first * static_cast<double>(counts[j] - left_count[j]);
                if (j == own) a = sum / static_cast<double>(counts[j] - 1);
                else b = std::min(b, sum / static_cast<double>(counts[j]));
            }
            const double denom = std::max(a, b);
            if (is_finite(b) && denom > 0.0) total += (b - a) / denom;
        }
        ++left_count[own];
        left_sum[own] += v.first;
    }
    return total / static_cast<double>(n);
}

int32_t validate_params(const cjml_params *in, cjml_params &p) {
    if (in) p = *in; else cjml_default_params(&p);
    if (!in_range(p.cyclic_share, 0.05, 1.0)) return CJML_ERR_ARG;
    if (!in_range(p.near_tol, 0.01, 1.0)) return CJML_ERR_ARG;
    if (!in_range(p.unsteady_p99_frac, 0.0, 100.0)) return CJML_ERR_ARG;
    if (!in_range(p.unsteady_share_frac, 0.0, 1.0)) return CJML_ERR_ARG;
    if (!in_range(p.episode_mads, 0.0, 100.0)) return CJML_ERR_ARG;
    if (p.max_multiple < 1 || p.max_multiple > 16) return CJML_ERR_ARG;
    if (p.k_max < 1 || p.k_max > CJML_MAX_K) return CJML_ERR_ARG;
    if (p.min_gaps < 1 || p.min_gaps > static_cast<int32_t>(CJML_MAX_N)) return CJML_ERR_ARG;
    if (p.window_cycles < 1 || p.window_cycles > 100000) return CJML_ERR_ARG;
    if (p.counter_max_delta < 2 || p.counter_max_delta > 1000000000LL) return CJML_ERR_ARG;
    return CJML_OK;
}

/* gaps[0..n): finite, > 0, n <= CJML_MAX_N. */
int32_t validate_gaps(const double *gaps, size_t n) {
    if (n == 0) return CJML_ERR_NODATA;
    if (gaps == nullptr) return CJML_ERR_NULL;
    if (n > CJML_MAX_N) return CJML_ERR_ARG;
    for (size_t i = 0; i < n; ++i)
        if (!is_finite(gaps[i]) || gaps[i] <= 0.0) return CJML_ERR_ARG;
    return CJML_OK;
}

} // namespace

extern "C" {

void cjml_default_params(cjml_params *p) {
    if (p == nullptr) return;
    p->cyclic_share = 0.80;
    p->near_tol = 0.25;
    p->unsteady_p99_frac = 0.10;
    p->unsteady_share_frac = 0.02;
    p->episode_mads = 6.0;
    p->max_multiple = 4;
    p->k_max = 3;
    p->min_gaps = 8;
    p->window_cycles = 50;
    p->counter_max_delta = 1000;
}

int32_t cjml_check_params(const cjml_params *params) {
    try {
        cjml_params p;
        return validate_params(params, p);
    } catch (...) {
        return CJML_ERR_INTERNAL;
    }
}

int32_t cjml_find_period(const double *gaps, size_t n,
                         const cjml_params *params,
                         cjml_period_result *out) {
    try {
        if (out == nullptr) return CJML_ERR_NULL;
        int32_t st = validate_gaps(gaps, n);
        if (st != CJML_OK) return st;
        cjml_params p;
        st = validate_params(params, p);
        if (st != CJML_OK) return st;
        if (n < static_cast<size_t>(p.min_gaps)) return CJML_ERR_NODATA;

        double vmin = gaps[0], vmax = gaps[0];
        for (size_t i = 1; i < n; ++i) {
            if (gaps[i] < vmin) vmin = gaps[i];
            if (gaps[i] > vmax) vmax = gaps[i];
        }
        const bool flat = (vmax - vmin) <= 1e-12 * std::fabs(vmax);

        const size_t k_hi = flat ? 1 : static_cast<size_t>(p.k_max);
        const double tol = flat ? 0.0 : 1e-9 * (vmax - vmin);
        double best_sil = -2.0;
        size_t best_k = 1;
        std::vector<double> best_cent;
        std::vector<int64_t> best_counts;

        for (size_t k = 1; k <= k_hi; ++k) {
            std::vector<double> centroids;
            std::vector<int64_t> counts;
            std::vector<int32_t> assign;
            kmeans_1d(gaps, n, k, tol, centroids, counts, assign);
            const double sil = silhouette_centroid(gaps, n, centroids, assign);
            if (sil > best_sil) {  /* strict >: ties keep the smaller k */
                best_sil = sil;
                best_k = k;
                best_cent = std::move(centroids);
                best_counts = std::move(counts);
            }
        }

        /* Pick the centroid with the highest coverage; ties the smaller. */
        double best_cov = -1.0;
        double best_cand = best_cent[0];
        for (size_t j = 0; j < best_k; ++j) {
            size_t hits = 0;
            for (size_t i = 0; i < n; ++i)
                if (covered(gaps[i], best_cent[j], p.near_tol, p.max_multiple))
                    ++hits;
            const double cov = static_cast<double>(hits) / static_cast<double>(n);
            if (cov > best_cov) { best_cov = cov; best_cand = best_cent[j]; }
        }

        /* Refine: mean of g/m over the covered gaps, then re-cover. */
        double sum = 0.0;
        size_t hits = 0;
        for (size_t i = 0; i < n; ++i) {
            const int32_t m = covered_multiple(gaps[i], best_cand, p.near_tol, p.max_multiple);
            if (m) {
                sum += gaps[i] / static_cast<double>(m);
                ++hits;
            }
        }
        double period = best_cand;
        if (hits > 0) {
            const double refined = sum / static_cast<double>(hits);
            if (is_finite(refined) && refined > 0.0) period = refined;
        }

        hits = 0;
        for (size_t i = 0; i < n; ++i)
            if (covered(gaps[i], period, p.near_tol, p.max_multiple)) ++hits;
        const double share = static_cast<double>(hits) / static_cast<double>(n);

        out->period = period;
        out->cyclic_share = share;
        out->silhouette = best_sil;
        for (size_t j = 0; j < CJML_MAX_K; ++j) {
            out->centroids[j] = j < best_k ? best_cent[j] : 0.0;
            out->cluster_counts[j] = j < best_k ? static_cast<int32_t>(best_counts[j]) : 0;
        }
        out->k = static_cast<int32_t>(best_k);
        out->cyclic = share >= p.cyclic_share ? 1 : 0;
        return CJML_OK;
    } catch (const std::bad_alloc &) {
        return CJML_ERR_ALLOC;
    } catch (...) {
        return CJML_ERR_INTERNAL;
    }
}

int32_t cjml_jitter_stats(const double *gaps, size_t n, double period,
                          const cjml_params *params,
                          cjml_jitter_result *out) {
    try {
        if (out == nullptr) return CJML_ERR_NULL;
        int32_t st = validate_gaps(gaps, n);
        if (st != CJML_OK) return st;
        if (!is_finite(period) || period <= 0.0) return CJML_ERR_ARG;
        cjml_params p;
        st = validate_params(params, p);
        if (st != CJML_OK) return st;

        std::vector<double> dev(n);
        double max_dev = 0.0;
        size_t over25 = 0, over50 = 0;
        for (size_t i = 0; i < n; ++i) {
            const double d = std::fabs(gaps[i] - period);
            dev[i] = d;
            if (d > max_dev) max_dev = d;
            if (d > 0.25 * period) ++over25;
            if (d > 0.50 * period) ++over50;
        }
        std::sort(dev.begin(), dev.end());
        out->p50_dev = quantile_sorted(dev.data(), n, 0.50);
        out->p99_dev = quantile_sorted(dev.data(), n, 0.99);
        out->max_dev = max_dev;
        out->share_over_25 = static_cast<double>(over25) / static_cast<double>(n);
        out->share_over_50 = static_cast<double>(over50) / static_cast<double>(n);
        out->n_used = n;
        out->p99_frac = out->p99_dev / period;
        return CJML_OK;
    } catch (const std::bad_alloc &) {
        return CJML_ERR_ALLOC;
    } catch (...) {
        return CJML_ERR_INTERNAL;
    }
}

int32_t cjml_counter_deltas(const uint32_t *counters, size_t n, uint32_t modulus,
                            const cjml_params *params, int64_t *deltas) {
    try {
        if (counters == nullptr || deltas == nullptr) return CJML_ERR_NULL;
        if (n < 2) return CJML_ERR_NODATA;
        if (n > CJML_MAX_N) return CJML_ERR_ARG;
        if (modulus < 2) return CJML_ERR_ARG;
        cjml_params p;
        int32_t st = validate_params(params, p);
        if (st != CJML_OK) return st;
        for (size_t i = 0; i < n; ++i)
            if (counters[i] >= modulus) return CJML_ERR_ARG;
        for (size_t i = 0; i + 1 < n; ++i) {
            int64_t d;
            if (counters[i + 1] >= counters[i]) {
                d = static_cast<int64_t>(counters[i + 1] - counters[i]);
            } else {
                d = static_cast<int64_t>(counters[i + 1]) +
                    static_cast<int64_t>(modulus) - static_cast<int64_t>(counters[i]);
            }
            deltas[i] = d < 1 ? -1 : d;
        }
        return CJML_OK;
    } catch (const std::bad_alloc &) {
        return CJML_ERR_ALLOC;
    } catch (...) {
        return CJML_ERR_INTERNAL;
    }
}

int32_t cjml_losses(const double *gaps, size_t n, double period,
                    const int64_t *counter_deltas, const cjml_params *params,
                    cjml_losses_result *out,
                    cjml_loss_event *events, size_t events_cap,
                    size_t *events_written) {
    try {
        if (out == nullptr) return CJML_ERR_NULL;
        int32_t st = validate_gaps(gaps, n);
        if (st != CJML_OK) return st;
        if (!is_finite(period) || period <= 0.0) return CJML_ERR_ARG;
        cjml_params p;
        st = validate_params(params, p);
        if (st != CJML_OK) return st;
        if (counter_deltas != nullptr) {
            for (size_t i = 0; i < n; ++i)
                if (counter_deltas[i] < -1 || counter_deltas[i] > p.counter_max_delta)
                    return CJML_ERR_ARG;
        }

        cjml_losses_result res;
        res.lost_total = 0;
        res.lost_by_gap = 0;
        res.lost_by_counter = 0;
        res.n_events = 0;
        res.counter_unknown = 0;

        size_t stored = 0;
        for (size_t i = 0; i < n; ++i) {
            int32_t evidence;
            const int64_t counter = counter_deltas ? counter_deltas[i] : -1;
            if (counter_deltas && counter < 1) ++res.counter_unknown;
            const int32_t cycles = loss_cycles(gaps[i], period, counter, p, evidence);
            if (evidence < 0) continue;
            const int32_t lost = cycles - 1;
            ++res.n_events;
            if (evidence == CJML_EVIDENCE_COUNTER) res.lost_by_counter += lost;
            else res.lost_by_gap += lost;
            res.lost_total += lost;
            if (events != nullptr && stored < events_cap) {
                events[stored].gap_index = i;
                events[stored].cycles = cycles;
                events[stored].lost = lost;
                events[stored].evidence = evidence;
                ++stored;
            }
        }
        if (events != nullptr && res.n_events > events_cap) {
            if (events_written) *events_written = res.n_events;
            return CJML_ERR_CAP;  /* ignore every out-param of this call */
        }
        *out = res;
        if (events_written) *events_written = stored;
        return CJML_OK;
    } catch (const std::bad_alloc &) {
        return CJML_ERR_ALLOC;
    } catch (...) {
        return CJML_ERR_INTERNAL;
    }
}

int32_t cjml_episodes(const double *gaps, const double *gap_start, size_t n,
                      double period, const int64_t *counter_deltas, const cjml_params *params,
                      cjml_window_stat *windows, size_t windows_cap,
                      size_t *windows_written,
                      cjml_episode *episodes, size_t episodes_cap,
                      size_t *episodes_written) {
    try {
        int32_t st = validate_gaps(gaps, n);
        if (st != CJML_OK) return st;
        if (gap_start == nullptr) return CJML_ERR_NULL;
        if (!is_finite(period) || period <= 0.0) return CJML_ERR_ARG;
        for (size_t i = 0; i < n; ++i) {
            if (!is_finite(gap_start[i])) return CJML_ERR_ARG;
            if (i > 0 && gap_start[i] < gap_start[i - 1]) return CJML_ERR_ARG;
        }
        cjml_params p;
        st = validate_params(params, p);
        if (st != CJML_OK) return st;

        if (counter_deltas != nullptr) {
            for (size_t i = 0; i < n; ++i)
                if (counter_deltas[i] < -1 || counter_deltas[i] > p.counter_max_delta)
                    return CJML_ERR_ARG;
        }
        const double window_duration = static_cast<double>(p.window_cycles) * period;
        if (!is_finite(window_duration) || window_duration <= 0.0) return CJML_ERR_ARG;
        const size_t nw = n;
        if (nw > CJML_MAX_WINDOWS) return CJML_ERR_NODATA;
        if (windows_written) *windows_written = nw;
        if (windows != nullptr && nw > windows_cap) return CJML_ERR_CAP;

        std::vector<double> bucket_med(nw, kNaN);
        std::vector<double> bucket_start(nw, 0.0);
        std::vector<double> bucket_end(nw, 0.0);
        std::vector<size_t> bucket_ng(nw, 0);
        std::vector<int32_t> bucket_loss(nw, 0);
        std::vector<double> scratch;
        size_t hi = 0;
        std::vector<size_t> window_hi(nw);
        for (size_t w = 0; w < nw; ++w) {
            const size_t lo = w;
            while (hi < n && gap_start[hi] - gap_start[lo] < window_duration) ++hi;
            window_hi[w] = hi;
            scratch.clear();
            for (size_t i = lo; i < hi; ++i) {
                scratch.push_back(deviation(gaps[i], period));
                int32_t evidence;
                if (loss_cycles(gaps[i], period, counter_deltas ? counter_deltas[i] : -1, p, evidence) >= 2)
                    ++bucket_loss[w];
            }
            bucket_ng[w] = hi - lo;
            bucket_start[w] = gap_start[lo];
            bucket_end[w] = gap_start[lo] + window_duration;
            std::sort(scratch.begin(), scratch.end());
            bucket_med[w] = quantile_sorted(scratch.data(), scratch.size(), 0.50);
        }

        /* Flag threshold over the buckets' own median values. */
        std::vector<double> vals;
        for (size_t w = 0; w < nw; ++w)
            if (bucket_ng[w] > 0) vals.push_back(bucket_med[w]);
        std::sort(vals.begin(), vals.end());
        double med_all = kNaN, mad_all = 0.0;
        if (!vals.empty()) {
            med_all = quantile_sorted(vals.data(), vals.size(), 0.50);
            std::vector<double> absdev(vals.size());
            for (size_t i = 0; i < vals.size(); ++i)
                absdev[i] = std::fabs(vals[i] - med_all);
            std::sort(absdev.begin(), absdev.end());
            mad_all = quantile_sorted(absdev.data(), absdev.size(), 0.50);
        }
        const bool jitter_flag_on = is_finite(med_all);

        std::vector<uint8_t> flagged(nw, 0);
        for (size_t w = 0; w < nw; ++w) {
            int f = 0;
            if (bucket_ng[w] > 0) {
                if (bucket_loss[w] > 0) f = 1;
                if (jitter_flag_on && bucket_med[w] > med_all + p.episode_mads * mad_all)
                    f = 1;
            }
            flagged[w] = static_cast<uint8_t>(f);
            if (windows != nullptr) {
                windows[w].start = bucket_start[w];
                windows[w].end = bucket_end[w];
                windows[w].n_gaps = bucket_ng[w];
                windows[w].med_dev = bucket_med[w];
                windows[w].losses = bucket_loss[w];
                windows[w].flagged = f;
            }
        }

        /* Merge flagged windows by time; count each covered loss only once. */
        std::vector<cjml_episode> found;
        size_t w = 0;
        while (w < nw) {
            if (!flagged[w]) { ++w; continue; }
            const size_t a = w;
            size_t b = w;
            double end = bucket_end[w];
            double worst = bucket_med[w];
            size_t covered_hi = window_hi[w];
            for (++w; w < nw && bucket_start[w] <= end; ++w) {
                if (!flagged[w]) continue;
                b = w;
                end = std::max(end, bucket_end[w]);
                worst = std::max(worst, bucket_med[w]);
                covered_hi = std::max(covered_hi, window_hi[w]);
            }
            int64_t losses = 0;
            for (size_t i = a; i < covered_hi; ++i) {
                int32_t evidence;
                const int32_t cycles = loss_cycles(gaps[i], period, counter_deltas ? counter_deltas[i] : -1, p, evidence);
                if (cycles >= 2) losses += cycles - 1;
            }
            found.push_back({bucket_start[a], end, static_cast<int32_t>(a),
                             static_cast<int32_t>(b), worst, losses, end - bucket_start[a]});
        }
        if (episodes_written) *episodes_written = found.size();
        if (episodes != nullptr && found.size() > episodes_cap) return CJML_ERR_CAP;
        if (episodes != nullptr) std::copy(found.begin(), found.end(), episodes);
        return CJML_OK;
    } catch (const std::bad_alloc &) {
        return CJML_ERR_ALLOC;
    } catch (...) {
        return CJML_ERR_INTERNAL;
    }
}

int32_t cjml_cluster_episodes(const cjml_episode *episodes,
                              const int32_t *flow_id, const int32_t *device_id,
                              size_t n, int32_t *cluster_of,
                              cjml_episode_cluster *clusters,
                              size_t clusters_cap, size_t *clusters_written) {
    try {
        if (clusters_written) *clusters_written = 0;
        if (n == 0) return CJML_OK;
        if (episodes == nullptr || flow_id == nullptr || device_id == nullptr ||
            cluster_of == nullptr)
            return CJML_ERR_NULL;
        if (n > CJML_MAX_N) return CJML_ERR_ARG;
        for (size_t i = 0; i < n; ++i)
            if (!is_finite(episodes[i].start) || !is_finite(episodes[i].end) ||
                episodes[i].end < episodes[i].start)
                return CJML_ERR_ARG;

        std::vector<size_t> order(n);
        for (size_t i = 0; i < n; ++i) order[i] = i;
        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
            if (episodes[a].start != episodes[b].start)
                return episodes[a].start < episodes[b].start;
            return a < b;
        });

        /* Connected components of the interval overlap graph: one sweep
         * over the sorted episodes records each component's slice. */
        std::vector<int32_t> comp(n, -1);
        std::vector<std::pair<size_t, size_t>> slices;
        size_t i = 0;
        while (i < n) {
            const size_t from = i;
            double run_end = episodes[order[i]].end;
            comp[order[i]] = static_cast<int32_t>(slices.size());
            ++i;
            while (i < n && episodes[order[i]].start <= run_end) {
                run_end = std::max(run_end, episodes[order[i]].end);
                comp[order[i]] = static_cast<int32_t>(slices.size());
                ++i;
            }
            slices.push_back({from, i});
        }
        for (size_t q = 0; q < n; ++q) cluster_of[q] = comp[q];

        const size_t ncomp = slices.size();
        if (clusters_written) *clusters_written = ncomp;
        if (clusters != nullptr && ncomp > clusters_cap) return CJML_ERR_CAP;

        if (clusters != nullptr) {
            std::vector<int32_t> ids;
            for (size_t c = 0; c < ncomp; ++c) {
                double cs = episodes[order[slices[c].first]].start;
                double ce = cs;
                ids.clear();
                std::vector<int32_t> dids;
                for (size_t q = slices[c].first; q < slices[c].second; ++q) {
                    const size_t e = order[q];
                    ce = std::max(ce, episodes[e].end);
                    ids.push_back(flow_id[e]);
                    if (device_id[e] >= 0) dids.push_back(device_id[e]);
                }
                std::sort(ids.begin(), ids.end());
                const int32_t nfl = static_cast<int32_t>(
                    std::unique(ids.begin(), ids.end()) - ids.begin());
                int32_t ndev;
                if (dids.empty()) {
                    ndev = -1;
                } else {
                    std::sort(dids.begin(), dids.end());
                    ndev = static_cast<int32_t>(
                        std::unique(dids.begin(), dids.end()) - dids.begin());
                }
                clusters[c].start = cs;
                clusters[c].end = ce;
                clusters[c].n_episodes = static_cast<int32_t>(slices[c].second - slices[c].first);
                clusters[c].n_flows = nfl;
                clusters[c].n_devices = ndev;
                clusters[c].recommendation = ndev < 0   ? CJML_REC_UNKNOWN
                                            : ndev >= 2 ? CJML_REC_NETWORK
                                                        : CJML_REC_DEVICE;
            }
        }
        return CJML_OK;
    } catch (const std::bad_alloc &) {
        return CJML_ERR_ALLOC;
    } catch (...) {
        return CJML_ERR_INTERNAL;
    }
}

int32_t cjml_rank_flows(const cjml_flow_metrics *flows, size_t n,
                        const cjml_params *params,
                        int32_t *grade, int32_t *order) {
    try {
        if (flows == nullptr || grade == nullptr || order == nullptr)
            return CJML_ERR_NULL;
        if (n == 0 || n > CJML_MAX_N) return CJML_ERR_ARG;
        cjml_params p;
        int32_t st = validate_params(params, p);
        if (st != CJML_OK) return st;

        for (size_t i = 0; i < n; ++i) {
            const cjml_flow_metrics &m = flows[i];
            if (!m.cyclic) { grade[i] = CJML_GRADE_NOT_CYCLIC; continue; }
            if (!is_finite(m.period) || m.period <= 0.0 || !is_finite(m.p99_dev) ||
                m.p99_dev < 0.0 || !is_finite(m.share_over_25) ||
                m.share_over_25 < 0.0 || m.share_over_25 > 1.0 ||
                m.losses < 0)
                return CJML_ERR_ARG;
            if (m.losses > 0) { grade[i] = CJML_GRADE_LOSING; continue; }
            if (m.p99_dev / m.period > p.unsteady_p99_frac ||
                m.share_over_25 > p.unsteady_share_frac) {
                grade[i] = CJML_GRADE_UNSTEADY;
            } else {
                grade[i] = CJML_GRADE_HEALTHY;
            }
        }

        for (size_t i = 0; i < n; ++i) order[i] = static_cast<int32_t>(i);
        std::stable_sort(order, order + n, [&](int32_t a, int32_t b) {
            const cjml_flow_metrics &ma = flows[a];
            const cjml_flow_metrics &mb = flows[b];
            if (ma.cyclic != mb.cyclic) return ma.cyclic > mb.cyclic;
            if (!ma.cyclic) return a < b;  /* non-cyclic keep input order */
            if (grade[a] != grade[b]) return grade[a] > grade[b];
            if (ma.losses != mb.losses) return ma.losses > mb.losses;
            const double fa = ma.p99_dev / ma.period, fb = mb.p99_dev / mb.period;
            if (fa != fb) return fa > fb;
            if (ma.share_over_25 != mb.share_over_25)
                return ma.share_over_25 > mb.share_over_25;
            return a < b;
        });
        return CJML_OK;
    } catch (const std::bad_alloc &) {
        return CJML_ERR_ALLOC;
    } catch (...) {
        return CJML_ERR_INTERNAL;
    }
}

} /* extern "C" */
