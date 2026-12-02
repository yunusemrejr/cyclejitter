/* cyclejitter_ml.h - learning code behind cyclejitter: period finding,
 * jitter statistics, frame-loss counting, jitter episodes, cross-flow
 * episode clustering and flow ranking.
 *
 * Yunus Emre Vurgun & Fable 5.2 - MIT licence.
 *
 * Boundary rules (extern "C"):
 *   - Plain pointers plus lengths, POD structs, caller-allocated outputs.
 *     Nothing allocated here is handed out and nothing is freed by the
 *     caller. Working memory is internal and bounded (see Limits).
 *   - No exception crosses the boundary: every function returns a status
 *     and catches everything it cannot turn into a code.
 *   - Status 0 (CJML_OK) means every requested output is valid; any other
 *     value means outputs may be partly written and must be ignored.
 *   - Deterministic: same input, same output, bit for bit. No randomness,
 *     no threading, fixed loop order, ties broken to the lower index.
 *   - Units: every time value is a finite double in one unit (seconds in
 *     cyclejitter). gaps[i] is the interval between two consecutive frames
 *     of one flow; gap_start[i] is the arrival time of the earlier frame.
 *
 * General input contract (every function):
 *   - Required pointers are non-NULL; a NULL where required is
 *     CJML_ERR_NULL, except an empty gap array returns CJML_ERR_NODATA.
 *   - gaps[] must be finite and > 0; gap_start[] finite and non-decreasing
 *     within a call. Any violation is CJML_ERR_ARG.
 *   - period must be finite and > 0 wherever it is an input.
 *   - params == NULL means cjml_default_params() values.
 *   - Input arrays must not alias output arrays.
 *   - Too little data is CJML_ERR_NODATA, never a silent zero.
 *   - A caller buffer that is too small is CJML_ERR_CAP; where a
 *     "*_written" out-param exists it is set to the needed count so the
 *     caller can retry with room.
 *
 * Limits: n (gaps, episodes, flows) <= CJML_MAX_N (1<<24). Window count is
 * derived from the data; more than CJML_MAX_WINDOWS (1<<20) windows is
 * CJML_ERR_NODATA (the caller should coarsen or split the capture).
 *
 * Methods (Stage 1, mirrors the brief):
 *   1. Period: inter-arrival times are clustered with 1-D k-means
 *      (Lloyd, deterministic mid-point init exactly as documented in
 *      plantbench plb_stats.h); k = 1..params.k_max, k chosen by mean
 *      silhouette width (the brief allows the gap statistic or the
 *      silhouette; the silhouette is used because it needs no reference
 *      sampling and stays bit-deterministic). Each cluster centroid is a
 *      period candidate: a gap g counts for candidate c when it lies in
 *      the band params.near_tol * m * c around a multiple m * c, m =
 *      1..params.max_multiple, so a flow whose gaps cluster at 1x and 2x
 *      is still recognised. The candidate with the highest coverage wins
 *      (ties: the smaller), and its value is refined to the mean of g/m
 *      over the gaps it covers (two passes). A flow is cyclic when the
 *      refined coverage >= params.cyclic_share.
 *   2. Jitter: per gap the absolute deviation d = |g - period|;
 *      median, 99th percentile (linear
 *      interpolation between order statistics, R type 7), maximum, and the
 *      share of gaps with d > 25% and d > 50% of the period.
 *   3. Losses: where a protocol counter delta is valid it counts exactly
 *      (delta - 1 missing frames, evidence = counter); otherwise a gap
 *      near m * period with m >= 2 counts m - 1 missing frames (evidence =
 *      gap). Both totals and per-gap events are reported.
 *   4. Episodes: a time window of window_cycles * period starts at each
 *      gap; its jitter value is the median deviation from the nearest
 *      multiple of the period. A window is flagged above the median plus
 *      episode_mads times MAD of the window values, or if it contains a
 *      reconciled loss. Overlapping flagged windows merge into an episode.
 *   5. Clustering: episodes from all flows whose time spans overlap form
 *      connected components (interval sweep, sorted by start). A component
 *      touching >= 2 devices suggests the network; a single-device
 *      component suggests that device or its cable; the caller words the
 *      recommendation, this layer only returns the counts.
 *   6. Ranking: each cyclic flow is graded with fixed thresholds (below)
 *      and flows are ordered worst first: grade, then losses, then p99
 *      deviation relative to the period, then the 25%-share, then index.
 *
 * Defaults (cjml_default_params, sources noted):
 *   cyclic_share          0.80  (brief: >= 80 % of gaps at a multiple)
 *   near_tol              0.25  (brief: within 25 % of the multiple)
 *   max_multiple          4     (brief: multiples 1 to 4)   range 1..16
 *   k_max                 3     (brief: k = 1 to 3)         range 1..3
 *   min_gaps              8     (below this no period is claimed; the CLI
 *                                default --min-frames 30 gives >= 29)
 *   window_cycles         50    (brief: window of 50 cycles) range 1..100000
 *   episode_mads          6.0   (brief: median + 6 MAD)
 *   unsteady_p99_frac     0.10  (tool threshold: p99 deviation above 10 %
 *                                of the period -> unsteady)
 *   unsteady_share_frac   0.02  (tool threshold: more than 2 % of gaps
 *                                deviating beyond 25 % of the period)
 *   counter_max_delta     1000  (a wrapped counter jump above this, or a
 *                                delta of 0, is treated as invalid -> -1)
 *
 * Grades (cjml_rank_flows output): 0 NOT_CYCLIC, 1 HEALTHY (no losses,
 * p99 <= unsteady_p99_frac * period and 25%-share <= unsteady_share_frac),
 * 2 UNSTEADY (no losses, either jitter threshold exceeded), 3 LOSING
 * (at least one lost frame by any evidence).
 */
#ifndef CYCLEJITTER_ML_H
#define CYCLEJITTER_ML_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CJML_ABI_VERSION 1

/* status codes (negative errors, matching core/cyclejitter_core.h) */
#define CJML_OK             0
#define CJML_ERR_NULL      (-1)  /* required pointer was NULL                  */
#define CJML_ERR_ARG       (-2)  /* bad length, non-finite or bad parameter    */
#define CJML_ERR_NODATA    (-3)  /* too little data for a result               */
#define CJML_ERR_DEGEN     (-4)  /* undefined on this data (flat, zero span)   */
#define CJML_ERR_CAP       (-5)  /* a caller buffer is too small               */
#define CJML_ERR_ALLOC     (-6)  /* out of internal working memory             */
#define CJML_ERR_INTERNAL  (-7)  /* unexpected internal failure                */

#define CJML_MAX_N       ((size_t)1u << 24) /* element cap for every input    */
#define CJML_MAX_WINDOWS ((size_t)1u << 20) /* bucket cap in cjml_episodes    */
#define CJML_MAX_K       3

/* Evidence used for a loss count. */
#define CJML_EVIDENCE_GAP     0 /* gap near m * period, m >= 2                */
#define CJML_EVIDENCE_COUNTER 1 /* protocol counter jumped by m               */

/* Cluster recommendation codes (caller turns them into wording). */
#define CJML_REC_UNKNOWN 0 /* an episode carried no device id                 */
#define CJML_REC_DEVICE  1 /* one device involved: device or its cable        */
#define CJML_REC_NETWORK 2 /* two or more devices: shared network path        */

/* Flow grades. */
#define CJML_GRADE_NOT_CYCLIC 0
#define CJML_GRADE_HEALTHY    1
#define CJML_GRADE_UNSTEADY   2
#define CJML_GRADE_LOSING     3

typedef struct {
    double cyclic_share;        /* fraction of gaps at a multiple -> cyclic   */
    double near_tol;            /* tolerance as a fraction of the period      */
    double unsteady_p99_frac;   /* p99 deviation / period -> unsteady         */
    double unsteady_share_frac; /* share of d > 25 % period -> unsteady       */
    double episode_mads;        /* bucket flag: median + this * MAD           */
    int32_t max_multiple;       /* largest gap/period multiple considered     */
    int32_t k_max;              /* largest k-means k tried                    */
    int32_t min_gaps;           /* fewest gaps before a period is claimed     */
    int32_t window_cycles;      /* cycles per episode bucket                 */
    int64_t counter_max_delta;  /* largest believable counter jump            */
} cjml_params;

/* Fills p with the documented defaults. NULL is ignored. */
void cjml_default_params(cjml_params *p);

/* Returns CJML_OK (0) when params is usable as-is (NULL passes: defaults are
 * used), CJML_ERR_ARG when a field is outside its range or not finite, and
 * CJML_ERR_INTERNAL when checking itself failed. Ranges, all inclusive:
 *   cyclic_share 0.05..1, near_tol 0.01..1, unsteady_p99_frac 0..100,
 *   unsteady_share_frac 0..1, episode_mads 0..100, max_multiple 1..16,
 *   k_max 1..CJML_MAX_K, min_gaps 1..CJML_MAX_N, window_cycles 1..100000,
 *   counter_max_delta 2..1000000000.
 * Provided for the CLI to pre-validate. */
int32_t cjml_check_params(const cjml_params *params);

/* ---- 1. period finding --------------------------------------------------- */

typedef struct {
    double period;             /* refined dominant-mode period, 0 if none     */
    double cyclic_share;       /* coverage of the chosen period at 1..4 * P   */
    double silhouette;         /* mean silhouette width of the chosen k       */
    double centroids[CJML_MAX_K];   /* ascending; unused slots 0             */
    int32_t cluster_counts[CJML_MAX_K]; /* members per centroid             */
    int32_t k;                 /* k-means k chosen                            */
    int32_t cyclic;            /* 1 when cyclic_share >= params.cyclic_share  */
} cjml_period_result;

/* Clusters gaps[0..n) and finds the fundamental period (method 1).
 * CJML_ERR_NODATA when n < params.min_gaps. A single distinct gap value
 * is legal and returns period = that value, k = 1, silhouette = 0,
 * cyclic = 1. Otherwise out holds the period, the coverage at
 * 1..max_multiple * P, the chosen k and its exact mean silhouette width
 * (singletons score zero), and cyclic == 1
 * when coverage >= cyclic_share. */
int32_t cjml_find_period(const double *gaps, size_t n,
                         const cjml_params *params,
                         cjml_period_result *out);

/* ---- 2. jitter statistics ------------------------------------------------- */

typedef struct {
    double p50_dev;            /* median absolute deviation from the period    */
    double p99_dev;            /* 99th percentile of the same (R type 7)      */
    double max_dev;            /* maximum of the same                         */
    double share_over_25;      /* share of gaps with d > 0.25 * period        */
    double share_over_50;      /* share of gaps with d > 0.50 * period        */
    size_t n_used;             /* gaps scored (== n)                          */
    double p99_frac;           /* p99_dev / period, pre-computed for ranking  */
} cjml_jitter_result;

/* Per-gap deviation d = |g - period|, then the summary above.
 * CJML_ERR_NODATA when n == 0. */
int32_t cjml_jitter_stats(const double *gaps, size_t n, double period,
                          const cjml_params *params,
                          cjml_jitter_result *out);

/* ---- 3. frame losses ------------------------------------------------------- */

/* Wrapped raw counter increments: deltas[i] = (counters[i+1] - counters[i])
 * mod modulus, for i in 0..n-2. Zero becomes -1 (unknown). The caller must
 * normalize ticks to frame cycles and reject ambiguous jumps before passing
 * them to cjml_losses or cjml_episodes; counter_max_delta applies to cycles.
 * modulus must be
 * >= 2 (16 bits = 65536, GOOSE 12-bit fields = 4096, EtherNet/IP = 65536).
 * deltas needs room for n - 1 values. */
int32_t cjml_counter_deltas(const uint32_t *counters, size_t n,
                            uint32_t modulus, const cjml_params *params,
                            int64_t *deltas);

typedef struct {
    size_t gap_index;          /* index into gaps[]                           */
    int32_t cycles;            /* m: the gap spans m periods                  */
    int32_t lost;              /* m - 1 frames missing here                   */
    int32_t evidence;          /* CJML_EVIDENCE_GAP or _COUNTER               */
} cjml_loss_event;

typedef struct {
    int64_t lost_total;        /* frames missing, all evidence                */
    int64_t lost_by_gap;
    int64_t lost_by_counter;
    size_t n_events;           /* loss events found (may exceed events_cap)   */
    int64_t counter_unknown;   /* gaps where the counter was -1, gap rule used */
} cjml_losses_result;

/* Counts losses (method 3). counter_deltas is nullable (all-gap evidence);
 * when supplied it must hold n values, one per gap, -1 where unknown.
 * events is nullable; events_written (nullable) receives the number filled.
 * When n_events > events_cap and events != NULL the call returns
 * CJML_ERR_CAP with *events_written == n_events (retry with room); every
 * out-param of this call must then be ignored. */
int32_t cjml_losses(const double *gaps, size_t n, double period,
                    const int64_t *counter_deltas, const cjml_params *params,
                    cjml_losses_result *out,
                    cjml_loss_event *events, size_t events_cap,
                    size_t *events_written);

/* ---- 4. episodes ------------------------------------------------------------ */

typedef struct {
    double start, end;         /* bucket time span                            */
    size_t n_gaps;             /* gaps starting inside the bucket             */
    double med_dev;            /* bucket jitter value (NaN if n_gaps == 0)    */
    int32_t losses;            /* loss events starting inside the bucket      */
    int32_t flagged;           /* 1 when jitter- or loss-flagged              */
} cjml_window_stat;

typedef struct {
    double start, end;         /* episode span, window_cycles units rounded   */
    int32_t window_first;      /* index of the first flagged bucket           */
    int32_t window_last;       /* index of the last flagged bucket (incl.)    */
    double worst_dev;          /* worst bucket median deviation in the span   */
    int64_t losses;            /* losses summed over the buckets              */
    double duration;           /* end - start                                 */
} cjml_episode;

/* A window starts at each gap time and spans window_cycles * period.
 * Flags windows above median + episode_mads * MAD, or containing losses,
 * and merges overlapping flagged windows. gap_start must be non-decreasing.
 * windows and episodes are nullable; *_written receives the required count.
 * A supplied buffer that is too small returns CJML_ERR_CAP. Empty input or
 * more than CJML_MAX_WINDOWS windows returns CJML_ERR_NODATA. */
int32_t cjml_episodes(const double *gaps, const double *gap_start, size_t n,
                      double period, const int64_t *counter_deltas, const cjml_params *params,
                      cjml_window_stat *windows, size_t windows_cap,
                      size_t *windows_written,
                      cjml_episode *episodes, size_t episodes_cap,
                      size_t *episodes_written);

/* ---- 5. cross-flow episode clustering ---------------------------------------- */

typedef struct {
    double start, end;         /* span of the whole component                 */
    int32_t n_episodes;
    int32_t n_flows;           /* distinct flow ids inside                    */
    int32_t n_devices;         /* distinct device ids inside (-1 = unknown)   */
    int32_t recommendation;    /* CJML_REC_* (method 5)                       */
} cjml_episode_cluster;

/* Groups episodes[0..n) whose time spans overlap (method 5). flow_id[i]
 * and device_id[i] name the owning flow/device per episode; device_id
 * entries may be -1 (unknown). cluster_of[i] receives the cluster index
 * of episode i (required when n > 0). Clusters are numbered in order of
 * their earliest episode start. clusters is nullable; when supplied and
 * clusters_cap < needed: CJML_ERR_CAP with *clusters_written = needed. */
int32_t cjml_cluster_episodes(const cjml_episode *episodes,
                              const int32_t *flow_id,
                              const int32_t *device_id, size_t n,
                              int32_t *cluster_of,
                              cjml_episode_cluster *clusters,
                              size_t clusters_cap, size_t *clusters_written);

/* ---- 6. ranking -------------------------------------------------------------- */

typedef struct {
    int32_t cyclic;            /* from cjml_period_result.cyclic              */
    double period;
    double p99_dev;            /* from cjml_jitter_result                     */
    double share_over_25;
    int64_t losses;            /* from cjml_losses_result.lost_total          */
} cjml_flow_metrics;

/* Grades grade[0..n) with the documented thresholds and writes order[0..n)
 * as flow indices worst first (method 6). Non-cyclic flows sort after all
 * cyclic ones, keeping their input order. */
int32_t cjml_rank_flows(const cjml_flow_metrics *flows, size_t n,
                        const cjml_params *params,
                        int32_t *grade, int32_t *order);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* CYCLEJITTER_ML_H */
