#include "src/transport/scheduler/xqc_scheduler_dp.h"
#include "src/transport/scheduler/xqc_scheduler_common.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_ctl.h"
#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DP_MAX_PATHS            16
#define DP_MAX_K                64
#define DP_MAX_PLAN_PKTS        (DP_MAX_PATHS * DP_MAX_K)
#define DP_MSG_CACHE_SIZE       32

#ifndef DP_TARGET_LOSS
#define DP_TARGET_LOSS          1e-4
#endif

#ifndef DP_TMAX_US
#define DP_TMAX_US              500000.0
#endif

#ifndef DP_MAX_PER_USED
#define DP_MAX_PER_USED         0
#endif

#define DP_BOUND_TOL            1e-12
#define DP_DOM_TOL              0.0

#define DP_LOSS_SLOPE           0.001   /* TODO: replace with Fig. 3 slope */
#define DP_MIN_LOSS             1e-6
#define DP_MAX_LOSS             0.999999
#define DP_DEFAULT_PKT_SZ       1200

#define DP_DISPATCH_MARGINAL    0
#define DP_DISPATCH_RR          1
#ifndef DP_DISPATCH_MODE
#define DP_DISPATCH_MODE        DP_DISPATCH_MARGINAL
#endif

typedef struct {
    double p[DP_MAX_PATHS][DP_MAX_K];
} dp_probs_t;

typedef struct {
    uint8_t     valid;
    uint16_t    msg_id;
    uint8_t     target_k;
    uint16_t    total_planned;
    uint16_t    fec_packets;
    uint8_t     use_fec;
    uint16_t    dispatch_cursor;
    uint8_t     num_paths;
    uint64_t    path_ids[DP_MAX_PATHS];
    uint8_t     planned[DP_MAX_PATHS];
    uint8_t     remaining[DP_MAX_PATHS];
    uint8_t     dispatch_slots[DP_MAX_PLAN_PKTS];
} xqc_dp_msg_plan_t;

typedef struct {
    xqc_log_t          *log;
    uint32_t            next_evict;
    xqc_dp_msg_plan_t   plans[DP_MSG_CACHE_SIZE];
} xqc_dp_sched_t;

typedef struct {
    int      count;
    int      cap;
    int      k;
    int     *used;
    double  *tails;
    uint8_t *splits;
} dp_frontier_t;

typedef struct {
    int    idx;
    int    used;
    double tail_sum;
} dp_sort_item_t;

static double
dp_gammainc_reg(double k, double z)
{
    if (z <= 0.0) return 0.0;
    if (k <= 0.0) return 1.0;

    if (z < k + 1.0) {
        double ap = k;
        double sum = 1.0 / k;
        double del = sum;
        for (int n = 1; n <= 200; n++) {
            ap += 1.0;
            del *= z / ap;
            sum += del;
            if (fabs(del) < fabs(sum) * 1e-14) break;
        }
        double res = sum * exp(-z + k * log(z) - lgamma(k));
        if (res < 0.0) res = 0.0;
        if (res > 1.0) res = 1.0;
        return res;
    }

    const double fpmin = 1e-300;
    double b = z + 1.0 - k;
    double c = 1.0 / fpmin;
    double d = 1.0 / b;
    double h = d;
    for (int i = 1; i <= 200; i++) {
        double an = -(double)i * ((double)i - k);
        b += 2.0;
        d = an * d + b;
        if (fabs(d) < fpmin) d = fpmin;
        c = b + an / c;
        if (fabs(c) < fpmin) c = fpmin;
        d = 1.0 / d;
        double del = d * c;
        h *= del;
        if (fabs(del - 1.0) < 1e-14) break;
    }
    double q = exp(-z + k * log(z) - lgamma(k)) * h;
    double res = (q < 1.0) ? (1.0 - q) : 0.0;
    if (res < 0.0) res = 0.0;
    if (res > 1.0) res = 1.0;
    return res;
}

/* TODO: verify get_cwnd callback and headroom vs raw cwnd */
static int
dp_get_path_pkt_cap(xqc_path_ctx_t *path, int pkt_sz, int target_k, int check_cwnd)
{
    if (!check_cwnd) {
        return target_k;
    }

    xqc_send_ctl_t *ctl = path->path_send_ctl;
    uint64_t cwnd = 0;

    if (ctl->ctl_cong_callback && ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd) {
        cwnd = ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(ctl->ctl_cong);
    }
    if (cwnd == 0) {
        return target_k;
    }

    uint64_t used = ctl->ctl_bytes_in_flight + path->path_schedule_bytes;
    uint64_t avail = (cwnd > used) ? (cwnd - used) : 0;
    int s = (pkt_sz > 0) ? pkt_sz : DP_DEFAULT_PKT_SZ;
    int cap_pkts = (int)(avail / (uint64_t)s);

    if (cap_pkts == 0 && avail > 0) {
        cap_pkts = 1;
    }
    if (cap_pkts > target_k) {
        cap_pkts = target_k;
    }
    return cap_pkts;
}

static void
dp_compute_path_drop_probs(xqc_path_ctx_t *path, int pkt_sz, int cap, double *out_probs)
{
    xqc_send_ctl_t *ctl = path->path_send_ctl;
    uint64_t bw_est = xqc_send_ctl_get_est_bw(ctl);
    int s = (pkt_sz > 0) ? pkt_sz : DP_DEFAULT_PKT_SZ;

    double raw_minrtt = (double)ctl->ctl_minrtt;
    double q_existing_us = 0.0;
    if (path->path_schedule_bytes > 0) {
        q_existing_us = (bw_est > 0)
                      ? ((double)path->path_schedule_bytes * 1e6) / (double)bw_est
                      : 1e6;
    }
    double pkt_tx_us = (bw_est > 0)
                     ? ((double)s * 1e6) / (double)bw_est
                     : 0.0;

    double mu_q = (double)ctl->ctl_srtt - raw_minrtt;
    double variance = (double)ctl->ctl_rttvar * (double)ctl->ctl_rttvar;
    if (mu_q < 1.0) mu_q = 1.0;
    if (variance < 1.0) variance = 1.0;

    double gamma_k = (mu_q * mu_q) / variance;
    double gamma_theta = variance / mu_q;

    double base_loss = (double)xqc_send_ctl_get_retrans_rate(ctl);
    if (base_loss < DP_MIN_LOSS) base_loss = DP_MIN_LOSS;
    if (base_loss > DP_MAX_LOSS) base_loss = DP_MAX_LOSS;

    for (int c = 0; c < cap; c++) {
        double p_loss = base_loss + (double)c * DP_LOSS_SLOPE;
        if (p_loss > DP_MAX_LOSS) p_loss = DP_MAX_LOSS;

        double d_min_c = raw_minrtt + q_existing_us + (double)(c + 1) * pkt_tx_us;
        double p_on_time = 0.0;
        if (DP_TMAX_US > d_min_c) {
            p_on_time = dp_gammainc_reg(gamma_k, (DP_TMAX_US - d_min_c) / gamma_theta);
        }

        double p_drop = 1.0 - (1.0 - p_loss) * p_on_time;
        if (p_drop < DP_MIN_LOSS) p_drop = DP_MIN_LOSS;
        if (p_drop > DP_MAX_LOSS) p_drop = DP_MAX_LOSS;

        if (c > 0 && p_drop < out_probs[c - 1]) {
            p_drop = out_probs[c - 1];
        }
        out_probs[c] = p_drop;
    }
}

static void
dp_survival(const double *p, int c, double *surv)
{
    surv[0] = 1.0;
    for (int i = 0; i < c; i++) {
        surv[i + 1] = surv[i] * (1.0 - p[i]);
    }
}

static double
dp_success(const dp_probs_t *probs, const int *cap, int m, const int *split, int k)
{
    double tail[DP_MAX_K + 1];
    double pmf[DP_MAX_K];
    double surv[DP_MAX_K + 1];

    memset(tail, 0, sizeof(double) * (size_t)(k + 1));
    tail[0] = 1.0;

    for (int j = 0; j < m; j++) {
        int c = split[j];
        if (c > cap[j]) c = cap[j];
        if (c > k) c = k;
        if (c <= 0) continue;

        dp_survival(probs->p[j], c, surv);
        for (int x = 0; x < k; x++) {
            pmf[x] = tail[x] - tail[x + 1];
        }
        for (int step = 1; step <= c; step++) {
            double sc = surv[step];
            for (int x = step; x <= k; x++) {
                tail[x] += sc * pmf[x - step];
            }
        }
    }

    return tail[k];
}

static int
dp_sum_split(const int *split, int m)
{
    int s = 0;
    for (int j = 0; j < m; j++) {
        s += split[j];
    }
    return s;
}

static void
dp_trim_split(const dp_probs_t *probs, const int *cap, int m, int *split, int k, double eps)
{
    double target = 1.0 - eps;
    for (int j = 0; j < m; j++) {
        while (split[j] > 0) {
            split[j]--;
            if (dp_success(probs, cap, m, split, k) < target) {
                split[j]++;
                break;
            }
        }
    }
}

static int
dp_greedy_split(const dp_probs_t *probs, const int *cap, int m, int k, double eps,
                int conditional, int *out_split)
{
    int order[DP_MAX_PATHS * DP_MAX_K];
    int cur[DP_MAX_PATHS];
    double alive[DP_MAX_PATHS];
    int total_cap = 0;

    for (int j = 0; j < m; j++) {
        cur[j] = 0;
        alive[j] = 1.0;
        total_cap += cap[j];
    }
    if (total_cap < k) {
        return 0;
    }

    for (int step = 0; step < total_cap; step++) {
        int best_j = -1;
        double best_score = DBL_MAX;
        for (int j = 0; j < m; j++) {
            if (cur[j] < cap[j]) {
                double cond = probs->p[j][cur[j]];
                double score = conditional ? cond : (1.0 - alive[j] * (1.0 - cond));
                if (score < best_score) {
                    best_score = score;
                    best_j = j;
                }
            }
        }
        if (best_j < 0) break;
        alive[best_j] *= (1.0 - probs->p[best_j][cur[best_j]]);
        cur[best_j]++;
        order[step] = best_j;
    }

    int lo = k, hi = total_cap;
    double target = 1.0 - eps;
    int tmp[DP_MAX_PATHS];

    while (lo < hi) {
        int mid = (lo + hi) / 2;
        memset(tmp, 0, sizeof(int) * (size_t)m);
        for (int i = 0; i < mid; i++) {
            tmp[order[i]]++;
        }
        if (dp_success(probs, cap, m, tmp, k) >= target) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }

    memset(out_split, 0, sizeof(int) * (size_t)m);
    for (int i = 0; i < lo; i++) {
        out_split[order[i]]++;
    }
    return (dp_success(probs, cap, m, out_split, k) >= target);
}

static void
dp_multi_theta_split(const dp_probs_t *probs, const int *cap, int m, int k, double eps,
                     int *best_split, int *best_pkts, double *best_succ)
{
    double surv[DP_MAX_PATHS][DP_MAX_K + 1];
    double mgf[DP_MAX_PATHS][DP_MAX_K + 1];
    int order[DP_MAX_PATHS * DP_MAX_K];
    int cur[DP_MAX_PATHS];
    int cand[DP_MAX_PATHS];
    int total_cap = 0;

    for (int j = 0; j < m; j++) {
        dp_survival(probs->p[j], cap[j], surv[j]);
        total_cap += cap[j];
    }

    const int n_thetas = 25;
    const double theta_min = 0.05;
    const double theta_max = 3.0;
    const double log_step = log(theta_max / theta_min) / (double)(n_thetas - 1);
    const double target = 1.0 - eps;

    for (int t = 0; t < n_thetas; t++) {
        double theta = theta_min * exp(log_step * (double)t);
        double factor = 1.0 - exp(-theta);

        for (int j = 0; j < m; j++) {
            mgf[j][0] = 1.0;
            for (int c = 1; c <= cap[j]; c++) {
                double val = mgf[j][c - 1] - surv[j][c] * exp(-theta * (double)(c - 1)) * factor;
                mgf[j][c] = (val > 1e-300) ? val : 1e-300;
            }
            cur[j] = 0;
        }

        int limit = *best_pkts + 2;
        if (limit > total_cap) limit = total_cap;

        int len = 0;
        while (len < limit) {
            int best_j = -1;
            double best_gain = -1.0;
            for (int j = 0; j < m; j++) {
                if (cur[j] < cap[j]) {
                    int c = cur[j];
                    double gain = log(mgf[j][c]) - log(mgf[j][c + 1]);
                    if (gain > best_gain) {
                        best_gain = gain;
                        best_j = j;
                    }
                }
            }
            if (best_j < 0) break;
            cur[best_j]++;
            order[len++] = best_j;
        }

        if (len < k) continue;

        memset(cand, 0, sizeof(int) * (size_t)m);
        for (int i = 0; i < len; i++) {
            cand[order[i]]++;
        }
        if (dp_success(probs, cap, m, cand, k) < target) {
            continue;
        }

        int lo = k, hi = len;
        while (lo < hi) {
            int mid = (lo + hi) / 2;
            memset(cand, 0, sizeof(int) * (size_t)m);
            for (int i = 0; i < mid; i++) {
                cand[order[i]]++;
            }
            if (dp_success(probs, cap, m, cand, k) >= target) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }

        memset(cand, 0, sizeof(int) * (size_t)m);
        for (int i = 0; i < lo; i++) {
            cand[order[i]]++;
        }
        dp_trim_split(probs, cap, m, cand, k, eps);

        int c_pkts = dp_sum_split(cand, m);
        double c_succ = dp_success(probs, cap, m, cand, k);
        if (c_pkts < *best_pkts || (c_pkts == *best_pkts && c_succ > *best_succ)) {
            memcpy(best_split, cand, sizeof(int) * (size_t)m);
            *best_pkts = c_pkts;
            *best_succ = c_succ;
        }
    }
}

static void
dp_frontier_init(dp_frontier_t *f, int k)
{
    f->count = 0;
    f->cap = 0;
    f->k = k;
    f->used = NULL;
    f->tails = NULL;
    f->splits = NULL;
}

static void
dp_frontier_free(dp_frontier_t *f)
{
    free(f->used);
    free(f->tails);
    free(f->splits);
    f->count = 0;
    f->cap = 0;
    f->used = NULL;
    f->tails = NULL;
    f->splits = NULL;
}

static int
dp_frontier_push(dp_frontier_t *f, int u, const double *tail_row, const uint8_t *split_row)
{
    if (f->count >= f->cap) {
        int new_cap = (f->cap == 0) ? 128 : (f->cap * 2);
        int *n_used = (int *)realloc(f->used, sizeof(int) * (size_t)new_cap);
        if (!n_used) return 0;
        f->used = n_used;

        double *n_tails = (double *)realloc(f->tails,
                                            sizeof(double) * (size_t)new_cap * (size_t)(f->k + 1));
        if (!n_tails) return 0;
        f->tails = n_tails;

        uint8_t *n_splits = (uint8_t *)realloc(f->splits,
                                               sizeof(uint8_t) * (size_t)new_cap * DP_MAX_PATHS);
        if (!n_splits) return 0;
        f->splits = n_splits;

        f->cap = new_cap;
    }

    size_t idx = (size_t)f->count;
    f->used[idx] = u;
    memcpy(f->tails + idx * (size_t)(f->k + 1), tail_row, sizeof(double) * (size_t)(f->k + 1));
    memcpy(f->splits + idx * DP_MAX_PATHS, split_row, DP_MAX_PATHS);
    f->count++;
    return 1;
}

static int
dp_cmp_sort_item(const void *a, const void *b)
{
    const dp_sort_item_t *ia = (const dp_sort_item_t *)a;
    const dp_sort_item_t *ib = (const dp_sort_item_t *)b;
    if (ia->used != ib->used) {
        return (ia->used < ib->used) ? -1 : 1;
    }
    if (ia->tail_sum > ib->tail_sum) return -1;
    if (ia->tail_sum < ib->tail_sum) return 1;
    return (ia->idx < ib->idx) ? -1 : (ia->idx > ib->idx);
}

static int
dp_cmp_double_desc(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    if (da > db) return -1;
    if (da < db) return 1;
    return 0;
}

static int
dp_paths_equal(const double *a, int ca, const double *b, int cb)
{
    if (ca != cb) return 0;
    for (int i = 0; i < ca; i++) {
        if (fabs(a[i] - b[i]) > 1e-12) return 0;
    }
    return 1;
}

static int
dp_cmp_paths_lex(const double *a, int ca, const double *b, int cb)
{
    int n = (ca < cb) ? ca : cb;
    for (int i = 0; i < n; i++) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    if (ca != cb) return (ca > cb) ? -1 : 1;
    return 0;
}

#ifdef DP_DECISION_LOG
#include <stdio.h>
#include "src/common/xqc_time.h"

#ifndef DP_LOG_FLUSH_EVERY
#define DP_LOG_FLUSH_EVERY 32
#endif

static FILE *g_dp_log_fp = NULL;
static int   g_dp_log_init = 0;

static void
dp_log_close(void)
{
    if (g_dp_log_fp) {
        fflush(g_dp_log_fp);
        fclose(g_dp_log_fp);
        g_dp_log_fp = NULL;
    }
}

static FILE *
dp_log_get_fp(void)
{
    if (!g_dp_log_init) {
        g_dp_log_init = 1;
        const char *path = getenv("DP_LOG_FILE");
        if (path && path[0] != '\0') {
            g_dp_log_fp = fopen(path, "w");
            if (g_dp_log_fp) {
                setvbuf(g_dp_log_fp, NULL, _IOFBF, 65536);
                atexit(dp_log_close);
            }
        }
    }
    return g_dp_log_fp;
}

static void
dp_log_split_decision(xqc_usec_t ts_us, xqc_usec_t solve_us,
                      const dp_probs_t *probs, const int *cap, int m, int k,
                      double eps, const char *status, const char *solver,
                      int exact, int total_pkts, double pred_loss,
                      const int *split)
{
    FILE *fp = dp_log_get_fp();
    if (!fp) {
        return;
    }

    static uint32_t write_cnt = 0;

    fprintf(fp,
            "{\"ts_us\":%llu,\"solve_us\":%llu,\"k\":%d,"
            "\"tmax_us\":%.1f,\"target_loss\":%.6g,\"mode\":%d,"
            "\"status\":\"%s\",\"solver\":\"%s\",\"exact\":%d,"
            "\"total_pkts\":%d,\"fec_pkts\":%d,\"pred_loss\":%.6g,\"paths\":[",
            (unsigned long long)ts_us, (unsigned long long)solve_us,
            k, (double)DP_TMAX_US, eps, DP_DISPATCH_MODE,
            status, solver, exact, total_pkts,
            (total_pkts > k ? total_pkts - k : 0), pred_loss);

    for (int i = 0; i < m; i++) {
        fprintf(fp, "%s{\"idx\":%d,\"cap\":%d,\"alloc\":%d,\"p_drop\":[",
                (i > 0 ? "," : ""), i, cap[i], split ? split[i] : 0);
        for (int c = 0; c < cap[i]; c++) {
            fprintf(fp, "%s%.6g", (c > 0 ? "," : ""), probs->p[i][c]);
        }
        fprintf(fp, "]}");
    }
    fprintf(fp, "]}\n");

    if (++write_cnt % DP_LOG_FLUSH_EVERY == 0) {
        fflush(fp);
    }
}

static void
dp_log_plan_event(xqc_usec_t ts_us, const xqc_dp_msg_plan_t *plan,
                  int feasible, int exact, double est_loss)
{
    FILE *fp = dp_log_get_fp();
    if (!fp) {
        return;
    }

    static uint32_t write_cnt = 0;
    fprintf(fp,
            "{\"event\":\"plan\",\"ts_us\":%llu,\"msg_id\":%u,\"k\":%u,"
            "\"fec\":%u,\"total\":%u,\"feasible\":%d,\"exact\":%d,"
            "\"pred_loss\":%.6g,\"alloc\":{",
            (unsigned long long)ts_us, (unsigned)plan->msg_id,
            (unsigned)plan->target_k, (unsigned)plan->fec_packets,
            (unsigned)plan->total_planned, feasible, exact, est_loss);

    for (int i = 0; i < (int)plan->num_paths; i++) {
        fprintf(fp, "%s\"%llu\":%u",
                (i > 0 ? "," : ""),
                (unsigned long long)plan->path_ids[i],
                (unsigned)plan->planned[i]);
    }
    fprintf(fp, "}}\n");

    if (++write_cnt % DP_LOG_FLUSH_EVERY == 0) {
        fflush(fp);
    }
}

static void
dp_log_dispatch_event(xqc_usec_t ts_us, const char *event,
                      uint16_t msg_id, int is_repair,
                      uint8_t frag_idx, int frags,
                      uint64_t frame_types, uint64_t path_id,
                      int swapped, int reinject,
                      uint16_t cursor, uint16_t total)
{
    FILE *fp = dp_log_get_fp();
    if (!fp) {
        return;
    }

    static uint32_t write_cnt = 0;
    fprintf(fp,
            "{\"event\":\"%s\",\"ts_us\":%llu,\"msg_id\":%u,\"is_repair\":%d,"
            "\"frag\":%u,\"frags\":%d,\"frame_types\":\"0x%llx\","
            "\"path_id\":%llu,\"swapped\":%d,\"reinject\":%d,"
            "\"cursor\":%u,\"total\":%u}\n",
            event, (unsigned long long)ts_us, (unsigned)msg_id, is_repair,
            (unsigned)frag_idx, frags, (unsigned long long)frame_types,
            (unsigned long long)path_id, swapped, reinject,
            (unsigned)cursor, (unsigned)total);

    if (++write_cnt % DP_LOG_FLUSH_EVERY == 0) {
        fflush(fp);
    }
}
#endif

static int
dp_optimal_split(const dp_probs_t *probs, const int *cap, int m, int k, double eps,
                 int *out_split, int *out_packets, double *out_loss, int *out_exact)
{
    if (m <= 0 || k <= 0 || k > DP_MAX_K) {
        return 0;
    }

#ifdef DP_DECISION_LOG
    xqc_usec_t dp_t0 = xqc_monotonic_timestamp();
#endif

    double target = 1.0 - eps;
    double max_succ = dp_success(probs, cap, m, cap, k);
    if (max_succ < target) {
#ifdef DP_DECISION_LOG
        {
            xqc_usec_t dp_t1 = xqc_monotonic_timestamp();
            dp_log_split_decision(dp_t1, dp_t1 - dp_t0, probs, cap, m, k, eps,
                                  "unreachable", "none", 0,
                                  dp_sum_split(cap, m), 1.0 - max_succ, cap);
        }
#endif
        return 0;
    }

    int best_split[DP_MAX_PATHS];
    int best_pkts = INT_MAX;
    double best_succ = -1.0;

    for (int cond = 0; cond <= 1; cond++) {
        int g[DP_MAX_PATHS];
        if (dp_greedy_split(probs, cap, m, k, eps, cond, g)) {
            dp_trim_split(probs, cap, m, g, k, eps);
            int g_pkts = dp_sum_split(g, m);
            double g_succ = dp_success(probs, cap, m, g, k);
            if (g_pkts < best_pkts || (g_pkts == best_pkts && g_succ > best_succ)) {
                memcpy(best_split, g, sizeof(int) * (size_t)m);
                best_pkts = g_pkts;
                best_succ = g_succ;
            }
        }
    }

    dp_multi_theta_split(probs, cap, m, k, eps, best_split, &best_pkts, &best_succ);

    if (best_pkts <= k) {
        memcpy(out_split, best_split, sizeof(int) * (size_t)m);
        if (out_packets) *out_packets = best_pkts;
        if (out_loss)    *out_loss    = 1.0 - best_succ;
        if (out_exact)   *out_exact   = 1;
#ifdef DP_DECISION_LOG
        {
            xqc_usec_t dp_t1 = xqc_monotonic_timestamp();
            dp_log_split_decision(dp_t1, dp_t1 - dp_t0, probs, cap, m, k, eps,
                                  "ok", "heuristic_fast", 1,
                                  best_pkts, 1.0 - best_succ, out_split);
        }
#endif
        return 1;
    }

    int max_budget = best_pkts;

    int group_cnt[DP_MAX_PATHS];
    int perm[DP_MAX_PATHS];
    int inv_perm[DP_MAX_PATHS];
    for (int i = 0; i < m; i++) {
        int cnt = 0;
        for (int j = 0; j < m; j++) {
            if (dp_paths_equal(probs->p[i], cap[i], probs->p[j], cap[j])) {
                cnt++;
            }
        }
        group_cnt[i] = cnt;
        perm[i] = i;
    }
    for (int i = 0; i < m - 1; i++) {
        for (int j = i + 1; j < m; j++) {
            int pi = perm[i], pj = perm[j];
            if (group_cnt[pj] > group_cnt[pi]
                || (group_cnt[pj] == group_cnt[pi]
                    && dp_cmp_paths_lex(probs->p[pj], cap[pj], probs->p[pi], cap[pi]) < 0)) {
                perm[i] = pj;
                perm[j] = pi;
            }
        }
    }
    for (int new_i = 0; new_i < m; new_i++) {
        inv_perm[perm[new_i]] = new_i;
    }

    double p_probs[DP_MAX_PATHS][DP_MAX_K];
    double surv[DP_MAX_PATHS][DP_MAX_K + 1];
    int p_cap[DP_MAX_PATHS];
    int suffix_cap[DP_MAX_PATHS + 1];
    double suffix_full_tail[DP_MAX_PATHS + 1][DP_MAX_K + 1];

    for (int i = 0; i < m; i++) {
        p_cap[i] = cap[perm[i]];
        if (p_cap[i] > 0) {
            memcpy(p_probs[i], probs->p[perm[i]], sizeof(double) * (size_t)p_cap[i]);
        }
        dp_survival(p_probs[i], p_cap[i], surv[i]);
    }

    suffix_cap[m] = 0;
    memset(suffix_full_tail[m], 0, sizeof(double) * (size_t)(k + 1));
    suffix_full_tail[m][0] = 1.0;
    for (int i = m - 1; i >= 0; i--) {
        suffix_cap[i] = suffix_cap[i + 1] + p_cap[i];
        memcpy(suffix_full_tail[i], suffix_full_tail[i + 1], sizeof(double) * (size_t)(k + 1));
        if (p_cap[i] > 0) {
            double pmf_s[DP_MAX_K];
            for (int x = 0; x < k; x++) {
                pmf_s[x] = suffix_full_tail[i + 1][x] - suffix_full_tail[i + 1][x + 1];
            }
            for (int c = 1; c <= p_cap[i]; c++) {
                double sc = surv[i][c];
                for (int x = c; x <= k; x++) {
                    suffix_full_tail[i][x] += sc * pmf_s[x - c];
                }
            }
        }
    }

    double *best_rest = (double *)malloc(sizeof(double) * (size_t)(max_budget + 1) * (size_t)(k + 1));
    if (!best_rest) {
        memcpy(out_split, best_split, sizeof(int) * (size_t)m);
        if (out_packets) *out_packets = best_pkts;
        if (out_loss)    *out_loss    = 1.0 - best_succ;
        if (out_exact)   *out_exact   = 0;
#ifdef DP_DECISION_LOG
        {
            xqc_usec_t dp_t1 = xqc_monotonic_timestamp();
            dp_log_split_decision(dp_t1, dp_t1 - dp_t0, probs, cap, m, k, eps,
                                  "ok", "heuristic_oom", 0,
                                  best_pkts, 1.0 - best_succ, out_split);
        }
#endif
        return 1;
    }

    dp_frontier_t front;
    dp_frontier_init(&front, k);

    double init_tail[DP_MAX_K + 1];
    uint8_t init_split[DP_MAX_PATHS];
    memset(init_tail, 0, sizeof(double) * (size_t)(k + 1));
    memset(init_split, 0, sizeof(init_split));
    init_tail[0] = 1.0;

    int exact = 1;
    int oom = !dp_frontier_push(&front, 0, init_tail, init_split);

    double rem_probs[DP_MAX_PATHS * DP_MAX_K];
    double pmf[DP_MAX_K];
    double cur_tail[DP_MAX_K + 1];
    uint8_t cur_split[DP_MAX_PATHS];

    for (int j = 0; j < m && !oom && front.count > 0; j++) {
        int min_used = front.used[0];
        for (int i = 1; i < front.count; i++) {
            if (front.used[i] < min_used) min_used = front.used[i];
        }
        int c_max = max_budget - min_used;
        if (c_max > p_cap[j]) c_max = p_cap[j];
        if (c_max < 0) {
            front.count = 0;
            break;
        }

        int n_rem = 0;
        for (int l = j + 1; l < m; l++) {
            for (int v = 0; v < p_cap[l]; v++) {
                rem_probs[n_rem++] = 1.0 - p_probs[l][v];
            }
        }
        if (n_rem > 1) {
            qsort(rem_probs, (size_t)n_rem, sizeof(double), dp_cmp_double_desc);
        }

        memset(best_rest, 0, sizeof(double) * (size_t)(k + 1));
        best_rest[0] = 1.0;
        for (int r = 1; r <= max_budget; r++) {
            double *row = best_rest + (size_t)r * (size_t)(k + 1);
            const double *prev = best_rest + (size_t)(r - 1) * (size_t)(k + 1);
            if (r <= n_rem) {
                double s = rem_probs[r - 1];
                double q = 1.0 - s;
                row[0] = 1.0;
                for (int x = 1; x <= k; x++) {
                    row[x] = q * prev[x] + s * prev[x - 1];
                }
            } else {
                memcpy(row, prev, sizeof(double) * (size_t)(k + 1));
            }
        }

        const double *sft = suffix_full_tail[j + 1];
        for (int r = 0; r <= max_budget; r++) {
            double *row = best_rest + (size_t)r * (size_t)(k + 1);
            for (int x = 1; x <= k; x++) {
                if (sft[x] < row[x]) {
                    row[x] = sft[x];
                }
            }
        }

        dp_frontier_t cand;
        dp_frontier_init(&cand, k);
        double bound_thresh = (j == m - 1) ? target : (target - DP_BOUND_TOL);

        for (int idx = 0; idx < front.count && !oom; idx++) {
            int base_u = front.used[idx];
            int local_cmax = max_budget - base_u;
            if (local_cmax > c_max) local_cmax = c_max;
            if (local_cmax < 0) continue;

            const double *base_tail = front.tails + (size_t)idx * (size_t)(k + 1);
            for (int x = 0; x < k; x++) {
                pmf[x] = base_tail[x] - base_tail[x + 1];
            }
            memcpy(cur_tail, base_tail, sizeof(double) * (size_t)(k + 1));
            memcpy(cur_split, front.splits + (size_t)idx * DP_MAX_PATHS, DP_MAX_PATHS);

            for (int c = 0; c <= local_cmax; c++) {
                if (c > 0) {
                    double sc = surv[j][c];
                    for (int x = c; x <= k; x++) {
                        cur_tail[x] += sc * pmf[x - c];
                    }
                }

                int new_u = base_u + c;
                int rem_b = max_budget - new_u;
                const double *br = best_rest + (size_t)rem_b * (size_t)(k + 1);

                double bound = cur_tail[k];
                for (int x = 0; x < k; x++) {
                    bound += (cur_tail[x] - cur_tail[x + 1]) * br[k - x];
                }

                if (bound >= bound_thresh) {
                    cur_split[j] = (uint8_t)c;
                    if (!dp_frontier_push(&cand, new_u, cur_tail, cur_split)) {
                        oom = 1;
                        break;
                    }
                }
            }
        }

        if (oom || cand.count == 0) {
            dp_frontier_free(&cand);
            front.count = 0;
            break;
        }

        int lo = k - suffix_cap[j + 1];
        if (lo < 0) lo = 0;
        int width = k + 1 - lo;
        double sum_tol = DP_BOUND_TOL * (double)width;

        dp_sort_item_t *items = (dp_sort_item_t *)malloc(sizeof(dp_sort_item_t) * (size_t)cand.count);
        double *kept_sums = (double *)malloc(sizeof(double) * (size_t)cand.count);
        if (!items || !kept_sums) {
            free(items);
            free(kept_sums);
            dp_frontier_free(&cand);
            oom = 1;
            break;
        }

        for (int a = 0; a < cand.count; a++) {
            const double *row = cand.tails + (size_t)a * (size_t)(k + 1) + lo;
            double s = 0.0;
            for (int x = 0; x < width; x++) {
                s += row[x];
            }
            items[a].idx = a;
            items[a].used = cand.used[a];
            items[a].tail_sum = s;
        }
        qsort(items, (size_t)cand.count, sizeof(dp_sort_item_t), dp_cmp_sort_item);

        dp_frontier_t next_front;
        dp_frontier_init(&next_front, k);

        int cur_u = -1;
        int count_u = 0;
        int next_budget = max_budget;

        for (int pos = 0; pos < cand.count; pos++) {
            int cidx = items[pos].idx;
            int u = items[pos].used;
            double rsum = items[pos].tail_sum;

            if (u > next_budget) {
                break;
            }
            if (u != cur_u) {
                cur_u = u;
                count_u = 0;
            } else if (DP_MAX_PER_USED > 0 && count_u >= DP_MAX_PER_USED) {
                exact = 0;
                continue;
            }

            const double *full_row = cand.tails + (size_t)cidx * (size_t)(k + 1);
            const double *row = full_row + lo;
            int mid = (u < k ? u : k) - lo;
            if (mid < 0) mid = 0;

            int dominated = 0;
            for (int r = 0; r < next_front.count; r++) {
                if (kept_sums[r] < rsum - sum_tol) {
                    continue;
                }
                const double *krow = next_front.tails + (size_t)r * (size_t)(k + 1) + lo;
                if (krow[mid] < row[mid] - DP_DOM_TOL) {
                    continue;
                }
                int all_ge = 1;
                for (int x = 0; x < width; x++) {
                    if (krow[x] < row[x] - DP_DOM_TOL) {
                        all_ge = 0;
                        break;
                    }
                }
                if (all_ge) {
                    dominated = 1;
                    break;
                }
            }

            if (dominated) {
                continue;
            }

            if (!dp_frontier_push(&next_front, u, full_row,
                                  cand.splits + (size_t)cidx * DP_MAX_PATHS)) {
                oom = 1;
                break;
            }
            kept_sums[next_front.count - 1] = rsum;
            count_u++;

            if (full_row[k] >= target && u < next_budget) {
                next_budget = u;
            }
        }

        max_budget = next_budget;
        free(items);
        free(kept_sums);
        dp_frontier_free(&cand);
        dp_frontier_free(&front);
        front = next_front;
    }

    int used_dp = 0;
    int final_pkts = best_pkts;
    double final_loss = 1.0 - best_succ;
    int final_exact = (!oom && exact);

    if (!oom && front.count > 0) {
        int best_i = 0;
        for (int i = 1; i < front.count; i++) {
            double si = front.tails[(size_t)i * (size_t)(k + 1) + k];
            double sb = front.tails[(size_t)best_i * (size_t)(k + 1) + k];
            if (front.used[i] < front.used[best_i]
                || (front.used[i] == front.used[best_i] && si > sb)) {
                best_i = i;
            }
        }
        int dp_pkts = front.used[best_i];
        double dp_succ = front.tails[(size_t)best_i * (size_t)(k + 1) + k];
        if (dp_pkts < best_pkts || (dp_pkts == best_pkts && dp_succ >= best_succ)) {
            const uint8_t *ps = front.splits + (size_t)best_i * DP_MAX_PATHS;
            for (int old_i = 0; old_i < m; old_i++) {
                out_split[old_i] = (int)ps[inv_perm[old_i]];
            }
            final_pkts = dp_pkts;
            final_loss = 1.0 - dp_succ;
            final_exact = exact;
            used_dp = 1;
        }
    }

    if (!used_dp) {
        memcpy(out_split, best_split, sizeof(int) * (size_t)m);
    }

    if (out_packets) *out_packets = final_pkts;
    if (out_loss)    *out_loss    = final_loss;
    if (out_exact)   *out_exact   = final_exact;

#ifdef DP_DECISION_LOG
    {
        xqc_usec_t dp_t1 = xqc_monotonic_timestamp();
        const char *solver_name = used_dp ? "dp" : (oom ? "heuristic_oom" : "heuristic");
        dp_log_split_decision(dp_t1, dp_t1 - dp_t0, probs, cap, m, k, eps,
                              "ok", solver_name, final_exact,
                              final_pkts, final_loss, out_split);
    }
#endif

    dp_frontier_free(&front);
    free(best_rest);
    return 1;
}

#if DP_DISPATCH_MODE == DP_DISPATCH_MARGINAL
typedef struct {
    uint8_t     path_slot;
    uint8_t     pkt_idx;
    double      gain;
    xqc_usec_t  srtt;
} dp_dispatch_entry_t;

static int
dp_cmp_dispatch_marginal(const void *a, const void *b)
{
    const dp_dispatch_entry_t *ea = (const dp_dispatch_entry_t *)a;
    const dp_dispatch_entry_t *eb = (const dp_dispatch_entry_t *)b;
    if (ea->gain > eb->gain) return -1;
    if (ea->gain < eb->gain) return 1;
    if (ea->pkt_idx != eb->pkt_idx) {
        return (ea->pkt_idx < eb->pkt_idx) ? -1 : 1;
    }
    if (ea->srtt != eb->srtt) {
        return (ea->srtt < eb->srtt) ? -1 : 1;
    }
    return (ea->path_slot < eb->path_slot) ? -1 : (ea->path_slot > eb->path_slot);
}
#endif

static void
dp_build_dispatch_order(xqc_dp_msg_plan_t *plan,
                        xqc_path_ctx_t **paths,
                        const dp_probs_t *probs)
{
    int total = 0;

#if DP_DISPATCH_MODE == DP_DISPATCH_MARGINAL
    dp_dispatch_entry_t entries[DP_MAX_PLAN_PKTS];
    double surv[DP_MAX_K + 1];

    for (int i = 0; i < (int)plan->num_paths; i++) {
        int c = (int)plan->planned[i];
        if (c <= 0) continue;
        dp_survival(probs->p[i], c, surv);
        for (int k = 1; k <= c && total < DP_MAX_PLAN_PKTS; k++) {
            entries[total].path_slot = (uint8_t)i;
            entries[total].pkt_idx = (uint8_t)k;
            entries[total].gain = surv[k];
            entries[total].srtt = paths[i]->path_send_ctl->ctl_srtt;
            total++;
        }
    }
    if (total > 1) {
        qsort(entries, (size_t)total, sizeof(dp_dispatch_entry_t), dp_cmp_dispatch_marginal);
    }
    for (int p = 0; p < total; p++) {
        plan->dispatch_slots[p] = entries[p].path_slot;
    }
#else
    (void)paths;
    (void)probs;
    int rem[DP_MAX_PATHS];
    for (int i = 0; i < (int)plan->num_paths; i++) {
        rem[i] = (int)plan->planned[i];
    }
    int progress = 1;
    while (progress && total < DP_MAX_PLAN_PKTS) {
        progress = 0;
        for (int i = 0; i < (int)plan->num_paths && total < DP_MAX_PLAN_PKTS; i++) {
            if (rem[i] > 0) {
                plan->dispatch_slots[total++] = (uint8_t)i;
                rem[i]--;
                progress = 1;
            }
        }
    }
#endif

    plan->total_planned = (uint16_t)total;
    plan->dispatch_cursor = 0;
}

static xqc_dp_msg_plan_t *
dp_find_msg_plan(xqc_dp_sched_t *sched, uint16_t msg_id)
{
    for (int i = 0; i < DP_MSG_CACHE_SIZE; i++) {
        if (sched->plans[i].valid && sched->plans[i].msg_id == msg_id) {
            return &sched->plans[i];
        }
    }
    return NULL;
}

static xqc_dp_msg_plan_t *
dp_alloc_msg_plan(xqc_dp_sched_t *sched, uint16_t msg_id)
{
    xqc_dp_msg_plan_t *existing = dp_find_msg_plan(sched, msg_id);
    if (existing) {
        return existing;
    }
    for (int i = 0; i < DP_MSG_CACHE_SIZE; i++) {
        if (!sched->plans[i].valid) {
            return &sched->plans[i];
        }
    }
    xqc_dp_msg_plan_t *slot = &sched->plans[sched->next_evict % DP_MSG_CACHE_SIZE];
    sched->next_evict++;
    return slot;
}

static xqc_path_ctx_t *
dp_pick_lowest_srtt_path(xqc_path_ctx_t **paths, int count)
{
    int best_idx = 0;
    xqc_usec_t best_srtt = paths[0]->path_send_ctl->ctl_srtt;
    for (int i = 1; i < count; i++) {
        if (paths[i]->path_send_ctl->ctl_srtt < best_srtt) {
            best_srtt = paths[i]->path_send_ctl->ctl_srtt;
            best_idx = i;
        }
    }
    return paths[best_idx];
}

static size_t
xqc_dp_scheduler_size(void)
{
    return sizeof(xqc_dp_sched_t);
}

static void
xqc_dp_scheduler_init(void *scheduler, xqc_log_t *log, xqc_scheduler_params_t *param)
{
    (void)param;
    if (scheduler == NULL) {
        return;
    }
    xqc_dp_sched_t *sched = (xqc_dp_sched_t *)scheduler;
    memset(sched, 0, sizeof(*sched));
    sched->log = log;
}

static xqc_path_ctx_t *
xqc_dp_scheduler_get_path(void *scheduler, xqc_connection_t *conn,
    xqc_packet_out_t *packet_out, int check_cwnd, int reinject, xqc_bool_t *cc_blocked)
{
    xqc_path_ctx_t *paths[DP_MAX_PATHS];
    xqc_list_head_t *pos, *next;
    int count = 0, active_found = 0, cwnd_found = 0;

    xqc_list_for_each_safe(pos, next, &conn->conn_paths_list) {
        xqc_path_ctx_t *path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);
        if (path->path_state != XQC_PATH_STATE_ACTIVE
            || path->app_path_status == XQC_APP_PATH_STATUS_FROZEN) {
            continue;
        }
        active_found = 1;

        if (!xqc_scheduler_check_path_can_send(path, packet_out, check_cwnd)) {
            continue;
        }
        cwnd_found = 1;

        if (path->path_send_ctl->ctl_srtt > 0 && count < DP_MAX_PATHS) {
            paths[count++] = path;
        }
    }

    if (cc_blocked) {
        *cc_blocked = (active_found && !cwnd_found);
    }
    if (count == 0) {
        xqc_log(conn->log, XQC_LOG_WARN, "|dp_sched| no available path|");
        return NULL;
    }

    xqc_dp_sched_t *sched = (xqc_dp_sched_t *)scheduler;
    uint64_t frame_mask = XQC_FRAME_BIT_DATAGRAM | XQC_FRAME_BIT_REPAIR_SYMBOL;
    if (sched == NULL || !(packet_out->po_frame_types & frame_mask)) {
        xqc_path_ctx_t *picked = dp_pick_lowest_srtt_path(paths, count);
#ifdef DP_DECISION_LOG
        if ((packet_out->po_frame_types & XQC_FRAME_BIT_REPAIR_SYMBOL)
            || packet_out->po_dgram_id != 0)
        {
            dp_log_dispatch_event(xqc_monotonic_timestamp(), "bypass",
                                  (uint16_t)XQC_DGRAM_ID_MSG(packet_out->po_dgram_id),
                                  (packet_out->po_frame_types & XQC_FRAME_BIT_REPAIR_SYMBOL) != 0,
                                  (uint8_t)XQC_DGRAM_ID_FRAG(packet_out->po_dgram_id),
                                  (int)XQC_DGRAM_ID_FRAGS(packet_out->po_dgram_id),
                                  (uint64_t)packet_out->po_frame_types, picked->path_id,
                                  0, reinject, 0, 0);
        }
#endif
        return picked;
    }
    int is_repair = (packet_out->po_frame_types & XQC_FRAME_BIT_REPAIR_SYMBOL) != 0;

    uint64_t dgram_id = packet_out->po_dgram_id;
    uint16_t msg_id = (uint16_t)XQC_DGRAM_ID_MSG(dgram_id);
    uint8_t frag_idx = (uint8_t)XQC_DGRAM_ID_FRAG(dgram_id);
    int frags = (int)XQC_DGRAM_ID_FRAGS(dgram_id);

    xqc_dp_msg_plan_t *plan = dp_find_msg_plan(sched, msg_id);
    int plan_finished = (plan != NULL && plan->dispatch_cursor >= plan->total_planned);
    int is_first_pkt = (!reinject && !is_repair && frag_idx == 0 && (plan == NULL || plan_finished));

    if (is_repair && plan == NULL) {
        xqc_path_ctx_t *fallback = dp_pick_lowest_srtt_path(paths, count);
        xqc_log(conn->log, XQC_LOG_WARN,
                "|dp_sched| repair orphan msg:%u path:%ui|",
                (unsigned)msg_id, fallback->path_id);
#ifdef DP_DECISION_LOG
        dp_log_dispatch_event(xqc_monotonic_timestamp(), "fallback",
                              msg_id, 1, frag_idx, frags,
                              (uint64_t)packet_out->po_frame_types, fallback->path_id,
                              0, reinject, 0, 0);
#endif
        return fallback;
    }

    if (is_first_pkt || plan == NULL) {
        uint16_t prev_repair = (uint16_t)XQC_DGRAM_ID_REPAIRS(dgram_id);
        uint8_t priority = (uint8_t)XQC_DGRAM_ID_PRIORITY(dgram_id);
        (void)prev_repair;
        (void)priority;

        int target_k = frags;
        if (target_k > DP_MAX_K) {
            xqc_log(conn->log, XQC_LOG_WARN,
                    "|dp_sched| msg:%u target_k:%d clamped to %d|",
                    (unsigned)msg_id, target_k, DP_MAX_K);
            target_k = DP_MAX_K;
        }

        dp_probs_t probs;
        int cap[DP_MAX_PATHS];
        int split[DP_MAX_PATHS];
        int total_pkts = 0;
        double est_loss = 1.0;
        int exact = 0;
        int pkt_sz = (int)packet_out->po_used_size;

        for (int i = 0; i < count; i++) {
            cap[i] = dp_get_path_pkt_cap(paths[i], pkt_sz, target_k, check_cwnd);
            if (cap[i] > 0) {
                dp_compute_path_drop_probs(paths[i], pkt_sz, cap[i], probs.p[i]);
            }
        }

        int feasible = dp_optimal_split(&probs, cap, count, target_k,
                                        (double)DP_TARGET_LOSS,
                                        split, &total_pkts, &est_loss, &exact);

        if (!feasible) {
            for (int i = 0; i < count; i++) {
                split[i] = cap[i];
            }
            total_pkts = dp_sum_split(split, count);
            est_loss = 1.0 - dp_success(&probs, cap, count, split, target_k);
            exact = 0;
            xqc_log(conn->log, XQC_LOG_WARN,
                    "|dp_sched| msg:%u k:%d unreachable (max_cap:%d loss:%.6f)|",
                    (unsigned)msg_id, target_k, total_pkts, est_loss);
        }

        plan = dp_alloc_msg_plan(sched, msg_id);
        memset(plan, 0, sizeof(*plan));
        plan->valid = 1;
        plan->msg_id = msg_id;
        plan->target_k = (uint8_t)target_k;
        plan->num_paths = (uint8_t)count;

        for (int i = 0; i < count; i++) {
            plan->path_ids[i] = paths[i]->path_id;
            plan->planned[i] = (uint8_t)split[i];
            plan->remaining[i] = (uint8_t)split[i];
        }

        dp_build_dispatch_order(plan, paths, &probs);
        plan->fec_packets = (plan->total_planned > plan->target_k)
                          ? (uint16_t)(plan->total_planned - plan->target_k)
                          : 0;
        /* if the target cannot be met, e.g. for lack of congestion window, protect the message anyway:
         * without a number of repairs, the FEC code uses the code rate */
        plan->use_fec = plan->fec_packets > 0 || !feasible;

#ifdef DP_DECISION_LOG
        dp_log_plan_event(xqc_monotonic_timestamp(), plan, feasible, exact, est_loss);
#endif

        if (is_first_pkt) {
            uint16_t r = (plan->fec_packets > 0xFFFU) ? 0xFFFU : plan->fec_packets;
            if (plan->fec_packets > 0xFFFU) {
                xqc_log(conn->log, XQC_LOG_WARN,
                        "|dp_sched| msg:%u repair:%u clamped to 4095|",
                        (unsigned)msg_id, (unsigned)plan->fec_packets);
            }
            packet_out->po_dgram_id = XQC_DGRAM_ID_SET_REPAIRS(packet_out->po_dgram_id, r);
        }

        xqc_log(conn->log, XQC_LOG_INFO,
                "|dp_sched| plan msg:%u prio:%u k:%u fec:%u (prev:%u) total:%u loss:%.6f exact:%d paths:%d|",
                (unsigned)msg_id, (unsigned)priority, (unsigned)plan->target_k,
                (unsigned)plan->fec_packets, (unsigned)prev_repair,
                (unsigned)plan->total_planned, est_loss, exact, count);
        for (int i = 0; i < count; i++) {
            if (plan->planned[i] > 0) {
                xqc_log(conn->log, XQC_LOG_DEBUG,
                        "|dp_sched|   msg:%u path:%ui alloc:%d cap:%d p0:%.5f|",
                        (unsigned)msg_id, plan->path_ids[i], (int)plan->planned[i], cap[i], probs.p[i][0]);
            }
        }
    }

    /* datagrams are sent without FEC unless the scheduler asks for it: all messages do, except
     * those that meet the target without repairs */
    if (plan->use_fec) {
        packet_out->po_flag |= XQC_POF_USE_FEC;
    }

    if (plan->dispatch_cursor < plan->total_planned) {
        for (int p = (int)plan->dispatch_cursor; p < (int)plan->total_planned; p++) {
            int slot = (int)plan->dispatch_slots[p];
            uint64_t target_pid = plan->path_ids[slot];
            for (int a = 0; a < count; a++) {
                if (paths[a]->path_id == target_pid) {
                    int swapped = (p != (int)plan->dispatch_cursor);
                    if (swapped) {
                        uint8_t tmp = plan->dispatch_slots[plan->dispatch_cursor];
                        plan->dispatch_slots[plan->dispatch_cursor] = (uint8_t)slot;
                        plan->dispatch_slots[p] = tmp;
                    }
                    plan->dispatch_cursor++;
                    if (plan->remaining[slot] > 0) {
                        plan->remaining[slot]--;
                    }
                    xqc_log(conn->log, XQC_LOG_DEBUG,
                            "|dp_sched| dispatch msg:%u frag:%u/%u path:%ui rem:%d sent:%u/%u|",
                            (unsigned)msg_id, (unsigned)frag_idx, (unsigned)(frags - 1), target_pid,
                            (int)plan->remaining[slot], (unsigned)plan->dispatch_cursor,
                            (unsigned)plan->total_planned);
#ifdef DP_DECISION_LOG
                    dp_log_dispatch_event(xqc_monotonic_timestamp(), "dispatch",
                                          msg_id, is_repair, frag_idx,
                                          (is_repair ? (int)plan->target_k : frags),
                                          (uint64_t)packet_out->po_frame_types, target_pid,
                                          swapped, reinject,
                                          plan->dispatch_cursor, plan->total_planned);
#endif
                    return paths[a];
                }
            }
        }
        plan->dispatch_cursor++;
    }

    xqc_path_ctx_t *fallback = dp_pick_lowest_srtt_path(paths, count);
    xqc_log(conn->log, XQC_LOG_WARN,
            "|dp_sched| fallback msg:%u frag:%u/%u path:%ui sent:%u/%u|",
            (unsigned)msg_id, (unsigned)frag_idx, (unsigned)(frags - 1), fallback->path_id,
            (unsigned)plan->dispatch_cursor, (unsigned)plan->total_planned);
#ifdef DP_DECISION_LOG
    dp_log_dispatch_event(xqc_monotonic_timestamp(), "fallback",
                          msg_id, is_repair, frag_idx,
                          (is_repair ? (int)plan->target_k : frags),
                          (uint64_t)packet_out->po_frame_types, fallback->path_id,
                          0, reinject,
                          plan->dispatch_cursor, plan->total_planned);
#endif
    return fallback;
}

const xqc_scheduler_callback_t xqc_dp_scheduler_cb = {
    .xqc_scheduler_size     = xqc_dp_scheduler_size,
    .xqc_scheduler_init     = xqc_dp_scheduler_init,
    .xqc_scheduler_get_path = xqc_dp_scheduler_get_path,
};