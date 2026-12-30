/*
 * xquic_replay: replays a trace of frames over multipath QUIC datagrams. One side listens and the
 * other connects; independently of that, the side given --trace sends the frames and the other
 * acknowledges every fragment.
 *
 *     xquic_replay --listen           -l LOCAL_IPS -p PORT [--trace FILE] ...
 *     xquic_replay --connect PEER_IPS -l LOCAL_IPS -p PORT [--trace FILE] ...
 *
 * The endpoint API is called only in start_endpoint, step, flush_pending_acks, send_trace,
 * wait_for_connection, receive_trace and main.
 */
#include <arpa/inet.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include "../quic_api.h"

#define MAX_IPS  16
#define CONNECT_TIMEOUT_MS 60000.0
#define START_DELAY_MS 10000.0 // from the handshake to the first frame, for every path to open
#define DRAIN_MS 3000.0        // from the last frame, for the last acks to arrive
#define DONE_FRAME_ID (-1)     // frame_id that tells the receiver the trace is over; it acks it like a frame
#define DONE_COPIES 30         // most times it is sent, until acked
#define DONE_INTERVAL_MS 100.0
#define ACK_LOOKBACK 65536
#define MAX_PAYLOAD_MPS 1200 // Max safe QUIC datagram payload bytes per fragment

// Logging levels: 0 = SILENT, 1 = SUMMARY/STATUS, 2 = FULL/VERBOSE
static int g_verbose = 0;
#define LOG_PRINT(level, fmt, ...) do { if (g_verbose >= (level)) (printf(fmt, ##__VA_ARGS__), fflush(stdout)); } while(0)

// config helpers
static const char* get_env_or_default(const char *env_var, const char *default_val) {
    const char *val = getenv(env_var);
    return (val && *val) ? val : default_val;
}

static int get_env_or_default_int(const char *env_var, int default_val) {
    const char *val = getenv(env_var);
    return (val && *val) ? atoi(val) : default_val;
}

static double get_env_or_default_double(const char *env_var, double default_val) {
    const char *val = getenv(env_var);
    return (val && *val) ? atof(val) : default_val;
}

// frame and fragment structs
typedef struct {
    int verbose;
    const char *trace_file;
    int listen;
    int port;
    const char *scheduler;
    const char *congestion;
    const char *frame_log;
    const char *frag_log;
    const char *qlog;
    const char *raw_local_ips;
    const char *raw_peer_ips;
    int drop_on_unacked;
    int max_inflight;
    double ack_timeout_ms;
    int rtp;
    int pdu_set;
    int rtp_tag;
    quic_fec_config_t fec;
} app_config_t;

typedef struct __attribute__((packed)) {
    int32_t frame_id;
    uint8_t frame_type;
    uint32_t frag_idx;
    uint32_t total_frags;
} wire_frame_t;

typedef struct __attribute__((packed)) {
    int32_t frame_id;
    uint32_t frag_idx;
    uint8_t status;
} wire_ack_t;

typedef struct {
    uint32_t frag_idx;
    uint32_t payload_len;
    double send_time_ms;
    double recv_time_ms;
    int ack_received;
    int refused;
} frag_record_t;

typedef struct {
    int32_t frame_id;
    int frame_type;
    size_t total_size_bytes;
    uint32_t total_frags;
    uint32_t acked_frags;
    double frame_first_send_ms;
    double frame_complete_ms;
    frag_record_t *frags;
} frame_state_t;

static quic_endpoint_t *endpoint = NULL;

static frame_state_t *g_frames = NULL;
static int g_max_frames = 1024;
static int g_frame_count = 0;
static int g_remote_ack_count = 0;
static FILE *frame_log = NULL;
static FILE *frag_log = NULL;

static int g_send_refused = 0;
static int g_frames_sent = 0;
static int g_frames_skipped = 0;

static int g_frags_received = 0;
static int g_trace_done = 0;
static volatile sig_atomic_t g_stop = 0;

// kill capturing
static void on_signal(int sig) { (void)sig; g_stop = 1; }

// ack flushing
#define MAX_PENDING_ACKS 128 // sent when full
static wire_ack_t g_pending_acks[MAX_PENDING_ACKS];
static int g_num_pending_acks = 0;

static void flush_pending_acks(void) {
    if (g_num_pending_acks <= 0) return;

    struct iovec iovs[MAX_PENDING_ACKS];
    int32_t frame_ids[MAX_PENDING_ACKS];

    for (int i = 0; i < g_num_pending_acks; i++) {
        iovs[i].iov_base = &g_pending_acks[i];
        iovs[i].iov_len = sizeof(wire_ack_t);
        frame_ids[i] = g_pending_acks[i].frame_id;
    }

    int error = quic_send_msgs(endpoint, iovs, g_num_pending_acks, frame_ids);

    if (error < 0) {
        LOG_PRINT(1, "!!! [ACK BATCH SEND FAILED] error = %d\n", error);
    } else {
        LOG_PRINT(2, "<<< [ACK BATCH SENT] %d acks flushed\n", g_num_pending_acks);
    }

    g_num_pending_acks = 0;
}

// helpers
static double get_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ts.tv_sec * 1000.0) + (ts.tv_nsec / 1000000.0);
}

static int frames_inflight(double now_ms, app_config_t *cfg) {
    int n = 0, lo = g_frame_count - 64;
    if (lo < 0) lo = 0;
    for (int i = g_frame_count - 1; i >= lo; i--) {
        if (g_frames[i].acked_frags < g_frames[i].total_frags &&
           (now_ms - g_frames[i].frame_first_send_ms) < cfg->ack_timeout_ms) {
            n++;
        }
    }
    return n;
}

static int parse_ip_list(const char *str, char bufs[MAX_IPS][64], const char *ptrs[MAX_IPS]) {
    if (!str || !*str) return 0;
    char tmp[1024];
    strncpy(tmp, str, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';

    int count = 0;
    char *token = strtok(tmp, ",");
    while (token && count < MAX_IPS) {
        while (*token == ' ') token++;
        char *end = token + strlen(token) - 1;
        while (end > token && *end == ' ') { *end = '\0'; end--; }
        strncpy(bufs[count], token, 63);
        bufs[count][63] = '\0';
        ptrs[count] = bufs[count];
        count++;
        token = strtok(NULL, ",");
    }
    return count;
}

// str must have 1 to MAX_IPS addresses, all IPv4
static int check_ip_list(const char *option, const char *str, const char *ptrs[MAX_IPS], int count) {
    int num_addrs = 1;
    for (const char *p = str; *p; p++) num_addrs += (*p == ',');
    if (count != num_addrs) {
        fprintf(stderr, "Error: %s needs 1 to %d comma-separated IPv4 addresses, got \"%s\".\n", option, MAX_IPS, str);
        return 0;
    }
    for (int i = 0; i < count; i++) {
        struct in_addr addr;
        if (inet_pton(AF_INET, ptrs[i], &addr) != 1) {
            fprintf(stderr, "Error: %s: \"%s\" is not an IPv4 address.\n", option, ptrs[i]);
            return 0;
        }
    }
    return 1;
}

// sleeps 0.1 ms between checks for packets. In tests on a VM, sleeping until a packet arrived gave higher
// RTTs: after sleeps of more than about 0.2 ms, the CPU ran slower for a while.
static void step(void) {
    quic_endpoint_step(endpoint);
    usleep(100);
}

// run the event loop until end_ms; 0 if the connection ended or we were told to stop
static int step_until(double end_ms) {
    while (!g_stop && is_connected(endpoint)) {
        if (get_time_ms() >= end_ms) return 1;
        step();
    }
    return 0;
}

// log the addresses of each open path; the qlog identifies paths only by path_id
static void print_paths(void) {
    int count = 0;
    for (uint64_t path_id = 0; path_id < MAX_PATHS; path_id++) {
        struct sockaddr_in local = {0}, peer = {0};
        socklen_t len;
        if (xqc_path_get_local_addr(endpoint->conn, path_id, (struct sockaddr *)&local, sizeof(local), &len) != XQC_OK
            || xqc_path_get_peer_addr(endpoint->conn, path_id, (struct sockaddr *)&peer, sizeof(peer), &len) != XQC_OK) {
            continue;
        }
        char local_ip[INET_ADDRSTRLEN], peer_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &local.sin_addr, local_ip, sizeof(local_ip));
        inet_ntop(AF_INET, &peer.sin_addr, peer_ip, sizeof(peer_ip));
        printf("[path] path_id=%d local=%s peer=%s\n", (int)path_id, local_ip, peer_ip);
        count++;
    }
    printf("[path] %d paths\n", count);
    fflush(stdout);
}

// clean-up helper
static void free_frames(void) {
    for (int i = 0; i < g_frame_count; i++) {
        if (g_frames[i].frags) free(g_frames[i].frags);
    }
    free(g_frames);
    g_frames = NULL;
}

// summary helpers
static int compare_doubles(const void *a, const void *b) {
    double arg1 = *(const double *)a;
    double arg2 = *(const double *)b;
    if (arg1 < arg2) return -1;
    if (arg1 > arg2) return 1;
    return 0;
}
static void print_rtt_summary(void) {
    if (g_verbose < 1) return;

    double *rtts = malloc((g_frame_count > 0 ? g_frame_count : 1) * sizeof(double));
    int count = 0, lost = 0;

    for (int i = 0; i < g_frame_count; i++) {
        if (g_frames[i].acked_frags == g_frames[i].total_frags) {
            rtts[count++] = g_frames[i].frame_complete_ms - g_frames[i].frame_first_send_ms;
        } else {
            lost++;
        }
    }

    printf("\n=========================================\n");
    printf(" REPLAY SUMMARY\n");
    printf("=========================================\n");
    printf(" Frames Sent          : %d\n", g_frame_count);
    printf(" Frames Fully ACKed   : %d\n", count);
    printf(" Frames Lost/Partial  : %d\n", lost);
    printf(" Remote ACKs Received : %d\n", g_remote_ack_count);
    printf(" Frames Skipped       : %d\n", g_frames_skipped);
    printf(" Fragments Refused    : %d\n", g_send_refused);

    if (count > 0) {
        qsort(rtts, count, sizeof(double), compare_doubles);
        printf(" Min Frame RTT        : %.2f ms\n", rtts[0]);
        printf(" Median Frame RTT     : %.2f ms\n", rtts[count / 2]);
        printf(" p95 Frame RTT        : %.2f ms\n", rtts[(int)(count * 0.95)]);
        printf(" Max Frame RTT        : %.2f ms\n", rtts[count - 1]);
    }
    printf("=========================================\n");
    free(rtts);
}

// receive callback of the side that sends the frames
static void on_ack_recv(const uint8_t *data, size_t len, void *user_data) {
    double recv_time = get_time_ms();
    if (len >= sizeof(wire_ack_t)) {
        const wire_ack_t *ack = (const wire_ack_t *)data;

        if (ack->frame_id == DONE_FRAME_ID) g_trace_done = 1;
        if (ack->frame_id < 0) return;
        g_remote_ack_count++;

        int lo = g_frame_count - ACK_LOOKBACK;
        if (lo < 0) lo = 0;

        for (int i = g_frame_count - 1; i >= lo; i--) {
            if (g_frames[i].frame_id == ack->frame_id) {

                LOG_PRINT(2, ">>> [FRAG RECIEVED] frame_id=%d frag_idx=%d frame_count=%i\n",
                ack->frame_id, ack->frag_idx, i);

                if (ack->frag_idx < g_frames[i].total_frags &&
                    !g_frames[i].frags[ack->frag_idx].ack_received &&
                    !g_frames[i].frags[ack->frag_idx].refused) {

                    g_frames[i].frags[ack->frag_idx].recv_time_ms = recv_time;
                    g_frames[i].frags[ack->frag_idx].ack_received = 1;
                    g_frames[i].acked_frags++;

                    double frag_rtt = recv_time - g_frames[i].frags[ack->frag_idx].send_time_ms;

                    LOG_PRINT(2, ">>> [FRAG RECIEVED] frame_id=%d frag_idx=%d | Measured RTT: %.2f ms\n",
                                    ack->frame_id, ack->frag_idx, frag_rtt);

                    if (frag_log) {
                        fprintf(frag_log, "%d,%d,%.2f,%.2f,%.2f\n",
                                ack->frame_id,
                                ack->frag_idx,
                                g_frames[i].frags[ack->frag_idx].send_time_ms,
                                recv_time,
                                frag_rtt);
                        if (g_verbose >= 2) fflush(frag_log);
                    }

                    // check if frame complete
                    if (g_frames[i].acked_frags == g_frames[i].total_frags) {
                        g_frames[i].frame_complete_ms = recv_time;
                        double frame_rtt = recv_time - g_frames[i].frame_first_send_ms;

                        LOG_PRINT(2, ">>> [FRAME COMPLETE] frame_id=%d | Measured RTT: %.2f ms\n",
                                    ack->frame_id, frame_rtt);

                        if (frame_log) {
                            fprintf(frame_log, "%d,%.2f,%.2f,%.2f\n",
                                    ack->frame_id,
                                    g_frames[i].frame_first_send_ms,
                                    recv_time,
                                    frame_rtt);
                            if (g_verbose >= 2) fflush(frame_log);
                        }
                    }
                }
                return;
            }
        }
    }
}

// receive callback of the side that acknowledges the frames
static void on_frame_recv(const uint8_t *data, size_t len, void *user_data) {
    if (len >= sizeof(wire_frame_t)) {
        const wire_frame_t *frame = (const wire_frame_t *)data;


        wire_ack_t ack;
        ack.frame_id = frame->frame_id;
        ack.frag_idx = frame->frag_idx;
        ack.status = 1;

        LOG_PRINT(2, ">>> [FRAG RECIEVED] frame_id=%d frag_idx=%d\n",
                        frame->frame_id, frame->frag_idx);

        if (frame->frame_id == DONE_FRAME_ID) g_trace_done = 1;
        else g_frags_received++;

        if (frag_log && frame->frame_id != DONE_FRAME_ID) {
            fprintf(frag_log, "%d,%d,%.2f\n",
                    frame->frame_id,
                    frame->frag_idx,
                    get_time_ms());
            if (g_verbose >= 2) fflush(frag_log);
        }

        if (endpoint) {
            if (g_num_pending_acks == MAX_PENDING_ACKS) flush_pending_acks();
            g_pending_acks[g_num_pending_acks++] = ack;
        }
    }
}

static void print_usage(const char *prog_name) {
    printf("Usage: %s (--listen | --connect PEER_IPS) [options]\n", prog_name);
    printf("  -L, --listen            Wait for one connection on the local IPs\n");
    printf("  -C, --connect PEER_IPS  Connect to these comma-separated IPs; opens a path per (local, peer) pair\n");
    printf("  -t, --trace FILE        Send the frames of this trace; without it, acknowledge the peer's\n");
    printf("  -l LOCAL_IPS            Comma-separated local IPs\n");
    printf("  -p PORT                 UDP port of the listening side (default: 8000)\n");
    printf("  -s SCHEDULER            minrtt, pmp, psp, rmp, omp, bi, bfec, rspread or dp (default: pmp)\n");
    printf("  -c CONGESTION           cubic, bbrv1, bbrv2 or reno (default: cubic)\n");
    printf("  -o FILE                 Frame log, when sending (default: frames.csv)\n");
    printf("  -F FILE                 Fragment log (default: frags.csv)\n");
    printf("  -q FILE                 QUIC event log (default: replay.qlog)\n");
    printf("  -v LEVEL, -Q            0 = silent, 1 = summary (-Q), 2 = every fragment (default: 2)\n");
    printf("  -D, -w N, -T MS         Skip frames while N frames (default: 1) sent in the last MS ms are unacked\n");
    printf("  -E SCHEME               FEC scheme offered to the schedulers: rs, xor or pkm (default: rs)\n");
    printf("  -R, -P N, -G            RTP encapsulation, PDU Set marking, RTP tag\n");
    printf("Exits 0 only if the whole trace was sent (or, on the other side, its end was received).\n");
}

static int start_endpoint(const app_config_t *cfg, const char *local_ips[MAX_IPS], int num_local_addrs,
                          const char *peer_ips[MAX_IPS], int num_peer_addrs) {
    quic_recv_cb recv_cb = cfg->trace_file ? on_ack_recv : on_frame_recv;

    if (cfg->listen) {
        quic_server_config_t config = {
            .listen_port = cfg->port,
            .num_local_addrs = num_local_addrs,
            .enable_datagram = 1,
            .recv_cb = recv_cb,
            .scheduler = cfg->scheduler,
            .congestion = cfg->congestion,
            .enable_redundancy = 1,
            .sendmmsg_on = 1,
            .rtp_encap = cfg->rtp, .rtp_pdu_set = cfg->pdu_set, .rtp_tag = cfg->rtp_tag,
            .fec = cfg->fec,
            .qlog = cfg->qlog,
            .user_data = NULL
        };
        for (int i = 0; i < num_local_addrs; i++) config.local_ips[i] = local_ips[i];
        endpoint = quic_server_start(&config);
    } else {
        quic_client_config_t config = {
            .num_peer_addrs = num_peer_addrs,
            .num_local_addrs = num_local_addrs,
            .peer_port = cfg->port,
            .enable_datagram = 1,
            .recv_cb = recv_cb,
            .scheduler = cfg->scheduler,
            .congestion = cfg->congestion,
            .enable_redundancy = 1,
            .sendmmsg_on = 1,
            .rtp_encap = cfg->rtp, .rtp_pdu_set = cfg->pdu_set, .rtp_tag = cfg->rtp_tag,
            .fec = cfg->fec,
            .qlog = cfg->qlog,
            .user_data = NULL
        };
        for (int i = 0; i < num_peer_addrs; i++) config.peer_ips[i] = peer_ips[i];
        for (int i = 0; i < num_local_addrs; i++) config.local_ips[i] = local_ips[i];
        endpoint = quic_client_start(&config);
    }
    return endpoint != NULL;
}

static int wait_for_connection(void) {
    double deadline = get_time_ms() + CONNECT_TIMEOUT_MS;
    while (!is_connected(endpoint)) {
        if (g_stop) return 0;
        if (get_time_ms() >= deadline) {
            fprintf(stderr, "Error: no connection after %.0f s.\n", CONNECT_TIMEOUT_MS / 1000);
            return 0;
        }
        step();
    }
    return 1;
}

// acknowledge the peer's frames until the connection closes; 1 if the peer sent its whole trace
static int receive_trace(void) {
    int paths_printed = 0;
    while (!g_stop && is_connected(endpoint)) {
        step();
        flush_pending_acks();
        if (!paths_printed && g_frags_received > 0 && is_connected(endpoint)) {
            print_paths();
            paths_printed = 1;
        }
    }
    LOG_PRINT(1, "Fragments received: %d\n", g_frags_received);
    if (!g_trace_done) fprintf(stderr, "Error: %s before the end of the trace.\n", g_stop ? "stopped" : "the connection ended");
    return g_trace_done;
}


// open a trace and read past its header, so that only frames are left; NULL if it is not a trace of frames
static FILE *open_trace(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        perror(path);
        return NULL;
    }
    char header[2048] = "";
    if (fgets(header, sizeof(header), f)) header[strcspn(header, "\r\n")] = 0;
    if (strcmp(header, "offset_ms,frame_id,frame_type,size") != 0
        && strcmp(header, "timestamp_ms,frame_id,frame_type,size") != 0) {
        fprintf(stderr, "Error: the first line of %s must be offset_ms,frame_id,frame_type,size "
                        "(or timestamp_ms for offset_ms).\n", path);
        fclose(f);
        return NULL;
    }
    return f;
}


// replay the trace, open after its header; 1 if the receiver was there until its end
static int send_trace(FILE *f, app_config_t *cfg) {
    // paths open one per round trip after the handshake: keep the event loop running meanwhile
    if (!step_until(get_time_ms() + START_DELAY_MS)) goto interrupted;
    print_paths();

    g_frames = malloc(g_max_frames * sizeof(frame_state_t));
    char line[2048];
    int first_match = 1;
    double first_offset_ms = 0.0, test_start_ms = 0.0;
    int g_cur_frame_id = -1, g_skip_frame_id = -2;

    // loop through frames
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (strlen(line) == 0) continue;

        char line_copy[2048];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        line_copy[sizeof(line_copy) - 1] = '\0';

        char *cols[12]; int col_count = 0; char *ptr = line_copy; char *token = NULL;
        while ((token = strsep(&ptr, ",")) != NULL && col_count < 12) cols[col_count++] = token;
        if (col_count < 4) continue;

        double send_offset_ms = atof(cols[0]);
        int frame_id          = atoi(cols[1]);
        int frame_type        = atoi(cols[2]);
        int size              = atoi(cols[3]);

        if (first_match) {
            first_offset_ms = send_offset_ms;
            test_start_ms = get_time_ms();
            first_match = 0;
        }

        double rel_offset_ms = send_offset_ms - first_offset_ms;
        double target_time = test_start_ms + rel_offset_ms;

        // wait until time to send frame
        if (!step_until(target_time)) goto interrupted;

        // backpressure
        if (cfg->drop_on_unacked && frame_id != g_cur_frame_id) {
            g_cur_frame_id = frame_id;
            if (frames_inflight(get_time_ms(), cfg) >= cfg->max_inflight) {
                g_skip_frame_id = frame_id;
                g_frames_skipped++;
            } else {
                g_skip_frame_id = -2;
                g_frames_sent++;
            }
        }
        if (cfg->drop_on_unacked && frame_id == g_skip_frame_id) continue;

        // calculate num of fragments
        size_t total_size = (size > 0) ? (size_t)size : sizeof(wire_frame_t);
        uint32_t total_frags = (total_size + MAX_PAYLOAD_MPS - 1) / MAX_PAYLOAD_MPS;

        // init frame state
        if (g_frame_count >= g_max_frames) {
            g_max_frames *= 2;
            g_frames = realloc(g_frames, g_max_frames * sizeof(frame_state_t));
        }

        frame_state_t *frm = &g_frames[g_frame_count++];
        frm->frame_id = frame_id;
        frm->frame_type = frame_type;
        frm->total_size_bytes = total_size;
        frm->total_frags = total_frags;
        frm->acked_frags = 0;
        frm->frame_first_send_ms = get_time_ms();
        frm->frame_complete_ms = 0.0;
        frm->frags = malloc(total_frags * sizeof(frag_record_t));

        // send frags of frame in batch
        struct iovec *iovs = malloc(total_frags * sizeof(struct iovec));
        uint8_t *sendbufs = calloc(total_frags, 1500);

        size_t bytes_remaining = total_size;
        for (uint32_t i = 0; i < total_frags; i++) {
            size_t frag_len = (bytes_remaining > MAX_PAYLOAD_MPS) ? MAX_PAYLOAD_MPS : bytes_remaining;
            bytes_remaining -= frag_len;
            if (frag_len < sizeof(wire_frame_t)) frag_len = sizeof(wire_frame_t);

            frm->frags[i].frag_idx = i;
            frm->frags[i].payload_len = (uint32_t)frag_len;
            frm->frags[i].send_time_ms = get_time_ms();
            frm->frags[i].recv_time_ms = 0.0;
            frm->frags[i].ack_received = 0;
            frm->frags[i].refused = 0;

            uint8_t *sendbuf = sendbufs + (i * 1500);
            wire_frame_t *wire = (wire_frame_t *)sendbuf;
            wire->frame_id = frame_id;
            wire->frame_type = (uint8_t)frame_type;
            wire->frag_idx = i;
            wire->total_frags = total_frags;

            iovs[i].iov_base = sendbuf;
            iovs[i].iov_len = frag_len;
        }

        // send all fragments in a single call
        int error = quic_send_msg(endpoint, iovs, total_frags);

        if (error < 0) {
            // error
            g_send_refused += total_frags;
            for (uint32_t i = 0; i < total_frags; i++) {
                frm->frags[i].refused = 1;
            }
        }

        free(sendbufs);
        free(iovs);
    }

    if (g_frame_count == 0) {
        fprintf(stderr, "Error: the trace has no frames.\n");
        return 0;
    }
    if (!step_until(get_time_ms() + DRAIN_MS)) goto interrupted;

    // make sure the receiver is still there and knows that it got the whole trace; the close may be lost
    wire_frame_t done = { .frame_id = DONE_FRAME_ID };
    for (int i = 0; i < DONE_COPIES && !g_trace_done; i++) {
        quic_send(endpoint, (const uint8_t *)&done, sizeof(done));
        if (!step_until(get_time_ms() + DONE_INTERVAL_MS)) goto interrupted;
    }
    if (!g_trace_done) fprintf(stderr, "Error: the receiver stopped responding before the end of the trace.\n");
    return g_trace_done;

interrupted:
    fprintf(stderr, "Error: %s before the end of the trace.\n", g_stop ? "stopped" : "the connection ended");
    return 0;
}

int main(int argc, char *argv[]) {
    app_config_t cfg = {
        .verbose         = get_env_or_default_int("APP_VERBOSE", 2),
        .trace_file      = get_env_or_default("APP_TRACE_FILE", NULL),
        .port            = get_env_or_default_int("APP_PEER_PORT", 8000),
        .scheduler       = get_env_or_default("APP_SCHEDULER", "pmp"),
        .congestion      = get_env_or_default("APP_CONGESTION", "cubic"),
        .frame_log       = get_env_or_default("APP_FRAME_LOG_FILE", "frames.csv"),
        .frag_log        = get_env_or_default("APP_FRAG_LOG_FILE", "frags.csv"),
        .qlog            = get_env_or_default("APP_QLOG_FILE", "replay.qlog"),
        .raw_local_ips   = get_env_or_default("APP_LOCAL_IPS", "127.0.0.1"),
        .raw_peer_ips    = NULL,
        .drop_on_unacked = get_env_or_default_int("APP_DROP_ON_UNACKED", 0),
        .max_inflight    = get_env_or_default_int("APP_MAX_INFLIGHT", 1),
        .ack_timeout_ms  = get_env_or_default_double("APP_ACK_TIMEOUT_MS", 200.0),
        .rtp             = get_env_or_default_int("APP_RTP", 0),
        .pdu_set         = get_env_or_default_int("APP_PDU_SET", 0),
        .rtp_tag         = get_env_or_default_int("APP_RTP_TAG", 0),
        // FEC is always on: the scheduler decides which packets it protects (main decides for bfec). The
        // rate is the repairs per fragment of a protected message, unless the scheduler sets their number
        // (only dp does).
        .fec = {
            .scheme             = get_env_or_default("APP_FEC", "rs"),
            .block              = get_env_or_default_int("APP_FEC_BLOCK", 0),
            .rate               = (float)get_env_or_default_double("APP_FEC_RATE", 1.0),
            .repairs_on_standby = get_env_or_default_int("APP_FEC_STANDBY", 0),
            .dynamic            = get_env_or_default_int("APP_FEC_DYNAMIC", 1),
            .min_frags          = get_env_or_default_int("APP_FEC_MIN_FRAGS", 0),
            .standby_paths      = get_env_or_default("APP_STANDBY_PATHS", "")
        }
    };

    static struct option long_options[] = {
        {"listen", no_argument, 0, 'L'}, {"connect", required_argument, 0, 'C'},
        {"trace", required_argument, 0, 't'}, {"help", no_argument, 0, 'h'},
        {0, 0, 0, 0}
    };

    int opt, option_index = 0;
    while ((opt = getopt_long(argc, argv, "LC:t:p:l:s:c:o:q:v:QF:Dw:T:RP:GE:h", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'L': cfg.listen = 1; break;
            case 'C': cfg.raw_peer_ips = optarg; break;
            case 't': cfg.trace_file = optarg; break;
            case 'p': cfg.port = atoi(optarg); break;
            case 'l': cfg.raw_local_ips = optarg; break;
            case 's': cfg.scheduler = optarg; break;
            case 'c': cfg.congestion = optarg; break;
            case 'o': cfg.frame_log = optarg; break;
            case 'q': cfg.qlog = optarg; break;
            case 'v': cfg.verbose = atoi(optarg); break;
            case 'Q': cfg.verbose = 1; break;
            case 'F': cfg.frag_log = optarg; break;
            case 'D': cfg.drop_on_unacked = 1; break;
            case 'w': cfg.max_inflight = atoi(optarg); if (cfg.max_inflight < 1) cfg.max_inflight = 1; break;
            case 'T': cfg.ack_timeout_ms = atof(optarg); break;
            case 'R': cfg.rtp = 1; break;
            case 'P': cfg.pdu_set = atoi(optarg); break;
            case 'G': cfg.rtp_tag = 1; break;
            case 'E': cfg.fec.scheme = optarg; break;
            case 'h': print_usage(argv[0]); return EXIT_SUCCESS;
            default:  print_usage(argv[0]); return EXIT_FAILURE;
        }
    }

    g_verbose = cfg.verbose;
    // xquic's bfec only picks paths and leaves requesting FEC to the application
    cfg.fec.protect_all = cfg.scheduler && strcmp(cfg.scheduler, "bfec") == 0;

    if (optind != argc || cfg.listen == (cfg.raw_peer_ips != NULL)) {
        fprintf(stderr, "Error: give exactly one of --listen and --connect, and no other arguments.\n");
        return EXIT_FAILURE;
    }
    if (!quic_scheduler_is_known(cfg.scheduler)) {
        fprintf(stderr, "Error: unknown scheduler \"%s\".\n", cfg.scheduler);
        return EXIT_FAILURE;
    }
    if (!quic_congestion_is_known(cfg.congestion)) {
        fprintf(stderr, "Error: unknown congestion control \"%s\".\n", cfg.congestion);
        return EXIT_FAILURE;
    }

    char local_bufs[MAX_IPS][64]; const char *local_ips[MAX_IPS];
    int num_local_addrs = parse_ip_list(cfg.raw_local_ips, local_bufs, local_ips);
    if (!check_ip_list("-l", cfg.raw_local_ips, local_ips, num_local_addrs)) return EXIT_FAILURE;

    char peer_bufs[MAX_IPS][64]; const char *peer_ips[MAX_IPS];
    int num_peer_addrs = parse_ip_list(cfg.raw_peer_ips, peer_bufs, peer_ips);
    if (!cfg.listen && !check_ip_list("--connect", cfg.raw_peer_ips, peer_ips, num_peer_addrs)) return EXIT_FAILURE;
    if (num_local_addrs * num_peer_addrs > MAX_PATHS) {
        fprintf(stderr, "Error: %d local x %d peer IPs is more than %d paths.\n", num_local_addrs, num_peer_addrs, MAX_PATHS);
        return EXIT_FAILURE;
    }

    FILE *trace = NULL;
    if (cfg.trace_file && !(trace = open_trace(cfg.trace_file))) return EXIT_FAILURE;

    frag_log = fopen(cfg.frag_log, "w");
    if (frag_log) fprintf(frag_log, trace ? "frame_id,frag_idx,send_time_ms,recv_time_ms,rtt_ms\n"
                                          : "frame_id,frag_idx,recv_time_ms\n");
    if (trace) {
        frame_log = fopen(cfg.frame_log, "w");
        if (frame_log) fprintf(frame_log, "frame_id,send_time_ms,recv_time_ms,rtt_ms\n");
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    if (!start_endpoint(&cfg, local_ips, num_local_addrs, peer_ips, num_peer_addrs)) {
        fprintf(stderr, "Error: failed to start the QUIC endpoint.\n");
        return EXIT_FAILURE;
    }
    LOG_PRINT(1, "%s on port %d, %s frames, scheduler %s, congestion control %s\n",
              cfg.listen ? "Listening" : "Connecting", cfg.port, trace ? "sending" : "acknowledging",
              cfg.scheduler, cfg.congestion);

    int ok = wait_for_connection() && (trace ? send_trace(trace, &cfg) : receive_trace());

    if (trace) {
        print_rtt_summary();
        free_frames();
        fclose(trace);
    }
    quic_endpoint_stop(endpoint);
    if (frame_log) fclose(frame_log);
    if (frag_log) fclose(frag_log);
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
