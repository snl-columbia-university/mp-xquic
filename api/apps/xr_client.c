#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include "../quic_api.h"

#define MAX_HITS 4096
#define MAX_IPS  16

// Logging levels: 0 = SILENT, 1 = SUMMARY, 2 = FULL/VERBOSE
static int g_verbose = 0; // Default to full logging
#define LOG_PRINT(level, fmt, ...) do { if (g_verbose >= (level)) (printf(fmt, ##__VA_ARGS__), fflush(stdout)); } while(0)

// --- Network Packet Structures ---

typedef struct __attribute__((packed)) {
    int32_t hit_id;
    int32_t client_id;
    float client_prep_ms;
    float server_proc_ms;
} hit_request_t;

typedef struct __attribute__((packed)) {
    int32_t hit_id;
    int32_t client_id;
    uint8_t status;
} hit_ack_t;

// --- State Tracking ---

typedef struct {
    int hit_id;
    double send_time_ms;
    double recv_time_ms;
    double rtt_ms;
    int ack_received;
} hit_record_t;

static hit_record_t g_records[MAX_HITS];
static int g_record_count = 0;
static int g_remote_ack_count = 0;
static int g_my_client_id = 1;
static FILE *g_rtt_log_file = NULL;
static quic_conn_t *g_conn = NULL;

static double get_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ts.tv_sec * 1000.0) + (ts.tv_nsec / 1000000.0);
}

// --- IP Parser Helper ---

static int parse_ip_list(const char *str, char bufs[MAX_IPS][64], const char *ptrs[MAX_IPS]) {
    if (!str || !*str) return 0;
    
    char tmp[1024];
    strncpy(tmp, str, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';

    int count = 0;
    char *token = strtok(tmp, ",");
    while (token && count < MAX_IPS) {
        // Trim leading spaces
        while (*token == ' ') token++;
        // Trim trailing spaces
        char *end = token + strlen(token) - 1;
        while (end > token && *end == ' ') { 
            *end = '\0'; 
            end--; 
        }

        strncpy(bufs[count], token, 63);
        bufs[count][63] = '\0';
        ptrs[count] = bufs[count];
        count++;
        token = strtok(NULL, ",");
    }
    return count;
}

// --- Connection & Receive Callbacks ---

static void on_client_close(quic_conn_t *conn, void *user_data) {
    (void)user_data;
    if (g_conn == conn) {
        g_conn = NULL;
    }
}

static void on_client_recv(quic_conn_t *conn, const uint8_t *data, size_t len, void *user_data) {
    (void)conn;
    (void)user_data;
    double recv_time = get_time_ms();

    if (len >= sizeof(hit_ack_t)) {
        const hit_ack_t *ack = (const hit_ack_t *)data;

        if (ack->client_id == g_my_client_id) {
            for (int i = 0; i < g_record_count; i++) {
                if (g_records[i].hit_id == ack->hit_id && !g_records[i].ack_received) {
                    g_records[i].recv_time_ms = recv_time;
                    g_records[i].rtt_ms = recv_time - g_records[i].send_time_ms;
                    g_records[i].ack_received = 1;

                    LOG_PRINT(2, ">>> [LOCAL ACK RECV] hitId=%d | Measured RTT: %.2f ms\n", 
                              ack->hit_id, g_records[i].rtt_ms);

                    if (g_rtt_log_file) {
                        fprintf(g_rtt_log_file, "%d,1,%.2f,%.2f,%.2f\n",
                                ack->hit_id,
                                g_records[i].send_time_ms,
                                g_records[i].recv_time_ms,
                                g_records[i].rtt_ms);
                        fflush(g_rtt_log_file);
                    }
                    return;
                }
            }
        } else {
            g_remote_ack_count++;
            LOG_PRINT(2, ">>> [REMOTE ACK RECV] hitId=%d from client_%d | recv_time=%.2f ms\n",
                      ack->hit_id, ack->client_id, recv_time);

            if (g_rtt_log_file) {
                fprintf(g_rtt_log_file, "%d,0,0.0,%.2f,0.0\n",
                        ack->hit_id, recv_time);
                fflush(g_rtt_log_file);
            }
            return;
        }
    }
}

// --- Summary Helper ---

static int compare_doubles(const void *a, const void *b) {
    double arg1 = *(const double *)a;
    double arg2 = *(const double *)b;
    if (arg1 < arg2) return -1;
    if (arg1 > arg2) return 1;
    return 0;
}

static void print_rtt_summary(void) {
    if (g_verbose < 1) return;

    double *rtts = malloc((g_record_count > 0 ? g_record_count : 1) * sizeof(double));
    if (!rtts) return;

    int count = 0;
    int lost = 0;

    for (int i = 0; i < g_record_count; i++) {
        if (g_records[i].ack_received) {
            rtts[count++] = g_records[i].rtt_ms;
        } else {
            lost++;
        }
    }

    printf("\n=========================================\n");
    printf(" REPLAY SUMMARY (Client ID: %d)\n", g_my_client_id);
    printf("=========================================\n");
    printf(" Local Hits Sent      : %d\n", g_record_count);
    printf(" Local ACKs Received  : %d\n", count);
    printf(" Unanswered / Lost    : %d\n", lost);
    printf(" Remote ACKs Received : %d\n", g_remote_ack_count);

    if (count > 0) {
        qsort(rtts, count, sizeof(double), compare_doubles);
        printf(" Min Local RTT        : %.2f ms\n", rtts[0]);
        printf(" Median Local RTT     : %.2f ms\n", rtts[count / 2]);
        printf(" p95 Local RTT        : %.2f ms\n", rtts[(int)(count * 0.95)]);
        printf(" Max Local RTT        : %.2f ms\n", rtts[count - 1]);
    }
    printf("=========================================\n");
    fflush(stdout);
    free(rtts);
}

void print_usage(const char *prog_name) {
    printf("Usage: %s [options]\n\n", prog_name);
    printf("  -t, --trace FILE       Trace CSV file (default: replay_trace.csv)\n");
    printf("  -i, --id NAME          Target peer ID / Client ID (default: client_1)\n");
    printf("  -p, --port PORT        Peer port (default: 8000)\n");
    printf("  -l, --local-ips IPS    Comma-separated local IPs (default: 127.0.0.1)\n");
    printf("  -r, --peer-ips IPS     Comma-separated peer IPs (default: 127.0.0.2,127.0.0.3)\n");
    printf("  -s, --scheduler ALG    Scheduler algorithm (default: pmp)\n");
    printf("  -c, --congestion ALG   Congestion algorithm (default: cubic)\n");
    printf("  -o, --out FILE         Output log (default: rtt_results.csv)\n");
    printf("  -v, --verbose LEVEL    Verbosity level: 0=silent, 1=summary, 2=full (default: 2)\n");
    printf("  -Q, --quiet            Quiet mode (alias for -v 1)\n");
    printf("  -h, --help             Show this help message\n");
}

int main(int argc, char *argv[]) {
    const char *trace_file    = "replay_trace.csv";
    const char *target_peer   = "client_1";
    int peer_port             = 8000;
    const char *scheduler     = "pmp";
    const char *congestion    = "cubic";
    const char *out_log_file  = "rtt_results.csv";
    const char *out_qlog_file = "client.qlog";
    const char *raw_local_ips = "127.0.0.1";
    const char *raw_peer_ips  = "127.0.0.2,127.0.0.3";

    static struct option long_options[] = {
        {"trace",      required_argument, 0, 't'},
        {"id",         required_argument, 0, 'i'},
        {"port",       required_argument, 0, 'p'},
        {"local-ips",  required_argument, 0, 'l'},
        {"peer-ips",   required_argument, 0, 'r'},
        {"scheduler",  required_argument, 0, 's'},
        {"congestion", required_argument, 0, 'c'},
        {"qlog",       required_argument, 0, 'q'},
        {"out",        required_argument, 0, 'o'},
        {"verbose",    required_argument, 0, 'v'},
        {"quiet",      no_argument,       0, 'Q'},
        {"help",       no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int opt, option_index = 0;
    while ((opt = getopt_long(argc, argv, "t:i:p:l:r:s:c:o:q:v:Qh", long_options, &option_index)) != -1) {
        switch (opt) {
            case 't': trace_file    = optarg; break;
            case 'i': target_peer   = optarg; break;
            case 'p': peer_port     = atoi(optarg); break;
            case 'l': raw_local_ips = optarg; break;
            case 'r': raw_peer_ips  = optarg; break;
            case 's': scheduler     = optarg; break;
            case 'c': congestion    = optarg; break;
            case 'o': out_log_file  = optarg; break;
            case 'q': out_qlog_file = optarg; break;
            case 'v': g_verbose     = atoi(optarg); break;
            case 'Q': g_verbose     = 1; break;
            case 'h': print_usage(argv[0]); return EXIT_SUCCESS;
            default:  print_usage(argv[0]); return EXIT_FAILURE;
        }
    }

    char local_bufs[MAX_IPS][64];
    const char *local_ips[MAX_IPS];
    int num_local_addrs = parse_ip_list(raw_local_ips, local_bufs, local_ips);

    char peer_bufs[MAX_IPS][64];
    const char *peer_ips[MAX_IPS];
    int num_peer_addrs = parse_ip_list(raw_peer_ips, peer_bufs, peer_ips);

    if (num_local_addrs == 0 || num_peer_addrs == 0) {
        fprintf(stderr, "Error: Must specify at least one local and peer IP address.\n");
        return EXIT_FAILURE;
    }

    if (sscanf(target_peer, "client_%d", &g_my_client_id) != 1) {
        g_my_client_id = atoi(target_peer);
        if (g_my_client_id <= 0) g_my_client_id = 1;
    }

    g_rtt_log_file = fopen(out_log_file, "w");
    if (!g_rtt_log_file) {
        perror("Failed to create output file");
        return EXIT_FAILURE;
    }
    fprintf(g_rtt_log_file, "hit_id,is_mine,send_time_ms,recv_time_ms,rtt_ms\n");

    quic_endpoint_config_t ep_cfg = {
        .mode            = QUIC_MODE_CLIENT,
        .num_local_addrs = (size_t)num_local_addrs,
        .sendmmsg_on     = 1,
        .qlog            = out_qlog_file,
        .recv_cb         = on_client_recv,
        .on_close        = on_client_close,
        .user_data       = NULL,
    };
    for (int i = 0; i < num_local_addrs; i++) {
        ep_cfg.local_ips[i] = local_ips[i];
    }

    LOG_PRINT(1, "Starting QUIC Client [ID: %d | Peer: '%s']...\n", g_my_client_id, target_peer);
    LOG_PRINT(1, "Local IPs (%d): ", num_local_addrs);
    for (int i = 0; i < num_local_addrs; i++) LOG_PRINT(1, "%s ", local_ips[i]);
    LOG_PRINT(1, "\nPeer IPs  (%d): ", num_peer_addrs);
    for (int i = 0; i < num_peer_addrs; i++) LOG_PRINT(1, "%s ", peer_ips[i]);
    LOG_PRINT(1, "\n");

    quic_endpoint_t *client = quic_endpoint_start(&ep_cfg);
    if (!client) {
        fprintf(stderr, "Failed to start client endpoint!\n");
        fclose(g_rtt_log_file);
        return EXIT_FAILURE;
    }

    quic_conn_config_t conn_cfg = {
        .num_peer_addrs    = (size_t)num_peer_addrs,
        .peer_port         = (uint16_t)peer_port,
        .enable_datagram   = 1,
        .enable_redundancy = 1,
        .scheduler         = scheduler,
        .congestion        = congestion,
    };
    for (int i = 0; i < num_peer_addrs; i++) {
        conn_cfg.peer_ips[i] = peer_ips[i];
    }

    g_conn = quic_connect(client, &conn_cfg);
    if (!g_conn) {
        fprintf(stderr, "Failed to initiate client connection!\n");
        quic_endpoint_stop(client);
        fclose(g_rtt_log_file);
        return EXIT_FAILURE;
    }

    double deadline = get_time_ms() + CONNECTION_TIMEOUT * MAX_IPS;
    while (g_conn && !is_connected(g_conn)) {
        quic_endpoint_step(client);
        usleep(100);

        if (get_time_ms() >= deadline) {
            fprintf(stderr, "Handshake failed to complete.\n");
            quic_endpoint_stop(client);
            fclose(g_rtt_log_file);
            return EXIT_FAILURE;
        }
    }

    FILE *f = fopen(trace_file, "r");
    if (!f) {
        perror("Failed to open trace CSV");
        quic_endpoint_stop(client);
        fclose(g_rtt_log_file);
        return EXIT_FAILURE;
    }

    LOG_PRINT(1, "Replaying trace '%s' for peer '%s'...\n", trace_file, target_peer);

    char line[2048];
    int parsed_lines = 0;
    int matched_lines = 0;

    int first_match = 1;
    double first_offset_ms = 0.0;
    double test_start_ms = 0.0;

    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (strlen(line) == 0 || strstr(line, "offset_ms") != NULL) continue;

        char line_copy[2048];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        line_copy[sizeof(line_copy) - 1] = '\0';

        char *cols[12];
        int col_count = 0;
        char *ptr = line_copy;
        char *token = NULL;

        while ((token = strsep(&ptr, ",")) != NULL && col_count < 12) {
            cols[col_count++] = token;
        }

        if (col_count < 8) continue;

        double send_offset_ms = atof(cols[0]);
        char *peer            = cols[2];
        char *event           = cols[4];
        char *direction       = cols[5];
        int hit_id            = atoi(cols[7]);

        float client_prep_ms = (col_count > 8 && strlen(cols[8]) > 0) ? (float)atof(cols[8]) : 10.0f;
        float server_proc_ms = (col_count > 9 && strlen(cols[9]) > 0) ? (float)atof(cols[9]) : 2.0f;

        parsed_lines++;

        if (strcmp(peer, target_peer) != 0) continue;
        if (strstr(event, "ApplyVelocity") == NULL && strstr(event, "hit") == NULL) continue;
        if (strcmp(direction, "send") != 0) continue;

        matched_lines++;

        if (first_match) {
            first_offset_ms = send_offset_ms;
            test_start_ms = get_time_ms();
            first_match = 0;
        }

        double rel_offset_ms = send_offset_ms - first_offset_ms;
        double target_time = test_start_ms + rel_offset_ms;
        
        // Wait non-blocking until target send time
        while (1) {
            double now = get_time_ms();
            if (now >= target_time) break;
            quic_endpoint_step(client);
            usleep(100); 
        }

        hit_request_t req = {
            .hit_id = hit_id,
            .client_id = g_my_client_id,
            .client_prep_ms = client_prep_ms,
            .server_proc_ms = server_proc_ms
        };

        if (g_record_count < MAX_HITS) {
            g_records[g_record_count].hit_id = hit_id;
            g_records[g_record_count].send_time_ms = get_time_ms();
            g_records[g_record_count].ack_received = 0;
            g_record_count++;
        }

        LOG_PRINT(2, ">>> [CLIENT SEND] hitId=%d | rel_offset=%.2fms | prep=%.2fms | srv_proc=%.2fms\n",
                  hit_id, rel_offset_ms, client_prep_ms, server_proc_ms);

        if (g_conn) {
            quic_send(g_conn, (const uint8_t *)&req, sizeof(req));
        }
    }

    fclose(f);

    if (matched_lines == 0) {
        LOG_PRINT(1, "\n[WARNING] Parsed %d rows, but 0 matched peer '%s' + event 'send'!\n", 
                  parsed_lines, target_peer);
    }

    // Process network events to catch final ACKs
    double end_wait = get_time_ms() + 3000.0;
    while (get_time_ms() < end_wait) {
        quic_endpoint_step(client);
        usleep(100);
    }

    print_rtt_summary();
    if (g_rtt_log_file) fclose(g_rtt_log_file);

    quic_endpoint_stop(client);
    fflush(stdout);
    fflush(stderr);
    exit(EXIT_SUCCESS);
}