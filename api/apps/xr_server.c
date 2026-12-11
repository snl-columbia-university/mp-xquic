#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include "../quic_api.h"

#define MAX_IPS 16
#define MAX_PENDING 4096

// Logging levels: 0 = SILENT, 1 = SUMMARY/STATUS, 2 = FULL/VERBOSE
static int g_verbose = 0; // Default to full logging
#define LOG_PRINT(level, fmt, ...) do { if (g_verbose >= (level)) (printf(fmt, ##__VA_ARGS__), fflush(stdout)); } while(0)

// --- Network Packet Structures ---

typedef struct __attribute__((packed)) {
    int32_t hit_id;
    int32_t client_id;      // Numeric ID of origin client
    float client_prep_ms;
    float server_proc_ms;   // Exact delay recorded in trace
} hit_request_t;

typedef struct __attribute__((packed)) {
    int32_t hit_id;
    int32_t client_id;      // Origin client ID preserved
    uint8_t status;
} hit_ack_t;

typedef struct {
    int active;
    quic_conn_t *conn;
    hit_ack_t ack;
    double target_send_time_ms;
} pending_ack_t;

static quic_endpoint_t *g_server = NULL;
static pending_ack_t g_pending_acks[MAX_PENDING] = {0};
static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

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

static void on_server_close(quic_conn_t *conn, void *user_data) {
    (void)user_data;
    for (int i = 0; i < MAX_PENDING; i++) {
        if (g_pending_acks[i].active && g_pending_acks[i].conn == conn) {
            g_pending_acks[i].active = 0;
            g_pending_acks[i].conn = NULL;
        }
    }
}

static void on_server_recv(quic_conn_t *conn, const uint8_t *data, size_t len, void *user_data) {
    (void)user_data;
    if (len >= sizeof(hit_request_t)) {
        const hit_request_t *req = (const hit_request_t *)data;

        LOG_PRINT(2, "<<< [SERVER RECV] hitId=%d from client_%d | Requested processing delay: %.2f ms\n",
                  req->hit_id, req->client_id, req->server_proc_ms);

        hit_ack_t ack = {
            .hit_id = req->hit_id,
            .client_id = req->client_id,
            .status = 1
        };

        // Queue the ACK instead of sleeping
        for (int i = 0; i < MAX_PENDING; i++) {
            if (!g_pending_acks[i].active) {
                g_pending_acks[i].conn = conn;
                g_pending_acks[i].ack = ack;
                g_pending_acks[i].target_send_time_ms = get_time_ms() + req->server_proc_ms;
                g_pending_acks[i].active = 1;
                break;
            }
        }
    }
}

void print_usage(const char *prog_name) {
    printf("Usage: %s [options]\n\n", prog_name);
    printf("  -l, --local-ips IPS    Comma-separated local IPs to bind (default: 127.0.0.2,127.0.0.3)\n");
    printf("  -s, --scheduler ALG    Scheduler algorithm (default: pmp)\n");
    printf("  -c, --congestion ALG   Congestion algorithm (default: cubic)\n");
    printf("  -q, --qlog FILE        qlog output file (default: server.qlog)\n");
    printf("  -v, --verbose LEVEL    Verbosity level: 0=silent, 1=status, 2=full (default: 2)\n");
    printf("  -Q, --quiet            Quiet mode (alias for -v 1)\n");
    printf("  -h, --help             Show this help message\n");
}

int main(int argc, char *argv[]) {
    const char *scheduler     = "pmp";
    const char *congestion    = "cubic";
    const char *raw_local_ips = "127.0.0.2,127.0.0.3";
    const char *out_qlog_file = "server.qlog";

    static struct option long_options[] = {
        {"local-ips",  required_argument, 0, 'l'},
        {"scheduler",  required_argument, 0, 's'},
        {"congestion", required_argument, 0, 'c'},
        {"qlog",       required_argument, 0, 'q'},
        {"verbose",    required_argument, 0, 'v'},
        {"quiet",      no_argument,       0, 'Q'},
        {"help",       no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int opt, option_index = 0;
    while ((opt = getopt_long(argc, argv, "l:s:c:q:v:Qh", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'l': raw_local_ips = optarg; break;
            case 's': scheduler     = optarg; break;
            case 'c': congestion    = optarg; break;
            case 'q': out_qlog_file = optarg; break;
            case 'v': g_verbose     = atoi(optarg); break;
            case 'Q': g_verbose     = 1; break;
            case 'h': print_usage(argv[0]); return EXIT_SUCCESS;
            default:  print_usage(argv[0]); return EXIT_FAILURE;
        }
    }

    // Parse comma-separated local IPs
    char local_bufs[MAX_IPS][64];
    const char *local_ips[MAX_IPS];
    int num_local_addrs = parse_ip_list(raw_local_ips, local_bufs, local_ips);

    if (num_local_addrs == 0) {
        fprintf(stderr, "Error: Must specify at least one local IP address.\n");
        return EXIT_FAILURE;
    }

    LOG_PRINT(1, "Starting QUIC Servers with %d local IP(s): ", num_local_addrs);
    for (int i = 0; i < num_local_addrs; i++) {
        LOG_PRINT(1, "%s ", local_ips[i]);
    }
    LOG_PRINT(1, "\n");

    // --- Server Endpoint Config (Port 8000) ---
    quic_endpoint_config_t config = {
        .mode            = QUIC_MODE_SERVER,
        .listen_port     = 8000,
        .num_local_addrs = (size_t)num_local_addrs,
        .sendmmsg_on     = 1,
        .qlog            = out_qlog_file,
        .recv_cb         = on_server_recv,
        .on_close        = on_server_close,
        .user_data       = &g_server,
        .server_conn = {
            .enable_datagram   = 1,
            .enable_redundancy = 1,
            .scheduler         = scheduler,
            .congestion        = congestion,
        },
    };

    for (int i = 0; i < num_local_addrs; i++) {
        config.local_ips[i] = local_ips[i];
    }

    LOG_PRINT(1, "Starting QUIC Replay Server 1 on port 8000...\n");
    g_server = quic_endpoint_start(&config);
    if (!g_server) {
        fprintf(stderr, "Failed to start Server 1!\n");
        return EXIT_FAILURE;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    LOG_PRINT(1, "Server running. Press Ctrl+C to stop.\n");
    
    // Main Non-Blocking Loop
    while (!g_stop) {
        if (g_server) quic_endpoint_step(g_server);

        double now = get_time_ms();
        for (int i = 0; i < MAX_PENDING; i++) {
            if (g_pending_acks[i].active && now >= g_pending_acks[i].target_send_time_ms) {
                if (g_server && g_pending_acks[i].conn) {
                    quic_send(g_pending_acks[i].conn, (const uint8_t *)&g_pending_acks[i].ack, sizeof(hit_ack_t));
                }
                g_pending_acks[i].active = 0;
                g_pending_acks[i].conn = NULL;
            }
        }
        
        usleep(100);
    }

    quic_endpoint_stop(g_server);
    return EXIT_SUCCESS;
}