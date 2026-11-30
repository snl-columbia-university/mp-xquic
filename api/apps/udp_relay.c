#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "../quic_api.h"

#define MAX_IPS 16
#define SETTLE_MS 1500.0

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

static int g_udp_fd = -1;
static struct sockaddr_in g_udp_addr;
static unsigned long g_udp_in, g_quic_out[2], g_refused[2], g_dropped_early, g_quic_in, g_udp_out, g_udp_err;
static unsigned long g_yield_backlog;

static const char *env_or(const char *name, const char *def) {
    const char *v = getenv(name);
    return (v && *v) ? v : def;
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static int parse_ip_list(const char *str, char bufs[MAX_IPS][64], const char *ptrs[MAX_IPS]) {
    if (!str || !*str) return 0;
    char tmp[1024];
    strncpy(tmp, str, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    int count = 0;
    for (char *tok = strtok(tmp, ", "); tok && count < MAX_IPS; tok = strtok(NULL, ", ")) {
        strncpy(bufs[count], tok, 63);
        bufs[count][63] = '\0';
        ptrs[count] = bufs[count];
        count++;
    }
    return count;
}

static int parse_udp_addr(const char *s, struct sockaddr_in *out) {
    char host[64];
    const char *colon = strrchr(s, ':');
    if (!colon || (size_t)(colon - s) >= sizeof(host)) return -1;
    memcpy(host, s, colon - s);
    host[colon - s] = '\0';
    int port = atoi(colon + 1);
    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)port);
    if (port <= 0 || port > 65535 || inet_pton(AF_INET, host, &out->sin_addr) != 1) return -1;
    return 0;
}

static int rtp_psi(const uint8_t *p, size_t n, int element_id) {
    if (n < 12 || (p[0] & 0xC0) != 0x80 || !(p[0] & 0x10)) return -1;
    size_t h = 12 + 4 * (size_t)(p[0] & 0x0F);
    if (n < h + 4 || p[h] != 0xBE || p[h + 1] != 0xDE) return -1;
    size_t end = h + 4 + 4 * (((size_t)p[h + 2] << 8) | p[h + 3]);
    if (end > n) return -1;
    for (size_t i = h + 4; i < end; ) {
        int id = p[i] >> 4;
        size_t len = (size_t)(p[i] & 0x0F) + 1;
        if (id == 0) { i++; continue; }
        if (id == 15 || i + 1 + len > end) break;
        if (id == element_id) return p[i + 1] & 0x0F;
        i += 1 + len;
    }
    return -1;
}

static void on_client_recv(const uint8_t *data, size_t len, void *user_data) {
    (void)user_data;
    g_quic_in++;
    if (sendto(g_udp_fd, data, len, 0, (struct sockaddr *)&g_udp_addr, sizeof(g_udp_addr)) < 0) g_udp_err++;
    else g_udp_out++;
}

static void on_server_recv(const uint8_t *data, size_t len, void *user_data) {
    (void)data; (void)len; (void)user_data;
}

int main(int argc, char *argv[]) {
    const char *mode = NULL;
    const char *raw_local = env_or("APP_LOCAL_IPS", "127.0.0.1");
    const char *raw_peer = env_or("APP_PEER_IPS", "");
    const char *sched = env_or("APP_SCHEDULER", "rmp");
    const char *cong = env_or("APP_CONGESTION", "bbrv1");
    const char *qlog = NULL;
    const char *udp = "127.0.0.1:5004";
    int port = 8000, pdu_set = 0, element_id = 7, backlog_max = 0;

    int opt;
    while ((opt = getopt(argc, argv, "m:l:r:p:s:c:q:u:P:e:b:h")) != -1) {
        switch (opt) {
            case 'm': mode = optarg; break;
            case 'l': raw_local = optarg; break;
            case 'r': raw_peer = optarg; break;
            case 'p': port = atoi(optarg); break;
            case 's': sched = optarg; break;
            case 'c': cong = optarg; break;
            case 'q': qlog = optarg; break;
            case 'u': udp = optarg; break;
            case 'P': pdu_set = atoi(optarg); break;
            case 'e': element_id = atoi(optarg); break;
            case 'b': backlog_max = atoi(optarg); break;
            default:
                fprintf(stderr, "usage: %s -m server|client -l ips [-r ips] [-u ip:port] [-p port] "
                                "[-s sched] [-c cc] [-q qlog] [-P 0|1|2] [-e element_id] [-b pkts]\n", argv[0]);
                return opt == 'h' ? EXIT_SUCCESS : EXIT_FAILURE;
        }
    }
    int is_server = mode && strcmp(mode, "server") == 0;
    if (!mode || (!is_server && strcmp(mode, "client") != 0)) {
        fprintf(stderr, "need -m server or -m client\n");
        return EXIT_FAILURE;
    }
    if (parse_udp_addr(udp, &g_udp_addr) != 0) {
        fprintf(stderr, "bad -u %s (want ip:port)\n", udp);
        return EXIT_FAILURE;
    }
    if (!qlog) qlog = is_server ? "server.qlog" : "client.qlog";

    char lbufs[MAX_IPS][64], pbufs[MAX_IPS][64];
    const char *lips[MAX_IPS], *pips[MAX_IPS];
    int nl = parse_ip_list(raw_local, lbufs, lips), np = parse_ip_list(raw_peer, pbufs, pips);
    if (nl == 0 || nl > 4 || np > 4 || (!is_server && np == 0)) {
        fprintf(stderr, "need 1-4 local IPs%s\n", is_server ? "" : " and 1-4 peer IPs");
        return EXIT_FAILURE;
    }

    g_udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_udp_fd < 0) { perror("socket"); return EXIT_FAILURE; }
    if (is_server) {
        int rcv = 8 << 20;
        setsockopt(g_udp_fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
        if (bind(g_udp_fd, (struct sockaddr *)&g_udp_addr, sizeof(g_udp_addr)) < 0) { perror("bind"); return EXIT_FAILURE; }
        fcntl(g_udp_fd, F_SETFL, fcntl(g_udp_fd, F_GETFL, 0) | O_NONBLOCK);
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    setvbuf(stdout, NULL, _IOLBF, 0);

    quic_endpoint_t *ep;
    if (is_server) {
        quic_server_config_t config = {
            .listen_port = port, .num_local_addrs = nl, .enable_datagram = 1, .recv_cb = on_server_recv,
            .scheduler = sched, .congestion = cong, .enable_redundancy = 1, .sendmmsg_on = 1,
            .rtp_encap = pdu_set ? 1 : 0, .rtp_pdu_set = pdu_set, .qlog = qlog,
        };
        for (int i = 0; i < nl; i++) config.local_ips[i] = lips[i];
        ep = quic_server_start(&config);
    } else {
        quic_client_config_t config = {
            .num_peer_addrs = np, .num_local_addrs = nl, .peer_port = port, .enable_datagram = 1,
            .recv_cb = on_client_recv, .scheduler = sched, .congestion = cong, .enable_redundancy = 1,
            .sendmmsg_on = 1, .rtp_encap = pdu_set ? 1 : 0, .rtp_pdu_set = pdu_set, .qlog = qlog,
        };
        for (int i = 0; i < np; i++) config.peer_ips[i] = pips[i];
        for (int i = 0; i < nl; i++) config.local_ips[i] = lips[i];
        ep = quic_client_start(&config);
    }
    if (!ep) { fprintf(stderr, "failed to start the QUIC endpoint\n"); return EXIT_FAILURE; }
    printf("[relay] %s up: sched %s, cc %s, udp %s\n", mode, sched, cong, udp);

    while (!g_stop && !is_connected(ep)) { quic_endpoint_step(ep); usleep(100); }
    double ready_at = now_ms() + SETTLE_MS, next_report = now_ms() + 5000.0;
    printf("[relay] connected\n");

    uint8_t buf[MAX_DGRAM_SIZE];
    double next_stats = 0;
    uint64_t lo_sent_base = 0, lo_sent = 0;
    int lo_base_set = 0;
    while (!g_stop && is_connected(ep)) {
        quic_endpoint_step(ep);
        if (is_server) {
            if (backlog_max > 0 && now_ms() >= next_stats) {
                uint64_t sent = 0;
                next_stats = now_ms() + 2.0;
                if (quic_path_stats(ep, 1, NULL, &sent) == 0) {
                    if (!lo_base_set && g_quic_out[0] == 0) lo_sent_base = sent;
                    lo_sent = sent;
                }
            }
            for (int burst = 0; burst < 256; burst++) {
                ssize_t n = recv(g_udp_fd, buf, sizeof(buf), 0);
                if (n <= 0) break;
                g_udp_in++;
                if (now_ms() < ready_at) { g_dropped_early++; continue; }
                int psi = rtp_psi(buf, (size_t)n, element_id);
                int prio = (psi >= 1 && psi <= 4) ? 1 : 0;
                if (prio == 0) {
                    if (backlog_max > 0) {
                        long waiting = (long)g_quic_out[0] - (long)(lo_sent - lo_sent_base);
                        if (waiting > backlog_max) { g_yield_backlog++; continue; }
                    }
                    lo_base_set = 1;
                }
                int ret = quic_send(ep, buf, (size_t)n, (uint8_t)prio);
                if (ret < 0) g_refused[prio]++; else g_quic_out[prio]++;
            }
        }
        double t = now_ms();
        if (t >= next_report) {
            next_report = t + 5000.0;
            if (is_server) printf("[relay] udp in %lu | quic out high %lu low %lu | refused high %lu low %lu | early drop %lu | "
                                  "low dropped on backlog %lu\n",
                                  g_udp_in, g_quic_out[1], g_quic_out[0], g_refused[1], g_refused[0], g_dropped_early, g_yield_backlog);
            else printf("[relay] quic in %lu | udp out %lu | udp errors %lu\n", g_quic_in, g_udp_out, g_udp_err);
        }
        usleep(100);
    }

    if (is_server) printf("[relay] done: udp in %lu | quic out high %lu low %lu | refused high %lu low %lu | early drop %lu | "
                          "low dropped on backlog %lu\n",
                          g_udp_in, g_quic_out[1], g_quic_out[0], g_refused[1], g_refused[0], g_dropped_early, g_yield_backlog);
    else printf("[relay] done: quic in %lu | udp out %lu | udp errors %lu\n", g_quic_in, g_udp_out, g_udp_err);
    quic_endpoint_stop(ep);
    close(g_udp_fd);
    return EXIT_SUCCESS;
}
