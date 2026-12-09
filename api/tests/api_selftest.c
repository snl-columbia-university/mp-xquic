/*
 * Loopback self-test of the quic_api wrapper.
 *
 *   api_selftest <mode> [args]
 *
 *   lifecycle [n]            start/stop n client endpoints, including failed
 *                            starts and live connections; no descriptor may leak
 *   wait                     quic_endpoint_wait wakes for a pipe written by
 *                            another thread, and sleeps while idle
 *   multiconn [n] [rate] [s] n clients at `rate` datagrams/s for s seconds
 *                            against one multi-connection server (16 by
 *                            default: some 32 connecting at once overflow the
 *                            server's default socket buffer, and a client whose
 *                            handshake packet is dropped there starts ~700 ms late)
 *   multipath                three peer addresses give three active paths
 *   dnat                     the same peer address three times needs
 *                            per_path_sockets to get three paths
 *   idle [s]                 paths the scheduler does not use stay alive
 *   all                      every mode above with its defaults
 *
 * API_SELFTEST_SCHEDULER picks the multipath scheduler both ends use (default
 * psp); API_SELFTEST_VERBOSE=1 prints one line per client in multiconn.
 *
 * Each mode exits 0 on success. The server and every client of a mode run as
 * separate processes with one endpoint each, as they do in use:
 * xquic is single threaded per engine and keeps process-wide state.
 */
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* by path: the SDK's include directory, also searched, holds an installed copy */
#include "../quic_api.h"

#define CHECK(cond, ...)                                                  \
    do {                                                                    \
        if (!(cond)) {                                                      \
            printf("  FAIL: " __VA_ARGS__);                                 \
            printf("\n");                                                   \
            g_failed = 1;                                                   \
        }                                                                   \
    } while (0)

static int g_failed;
static char g_crt[300], g_key[300];

static const char *scheduler(void) {
    const char *s = getenv("API_SELFTEST_SCHEDULER");
    return s && *s ? s : "psp";
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static int count_fds(void) {
    int n = 0;
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    while (readdir(d)) n++;
    closedir(d);
    return n;
}

/* A UDP port nothing is bound to right now. */
static uint16_t free_port(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET };
    socklen_t len = sizeof(a);
    bind(fd, (struct sockaddr *)&a, sizeof(a));
    getsockname(fd, (struct sockaddr *)&a, &len);
    close(fd);
    return ntohs(a.sin_port);
}

static int make_cert(void) {
    char dir[] = "/tmp/api_selftest.XXXXXX";
    char cmd[1000];

    if (!mkdtemp(dir)) return -1;
    snprintf(g_crt, sizeof(g_crt), "%s/server.crt", dir);
    snprintf(g_key, sizeof(g_key), "%s/server.key", dir);
    snprintf(cmd, sizeof(cmd),
             "openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=api-selftest "
             "-keyout %s -out %s >/dev/null 2>&1", g_key, g_crt);
    return system(cmd) == 0 ? 0 : -1;
}

/* ------------------------------ echo server ------------------------------ */

typedef struct {
    int opens;
    int closes;
    int recv;               /* datagrams delivered to the server application */
    int send_errs;          /* echoes quic_conn_send refused */
    int last_send_err;
} server_report_t;

#define SRV_QUEUE 8192
#define SRV_CONNS 256

static struct {
    quic_conn_t *qc;
    uint16_t len;
    uint8_t data[1500];
} g_sq[SRV_QUEUE];
static unsigned g_sq_head, g_sq_tail;
static quic_conn_t *g_sconns[SRV_CONNS];
static server_report_t g_rep;
static volatile sig_atomic_t g_term;

static void on_term(int sig) { (void)sig; g_term = 1; }

static void srv_open(quic_conn_t *qc, void *ud) {
    (void)ud;
    g_rep.opens++;
    for (int i = 0; i < SRV_CONNS; i++) {
        if (!g_sconns[i]) { g_sconns[i] = qc; break; }
    }
}

static void srv_close(quic_conn_t *qc, void *ud) {
    (void)ud;
    g_rep.closes++;
    for (int i = 0; i < SRV_CONNS; i++) {
        if (g_sconns[i] == qc) g_sconns[i] = NULL;
    }
    /* the handle dies with this callback: drop its queued echoes */
    for (unsigned i = g_sq_head; i != g_sq_tail; i = (i + 1) % SRV_QUEUE) {
        if (g_sq[i].qc == qc) g_sq[i].qc = NULL;
    }
}

/* Echoes are queued and sent from the loop, as an application relaying from
   another socket would send: outside the engine's receive path. */
static void srv_recv(quic_conn_t *qc, const uint8_t *data, size_t len, void *ud) {
    (void)ud;
    unsigned next = (g_sq_tail + 1) % SRV_QUEUE;
    g_rep.recv++;
    if (len > sizeof(g_sq[0].data) || next == g_sq_head) return;
    g_sq[g_sq_tail].qc = qc;
    g_sq[g_sq_tail].len = (uint16_t)len;
    memcpy(g_sq[g_sq_tail].data, data, len);
    g_sq_tail = next;
}

static void server_main(uint16_t port, int ready_fd, int report_fd) {
    signal(SIGTERM, on_term);

    quic_server_config_t cfg = {
        .listen_port = port,
        .cert_file = g_crt,
        .key_file = g_key,
        .enable_datagram = 1,
        .scheduler = scheduler(),
        .enable_redundancy = 1,
        .congestion = "cubic",
        .conn_open_cb = srv_open,
        .conn_close_cb = srv_close,
        .conn_recv_cb = srv_recv,
    };
    quic_endpoint_t *ep = quic_server_start(&cfg);
    char ok = ep ? 'R' : 'E';
    if (write(ready_fd, &ok, 1) != 1 || !ep) _exit(2);

    while (!g_term) {
        quic_endpoint_wait(ep, 50);
        while (g_sq_head != g_sq_tail) {
            if (g_sq[g_sq_head].qc) {
                int rc = quic_conn_send(g_sq[g_sq_head].qc, g_sq[g_sq_head].data,
                                        g_sq[g_sq_head].len);
                if (rc < 0) {
                    g_rep.send_errs++;
                    g_rep.last_send_err = rc;
                }
            }
            g_sq_head = (g_sq_head + 1) % SRV_QUEUE;
        }
    }
    quic_endpoint_stop(ep);     /* closes are delivered for what is still open */
    if (write(report_fd, &g_rep, sizeof(g_rep)) != sizeof(g_rep)) _exit(2);
    _exit(0);
}

typedef struct {
    pid_t pid;
    uint16_t port;
    int report_fd;
} server_t;

static int server_spawn(server_t *s) {
    int ready[2], report[2];
    char ok = 0;

    s->port = free_port();
    if (pipe(ready) < 0 || pipe(report) < 0) return -1;
    s->pid = fork();
    if (s->pid == 0) {
        close(ready[0]);
        close(report[0]);
        server_main(s->port, ready[1], report[1]);
    }
    close(ready[1]);
    close(report[1]);
    s->report_fd = report[0];
    if (read(ready[0], &ok, 1) != 1 || ok != 'R') {
        close(ready[0]);
        return -1;
    }
    close(ready[0]);
    return 0;
}

/* Stop the server; returns its report and the CPU seconds it used. */
static int server_reap(server_t *s, server_report_t *rep, double *cpu_s) {
    struct rusage ru;
    int status = 0;

    memset(rep, 0, sizeof(*rep));
    kill(s->pid, SIGTERM);
    if (read(s->report_fd, rep, sizeof(*rep)) != sizeof(*rep)) {
        memset(rep, 0, sizeof(*rep));
    }
    close(s->report_fd);
    wait4(s->pid, &status, 0, &ru);
    if (cpu_s) {
        *cpu_s = ru.ru_utime.tv_sec + ru.ru_utime.tv_usec / 1e6
               + ru.ru_stime.tv_sec + ru.ru_stime.tv_usec / 1e6;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

/* -------------------------------- client --------------------------------- */

#define LAT_MAX 200000

typedef struct {
    uint32_t id;
    unsigned long sent, recvd, cross, send_errs;
    int nlat;
    float *lat_ms;
    uint8_t *seen;          /* per sequence number: echoed */
    uint32_t first_late, last_late, n_late;
} client_t;

typedef struct {
    uint32_t id;
    uint32_t seq;
    double t_ms;
} msg_t;

static void cl_recv(const uint8_t *data, size_t len, void *ud) {
    client_t *c = ud;
    msg_t m;

    if (len < sizeof(m)) return;
    memcpy(&m, data, sizeof(m));
    if (m.id != c->id) {
        c->cross++;     /* another connection's datagram reached this client */
        return;
    }
    c->recvd++;
    if (c->seen && m.seq < LAT_MAX) c->seen[m.seq] = 1;
    if (c->lat_ms && c->nlat < LAT_MAX) {
        float lat = (float)(now_ms() - m.t_ms);
        c->lat_ms[c->nlat++] = lat;
        if (lat > 100) {
            if (!c->n_late++) c->first_late = m.seq;
            c->last_late = m.seq;
        }
    }
}

static quic_endpoint_t *cl_connect(const char *peers, uint16_t port, int per_path,
                                   client_t *c, double timeout_ms) {
    char buf[256];
    quic_client_config_t cfg = {
        .peer_port = port,
        .enable_datagram = 1,
        .scheduler = scheduler(),
        .enable_redundancy = 1,
        .congestion = "cubic",
        .recv_cb = cl_recv,
        .user_data = c,
        .per_path_sockets = per_path,
    };

    snprintf(buf, sizeof(buf), "%s", peers);
    for (char *t = strtok(buf, ","); t && cfg.num_peer_addrs < 4; t = strtok(NULL, ",")) {
        cfg.peer_ips[cfg.num_peer_addrs++] = t;
    }

    quic_endpoint_t *ep = quic_client_start(&cfg);
    if (!ep) return NULL;

    double t0 = now_ms();
    while (quic_endpoint_state(ep) == QUIC_EP_CONNECTING && now_ms() - t0 < timeout_ms) {
        quic_endpoint_wait(ep, 50);
    }
    if (quic_endpoint_state(ep) != QUIC_EP_CONNECTED) {
        fprintf(stderr, "  client %u: no connection to %s:%u after %.0f ms (%s, xquic errno %d)\n",
                c->id, peers, port, now_ms() - t0,
                quic_endpoint_state(ep) == QUIC_EP_CLOSED ? "closed" : "still connecting",
                quic_endpoint_last_error(ep));
        quic_endpoint_stop(ep);
        return NULL;
    }
    return ep;
}

static void cl_pump(quic_endpoint_t *ep, double ms) {
    double end = now_ms() + ms;
    double left;
    while ((left = end - now_ms()) > 0) {
        quic_endpoint_wait(ep, left < 1 ? 1 : (int)left);
    }
}

static void cl_send_one(quic_endpoint_t *ep, client_t *c, size_t size) {
    uint8_t payload[1400] = {0};
    msg_t m = { .id = c->id, .seq = (uint32_t)c->sent, .t_ms = now_ms() };

    memcpy(payload, &m, sizeof(m));
    if (quic_send(ep, payload, size) < 0) c->send_errs++;
    else c->sent++;
}

static void cl_send_for(quic_endpoint_t *ep, client_t *c, double secs, double rate, size_t size) {
    double interval = 1000.0 / rate;
    double next = now_ms(), end = next + secs * 1000.0, t;

    while ((t = now_ms()) < end && quic_endpoint_state(ep) == QUIC_EP_CONNECTED) {
        if (t >= next) {
            cl_send_one(ep, c, size);
            next += interval;
            continue;
        }
        quic_endpoint_wait(ep, (int)(next - t) + 1);
    }
}

static int active_paths(quic_endpoint_t *ep) {
    return (int)xqc_conn_available_paths(ep->engine, &ep->cid);
}

static int cmp_float(const void *a, const void *b) {
    float x = *(const float *)a, y = *(const float *)b;
    return (x > y) - (x < y);
}

static float percentile(float *v, int n, double p) {
    if (n == 0) return 0;
    qsort(v, n, sizeof(*v), cmp_float);
    return v[(int)((n - 1) * p)];
}

/* -------------------------------- modes ---------------------------------- */

static int mode_lifecycle(int n) {
    server_t srv;
    server_report_t rep;
    client_t c = { .id = 7 };

    printf("lifecycle: %d start/stop cycles\n", n);
    CHECK(server_spawn(&srv) == 0, "server did not start");
    if (g_failed) return 1;

    /* one warm-up cycle: the TLS library opens what it keeps for the process */
    quic_endpoint_t *ep = cl_connect("127.0.0.1", srv.port, 1, &c, 3000);
    CHECK(ep != NULL, "warm-up connect failed");
    if (ep) quic_endpoint_stop(ep);

    int fds0 = count_fds();
    int bad_ok = 0, live_ok = 0;

    /* the starts that must fail each log why; not into this test's output */
    fflush(stderr);
    int saved_err = dup(2), devnull = open("/dev/null", O_WRONLY);
    dup2(devnull, 2);
    close(devnull);

    for (int i = 0; i < n; i++) {
        /* nothing listens on the discard port: an endpoint stopped mid-handshake */
        quic_client_config_t dead = {
            .peer_ips = { "127.0.0.1", "127.0.0.2" }, .num_peer_addrs = 2, .peer_port = 9,
            .enable_datagram = 1, .per_path_sockets = i & 1,
        };
        ep = quic_client_start(&dead);
        CHECK(ep != NULL, "start %d failed", i);
        if (!ep) break;
        cl_pump(ep, 2);
        quic_endpoint_stop(ep);

        /* starts that must fail, and must not leave anything open */
        quic_client_config_t bad_ip = {
            .peer_ips = { "127.0.0.1", "not-an-address" }, .num_peer_addrs = 2,
            .enable_datagram = 1,
        };
        quic_client_config_t no_peer = { .enable_datagram = 1 };
        if (!quic_client_start(&bad_ip) && !quic_client_start(&no_peer)) bad_ok++;

        if (i % 25 == 0) {
            /* a live connection with three paths, torn down while in use */
            client_t lc = { .id = 100 + i };
            ep = cl_connect("127.0.0.1,127.0.0.2,127.0.0.3", srv.port, 1, &lc, 3000);
            if (ep) {
                cl_send_for(ep, &lc, 0.3, 100, 200);
                cl_pump(ep, 100);
                if (lc.recvd > 0 && lc.cross == 0) live_ok++;
                quic_endpoint_stop(ep);
            }
        }
    }

    dup2(saved_err, 2);
    close(saved_err);

    int fds1 = count_fds();
    CHECK(bad_ok == n, "bad configurations accepted (%d of %d refused)", bad_ok, n);
    CHECK(live_ok == (n + 24) / 25, "live cycles ok %d of %d", live_ok, (n + 24) / 25);
    CHECK(fds1 == fds0, "descriptors leaked: %d before, %d after", fds0, fds1);
    CHECK(server_reap(&srv, &rep, NULL) == 0, "server exited badly");
    printf("  fds %d -> %d, live cycles %d, server opens %d closes %d\n",
           fds0, fds1, live_ok, rep.opens, rep.closes);
    return g_failed;
}

static struct {
    quic_endpoint_t *ep;
    quic_watch_t *watch;
    int fired;
    double t_fired;
    volatile double t_written;
    int wfd;
} g_wait;

static void wait_fd_cb(int fd, void *ud) {
    char b;
    (void)ud;
    if (read(fd, &b, 1) == 1) {
        g_wait.fired++;
        g_wait.t_fired = now_ms();
        /* allowed from inside the callback; the watch must not fire again */
        quic_endpoint_unwatch(g_wait.ep, g_wait.watch);
    }
}

static void *wait_writer(void *arg) {
    (void)arg;
    usleep(300 * 1000);
    g_wait.t_written = now_ms();
    if (write(g_wait.wfd, "x", 1) != 1) return NULL;
    usleep(200 * 1000);
    if (write(g_wait.wfd, "y", 1) != 1) return NULL;   /* after the unwatch */
    return NULL;
}

static int mode_wait(void) {
    int p[2];
    pthread_t th;
    quic_client_config_t cfg = {
        .peer_ips = { "127.0.0.1" }, .num_peer_addrs = 1, .peer_port = 9, .enable_datagram = 1,
    };

    printf("wait: blocking wait and cross-thread wake\n");
    if (pipe(p) < 0) return 1;
    g_wait.ep = quic_client_start(&cfg);
    CHECK(g_wait.ep != NULL, "start failed");
    if (!g_wait.ep) return 1;
    g_wait.wfd = p[1];
    g_wait.watch = quic_endpoint_watch_fd(g_wait.ep, p[0], wait_fd_cb, NULL);
    CHECK(g_wait.watch != NULL, "watch failed");

    pthread_create(&th, NULL, wait_writer, NULL);
    double t0 = now_ms();
    while (!g_wait.fired && now_ms() - t0 < 3000) {
        quic_endpoint_wait(g_wait.ep, 1000);
    }
    double wake_ms = g_wait.t_fired - g_wait.t_written;
    CHECK(g_wait.fired == 1, "watched pipe never fired");
    CHECK(wake_ms >= 0 && wake_ms < 20, "wake took %.1f ms", wake_ms);

    cl_pump(g_wait.ep, 400);
    pthread_join(th, NULL);
    CHECK(g_wait.fired == 1, "watch fired %d times after unwatch", g_wait.fired);

    /* idle: a second of waiting must cost next to no CPU */
    clock_t c0 = clock();
    cl_pump(g_wait.ep, 1000);
    double cpu_ms = (clock() - c0) * 1000.0 / CLOCKS_PER_SEC;
    CHECK(cpu_ms < 50, "idle wait used %.0f ms of CPU per second", cpu_ms);

    double z0 = now_ms();
    quic_endpoint_wait(g_wait.ep, 0);
    CHECK(now_ms() - z0 < 20, "wait(0) blocked");

    quic_endpoint_stop(g_wait.ep);
    close(p[0]);
    close(p[1]);
    printf("  wake %.2f ms after the write, idle CPU %.1f ms/s\n", wake_ms, cpu_ms);
    return g_failed;
}

typedef struct {
    unsigned long sent, recvd, cross, send_errs;
    float p50, p99;
    uint32_t first_lost, last_lost, first_late, last_late, n_late;
} client_result_t;

static int mode_multiconn(int n, double rate, double secs) {
    server_t srv;
    server_report_t rep;
    int res[2];
    double cpu_s = 0;

    printf("multiconn: %d clients x %.0f datagrams/s for %.0f s\n", n, rate, secs);
    CHECK(server_spawn(&srv) == 0, "server did not start");
    if (g_failed || pipe(res) < 0) return 1;

    pid_t *pids = calloc(n, sizeof(pid_t));
    double t0 = now_ms();
    for (int i = 0; i < n; i++) {
        pids[i] = fork();
        if (pids[i] == 0) {
            client_t c = { .id = 1000 + i };
            client_result_t r = {0};
            c.lat_ms = malloc(LAT_MAX * sizeof(float));
            c.seen = calloc(LAT_MAX, 1);
            quic_endpoint_t *ep = cl_connect("127.0.0.1", srv.port, 0, &c, 5000);
            if (ep) {
                cl_send_for(ep, &c, secs, rate, 200);
                cl_pump(ep, 300);
                quic_endpoint_stop(ep);
            }
            r.sent = c.sent; r.recvd = c.recvd; r.cross = c.cross; r.send_errs = c.send_errs;
            r.first_lost = r.last_lost = UINT32_MAX;
            for (uint32_t q = 0; q < c.sent && q < LAT_MAX; q++) {
                if (c.seen[q]) continue;
                if (r.first_lost == UINT32_MAX) r.first_lost = q;
                r.last_lost = q;
            }
            r.first_late = c.first_late; r.last_late = c.last_late; r.n_late = c.n_late;
            r.p50 = percentile(c.lat_ms, c.nlat, 0.50);
            r.p99 = percentile(c.lat_ms, c.nlat, 0.99);
            if (write(res[1], &r, sizeof(r)) != sizeof(r)) _exit(2);
            _exit(0);
        }
    }
    close(res[1]);

    unsigned long sent = 0, recvd = 0, cross = 0, errs = 0;
    float worst_p99 = 0, worst_p50 = 0;
    int got = 0;
    client_result_t r;
    while (read(res[0], &r, sizeof(r)) == sizeof(r)) {
        got++;
        if (getenv("API_SELFTEST_VERBOSE")) {
            printf("  client: sent %lu echoed %lu p50 %.2f p99 %.2f ms; lost seq %d..%d; "
                   "%u late (seq %u..%u)\n", r.sent, r.recvd, r.p50, r.p99,
                   (int)r.first_lost, (int)r.last_lost, r.n_late, r.first_late, r.last_late);
        }
        sent += r.sent; recvd += r.recvd; cross += r.cross; errs += r.send_errs;
        if (r.p99 > worst_p99) worst_p99 = r.p99;
        if (r.p50 > worst_p50) worst_p50 = r.p50;
        CHECK(r.sent > 0, "a client sent nothing (it did not connect)");
    }
    close(res[0]);
    for (int i = 0; i < n; i++) {
        waitpid(pids[i], NULL, 0);
    }
    free(pids);
    double elapsed = (now_ms() - t0) / 1000.0;

    usleep(500 * 1000);
    CHECK(server_reap(&srv, &rep, &cpu_s) == 0, "server exited badly");
    CHECK(got == n, "%d of %d clients reported", got, n);
    CHECK(cross == 0, "%lu datagrams reached the wrong connection", cross);
    CHECK(recvd == sent, "%lu sent, %lu echoed", sent, recvd);
    CHECK(rep.opens == n && rep.closes == n, "server opens %d closes %d", rep.opens, rep.closes);
    printf("  sent %lu, echoed %lu, cross-talk %lu, send errors %lu\n", sent, recvd, cross, errs);
    printf("  server: received %d, echo send errors %d (last %d)\n",
           rep.recv, rep.send_errs, rep.last_send_err);
    printf("  round trip p50 %.2f ms, p99 %.2f ms (worst client); "
           "server CPU %.1f%% of one core\n", worst_p50, worst_p99, 100.0 * cpu_s / elapsed);
    return g_failed;
}

/* Connect with `peers`, let the paths settle, and report how many are active. */
static int paths_after(const char *peers, uint16_t port, int per_path, double settle_ms,
                       unsigned long *echoed) {
    client_t c = { .id = 42 };
    quic_endpoint_t *ep = cl_connect(peers, port, per_path, &c, 3000);
    int n;

    if (!ep) return -1;
    cl_pump(ep, settle_ms);
    cl_send_for(ep, &c, 0.5, 100, 300);
    cl_pump(ep, 200);
    n = active_paths(ep);
    if (echoed) *echoed = c.recvd;
    quic_endpoint_stop(ep);
    return n;
}

static int mode_multipath(void) {
    server_t srv;
    server_report_t rep;
    unsigned long echoed = 0;

    printf("multipath: three peer addresses, one client socket\n");
    CHECK(server_spawn(&srv) == 0, "server did not start");
    if (g_failed) return 1;

    int n = paths_after("127.0.0.1,127.0.0.2,127.0.0.3", srv.port, 0, 1500, &echoed);
    usleep(200 * 1000);
    server_reap(&srv, &rep, NULL);
    CHECK(n == 3, "%d active paths, expected 3", n);
    CHECK(echoed > 0, "no echoes");
    printf("  active paths %d, echoed %lu\n", n, echoed);
    return g_failed;
}

static int mode_dnat(void) {
    server_t srv;
    server_report_t rep;
    const char *same = "127.0.0.1,127.0.0.1,127.0.0.1";

    printf("dnat: one server address reached three times\n");
    CHECK(server_spawn(&srv) == 0, "server did not start");
    if (g_failed) return 1;

    int with = paths_after(same, srv.port, 1, 1500, NULL);
    int without = paths_after(same, srv.port, 0, 1500, NULL);
    server_reap(&srv, &rep, NULL);
    CHECK(with == 3, "%d active paths with per-path sockets, expected 3", with);
    CHECK(without == 1, "%d active paths with one socket, expected 1", without);
    printf("  active paths: %d with per-path sockets, %d with one socket\n", with, without);
    return g_failed;
}

static int mode_idle(double secs) {
    server_t srv;
    server_report_t rep;
    client_t c = { .id = 9 };
    int min_active = 99;

    printf("idle: %.0f s with data on the best path only\n", secs);
    CHECK(server_spawn(&srv) == 0, "server did not start");
    if (g_failed) return 1;

    quic_endpoint_t *ep = cl_connect("127.0.0.1,127.0.0.2,127.0.0.3", srv.port, 1, &c, 3000);
    CHECK(ep != NULL, "connect failed");
    if (ep) {
        cl_pump(ep, 1500);
        for (double t = 0; t < secs; t += 1) {
            int a;
            cl_send_for(ep, &c, 1.0, 50, 200);
            a = active_paths(ep);
            if (a < min_active) min_active = a;
        }
        CHECK(min_active == 3, "active paths dropped to %d", min_active);
        CHECK(c.recvd > 0, "no echoes");
        quic_endpoint_stop(ep);
    }
    server_reap(&srv, &rep, NULL);
    printf("  fewest active paths over the run: %d\n", min_active);
    return g_failed;
}

/* --------------------------------- main ---------------------------------- */

static int run(const char *mode, int argc, char **argv) {
    g_failed = 0;
    if (!strcmp(mode, "lifecycle")) return mode_lifecycle(argc > 2 ? atoi(argv[2]) : 500);
    if (!strcmp(mode, "wait")) return mode_wait();
    if (!strcmp(mode, "multiconn")) {
        return mode_multiconn(argc > 2 ? atoi(argv[2]) : 16, argc > 3 ? atof(argv[3]) : 120,
                              argc > 4 ? atof(argv[4]) : 5);
    }
    if (!strcmp(mode, "multipath")) return mode_multipath();
    if (!strcmp(mode, "dnat")) return mode_dnat();
    if (!strcmp(mode, "idle")) return mode_idle(argc > 2 ? atof(argv[2]) : 30);
    return -1;
}

int main(int argc, char **argv) {
    static const char *all[] = {
        "lifecycle", "wait", "multiconn", "multipath", "dnat", "idle",
    };
    int rc = 0;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2) {
        fprintf(stderr, "usage: %s lifecycle|wait|multiconn|multipath|dnat|idle|all "
                        "[args]\n", argv[0]);
        return 2;
    }
    if (make_cert() != 0) {
        fprintf(stderr, "could not write a test certificate (is openssl installed?)\n");
        return 2;
    }

    if (!strcmp(argv[1], "all")) {
        for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
            pid_t pid = fork();     /* a fresh process per mode, as when run alone */
            int status = 0;
            if (pid == 0) {
                char *one[] = { argv[0], (char *)all[i], NULL };
                _exit(run(all[i], 2, one) ? 1 : 0);
            }
            waitpid(pid, &status, 0);
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) rc = 1;
        }
    } else {
        rc = run(argv[1], argc, argv);
        if (rc < 0) {
            fprintf(stderr, "unknown mode %s\n", argv[1]);
            return 2;
        }
    }

    unlink(g_crt);
    unlink(g_key);
    *strrchr(g_crt, '/') = '\0';
    rmdir(g_crt);
    printf("%s\n", rc ? "FAILED" : "PASSED");
    return rc ? 1 : 0;
}
