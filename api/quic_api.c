#define _GNU_SOURCE

#include "quic_api.h"
#include "quic_rtp.h"
#include "quic_fec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <ifaddrs.h>
#include <endian.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <event2/event.h>
#include <xquic/xquic.h>
#include <sys/socket.h>

#define MAX_BATCH_SIZE 128

#define XQC_SOCKET_ERROR -1
#define XQC_SOCKET_EAGAIN -2

typedef union {
    struct cmsghdr cm;
    char buf[CMSG_SPACE(sizeof(struct in_pktinfo))];
} cmsg_pktinfo_t;

void quic_log(quic_log_level_t level, const char *fmt, ...) {
    const char *level_strs[] = { "DEBUG", "INFO", "WARN", "ERROR" };
    struct timeval tv;
    gettimeofday(&tv, NULL);
    
    struct tm tm_info;
    localtime_r(&tv.tv_sec, &tm_info);
    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", &tm_info);

    FILE *stream = (level == QUIC_LOG_ERROR) ? stderr : stdout;

    fprintf(stream, "[%s.%03d] [%s] ", time_buf, (int)(tv.tv_usec / 1000), level_strs[level]);

    va_list args;
    va_start(args, fmt);
    vfprintf(stream, fmt, args);
    va_end(args);
}

void quic_endpoint_step(quic_endpoint_t *ep) {
    if (ep && ep->eb) {
        event_base_loop(ep->eb, EVLOOP_NONBLOCK);
    }
}

static xqc_usec_t get_timestamp(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (xqc_usec_t)ts.tv_sec * 1000000ULL + (xqc_usec_t)(ts.tv_nsec / 1000);
}

int is_connected(quic_conn_t *conn) {
    return (conn && conn->in_use) ? conn->connected : 0;
}

static xqc_scheduler_callback_t get_scheduler_cb(const char *name) {
    if (name) {
        if (strcmp(name, "pmp")     == 0) return xqc_proactive_multipath_scheduler_cb;
        if (strcmp(name, "psp")     == 0) return xqc_proactive_singlepath_scheduler_cb;
        if (strcmp(name, "rmp")     == 0) return xqc_reactive_multipath_scheduler_cb;
        if (strcmp(name, "spmp")    == 0) return xqc_smart_proactive_multipath_scheduler_cb;
        if (strcmp(name, "bi")      == 0) return xqc_biphony_scheduler_cb;
        if (strcmp(name, "bfec")    == 0) return xqc_backup_fec_scheduler_cb;
        if (strcmp(name, "rspread") == 0) return xqc_repair_spread_scheduler_cb;
    }
    return xqc_minrtt_scheduler_cb;
}

static xqc_cong_ctrl_callback_t get_cong_ctrl_cb(const char *name) {
    if (name) {
        if (strcmp(name, "cubic") == 0) return xqc_cubic_cb;
        if (strcmp(name, "bbrv1") == 0) return xqc_bbr_cb;
        if (strcmp(name, "bbrv2") == 0) return xqc_bbr2_cb;
        if (strcmp(name, "reno")  == 0) return xqc_reno_cb;
    }
    return xqc_cubic_cb;
}

int is_new_datagram_win(uint16_t id, uint16_t *max_dgram_header_id, uint64_t *seen) {
#define SEEN_BIT(i) (seen[((i) % DGRAM_HEADER_WIN) / 64] & (1ULL << ((i) % 64)))
#define SEEN_SET(i) (seen[((i) % DGRAM_HEADER_WIN) / 64] |= (1ULL << ((i) % 64)))
#define SEEN_CLR(i) (seen[((i) % DGRAM_HEADER_WIN) / 64] &= ~(1ULL << ((i) % 64)))

    int16_t diff = (int16_t)(id - *max_dgram_header_id);

    if (diff > 0) {
        if (diff >= DGRAM_HEADER_WIN) {
            memset(seen, 0, DGRAM_HEADER_WIN / 8);
        } else {
            for (uint16_t i = *max_dgram_header_id + 1; i != id; i++) {
                SEEN_CLR(i);
            }
        }
        SEEN_SET(id);
        *max_dgram_header_id = id;
        return 1;
    }

    if (-diff >= DGRAM_HEADER_WIN) return 0;
    if (SEEN_BIT(id)) return 0;

    SEEN_SET(id);
    return 1;

#undef SEEN_BIT
#undef SEEN_SET
#undef SEEN_CLR
}

// QUIC logging callback
static void log_write(xqc_log_level_t lvl, const void *buf, size_t size, void *arg) {
    (void)lvl; (void)arg;
    LOG_DEBUG("%.*s", (int)size, (const char *)buf);
}
static void qlog_event_write(qlog_event_importance_t imp, const void *buf,
                             size_t size, void *user_data) {
    (void)imp;
    quic_endpoint_t *ep = (quic_endpoint_t *)user_data;
    if (ep && ep->qlog_file && buf && size > 0) {
        fwrite(buf, 1, size, ep->qlog_file);
        fputc('\n', ep->qlog_file);
        fflush(ep->qlog_file);
    }
}

// QUIC packet helpers
static inline ssize_t map_sock_err(ssize_t res) {
    if (res >= 0) return res;
    return (errno == EAGAIN || errno == EWOULDBLOCK) ? XQC_SOCKET_EAGAIN : XQC_SOCKET_ERROR;
}
static void fill_msghdr(struct msghdr *hdr, struct iovec *iov,
                        const struct sockaddr *peer, socklen_t peer_len,
                        const struct sockaddr *local, socklen_t local_len,
                        cmsg_pktinfo_t *cbuf) {
    memset(hdr, 0, sizeof(*hdr));
    hdr->msg_name    = (void *)peer;
    hdr->msg_namelen = peer_len;
    hdr->msg_iov     = iov;
    hdr->msg_iovlen  = 1;

    if (local && local_len >= sizeof(struct sockaddr_in) &&
        local->sa_family == AF_INET) {
        struct sockaddr_in local_in;
        memcpy(&local_in, local, sizeof(local_in));

        memset(cbuf, 0, sizeof(*cbuf));
        hdr->msg_control    = cbuf->buf;
        hdr->msg_controllen = sizeof(cbuf->buf);

        struct cmsghdr *cmsg = CMSG_FIRSTHDR(hdr);
        cmsg->cmsg_level = IPPROTO_IP;
        cmsg->cmsg_type  = IP_PKTINFO;
        cmsg->cmsg_len   = CMSG_LEN(sizeof(struct in_pktinfo));
        ((struct in_pktinfo *)CMSG_DATA(cmsg))->ipi_spec_dst = local_in.sin_addr;
    }
}

// QUIC socket callbacks
static ssize_t write_socket_ex(uint64_t path_id, const unsigned char *buf, size_t size,
                               const struct sockaddr *local_addr, socklen_t local_addrlen,
                               const struct sockaddr *peer_addr, socklen_t peer_addrlen,
                               void *user_data) {
    quic_endpoint_t *ep = (quic_endpoint_t *)user_data;
    if (!ep || ep->quic_fd < 0) return XQC_SOCKET_ERROR;

    struct iovec iov = { .iov_base = (void *)buf, .iov_len = size };
    cmsg_pktinfo_t cbuf;
    struct msghdr msg;
    fill_msghdr(&msg, &iov, peer_addr, peer_addrlen,
                local_addr, local_addrlen, &cbuf);

    LOG_DEBUG("[%s-quic] write_socket_ex: path_id %lu\n",
              ep->mode == QUIC_MODE_SERVER ? "server" : "client",
              (unsigned long)path_id);

    ssize_t res = ep->rtp_encap ? quic_rtp_sendmsg(ep, (unsigned)path_id, &msg)
                                : sendmsg(ep->quic_fd, &msg, 0);
    return map_sock_err(res);
}
static ssize_t write_socket(const unsigned char *buf, size_t size,
                            const struct sockaddr *peer_addr, socklen_t peer_addrlen,
                            void *user_data) {
    return write_socket_ex(0, buf, size, NULL, 0, peer_addr, peer_addrlen, user_data);
}

// QUIC mmsg callbacks
static ssize_t write_mmsg_ex(uint64_t path_id,
                             const struct iovec *msg_iov, unsigned int vlen,
                             const struct sockaddr *local_addr, socklen_t local_addrlen,
                             const struct sockaddr *peer_addr, socklen_t peer_addrlen,
                             void *user_data) {
    quic_endpoint_t *ep = (quic_endpoint_t *)user_data;
    if (!ep || ep->quic_fd < 0 || vlen == 0 || !msg_iov) {
        return XQC_SOCKET_ERROR;
    }
    if (vlen > MAX_BATCH_SIZE) {
        vlen = MAX_BATCH_SIZE;
    }

    struct mmsghdr msgs[MAX_BATCH_SIZE];
    cmsg_pktinfo_t cbufs[MAX_BATCH_SIZE];

    for (unsigned int i = 0; i < vlen; i++) {
        msgs[i].msg_len = 0;
        fill_msghdr(&msgs[i].msg_hdr, (struct iovec *)&msg_iov[i],
                    peer_addr, peer_addrlen,
                    local_addr, local_addrlen, &cbufs[i]);
    }

    LOG_DEBUG("[%s-quic] write_mmsg_ex: path_id %lu (batch of %u datagrams)\n",
              ep->mode == QUIC_MODE_SERVER ? "server" : "client",
              (unsigned long)path_id, vlen);

    int sent = ep->rtp_encap ? quic_rtp_sendmmsg(ep, (unsigned)path_id, msgs, vlen)
                             : sendmmsg(ep->quic_fd, msgs, vlen, 0);
    return map_sock_err(sent);
}
static ssize_t write_mmsg(const struct iovec *msg_iov, unsigned int vlen,
                          const struct sockaddr *peer_addr, socklen_t peer_addrlen,
                          void *user_data) {
    return write_mmsg_ex(0, msg_iov, vlen, NULL, 0, peer_addr, peer_addrlen, user_data);
}

// QUIC certificate callback
static int cert_verify_cb(const unsigned char *certs[], const size_t cert_len[],
                          size_t certs_len, void *conn_user_data) {
    (void)certs; (void)cert_len; (void)certs_len; (void)conn_user_data;
    return 1;
}

// QUIC stream callbacks
static int stream_create_notify(xqc_stream_t *strm, void *user_data) {
    quic_conn_t *c = user_data ? (quic_conn_t *)user_data
                               : (quic_conn_t *)xqc_get_conn_alp_user_data_by_stream(strm);
    if (c) {
        xqc_stream_set_user_data(strm, c);
        c->stream = strm;
    }
    LOG_INFO("[%s-quic] stream %lu created\n",
             c && c->ep && c->ep->mode == QUIC_MODE_SERVER ? "server" : "client",
             (unsigned long)xqc_stream_id(strm));
    return 0;
}
static int stream_close_notify(xqc_stream_t *strm, void *user_data) {
    LOG_INFO("[quic] stream %lu closed\n", (unsigned long)xqc_stream_id(strm));
    quic_conn_t *c = (quic_conn_t *)user_data;
    if (c && c->stream == strm) {
        c->stream = NULL;
    }
    return 0;
}
static int stream_read_notify(xqc_stream_t *strm, void *user_data) {
    quic_conn_t *c = (quic_conn_t *)user_data;
    if (!c || !c->ep) return -1;

    unsigned char buf[2000];
    uint8_t fin = 0;
    while (1) {
        ssize_t n = xqc_stream_recv(strm, buf, sizeof(buf), &fin);

        LOG_DEBUG("[quic] stream_read_notify called for stream %lu, received %zd bytes\n",
                  (unsigned long)xqc_stream_id(strm), n);

        if (n > 0) {
            if (c->ep->app_recv_cb) {
                c->ep->app_recv_cb(c, buf, (size_t)n, c->user_data);
            }
        } else if (fin) {
            LOG_INFO("[quic] stream %lu finished\n", (unsigned long)xqc_stream_id(strm));
            break;
        } else if (n == -XQC_EAGAIN) {
            break;
        } else {
            LOG_ERROR("[quic] xqc_stream_read error: %zd\n", n);
            break;
        }
    }
    return 0;
}

// QUIC datagram callbacks
static void datagram_read_notify(xqc_connection_t *conn, void *user_data, const void *data, size_t data_len, uint64_t flags) {
    (void)conn; (void)flags;
    quic_conn_t *c = (quic_conn_t *)user_data;
    if (!c || !c->ep || data_len <= DGRAM_HEADER_SIZE) return;

    uint16_t net_val;
    memcpy(&net_val, data, DGRAM_HEADER_SIZE);
    uint16_t dgram_header_id = ntohs(net_val);

    if (!is_new_datagram_win(dgram_header_id, &c->max_dgram_header_id, c->dgram_header_win)) {
        LOG_DEBUG("[quic] duplicate datagram %u (<=%u) recv\n", dgram_header_id, c->max_dgram_header_id);
        return;
    }

    const uint8_t *payload = (const uint8_t *)data + DGRAM_HEADER_SIZE;
    size_t payload_len = data_len - DGRAM_HEADER_SIZE;

    if (c->ep->app_recv_cb) {
        c->ep->app_recv_cb(c, payload, payload_len, c->user_data);
    }
}
static xqc_int_t datagram_lost_notify(xqc_connection_t *conn, uint64_t dgram_id, void *user_data) {
    (void)conn; (void)user_data;
    LOG_WARN("[quic] datagram %lu lost\n", (unsigned long)dgram_id);
    return 0;
}

// Connection slot allocation & client connect helper
static quic_conn_t *alloc_conn(quic_endpoint_t *ep) {
    for (int i = 0; i < MAX_CONNS; i++) {
        if (!ep->conns[i].in_use) {
            quic_conn_t *c = &ep->conns[i];
            memset(c, 0, sizeof(*c));
            c->in_use    = 1;
            c->ep        = ep;
            c->user_data = ep->app_user_data;
            c->num_paths = 1;
            return c;
        }
    }
    return NULL;
}
static int client_connect_peer(quic_conn_t *c) {
    quic_endpoint_t *ep = c->ep;
    ep->pending_conn = c;
    const xqc_cid_t *cidp = xqc_connect(
        ep->engine, &c->conn_settings, NULL, 0, "localhost", 0,
        &c->ssl_config,
        (struct sockaddr *)&ep->local_addrs[0], sizeof(ep->local_addrs[0]),
        (struct sockaddr *)&c->peer_addrs[c->path_idx], sizeof(c->peer_addrs[c->path_idx]),
        "raw", ep);
    ep->pending_conn = NULL;
    if (!cidp) return -1;
    c->cid = *cidp;
    return 0;
}

// QUIC connection callbacks
static int conn_create_notify(xqc_connection_t *conn, const xqc_cid_t *cid,
                              void *user_data, void *proto_data) {
    LOG_INFO("[quic] connection created\n");
    quic_endpoint_t *ep = (quic_endpoint_t *)user_data;
    quic_conn_t *c = proto_data ? (quic_conn_t *)proto_data : (ep ? ep->pending_conn : NULL);
    if (!c) return -1;

    c->conn = conn;
    if (cid) c->cid = *cid;
    xqc_conn_set_alp_user_data(conn, c);
    xqc_datagram_set_user_data(conn, c);
    return 0;
}
static int conn_close_notify(xqc_connection_t *conn, const xqc_cid_t *cid,
                             void *user_data, void *proto_data) {
    (void)conn; (void)cid; (void)user_data;
    quic_conn_t *c = (quic_conn_t *)proto_data;
    if (!c || !c->ep) return 0;
    quic_endpoint_t *ep = c->ep;

    if (ep->mode == QUIC_MODE_CLIENT && !c->connected
        && c->path_idx + 1 < c->num_peer_addrs)
    {
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &c->peer_addrs[c->path_idx].sin_addr, ip, sizeof(ip));
        LOG_INFO("[quic] connection failed to establish with %s:%u, trying next peer addr\n",
                 ip, ntohs(c->peer_addrs[c->path_idx].sin_port));
        c->path_idx++;
        if (client_connect_peer(c) == 0) {
            return 0;
        }
        LOG_ERROR("[client-quic] retry connect failed\n");
    }

    LOG_INFO("[quic] connection closed\n");
    if (ep->app_close_cb) {
        ep->app_close_cb(c, c->user_data);
    }
    memset(c, 0, sizeof(*c));
    return 0;
}

static void conn_handshake_finished(xqc_connection_t *conn, void *user_data, void *proto_data) {
    (void)user_data;
    LOG_INFO("[quic] handshake finished\n");
    quic_conn_t *c = (quic_conn_t *)proto_data;
    if (!c || !c->ep) return;
    c->conn = conn;
    c->connected = 1;
    if (c->ep->mode == QUIC_MODE_CLIENT && !c->datagram_mode) {
        c->stream = xqc_stream_create(c->ep->engine, &c->cid, NULL, c);
        if (c->stream) {
            LOG_INFO("[client-quic] stream %lu created\n", (unsigned long)xqc_stream_id(c->stream));
        } else {
            LOG_ERROR("[client-quic] stream creation failed\n");
        }
    }
    if (c->ep->app_connect_cb) {
        c->ep->app_connect_cb(c, c->user_data);
    }
}

// QUIC server accept callback
static int server_accept(xqc_engine_t *eng, xqc_connection_t *conn, const xqc_cid_t *cid, void *user_data) {
    (void)eng;
    LOG_INFO("[server-quic] new connection accepted\n");
    quic_endpoint_t *ep = (quic_endpoint_t *)user_data;
    if (!ep) return -1;
    quic_conn_t *c = alloc_conn(ep);
    if (!c) {
        LOG_ERROR("[server-quic] no free connection slot (MAX_CONNS=%d)\n", MAX_CONNS);
        return -1;
    }
    c->conn          = conn;
    c->datagram_mode = ep->default_datagram_mode;
    c->conn_settings = ep->default_conn_settings;
    if (cid) c->cid = *cid;
    xqc_conn_set_alp_user_data(conn, c);
    xqc_datagram_set_user_data(conn, c);
    return 0;
}

static quic_conn_t *find_conn_by_cid(quic_endpoint_t *ep, const xqc_cid_t *cid) {
    if (!ep || !cid) return NULL;
    for (int i = 0; i < MAX_CONNS; i++) {
        if (ep->conns[i].in_use &&
            ep->conns[i].cid.cid_len == cid->cid_len &&
            memcmp(ep->conns[i].cid.cid_buf, cid->cid_buf, cid->cid_len) == 0) {
            return &ep->conns[i];
        }
    }
    return NULL;
}

// QUIC multipath callbacks
static void ready_to_create_path_notify(const xqc_cid_t *cid, void *user_data) {
    quic_endpoint_t *ep = (quic_endpoint_t *)user_data;
    if (!ep || ep->mode != QUIC_MODE_CLIENT) return;

    quic_conn_t *c = find_conn_by_cid(ep, cid);
    if (!c || c->num_peer_addrs == 0 || ep->num_local_addrs == 0) return;

    LOG_INFO("[client-multipath] ready to create new path\n");
    while (c->num_paths < ep->num_local_addrs * c->num_peer_addrs && c->num_paths < MAX_PATHS) {
        uint64_t new_path_id = 0;
        int i = c->num_paths;

        struct sockaddr_in *peer  = &c->peer_addrs[(i + c->path_idx) % c->num_peer_addrs];
        struct sockaddr_in *local = &ep->local_addrs[(i / c->num_peer_addrs) % ep->num_local_addrs];

        int ret = xqc_conn_create_path(ep->engine, cid, &new_path_id, quic_fec_path_standby(ep, i),
                                       (struct sockaddr *)local, sizeof(*local),
                                       (struct sockaddr *)peer, sizeof(*peer));
        if (ret == XQC_OK) {
            char local_ip[INET_ADDRSTRLEN], peer_ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &local->sin_addr, local_ip, sizeof(local_ip));
            inet_ntop(AF_INET, &peer->sin_addr, peer_ip, sizeof(peer_ip));
            LOG_INFO("[client-multipath] created path %lu: %s -> %s:%u\n",
                     (unsigned long)new_path_id, local_ip, peer_ip, ntohs(peer->sin_port));
            c->num_paths++;
        } else {
            LOG_ERROR("[client-multipath] failed to create path for address %d: %d\n", c->num_paths, ret);
            break;
        }
    }
}
static int path_created_notify(xqc_connection_t *conn, const xqc_cid_t *cid, uint64_t path_id, void *user_data) {
    (void)conn; (void)cid; (void)user_data;
    LOG_INFO("[multipath] sub-path %lu established successfully.\n", (unsigned long)path_id);
    return 0;
}

static void save_token_cb(const unsigned char *token, uint32_t token_len, void *user_data) {
    (void)token; (void)token_len; (void)user_data;
}

static void save_session_cb(const char *data, size_t data_len, void *user_data) {
    (void)data; (void)data_len; (void)user_data;
}

static void save_tp_cb(const char *data, size_t data_len, void *user_data) {
    (void)data; (void)data_len; (void)user_data;
}

static void set_event_timer(xqc_usec_t wake_after, void *user_data) {
    quic_endpoint_t *ep = (quic_endpoint_t *)user_data;
    if (!ep) return;
    struct timeval tv = { .tv_sec = wake_after / 1000000, .tv_usec = wake_after % 1000000 };
    event_add(ep->timer_ev, &tv);
}

static void engine_timer_cb(int fd, short what, void *arg) {
    quic_endpoint_t *ep = (quic_endpoint_t *)arg;
    if (!ep) return;
    xqc_engine_main_logic(ep->engine);
}

// QUIC packet read callback
static void packet_read_cb(int fd, short what, void *arg) {
    (void)what;
    quic_endpoint_t *ep = (quic_endpoint_t *)arg;
    if (!ep || !ep->engine) return;

    unsigned char buf[4096];
    struct sockaddr_in peer_addr, local_addr;
    socklen_t local_len = sizeof(local_addr);

    if (getsockname(fd, (struct sockaddr *)&local_addr, &local_len) < 0) {
        return;
    }
    in_port_t bound_port = local_addr.sin_port;
    int got = 0;

    while (got < 64) {
        struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
        cmsg_pktinfo_t cmsg_buf;

        struct msghdr msg = {
            .msg_name       = &peer_addr,
            .msg_namelen    = sizeof(peer_addr),
            .msg_iov        = &iov,
            .msg_iovlen     = 1,
            .msg_control    = cmsg_buf.buf,
            .msg_controllen = sizeof(cmsg_buf.buf)
        };

        ssize_t n = recvmsg(fd, &msg, 0);
        if (n <= 0) {
            break;
        }
        got++;

        if (msg.msg_flags & MSG_TRUNC) {
            LOG_WARN("[quic] dropping truncated UDP packet (%zd bytes)\n", n);
            continue;
        }

        local_addr.sin_port = bound_port;
        struct in_addr hdr_dst = local_addr.sin_addr;

        for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
            if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO) {
                struct in_pktinfo *pi = (struct in_pktinfo *)CMSG_DATA(cmsg);
                local_addr.sin_addr = pi->ipi_spec_dst;
                hdr_dst = pi->ipi_addr;
                break;
            }
        }

        if (ACTIVE_LOG_LEVEL <= QUIC_LOG_DEBUG) {
            char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN], hdr_dst_ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &peer_addr.sin_addr, src_ip, sizeof(src_ip));
            inet_ntop(AF_INET, &local_addr.sin_addr, dst_ip, sizeof(dst_ip));
            inet_ntop(AF_INET, &hdr_dst, hdr_dst_ip, sizeof(hdr_dst_ip));

            LOG_DEBUG("[%s-quic] packet_read_cb received %zd bytes from %s:%d to %s:%d (header dst %s)\n",
                      ep->mode == QUIC_MODE_CLIENT ? "client" : "server", n,
                      src_ip, ntohs(peer_addr.sin_port),
                      dst_ip, ntohs(local_addr.sin_port), hdr_dst_ip);
        }

        unsigned char *pkt = buf;
        if (ep->rtp_encap && (n = strip_rtp_header(ep, buf, n, &pkt)) < 0) {
            continue;
        }

        xqc_engine_packet_process(ep->engine, pkt, (size_t)n,
                                  (struct sockaddr *)&local_addr, sizeof(local_addr),
                                  (struct sockaddr *)&peer_addr, msg.msg_namelen,
                                  get_timestamp(), ep);
    }

    if (got > 0) {
        xqc_engine_finish_recv(ep->engine);
    }
}

// External QUIC Endpoint Initialization
static int init_quic_socket_and_events(quic_endpoint_t *ep, uint16_t port) {
    ep->quic_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ep->quic_fd < 0) return -1;

    fcntl(ep->quic_fd, F_SETFL, O_NONBLOCK);
    int reuse = 1;
    setsockopt(ep->quic_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    int pktinfo = 1;
    setsockopt(ep->quic_fd, IPPROTO_IP, IP_PKTINFO, &pktinfo, sizeof(pktinfo));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(port)
    };
    if (bind(ep->quic_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) return -1;

    ep->quic_ev = event_new(ep->eb, ep->quic_fd, EV_READ | EV_PERSIST, packet_read_cb, ep);
    if (!ep->quic_ev) return -1;
    event_add(ep->quic_ev, NULL);

    ep->timer_ev = event_new(ep->eb, -1, 0, engine_timer_cb, ep);
    if (!ep->timer_ev) return -1;
    struct timeval tv = { 0, 10000 };
    event_add(ep->timer_ev, &tv);

    return 0;
}

static void build_conn_settings(quic_endpoint_t *ep, const quic_conn_config_t *cfg,
                                xqc_conn_settings_t *settings) {
    memset(settings, 0, sizeof(*settings));
    settings->proto_version                  = XQC_VERSION_V1;
    settings->ping_on                        = 1;
    settings->standby_path_probe_timeout     = 500;
    settings->init_idle_time_out             = CONNECTION_TIMEOUT;
    settings->idle_time_out                  = CONNECTION_TIMEOUT;
    settings->enable_multipath               = 1;
    settings->mp_enable_reinjection          = 0;
    settings->mp_ping_on                     = 1;
    settings->mp_ack_on_any_path             = 0;
    settings->init_max_path_id               = MAX_PATHS;
    settings->least_available_cid_count      = MAX_PATHS;
    settings->max_streams_bidi               = 32;
    settings->max_datagram_frame_size        = cfg->enable_datagram ? 65535 : 0;
    settings->max_udp_payload_size           = cfg->enable_datagram ? 65527 : 0;
    settings->max_pkt_out_size               = cfg->enable_datagram ? 2000 : 0;
    settings->datagram_force_retrans_on      = 0;
    settings->enable_experimental_redundancy = cfg->enable_redundancy;
    settings->scheduler_callback             = get_scheduler_cb(cfg->scheduler);
    settings->cong_ctrl_callback             = get_cong_ctrl_cb(cfg->congestion);
    quic_fec_init(ep, &cfg->fec, settings);
}

quic_endpoint_t *quic_endpoint_start(const quic_endpoint_config_t *config) {
    if (!config) return NULL;

    quic_endpoint_t *ep = calloc(1, sizeof(quic_endpoint_t));
    if (!ep) return NULL;

    ep->quic_fd        = -1;
    ep->mode           = config->mode;
    ep->app_recv_cb    = config->recv_cb;
    ep->app_connect_cb = config->on_connect;
    ep->app_close_cb   = config->on_close;
    ep->app_user_data  = config->user_data;

    quic_rtp_init(ep, config->rtp.encap, config->rtp.pdu_set, config->rtp.tag);
    if (config->qlog && config->qlog[0] != '\0') {
        ep->qlog_file = fopen(config->qlog, "wb");
    }

    for (size_t i = 0; i < config->num_local_addrs && i < MAX_CONFIG_IPS; i++) {
        struct sockaddr_in *addr = &ep->local_addrs[ep->num_local_addrs];
        addr->sin_family = AF_INET;
        addr->sin_port   = htons(0);
        if (inet_pton(AF_INET, config->local_ips[i], &addr->sin_addr) == 1) {
            ep->num_local_addrs++;
        }
    }
    if (ep->num_local_addrs == 0) {
        ep->local_addrs[0].sin_family = AF_INET;
        ep->num_local_addrs = 1;
    }

    ep->eb = event_base_new();
    if (!ep->eb) {
        quic_endpoint_stop(ep);
        return NULL;
    }

    int is_server = (ep->mode == QUIC_MODE_SERVER);
    xqc_engine_type_t eng_type = is_server ? XQC_ENGINE_SERVER : XQC_ENGINE_CLIENT;

    xqc_config_t cfg;
    xqc_engine_get_default_config(&cfg, eng_type);
    cfg.sendmmsg_on = config->sendmmsg_on;

    xqc_engine_callback_t eng_cb = {
        .set_event_timer = set_event_timer,
        .log_callbacks = {
            .xqc_log_write_err    = log_write,
            .xqc_log_write_stat   = log_write,
            .xqc_qlog_event_write = qlog_event_write
        }
    };
    
    xqc_transport_callbacks_t trans_cb = {
        .server_accept               = is_server ? server_accept : NULL,
        .write_socket                = write_socket,
        .write_socket_ex             = write_socket_ex,
        .write_mmsg                  = write_mmsg,
        .write_mmsg_ex               = write_mmsg_ex,
        .save_token                  = save_token_cb,
        .save_session_cb             = save_session_cb,
        .save_tp_cb                  = save_tp_cb,
        .cert_verify_cb              = cert_verify_cb,
        .ready_to_create_path_notify = ready_to_create_path_notify,
        .path_created_notify         = path_created_notify
    };

    xqc_engine_ssl_config_t ssl_cfg = {
        .private_key_file = is_server ? (char *)(config->key_file  ? config->key_file  : "server.key") : NULL,
        .cert_file        = is_server ? (char *)(config->cert_file ? config->cert_file : "server.crt") : NULL,
        .ciphers          = XQC_TLS_CIPHERS,
        .groups           = XQC_TLS_GROUPS
    };

    ep->engine = xqc_engine_create(eng_type, &cfg, &ssl_cfg, &eng_cb, &trans_cb, ep);
    if (!ep->engine) {
        quic_endpoint_stop(ep);
        return NULL;
    }

    if (is_server) {
        ep->default_datagram_mode = config->server_conn.enable_datagram;
        build_conn_settings(ep, &config->server_conn, &ep->default_conn_settings);
        xqc_server_set_conn_settings(ep->engine, &ep->default_conn_settings);
    }

    xqc_app_proto_callbacks_t ap_cbs = {
        .conn_cbs = {
            .conn_create_notify      = conn_create_notify,
            .conn_close_notify       = conn_close_notify,
            .conn_handshake_finished = conn_handshake_finished,
        },
        .stream_cbs = {
            .stream_create_notify = stream_create_notify,
            .stream_close_notify  = stream_close_notify,
            .stream_read_notify   = stream_read_notify,
        },
        .dgram_cbs = {
            .datagram_read_notify = ep->rtp_tag ? quic_rtp_datagram_read_notify : datagram_read_notify,
            .datagram_lost_notify = datagram_lost_notify,
        }
    };
    xqc_engine_register_alpn(ep->engine, "raw", 3, &ap_cbs, NULL);

    uint16_t port = is_server ? (config->listen_port ? config->listen_port : 8000)
                              : config->listen_port;
    if (init_quic_socket_and_events(ep, port) < 0) {
        quic_endpoint_stop(ep);
        return NULL;
    }

    return ep;
}

quic_conn_t *quic_connect(quic_endpoint_t *ep, const quic_conn_config_t *config) {
    if (!ep || !config || ep->mode != QUIC_MODE_CLIENT || config->num_peer_addrs == 0) {
        return NULL;
    }

    quic_conn_t *c = alloc_conn(ep);
    if (!c) {
        LOG_ERROR("[client-quic] no free connection slot (MAX_CONNS=%d)\n", MAX_CONNS);
        return NULL;
    }

    if (config->user_data) {
        c->user_data = config->user_data;
    }
    c->datagram_mode = config->enable_datagram;

    uint16_t port = config->peer_port ? config->peer_port : 8000;
    for (size_t i = 0; i < config->num_peer_addrs && i < MAX_CONFIG_IPS; i++) {
        struct sockaddr_in *addr = &c->peer_addrs[c->num_peer_addrs];
        addr->sin_family = AF_INET;
        addr->sin_port   = htons(port);
        if (inet_pton(AF_INET, config->peer_ips[i], &addr->sin_addr) == 1) {
            c->num_peer_addrs++;
        }
    }
    if (c->num_peer_addrs == 0) {
        memset(c, 0, sizeof(*c));
        return NULL;
    }

    build_conn_settings(ep, config, &c->conn_settings);

    if (client_connect_peer(c) < 0) {
        memset(c, 0, sizeof(*c));
        return NULL;
    }

    return c;
}

// External QUIC send endpoints
void quic_conn_close(quic_conn_t *conn) {
    if (!conn || !conn->in_use || !conn->ep || !conn->ep->engine || !conn->conn) return;
    xqc_conn_close(conn->ep->engine, &conn->cid);
}

int quic_send(quic_conn_t *conn, const uint8_t *data, size_t len) {
    if (!conn || !conn->in_use || !conn->conn || !conn->ep) return -1;
    if (conn->ep->rtp_tag) return quic_rtp_send(conn, data, len);

    struct iovec iov = { .iov_base = (void *)data, .iov_len = len };
    return quic_send_msg(conn, &iov, 1);
}

int quic_send_msg(quic_conn_t *conn, struct iovec *iov, size_t iov_size) {
    if (!conn || !conn->in_use || !conn->conn || !conn->ep || !iov || iov_size == 0) return -1;

    if (conn->datagram_mode) {
        if (iov_size > MAX_BATCH_SIZE) {
            LOG_WARN("[quic] quic_send_msg: %zu fragments > MAX_BATCH_SIZE %d, message refused\n",
                     iov_size, MAX_BATCH_SIZE);
            return -1;
        }

        struct iovec batch_iov[MAX_BATCH_SIZE];
        uint64_t out_dgram_ids[MAX_BATCH_SIZE];
        static __thread uint8_t buf[MAX_BATCH_SIZE][MAX_DGRAM_SIZE];

        uint16_t batch_msg_id = conn->msg_id++;
        uint8_t max_frag_idx = (uint8_t)(iov_size - 1);

        for (size_t i = 0; i < iov_size; i++) {
            size_t len = iov[i].iov_len;
            if ((!iov[i].iov_base && len > 0) || len + DGRAM_HEADER_SIZE > MAX_DGRAM_SIZE) {
                return -1;
            }

            uint16_t dgram_header_id = (uint16_t)(conn->dgram_header_id++);
            out_dgram_ids[i] = pack_dgram_id(batch_msg_id, (uint8_t)i, max_frag_idx, dgram_header_id);

            uint16_t net_wire_id = htons(dgram_header_id);
            memcpy(buf[i], &net_wire_id, DGRAM_HEADER_SIZE);
            if (len > 0) {
                memcpy(buf[i] + DGRAM_HEADER_SIZE, iov[i].iov_base, len);
            }

            LOG_DEBUG("[quic] packed dgram: msg_id=%u, frag_idx=%u, max_frag_idx=%u, wire_id=%u, full_dgram_id=%lu\n",
                      batch_msg_id, (unsigned int)i, (unsigned int)max_frag_idx,
                      dgram_header_id, (unsigned long)out_dgram_ids[i]);

            batch_iov[i].iov_base = buf[i];
            batch_iov[i].iov_len  = len + DGRAM_HEADER_SIZE;
        }

        size_t sent_cnt = 0;
        size_t sent_bytes = 0;
        return xqc_datagram_send_multiple(conn->conn, batch_iov, out_dgram_ids, iov_size,
                                            &sent_cnt, &sent_bytes, quic_fec_dgram_qos(conn->ep));
    } else if (conn->stream) {
        int ret = 0;
        for (size_t i = 0; i < iov_size; i++) {
            ret = (int)xqc_stream_send(conn->stream, iov[i].iov_base, iov[i].iov_len, 0);
            if (ret < 0) break;
        }
        return ret;
    }

    return -1;
}

void quic_endpoint_stop(quic_endpoint_t *ep) {
    if (!ep) return;

    if (ep->engine) {
        int any_closed = 0;
        for (int i = 0; i < MAX_CONNS; i++) {
            if (ep->conns[i].in_use) {
                ep->conns[i].num_peer_addrs = 0; /* prevent failover retries during teardown */
                if (ep->conns[i].conn) {
                    xqc_conn_close(ep->engine, &ep->conns[i].cid);
                    any_closed = 1;
                }
            }
        }
        if (any_closed) {
            xqc_engine_main_logic(ep->engine);
        }
    }

    if (ep->rtp_encap) {
        quic_rtp_stop(ep);
    }

    quic_fec_stop(ep);

    if (ep->eb) {
        event_base_loopbreak(ep->eb);
    }

    if (ep->qlog_file) {
        fclose(ep->qlog_file);
        ep->qlog_file = NULL;
    }

    if (ep->engine) {
        xqc_engine_destroy(ep->engine);
        ep->engine = NULL;
    }

    if (ep->quic_ev) {
        event_free(ep->quic_ev);
        ep->quic_ev = NULL;
    }

    if (ep->timer_ev) {
        event_free(ep->timer_ev);
        ep->timer_ev = NULL;
    }

    if (ep->quic_fd >= 0) {
        close(ep->quic_fd);
        ep->quic_fd = -1;
    }

    if (ep->eb) {
        event_base_free(ep->eb);
        ep->eb = NULL;
    }

    free(ep);
}