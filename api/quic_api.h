#ifndef QUIC_API_H
#define QUIC_API_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <xquic/xquic.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CONNECTION_TIMEOUT 10000
#define MAX_PATHS          16
#define MAX_CONFIG_IPS     4
#define MAX_CONNS          32
#define MAX_DGRAM_SIZE     2000
#define DGRAM_HEADER_SIZE  2
#define DGRAM_HEADER_WIN   16384

#ifndef ACTIVE_LOG_LEVEL
#define ACTIVE_LOG_LEVEL 4 /* 0=DEBUG, 1=INFO, 2=WARN, 3=ERROR, 4=OFF */
#endif

struct event_base;
struct event;

typedef struct quic_endpoint quic_endpoint_t;
typedef struct quic_conn     quic_conn_t;

/* Deliver received payload data for a connection to the application. */
typedef void (*quic_recv_cb)(quic_conn_t *conn, const uint8_t *data, size_t len, void *user_data);

/* Optional connection lifecycle callback (handshake finished or closed). */
typedef void (*quic_conn_cb)(quic_conn_t *conn, void *user_data);

typedef enum {
    QUIC_MODE_CLIENT,
    QUIC_MODE_SERVER
} quic_mode_t;

typedef enum {
    QUIC_LOG_DEBUG,
    QUIC_LOG_INFO,
    QUIC_LOG_WARN,
    QUIC_LOG_ERROR
} quic_log_level_t;

void quic_log(quic_log_level_t level, const char *fmt, ...);

#define LOG_DEBUG(...) do { if (ACTIVE_LOG_LEVEL <= QUIC_LOG_DEBUG) quic_log(QUIC_LOG_DEBUG, __VA_ARGS__); } while (0)
#define LOG_INFO(...)  do { if (ACTIVE_LOG_LEVEL <= QUIC_LOG_INFO)  quic_log(QUIC_LOG_INFO,  __VA_ARGS__); } while (0)
#define LOG_WARN(...)  do { if (ACTIVE_LOG_LEVEL <= QUIC_LOG_WARN)  quic_log(QUIC_LOG_WARN,  __VA_ARGS__); } while (0)
#define LOG_ERROR(...) do { if (ACTIVE_LOG_LEVEL <= QUIC_LOG_ERROR) quic_log(QUIC_LOG_ERROR, __VA_ARGS__); } while (0)

struct quic_conn {
    quic_endpoint_t *ep;
    xqc_connection_t *conn;
    xqc_stream_t *stream;
    xqc_cid_t cid;

    int in_use;
    int connected;
    int datagram_mode;

    /* Client peer failover & multipath state */
    struct sockaddr_in peer_addrs[MAX_PATHS];
    int num_peer_addrs;
    int path_idx;
    int num_paths;
    xqc_conn_settings_t conn_settings;
    xqc_conn_ssl_config_t ssl_config;

    /* Per-connection datagram framing & deduplication */
    uint16_t msg_id;
    uint64_t dgram_header_id;
    uint16_t max_dgram_header_id;
    uint64_t dgram_header_win[DGRAM_HEADER_WIN / 64];

    /* Per-connection app pointer (initialized from ep->app_user_data) */
    void *user_data;
};

struct quic_endpoint {
    quic_mode_t mode;
    xqc_engine_t *engine;
    FILE *qlog_file;
    struct event_base *eb;
    struct event *timer_ev;
    struct event *quic_ev;
    int quic_fd;

    struct sockaddr_in local_addrs[MAX_PATHS];
    int num_local_addrs;

    /* Server-side defaults applied to accepted connections */
    xqc_conn_settings_t default_conn_settings;
    int default_datagram_mode;

    quic_conn_t *pending_conn;
    quic_conn_t conns[MAX_CONNS];

    quic_recv_cb app_recv_cb;
    quic_conn_cb app_connect_cb;
    quic_conn_cb app_close_cb;
    void *app_user_data;

    /* RTP encapsulation & tagging state (used by quic_rtp.c) */
    int rtp_encap;
    int rtp_pdu_set;
    uint16_t rtp_seq[MAX_PATHS];
    uint16_t rtp_pssn[MAX_PATHS];
    uint64_t rtp_tx, rtp_rx, rtp_rx_plain, rtp_rx_pduset;

    int rtp_tag;
    int32_t tx_tag;
    int tx_tag_valid;
    uint32_t tx_pkt_ctr;
    int rx_has_elem, rx_tag_valid;
    uint32_t rx_ssrc, rx_pkt_ctr;
    uint16_t rx_seq;
    int32_t rx_tag;
    FILE *rtp_check;
    uint64_t chk_match, chk_mismatch, chk_untagged, chk_noelem;

    /* FEC state (used by quic_fec.c) */
    int fec_on;
    uint32_t fec_standby_mask; /* bit i: path index i is created as standby */
};

int is_new_datagram_win(uint16_t id, uint16_t *max_dgram_header_id, uint64_t *seen);

static inline uint64_t pack_dgram_id(uint16_t msg_id, uint8_t seq, uint8_t max_seq, uint16_t dgram_header_id) {
    return ((uint64_t)msg_id          << 48) |
           ((uint64_t)seq             << 40) |
           ((uint64_t)max_seq         << 32) |
           ((uint64_t)dgram_header_id << 16);
}

typedef struct {
    const char *scheme;         /* NULL / "" = off; "xor", "rs", or "pkm" (both ends must match) */
    int block;                  /* source symbols per block; 0 = xquic default */
    float rate;                 /* code rate; 0 = xquic default */
    int repairs_on_standby;     /* 1 = send repairs on standby path (XQC_FEC_MP_USE_STB) */
    const char *standby_paths;  /* client: comma-separated standby path indices, e.g. "3,4,5" */
} quic_fec_config_t;

typedef struct {
    int encap;                  /* 1 = wrap every UDP datagram in a 12 B RTP header (both ends must match) */
    int pdu_set;                /* with encap: 3GPP TS 26.522 extension: 0=off, 1=basic, 2=+PSSize/NPDS */
    int tag;                    /* with encap: RTP ext ID 2 payload tag verification -> rtp_check_<client|server>.csv */
} quic_rtp_config_t;

typedef struct {
    /* Peer target (client only; ignored on server) */
    const char *peer_ips[MAX_CONFIG_IPS];
    size_t num_peer_addrs;
    uint16_t peer_port;         /* Default: 8000 */

    /* Transport & scheduling */
    int enable_datagram;        /* 1 = Datagram mode, 0 = Stream mode */
    int enable_redundancy;      /* 1 = Enable experimental redundancy */
    const char *scheduler;      /* "minrtt", "pmp", "psp", "rmp", "spmp", "bi", "bfec", "rspread" */
    const char *congestion;     /* "cubic", "bbrv1", "bbrv2", "reno" */
    quic_fec_config_t fec;      /* Datagram FEC; all zero = off */

    void *user_data;            /* Optional per-connection app pointer (NULL -> ep->app_user_data) */
} quic_conn_config_t;

typedef struct {
    quic_mode_t mode;           /* QUIC_MODE_CLIENT or QUIC_MODE_SERVER */
    uint16_t listen_port;       /* Server: listen port (0 -> 8000); Client: local bind port (0 -> ephemeral) */
    const char *local_ips[MAX_CONFIG_IPS];
    size_t num_local_addrs;

    /* Server TLS (ignored on client) */
    const char *cert_file;      /* Default: "server.crt" */
    const char *key_file;       /* Default: "server.key" */

    /* Engine & socket options */
    int sendmmsg_on;            /* 1 = Enable batch sending */
    const char *qlog;           /* Qlog file path */
    quic_rtp_config_t rtp;      /* RTP encapsulation & tagging; all zero = off */

    /* Callbacks */
    quic_recv_cb recv_cb;
    quic_conn_cb on_connect;    /* Optional: called when handshake finishes */
    quic_conn_cb on_close;      /* Optional: called when connection closes */
    void *user_data;            /* Endpoint-level default user pointer */

    /* Server connection settings (applied to all incoming connections; ignored on client) */
    quic_conn_config_t server_conn;
} quic_endpoint_config_t;

/* Endpoint lifecycle */
quic_endpoint_t *quic_endpoint_start(const quic_endpoint_config_t *config);
void quic_endpoint_step(quic_endpoint_t *ep);
void quic_endpoint_stop(quic_endpoint_t *ep);

/* Connection lifecycle & I/O */
quic_conn_t *quic_connect(quic_endpoint_t *ep, const quic_conn_config_t *config);
void quic_conn_close(quic_conn_t *conn);
int quic_send(quic_conn_t *conn, const uint8_t *data, size_t len);
int quic_send_msg(quic_conn_t *conn, struct iovec *iov, size_t iov_size);
int is_connected(quic_conn_t *conn);

#ifdef __cplusplus
}
#endif

#endif /* QUIC_API_H */