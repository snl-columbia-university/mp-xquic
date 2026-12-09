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

/*
 * Threading: xquic has no internal locking, so every call below that takes an
 * endpoint or a connection must be made on the thread that started the
 * endpoint. Callbacks run on that thread too, from inside quic_endpoint_step()
 * or quic_endpoint_wait(). To hand it work from another thread, write to a pipe
 * it watches with quic_endpoint_watch_fd().
 */

#define CONNECTION_TIMEOUT 10000

#define MAX_PATHS 16
#define DGRAM_HEADER_WIN 16384

struct event_base;
struct event;

typedef struct quic_endpoint quic_endpoint_t;

/* One accepted connection of a multi-connection server (see quic_server_config_t). */
typedef struct quic_conn quic_conn_t;

/* An extra file descriptor watched by an endpoint's loop. */
typedef struct quic_watch quic_watch_t;

/* Callback function to deliver received payload data to the application */
typedef void (*quic_recv_cb)(const uint8_t *data, size_t len, void *user_data);

/*
 * Multi-connection server callbacks. user_data is quic_server_config_t.user_data.
 * For one connection the order is always open, any number of recv, close; the
 * handle is invalid once close returns.
 */
typedef void (*quic_conn_open_cb)(quic_conn_t *conn, void *user_data);
typedef void (*quic_conn_close_cb)(quic_conn_t *conn, void *user_data);
typedef void (*quic_conn_recv_cb)(quic_conn_t *conn, const uint8_t *data, size_t len,
                                  void *user_data);

/* Called on the endpoint's thread when a watched descriptor is readable. */
typedef void (*quic_fd_cb)(int fd, void *user_data);

typedef enum {
    QUIC_MODE_CLIENT,
    QUIC_MODE_SERVER,
    QUIC_MODE_CONN      /* tags a quic_conn_t; never an endpoint's mode */
} quic_mode_t;

typedef enum {
    QUIC_EP_CONNECTING, /* client: handshake in progress; server: no peer yet */
    QUIC_EP_CONNECTED,
    QUIC_EP_CLOSED      /* client: the connection ended or every peer address
                           failed; stop this endpoint and start a new one */
} quic_ep_state_t;

/* One (local address, peer address) pair a client keeps a path on. */
typedef struct {
    int local_idx;
    int peer_idx;
    int live;               /* a path for this pair exists right now */
    uint64_t path_id;
    int fd;                 /* this path's own socket; -1 = shares quic_fd */
    struct event *ev;
} quic_path_slot_t;

struct quic_endpoint {
    quic_mode_t mode;       /* must stay first: callbacks tell it from a quic_conn_t */
    xqc_engine_t *engine;
    FILE *qlog_file;
    struct event_base *eb;
    struct event *timer_ev;
    struct event *quic_ev;
    struct event *probe_ev;

    int quic_fd;

    xqc_connection_t *conn;
    xqc_stream_t *stream;
    xqc_cid_t cid;

    struct sockaddr_in peer_addrs[MAX_PATHS];
    int num_peer_addrs;
    struct sockaddr_in local_addrs[MAX_PATHS];
    int num_local_addrs;
    int num_paths;

    uint16_t msg_id;
    uint64_t dgram_header_id;
    uint16_t max_dgram_header_id;
    uint64_t dgram_header_win[DGRAM_HEADER_WIN / 64];

    quic_recv_cb         app_recv_cb;
    void                *app_user_data;

    int connected;
    int path_idx;

    xqc_conn_settings_t ep_conn_settings;
    xqc_conn_ssl_config_t ep_ssl_config;

    int datagram_mode;

    int rtp_encap;
    int rtp_pdu_set;
    uint16_t rtp_seq[MAX_PATHS];
    uint16_t rtp_pssn[MAX_PATHS];
    uint64_t rtp_tx, rtp_rx, rtp_rx_plain, rtp_rx_pduset;

    int rtp_tag;
    int32_t tx_tag; int tx_tag_valid;
    uint32_t tx_pkt_ctr;
    int rx_has_elem, rx_tag_valid;
    uint32_t rx_ssrc, rx_pkt_ctr; uint16_t rx_seq; int32_t rx_tag;
    FILE *rtp_check;
    uint64_t chk_match, chk_mismatch, chk_untagged, chk_noelem;

    int fec_on;
    uint32_t fec_standby_mask;  /* bit i: path index i is created as standby */

    /* lifecycle */
    int stopping;               /* inside quic_endpoint_stop */
    int in_loop;                /* inside quic_endpoint_step / quic_endpoint_wait */
    int closed;                 /* client: see QUIC_EP_CLOSED */
    int close_err;              /* xquic errno of the connection that closed */
    struct event *wait_ev;
    quic_watch_t *watches;

    /* multi-connection server */
    int multi;
    quic_conn_t *conns;
    quic_conn_open_cb conn_open_cb;
    quic_conn_close_cb conn_close_cb;
    quic_conn_recv_cb conn_recv_cb;

    /* client paths: slot i is one (local, peer) pair; slot 0 is the initial path */
    int per_path_sockets;
    quic_path_slot_t slots[MAX_PATHS];
    int num_slots;
    int slot_of_path[MAX_PATHS];    /* path id -> slot, -1 = none */
    int creating_slot;              /* slot whose path is being created, or -1 */
    /* Sockets of removed paths, closed from the probe timer: never from inside
       their own read callback. */
    struct {
        int fd;
        struct event *ev;
    } retired[2 * MAX_PATHS];
    int num_retired;
};


#ifndef ACTIVE_LOG_LEVEL
#define ACTIVE_LOG_LEVEL 4 /* 0=DEBUG, 1=INFO, 2=WARN, 3=ERROR, 4=OFF */
#endif

#define MAX_DGRAM_SIZE 2000
#define DGRAM_HEADER_SIZE 2

typedef enum {
    QUIC_LOG_DEBUG,
    QUIC_LOG_INFO,
    QUIC_LOG_WARN,
    QUIC_LOG_ERROR
} quic_log_level_t;

void quic_log(quic_log_level_t level, const char *fmt, ...);

/* Independently of ACTIVE_LOG_LEVEL: with QUIC_LOG_PACKETS set in the environment,
   an endpoint prints one line per packet it receives, with the address it came
   from and the address it arrived on. */

#define LOG_DEBUG(...) do { if (ACTIVE_LOG_LEVEL <= 0) quic_log(QUIC_LOG_DEBUG, __VA_ARGS__); } while(0)
#define LOG_INFO(...)  do { if (ACTIVE_LOG_LEVEL <= 1) quic_log(QUIC_LOG_INFO,  __VA_ARGS__); } while(0)
#define LOG_WARN(...)  do { if (ACTIVE_LOG_LEVEL <= 2) quic_log(QUIC_LOG_WARN,  __VA_ARGS__); } while(0)
#define LOG_ERROR(...) do { if (ACTIVE_LOG_LEVEL <= 3) quic_log(QUIC_LOG_ERROR, __VA_ARGS__); } while(0)

int is_new_datagram_win(uint16_t id, uint16_t *max_dgram_header_id, uint64_t *seen);

static inline uint64_t pack_dgram_id(uint16_t msg_id, uint8_t seq, uint8_t max_seq, uint16_t dgram_header_id) {
    return ((uint64_t)msg_id     << 48) |
           ((uint64_t)seq        << 40) |
           ((uint64_t)max_seq    << 32) |
           ((uint64_t)dgram_header_id << 16) |
           0x0000;
}

typedef struct {
    const char *scheme;         /* NULL / "" = FEC off; "xor", "rs" or "pkm"; both ends must match */
    int block;                  /* source symbols per block; 0 = xquic default */
    float rate;                 /* code rate; 0 = xquic default */
    int repairs_on_standby;     /* 1 = send repairs on a standby path (XQC_FEC_MP_USE_STB) */
    const char *standby_paths;  /* client: path indexes to create as standby, e.g. "3,4,5" */
} quic_fec_config_t;

typedef struct {
    const char *local_ips[4];
    size_t num_local_addrs;
    
    const char *peer_ips[4];
    size_t num_peer_addrs;
    uint16_t peer_port;         /* Default: 8000 */

    int enable_datagram;        /* 1 = Datagram mode, 0 = Stream mode */
    int enable_redundancy;      /* 1 = Enable experimental redundancy */
    const char *scheduler;      /* "minrtt", "pmp", "psp", "rmp", "spmp" */

    const char *congestion;      /* "cubic", "bbrv1", ""bbrv2", "reno"*/

    int sendmmsg_on;            /* 1 = Enable batch sending, 0 = disable batch sending*/
    
    quic_recv_cb recv_cb;       /* Application receive callback */
    const char *qlog;                 /* Qlog file path */
    void *user_data;            /* User pointer passed to recv_cb */
    int rtp_encap;              /* 1 = wrap every UDP datagram in a 12 B RTP header
                                   (QUIC-in-RTP experiment); both ends must match */
    int rtp_pdu_set;            /* with rtp_encap: add a dummy 3GPP PDU Set marking RTP
                                   header extension (TS 26.522): 0 = off, 1 = E/D/PSI/
                                   PSSN/PSN, 2 = also PSSize and NPDS */
    int rtp_tag;                /* with rtp_encap: RTP header extension element ID 2 carries
                                   the first 4 B of the app payload + a packet counter;
                                   the receiver checks it against the decrypted datagram and
                                   writes rtp_check_<client|server>.csv */
    quic_fec_config_t fec;      /* FEC for datagrams; all zero = off */
    int per_path_sockets;       /* 1 = every path after the first sends from its own
                                   UDP socket (its own source port). Needed when the
                                   peer addresses are NAT'd to one server address: the
                                   server refuses a second path whose local and peer
                                   address both equal an active path's. Not with
                                   rtp_encap. */
} quic_client_config_t;

typedef struct {
    uint16_t listen_port;       /* Default: 8000 */
    const char *cert_file;      /* Default: "server.crt" */
    const char *key_file;       /* Default: "server.key" */

    const char *local_ips[4];
    size_t num_local_addrs;

    int enable_datagram;        /* 1 = Datagram mode, 0 = Stream mode */
    int enable_redundancy;      /* 1 = Enable experimental redundancy */
    const char *scheduler;      /* "minrtt", "pmp", "psp", "rmp", "spmp" */

    const char *congestion;      /* "cubic", "bbrv1", ""bbrv2", "reno"*/

    int sendmmsg_on;            /* 1 = Enable batch sending, 0 = disable batch sending*/

    quic_recv_cb recv_cb;       /* Application receive callback */
    const char *qlog;                 /* Qlog file path */
    void *user_data;            /* User pointer passed to recv_cb */
    int rtp_encap;              /* 1 = wrap every UDP datagram in a 12 B RTP header
                                   (QUIC-in-RTP experiment); both ends must match */
    int rtp_pdu_set;            /* with rtp_encap: add a dummy 3GPP PDU Set marking RTP
                                   header extension (TS 26.522): 0 = off, 1 = E/D/PSI/
                                   PSSN/PSN, 2 = also PSSize and NPDS */
    int rtp_tag;                /* with rtp_encap: RTP header extension element ID 2 carries
                                   the first 4 B of the app payload + a packet counter;
                                   the receiver checks it against the decrypted datagram and
                                   writes rtp_check_<client|server>.csv */
    quic_fec_config_t fec;      /* FEC for datagrams; all zero = off */

    /* Multi-connection mode: set conn_recv_cb to serve any number of clients at
       once. Each connection then has its own quic_conn_t; recv_cb, quic_send() and
       is_connected() are not used, local_ips is ignored (replies leave from the
       address each path arrived on), and enable_datagram must be 1 with rtp_encap
       and rtp_tag off. Leave all three NULL for the single-connection behaviour. */
    quic_conn_open_cb conn_open_cb;     /* optional */
    quic_conn_close_cb conn_close_cb;   /* optional */
    quic_conn_recv_cb conn_recv_cb;
} quic_server_config_t;

/**
 * Start a QUIC client. The calling thread owns the endpoint from then on and must
 * drive it with quic_endpoint_wait() or quic_endpoint_step(). Returns NULL on a
 * bad configuration or a failed setup; nothing is left open in that case.
 */
quic_endpoint_t *quic_client_start(const quic_client_config_t *config);

/**
 * Start a QUIC server. The calling thread owns the endpoint from then on and must
 * drive it with quic_endpoint_wait() or quic_endpoint_step().
 */
quic_endpoint_t *quic_server_start(const quic_server_config_t *config);

/**
 * Send data over QUIC (Datagram or Stream depending on mode).
 * Returns 0 or a negative xquic error; -XQC_EDGRAM_TOO_LARGE when the datagram
 * does not fit the path MTU. Not for a multi-connection server.
 */
int quic_send(quic_endpoint_t *ep, const uint8_t *data, size_t len);

/**
 * Multi-connection server: send one datagram to this connection's client.
 */
int quic_conn_send(quic_conn_t *conn, const uint8_t *data, size_t len);

/**
 * Multi-connection server: a pointer of the application's, kept per connection.
 */
void quic_conn_set_user_data(quic_conn_t *conn, void *user_data);
void *quic_conn_get_user_data(const quic_conn_t *conn);

/**
 * Send batch data over QUIC (Datagram or Stream depending on mode).
 */
int quic_send_msg(quic_endpoint_t *ep, struct iovec *iov, size_t iov_size);

/**
 * Stop the endpoint and free everything it owns. Not from inside a callback: set
 * a flag there and stop after quic_endpoint_wait() / quic_endpoint_step() returns.
 * A multi-connection server gets conn_close_cb for every open connection first.
 */
void quic_endpoint_stop(quic_endpoint_t *ep);

/**
 * Run any pending network and timer work for this endpoint and return.
 */
void quic_endpoint_step(quic_endpoint_t *ep);

/**
 * Block until the endpoint has handled at least one event (a packet, a timer or a
 * watched descriptor) or timeout_ms has passed, then return. timeout_ms < 0 waits
 * without a limit, although the path probe timer still returns it within 100 ms.
 * Use this instead of polling quic_endpoint_step(). Returns 0, or -1 if refused.
 */
int quic_endpoint_wait(quic_endpoint_t *ep, int timeout_ms);

/**
 * Have the endpoint's loop call cb on its own thread whenever fd is readable.
 * The endpoint does not own fd. A watch ends with quic_endpoint_unwatch() (allowed
 * from inside cb) or when the endpoint stops. Returns NULL on failure.
 */
quic_watch_t *quic_endpoint_watch_fd(quic_endpoint_t *ep, int fd, quic_fd_cb cb,
                                     void *user_data);
void quic_endpoint_unwatch(quic_endpoint_t *ep, quic_watch_t *watch);

/**
 * 1 once the handshake has completed, 0 before that and after a close.
 */
int is_connected(quic_endpoint_t *ep);

/**
 * Where the endpoint is in its life; tells "still trying" from "gave up", which
 * is_connected() cannot.
 */
quic_ep_state_t quic_endpoint_state(const quic_endpoint_t *ep);

/**
 * The xquic errno of the client connection that closed last (0 if none).
 */
int quic_endpoint_last_error(const quic_endpoint_t *ep);

/**
 * Client: how many paths this connection has created, the first included.
 */
int quic_endpoint_num_paths(const quic_endpoint_t *ep);

#ifdef __cplusplus
}
#endif

#endif /* QUIC_API_H */