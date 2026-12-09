#include "quic_api.h"
#include "quic_conn.h"
#include "quic_fec.h"
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

// Multi-connection server. xquic keeps any number of connections on one engine;
// this gives each of them its own state in the wrapper (sequence counters, de-dup
// window, user data) and a handle the application receives with every datagram
// and sends on. server_accept installs the quic_conn_t as the connection's
// user_data, so the callbacks below, registered instead of the single-connection
// ones, receive it directly.

int quic_conn_config_mode(const quic_server_config_t *config) {
    if (!config->conn_recv_cb) {
        if (config->conn_open_cb || config->conn_close_cb) {
            quic_log(QUIC_LOG_ERROR, "[quic] conn_open_cb/conn_close_cb need conn_recv_cb\n");
            return -1;
        }
        return 0;
    }
    if (!config->enable_datagram || config->rtp_encap || config->rtp_pdu_set || config->rtp_tag) {
        /* streams and the RTP experiments keep their state per endpoint */
        quic_log(QUIC_LOG_ERROR,
                 "[quic] a multi-connection server needs enable_datagram and no RTP\n");
        return -1;
    }
    return 1;
}

void quic_conn_server_init(quic_endpoint_t *ep, const quic_server_config_t *config) {
    ep->multi = config->conn_recv_cb != NULL;
    ep->conn_open_cb = config->conn_open_cb;
    ep->conn_close_cb = config->conn_close_cb;
    ep->conn_recv_cb = config->conn_recv_cb;
}

/* conn_open_cb is delivered once, and always before the first conn_recv_cb. */
static void conn_open(quic_conn_t *qc) {
    if (qc->opened) return;
    qc->opened = 1;
    if (qc->ep->conn_open_cb) {
        qc->ep->conn_open_cb(qc, qc->ep->app_user_data);
    }
}

static void conn_free(quic_conn_t *qc) {
    quic_endpoint_t *ep = qc->ep;

    if (qc->prev) qc->prev->next = qc->next;
    else ep->conns = qc->next;
    if (qc->next) qc->next->prev = qc->prev;

    if (qc->opened && ep->conn_close_cb) {
        ep->conn_close_cb(qc, ep->app_user_data);
    }
    free(qc);
}

int quic_conn_accept(quic_endpoint_t *ep, xqc_connection_t *conn, const xqc_cid_t *cid) {
    quic_conn_t *qc = calloc(1, sizeof(*qc));
    if (!qc) return -1;
    qc->kind = QUIC_MODE_CONN;
    qc->ep = ep;
    qc->conn = conn;
    if (cid) memcpy(&qc->cid, cid, sizeof(qc->cid));
    qc->next = ep->conns;
    if (ep->conns) ep->conns->prev = qc;
    ep->conns = qc;

    xqc_conn_set_transport_user_data(conn, qc);
    xqc_conn_set_alp_user_data(conn, qc);
    xqc_datagram_set_user_data(conn, qc);
    return 0;
}

/* xquic refused a connection it had already let us accept: no close follows. */
void quic_conn_refuse(xqc_engine_t *eng, xqc_connection_t *conn, const xqc_cid_t *cid, void *user_data) {
    quic_conn_t *qc = quic_conn_of(user_data);
    if (qc) conn_free(qc);
}

void quic_conn_set_cid(quic_conn_t *qc, const xqc_cid_t *cid) {
    memcpy(&qc->cid, cid, sizeof(qc->cid));
}

// QUIC connection callbacks
static int conn_create_notify(xqc_connection_t *conn, const xqc_cid_t *cid, void *user_data, void *proto_data) {
    quic_conn_t *qc = quic_conn_of(user_data);
    if (!qc) return -1;
    memcpy(&qc->cid, cid, sizeof(qc->cid));
    return 0;
}

static int conn_close_notify(xqc_connection_t *conn, const xqc_cid_t *cid, void *user_data, void *proto_data) {
    quic_conn_t *qc = quic_conn_of(user_data);
    LOG_INFO("[server-quic] connection closed\n");
    if (qc) conn_free(qc);
    return 0;
}

static void conn_handshake_finished(xqc_connection_t *conn, void *user_data, void *proto_data) {
    quic_conn_t *qc = quic_conn_of(user_data);
    if (!qc) return;
    qc->connected = 1;
    conn_open(qc);
}

// QUIC datagram callback
static void datagram_read_notify(xqc_connection_t *conn, void *user_data, const void *data, size_t data_len, uint64_t flags) {
    quic_conn_t *qc = quic_conn_of(user_data);
    if (!qc || data_len <= DGRAM_HEADER_SIZE) return;

    uint16_t net_val;
    memcpy(&net_val, data, DGRAM_HEADER_SIZE);
    uint16_t dgram_header_id = ntohs(net_val);

    if (!is_new_datagram_win(dgram_header_id, &qc->max_dgram_header_id, qc->dgram_header_win)) {
        return;
    }

    conn_open(qc);
    qc->ep->conn_recv_cb(qc, (const uint8_t *)data + DGRAM_HEADER_SIZE,
                         data_len - DGRAM_HEADER_SIZE, qc->ep->app_user_data);
}

// QUIC stream callbacks: this mode carries datagrams only; a stream a client
// opens is read and dropped.
static int stream_create_notify(xqc_stream_t *strm, void *user_data) { return 0; }
static int stream_close_notify(xqc_stream_t *strm, void *user_data) { return 0; }
static int stream_write_notify(xqc_stream_t *strm, void *user_data) { return 0; }
static int stream_read_notify(xqc_stream_t *strm, void *user_data) {
    unsigned char buf[2000];
    uint8_t fin = 0;
    while (xqc_stream_recv(strm, buf, sizeof(buf), &fin) > 0 && !fin) {
    }
    return 0;
}

void quic_conn_app_callbacks(xqc_app_proto_callbacks_t *cbs) {
    memset(cbs, 0, sizeof(*cbs));
    cbs->conn_cbs.conn_create_notify = conn_create_notify;
    cbs->conn_cbs.conn_close_notify = conn_close_notify;
    cbs->conn_cbs.conn_handshake_finished = conn_handshake_finished;
    cbs->stream_cbs.stream_create_notify = stream_create_notify;
    cbs->stream_cbs.stream_close_notify = stream_close_notify;
    cbs->stream_cbs.stream_read_notify = stream_read_notify;
    cbs->stream_cbs.stream_write_notify = stream_write_notify;
    /* the write, acked and lost notifications are optional and unused here: a
       lost datagram is not retransmitted */
    cbs->dgram_cbs.datagram_read_notify = datagram_read_notify;
}

/* Ping each active path of every connection (see path_probe_cb in quic api). */
void quic_conn_ping_all(quic_endpoint_t *ep) {
    quic_conn_t *qc, *next;
    for (qc = ep->conns; qc; qc = next) {
        next = qc->next;
        if (qc->connected) xqc_conn_send_ping(ep->engine, &qc->cid, NULL);
    }
}

void quic_conn_close_all(quic_endpoint_t *ep) {
    quic_conn_t *qc, *next;
    for (qc = ep->conns; qc; qc = next) {
        next = qc->next;
        xqc_conn_close(ep->engine, &qc->cid);
    }
}

void quic_conn_free_all(quic_endpoint_t *ep) {
    while (ep->conns) {
        conn_free(ep->conns);
    }
}

// External multi-connection endpoints
int quic_conn_send(quic_conn_t *qc, const uint8_t *data, size_t len) {
    if (!qc || !qc->conn) return -1;

    uint8_t buf[MAX_DGRAM_SIZE];
    if (len + DGRAM_HEADER_SIZE > sizeof(buf)) return -XQC_EDGRAM_TOO_LARGE;

    /* same framing as quic_send: a 2-byte sequence the receiver de-duplicates on */
    uint16_t dgram_header_id = qc->dgram_header_id++;
    uint64_t dgram_id = pack_dgram_id(qc->msg_id++, 0, 0, dgram_header_id);

    uint16_t net_header_id = htons(dgram_header_id);
    memcpy(buf, &net_header_id, DGRAM_HEADER_SIZE);
    memcpy(buf + DGRAM_HEADER_SIZE, data, len);

    return xqc_datagram_send(qc->conn, buf, len + DGRAM_HEADER_SIZE, &dgram_id,
                             quic_fec_dgram_qos(qc->ep));
}

void quic_conn_set_user_data(quic_conn_t *qc, void *user_data) {
    if (qc) qc->user_data = user_data;
}

void *quic_conn_get_user_data(const quic_conn_t *qc) {
    return qc ? qc->user_data : NULL;
}
