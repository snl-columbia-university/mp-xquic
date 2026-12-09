#ifndef QUIC_CONN_H
#define QUIC_CONN_H

#include "quic_api.h"

/*
 * Multi-connection server: the part of quic_api that keeps one quic_conn_t per
 * accepted connection, so a server can tell its clients apart and answer each.
 * A server is in this mode when its config sets conn_recv_cb.
 *
 * This header is internal to the wrapper. Applications use the quic_conn_*
 * functions declared in quic_api.h.
 */

/*
 * One accepted connection. It is the user_data of every xquic callback for that
 * connection, where a single-connection endpoint passes itself; `kind` is first
 * so a callback can tell the two apart.
 */
struct quic_conn {
    quic_mode_t kind;               /* QUIC_MODE_CONN */
    quic_endpoint_t *ep;
    xqc_connection_t *conn;
    xqc_cid_t cid;

    uint16_t msg_id;
    uint64_t dgram_header_id;
    uint16_t max_dgram_header_id;
    uint64_t dgram_header_win[DGRAM_HEADER_WIN / 64];

    int connected;                  /* handshake finished */
    int opened;                     /* conn_open_cb was delivered */
    void *user_data;
    quic_conn_t *prev, *next;
};

/*helpers for every xquic callback in quic api: the quic_conn_t behind a callback's
  user_data (NULL when it is an endpoint), its endpoint, and its xquic connection*/
static inline quic_conn_t *quic_conn_of(void *user_data) {
    if (!user_data || *(quic_mode_t *)user_data != QUIC_MODE_CONN) return NULL;
    return (quic_conn_t *)user_data;
}

static inline quic_endpoint_t *quic_conn_ep(void *user_data) {
    quic_conn_t *qc = quic_conn_of(user_data);
    return qc ? qc->ep : (quic_endpoint_t *)user_data;
}

static inline xqc_connection_t *quic_conn_xqc(void *user_data) {
    quic_conn_t *qc = quic_conn_of(user_data);
    if (qc) return qc->conn;
    return user_data ? ((quic_endpoint_t *)user_data)->conn : NULL;
}

/*helper function for quic_server_start in quic api: 1 if config asks for
  multi-connection mode, 0 if not, -1 if its connection callbacks cannot work*/
int quic_conn_config_mode(const quic_server_config_t *config);
/*helper function for quic_server_start in quic api*/
void quic_conn_server_init(quic_endpoint_t *ep, const quic_server_config_t *config);
/*helper function for quic_server_start in quic api: the callbacks registered for
  the ALPN in multi-connection mode, in place of the single-connection ones*/
void quic_conn_app_callbacks(xqc_app_proto_callbacks_t *cbs);

/*helper function for server_accept in quic api*/
int quic_conn_accept(quic_endpoint_t *ep, xqc_connection_t *conn, const xqc_cid_t *cid);
/*the server_refuse transport callback in quic api*/
void quic_conn_refuse(xqc_engine_t *eng, xqc_connection_t *conn, const xqc_cid_t *cid,
                      void *user_data);
/*helper function for conn_update_cid_notify in quic api*/
void quic_conn_set_cid(quic_conn_t *qc, const xqc_cid_t *cid);

/*helper function for path_probe_cb in quic api*/
void quic_conn_ping_all(quic_endpoint_t *ep);
/*helper functions for endpoint_destroy in quic api: tell every client, then
  free what the engine did not report closed*/
void quic_conn_close_all(quic_endpoint_t *ep);
void quic_conn_free_all(quic_endpoint_t *ep);

#endif /* QUIC_CONN_H */
