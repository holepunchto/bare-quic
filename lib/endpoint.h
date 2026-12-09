#ifndef BARE_QUIC_ENDPOINT_H
#define BARE_QUIC_ENDPOINT_H

#include <openssl/ssl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <uv.h>

typedef struct bare_quic_handle_s bare_quic_handle_t;

enum {
  bare_quic_ok = 0,
  bare_quic_done = -1,
  bare_quic_invalid_state = -2,
  bare_quic_failed = -3,
};

enum {
  bare_quic_event_session = 1,
  bare_quic_event_handshake = 2,
  bare_quic_event_close = 3,
  bare_quic_event_stream_readable = 4,
  bare_quic_event_stream_drain = 5,
  bare_quic_event_stream_reset = 6,
  bare_quic_event_stream_stop_sending = 7,
  bare_quic_event_stream_end = 8,
  bare_quic_event_datagram = 10,
  bare_quic_event_session_ticket = 11,
  bare_quic_event_keylog = 12,
  bare_quic_event_streams_available = 13,
  bare_quic_event_stream_headers = 14,
  bare_quic_event_stream_want_trailers = 15,
  bare_quic_event_goaway = 16,
  bare_quic_event_settings = 17,
  bare_quic_event_stream_reopened = 18,
};

enum {
  bare_quic_close_peer = 1 << 0,
  bare_quic_close_application = 1 << 1,
  bare_quic_close_idle = 1 << 2,
};

enum {
  bare_quic_datagram_early = 1 << 0,
};

enum {
  bare_quic_headers_initial = 0,
  bare_quic_headers_informational = 1,
  bare_quic_headers_trailing = 2,
};

enum {
  bare_quic_write_end = 1 << 0,
  bare_quic_write_trailers = 1 << 1,
};

typedef struct {
  const uint8_t *data;
  size_t len;
} bare_quic_bytes_t;

// Mirrors the BigUint64Array that `lib/options.js` builds.
typedef struct {
  uint64_t version;
  uint64_t cc;
  uint64_t max_idle_timeout;
  uint64_t max_payload_size;
  uint64_t initial_max_data;
  uint64_t initial_max_stream_data_bidi_local;
  uint64_t initial_max_stream_data_bidi_remote;
  uint64_t initial_max_stream_data_uni;
  uint64_t initial_max_streams_bidi;
  uint64_t initial_max_streams_uni;
  uint64_t ack_delay_exponent;
  uint64_t max_ack_delay;
  uint64_t active_connection_id_limit;
  uint64_t max_datagram_frame_size;
  uint64_t max_pending_datagrams;
  uint64_t max_window;
  uint64_t max_stream_window;
  uint64_t initial_rtt;
  uint64_t max_header_pairs;
  uint64_t max_header_length;
  uint64_t max_field_section_size;
  uint64_t qpack_max_dtable_capacity;
  uint64_t qpack_encoder_max_dtable_capacity;
  uint64_t qpack_blocked_streams;
  uint64_t enable_connect_protocol;
} bare_quic_config_t;

typedef struct {
  uint32_t kind;
  uint32_t session;
  uint64_t stream;
  uint64_t code;
  uint32_t flags;
  bare_quic_bytes_t data;
} bare_quic_event_t;

typedef struct {
  uint64_t bytes_received;
  uint64_t bytes_sent;
  uint64_t packets_received;
  uint64_t packets_sent;
  uint64_t server_sessions;
  uint64_t client_sessions;
  uint64_t server_busy_count;
  uint64_t retry_count;
  uint64_t version_negotiation_count;
  uint64_t immediate_close_count;
} bare_quic_endpoint_stats_t;

typedef struct {
  SSL *tls;
  bool established;
  struct sockaddr_storage local;
  struct sockaddr_storage remote;
  uint64_t max_datagram_size;
} bare_quic_session_info_t;

typedef struct {
  uint64_t bytes_received;
  uint64_t bytes_sent;
  uint64_t packets_received;
  uint64_t packets_sent;
  uint64_t packets_lost;
  uint64_t datagrams_received;
  uint64_t datagrams_sent;
  uint64_t datagrams_lost;
  uint64_t cwnd;
  uint64_t smoothed_rtt;
  uint64_t min_rtt;
  uint64_t rtt_var;
} bare_quic_session_stats_t;

typedef struct {
  uint64_t max_idle_timeout;
  uint64_t max_udp_payload_size;
  uint64_t initial_max_data;
  uint64_t initial_max_stream_data_bidi_local;
  uint64_t initial_max_stream_data_bidi_remote;
  uint64_t initial_max_stream_data_uni;
  uint64_t initial_max_streams_bidi;
  uint64_t initial_max_streams_uni;
  uint64_t ack_delay_exponent;
  uint64_t max_ack_delay;
  uint64_t active_connection_id_limit;
  uint64_t max_datagram_frame_size;
  bool disable_active_migration;
} bare_quic_transport_params_t;

bare_quic_handle_t *
bare_quic_endpoint_create(const struct sockaddr *local);

void
bare_quic_endpoint_destroy(bare_quic_handle_t *handle);

// Start accepting sessions, creating a TLS session for each from `tls`, which
// must outlive the endpoint.
int
bare_quic_endpoint_listen(bare_quic_handle_t *handle, const bare_quic_config_t *config, SSL_CTX *tls, bool validate_address, uint64_t token_expiration);

// Start a session with `peer`, taking ownership of `tls` even when this fails.
// Set `http3` if `tls` offers only the `h3` protocol, so that the session
// speaks HTTP/3 once it can.
int
bare_quic_endpoint_connect(bare_quic_handle_t *handle, const bare_quic_config_t *config, SSL *tls, const struct sockaddr *peer, const uint8_t *ticket, size_t ticket_len, bool http3, uint32_t *session);

void
bare_quic_endpoint_recv(bare_quic_handle_t *handle, const uint8_t *data, size_t len, const struct sockaddr *from);

// Handle the timers that are due and queue the events that follow from the
// state of the sessions.
void
bare_quic_endpoint_process(bare_quic_handle_t *handle);

// The milliseconds until `bare_quic_endpoint_process()` must be called, or -1
// if nothing is waiting on a timer.
int64_t
bare_quic_endpoint_timeout(bare_quic_handle_t *handle);

// Write the next packet to send into `out` and return its length, or 0 if
// there is nothing to send.
size_t
bare_quic_endpoint_send(bare_quic_handle_t *handle, uint8_t *out, size_t len, struct sockaddr_storage *to);

// Take the next event, whose data stays valid until the next call.
bool
bare_quic_endpoint_poll(bare_quic_handle_t *handle, bare_quic_event_t *event);

void
bare_quic_endpoint_set_limits(bare_quic_handle_t *handle, bool busy, uint32_t max_connections_per_host, uint32_t max_connections_total);

void
bare_quic_endpoint_stats(const bare_quic_handle_t *handle, bare_quic_endpoint_stats_t *result);

int
bare_quic_session_close(bare_quic_handle_t *handle, uint32_t session, bool app, uint64_t code, const uint8_t *reason, size_t reason_len);

int
bare_quic_session_open_stream(bare_quic_handle_t *handle, uint32_t session, bool bidi, uint64_t *stream);

// Start a graceful shutdown of an HTTP/3 session by sending GOAWAY.
int
bare_quic_session_shutdown(bare_quic_handle_t *handle, uint32_t session);

// Queue `chunks` for sending and return the number of bytes that are still
// waiting for flow control credit, or a negative status if the stream no
// longer accepts data. With `bare_quic_write_trailers`, the end of an HTTP/3
// body waits for trailers, which `bare_quic_event_stream_want_trailers` asks
// for.
int64_t
bare_quic_stream_write(bare_quic_handle_t *handle, uint32_t session, uint64_t stream, const bare_quic_bytes_t *chunks, size_t len, uint32_t flags);

// Send a header block on an HTTP/3 stream. `fields` holds the names and values
// in turn, each prefixed by its length as a big-endian 32-bit integer, which is
// also how `bare_quic_event_stream_headers` carries them. Initial headers that
// are `terminal` end the stream.
int
bare_quic_stream_send_headers(bare_quic_handle_t *handle, uint32_t session, uint64_t stream, int kind, const uint8_t *fields, size_t len, bool terminal);

// Set the priority of an HTTP/3 stream, as an urgency from 0 to 7.
int
bare_quic_stream_set_priority(bare_quic_handle_t *handle, uint32_t session, uint64_t stream, uint32_t urgency, bool incremental);

// Get the priority that the client of a server stream asked for.
int
bare_quic_stream_get_priority(bare_quic_handle_t *handle, uint32_t session, uint64_t stream, uint32_t *urgency, bool *incremental);

// The number of bytes that can be read, or a negative status if the stream is
// done reading.
int64_t
bare_quic_stream_readable(const bare_quic_handle_t *handle, uint32_t session, uint64_t stream);

// Read into `buf` and return the number of bytes read, or a negative status if
// there is nothing to read.
int64_t
bare_quic_stream_read(bare_quic_handle_t *handle, uint32_t session, uint64_t stream, uint8_t *buf, size_t len);

// Stop reading, sending STOP_SENDING, or stop writing, sending RESET_STREAM.
int
bare_quic_stream_shutdown(bare_quic_handle_t *handle, uint32_t session, uint64_t stream, bool read, uint64_t code);

int
bare_quic_session_send_datagram(bare_quic_handle_t *handle, uint32_t session, const uint8_t *data, size_t len);

int
bare_quic_session_info(const bare_quic_handle_t *handle, uint32_t session, bare_quic_session_info_t *info);

int
bare_quic_session_stats(const bare_quic_handle_t *handle, uint32_t session, bare_quic_session_stats_t *result);

// Fill in the transport parameters of the peer, returning `bare_quic_done` if
// they are not yet known.
int
bare_quic_session_peer_transport_params(const bare_quic_handle_t *handle, uint32_t session, bare_quic_transport_params_t *result);

// Prepare a TLS context for QUIC.
int
bare_quic_configure_tls(SSL_CTX *tls, bool server);

// Report a session ticket, in the format that `bare_quic_endpoint_connect()`
// reads back. Install with `SSL_CTX_sess_set_new_cb()`.
int
bare_quic_on_new_session(SSL *tls, SSL_SESSION *session);

// Report a line of key material. Install with `SSL_CTX_set_keylog_callback()`.
void
bare_quic_on_keylog(const SSL *tls, const char *line);

#endif // BARE_QUIC_ENDPOINT_H
