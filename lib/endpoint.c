#include <assert.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <openssl/bytestring.h>
#include <openssl/rand.h>
#include <openssl/siphash.h>
#include <openssl/ssl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

#include "endpoint.h"

#define BARE_QUIC_CID_LEN       18
#define BARE_QUIC_SECRET_LEN    32
#define BARE_QUIC_MAX_STATELESS 256
#define BARE_QUIC_MAX_VECS      16
#define BARE_QUIC_STATELESS_LEN NGTCP2_MAX_UDP_PAYLOAD_SIZE

#define BARE_QUIC_CONNECTION_REFUSED 0x2

#define BARE_QUIC_DEFAULT_MAX_WINDOW        (24 * 1024 * 1024)
#define BARE_QUIC_DEFAULT_MAX_STREAM_WINDOW (16 * 1024 * 1024)

typedef struct bare_quic_session_s bare_quic_session_t;
typedef struct bare_quic_stream_s bare_quic_stream_t;
typedef struct bare_quic_chunk_s bare_quic_chunk_t;
typedef struct bare_quic_datagram_s bare_quic_datagram_t;
typedef struct bare_quic_packet_s bare_quic_packet_t;
typedef struct bare_quic_event_node_s bare_quic_event_node_t;

typedef struct bare_quic_link_s bare_quic_link_t;

struct bare_quic_link_s {
  bare_quic_link_t *prev;
  bare_quic_link_t *next;
};

// An intrusive doubly linked list. A link belongs to at most one list.
typedef struct {
  bare_quic_link_t *head;
  bare_quic_link_t *tail;
} bare_quic_list_t;

#define bare_quic__entry(link, type, member) ((type *) ((char *) (link) - offsetof(type, member)))

typedef struct {
  uint8_t len;
  bool removed;
  uint8_t key[NGTCP2_MAX_CIDLEN];
  void *value;
} bare_quic_map_entry_t;

// An open addressing hash map from short byte strings, such as connection IDs
// that peers may pick. Keys are hashed with a secret key so that peers cannot
// pick colliding ones.
typedef struct {
  bare_quic_map_entry_t *entries;
  size_t capacity;
  size_t used;
  uint64_t key[2];
} bare_quic_map_t;

struct bare_quic_chunk_s {
  bare_quic_chunk_t *next;
  size_t len;
  uint8_t data[];
};

struct bare_quic_stream_s {
  bare_quic_link_t link;

  // In the streams of the session that have something to send.
  bare_quic_link_t ready;

  // In the streams of the session that wait for flow control credit.
  bare_quic_link_t waiting;

  int64_t id;

  // Data to send, kept until it is acknowledged as ngtcp2 retransmits from it.
  // Offsets are stream offsets.
  bare_quic_chunk_t *head;
  bare_quic_chunk_t *tail;
  bare_quic_chunk_t *cursor;
  size_t cursor_offset;
  uint64_t base;
  uint64_t sent;
  uint64_t queued;
  uint64_t acked;

  bool end;
  bool fin_sent;
  bool write_done;
  uint32_t skip;

  // Data received but not yet read. Flow control credit is only returned to
  // the peer as it is read.
  uint8_t *in;
  size_t in_start;
  size_t in_len;
  size_t in_cap;

  bool fin_received;
  bool read_done;
  bool signaled;

  bool closed;

  // The HTTP/3 header block being received, encoded as for events.
  CBB fields;
  uint64_t fields_count;

  // Whether the body is handed to nghttp3, which only asks for it once the
  // initial headers are sent.
  bool body;
  bool want_trailers;

  // Set for a stream sent as early data that the server rejected, until it is
  // opened again with the same data.
  bool rejected;

  // The request headers of a stream sent as early data, kept to send them again
  // if the server rejects it.
  uint8_t *replay;
  size_t replay_len;
  bool replay_terminal;
};

struct bare_quic_datagram_s {
  bare_quic_datagram_t *next;
  uint64_t id;
  size_t len;
  uint8_t data[];
};

struct bare_quic_packet_s {
  bare_quic_packet_t *next;
  struct sockaddr_storage to;
  size_t len;
  uint8_t data[];
};

struct bare_quic_event_node_s {
  bare_quic_event_node_t *next;
  bare_quic_event_t event;
  uint8_t data[];
};

enum {
  bare_quic_state_open,
  bare_quic_state_closing,
  bare_quic_state_draining,
  bare_quic_state_closed,
};

struct bare_quic_session_s {
  bare_quic_handle_t *endpoint;

  bare_quic_link_t link;

  // In the sessions of the endpoint that may have something to send.
  bare_quic_link_t sendable;

  // The position in the timer heap of the endpoint and the time it is keyed
  // by, or `SIZE_MAX` if it is not in the heap.
  size_t heap_index;
  uint64_t expiry;

  uint32_t id;

  bare_quic_config_t config;

  ngtcp2_conn *conn;
  ngtcp2_crypto_conn_ref ref;
  SSL *tls;

  ngtcp2_sockaddr_union peer;
  ngtcp2_cid initial_dcid;

  // Set for clients that offer HTTP/3, which they can only speak once the
  // keys for it are installed.
  bool http3;
  nghttp3_conn *h3;

  bool finished;
  int state;

  bool close_requested;
  bool close_flush;

  // When to follow the GOAWAY notice of a graceful close with the final one.
  uint64_t shutdown_at;
  bool h3_shutdown;
  ngtcp2_ccerr error;
  uint8_t *reason;

  // The packet that closed the session, sent again when the peer keeps
  // sending, at exponentially growing intervals.
  bare_quic_packet_t *close_packet;
  uint64_t close_received;

  uint64_t deadline;

  bare_quic_list_t streams;
  bare_quic_list_t ready;
  bare_quic_list_t waiting;
  bare_quic_map_t stream_ids;

  bool blocked_bidi;
  bool blocked_uni;

  bare_quic_datagram_t *datagrams_head;
  bare_quic_datagram_t *datagrams_tail;
  size_t datagrams_len;
  uint64_t next_datagram;

  uint64_t datagrams_received;
  uint64_t datagrams_sent;
  uint64_t datagrams_lost;

  size_t burst;
  uint32_t generation;
};

struct bare_quic_handle_s {
  ngtcp2_sockaddr_union local;

  bare_quic_config_t config;
  SSL_CTX *tls;
  bool validate_address;
  uint64_t token_expiration;

  bare_quic_list_t sessions;
  bare_quic_list_t sendable;
  size_t len;

  // A binary min-heap of sessions by the time they next need attention.
  bare_quic_session_t **heap;
  size_t heap_len;
  size_t heap_cap;

  bare_quic_map_t cids;
  bare_quic_map_t ids;
  uint32_t next_id;

  bare_quic_packet_t *stateless_head;
  bare_quic_packet_t *stateless_tail;
  size_t stateless_len;

  bare_quic_event_node_t *events_head;
  bare_quic_event_node_t *events_tail;
  bare_quic_event_node_t *last;

  uint8_t secret[BARE_QUIC_SECRET_LEN];

  bool busy;
  uint32_t max_connections_per_host;
  uint32_t max_connections_total;

  bare_quic_endpoint_stats_t stats;
};

static inline uint64_t
bare_quic__now(void) {
  return uv_hrtime();
}

static inline ngtcp2_socklen
bare_quic__addrlen(const struct sockaddr *addr) {
  return addr->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
}

// Copy `addr` into the larger, zeroed `dest` of `size` bytes.
static inline void
bare_quic__copy_addr(void *dest, size_t size, const struct sockaddr *addr) {
  memset(dest, 0, size);
  memcpy(dest, addr, bare_quic__addrlen(addr));
}

static inline bool
bare_quic__random(uint8_t *data, size_t len) {
  return RAND_bytes(data, len) == 1;
}

static void
bare_quic__must_random(uint8_t *data, size_t len) {
  bool ok = bare_quic__random(data, len);
  assert(ok);
  (void) ok;
}

static inline bool
bare_quic__random_cid(ngtcp2_cid *cid, size_t len) {
  cid->datalen = len;

  return bare_quic__random(cid->data, len);
}

// Lists

static inline bool
bare_quic__list_has(const bare_quic_list_t *list, const bare_quic_link_t *link) {
  return link->prev != NULL || list->head == link;
}

static inline void
bare_quic__list_push(bare_quic_list_t *list, bare_quic_link_t *link) {
  link->prev = list->tail;
  link->next = NULL;

  if (list->tail) list->tail->next = link;
  else list->head = link;

  list->tail = link;
}

static inline void
bare_quic__list_remove(bare_quic_list_t *list, bare_quic_link_t *link) {
  if (!bare_quic__list_has(list, link)) return;

  if (link->prev) link->prev->next = link->next;
  else list->head = link->next;

  if (link->next) link->next->prev = link->prev;
  else list->tail = link->prev;

  link->prev = link->next = NULL;
}

// Map

static inline bool
bare_quic__map_live(const bare_quic_map_entry_t *entry) {
  return entry->len > 0 && !entry->removed;
}

static inline size_t
bare_quic__map_index(const bare_quic_map_t *map, const uint8_t *key, size_t len) {
  return (size_t) SIPHASH_24(map->key, key, len) & (map->capacity - 1);
}

static bare_quic_map_entry_t *
bare_quic__map_find(const bare_quic_map_t *map, const uint8_t *key, size_t len) {
  if (map->capacity == 0 || len == 0 || len > NGTCP2_MAX_CIDLEN) return NULL;

  size_t i = bare_quic__map_index(map, key, len);

  for (;;) {
    bare_quic_map_entry_t *entry = &map->entries[i];

    if (entry->len == 0 && !entry->removed) return NULL;

    if (bare_quic__map_live(entry) && entry->len == len && memcmp(entry->key, key, len) == 0) return entry;

    i = (i + 1) & (map->capacity - 1);
  }
}

static void *
bare_quic__map_get(const bare_quic_map_t *map, const uint8_t *key, size_t len) {
  bare_quic_map_entry_t *entry = bare_quic__map_find(map, key, len);

  return entry ? entry->value : NULL;
}

static void
bare_quic__map_place(bare_quic_map_t *map, const uint8_t *key, size_t len, void *value) {
  size_t i = bare_quic__map_index(map, key, len);

  while (map->entries[i].len != 0 || map->entries[i].removed) {
    i = (i + 1) & (map->capacity - 1);
  }

  bare_quic_map_entry_t *entry = &map->entries[i];

  entry->len = (uint8_t) len;
  memcpy(entry->key, key, len);
  entry->value = value;

  map->used++;
}

// Make room for one more entry, rehashing to drop removed entries.
static int
bare_quic__map_reserve(bare_quic_map_t *map) {
  if ((map->used + 1) * 4 <= map->capacity * 3) return 0;

  size_t live = 0;

  for (size_t i = 0; i < map->capacity; i++) {
    if (bare_quic__map_live(&map->entries[i])) live++;
  }

  size_t capacity = map->capacity == 0 ? 16 : map->capacity;

  while ((live + 1) * 2 > capacity) capacity *= 2;

  bare_quic_map_entry_t *entries = calloc(capacity, sizeof(bare_quic_map_entry_t));

  if (entries == NULL) return -1;

  bare_quic_map_entry_t *previous = map->entries;
  size_t previous_capacity = map->capacity;

  map->entries = entries;
  map->capacity = capacity;
  map->used = 0;

  for (size_t i = 0; i < previous_capacity; i++) {
    bare_quic_map_entry_t *entry = &previous[i];

    if (bare_quic__map_live(entry)) bare_quic__map_place(map, entry->key, entry->len, entry->value);
  }

  free(previous);

  return 0;
}

static int
bare_quic__map_set(bare_quic_map_t *map, const uint8_t *key, size_t len, void *value) {
  if (len == 0 || len > NGTCP2_MAX_CIDLEN) return -1;

  bare_quic_map_entry_t *entry = bare_quic__map_find(map, key, len);

  if (entry) {
    entry->value = value;

    return 0;
  }

  if (bare_quic__map_reserve(map) < 0) return -1;

  bare_quic__map_place(map, key, len, value);

  return 0;
}

static void
bare_quic__map_delete(bare_quic_map_t *map, const uint8_t *key, size_t len, const void *value) {
  bare_quic_map_entry_t *entry = bare_quic__map_find(map, key, len);

  if (entry == NULL || entry->value != value) return;

  entry->removed = true;
}

// Events

static void
bare_quic__emit(bare_quic_handle_t *handle, uint32_t kind, uint32_t session, uint64_t stream, uint64_t code, uint32_t flags, const uint8_t *data, size_t len) {
  bare_quic_event_node_t *node = malloc(sizeof(bare_quic_event_node_t) + len);

  if (node == NULL) return;

  node->next = NULL;
  node->event = (bare_quic_event_t){kind, session, stream, code, flags, {data ? node->data : NULL, len}};

  if (len > 0) memcpy(node->data, data, len);

  if (handle->events_tail) handle->events_tail->next = node;
  else handle->events_head = node;

  handle->events_tail = node;
}

static inline void
bare_quic__emit_session(bare_quic_session_t *session, uint32_t kind) {
  bare_quic__emit(session->endpoint, kind, session->id, 0, 0, 0, NULL, 0);
}

static inline void
bare_quic__emit_stream(bare_quic_session_t *session, uint32_t kind, int64_t stream, uint64_t code) {
  bare_quic__emit(session->endpoint, kind, session->id, (uint64_t) stream, code, 0, NULL, 0);
}

// Stateless packets

static bare_quic_packet_t *
bare_quic__packet_new(const uint8_t *data, size_t len, const struct sockaddr *to) {
  bare_quic_packet_t *packet = malloc(sizeof(bare_quic_packet_t) + len);

  if (packet == NULL) return NULL;

  packet->next = NULL;
  packet->len = len;

  memcpy(packet->data, data, len);

  bare_quic__copy_addr(&packet->to, sizeof(packet->to), to);

  return packet;
}

static void
bare_quic__queue_stateless(bare_quic_handle_t *handle, const uint8_t *data, size_t len, const struct sockaddr *to) {
  if (handle->stateless_len >= BARE_QUIC_MAX_STATELESS) return;

  bare_quic_packet_t *packet = bare_quic__packet_new(data, len, to);

  if (packet == NULL) return;

  if (handle->stateless_tail) handle->stateless_tail->next = packet;
  else handle->stateless_head = packet;

  handle->stateless_tail = packet;
  handle->stateless_len++;
}

// Streams

static int
bare_quic__stream_set_id(bare_quic_session_t *session, bare_quic_stream_t *stream, int64_t id) {
  stream->id = id;

  return bare_quic__map_set(&session->stream_ids, (const uint8_t *) &stream->id, sizeof(stream->id), stream);
}

static bare_quic_stream_t *
bare_quic__stream_new(bare_quic_session_t *session) {
  bare_quic_stream_t *stream = calloc(1, sizeof(bare_quic_stream_t));

  if (stream == NULL) return NULL;

  stream->id = -1;

  CBB_zero(&stream->fields);

  bare_quic__list_push(&session->streams, &stream->link);

  return stream;
}

static bare_quic_stream_t *
bare_quic__stream_find(const bare_quic_session_t *session, uint64_t id) {
  int64_t key = (int64_t) id;

  return bare_quic__map_get(&session->stream_ids, (const uint8_t *) &key, sizeof(key));
}

static void
bare_quic__stream_free_output(bare_quic_stream_t *stream) {
  bare_quic_chunk_t *chunk = stream->head;

  while (chunk) {
    bare_quic_chunk_t *next = chunk->next;
    free(chunk);
    chunk = next;
  }

  stream->head = stream->tail = stream->cursor = NULL;
  stream->cursor_offset = 0;
  stream->base = stream->sent = stream->queued = stream->acked;
}

// Throw away data that will never be read, returning its credit to the
// connection so that the peer is not starved of it.
static void
bare_quic__stream_free_input(bare_quic_session_t *session, bare_quic_stream_t *stream) {
  if (stream->in_len > 0) ngtcp2_conn_extend_max_offset(session->conn, stream->in_len);

  free(stream->in);

  stream->in = NULL;
  stream->in_start = stream->in_len = stream->in_cap = 0;
}

static void
bare_quic__stream_destroy(bare_quic_session_t *session, bare_quic_stream_t *stream) {
  bare_quic__list_remove(&session->streams, &stream->link);
  bare_quic__list_remove(&session->ready, &stream->ready);
  bare_quic__list_remove(&session->waiting, &stream->waiting);

  if (stream->id >= 0) bare_quic__map_delete(&session->stream_ids, (const uint8_t *) &stream->id, sizeof(stream->id), stream);

  bare_quic__stream_free_output(stream);

  free(stream->in);
  free(stream->replay);
  CBB_cleanup(&stream->fields);
  free(stream);
}

// Forget a stream once ngtcp2 is done with it and everything it received has
// been read.
static void
bare_quic__stream_release(bare_quic_session_t *session, bare_quic_stream_t *stream) {
  if (stream->closed && stream->read_done) bare_quic__stream_destroy(session, stream);
}

static inline uint64_t
bare_quic__stream_unsent(const bare_quic_stream_t *stream) {
  return stream->queued - stream->sent;
}

static inline bool
bare_quic__stream_sendable(const bare_quic_stream_t *stream) {
  if (stream->write_done) return false;

  return bare_quic__stream_unsent(stream) > 0 || (stream->end && !stream->fin_sent);
}

// The bytes queued beyond what flow control lets ngtcp2 send right away.
static uint64_t
bare_quic__stream_pending(const bare_quic_session_t *session, const bare_quic_stream_t *stream) {
  uint64_t unsent = bare_quic__stream_unsent(stream);

  uint64_t credit = ngtcp2_conn_get_max_stream_data_left2(session->conn, stream->id);
  uint64_t connection = ngtcp2_conn_get_max_data_left2(session->conn);

  if (connection < credit) credit = connection;

  return unsent > credit ? unsent - credit : 0;
}

static int
bare_quic__stream_append(bare_quic_stream_t *stream, const bare_quic_bytes_t *chunks, size_t len) {
  size_t total = 0;

  for (size_t i = 0; i < len; i++) total += chunks[i].len;

  if (total == 0) return 0;

  bare_quic_chunk_t *chunk = malloc(sizeof(bare_quic_chunk_t) + total);

  if (chunk == NULL) return -1;

  chunk->next = NULL;
  chunk->len = total;

  size_t offset = 0;

  for (size_t i = 0; i < len; i++) {
    if (chunks[i].len == 0) continue;

    memcpy(chunk->data + offset, chunks[i].data, chunks[i].len);
    offset += chunks[i].len;
  }

  if (stream->tail) stream->tail->next = chunk;
  else stream->head = chunk;

  stream->tail = chunk;

  if (stream->cursor == NULL || stream->cursor_offset == stream->cursor->len) {
    stream->cursor = chunk;
    stream->cursor_offset = 0;
  }

  stream->queued += total;

  return 0;
}

// Point `vecs` at the data still to send, and set `total` to its length.
static size_t
bare_quic__stream_vecs(const bare_quic_stream_t *stream, ngtcp2_vec *vecs, size_t max, uint64_t *total) {
  size_t len = 0;

  *total = 0;

  bare_quic_chunk_t *chunk = stream->cursor;
  size_t offset = stream->cursor_offset;

  while (chunk && len < max) {
    if (offset < chunk->len) {
      vecs[len].base = chunk->data + offset;
      vecs[len].len = chunk->len - offset;
      *total += vecs[len].len;
      len++;
    }

    chunk = chunk->next;
    offset = 0;
  }

  return len;
}

static void
bare_quic__stream_advance(bare_quic_stream_t *stream, size_t len) {
  stream->sent += len;

  while (len > 0) {
    bare_quic_chunk_t *chunk = stream->cursor;

    size_t available = chunk->len - stream->cursor_offset;
    size_t taken = len < available ? len : available;

    stream->cursor_offset += taken;
    len -= taken;

    if (stream->cursor_offset == chunk->len && chunk->next) {
      stream->cursor = chunk->next;
      stream->cursor_offset = 0;
    }
  }
}

static void
bare_quic__stream_acknowledge(bare_quic_stream_t *stream, uint64_t offset) {
  if (offset > stream->acked) stream->acked = offset;

  while (stream->head && stream->base + stream->head->len <= stream->acked) {
    bare_quic_chunk_t *chunk = stream->head;

    stream->head = chunk->next;
    stream->base += chunk->len;

    if (stream->head == NULL) stream->tail = NULL;

    // Acknowledged data has been sent, so the cursor is only on this chunk if
    // it is at its end.
    if (stream->cursor == chunk) {
      stream->cursor = chunk->next;
      stream->cursor_offset = 0;
    }

    free(chunk);
  }
}

static int
bare_quic__stream_receive(bare_quic_stream_t *stream, const uint8_t *data, size_t len) {
  if (stream->in_start > 0 && stream->in_start + stream->in_len + len > stream->in_cap) {
    memmove(stream->in, stream->in + stream->in_start, stream->in_len);
    stream->in_start = 0;
  }

  if (stream->in_len + len > stream->in_cap) {
    size_t capacity = stream->in_cap == 0 ? 16384 : stream->in_cap;

    while (capacity < stream->in_len + len) capacity *= 2;

    uint8_t *in = realloc(stream->in, capacity);

    if (in == NULL) return -1;

    stream->in = in;
    stream->in_cap = capacity;
  }

  memcpy(stream->in + stream->in_start + stream->in_len, data, len);
  stream->in_len += len;

  return 0;
}

// Return the flow control credit of `len` bytes that will not be read.
static inline void
bare_quic__consume(ngtcp2_conn *conn, int64_t id, uint64_t len) {
  ngtcp2_conn_extend_max_stream_offset(conn, id, len);
  ngtcp2_conn_extend_max_offset(conn, len);
}

// Buffer data for `stream` to be read, or drop it if nothing will read it.
static int
bare_quic__stream_deliver(bare_quic_session_t *session, bare_quic_stream_t *stream, int64_t id, const uint8_t *data, size_t len, bool fin) {
  if (stream == NULL || stream->read_done) {
    bare_quic__consume(session->conn, id, len);

    return 0;
  }

  if (len > 0 && bare_quic__stream_receive(stream, data, len) < 0) return -1;

  if (fin) stream->fin_received = true;

  if (!stream->signaled) {
    stream->signaled = true;

    bare_quic__emit_stream(session, bare_quic_event_stream_readable, id, 0);
  }

  return 0;
}

// Timers

static void
bare_quic__heap_swap(bare_quic_handle_t *handle, size_t i, size_t j) {
  bare_quic_session_t *a = handle->heap[i];
  bare_quic_session_t *b = handle->heap[j];

  handle->heap[i] = b;
  b->heap_index = i;

  handle->heap[j] = a;
  a->heap_index = j;
}

static void
bare_quic__heap_fix(bare_quic_handle_t *handle, size_t i) {
  bare_quic_session_t **heap = handle->heap;

  while (i > 0 && heap[(i - 1) / 2]->expiry > heap[i]->expiry) {
    bare_quic__heap_swap(handle, i, (i - 1) / 2);

    i = (i - 1) / 2;
  }

  for (;;) {
    size_t least = i;
    size_t left = 2 * i + 1;
    size_t right = left + 1;

    if (left < handle->heap_len && heap[left]->expiry < heap[least]->expiry) least = left;
    if (right < handle->heap_len && heap[right]->expiry < heap[least]->expiry) least = right;

    if (least == i) return;

    bare_quic__heap_swap(handle, i, least);

    i = least;
  }
}

// The heap has room for every session, as reserved when it was created.
static void
bare_quic__heap_set(bare_quic_handle_t *handle, bare_quic_session_t *session, uint64_t expiry) {
  if (session->heap_index == SIZE_MAX) {
    session->heap_index = handle->heap_len;

    handle->heap[handle->heap_len++] = session;
  }

  session->expiry = expiry;

  bare_quic__heap_fix(handle, session->heap_index);
}

static void
bare_quic__heap_remove(bare_quic_handle_t *handle, bare_quic_session_t *session) {
  size_t i = session->heap_index;

  if (i == SIZE_MAX) return;

  size_t last = --handle->heap_len;

  if (i != last) bare_quic__heap_swap(handle, i, last);

  session->heap_index = SIZE_MAX;

  if (i < handle->heap_len) bare_quic__heap_fix(handle, i);
}

// Sessions

static bare_quic_session_t *
bare_quic__session_find(const bare_quic_handle_t *handle, uint32_t id) {
  return bare_quic__map_get(&handle->ids, (const uint8_t *) &id, sizeof(id));
}

static uint64_t
bare_quic__session_expiry(const bare_quic_session_t *session) {
  switch (session->state) {
  case bare_quic_state_open: {
    uint64_t expiry = ngtcp2_conn_get_expiry2(session->conn);

    return session->shutdown_at && session->shutdown_at < expiry ? session->shutdown_at : expiry;
  }
  case bare_quic_state_closed:
    return 0;
  default:
    return session->deadline;
  }
}

// Mark `session` as one that may have something to send. Everything that
// changes the state of a session must do so, as only marked sessions are
// asked for packets.
static void
bare_quic__session_wake(bare_quic_session_t *session) {
  bare_quic_handle_t *handle = session->endpoint;

  if (!bare_quic__list_has(&handle->sendable, &session->sendable)) {
    bare_quic__list_push(&handle->sendable, &session->sendable);
  }
}

// Unmark `session` once it has nothing more to send, and key it by when it
// next needs attention, which only changes as it is used.
static void
bare_quic__session_settle(bare_quic_session_t *session) {
  bare_quic_handle_t *handle = session->endpoint;

  bare_quic__list_remove(&handle->sendable, &session->sendable);

  bare_quic__heap_set(handle, session, bare_quic__session_expiry(session));
}

static void
bare_quic__session_finish(bare_quic_session_t *session, uint32_t flags, const ngtcp2_ccerr *error) {
  if (session->finished) return;

  session->finished = true;

  uint64_t code = 0;
  const uint8_t *reason = NULL;
  size_t reason_len = 0;

  if (error) {
    if (error->type == NGTCP2_CCERR_TYPE_APPLICATION) flags |= bare_quic_close_application;

    if (error->type == NGTCP2_CCERR_TYPE_TRANSPORT || error->type == NGTCP2_CCERR_TYPE_APPLICATION) {
      code = error->error_code;
      reason = error->reason;
      reason_len = error->reasonlen;
    }
  }

  bare_quic__emit(session->endpoint, bare_quic_event_close, session->id, 0, code, flags, reason, reason_len);
}

static void
bare_quic__session_drop(bare_quic_session_t *session, uint32_t flags, const ngtcp2_ccerr *error) {
  bare_quic__session_finish(session, flags, error);

  session->state = bare_quic_state_closed;
}

// Close the session with `error`, which takes effect when the session next
// sends.
// Mark an open session to close, returning whether it was not already.
static bool
bare_quic__session_request_close(bare_quic_session_t *session) {
  if (session->close_requested || session->state != bare_quic_state_open) return false;

  session->close_requested = true;

  return true;
}

static void
bare_quic__session_fail(bare_quic_session_t *session, int rv) {
  if (!bare_quic__session_request_close(session)) return;

  if (rv == NGTCP2_ERR_CRYPTO && ngtcp2_conn_get_tls_alert2(session->conn) != 0) {
    ngtcp2_ccerr_set_tls_alert(&session->error, ngtcp2_conn_get_tls_alert2(session->conn), NULL, 0);
  } else {
    ngtcp2_ccerr_set_liberr(&session->error, rv, NULL, 0);
  }
}

// Close the session with the HTTP/3 error that `rv` of nghttp3 maps to, and
// fail the callback that ran into it.
static int
bare_quic__session_fail_http3(bare_quic_session_t *session, int rv) {
  if (bare_quic__session_request_close(session)) {
    ngtcp2_ccerr_set_application_error(&session->error, nghttp3_err_infer_quic_app_error_code(rv), NULL, 0);
  }

  return NGTCP2_ERR_CALLBACK_FAILURE;
}

// Send the final GOAWAY, after which the session refuses new streams of the
// peer.
static void
bare_quic__session_shutdown_now(bare_quic_session_t *session) {
  session->shutdown_at = 0;

  if (session->h3 == NULL || session->h3_shutdown) return;

  session->h3_shutdown = true;

  int rv = nghttp3_conn_shutdown(session->h3);

  if (rv != 0) bare_quic__session_fail_http3(session, rv);

  bare_quic__session_wake(session);
}

static void
bare_quic__session_destroy(bare_quic_handle_t *handle, bare_quic_session_t *session) {
  bare_quic__list_remove(&handle->sessions, &session->link);
  bare_quic__list_remove(&handle->sendable, &session->sendable);
  bare_quic__heap_remove(handle, session);

  handle->len--;

  if (session->conn) {
    size_t len = ngtcp2_conn_get_scid2(session->conn, NULL);

    ngtcp2_cid *scids = calloc(len == 0 ? 1 : len, sizeof(ngtcp2_cid));

    if (scids) {
      ngtcp2_conn_get_scid2(session->conn, scids);

      for (size_t i = 0; i < len; i++) {
        bare_quic__map_delete(&handle->cids, scids[i].data, scids[i].datalen, session);
      }

      free(scids);
    }
  }

  bare_quic__map_delete(&handle->cids, session->initial_dcid.data, session->initial_dcid.datalen, session);
  bare_quic__map_delete(&handle->ids, (const uint8_t *) &session->id, sizeof(session->id), session);

  while (session->streams.head) {
    bare_quic__stream_destroy(session, bare_quic__entry(session->streams.head, bare_quic_stream_t, link));
  }

  free(session->stream_ids.entries);

  bare_quic_datagram_t *datagram = session->datagrams_head;

  while (datagram) {
    bare_quic_datagram_t *next = datagram->next;
    free(datagram);
    datagram = next;
  }

  if (session->h3) nghttp3_conn_del(session->h3);
  if (session->conn) ngtcp2_conn_del(session->conn);

  SSL_free(session->tls);

  free(session->close_packet);
  free(session->reason);
  free(session);
}

static ngtcp2_conn *
bare_quic__get_conn(ngtcp2_crypto_conn_ref *ref) {
  bare_quic_session_t *session = ref->user_data;

  return session->conn;
}

static bare_quic_session_t *
bare_quic__session_new(bare_quic_handle_t *handle, const bare_quic_config_t *config, SSL *tls, const struct sockaddr *peer) {
  bare_quic_session_t *session = calloc(1, sizeof(bare_quic_session_t));

  if (session == NULL) return NULL;

  if (handle->len == handle->heap_cap) {
    size_t capacity = handle->heap_cap == 0 ? 16 : handle->heap_cap * 2;

    bare_quic_session_t **heap = realloc(handle->heap, capacity * sizeof(*heap));

    if (heap == NULL) {
      free(session);

      return NULL;
    }

    handle->heap = heap;
    handle->heap_cap = capacity;
  }

  uint32_t id = handle->next_id;

  if (bare_quic__map_set(&handle->ids, (const uint8_t *) &id, sizeof(id), session) < 0) {
    free(session);

    return NULL;
  }

  handle->next_id = id == UINT32_MAX ? 1 : id + 1;

  session->endpoint = handle;
  session->id = id;
  session->tls = tls;
  session->config = *config;
  session->state = bare_quic_state_open;
  session->heap_index = SIZE_MAX;

  memcpy(session->stream_ids.key, handle->ids.key, sizeof(session->stream_ids.key));

  session->ref.get_conn = bare_quic__get_conn;
  session->ref.user_data = session;

  bare_quic__copy_addr(&session->peer, sizeof(session->peer), peer);

  ngtcp2_ccerr_default(&session->error);

  bare_quic__list_push(&handle->sessions, &session->link);

  handle->len++;

  return session;
}

// HTTP/3

static inline bool
bare_quic__is_http3(const uint8_t *alpn, size_t len) {
  return len == 2 && memcmp(alpn, "h3", 2) == 0;
}

static inline bool
bare_quic__get_field(CBS *cbs, CBS *out) {
  uint32_t len;

  return CBS_get_u32(cbs, &len) && CBS_get_bytes(cbs, out, len);
}

// Decode `data`, in the format of `bare_quic_stream_send_headers()`, into
// header fields that point into it.
static nghttp3_nv *
bare_quic__fields_decode(const uint8_t *data, size_t len, size_t *count) {
  // A field takes at least the 8 bytes of its two lengths.
  nghttp3_nv *nva = malloc((len / 8 + 1) * sizeof(nghttp3_nv));

  if (nva == NULL) return NULL;

  CBS cbs, name, value;
  CBS_init(&cbs, data, len);

  size_t n = 0;

  while (CBS_len(&cbs) > 0) {
    if (!bare_quic__get_field(&cbs, &name) || !bare_quic__get_field(&cbs, &value)) {
      free(nva);

      return NULL;
    }

    nva[n++] = (nghttp3_nv){
      .name = CBS_data(&name),
      .value = CBS_data(&value),
      .namelen = CBS_len(&name),
      .valuelen = CBS_len(&value),
      .flags = NGHTTP3_NV_FLAG_NONE,
    };
  }

  *count = n;

  return nva;
}

static int
bare_quic__on_http3_acked_stream_data(nghttp3_conn *conn, int64_t id, uint64_t len, void *user_data, void *stream_user_data) {
  bare_quic_stream_t *stream = bare_quic__stream_find(user_data, (uint64_t) id);

  if (stream) bare_quic__stream_acknowledge(stream, stream->acked + len);

  return 0;
}

static int
bare_quic__on_http3_recv_data(nghttp3_conn *conn, int64_t id, const uint8_t *data, size_t len, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;
  bare_quic_stream_t *stream = bare_quic__stream_find(session, (uint64_t) id);

  return bare_quic__stream_deliver(session, stream, id, data, len, false) == 0 ? 0 : NGHTTP3_ERR_CALLBACK_FAILURE;
}

// Return the credit of framing that nghttp3 only consumed once a blocked
// header block could be decoded.
static int
bare_quic__on_http3_deferred_consume(nghttp3_conn *conn, int64_t id, size_t consumed, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;

  bare_quic__consume(session->conn, id, consumed);

  return 0;
}

static int
bare_quic__on_http3_begin_headers(nghttp3_conn *conn, int64_t id, void *user_data, void *stream_user_data) {
  bare_quic_stream_t *stream = bare_quic__stream_find(user_data, (uint64_t) id);

  if (stream == NULL) return 0;

  stream->fields_count = 0;

  CBB_cleanup(&stream->fields);

  return CBB_init(&stream->fields, 256) ? 0 : NGHTTP3_ERR_CALLBACK_FAILURE;
}

// Fields beyond the limits of the session are dropped, as in Node.js.
static int
bare_quic__on_http3_recv_header(nghttp3_conn *conn, int64_t id, int32_t token, nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;
  bare_quic_stream_t *stream = bare_quic__stream_find(session, (uint64_t) id);

  if (stream == NULL) return 0;

  nghttp3_vec n = nghttp3_rcbuf_get_buf(name);
  nghttp3_vec v = nghttp3_rcbuf_get_buf(value);

  const bare_quic_config_t *config = &session->config;

  if (config->max_header_pairs && stream->fields_count >= config->max_header_pairs) return 0;

  size_t size = CBB_len(&stream->fields) - 8 * stream->fields_count;

  if (config->max_header_length && size + n.len + v.len > config->max_header_length) return 0;

  bool ok = CBB_add_u32(&stream->fields, (uint32_t) n.len) &&
            CBB_add_bytes(&stream->fields, n.base, n.len) &&
            CBB_add_u32(&stream->fields, (uint32_t) v.len) &&
            CBB_add_bytes(&stream->fields, v.base, v.len);

  if (!ok) return NGHTTP3_ERR_CALLBACK_FAILURE;

  stream->fields_count++;

  return 0;
}

// Emit the header block received on `id`, flagged with its kind.
static void
bare_quic__emit_fields(bare_quic_session_t *session, int64_t id, int kind) {
  bare_quic_stream_t *stream = bare_quic__stream_find(session, (uint64_t) id);

  if (stream == NULL) return;

  bare_quic__emit(session->endpoint, bare_quic_event_stream_headers, session->id, (uint64_t) id, 0, (uint32_t) kind, CBB_data(&stream->fields), CBB_len(&stream->fields));
}

static int
bare_quic__on_http3_end_headers(nghttp3_conn *conn, int64_t id, int fin, void *user_data, void *stream_user_data) {
  bare_quic__emit_fields(user_data, id, bare_quic_headers_initial);

  return 0;
}

static int
bare_quic__on_http3_end_trailers(nghttp3_conn *conn, int64_t id, int fin, void *user_data, void *stream_user_data) {
  bare_quic__emit_fields(user_data, id, bare_quic_headers_trailing);

  return 0;
}

static int
bare_quic__on_http3_end_stream(nghttp3_conn *conn, int64_t id, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;

  return bare_quic__stream_deliver(session, bare_quic__stream_find(session, (uint64_t) id), id, NULL, 0, true);
}

static int
bare_quic__on_http3_stop_sending(nghttp3_conn *conn, int64_t id, uint64_t code, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;

  ngtcp2_conn_shutdown_stream_read(session->conn, 0, id, code);

  return 0;
}

static int
bare_quic__on_http3_reset_stream(nghttp3_conn *conn, int64_t id, uint64_t code, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;

  ngtcp2_conn_shutdown_stream_write(session->conn, 0, id, code);

  return 0;
}

static int
bare_quic__on_http3_shutdown(nghttp3_conn *conn, int64_t id, void *user_data) {
  bare_quic_session_t *session = user_data;

  bare_quic__emit_stream(session, bare_quic_event_goaway, id, 0);

  return 0;
}

// Hand nghttp3 the body of a stream as it is written. The data stays queued
// until nghttp3 reports it acknowledged.
static nghttp3_ssize
bare_quic__on_http3_read_data(nghttp3_conn *conn, int64_t id, nghttp3_vec *vecs, size_t len, uint32_t *flags, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;
  bare_quic_stream_t *stream = bare_quic__stream_find(session, (uint64_t) id);

  if (stream == NULL) {
    *flags |= NGHTTP3_DATA_FLAG_EOF;

    return 0;
  }

  uint64_t covered;
  size_t vecs_len = bare_quic__stream_vecs(stream, (ngtcp2_vec *) vecs, len, &covered);

  bare_quic__stream_advance(stream, covered);

  if (stream->end && bare_quic__stream_unsent(stream) == 0) {
    *flags |= NGHTTP3_DATA_FLAG_EOF;

    stream->fin_sent = true;

    if (stream->want_trailers) {
      *flags |= NGHTTP3_DATA_FLAG_NO_END_STREAM;

      bare_quic__emit_stream(session, bare_quic_event_stream_want_trailers, id, 0);
    }
  } else if (vecs_len == 0) {
    return NGHTTP3_ERR_WOULDBLOCK;
  }

  return (nghttp3_ssize) vecs_len;
}

static int
bare_quic__on_http3_recv_settings(nghttp3_conn *conn, const nghttp3_proto_settings *settings, void *user_data) {
  bare_quic_session_t *session = user_data;

  uint64_t values[5] = {
    settings->max_field_section_size,
    settings->qpack_max_dtable_capacity,
    settings->qpack_blocked_streams,
    settings->enable_connect_protocol,
    settings->h3_datagram,
  };

  bare_quic__emit(session->endpoint, bare_quic_event_settings, session->id, 0, 0, 0, (const uint8_t *) values, sizeof(values));

  return 0;
}

static int
bare_quic__stream_keep(bare_quic_stream_t *stream, const uint8_t *fields, size_t len, bool terminal) {
  uint8_t *replay = malloc(len == 0 ? 1 : len);

  if (replay == NULL) return -1;

  memcpy(replay, fields, len);

  free(stream->replay);

  stream->replay = replay;
  stream->replay_len = len;
  stream->replay_terminal = terminal;

  return 0;
}

// Submit the initial headers of `stream`, with its body unless `terminal`.
static int
bare_quic__stream_submit(bare_quic_session_t *session, bare_quic_stream_t *stream, const uint8_t *fields, size_t len, bool terminal) {
  size_t count;
  nghttp3_nv *nva = bare_quic__fields_decode(fields, len, &count);

  if (nva == NULL) return -1;

  static const nghttp3_data_reader reader = {bare_quic__on_http3_read_data};

  const nghttp3_data_reader *body = terminal ? NULL : &reader;

  int rv;

  if (ngtcp2_conn_is_server2(session->conn)) {
    rv = nghttp3_conn_submit_response(session->h3, stream->id, nva, count, body);
  } else {
    rv = nghttp3_conn_submit_request(session->h3, stream->id, nva, count, body, NULL);
  }

  free(nva);

  if (rv != 0) return -1;

  if (terminal) stream->end = stream->fin_sent = true;
  else stream->body = true;

  return 0;
}

// Start speaking HTTP/3 once the session can open the control and QPACK
// streams that it needs.
static int
bare_quic__session_start_http3(bare_quic_session_t *session) {
  int err;

  if (session->h3) return 0;

  bool server = ngtcp2_conn_is_server2(session->conn);

  if (ngtcp2_conn_get_streams_uni_left2(session->conn) < 3) return -1;

  static const nghttp3_callbacks callbacks = {
    .acked_stream_data = bare_quic__on_http3_acked_stream_data,
    .recv_data = bare_quic__on_http3_recv_data,
    .deferred_consume = bare_quic__on_http3_deferred_consume,
    .begin_headers = bare_quic__on_http3_begin_headers,
    .recv_header = bare_quic__on_http3_recv_header,
    .end_headers = bare_quic__on_http3_end_headers,
    .begin_trailers = bare_quic__on_http3_begin_headers,
    .recv_trailer = bare_quic__on_http3_recv_header,
    .end_trailers = bare_quic__on_http3_end_trailers,
    .stop_sending = bare_quic__on_http3_stop_sending,
    .end_stream = bare_quic__on_http3_end_stream,
    .reset_stream = bare_quic__on_http3_reset_stream,
    .shutdown = bare_quic__on_http3_shutdown,
    .recv_settings2 = bare_quic__on_http3_recv_settings,
    .rand = bare_quic__must_random,
  };

  const bare_quic_config_t *config = &session->config;

  nghttp3_settings settings;
  nghttp3_settings_default(&settings);

  if (config->max_field_section_size) settings.max_field_section_size = config->max_field_section_size;

  settings.qpack_max_dtable_capacity = config->qpack_max_dtable_capacity;
  settings.qpack_encoder_max_dtable_capacity = config->qpack_encoder_max_dtable_capacity;
  settings.qpack_blocked_streams = config->qpack_blocked_streams;
  settings.enable_connect_protocol = config->enable_connect_protocol != 0;

  nghttp3_conn *h3;

  if (server) err = nghttp3_conn_server_new(&h3, &callbacks, &settings, NULL, session);
  else err = nghttp3_conn_client_new(&h3, &callbacks, &settings, NULL, session);

  if (err != 0) return -1;

  int64_t control, encoder, decoder;

  bool ok = ngtcp2_conn_open_uni_stream(session->conn, &control, NULL) == 0 &&
            ngtcp2_conn_open_uni_stream(session->conn, &encoder, NULL) == 0 &&
            ngtcp2_conn_open_uni_stream(session->conn, &decoder, NULL) == 0 &&
            nghttp3_conn_bind_control_stream(h3, control) == 0 &&
            nghttp3_conn_bind_qpack_streams(h3, encoder, decoder) == 0;

  if (!ok) {
    nghttp3_conn_del(h3);

    return -1;
  }

  if (server) nghttp3_conn_set_max_client_streams_bidi(h3, config->initial_max_streams_bidi);

  session->h3 = h3;

  return 0;
}

// Callbacks

static void
bare_quic__on_rand(uint8_t *dest, size_t len, const ngtcp2_rand_ctx *ctx) {
  bare_quic__must_random(dest, len);
}

static int
bare_quic__on_new_connection_id(ngtcp2_conn *conn, ngtcp2_cid *cid, ngtcp2_stateless_reset_token *token, size_t len, void *user_data) {
  bare_quic_session_t *session = user_data;
  bare_quic_handle_t *handle = session->endpoint;

  if (!bare_quic__random_cid(cid, len)) return NGTCP2_ERR_CALLBACK_FAILURE;

  if (ngtcp2_crypto_generate_stateless_reset_token(token->data, handle->secret, BARE_QUIC_SECRET_LEN, cid) != 0) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }

  if (bare_quic__map_set(&handle->cids, cid->data, cid->datalen, session) < 0) return NGTCP2_ERR_CALLBACK_FAILURE;

  return 0;
}

static int
bare_quic__on_remove_connection_id(ngtcp2_conn *conn, const ngtcp2_cid *cid, void *user_data) {
  bare_quic_session_t *session = user_data;

  bare_quic__map_delete(&session->endpoint->cids, cid->data, cid->datalen, session);

  return 0;
}

static int
bare_quic__on_handshake_completed(ngtcp2_conn *conn, void *user_data) {
  bare_quic__emit_session(user_data, bare_quic_event_handshake);

  return 0;
}

static int
bare_quic__on_stream_open(ngtcp2_conn *conn, int64_t id, void *user_data) {
  bare_quic_session_t *session = user_data;

  // The unidirectional streams of HTTP/3 belong to nghttp3.
  if (session->h3 && !ngtcp2_is_bidi_stream(id)) return 0;

  bare_quic_stream_t *stream = bare_quic__stream_new(session);

  if (stream == NULL) return NGTCP2_ERR_CALLBACK_FAILURE;

  if (bare_quic__stream_set_id(session, stream, id) < 0) {
    bare_quic__stream_destroy(session, stream);

    return NGTCP2_ERR_CALLBACK_FAILURE;
  }

  if (!ngtcp2_is_bidi_stream(id)) stream->write_done = true;

  return ngtcp2_conn_set_stream_user_data(conn, id, stream) == 0 ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
}

static int
bare_quic__on_recv_stream_data(ngtcp2_conn *conn, uint32_t flags, int64_t id, uint64_t offset, const uint8_t *data, size_t len, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;
  bare_quic_stream_t *stream = stream_user_data;

  if (session->h3) {
    nghttp3_ssize consumed = nghttp3_conn_read_stream2(session->h3, id, data, len, flags & NGTCP2_STREAM_DATA_FLAG_FIN, ngtcp2_conn_get_timestamp(conn));

    if (consumed < 0) return bare_quic__session_fail_http3(session, (int) consumed);

    bare_quic__consume(conn, id, (uint64_t) consumed);

    return 0;
  }

  bool fin = flags & NGTCP2_STREAM_DATA_FLAG_FIN;

  return bare_quic__stream_deliver(session, stream, id, data, len, fin) == 0 ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
}

static int
bare_quic__on_acked_stream_data(ngtcp2_conn *conn, int64_t id, uint64_t offset, uint64_t len, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;
  bare_quic_stream_t *stream = stream_user_data;

  if (session->h3) {
    int rv = nghttp3_conn_add_ack_offset(session->h3, id, len);

    return rv == 0 ? 0 : bare_quic__session_fail_http3(session, rv);
  }

  if (stream) bare_quic__stream_acknowledge(stream, offset + len);

  return 0;
}

static int
bare_quic__on_stream_close(ngtcp2_conn *conn, uint32_t flags, int64_t id, uint64_t rx_code, uint64_t tx_code, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;
  bare_quic_stream_t *stream = stream_user_data;

  // A closed peer stream makes room for another one, which ngtcp2 leaves to
  // the application to announce.
  if (!ngtcp2_conn_is_local_stream2(conn, id)) {
    if (ngtcp2_is_bidi_stream(id)) ngtcp2_conn_extend_max_streams_bidi(conn, 1);
    else ngtcp2_conn_extend_max_streams_uni(conn, 1);
  }

  if (session->h3) {
    uint32_t h3_flags = 0;

    if (flags & NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET) h3_flags |= NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET;
    if (flags & NGTCP2_STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET) h3_flags |= NGHTTP3_STREAM_CLOSE_FLAG_TX_APP_ERROR_CODE_SET;

    int rv = nghttp3_conn_close_stream2(session->h3, h3_flags, id, rx_code, tx_code);

    if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND) return bare_quic__session_fail_http3(session, rv);
  }

  if (stream == NULL) return 0;

  stream->closed = true;
  stream->write_done = true;

  bare_quic__stream_free_output(stream);
  bare_quic__stream_release(session, stream);

  return 0;
}

static int
bare_quic__on_stream_reset(ngtcp2_conn *conn, int64_t id, uint64_t final_size, uint64_t code, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;
  bare_quic_stream_t *stream = stream_user_data;

  if (session->h3) nghttp3_conn_shutdown_stream_read(session->h3, id);

  if (stream == NULL || stream->read_done) return 0;

  stream->read_done = true;

  bare_quic__stream_free_input(session, stream);

  bare_quic__emit_stream(session, bare_quic_event_stream_reset, id, code);

  return 0;
}

static int
bare_quic__on_recv_stop_sending(ngtcp2_conn *conn, int64_t id, uint64_t code, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;
  bare_quic_stream_t *stream = stream_user_data;

  if (session->h3) nghttp3_conn_shutdown_stream_read(session->h3, id);

  if (stream == NULL || stream->write_done) return 0;

  stream->write_done = true;

  bare_quic__list_remove(&session->waiting, &stream->waiting);

  // Once the end of the stream is sent, everything was written and there is
  // nothing to stop.
  if (stream->fin_sent) return 0;

  bare_quic__emit_stream(session, bare_quic_event_stream_stop_sending, id, code);

  return 0;
}

// Send everything queued on `stream` again, from the start, as none of it
// reached the peer. The data stays queued as nothing of it was acknowledged.
static void
bare_quic__stream_rewind(bare_quic_session_t *session, bare_quic_stream_t *stream) {
  bare_quic__list_remove(&session->ready, &stream->ready);
  bare_quic__list_remove(&session->waiting, &stream->waiting);

  stream->rejected = true;
  stream->cursor = stream->head;
  stream->cursor_offset = 0;
  stream->sent = stream->base;
  stream->fin_sent = false;
  stream->body = false;
}

// ngtcp2 forgets the streams opened as early data when it is rejected, and HTTP/3
// starts over once the handshake completes. The streams of this side are sent
// again then, under new IDs, while those of the peer are reset.
static int
bare_quic__on_early_data_rejected(ngtcp2_conn *conn, void *user_data) {
  bare_quic_session_t *session = user_data;

  if (session->h3) {
    nghttp3_conn_del(session->h3);

    session->h3 = NULL;
  }

  bool server = ngtcp2_conn_is_server2(conn);

  bare_quic_link_t *next;

  for (bare_quic_link_t *link = session->streams.head; link; link = next) {
    next = link->next;

    bare_quic_stream_t *stream = bare_quic__entry(link, bare_quic_stream_t, link);

    bool local = (stream->id & 0x1) == (server ? 1 : 0);

    // A request whose headers were not kept cannot be sent again.
    bool replayable = local && stream->acked == 0 && (!session->http3 || stream->replay || !stream->body);

    if (replayable) {
      bare_quic__stream_rewind(session, stream);
    } else {
      bare_quic__emit_stream(session, bare_quic_event_stream_reset, stream->id, 0);

      bare_quic__stream_destroy(session, stream);
    }
  }

  return 0;
}

// Open the streams that were rejected as early data again, as far as the
// peer allows streams to be opened.
static int
bare_quic__session_reopen(bare_quic_session_t *session) {
  if (session->http3 && session->h3 == NULL) return 0;

  for (bare_quic_link_t *link = session->streams.head; link; link = link->next) {
    bare_quic_stream_t *stream = bare_quic__entry(link, bare_quic_stream_t, link);

    if (!stream->rejected) continue;

    bool bidi = (stream->id & 0x2) == 0;

    int64_t id;

    int rv = bidi ? ngtcp2_conn_open_bidi_stream(session->conn, &id, stream) : ngtcp2_conn_open_uni_stream(session->conn, &id, stream);

    if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
      if (bidi) session->blocked_bidi = true;
      else session->blocked_uni = true;

      continue;
    }

    if (rv != 0) return -1;

    int64_t previous = stream->id;

    bare_quic__map_delete(&session->stream_ids, (const uint8_t *) &stream->id, sizeof(stream->id), stream);

    if (bare_quic__stream_set_id(session, stream, id) < 0) return -1;

    stream->rejected = false;

    bare_quic__emit_stream(session, bare_quic_event_stream_reopened, previous, (uint64_t) id);

    if (session->h3) {
      if (stream->replay && bare_quic__stream_submit(session, stream, stream->replay, stream->replay_len, stream->replay_terminal) < 0) return -1;
    } else if (bare_quic__stream_sendable(stream)) {
      bare_quic__list_push(&session->ready, &stream->ready);
    }

    if (bare_quic__stream_pending(session, stream) > 0) bare_quic__list_push(&session->waiting, &stream->waiting);
  }

  bare_quic__session_wake(session);

  return 0;
}

static void
bare_quic__session_unblock(bare_quic_session_t *session, bool *blocked) {
  if (!*blocked) return;

  *blocked = false;

  bare_quic__emit_session(session, bare_quic_event_streams_available);
}

static int
bare_quic__on_extend_streams_bidi(ngtcp2_conn *conn, uint64_t max, void *user_data) {
  bare_quic_session_t *session = user_data;

  if (bare_quic__session_reopen(session) < 0) return NGTCP2_ERR_CALLBACK_FAILURE;

  bare_quic__session_unblock(session, &session->blocked_bidi);

  return 0;
}

static int
bare_quic__on_extend_streams_uni(ngtcp2_conn *conn, uint64_t max, void *user_data) {
  bare_quic_session_t *session = user_data;

  if (bare_quic__session_reopen(session) < 0) return NGTCP2_ERR_CALLBACK_FAILURE;

  bare_quic__session_unblock(session, &session->blocked_uni);

  return 0;
}

static int
bare_quic__on_recv_datagram(ngtcp2_conn *conn, uint32_t flags, const uint8_t *data, size_t len, void *user_data) {
  bare_quic_session_t *session = user_data;

  session->datagrams_received++;

  uint32_t early = (flags & NGTCP2_DATAGRAM_FLAG_0RTT) ? bare_quic_datagram_early : 0;

  // An empty datagram still has data, unlike events that carry none.
  bare_quic__emit(session->endpoint, bare_quic_event_datagram, session->id, 0, 0, early, data ? data : (const uint8_t *) "", len);

  return 0;
}

static int
bare_quic__on_extend_stream_data(ngtcp2_conn *conn, int64_t id, uint64_t max, void *user_data, void *stream_user_data) {
  bare_quic_session_t *session = user_data;

  if (session->h3) nghttp3_conn_unblock_stream(session->h3, id);

  return 0;
}

// The application protocol is known once the keys for it are installed: on
// sending for servers and on receiving for clients.
static int
bare_quic__on_application_key(ngtcp2_conn *conn, ngtcp2_encryption_level level, void *user_data) {
  bare_quic_session_t *session = user_data;

  if (level != NGTCP2_ENCRYPTION_LEVEL_1RTT) return 0;

  const uint8_t *alpn;
  unsigned len;
  SSL_get0_alpn_selected(session->tls, &alpn, &len);

  if (!bare_quic__is_http3(alpn, len)) return 0;

  if (bare_quic__session_start_http3(session) < 0) return NGTCP2_ERR_CALLBACK_FAILURE;

  bare_quic__session_unblock(session, &session->blocked_bidi);

  return 0;
}

static int
bare_quic__on_rx_key(ngtcp2_conn *conn, ngtcp2_encryption_level level, void *user_data) {
  if (ngtcp2_conn_is_server2(conn)) return 0;

  int rv = bare_quic__on_application_key(conn, level, user_data);

  if (rv != 0) return rv;

  if (level == NGTCP2_ENCRYPTION_LEVEL_1RTT && bare_quic__session_reopen(user_data) < 0) return NGTCP2_ERR_CALLBACK_FAILURE;

  return 0;
}

static int
bare_quic__on_tx_key(ngtcp2_conn *conn, ngtcp2_encryption_level level, void *user_data) {
  return ngtcp2_conn_is_server2(conn) ? bare_quic__on_application_key(conn, level, user_data) : 0;
}

static int
bare_quic__on_lost_datagram(ngtcp2_conn *conn, uint64_t id, void *user_data) {
  bare_quic_session_t *session = user_data;

  session->datagrams_lost++;

  return 0;
}

static void
bare_quic__init_callbacks(ngtcp2_callbacks *callbacks, bool server) {
  memset(callbacks, 0, sizeof(*callbacks));

  if (server) {
    callbacks->recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
  } else {
    callbacks->client_initial = ngtcp2_crypto_client_initial_cb;
    callbacks->recv_retry = ngtcp2_crypto_recv_retry_cb;
  }

  callbacks->recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
  callbacks->encrypt = ngtcp2_crypto_encrypt_cb;
  callbacks->decrypt = ngtcp2_crypto_decrypt_cb;
  callbacks->hp_mask = ngtcp2_crypto_hp_mask_cb;
  callbacks->update_key = ngtcp2_crypto_update_key_cb;
  callbacks->delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  callbacks->delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  callbacks->get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
  callbacks->version_negotiation = ngtcp2_crypto_version_negotiation_cb;

  callbacks->rand = bare_quic__on_rand;
  callbacks->get_new_connection_id2 = bare_quic__on_new_connection_id;
  callbacks->remove_connection_id = bare_quic__on_remove_connection_id;
  callbacks->handshake_completed = bare_quic__on_handshake_completed;
  callbacks->stream_open = bare_quic__on_stream_open;
  callbacks->recv_stream_data = bare_quic__on_recv_stream_data;
  callbacks->acked_stream_data_offset = bare_quic__on_acked_stream_data;
  callbacks->stream_close2 = bare_quic__on_stream_close;
  callbacks->stream_reset = bare_quic__on_stream_reset;
  callbacks->recv_stop_sending = bare_quic__on_recv_stop_sending;
  callbacks->extend_max_local_streams_bidi = bare_quic__on_extend_streams_bidi;
  callbacks->extend_max_local_streams_uni = bare_quic__on_extend_streams_uni;
  callbacks->recv_datagram = bare_quic__on_recv_datagram;
  callbacks->lost_datagram = bare_quic__on_lost_datagram;
  callbacks->extend_max_stream_data = bare_quic__on_extend_stream_data;
  callbacks->recv_rx_key = bare_quic__on_rx_key;
  callbacks->recv_tx_key = bare_quic__on_tx_key;

  if (!server) callbacks->tls_early_data_rejected = bare_quic__on_early_data_rejected;
}

static void
bare_quic__init_settings(const bare_quic_config_t *config, uint64_t now, ngtcp2_settings *settings, ngtcp2_transport_params *params) {
  ngtcp2_settings_default(settings);

  settings->initial_ts = now;

  switch (config->cc) {
  case 0:
    settings->cc_algo = NGTCP2_CC_ALGO_RENO;
    break;
  case 2:
    settings->cc_algo = NGTCP2_CC_ALGO_BBR;
    break;
  default:
    settings->cc_algo = NGTCP2_CC_ALGO_CUBIC;
  }

  // Path MTU discovery is off, see TODO.md, so packets have the configured
  // size from the start, within the limit that the peer sets.
  settings->no_pmtud = 1;
  settings->no_tx_udp_payload_size_shaping = 1;
  settings->max_tx_udp_payload_size = config->max_payload_size;

  settings->max_window = config->max_window ? config->max_window : BARE_QUIC_DEFAULT_MAX_WINDOW;
  settings->max_stream_window = config->max_stream_window ? config->max_stream_window : BARE_QUIC_DEFAULT_MAX_STREAM_WINDOW;

  if (config->initial_rtt) settings->initial_rtt = config->initial_rtt * NGTCP2_MILLISECONDS;

  ngtcp2_transport_params_default(params);

  params->max_idle_timeout = config->max_idle_timeout * NGTCP2_MILLISECONDS;
  params->max_udp_payload_size = config->max_payload_size;
  params->initial_max_data = config->initial_max_data;
  params->initial_max_stream_data_bidi_local = config->initial_max_stream_data_bidi_local;
  params->initial_max_stream_data_bidi_remote = config->initial_max_stream_data_bidi_remote;
  params->initial_max_stream_data_uni = config->initial_max_stream_data_uni;
  params->initial_max_streams_bidi = config->initial_max_streams_bidi;
  params->initial_max_streams_uni = config->initial_max_streams_uni;
  params->ack_delay_exponent = config->ack_delay_exponent;
  params->max_ack_delay = config->max_ack_delay * NGTCP2_MILLISECONDS;
  params->active_connection_id_limit = config->active_connection_id_limit;
  params->max_datagram_frame_size = config->max_datagram_frame_size;
}

static ngtcp2_path
bare_quic__path(bare_quic_handle_t *handle, const struct sockaddr *peer) {
  return (ngtcp2_path){
    .local = {(ngtcp2_sockaddr *) &handle->local, bare_quic__addrlen(&handle->local.sa)},
    .remote = {(ngtcp2_sockaddr *) peer, bare_quic__addrlen(peer)},
  };
}

// TLS

int
bare_quic_configure_tls(SSL_CTX *tls, bool server) {
  return server ? ngtcp2_crypto_boringssl_configure_server_context(tls) : ngtcp2_crypto_boringssl_configure_client_context(tls);
}

static bare_quic_session_t *
bare_quic__session_from_tls(const SSL *tls) {
  ngtcp2_crypto_conn_ref *ref = SSL_get_app_data(tls);

  return ref ? ref->user_data : NULL;
}

// A ticket is the TLS session followed by the transport parameters of the peer
// that early data is bound by, each prefixed by its length as a big-endian
// 64-bit integer.
int
bare_quic_on_new_session(SSL *tls, SSL_SESSION *tls_session) {
  bare_quic_session_t *session = bare_quic__session_from_tls(tls);

  if (session == NULL) return 0;

  uint8_t params[512];
  ngtcp2_ssize params_len = ngtcp2_conn_encode_0rtt_transport_params2(session->conn, params, sizeof(params));

  if (params_len < 0) return 0;

  uint8_t *bytes;
  size_t bytes_len;

  if (SSL_SESSION_to_bytes(tls_session, &bytes, &bytes_len) != 1) return 0;

  CBB cbb;
  uint8_t *ticket;
  size_t len;

  bool ok = CBB_init(&cbb, 16 + bytes_len + (size_t) params_len) &&
            CBB_add_u64(&cbb, bytes_len) &&
            CBB_add_bytes(&cbb, bytes, bytes_len) &&
            CBB_add_u64(&cbb, (uint64_t) params_len) &&
            CBB_add_bytes(&cbb, params, (size_t) params_len) &&
            CBB_finish(&cbb, &ticket, &len);

  OPENSSL_free(bytes);

  if (!ok) {
    CBB_cleanup(&cbb);

    return 0;
  }

  bare_quic__emit(session->endpoint, bare_quic_event_session_ticket, session->id, 0, 0, 0, ticket, len);

  OPENSSL_free(ticket);

  return 0;
}

void
bare_quic_on_keylog(const SSL *tls, const char *line) {
  bare_quic_session_t *session = bare_quic__session_from_tls(tls);

  if (session == NULL) return;

  size_t len = strlen(line);

  char *data = malloc(len + 1);

  if (data == NULL) return;

  memcpy(data, line, len);
  data[len] = '\n';

  bare_quic__emit(session->endpoint, bare_quic_event_keylog, session->id, 0, 0, 0, (const uint8_t *) data, len + 1);

  free(data);
}

// A ticket that no longer applies only costs the resumption.
static void
bare_quic__resume(bare_quic_session_t *session, const uint8_t *ticket, size_t len) {
  CBS cbs, bytes, params;
  uint64_t bytes_len, params_len;

  CBS_init(&cbs, ticket, len);

  bool ok = CBS_get_u64(&cbs, &bytes_len) &&
            CBS_get_bytes(&cbs, &bytes, bytes_len) &&
            CBS_get_u64(&cbs, &params_len) &&
            CBS_get_bytes(&cbs, &params, params_len);

  if (!ok) return;

  SSL_SESSION *tls_session = SSL_SESSION_from_bytes(CBS_data(&bytes), CBS_len(&bytes), SSL_get_SSL_CTX(session->tls));

  if (tls_session == NULL) return;

  if (ngtcp2_conn_decode_and_set_0rtt_transport_params(session->conn, CBS_data(&params), CBS_len(&params)) == 0) {
    SSL_set_session(session->tls, tls_session);

    // Requests can go out as early data. BoringSSL only offers it for the
    // protocol of the ticket, which is HTTP/3 as that is all that is offered.
    if (session->http3 && SSL_SESSION_early_data_capable(tls_session)) bare_quic__session_start_http3(session);
  }

  SSL_SESSION_free(tls_session);
}

// Endpoint

bare_quic_handle_t *
bare_quic_endpoint_create(const struct sockaddr *local) {
  bare_quic_handle_t *handle = calloc(1, sizeof(bare_quic_handle_t));

  if (handle == NULL) return NULL;

  bare_quic__copy_addr(&handle->local, sizeof(handle->local), local);

  handle->next_id = 1;

  bool ok = bare_quic__random(handle->secret, sizeof(handle->secret)) &&
            bare_quic__random((uint8_t *) handle->cids.key, sizeof(handle->cids.key)) &&
            bare_quic__random((uint8_t *) handle->ids.key, sizeof(handle->ids.key));

  if (!ok) {
    free(handle);

    return NULL;
  }

  return handle;
}

void
bare_quic_endpoint_destroy(bare_quic_handle_t *handle) {
  while (handle->sessions.head) {
    bare_quic__session_destroy(handle, bare_quic__entry(handle->sessions.head, bare_quic_session_t, link));
  }

  bare_quic_packet_t *packet = handle->stateless_head;

  while (packet) {
    bare_quic_packet_t *next = packet->next;
    free(packet);
    packet = next;
  }

  bare_quic_event_node_t *event = handle->events_head;

  while (event) {
    bare_quic_event_node_t *next = event->next;
    free(event);
    event = next;
  }

  free(handle->last);
  free(handle->heap);
  free(handle->cids.entries);
  free(handle->ids.entries);
  free(handle);
}

int
bare_quic_endpoint_listen(bare_quic_handle_t *handle, const bare_quic_config_t *config, SSL_CTX *tls, bool validate_address, uint64_t token_expiration) {
  if (!ngtcp2_is_supported_version((uint32_t) config->version)) return bare_quic_failed;

  handle->config = *config;
  handle->tls = tls;
  handle->validate_address = validate_address;
  handle->token_expiration = token_expiration;

  return bare_quic_ok;
}

int
bare_quic_endpoint_connect(bare_quic_handle_t *handle, const bare_quic_config_t *config, SSL *tls, const struct sockaddr *peer, const uint8_t *ticket, size_t ticket_len, bool http3, uint32_t *id) {
  int err;

  uint32_t version = (uint32_t) config->version;

  if (!ngtcp2_is_supported_version(version)) {
    SSL_free(tls);

    return bare_quic_failed;
  }

  bare_quic_session_t *session = bare_quic__session_new(handle, config, tls, peer);

  if (session == NULL) {
    SSL_free(tls);

    return bare_quic_failed;
  }

  session->http3 = http3;

  ngtcp2_cid dcid, scid;

  if (!bare_quic__random_cid(&dcid, BARE_QUIC_CID_LEN) || !bare_quic__random_cid(&scid, BARE_QUIC_CID_LEN)) goto err;

  uint64_t now = bare_quic__now();

  ngtcp2_settings settings;
  ngtcp2_transport_params params;
  bare_quic__init_settings(config, now, &settings, &params);

  ngtcp2_callbacks callbacks;
  bare_quic__init_callbacks(&callbacks, false);

  ngtcp2_path path = bare_quic__path(handle, &session->peer.sa);

  err = ngtcp2_conn_client_new(&session->conn, &dcid, &scid, &path, version, &callbacks, &settings, &params, NULL, session);
  if (err != 0) goto err;

  SSL_set_app_data(tls, &session->ref);
  SSL_set_connect_state(tls);

  ngtcp2_conn_set_tls_native_handle(session->conn, tls);

  if (ticket_len > 0) bare_quic__resume(session, ticket, ticket_len);

  if (bare_quic__map_set(&handle->cids, scid.data, scid.datalen, session) < 0) goto err;

  handle->stats.client_sessions++;

  *id = session->id;

  bare_quic__session_wake(session);

  return bare_quic_ok;

err:
  bare_quic__session_destroy(handle, session);

  return bare_quic_failed;
}

static bool
bare_quic__over_limit(const bare_quic_handle_t *handle, const struct sockaddr *peer) {
  if (handle->max_connections_total == 0 && handle->max_connections_per_host == 0) return false;

  uint32_t total = 0;
  uint32_t host = 0;

  for (bare_quic_link_t *link = handle->sessions.head; link; link = link->next) {
    bare_quic_session_t *session = bare_quic__entry(link, bare_quic_session_t, link);

    if (session->state != bare_quic_state_open) continue;

    total++;

    const struct sockaddr *other = &session->peer.sa;

    if (other->sa_family != peer->sa_family) continue;

    bool same;

    if (peer->sa_family == AF_INET6) {
      same = memcmp(&((const struct sockaddr_in6 *) other)->sin6_addr, &((const struct sockaddr_in6 *) peer)->sin6_addr, 16) == 0;
    } else {
      same = ((const struct sockaddr_in *) other)->sin_addr.s_addr == ((const struct sockaddr_in *) peer)->sin_addr.s_addr;
    }

    if (same) host++;
  }

  if (handle->max_connections_total > 0 && total >= handle->max_connections_total) return true;

  return handle->max_connections_per_host > 0 && host >= handle->max_connections_per_host;
}

static void
bare_quic__refuse(bare_quic_handle_t *handle, const ngtcp2_pkt_hd *hd, const struct sockaddr *from) {
  uint8_t out[BARE_QUIC_STATELESS_LEN];

  ngtcp2_ssize len = ngtcp2_crypto_write_connection_close(out, sizeof(out), hd->version, &hd->scid, &hd->dcid, BARE_QUIC_CONNECTION_REFUSED, NULL, 0);

  if (len > 0) bare_quic__queue_stateless(handle, out, (size_t) len, from);

  handle->stats.immediate_close_count++;
}

static void
bare_quic__retry(bare_quic_handle_t *handle, const ngtcp2_pkt_hd *hd, const struct sockaddr *from, uint64_t now) {
  ngtcp2_cid scid;

  if (!bare_quic__random_cid(&scid, BARE_QUIC_CID_LEN)) return;

  uint8_t token[NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2];

  ngtcp2_ssize token_len = ngtcp2_crypto_generate_retry_token2(token, handle->secret, BARE_QUIC_SECRET_LEN, hd->version, (const ngtcp2_sockaddr *) from, bare_quic__addrlen(from), &scid, &hd->dcid, now);

  if (token_len < 0) return;

  uint8_t out[BARE_QUIC_STATELESS_LEN];

  ngtcp2_ssize len = ngtcp2_crypto_write_retry(out, sizeof(out), hd->version, &hd->scid, &scid, &hd->dcid, token, (size_t) token_len);

  if (len <= 0) return;

  handle->stats.retry_count++;

  bare_quic__queue_stateless(handle, out, (size_t) len, from);
}

static bare_quic_session_t *
bare_quic__accept(bare_quic_handle_t *handle, const uint8_t *data, size_t len, const struct sockaddr *from) {
  int err;

  ngtcp2_pkt_hd hd;

  if (ngtcp2_accept(&hd, data, len) != 0 || hd.type != NGTCP2_PKT_INITIAL) return NULL;

  uint64_t now = bare_quic__now();

  if (handle->busy || bare_quic__over_limit(handle, from)) {
    if (handle->busy) handle->stats.server_busy_count++;

    bare_quic__refuse(handle, &hd, from);

    return NULL;
  }

  ngtcp2_cid odcid;
  bool validated = false;

  if (handle->validate_address) {
    if (hd.tokenlen == 0 || hd.token[0] != NGTCP2_CRYPTO_TOKEN_MAGIC_RETRY2) {
      bare_quic__retry(handle, &hd, from, now);

      return NULL;
    }

    err = ngtcp2_crypto_verify_retry_token2(&odcid, hd.token, hd.tokenlen, handle->secret, BARE_QUIC_SECRET_LEN, hd.version, (const ngtcp2_sockaddr *) from, bare_quic__addrlen(from), &hd.dcid, handle->token_expiration * NGTCP2_SECONDS, now);

    if (err != 0) return NULL;

    validated = true;
  }

  SSL *tls = SSL_new(handle->tls);

  if (tls == NULL) return NULL;

  bare_quic_session_t *session = bare_quic__session_new(handle, &handle->config, tls, from);

  if (session == NULL) {
    SSL_free(tls);

    return NULL;
  }

  ngtcp2_cid scid;

  if (!bare_quic__random_cid(&scid, BARE_QUIC_CID_LEN)) goto err;

  ngtcp2_settings settings;
  ngtcp2_transport_params params;
  bare_quic__init_settings(&handle->config, now, &settings, &params);

  if (validated) {
    settings.token = hd.token;
    settings.tokenlen = hd.tokenlen;
    settings.token_type = NGTCP2_TOKEN_TYPE_RETRY;

    params.original_dcid = odcid;
    params.retry_scid = hd.dcid;
    params.retry_scid_present = 1;
  } else {
    params.original_dcid = hd.dcid;
  }

  params.original_dcid_present = 1;
  params.stateless_reset_token_present = 1;

  err = ngtcp2_crypto_generate_stateless_reset_token(params.stateless_reset_token, handle->secret, BARE_QUIC_SECRET_LEN, &scid);
  if (err != 0) goto err;

  ngtcp2_callbacks callbacks;
  bare_quic__init_callbacks(&callbacks, true);

  ngtcp2_path path = bare_quic__path(handle, &session->peer.sa);

  err = ngtcp2_conn_server_new(&session->conn, &hd.scid, &scid, &path, hd.version, &callbacks, &settings, &params, NULL, session);
  if (err != 0) goto err;

  SSL_set_app_data(tls, &session->ref);
  SSL_set_accept_state(tls);

  // Early data is only accepted under the configuration it was sent under.
  err = SSL_set_quic_early_data_context(tls, (const uint8_t *) &handle->config, sizeof(handle->config));
  if (err != 1) goto err;

  ngtcp2_conn_set_tls_native_handle(session->conn, tls);

  // Until the client learns our connection ID, it addresses us by the one it
  // picked, or by the one of the retry.
  session->initial_dcid = hd.dcid;

  if (bare_quic__map_set(&handle->cids, scid.data, scid.datalen, session) < 0) goto err;
  if (bare_quic__map_set(&handle->cids, hd.dcid.data, hd.dcid.datalen, session) < 0) goto err;

  handle->stats.server_sessions++;

  bare_quic__emit_session(session, bare_quic_event_session);

  return session;

err:
  bare_quic__session_destroy(handle, session);

  return NULL;
}

static void
bare_quic__negotiate_version(bare_quic_handle_t *handle, const ngtcp2_version_cid *vc, const struct sockaddr *from) {
  static const uint32_t versions[] = {NGTCP2_PROTO_VER_V1, NGTCP2_PROTO_VER_V2};

  uint8_t unused;
  if (!bare_quic__random(&unused, 1)) return;

  uint8_t out[BARE_QUIC_STATELESS_LEN];

  ngtcp2_ssize len = ngtcp2_pkt_write_version_negotiation(out, sizeof(out), unused, vc->scid, vc->scidlen, vc->dcid, vc->dcidlen, versions, sizeof(versions) / sizeof(versions[0]));

  if (len <= 0) return;

  handle->stats.version_negotiation_count++;

  bare_quic__queue_stateless(handle, out, (size_t) len, from);
}

static void
bare_quic__session_read(bare_quic_session_t *session, const uint8_t *data, size_t len, const struct sockaddr *from) {
  switch (session->state) {
  case bare_quic_state_closing:
    // Answer the peer with the close again, but less and less often.
    session->close_received++;

    if ((session->close_received & (session->close_received - 1)) == 0 && session->close_packet) {
      bare_quic_packet_t *packet = session->close_packet;

      bare_quic__queue_stateless(session->endpoint, packet->data, packet->len, (const struct sockaddr *) &packet->to);
    }

    return;

  case bare_quic_state_open:
    break;

  default:
    return;
  }

  ngtcp2_path path = bare_quic__path(session->endpoint, from);

  ngtcp2_pkt_info info = {0};

  uint64_t now = bare_quic__now();

  int rv = ngtcp2_conn_read_pkt(session->conn, &path, &info, data, len, now);

  switch (rv) {
  case 0:
    break;

  case NGTCP2_ERR_DRAINING:
    session->state = bare_quic_state_draining;
    session->deadline = now + 3 * ngtcp2_conn_get_pto2(session->conn);

    bare_quic__session_finish(session, bare_quic_close_peer, ngtcp2_conn_get_ccerr2(session->conn));
    break;

  case NGTCP2_ERR_DROP_CONN:
  case NGTCP2_ERR_RETRY:
    bare_quic__session_drop(session, 0, NULL);
    break;

  default:
    bare_quic__session_fail(session, rv);
  }
}

void
bare_quic_endpoint_recv(bare_quic_handle_t *handle, const uint8_t *data, size_t len, const struct sockaddr *from) {
  handle->stats.bytes_received += len;
  handle->stats.packets_received++;

  ngtcp2_version_cid vc;

  int rv = ngtcp2_pkt_decode_version_cid(&vc, data, len, BARE_QUIC_CID_LEN);

  if (rv == NGTCP2_ERR_VERSION_NEGOTIATION) {
    // Only answer datagrams as large as the Initial packets of a client, so
    // that the answer cannot amplify an attack.
    if (handle->tls && len >= NGTCP2_MAX_UDP_PAYLOAD_SIZE) bare_quic__negotiate_version(handle, &vc, from);

    return;
  }

  if (rv != 0) return;

  bare_quic_session_t *session = bare_quic__map_get(&handle->cids, vc.dcid, vc.dcidlen);

  if (session == NULL) {
    if (handle->tls == NULL) return;

    session = bare_quic__accept(handle, data, len, from);

    if (session == NULL) return;
  }

  bare_quic__session_read(session, data, len, from);

  bare_quic__session_wake(session);
}

int64_t
bare_quic_endpoint_timeout(bare_quic_handle_t *handle) {
  if (handle->stateless_head) return 0;

  // Sessions that still have something to send, such as while the socket is
  // full, were not keyed since they last changed.
  for (bare_quic_link_t *link = handle->sendable.head; link; link = link->next) {
    bare_quic_session_t *session = bare_quic__entry(link, bare_quic_session_t, sendable);

    bare_quic__heap_set(handle, session, bare_quic__session_expiry(session));
  }

  if (handle->heap_len == 0 || handle->heap[0]->expiry == UINT64_MAX) return -1;

  uint64_t expiry = handle->heap[0]->expiry;

  uint64_t now = bare_quic__now();

  if (expiry <= now) return 0;

  uint64_t ms = (expiry - now + NGTCP2_MILLISECONDS - 1) / NGTCP2_MILLISECONDS;

  return ms > INT64_MAX ? INT64_MAX : (int64_t) ms;
}

// Write the connection close for `session->error`. A session that cannot send
// it, such as one whose handshake was too short to have keys, ends at once.
static ngtcp2_ssize
bare_quic__write_close(bare_quic_session_t *session, uint8_t *out, size_t len, ngtcp2_path *path, uint64_t now) {
  session->close_requested = false;

  ngtcp2_ssize written = ngtcp2_conn_write_connection_close(session->conn, path, NULL, out, len, &session->error, now);

  if (written <= 0) {
    bare_quic__session_drop(session, 0, &session->error);

    return 0;
  }

  session->state = bare_quic_state_closing;
  session->deadline = now + 3 * ngtcp2_conn_get_pto2(session->conn);

  session->close_packet = bare_quic__packet_new(out, (size_t) written, (const struct sockaddr *) path->remote.addr);

  bare_quic__session_finish(session, 0, &session->error);

  return written;
}

static ngtcp2_ssize
bare_quic__write_datagram(bare_quic_session_t *session, uint8_t *out, size_t len, ngtcp2_path *path, ngtcp2_pkt_info *info, uint64_t now, bool *more) {
  bare_quic_datagram_t *datagram = session->datagrams_head;

  ngtcp2_vec vec = {datagram->data, datagram->len};

  int accepted = 0;

  ngtcp2_ssize written = ngtcp2_conn_writev_datagram(session->conn, path, info, out, len, &accepted, NGTCP2_WRITE_DATAGRAM_FLAG_MORE, datagram->id, &vec, 1, now);

  bool invalid = written == NGTCP2_ERR_INVALID_STATE || written == NGTCP2_ERR_INVALID_ARGUMENT;

  if (accepted || invalid) {
    session->datagrams_head = datagram->next;

    if (session->datagrams_head == NULL) session->datagrams_tail = NULL;

    session->datagrams_len--;

    if (accepted) session->datagrams_sent++;
    else session->datagrams_lost++;

    free(datagram);
  }

  *more = written == NGTCP2_ERR_WRITE_MORE || invalid;

  return *more ? 0 : written;
}

static bare_quic_stream_t *
bare_quic__next_sendable(bare_quic_session_t *session) {
  bare_quic_link_t *next;

  for (bare_quic_link_t *link = session->ready.head; link; link = next) {
    next = link->next;

    bare_quic_stream_t *stream = bare_quic__entry(link, bare_quic_stream_t, ready);

    if (!bare_quic__stream_sendable(stream)) bare_quic__list_remove(&session->ready, link);
    else if (stream->skip != session->generation) return stream;
  }

  return NULL;
}

// Move a stream that just sent to the back, so that streams take turns.
static void
bare_quic__rotate(bare_quic_session_t *session, bare_quic_stream_t *stream) {
  bare_quic__list_remove(&session->ready, &stream->ready);
  bare_quic__list_push(&session->ready, &stream->ready);
}

// Write one packet with the data of as many streams as fit.
static ngtcp2_ssize
bare_quic__write_streams(bare_quic_session_t *session, uint8_t *out, size_t len, ngtcp2_path *path, ngtcp2_pkt_info *info, uint64_t now) {
  for (;;) {
    bare_quic_stream_t *stream = bare_quic__next_sendable(session);

    if (stream == NULL) {
      return ngtcp2_conn_writev_stream(session->conn, path, info, out, len, NULL, NGTCP2_WRITE_STREAM_FLAG_NONE, -1, NULL, 0, now);
    }

    ngtcp2_vec vecs[BARE_QUIC_MAX_VECS];
    uint64_t covered;
    size_t vecs_len = bare_quic__stream_vecs(stream, vecs, BARE_QUIC_MAX_VECS, &covered);

    uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_MORE;

    bool fin = stream->end && covered == bare_quic__stream_unsent(stream);

    if (fin) flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;

    ngtcp2_ssize consumed = -1;

    ngtcp2_ssize written = ngtcp2_conn_writev_stream(session->conn, path, info, out, len, &consumed, flags, stream->id, vecs, vecs_len, now);

    if (consumed >= 0) {
      bare_quic__stream_advance(stream, (size_t) consumed);

      if (fin && (uint64_t) consumed == covered) stream->fin_sent = true;
    }

    stream->skip = session->generation;

    switch (written) {
    case NGTCP2_ERR_WRITE_MORE:
    case NGTCP2_ERR_STREAM_DATA_BLOCKED:
      continue;

    case NGTCP2_ERR_STREAM_SHUT_WR:
    case NGTCP2_ERR_STREAM_NOT_FOUND:
      stream->write_done = true;
      continue;
    }

    if (written > 0 && consumed > 0) bare_quic__rotate(session, stream);

    return written;
  }
}

// Write one packet with the streams that nghttp3 schedules, by their priority.
static ngtcp2_ssize
bare_quic__write_http3(bare_quic_session_t *session, uint8_t *out, size_t len, ngtcp2_path *path, ngtcp2_pkt_info *info, uint64_t now) {
  int rv;

  for (;;) {
    int64_t id = -1;
    int fin = 0;

    nghttp3_vec vecs[BARE_QUIC_MAX_VECS];
    nghttp3_ssize vecs_len = 0;

    if (ngtcp2_conn_get_max_data_left2(session->conn) > 0) {
      vecs_len = nghttp3_conn_writev_stream(session->h3, &id, &fin, vecs, BARE_QUIC_MAX_VECS);

      if (vecs_len < 0) return bare_quic__session_fail_http3(session, (int) vecs_len);
    }

    uint32_t flags = id < 0 ? NGTCP2_WRITE_STREAM_FLAG_NONE : NGTCP2_WRITE_STREAM_FLAG_MORE;

    if (fin) flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;

    ngtcp2_ssize consumed = -1;

    ngtcp2_ssize written = ngtcp2_conn_writev_stream(session->conn, path, info, out, len, &consumed, flags, id, (const ngtcp2_vec *) vecs, (size_t) vecs_len, now);

    switch (written) {
    case NGTCP2_ERR_STREAM_DATA_BLOCKED:
      nghttp3_conn_block_stream(session->h3, id);
      continue;

    case NGTCP2_ERR_STREAM_SHUT_WR:
    case NGTCP2_ERR_STREAM_NOT_FOUND:
      nghttp3_conn_shutdown_stream_write(session->h3, id);
      continue;
    }

    if (consumed >= 0) {
      rv = nghttp3_conn_add_write_offset(session->h3, id, (uint64_t) consumed);

      if (rv != 0) return bare_quic__session_fail_http3(session, rv);
    }

    if (written == NGTCP2_ERR_WRITE_MORE) continue;

    return written;
  }
}

// Write one packet for `session`, packing in datagrams first and then the data
// of streams.
static ngtcp2_ssize
bare_quic__write_packet(bare_quic_session_t *session, uint8_t *out, size_t len, ngtcp2_path *path, uint64_t now) {
  ngtcp2_pkt_info info;

  session->generation++;

  while (session->datagrams_head) {
    bool more;

    ngtcp2_ssize written = bare_quic__write_datagram(session, out, len, path, &info, now, &more);

    if (!more) return written;
  }

  if (session->h3) return bare_quic__write_http3(session, out, len, path, &info, now);

  return bare_quic__write_streams(session, out, len, path, &info, now);
}

// Write the next packet of `session`, leaving it to ngtcp2 to pace them. A
// burst of packets ends when the session has nothing more to send right now,
// or has sent as much as its pacing allows at once.
static size_t
bare_quic__session_send(bare_quic_session_t *session, uint8_t *out, size_t len, struct sockaddr_storage *to, uint64_t now) {
  if (session->state != bare_quic_state_open) return 0;

  ngtcp2_path_storage storage;
  ngtcp2_path_storage_zero(&storage);

  ngtcp2_ssize written;

  if (session->close_requested) {
    written = session->close_flush ? bare_quic__write_packet(session, out, len, &storage.path, now) : 0;

    if (written <= 0) {
      session->close_flush = false;

      written = bare_quic__write_close(session, out, len, &storage.path, now);
    }
  } else if (session->burst >= ngtcp2_conn_get_send_quantum2(session->conn)) {
    written = 0;
  } else {
    written = bare_quic__write_packet(session, out, len, &storage.path, now);

    if (written < 0) {
      bare_quic__session_fail(session, (int) written);

      written = bare_quic__write_close(session, out, len, &storage.path, now);
    }
  }

  if (written <= 0) {
    if (session->burst > 0) {
      ngtcp2_conn_update_pkt_tx_time(session->conn, now);

      session->burst = 0;
    }

    return 0;
  }

  session->burst += (size_t) written;

  bare_quic__copy_addr(to, sizeof(*to), (const struct sockaddr *) storage.path.remote.addr);

  return (size_t) written;
}

size_t
bare_quic_endpoint_send(bare_quic_handle_t *handle, uint8_t *out, size_t len, struct sockaddr_storage *to) {
  bare_quic_packet_t *packet = handle->stateless_head;

  if (packet) {
    handle->stateless_head = packet->next;

    if (handle->stateless_head == NULL) handle->stateless_tail = NULL;

    handle->stateless_len--;

    size_t written = packet->len < len ? packet->len : len;

    memcpy(out, packet->data, written);
    memcpy(to, &packet->to, sizeof(*to));

    free(packet);

    handle->stats.bytes_sent += written;
    handle->stats.packets_sent++;

    return written;
  }

  uint64_t now = bare_quic__now();

  while (handle->sendable.head) {
    bare_quic_session_t *session = bare_quic__entry(handle->sendable.head, bare_quic_session_t, sendable);

    size_t written = bare_quic__session_send(session, out, len, to, now);

    if (written > 0) {
      handle->stats.bytes_sent += written;
      handle->stats.packets_sent++;

      return written;
    }

    bare_quic__session_settle(session);
  }

  return 0;
}

bool
bare_quic_endpoint_poll(bare_quic_handle_t *handle, bare_quic_event_t *event) {
  free(handle->last);

  bare_quic_event_node_t *node = handle->last = handle->events_head;

  if (node == NULL) return false;

  handle->events_head = node->next;

  if (handle->events_head == NULL) handle->events_tail = NULL;

  *event = node->event;

  return true;
}

void
bare_quic_endpoint_process(bare_quic_handle_t *handle) {
  uint64_t now = bare_quic__now();

  while (handle->heap_len > 0 && handle->heap[0]->expiry <= now) {
    bare_quic_session_t *session = handle->heap[0];

    // The key may be from before the session last changed.
    uint64_t expiry = bare_quic__session_expiry(session);

    if (expiry > now) {
      bare_quic__heap_set(handle, session, expiry);

      continue;
    }

    if (session->state != bare_quic_state_open) {
      bare_quic__session_destroy(handle, session);

      continue;
    }

    bare_quic__heap_remove(handle, session);

    if (session->shutdown_at && session->shutdown_at <= now) bare_quic__session_shutdown_now(session);

    int rv = ngtcp2_conn_handle_expiry(session->conn, now);

    if (rv == NGTCP2_ERR_IDLE_CLOSE) bare_quic__session_drop(session, bare_quic_close_idle, NULL);
    else if (rv != 0) bare_quic__session_fail(session, rv);

    bare_quic__session_wake(session);
  }

  // Flow control credit only arrives in packets, which wake their session.
  for (bare_quic_link_t *link = handle->sendable.head; link; link = link->next) {
    bare_quic_session_t *session = bare_quic__entry(link, bare_quic_session_t, sendable);

    if (session->state != bare_quic_state_open) continue;

    bare_quic_link_t *next;

    for (bare_quic_link_t *waiting = session->waiting.head; waiting; waiting = next) {
      next = waiting->next;

      bare_quic_stream_t *stream = bare_quic__entry(waiting, bare_quic_stream_t, waiting);

      if (bare_quic__stream_pending(session, stream) > 0) continue;

      bare_quic__list_remove(&session->waiting, waiting);

      bare_quic__emit_stream(session, bare_quic_event_stream_drain, stream->id, 0);
    }
  }
}

void
bare_quic_endpoint_set_limits(bare_quic_handle_t *handle, bool busy, uint32_t max_connections_per_host, uint32_t max_connections_total) {
  handle->busy = busy;
  handle->max_connections_per_host = max_connections_per_host;
  handle->max_connections_total = max_connections_total;
}

void
bare_quic_endpoint_stats(const bare_quic_handle_t *handle, bare_quic_endpoint_stats_t *result) {
  *result = handle->stats;
}

// Sessions and streams

static bare_quic_session_t *
bare_quic__open_session(const bare_quic_handle_t *handle, uint32_t id) {
  bare_quic_session_t *session = bare_quic__session_find(handle, id);

  if (session == NULL || session->state != bare_quic_state_open) return NULL;

  return session;
}

int
bare_quic_session_close(bare_quic_handle_t *handle, uint32_t id, bool app, uint64_t code, const uint8_t *reason, size_t reason_len) {
  bare_quic_session_t *session = bare_quic__session_find(handle, id);

  if (session == NULL) return bare_quic_invalid_state;

  if (session->state != bare_quic_state_open || session->close_requested) return bare_quic_ok;

  if (reason_len > 0) {
    session->reason = malloc(reason_len);

    if (session->reason == NULL) reason_len = 0;
    else memcpy(session->reason, reason, reason_len);
  }

  if (app) ngtcp2_ccerr_set_application_error(&session->error, code, session->reason, reason_len);
  else ngtcp2_ccerr_set_transport_error(&session->error, code, session->reason, reason_len);

  session->close_requested = true;
  session->close_flush = session->h3 != NULL;

  if (session->h3) bare_quic__session_shutdown_now(session);

  bare_quic__session_wake(session);

  return bare_quic_ok;
}

int
bare_quic_session_open_stream(bare_quic_handle_t *handle, uint32_t id, bool bidi, uint64_t *result) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL || session->close_requested) return bare_quic_invalid_state;

  // Requests wait for HTTP/3 to start, which makes streams available.
  if (session->http3 && session->h3 == NULL && bidi) {
    session->blocked_bidi = true;

    return bare_quic_done;
  }

  bare_quic_stream_t *stream = bare_quic__stream_new(session);

  if (stream == NULL) return bare_quic_failed;

  int64_t stream_id;

  int rv = bidi ? ngtcp2_conn_open_bidi_stream(session->conn, &stream_id, stream) : ngtcp2_conn_open_uni_stream(session->conn, &stream_id, stream);

  if (rv != 0) {
    bare_quic__stream_destroy(session, stream);

    if (rv != NGTCP2_ERR_STREAM_ID_BLOCKED) return bare_quic_failed;

    if (bidi) session->blocked_bidi = true;
    else session->blocked_uni = true;

    return bare_quic_done;
  }

  if (bare_quic__stream_set_id(session, stream, stream_id) < 0) {
    ngtcp2_conn_set_stream_user_data(session->conn, stream_id, NULL);
    ngtcp2_conn_shutdown_stream(session->conn, 0, stream_id, 0);

    bare_quic__stream_destroy(session, stream);

    bare_quic__session_wake(session);

    return bare_quic_failed;
  }

  if (!bidi) stream->read_done = true;

  *result = (uint64_t) stream_id;

  return bare_quic_ok;
}

int
bare_quic_session_shutdown(bare_quic_handle_t *handle, uint32_t id) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL || session->h3 == NULL) return bare_quic_invalid_state;

  if (session->h3_shutdown || session->shutdown_at) return bare_quic_ok;

  // The notice stops the peer from opening streams, and the final GOAWAY
  // follows once it has had a couple of round trips to arrive.
  if (nghttp3_conn_submit_shutdown_notice(session->h3) != 0) return bare_quic_failed;

  session->shutdown_at = bare_quic__now() + 2 * ngtcp2_conn_get_pto2(session->conn);

  bare_quic__session_wake(session);

  return bare_quic_ok;
}

int64_t
bare_quic_stream_write(bare_quic_handle_t *handle, uint32_t id, uint64_t stream_id, const bare_quic_bytes_t *chunks, size_t len, uint32_t flags) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL) return bare_quic_invalid_state;

  bare_quic_stream_t *stream = bare_quic__stream_find(session, stream_id);

  if (stream == NULL || stream->write_done || stream->end) return bare_quic_invalid_state;

  if (bare_quic__stream_append(stream, chunks, len) < 0) return bare_quic_failed;

  stream->end = (flags & bare_quic_write_end) != 0;
  stream->want_trailers = (flags & bare_quic_write_trailers) != 0;

  if (stream->rejected) {
    // Sent once the stream is opened again.
  } else if (session->h3) {
    if (stream->body) nghttp3_conn_resume_stream(session->h3, stream->id);
  } else if (bare_quic__stream_sendable(stream) && !bare_quic__list_has(&session->ready, &stream->ready)) {
    bare_quic__list_push(&session->ready, &stream->ready);
  }

  uint64_t pending = bare_quic__stream_pending(session, stream);

  if (pending == 0) bare_quic__list_remove(&session->waiting, &stream->waiting);
  else if (!bare_quic__list_has(&session->waiting, &stream->waiting)) bare_quic__list_push(&session->waiting, &stream->waiting);

  bare_quic__session_wake(session);

  return pending > INT64_MAX ? INT64_MAX : (int64_t) pending;
}

int64_t
bare_quic_stream_readable(const bare_quic_handle_t *handle, uint32_t id, uint64_t stream_id) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL) return bare_quic_done;

  bare_quic_stream_t *stream = bare_quic__stream_find(session, stream_id);

  if (stream == NULL || stream->read_done) return bare_quic_done;

  return (int64_t) stream->in_len;
}

int64_t
bare_quic_stream_read(bare_quic_handle_t *handle, uint32_t id, uint64_t stream_id, uint8_t *buf, size_t len) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL) return bare_quic_done;

  bare_quic_stream_t *stream = bare_quic__stream_find(session, stream_id);

  if (stream == NULL || stream->read_done) return bare_quic_done;

  size_t read = stream->in_len < len ? stream->in_len : len;

  if (read > 0) {
    memcpy(buf, stream->in + stream->in_start, read);

    stream->in_start += read;
    stream->in_len -= read;

    if (stream->in_len == 0) stream->in_start = 0;

    if (!stream->closed) ngtcp2_conn_extend_max_stream_offset(session->conn, stream->id, read);

    ngtcp2_conn_extend_max_offset(session->conn, read);

    bare_quic__session_wake(session);
  }

  if (stream->in_len == 0) {
    stream->signaled = false;

    if (stream->fin_received) {
      stream->read_done = true;

      bare_quic__emit_stream(session, bare_quic_event_stream_end, stream->id, 0);

      bare_quic__stream_release(session, stream);
    }
  }

  return read > 0 ? (int64_t) read : bare_quic_done;
}

int
bare_quic_stream_shutdown(bare_quic_handle_t *handle, uint32_t id, uint64_t stream_id, bool read, uint64_t code) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL) return bare_quic_invalid_state;

  bare_quic_stream_t *stream = bare_quic__stream_find(session, stream_id);

  if (stream == NULL) return bare_quic_ok;

  if (read) {
    if (stream->read_done) return bare_quic_ok;

    stream->read_done = true;

    bare_quic__stream_free_input(session, stream);

    if (session->h3) nghttp3_conn_shutdown_stream_read(session->h3, stream->id);

    if (!stream->closed) ngtcp2_conn_shutdown_stream_read(session->conn, 0, stream->id, code);

    bare_quic__stream_release(session, stream);
  } else {
    if (stream->write_done) return bare_quic_ok;

    stream->write_done = true;

    bare_quic__list_remove(&session->waiting, &stream->waiting);

    if (session->h3) nghttp3_conn_shutdown_stream_write(session->h3, stream->id);

    if (!stream->closed) ngtcp2_conn_shutdown_stream_write(session->conn, 0, stream->id, code);
  }

  bare_quic__session_wake(session);

  return bare_quic_ok;
}

int
bare_quic_stream_send_headers(bare_quic_handle_t *handle, uint32_t id, uint64_t stream_id, int kind, const uint8_t *fields, size_t len, bool terminal) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL) return bare_quic_invalid_state;

  bare_quic_stream_t *stream = bare_quic__stream_find(session, stream_id);

  if (stream == NULL || stream->write_done) return bare_quic_invalid_state;

  // A stream waiting to be opened again sends its headers then.
  if (stream->rejected) {
    if (kind != bare_quic_headers_initial) return bare_quic_invalid_state;

    return bare_quic__stream_keep(stream, fields, len, terminal) < 0 ? bare_quic_failed : bare_quic_ok;
  }

  if (session->h3 == NULL) return bare_quic_invalid_state;

  if (kind == bare_quic_headers_initial) {
    if (bare_quic__stream_submit(session, stream, fields, len, terminal) < 0) return bare_quic_failed;

    // Kept in case the server rejects the early data that carries them, which
    // a failure to keep them only turns into a reset.
    if (!ngtcp2_conn_get_handshake_completed(session->conn)) bare_quic__stream_keep(stream, fields, len, terminal);
  } else {
    size_t count;
    nghttp3_nv *nva = bare_quic__fields_decode(fields, len, &count);

    if (nva == NULL) return bare_quic_failed;

    int rv;

    if (kind == bare_quic_headers_informational) {
      rv = nghttp3_conn_submit_info(session->h3, stream->id, nva, count);
    } else {
      rv = nghttp3_conn_submit_trailers(session->h3, stream->id, nva, count);

      if (rv == 0) nghttp3_conn_resume_stream(session->h3, stream->id);
    }

    free(nva);

    if (rv != 0) return bare_quic_failed;
  }

  bare_quic__session_wake(session);

  return bare_quic_ok;
}

int
bare_quic_stream_set_priority(bare_quic_handle_t *handle, uint32_t id, uint64_t stream_id, uint32_t urgency, bool incremental) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL || session->h3 == NULL || urgency > 7) return bare_quic_invalid_state;

  int rv;

  if (ngtcp2_conn_is_server2(session->conn)) {
    nghttp3_pri pri = {.urgency = urgency, .inc = incremental};

    rv = nghttp3_conn_set_server_stream_priority(session->h3, (int64_t) stream_id, &pri);
  } else {
    // A Priority field value, as of RFC 9218.
    char value[8] = {'u', '=', (char) ('0' + urgency), ',', ' ', 'i'};

    rv = nghttp3_conn_set_client_stream_priority(session->h3, (int64_t) stream_id, (const uint8_t *) value, incremental ? 6 : 3);
  }

  if (rv != 0) return bare_quic_failed;

  bare_quic__session_wake(session);

  return bare_quic_ok;
}

int
bare_quic_stream_get_priority(bare_quic_handle_t *handle, uint32_t id, uint64_t stream_id, uint32_t *urgency, bool *incremental) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL || session->h3 == NULL || !ngtcp2_conn_is_server2(session->conn)) return bare_quic_invalid_state;

  nghttp3_pri pri;

  if (nghttp3_conn_get_stream_priority2(session->h3, &pri, (int64_t) stream_id) != 0) return bare_quic_failed;

  *urgency = pri.urgency;
  *incremental = pri.inc != 0;

  return bare_quic_ok;
}

// The largest datagram that fits in a packet, within the limit that the peer
// set, after the short header, the authentication tag and the frame header.
static uint64_t
bare_quic__max_datagram_size(const bare_quic_session_t *session) {
  const ngtcp2_transport_params *params = ngtcp2_conn_get_remote_transport_params2(session->conn);

  if (params == NULL || params->max_datagram_frame_size == 0) return 0;

  size_t overhead = 1 + ngtcp2_conn_get_dcid2(session->conn)->datalen + 4 + 16;
  size_t frame = 1 + 8;

  uint64_t payload = ngtcp2_conn_get_path_max_tx_udp_payload_size2(session->conn);

  if (payload <= overhead + frame || params->max_datagram_frame_size <= frame) return 0;

  uint64_t size = payload - overhead - frame;
  uint64_t limit = params->max_datagram_frame_size - frame;

  return size < limit ? size : limit;
}

int
bare_quic_session_send_datagram(bare_quic_handle_t *handle, uint32_t id, const uint8_t *data, size_t len) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL) return bare_quic_invalid_state;

  if (len > bare_quic__max_datagram_size(session)) return bare_quic_failed;

  uint64_t max = session->config.max_pending_datagrams;

  if (session->datagrams_len >= (max == 0 ? 1 : max)) return bare_quic_done;

  bare_quic_datagram_t *datagram = malloc(sizeof(bare_quic_datagram_t) + len);

  if (datagram == NULL) return bare_quic_failed;

  datagram->next = NULL;
  datagram->id = session->next_datagram++;
  datagram->len = len;

  if (len > 0) memcpy(datagram->data, data, len);

  if (session->datagrams_tail) session->datagrams_tail->next = datagram;
  else session->datagrams_head = datagram;

  session->datagrams_tail = datagram;
  session->datagrams_len++;

  bare_quic__session_wake(session);

  return bare_quic_ok;
}

int
bare_quic_session_info(const bare_quic_handle_t *handle, uint32_t id, bare_quic_session_info_t *info) {
  bare_quic_session_t *session = bare_quic__session_find(handle, id);

  if (session == NULL) return bare_quic_invalid_state;

  const ngtcp2_path *path = ngtcp2_conn_get_path2(session->conn);

  memset(info, 0, sizeof(*info));

  info->tls = session->tls;
  info->established = ngtcp2_conn_get_handshake_completed2(session->conn);
  info->max_datagram_size = bare_quic__max_datagram_size(session);

  memcpy(&info->local, path->local.addr, path->local.addrlen);
  memcpy(&info->remote, path->remote.addr, path->remote.addrlen);

  return bare_quic_ok;
}

int
bare_quic_session_stats(const bare_quic_handle_t *handle, uint32_t id, bare_quic_session_stats_t *result) {
  bare_quic_session_t *session = bare_quic__session_find(handle, id);

  if (session == NULL) return bare_quic_invalid_state;

  ngtcp2_conn_info info;
  ngtcp2_conn_get_conn_info2(session->conn, &info);

  *result = (bare_quic_session_stats_t){
    .bytes_received = info.bytes_recv,
    .bytes_sent = info.bytes_sent,
    .packets_received = info.pkt_recv,
    .packets_sent = info.pkt_sent,
    .packets_lost = info.pkt_lost,
    .datagrams_received = session->datagrams_received,
    .datagrams_sent = session->datagrams_sent,
    .datagrams_lost = session->datagrams_lost,
    .cwnd = info.cwnd,
    .smoothed_rtt = info.smoothed_rtt,
    .min_rtt = info.min_rtt == UINT64_MAX ? 0 : info.min_rtt,
    .rtt_var = info.rttvar,
  };

  return bare_quic_ok;
}

int
bare_quic_session_peer_transport_params(const bare_quic_handle_t *handle, uint32_t id, bare_quic_transport_params_t *result) {
  bare_quic_session_t *session = bare_quic__session_find(handle, id);

  if (session == NULL) return bare_quic_invalid_state;

  const ngtcp2_transport_params *params = ngtcp2_conn_get_remote_transport_params2(session->conn);

  if (params == NULL) return bare_quic_done;

  *result = (bare_quic_transport_params_t){
    .max_idle_timeout = params->max_idle_timeout / NGTCP2_MILLISECONDS,
    .max_udp_payload_size = params->max_udp_payload_size,
    .initial_max_data = params->initial_max_data,
    .initial_max_stream_data_bidi_local = params->initial_max_stream_data_bidi_local,
    .initial_max_stream_data_bidi_remote = params->initial_max_stream_data_bidi_remote,
    .initial_max_stream_data_uni = params->initial_max_stream_data_uni,
    .initial_max_streams_bidi = params->initial_max_streams_bidi,
    .initial_max_streams_uni = params->initial_max_streams_uni,
    .ack_delay_exponent = params->ack_delay_exponent,
    .max_ack_delay = params->max_ack_delay / NGTCP2_MILLISECONDS,
    .active_connection_id_limit = params->active_connection_id_limit,
    .max_datagram_frame_size = params->max_datagram_frame_size,
    .disable_active_migration = params->disable_active_migration,
  };

  return bare_quic_ok;
}
