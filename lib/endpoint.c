#include <assert.h>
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

  ngtcp2_conn *conn;
  ngtcp2_crypto_conn_ref ref;
  SSL *tls;

  ngtcp2_sockaddr_union peer;
  ngtcp2_cid initial_dcid;

  bool finished;
  int state;

  bool close_requested;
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
  size_t max_datagrams;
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

static inline void
bare_quic__copy_addr(ngtcp2_sockaddr_union *dest, const struct sockaddr *addr) {
  memset(dest, 0, sizeof(*dest));
  memcpy(dest, addr, bare_quic__addrlen(addr));
}

static inline bool
bare_quic__random(uint8_t *data, size_t len) {
  return RAND_bytes(data, len) == 1;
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
bare_quic__packet_new(size_t len, const struct sockaddr *to) {
  bare_quic_packet_t *packet = malloc(sizeof(bare_quic_packet_t) + len);

  if (packet == NULL) return NULL;

  packet->next = NULL;
  packet->len = len;

  memset(&packet->to, 0, sizeof(packet->to));
  memcpy(&packet->to, to, bare_quic__addrlen(to));

  return packet;
}

static void
bare_quic__queue_stateless(bare_quic_handle_t *handle, const uint8_t *data, size_t len, const struct sockaddr *to) {
  if (handle->stateless_len >= BARE_QUIC_MAX_STATELESS) return;

  bare_quic_packet_t *packet = bare_quic__packet_new(len, to);

  if (packet == NULL) return;

  memcpy(packet->data, data, len);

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

static size_t
bare_quic__stream_vecs(const bare_quic_stream_t *stream, ngtcp2_vec *vecs) {
  size_t len = 0;

  bare_quic_chunk_t *chunk = stream->cursor;
  size_t offset = stream->cursor_offset;

  while (chunk && len < BARE_QUIC_MAX_VECS) {
    if (offset < chunk->len) {
      vecs[len].base = chunk->data + offset;
      vecs[len].len = chunk->len - offset;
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
  case bare_quic_state_open:
    return ngtcp2_conn_get_expiry2(session->conn);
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
static void
bare_quic__session_fail(bare_quic_session_t *session, int rv) {
  if (session->close_requested || session->state != bare_quic_state_open) return;

  session->close_requested = true;

  if (rv == NGTCP2_ERR_CRYPTO && ngtcp2_conn_get_tls_alert2(session->conn) != 0) {
    ngtcp2_ccerr_set_tls_alert(&session->error, ngtcp2_conn_get_tls_alert2(session->conn), NULL, 0);
  } else {
    ngtcp2_ccerr_set_liberr(&session->error, rv, NULL, 0);
  }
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
bare_quic__session_new(bare_quic_handle_t *handle, SSL *tls, const struct sockaddr *peer, size_t max_datagrams) {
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
  session->state = bare_quic_state_open;
  session->max_datagrams = max_datagrams == 0 ? 1 : max_datagrams;
  session->heap_index = SIZE_MAX;

  memcpy(session->stream_ids.key, handle->ids.key, sizeof(session->stream_ids.key));

  session->ref.get_conn = bare_quic__get_conn;
  session->ref.user_data = session;

  bare_quic__copy_addr(&session->peer, peer);

  ngtcp2_ccerr_default(&session->error);

  bare_quic__list_push(&handle->sessions, &session->link);

  handle->len++;

  return session;
}

// Callbacks

static void
bare_quic__on_rand(uint8_t *dest, size_t len, const ngtcp2_rand_ctx *ctx) {
  bool ok = bare_quic__random(dest, len);
  assert(ok);
  (void) ok;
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

  if (stream == NULL || stream->read_done) {
    ngtcp2_conn_extend_max_stream_offset(conn, id, len);
    ngtcp2_conn_extend_max_offset(conn, len);

    return 0;
  }

  if (len > 0 && bare_quic__stream_receive(stream, data, len) < 0) return NGTCP2_ERR_CALLBACK_FAILURE;

  if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) stream->fin_received = true;

  if (!stream->signaled) {
    stream->signaled = true;

    bare_quic__emit_stream(session, bare_quic_event_stream_readable, id, 0);
  }

  return 0;
}

static int
bare_quic__on_acked_stream_data(ngtcp2_conn *conn, int64_t id, uint64_t offset, uint64_t len, void *user_data, void *stream_user_data) {
  bare_quic_stream_t *stream = stream_user_data;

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

  if (stream == NULL || stream->write_done) return 0;

  stream->write_done = true;

  bare_quic__list_remove(&session->waiting, &stream->waiting);

  // Once the end of the stream is sent, everything was written and there is
  // nothing to stop.
  if (stream->fin_sent) return 0;

  bare_quic__emit_stream(session, bare_quic_event_stream_stop_sending, id, code);

  return 0;
}

static int
bare_quic__on_extend_streams_bidi(ngtcp2_conn *conn, uint64_t max, void *user_data) {
  bare_quic_session_t *session = user_data;

  if (session->blocked_bidi) {
    session->blocked_bidi = false;

    bare_quic__emit_session(session, bare_quic_event_streams_available);
  }

  return 0;
}

static int
bare_quic__on_extend_streams_uni(ngtcp2_conn *conn, uint64_t max, void *user_data) {
  bare_quic_session_t *session = user_data;

  if (session->blocked_uni) {
    session->blocked_uni = false;

    bare_quic__emit_session(session, bare_quic_event_streams_available);
  }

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
  }

  SSL_SESSION_free(tls_session);
}

// Endpoint

bare_quic_handle_t *
bare_quic_endpoint_create(const struct sockaddr *local) {
  bare_quic_handle_t *handle = calloc(1, sizeof(bare_quic_handle_t));

  if (handle == NULL) return NULL;

  bare_quic__copy_addr(&handle->local, local);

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
bare_quic_endpoint_connect(bare_quic_handle_t *handle, const bare_quic_config_t *config, SSL *tls, const struct sockaddr *peer, const uint8_t *ticket, size_t ticket_len, uint32_t *id) {
  int err;

  uint32_t version = (uint32_t) config->version;

  if (!ngtcp2_is_supported_version(version)) {
    SSL_free(tls);

    return bare_quic_failed;
  }

  bare_quic_session_t *session = bare_quic__session_new(handle, tls, peer, config->max_pending_datagrams);

  if (session == NULL) {
    SSL_free(tls);

    return bare_quic_failed;
  }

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

  bare_quic_session_t *session = bare_quic__session_new(handle, tls, from, handle->config.max_pending_datagrams);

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

  session->close_packet = bare_quic__packet_new((size_t) written, (const struct sockaddr *) path->remote.addr);

  if (session->close_packet) memcpy(session->close_packet->data, out, (size_t) written);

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

// Write one packet for `session`, packing in datagrams first and then the data
// of as many streams as fit.
static ngtcp2_ssize
bare_quic__write_packet(bare_quic_session_t *session, uint8_t *out, size_t len, ngtcp2_path *path, uint64_t now) {
  ngtcp2_pkt_info info;

  session->generation++;

  for (;;) {
    if (session->datagrams_head) {
      bool more;

      ngtcp2_ssize written = bare_quic__write_datagram(session, out, len, path, &info, now, &more);

      if (more) continue;

      return written;
    }

    bare_quic_stream_t *stream = bare_quic__next_sendable(session);

    if (stream == NULL) {
      return ngtcp2_conn_writev_stream(session->conn, path, &info, out, len, NULL, NGTCP2_WRITE_STREAM_FLAG_NONE, -1, NULL, 0, now);
    }

    ngtcp2_vec vecs[BARE_QUIC_MAX_VECS];
    size_t vecs_len = bare_quic__stream_vecs(stream, vecs);

    uint64_t covered = 0;

    for (size_t i = 0; i < vecs_len; i++) covered += vecs[i].len;

    uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_MORE;

    bool fin = stream->end && covered == bare_quic__stream_unsent(stream);

    if (fin) flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;

    ngtcp2_ssize consumed = -1;

    ngtcp2_ssize written = ngtcp2_conn_writev_stream(session->conn, path, &info, out, len, &consumed, flags, stream->id, vecs, vecs_len, now);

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
    written = bare_quic__write_close(session, out, len, &storage.path, now);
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

  memset(to, 0, sizeof(*to));
  memcpy(to, storage.path.remote.addr, storage.path.remote.addrlen);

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

  bare_quic__session_wake(session);

  return bare_quic_ok;
}

int
bare_quic_session_open_stream(bare_quic_handle_t *handle, uint32_t id, bool bidi, uint64_t *result) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL || session->close_requested) return bare_quic_invalid_state;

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

int64_t
bare_quic_stream_write(bare_quic_handle_t *handle, uint32_t id, uint64_t stream_id, const bare_quic_bytes_t *chunks, size_t len, bool end) {
  bare_quic_session_t *session = bare_quic__open_session(handle, id);

  if (session == NULL) return bare_quic_invalid_state;

  bare_quic_stream_t *stream = bare_quic__stream_find(session, stream_id);

  if (stream == NULL || stream->write_done || stream->end) return bare_quic_invalid_state;

  if (bare_quic__stream_append(stream, chunks, len) < 0) return bare_quic_failed;

  stream->end = end;

  if (bare_quic__stream_sendable(stream) && !bare_quic__list_has(&session->ready, &stream->ready)) {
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

    if (!stream->closed) ngtcp2_conn_shutdown_stream_read(session->conn, 0, stream->id, code);

    bare_quic__stream_release(session, stream);
  } else {
    if (stream->write_done) return bare_quic_ok;

    stream->write_done = true;

    bare_quic__list_remove(&session->waiting, &stream->waiting);

    if (!stream->closed) ngtcp2_conn_shutdown_stream_write(session->conn, 0, stream->id, code);
  }

  bare_quic__session_wake(session);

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

  if (session->datagrams_len >= session->max_datagrams) return bare_quic_done;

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
