#include <assert.h>
#include <bare.h>
#include <js.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <utf.h>
#include <uv.h>

#include "certificates.h"
#include "lib/endpoint.h"

#ifdef _WIN32
#define strcasecmp _stricmp
#endif

// Receiving several datagrams per call, where supported, takes a chunk of
// 64 KiB per datagram.
#define BARE_QUIC_RECV_BATCH_SIZE  5
#define BARE_QUIC_RECV_BUFFER_SIZE (BARE_QUIC_RECV_BATCH_SIZE * 65536)

// The largest UDP payload, which every packet of a batch must have room for.
#define BARE_QUIC_MAX_PACKET_SIZE 65527

#define BARE_QUIC_SEND_BATCH_SIZE  32
#define BARE_QUIC_SEND_BUFFER_SIZE (2 * BARE_QUIC_MAX_PACKET_SIZE)

typedef utf8_t bare_quic_ip_t[INET6_ADDRSTRLEN + 1 /* '%' */ + UV_IF_NAMESIZE + 1 /* NULL */];

typedef char bare_quic_string_buffer_t[256];

typedef struct {
  uv_buf_t bufs[BARE_QUIC_SEND_BATCH_SIZE];
  uv_buf_t *buf_ptrs[BARE_QUIC_SEND_BATCH_SIZE];
  unsigned int nbufs[BARE_QUIC_SEND_BATCH_SIZE];
  struct sockaddr_storage addrs[BARE_QUIC_SEND_BATCH_SIZE];
  struct sockaddr *addr_ptrs[BARE_QUIC_SEND_BATCH_SIZE];
  unsigned int len;
  size_t used;
} bare_quic_batch_t;

typedef struct {
  uv_udp_t udp;
  uv_timer_t timer;
  uv_check_t check;

  bare_quic_handle_t *quic;

  uint8_t recv[BARE_QUIC_RECV_BUFFER_SIZE];
  uint8_t out[BARE_QUIC_SEND_BUFFER_SIZE];

  bare_quic_batch_t batch;

  js_env_t *env;
  js_ref_t *ctx;
  js_ref_t *on_event;
  js_ref_t *on_close;

  int handles;

  bool flushing;
  bool dirty;
  bool closing;
  bool close_pending;
  bool blocked;
  bool exiting;

  js_deferred_teardown_t *teardown;
} bare_quic_endpoint_t;

typedef struct {
  uv_udp_send_t req;
  uv_buf_t buf;
} bare_quic_send_t;

enum {
  bare_quic_verify_none = 0,
  bare_quic_verify_strict = 1,
  bare_quic_verify_record = 2,
};

typedef struct {
  char *name;
  SSL_CTX *ssl;
} bare_quic_sni_t;

typedef struct {
  SSL_CTX *ssl;

  bool fallback;

  uint8_t *alpn;
  size_t alpn_len;

  bare_quic_sni_t *sni;
  size_t sni_len;
} bare_quic_tls_t;

static int bare_quic__tls_index = -1;

static X509_STORE *bare_quic__roots = NULL;

static uv_once_t bare_quic__init_guard = UV_ONCE_INIT;

static void
bare_quic__on_init(void) {
  int err;

  bare_quic__tls_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL);
  assert(bare_quic__tls_index >= 0);

  X509_STORE *store = bare_quic__roots = X509_STORE_new();
  assert(store != NULL);

  BIO *bio = BIO_new_mem_buf(bare_quic__certs, (int) bare_quic__certs_len);
  assert(bio != NULL);

  X509 *cert;
  while ((cert = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
    err = X509_STORE_add_cert(store, cert);
    assert(err == 1);

    X509_free(cert);
  }

  ERR_clear_error();

  err = BIO_free(bio);
  assert(err == 1);
}

static inline int
bare_quic__throw_uv(js_env_t *env, int status) {
  int err = js_throw_error(env, uv_err_name(status), uv_strerror(status));
  assert(err == 0);

  return -1;
}

static inline int
bare_quic__throw_tls(js_env_t *env, const char *message) {
  uint32_t code = ERR_peek_last_error();

  const char *name = code == 0 ? "ERR_TLS" : ERR_reason_symbol_name(code);

  ERR_clear_error();

  int err = js_throw_error(env, name == NULL ? "ERR_TLS" : name, message);
  assert(err == 0);

  return -1;
}

static inline void
bare_quic__get_ip(js_env_t *env, js_value_t *value, bare_quic_ip_t ip) {
  int err;

  size_t len;
  err = js_get_value_string_utf8(env, value, ip, sizeof(bare_quic_ip_t), &len);
  assert(err == 0);
}

// Copy the string `value` into `buffer`, or into a new allocation if it does
// not fit or `buffer` is NULL. Release it with `bare_quic__free_string()`.
static char *
bare_quic__get_string(js_env_t *env, js_value_t *value, bare_quic_string_buffer_t buffer, size_t *len) {
  int err;

  size_t str_len;
  err = js_get_value_string_utf8(env, value, NULL, 0, &str_len);
  assert(err == 0);

  char *result = buffer;

  if (buffer == NULL || str_len + 1 /* NULL */ > sizeof(bare_quic_string_buffer_t)) {
    result = malloc(str_len + 1 /* NULL */);

    if (result == NULL) return NULL;
  }

  err = js_get_value_string_utf8(env, value, (utf8_t *) result, str_len + 1 /* NULL */, NULL);
  assert(err == 0);

  if (len) *len = str_len;

  return result;
}

static void
bare_quic__free_string(char *string, char *buffer) {
  if (string != buffer) free(string);
}

static inline int
bare_quic__to_sockaddr(const utf8_t *ip, uint32_t port, uint32_t family, struct sockaddr_storage *result) {
  if (family == 6) return uv_ip6_addr((char *) ip, (int) port, (struct sockaddr_in6 *) result);

  return uv_ip4_addr((char *) ip, (int) port, (struct sockaddr_in *) result);
}

static js_value_t *
bare_quic__create_address(js_env_t *env, const struct sockaddr *addr) {
  int err;

  bool ipv6 = addr->sa_family == AF_INET6;

  bare_quic_ip_t ip;

  err = uv_ip_name(addr, (char *) ip, sizeof(ip));
  assert(err == 0);

  uint16_t port = ipv6 ? ntohs(((const struct sockaddr_in6 *) addr)->sin6_port) : ntohs(((const struct sockaddr_in *) addr)->sin_port);

  js_value_t *result;
  err = js_create_object(env, &result);
  assert(err == 0);

  js_value_t *value;

  err = js_create_string_utf8(env, ip, -1, &value);
  assert(err == 0);

  err = js_set_named_property(env, result, "address", value);
  assert(err == 0);

  err = js_create_uint32(env, port, &value);
  assert(err == 0);

  err = js_set_named_property(env, result, "port", value);
  assert(err == 0);

  err = js_create_uint32(env, ipv6 ? 6 : 4, &value);
  assert(err == 0);

  err = js_set_named_property(env, result, "family", value);
  assert(err == 0);

  return result;
}

static js_value_t *
bare_quic__create_bytes(js_env_t *env, const uint8_t *data, size_t len) {
  int err;

  void *copy;
  js_value_t *result;
  err = js_create_arraybuffer(env, len, &copy, &result);
  assert(err == 0);

  if (len > 0) memcpy(copy, data, len);

  return result;
}

static inline void
bare_quic__set_string(js_env_t *env, js_value_t *object, const char *name, const char *data, size_t len) {
  int err;

  js_value_t *value;
  err = js_create_string_utf8(env, (const utf8_t *) data, len, &value);
  assert(err == 0);

  err = js_set_named_property(env, object, name, value);
  assert(err == 0);
}

static inline void
bare_quic__set_bigint(js_env_t *env, js_value_t *object, const char *name, uint64_t data) {
  int err;

  js_value_t *value;
  err = js_create_bigint_uint64(env, data, &value);
  assert(err == 0);

  err = js_set_named_property(env, object, name, value);
  assert(err == 0);
}

static inline void
bare_quic__set_boolean(js_env_t *env, js_value_t *object, const char *name, bool data) {
  int err;

  js_value_t *value;
  err = js_get_boolean(env, data, &value);
  assert(err == 0);

  err = js_set_named_property(env, object, name, value);
  assert(err == 0);
}

static inline void
bare_quic__set_number(js_env_t *env, js_value_t *object, const char *name, double data) {
  int err;

  js_value_t *value;
  err = js_create_double(env, data, &value);
  assert(err == 0);

  err = js_set_named_property(env, object, name, value);
  assert(err == 0);
}

static inline bare_quic_endpoint_t *
bare_quic__get_endpoint(js_env_t *env, js_value_t *value) {
  int err;

  bare_quic_endpoint_t *endpoint;
  err = js_get_arraybuffer_info(env, value, (void **) &endpoint, NULL);
  assert(err == 0);

  return endpoint;
}

static inline uint32_t
bare_quic__get_uint32(js_env_t *env, js_value_t *value) {
  int err;

  uint32_t result;
  err = js_get_value_uint32(env, value, &result);
  assert(err == 0);

  return result;
}

static inline uint64_t
bare_quic__get_uint64(js_env_t *env, js_value_t *value) {
  int err;

  bool is_bigint;
  err = js_is_bigint(env, value, &is_bigint);
  assert(err == 0);

  if (is_bigint) {
    uint64_t result;
    err = js_get_value_bigint_uint64(env, value, &result, NULL);
    assert(err == 0);

    return result;
  }

  int64_t result;
  err = js_get_value_int64(env, value, &result);
  assert(err == 0);

  return (uint64_t) result;
}

static inline bool
bare_quic__get_bool(js_env_t *env, js_value_t *value) {
  int err;

  bool result;
  err = js_get_value_bool(env, value, &result);
  assert(err == 0);

  return result;
}

static inline bool
bare_quic__get_view(js_env_t *env, js_value_t *value, uint8_t **data, size_t *len) {
  int err;

  bool is_dataview;
  err = js_is_dataview(env, value, &is_dataview);
  assert(err == 0);

  if (is_dataview) {
    err = js_get_dataview_info(env, value, (void **) data, len, NULL, NULL);
    assert(err == 0);

    return true;
  }

  bool is_typedarray;
  err = js_is_typedarray(env, value, &is_typedarray);
  assert(err == 0);

  if (!is_typedarray) return false;

  js_typedarray_type_t type;
  err = js_get_typedarray_info(env, value, &type, (void **) data, len, NULL, NULL);
  assert(err == 0);

  switch (type) {
  case js_int16array:
  case js_uint16array:
  case js_float16array:
    *len *= 2;
    break;
  case js_int32array:
  case js_uint32array:
  case js_float32array:
    *len *= 4;
    break;
  case js_float64array:
  case js_bigint64array:
  case js_biguint64array:
    *len *= 8;
    break;
  default:
    break;
  }

  return true;
}

static bool
bare_quic__get_config(js_env_t *env, js_value_t *value, bare_quic_config_t *config) {
  uint8_t *data;
  size_t len;

  if (!bare_quic__get_view(env, value, &data, &len) || len != sizeof(*config)) {
    int err = js_throw_type_error(env, NULL, "Invalid configuration");
    assert(err == 0);

    return false;
  }

  memcpy(config, data, sizeof(*config));

  return true;
}

// TLS

static bare_quic_tls_t *
bare_quic__tls_from_ssl(const SSL *ssl) {
  return SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), bare_quic__tls_index);
}

static int
bare_quic__on_verify(int preverify_ok, X509_STORE_CTX *ctx) {
  // Let the handshake finish and leave the result for `SSL_get_verify_result()`
  // so that it can be reported, and acted on in JavaScript.
  return 1;
}

static int
bare_quic__on_alpn_select(SSL *ssl, const uint8_t **out, uint8_t *out_len, const uint8_t *in, unsigned in_len, void *arg) {
  bare_quic_tls_t *tls = bare_quic__tls_from_ssl(ssl);

  if (tls == NULL || tls->alpn == NULL) return SSL_TLSEXT_ERR_ALERT_FATAL;

  uint8_t *selected;
  uint8_t selected_len;

  int status = SSL_select_next_proto(&selected, &selected_len, tls->alpn, (unsigned) tls->alpn_len, in, in_len);

  if (status != OPENSSL_NPN_NEGOTIATED) return SSL_TLSEXT_ERR_ALERT_FATAL;

  *out = selected;
  *out_len = selected_len;

  return SSL_TLSEXT_ERR_OK;
}

static int
bare_quic__on_servername(SSL *ssl, int *alert, void *arg) {
  bare_quic_tls_t *tls = bare_quic__tls_from_ssl(ssl);

  const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);

  if (name != NULL) {
    for (size_t i = 0; i < tls->sni_len; i++) {
      if (strcasecmp(tls->sni[i].name, name) == 0) {
        SSL_set_SSL_CTX(ssl, tls->sni[i].ssl);

        return SSL_TLSEXT_ERR_OK;
      }
    }
  }

  if (tls->fallback) return SSL_TLSEXT_ERR_OK;

  *alert = SSL_AD_UNRECOGNIZED_NAME;

  return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static int
bare_quic__get_pem_or_der_certs(js_env_t *env, js_value_t *list, STACK_OF(X509) * certs) {
  int err;

  uint32_t len;
  err = js_get_array_length(env, list, &len);
  assert(err == 0);

  for (uint32_t i = 0; i < len; i++) {
    js_value_t *element;
    err = js_get_element(env, list, i, &element);
    assert(err == 0);

    uint8_t *data;
    size_t data_len;
    if (!bare_quic__get_view(env, element, &data, &data_len)) return -1;

    if (data_len > INT_MAX) return -1;

    if (data_len >= 10 && memcmp(data, "-----BEGIN", 10) == 0) {
      BIO *bio = BIO_new_mem_buf(data, (int) data_len);
      if (bio == NULL) return -1;

      size_t count = 0;

      X509 *cert;
      while ((cert = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
        sk_X509_push(certs, cert);
        count++;
      }

      ERR_clear_error();

      BIO_free(bio);

      if (count == 0) return -1;
    } else {
      const uint8_t *p = data;

      X509 *cert = d2i_X509(NULL, &p, (long) data_len);
      if (cert == NULL) return -1;

      sk_X509_push(certs, cert);
    }
  }

  return 0;
}

static EVP_PKEY *
bare_quic__get_key(js_env_t *env, js_value_t *value) {
  uint8_t *data;
  size_t len;
  if (!bare_quic__get_view(env, value, &data, &len) || len > INT_MAX) return NULL;

  if (len >= 10 && memcmp(data, "-----BEGIN", 10) == 0) {
    BIO *bio = BIO_new_mem_buf(data, (int) len);
    if (bio == NULL) return NULL;

    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);

    BIO_free(bio);

    return key;
  }

  const uint8_t *p = data;

  return d2i_AutoPrivateKey(NULL, &p, (long) len);
}

// Set the certificate chain in `certs`, an array of views, and the first key
// in `keys`, an array of views, as the identity of `ssl`.
static int
bare_quic__set_identity(js_env_t *env, SSL_CTX *ssl, js_value_t *certs, js_value_t *keys, bool verify_key) {
  int err;

  STACK_OF(X509) *chain = sk_X509_new_null();
  if (chain == NULL) return -1;

  if (bare_quic__get_pem_or_der_certs(env, certs, chain) < 0 || sk_X509_num(chain) == 0) goto err;

  if (SSL_CTX_use_certificate(ssl, sk_X509_value(chain, 0)) != 1) goto err;

  for (size_t i = 1; i < sk_X509_num(chain); i++) {
    if (SSL_CTX_add1_chain_cert(ssl, sk_X509_value(chain, i)) != 1) goto err;
  }

  sk_X509_pop_free(chain, X509_free);

  uint32_t len;
  err = js_get_array_length(env, keys, &len);
  assert(err == 0);

  if (len == 0) return -1;

  js_value_t *element;
  err = js_get_element(env, keys, 0, &element);
  assert(err == 0);

  EVP_PKEY *key = bare_quic__get_key(env, element);
  if (key == NULL) return -1;

  err = SSL_CTX_use_PrivateKey(ssl, key);

  EVP_PKEY_free(key);

  if (err != 1) return -1;

  if (verify_key && SSL_CTX_check_private_key(ssl) != 1) return -1;

  return 0;

err:
  sk_X509_pop_free(chain, X509_free);

  return -1;
}

typedef struct {
  bool server;
  int verify;
  bool early_data;
  bool keylog;
  js_value_t *ca;
  js_value_t *groups;
} bare_quic_tls_options_t;

static SSL_CTX *
bare_quic__create_ssl(js_env_t *env, bare_quic_tls_t *tls, const bare_quic_tls_options_t *options) {
  int err;

  SSL_CTX *ssl = SSL_CTX_new(TLS_method());
  if (ssl == NULL) return NULL;

  err = SSL_CTX_set_ex_data(ssl, bare_quic__tls_index, tls);
  assert(err == 1);

  err = bare_quic_configure_tls(ssl, options->server);
  assert(err == 0);

  if (options->groups) {
    bare_quic_string_buffer_t groups_buffer;
    char *groups = bare_quic__get_string(env, options->groups, groups_buffer, NULL);
    if (groups == NULL) goto err;

    err = SSL_CTX_set1_groups_list(ssl, groups);

    bare_quic__free_string(groups, groups_buffer);

    if (err != 1) goto err;
  } else {
    static const uint16_t groups[] = {
      SSL_GROUP_X25519_MLKEM768,
      SSL_GROUP_X25519,
      SSL_GROUP_SECP256R1,
      SSL_GROUP_SECP384R1,
    };

    if (SSL_CTX_set1_group_ids(ssl, groups, sizeof(groups) / sizeof(groups[0])) != 1) goto err;
  }

  if (options->ca) {
    X509_STORE *store = SSL_CTX_get_cert_store(ssl);

    STACK_OF(X509) *certs = sk_X509_new_null();
    if (certs == NULL) goto err;

    if (bare_quic__get_pem_or_der_certs(env, options->ca, certs) < 0) {
      sk_X509_pop_free(certs, X509_free);

      goto err;
    }

    for (size_t i = 0; i < sk_X509_num(certs); i++) {
      X509_STORE_add_cert(store, sk_X509_value(certs, i));
    }

    sk_X509_pop_free(certs, X509_free);
  } else {
    X509_STORE_up_ref(bare_quic__roots);

    SSL_CTX_set_cert_store(ssl, bare_quic__roots);
  }

  switch (options->verify) {
  case bare_quic_verify_strict:
    SSL_CTX_set_verify(ssl, SSL_VERIFY_PEER | (options->server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), NULL);
    break;
  case bare_quic_verify_record:
    SSL_CTX_set_verify(ssl, SSL_VERIFY_PEER, bare_quic__on_verify);
    break;
  default:
    SSL_CTX_set_verify(ssl, SSL_VERIFY_NONE, NULL);
  }

  SSL_CTX_set_early_data_enabled(ssl, options->early_data);

  if (options->server) {
    SSL_CTX_set_alpn_select_cb(ssl, bare_quic__on_alpn_select, NULL);
  } else {
    if (SSL_CTX_set_alpn_protos(ssl, tls->alpn, tls->alpn_len) != 0) goto err;

    SSL_CTX_set_session_cache_mode(ssl, SSL_SESS_CACHE_CLIENT);

    SSL_CTX_sess_set_new_cb(ssl, bare_quic_on_new_session);
  }

  if (options->keylog) SSL_CTX_set_keylog_callback(ssl, bare_quic_on_keylog);

  return ssl;

err:
  SSL_CTX_free(ssl);

  return NULL;
}

static void
bare_quic__free_sni(bare_quic_sni_t *sni, size_t len) {
  for (size_t i = 0; i < len; i++) {
    free(sni[i].name);
    SSL_CTX_free(sni[i].ssl);
  }

  free(sni);
}

static void
bare_quic__clear_sni(bare_quic_tls_t *tls) {
  bare_quic__free_sni(tls->sni, tls->sni_len);

  tls->sni = NULL;
  tls->sni_len = 0;
}

static void
bare_quic__on_tls_finalize(js_env_t *env, void *data, void *finalize_hint) {
  bare_quic_tls_t *tls = data;

  bare_quic__clear_sni(tls);

  SSL_CTX_free(tls->ssl);

  free(tls->alpn);
  free(tls);
}

static bool
bare_quic__is_undefined(js_env_t *env, js_value_t *value) {
  int err;

  bool result;
  err = js_is_undefined(env, value, &result);
  assert(err == 0);

  return result;
}

// Read the options shared by tls() and setSNI(): verify, earlyData, keylog, ca
// and groups.
static bare_quic_tls_options_t
bare_quic__get_tls_options(js_env_t *env, js_value_t **argv, bool server) {
  return (bare_quic_tls_options_t){
    .server = server,
    .verify = (int) bare_quic__get_uint32(env, argv[0]),
    .early_data = bare_quic__get_bool(env, argv[1]),
    .keylog = bare_quic__get_bool(env, argv[2]),
    .ca = bare_quic__is_undefined(env, argv[3]) ? NULL : argv[3],
    .groups = bare_quic__is_undefined(env, argv[4]) ? NULL : argv[4],
  };
}

// tls(server, alpn, verify, earlyData, keylog, ca, groups, certs, keys, verifyKey)
static js_value_t *
bare_quic_tls(js_env_t *env, js_callback_info_t *info) {
  int err;

  uv_once(&bare_quic__init_guard, bare_quic__on_init);

  size_t argc = 10;
  js_value_t *argv[10];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  assert(argc == 10);

  bare_quic_tls_t *tls = calloc(1, sizeof(bare_quic_tls_t));

  if (tls == NULL) {
    bare_quic__throw_uv(env, UV_ENOMEM);

    return NULL;
  }

  bare_quic_tls_options_t options = bare_quic__get_tls_options(env, &argv[2], bare_quic__get_bool(env, argv[0]));

  uint8_t *alpn;
  size_t alpn_len;
  bare_quic__get_view(env, argv[1], &alpn, &alpn_len);

  tls->alpn = malloc(alpn_len);
  tls->alpn_len = alpn_len;

  if (tls->alpn == NULL) {
    bare_quic__on_tls_finalize(env, tls, NULL);

    bare_quic__throw_uv(env, UV_ENOMEM);

    return NULL;
  }

  memcpy(tls->alpn, alpn, alpn_len);

  tls->ssl = bare_quic__create_ssl(env, tls, &options);

  if (tls->ssl == NULL) {
    bare_quic__on_tls_finalize(env, tls, NULL);

    bare_quic__throw_tls(env, "Invalid TLS options");

    return NULL;
  }

  if (!bare_quic__is_undefined(env, argv[7])) {
    err = bare_quic__set_identity(env, tls->ssl, argv[7], argv[8], bare_quic__get_bool(env, argv[9]));

    if (err < 0) {
      bare_quic__on_tls_finalize(env, tls, NULL);

      bare_quic__throw_tls(env, "Invalid certificate or key");

      return NULL;
    }

    tls->fallback = true;
  }

  if (options.server) SSL_CTX_set_tlsext_servername_callback(tls->ssl, bare_quic__on_servername);

  js_value_t *result;
  err = js_create_external(env, tls, bare_quic__on_tls_finalize, NULL, &result);
  assert(err == 0);

  return result;
}

// setSNI(tls, entries, verify, earlyData, keylog, ca, groups) where entries
// is an array of [name, certs, keys, verifyKey].
static js_value_t *
bare_quic_set_sni(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 7;
  js_value_t *argv[7];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  assert(argc == 7);

  bare_quic_tls_t *tls;
  err = js_get_value_external(env, argv[0], (void **) &tls);
  assert(err == 0);

  bare_quic_tls_options_t options = bare_quic__get_tls_options(env, &argv[2], true);

  uint32_t len;
  err = js_get_array_length(env, argv[1], &len);
  assert(err == 0);

  bare_quic_sni_t *sni = calloc(len == 0 ? 1 : len, sizeof(bare_quic_sni_t));

  if (sni == NULL) {
    bare_quic__throw_uv(env, UV_ENOMEM);

    return NULL;
  }

  for (uint32_t i = 0; i < len; i++) {
    js_value_t *entry;
    err = js_get_element(env, argv[1], i, &entry);
    assert(err == 0);

    js_value_t *fields[4];
    for (uint32_t j = 0; j < 4; j++) {
      err = js_get_element(env, entry, j, &fields[j]);
      assert(err == 0);
    }

    sni[i].name = bare_quic__get_string(env, fields[0], NULL, NULL);

    if (sni[i].name == NULL) goto err;

    sni[i].ssl = bare_quic__create_ssl(env, tls, &options);

    if (sni[i].ssl == NULL) goto err;

    err = bare_quic__set_identity(env, sni[i].ssl, fields[1], fields[2], bare_quic__get_bool(env, fields[3]));

    if (err < 0) goto err;
  }

  bare_quic__clear_sni(tls);

  tls->sni = sni;
  tls->sni_len = len;

  return NULL;

err:
  bare_quic__free_sni(sni, len);

  bare_quic__throw_tls(env, "Invalid certificate or key");

  return NULL;
}

// Endpoint

static void
bare_quic__flush(bare_quic_endpoint_t *endpoint);

static void
bare_quic__on_send(uv_udp_send_t *req, int status) {
  bare_quic_endpoint_t *endpoint = (bare_quic_endpoint_t *) req->handle->data;

  free(req);

  if (!endpoint->blocked || endpoint->udp.send_queue_count > 0) return;

  endpoint->blocked = false;

  bare_quic__flush(endpoint);
}

// Send the packets of the batch. Those that the socket has no room for are
// queued, and no more packets are taken from sessions until the queue drains,
// which leaves the congestion control of the sessions to deal with the
// backlog.
static void
bare_quic__send_batch(bare_quic_endpoint_t *endpoint) {
  int err;

  bare_quic_batch_t *batch = &endpoint->batch;

  unsigned int len = batch->len;

  if (len == 0) return;

  batch->len = 0;
  batch->used = 0;

  int sent = uv_udp_try_send2(&endpoint->udp, len, batch->buf_ptrs, batch->nbufs, batch->addr_ptrs, 0);

  if (sent < 0) {
    // Other errors lose the packets, which the sessions recover from as they
    // would from any other loss.
    if (sent != UV_EAGAIN) return;

    sent = 0;
  }

  for (unsigned int i = (unsigned int) sent; i < len; i++) {
    uv_buf_t *buf = &batch->bufs[i];

    bare_quic_send_t *req = malloc(sizeof(bare_quic_send_t) + buf->len);

    if (req == NULL) continue;

    req->buf = uv_buf_init((char *) (req + 1), buf->len);

    memcpy(req->buf.base, buf->base, buf->len);

    err = uv_udp_send(&req->req, &endpoint->udp, &req->buf, 1, batch->addr_ptrs[i], bare_quic__on_send);

    if (err < 0) free(req);
    else endpoint->blocked = true;
  }
}

static size_t
bare_quic__send(bare_quic_endpoint_t *endpoint) {
  bare_quic_batch_t *batch = &endpoint->batch;

  size_t sent = 0;

  while (!endpoint->blocked) {
    if (batch->len == BARE_QUIC_SEND_BATCH_SIZE || sizeof(endpoint->out) - batch->used < BARE_QUIC_MAX_PACKET_SIZE) {
      bare_quic__send_batch(endpoint);

      continue;
    }

    uint8_t *out = endpoint->out + batch->used;

    unsigned int i = batch->len;

    size_t len = bare_quic_endpoint_send(endpoint->quic, out, BARE_QUIC_MAX_PACKET_SIZE, &batch->addrs[i]);

    if (len == 0) break;

    batch->len++;

    batch->bufs[i] = uv_buf_init((char *) out, (unsigned int) len);
    batch->used += len;

    sent++;
  }

  bare_quic__send_batch(endpoint);

  return sent;
}

static void
bare_quic__on_timer(uv_timer_t *handle);

static void
bare_quic__close_gracefully(bare_quic_endpoint_t *endpoint);

static void
bare_quic__dispatch(bare_quic_endpoint_t *endpoint, const bare_quic_event_t *event) {
  int err;

  js_env_t *env = endpoint->env;

  js_value_t *ctx;
  err = js_get_reference_value(env, endpoint->ctx, &ctx);
  assert(err == 0);

  js_value_t *on_event;
  err = js_get_reference_value(env, endpoint->on_event, &on_event);
  assert(err == 0);

  js_value_t *argv[6];

  err = js_create_uint32(env, event->kind, &argv[0]);
  assert(err == 0);

  err = js_create_uint32(env, event->session, &argv[1]);
  assert(err == 0);

  err = js_create_double(env, (double) event->stream, &argv[2]);
  assert(err == 0);

  err = js_create_bigint_uint64(env, event->code, &argv[3]);
  assert(err == 0);

  err = js_create_uint32(env, event->flags, &argv[4]);
  assert(err == 0);

  if (event->data.data) {
    argv[5] = bare_quic__create_bytes(env, event->data.data, event->data.len);
  } else {
    err = js_get_undefined(env, &argv[5]);
    assert(err == 0);
  }

  js_call_function(env, ctx, on_event, 6, argv, NULL);
}

static void
bare_quic__flush(bare_quic_endpoint_t *endpoint) {
  int err;

  if (endpoint->quic == NULL || endpoint->closing) return;

  if (endpoint->flushing) {
    endpoint->dirty = true;

    return;
  }

  endpoint->flushing = true;

  js_env_t *env = endpoint->env;

  js_handle_scope_t *scope;
  err = js_open_handle_scope(env, &scope);
  assert(err == 0);

  do {
    endpoint->dirty = false;

    bare_quic_endpoint_process(endpoint->quic);

    bare_quic_event_t event;

    while (!endpoint->closing && bare_quic_endpoint_poll(endpoint->quic, &event)) {
      js_handle_scope_t *scope;
      err = js_open_handle_scope(env, &scope);
      assert(err == 0);

      bare_quic__dispatch(endpoint, &event);

      err = js_close_handle_scope(env, scope);
      assert(err == 0);
    }

    if (endpoint->closing) break;

    // Sending changes the state of sessions, such as by starting to drain one
    // that sent its close, so process again until there is nothing to send.
    if (bare_quic__send(endpoint) > 0) endpoint->dirty = true;
  } while (endpoint->dirty);

  if (!endpoint->closing) {
    int64_t timeout = bare_quic_endpoint_timeout(endpoint->quic);

    if (timeout < 0) {
      err = uv_timer_stop(&endpoint->timer);
      assert(err == 0);
    } else {
      err = uv_timer_start(&endpoint->timer, bare_quic__on_timer, (uint64_t) timeout, 0);
      assert(err == 0);
    }
  }

  err = js_close_handle_scope(env, scope);
  assert(err == 0);

  endpoint->flushing = false;

  if (endpoint->close_pending) bare_quic__close_gracefully(endpoint);
}

static void
bare_quic__on_timer(uv_timer_t *handle) {
  bare_quic_endpoint_t *endpoint = (bare_quic_endpoint_t *) handle->data;

  bare_quic__flush(endpoint);
}

static void
bare_quic__on_check(uv_check_t *handle) {
  int err;

  bare_quic_endpoint_t *endpoint = (bare_quic_endpoint_t *) handle->data;

  err = uv_check_stop(handle);
  assert(err == 0);

  bare_quic__flush(endpoint);
}

static void
bare_quic__on_alloc(uv_handle_t *handle, size_t suggested_size, uv_buf_t *buf) {
  bare_quic_endpoint_t *endpoint = (bare_quic_endpoint_t *) handle;

  *buf = uv_buf_init((char *) endpoint->recv, sizeof(endpoint->recv));
}

static void
bare_quic__on_recv(uv_udp_t *handle, ssize_t nread, const uv_buf_t *buf, const struct sockaddr *addr, unsigned flags) {
  bare_quic_endpoint_t *endpoint = (bare_quic_endpoint_t *) handle;

  if (nread <= 0 || addr == NULL) return;

  if (endpoint->closing || endpoint->quic == NULL) return;

  if (flags & UV_UDP_PARTIAL) return;

  bare_quic_endpoint_recv(endpoint->quic, (const uint8_t *) buf->base, (size_t) nread, addr);

  // Flush once all the datagrams that are ready have been received, rather
  // than once per datagram, so that their effects, such as acknowledgements,
  // are batched.
  int err = uv_check_start(&endpoint->check, bare_quic__on_check);
  assert(err == 0);
}

static void
bare_quic__on_close(uv_handle_t *handle) {
  int err;

  bare_quic_endpoint_t *endpoint = (bare_quic_endpoint_t *) handle->data;

  if (--endpoint->handles > 0) return;

  if (endpoint->quic) {
    bare_quic_endpoint_destroy(endpoint->quic);

    endpoint->quic = NULL;
  }

  js_env_t *env = endpoint->env;

  js_deferred_teardown_t *teardown = endpoint->teardown;

  js_handle_scope_t *scope;
  err = js_open_handle_scope(env, &scope);
  assert(err == 0);

  js_value_t *ctx;
  err = js_get_reference_value(env, endpoint->ctx, &ctx);
  assert(err == 0);

  js_value_t *on_close;
  err = js_get_reference_value(env, endpoint->on_close, &on_close);
  assert(err == 0);

  err = js_delete_reference(env, endpoint->on_event);
  assert(err == 0);

  err = js_delete_reference(env, endpoint->on_close);
  assert(err == 0);

  err = js_delete_reference(env, endpoint->ctx);
  assert(err == 0);

  if (!endpoint->exiting) js_call_function(env, ctx, on_close, 0, NULL, NULL);

  err = js_close_handle_scope(env, scope);
  assert(err == 0);

  err = js_finish_deferred_teardown_callback(teardown);
  assert(err == 0);
}

static void
bare_quic__close(bare_quic_endpoint_t *endpoint) {
  endpoint->closing = true;

  uv_close((uv_handle_t *) &endpoint->timer, bare_quic__on_close);
  uv_close((uv_handle_t *) &endpoint->check, bare_quic__on_close);
  uv_close((uv_handle_t *) &endpoint->udp, bare_quic__on_close);
}

// Give any final packets, such as those that close sessions, a chance to leave
// before the socket does. A close requested during a flush waits for the
// flush to end.
static void
bare_quic__close_gracefully(bare_quic_endpoint_t *endpoint) {
  if (endpoint->closing) return;

  if (endpoint->flushing) {
    endpoint->close_pending = true;

    return;
  }

  if (endpoint->quic) {
    bare_quic_endpoint_process(endpoint->quic);

    bare_quic__send(endpoint);
  }

  bare_quic__close(endpoint);
}

static void
bare_quic__on_teardown(js_deferred_teardown_t *handle, void *data) {
  bare_quic_endpoint_t *endpoint = (bare_quic_endpoint_t *) data;

  endpoint->exiting = true;

  if (endpoint->closing) return;

  bare_quic__close(endpoint);
}

// init(ctx, onevent, onclose)
static js_value_t *
bare_quic_init(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 3;
  js_value_t *argv[3];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  assert(argc == 3);

  uv_once(&bare_quic__init_guard, bare_quic__on_init);

  uv_loop_t *loop;
  err = js_get_env_loop(env, &loop);
  assert(err == 0);

  js_value_t *handle;

  bare_quic_endpoint_t *endpoint;
  err = js_create_arraybuffer(env, sizeof(bare_quic_endpoint_t), (void **) &endpoint, &handle);
  assert(err == 0);

  memset(endpoint, 0, sizeof(*endpoint));

  err = uv_udp_init_ex(loop, &endpoint->udp, AF_UNSPEC | UV_UDP_RECVMMSG);

  if (err < 0) {
    bare_quic__throw_uv(env, err);

    return NULL;
  }

  err = uv_timer_init(loop, &endpoint->timer);
  assert(err == 0);

  err = uv_check_init(loop, &endpoint->check);
  assert(err == 0);

  // The check only runs in a loop iteration that received datagrams, which
  // the socket already keeps alive.
  uv_unref((uv_handle_t *) &endpoint->check);

  endpoint->udp.data = endpoint;
  endpoint->timer.data = endpoint;
  endpoint->check.data = endpoint;
  endpoint->handles = 3;

  for (int i = 0; i < BARE_QUIC_SEND_BATCH_SIZE; i++) {
    endpoint->batch.buf_ptrs[i] = &endpoint->batch.bufs[i];
    endpoint->batch.addr_ptrs[i] = (struct sockaddr *) &endpoint->batch.addrs[i];
    endpoint->batch.nbufs[i] = 1;
  }
  endpoint->env = env;

  err = js_create_reference(env, argv[0], 1, &endpoint->ctx);
  assert(err == 0);

  err = js_create_reference(env, argv[1], 1, &endpoint->on_event);
  assert(err == 0);

  err = js_create_reference(env, argv[2], 1, &endpoint->on_close);
  assert(err == 0);

  err = js_add_deferred_teardown_callback(env, bare_quic__on_teardown, (void *) endpoint, &endpoint->teardown);
  assert(err == 0);

  return handle;
}

// bind(handle, port, ip, family, flags, recvBufferSize, sendBufferSize, ttl)
static js_value_t *
bare_quic_bind(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 8;
  js_value_t *argv[8];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  assert(argc == 8);

  bare_quic_endpoint_t *endpoint = bare_quic__get_endpoint(env, argv[0]);

  uint32_t port = bare_quic__get_uint32(env, argv[1]);

  bare_quic_ip_t ip;
  bare_quic__get_ip(env, argv[2], ip);

  uint32_t family = bare_quic__get_uint32(env, argv[3]);
  uint32_t flags = bare_quic__get_uint32(env, argv[4]);
  uint32_t recv_buffer_size = bare_quic__get_uint32(env, argv[5]);
  uint32_t send_buffer_size = bare_quic__get_uint32(env, argv[6]);
  uint32_t ttl = bare_quic__get_uint32(env, argv[7]);

  struct sockaddr_storage addr;
  err = bare_quic__to_sockaddr(ip, port, family, &addr);
  if (err < 0) goto err;

  err = uv_udp_bind(&endpoint->udp, (struct sockaddr *) &addr, flags);
  if (err < 0) goto err;

  if (recv_buffer_size > 0) {
    int size = (int) recv_buffer_size;
    err = uv_recv_buffer_size((uv_handle_t *) &endpoint->udp, &size);
    if (err < 0) goto err;
  }

  if (send_buffer_size > 0) {
    int size = (int) send_buffer_size;
    err = uv_send_buffer_size((uv_handle_t *) &endpoint->udp, &size);
    if (err < 0) goto err;
  }

  if (ttl > 0) {
    err = uv_udp_set_ttl(&endpoint->udp, (int) ttl);
    if (err < 0) goto err;
  }

  struct sockaddr_storage name;
  int name_len = sizeof(name);
  err = uv_udp_getsockname(&endpoint->udp, (struct sockaddr *) &name, &name_len);
  if (err < 0) goto err;

  endpoint->quic = bare_quic_endpoint_create((struct sockaddr *) &name);

  if (endpoint->quic == NULL) {
    err = UV_ENOMEM;
    goto err;
  }

  err = uv_udp_recv_start(&endpoint->udp, bare_quic__on_alloc, bare_quic__on_recv);
  if (err < 0) goto err;

  return bare_quic__create_address(env, (struct sockaddr *) &name);

err:
  bare_quic__throw_uv(env, err);

  return NULL;
}

// listen(handle, tls, config, validateAddress, tokenExpiration)
static js_value_t *
bare_quic_listen(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 5;
  js_value_t *argv[5];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  assert(argc == 5);

  bare_quic_endpoint_t *endpoint = bare_quic__get_endpoint(env, argv[0]);

  bare_quic_tls_t *tls;
  err = js_get_value_external(env, argv[1], (void **) &tls);
  assert(err == 0);

  bare_quic_config_t config;
  if (!bare_quic__get_config(env, argv[2], &config)) return NULL;

  bool validate_address = bare_quic__get_bool(env, argv[3]);
  uint64_t token_expiration = bare_quic__get_uint64(env, argv[4]);

  err = bare_quic_endpoint_listen(endpoint->quic, &config, tls->ssl, validate_address, token_expiration);

  if (err < 0) {
    err = js_throw_error(env, "ERR_QUIC_ENDPOINT", "Failed to listen");
    assert(err == 0);
  }

  return NULL;
}

// connect(handle, tls, config, port, ip, family, servername, ticket, http3)
static js_value_t *
bare_quic_connect(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 9;
  js_value_t *argv[9];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  assert(argc == 9);

  bare_quic_endpoint_t *endpoint = bare_quic__get_endpoint(env, argv[0]);

  bare_quic_tls_t *tls;
  err = js_get_value_external(env, argv[1], (void **) &tls);
  assert(err == 0);

  bare_quic_config_t config;
  if (!bare_quic__get_config(env, argv[2], &config)) return NULL;

  uint32_t port = bare_quic__get_uint32(env, argv[3]);

  bare_quic_ip_t ip;
  bare_quic__get_ip(env, argv[4], ip);

  uint32_t family = bare_quic__get_uint32(env, argv[5]);

  struct sockaddr_storage addr;
  err = bare_quic__to_sockaddr(ip, port, family, &addr);

  if (err < 0) {
    bare_quic__throw_uv(env, err);

    return NULL;
  }

  bare_quic_string_buffer_t servername_buffer;
  size_t servername_len;
  char *servername = bare_quic__get_string(env, argv[6], servername_buffer, &servername_len);

  if (servername == NULL) {
    bare_quic__throw_uv(env, UV_ENOMEM);

    return NULL;
  }

  SSL *ssl = SSL_new(tls->ssl);

  if (ssl == NULL) {
    bare_quic__free_string(servername, servername_buffer);

    bare_quic__throw_tls(env, "Failed to create TLS session");

    return NULL;
  }

  X509_VERIFY_PARAM *param = SSL_get0_param(ssl);

  struct sockaddr_storage servername_addr;

  bool is_ip = uv_ip4_addr(servername, 0, (struct sockaddr_in *) &servername_addr) == 0 ||
               uv_ip6_addr(servername, 0, (struct sockaddr_in6 *) &servername_addr) == 0;

  if (is_ip) {
    err = X509_VERIFY_PARAM_set1_ip_asc(param, servername);
  } else {
    err = SSL_set_tlsext_host_name(ssl, servername);

    if (err == 1) err = X509_VERIFY_PARAM_set1_host(param, servername, servername_len);
  }

  bare_quic__free_string(servername, servername_buffer);

  if (err != 1) {
    SSL_free(ssl);

    bare_quic__throw_tls(env, "Invalid server name");

    return NULL;
  }

  uint8_t *ticket = NULL;
  size_t ticket_len = 0;
  bare_quic__get_view(env, argv[7], &ticket, &ticket_len);

  bool http3 = bare_quic__get_bool(env, argv[8]);

  uint32_t session;
  err = bare_quic_endpoint_connect(endpoint->quic, &config, ssl, (struct sockaddr *) &addr, ticket, ticket_len, http3, &session);

  if (err < 0) {
    err = js_throw_error(env, "ERR_QUIC_CONNECTION_FAILED", "Failed to create session");
    assert(err == 0);

    return NULL;
  }

  endpoint->dirty = true;

  js_value_t *result;
  err = js_create_uint32(env, session, &result);
  assert(err == 0);

  return result;
}

static js_value_t *
bare_quic_flush(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 1;
  js_value_t *argv[1];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bare_quic__flush(bare_quic__get_endpoint(env, argv[0]));

  return NULL;
}

static js_value_t *
bare_quic_close(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 1;
  js_value_t *argv[1];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bare_quic__close_gracefully(bare_quic__get_endpoint(env, argv[0]));

  return NULL;
}

static js_value_t *
bare_quic_ref(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 2;
  js_value_t *argv[2];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_endpoint(env, argv[0]);

  if (endpoint->closing) return NULL;

  if (bare_quic__get_bool(env, argv[1])) {
    uv_ref((uv_handle_t *) &endpoint->udp);
    uv_ref((uv_handle_t *) &endpoint->timer);
  } else {
    uv_unref((uv_handle_t *) &endpoint->udp);
    uv_unref((uv_handle_t *) &endpoint->timer);
  }

  return NULL;
}

// setLimits(handle, busy, maxConnectionsPerHost, maxConnectionsTotal)
static js_value_t *
bare_quic_set_limits(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 4;
  js_value_t *argv[4];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_endpoint(env, argv[0]);

  if (endpoint->quic == NULL) return NULL;

  bare_quic_endpoint_set_limits(
    endpoint->quic,
    bare_quic__get_bool(env, argv[1]),
    bare_quic__get_uint32(env, argv[2]),
    bare_quic__get_uint32(env, argv[3])
  );

  return NULL;
}

static js_value_t *
bare_quic_endpoint_stats_get(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 1;
  js_value_t *argv[1];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_endpoint(env, argv[0]);

  bare_quic_endpoint_stats_t stats = {0};

  if (endpoint->quic) bare_quic_endpoint_stats(endpoint->quic, &stats);

  js_value_t *result;
  err = js_create_object(env, &result);
  assert(err == 0);

  bare_quic__set_bigint(env, result, "bytesReceived", stats.bytes_received);
  bare_quic__set_bigint(env, result, "bytesSent", stats.bytes_sent);
  bare_quic__set_bigint(env, result, "packetsReceived", stats.packets_received);
  bare_quic__set_bigint(env, result, "packetsSent", stats.packets_sent);
  bare_quic__set_bigint(env, result, "serverSessions", stats.server_sessions);
  bare_quic__set_bigint(env, result, "clientSessions", stats.client_sessions);
  bare_quic__set_bigint(env, result, "serverBusyCount", stats.server_busy_count);
  bare_quic__set_bigint(env, result, "retryCount", stats.retry_count);
  bare_quic__set_bigint(env, result, "versionNegotiationCount", stats.version_negotiation_count);
  bare_quic__set_bigint(env, result, "immediateCloseCount", stats.immediate_close_count);

  return result;
}

// Session and stream operations all take (handle, session, ...) and mark the
// endpoint dirty, so that a flush that is running when they are called picks
// up their effects. Outside of a flush, JavaScript schedules one.

static inline bare_quic_endpoint_t *
bare_quic__get_live_endpoint(js_env_t *env, js_value_t *value) {
  bare_quic_endpoint_t *endpoint = bare_quic__get_endpoint(env, value);

  if (endpoint->quic == NULL || endpoint->closing) return NULL;

  endpoint->dirty = true;

  return endpoint;
}

// sessionClose(handle, session, app, code, reason)
static js_value_t *
bare_quic_session_close_js(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 5;
  js_value_t *argv[5];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_live_endpoint(env, argv[0]);
  if (endpoint == NULL) return NULL;

  uint8_t *reason = NULL;
  size_t reason_len = 0;
  bare_quic__get_view(env, argv[4], &reason, &reason_len);

  bare_quic_session_close(
    endpoint->quic,
    bare_quic__get_uint32(env, argv[1]),
    bare_quic__get_bool(env, argv[2]),
    bare_quic__get_uint64(env, argv[3]),
    reason,
    reason_len
  );

  return NULL;
}

// openStream(handle, session, bidi)
static js_value_t *
bare_quic_open_stream(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 3;
  js_value_t *argv[3];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_live_endpoint(env, argv[0]);
  if (endpoint == NULL) return NULL;

  uint64_t stream;
  err = bare_quic_session_open_stream(endpoint->quic, bare_quic__get_uint32(env, argv[1]), bare_quic__get_bool(env, argv[2]), &stream);

  js_value_t *result;

  if (err == 0) {
    err = js_create_double(env, (double) stream, &result);
  } else {
    err = js_create_int32(env, err, &result);
  }

  assert(err == 0);

  return result;
}

// sessionShutdown(handle, session)
static js_value_t *
bare_quic_session_shutdown_js(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 2;
  js_value_t *argv[2];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_live_endpoint(env, argv[0]);
  if (endpoint == NULL) return NULL;

  bare_quic_session_shutdown(endpoint->quic, bare_quic__get_uint32(env, argv[1]));

  return NULL;
}

// streamWrite(handle, session, stream, chunks, flags)
static js_value_t *
bare_quic_stream_write_js(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 5;
  js_value_t *argv[5];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  js_value_t *result;

  bare_quic_endpoint_t *endpoint = bare_quic__get_live_endpoint(env, argv[0]);

  if (endpoint == NULL) {
    err = js_create_int32(env, bare_quic_invalid_state, &result);
    assert(err == 0);

    return result;
  }

  uint32_t len;
  err = js_get_array_length(env, argv[3], &len);
  assert(err == 0);

  bare_quic_bytes_t *chunks = malloc(sizeof(bare_quic_bytes_t) * (len == 0 ? 1 : len));

  if (chunks == NULL) {
    bare_quic__throw_uv(env, UV_ENOMEM);

    return NULL;
  }

  for (uint32_t i = 0; i < len; i++) {
    js_value_t *element;
    err = js_get_element(env, argv[3], i, &element);
    assert(err == 0);

    uint8_t *data;
    size_t data_len;
    bare_quic__get_view(env, element, &data, &data_len);

    chunks[i] = (bare_quic_bytes_t){data, data_len};
  }

  int64_t pending = bare_quic_stream_write(
    endpoint->quic,
    bare_quic__get_uint32(env, argv[1]),
    bare_quic__get_uint64(env, argv[2]),
    chunks,
    len,
    bare_quic__get_uint32(env, argv[4])
  );

  free(chunks);

  err = js_create_double(env, (double) pending, &result);
  assert(err == 0);

  return result;
}

// streamRead(handle, session, stream) returns an ArrayBuffer, or null if
// there is nothing to read right now.
static js_value_t *
bare_quic_stream_read_js(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 3;
  js_value_t *argv[3];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  js_value_t *result;
  err = js_get_null(env, &result);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_live_endpoint(env, argv[0]);
  if (endpoint == NULL) return result;

  uint32_t session = bare_quic__get_uint32(env, argv[1]);
  uint64_t stream = bare_quic__get_uint64(env, argv[2]);

  int64_t len = bare_quic_stream_readable(endpoint->quic, session, stream);

  if (len < 0) return result;

  if (len == 0) {
    // Reading nothing still ends a stream that has nothing more to read.
    bare_quic_stream_read(endpoint->quic, session, stream, NULL, 0);

    return result;
  }

  void *data;
  js_value_t *buffer;
  err = js_create_arraybuffer(env, (size_t) len, &data, &buffer);
  assert(err == 0);

  bare_quic_stream_read(endpoint->quic, session, stream, data, (size_t) len);

  return buffer;
}

// streamSendHeaders(handle, session, stream, kind, fields, terminal) returns
// whether the headers were queued.
static js_value_t *
bare_quic_stream_send_headers_js(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 6;
  js_value_t *argv[6];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bool queued = false;

  bare_quic_endpoint_t *endpoint = bare_quic__get_live_endpoint(env, argv[0]);

  if (endpoint) {
    uint8_t *fields;
    size_t len;
    bare_quic__get_view(env, argv[4], &fields, &len);

    err = bare_quic_stream_send_headers(
      endpoint->quic,
      bare_quic__get_uint32(env, argv[1]),
      bare_quic__get_uint64(env, argv[2]),
      (int) bare_quic__get_uint32(env, argv[3]),
      fields,
      len,
      bare_quic__get_bool(env, argv[5])
    );

    queued = err == 0;
  }

  js_value_t *result;
  err = js_get_boolean(env, queued, &result);
  assert(err == 0);

  return result;
}

// streamSetPriority(handle, session, stream, urgency, incremental)
static js_value_t *
bare_quic_stream_set_priority_js(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 5;
  js_value_t *argv[5];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_live_endpoint(env, argv[0]);
  if (endpoint == NULL) return NULL;

  bare_quic_stream_set_priority(
    endpoint->quic,
    bare_quic__get_uint32(env, argv[1]),
    bare_quic__get_uint64(env, argv[2]),
    bare_quic__get_uint32(env, argv[3]),
    bare_quic__get_bool(env, argv[4])
  );

  return NULL;
}

// streamPriority(handle, session, stream) returns the urgency, with the
// incremental flag as bit 3, or null if the stream has none.
static js_value_t *
bare_quic_stream_priority_js(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 3;
  js_value_t *argv[3];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  js_value_t *result;
  err = js_get_null(env, &result);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_live_endpoint(env, argv[0]);
  if (endpoint == NULL) return result;

  uint32_t urgency;
  bool incremental;

  err = bare_quic_stream_get_priority(
    endpoint->quic,
    bare_quic__get_uint32(env, argv[1]),
    bare_quic__get_uint64(env, argv[2]),
    &urgency,
    &incremental
  );

  if (err < 0) return result;

  err = js_create_uint32(env, urgency | (incremental ? 8 : 0), &result);
  assert(err == 0);

  return result;
}

// streamShutdown(handle, session, stream, read, code)
static js_value_t *
bare_quic_stream_shutdown_js(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 5;
  js_value_t *argv[5];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_live_endpoint(env, argv[0]);
  if (endpoint == NULL) return NULL;

  bare_quic_stream_shutdown(
    endpoint->quic,
    bare_quic__get_uint32(env, argv[1]),
    bare_quic__get_uint64(env, argv[2]),
    bare_quic__get_bool(env, argv[3]),
    bare_quic__get_uint64(env, argv[4])
  );

  return NULL;
}

// sendDatagram(handle, session, data) returns whether it was queued.
static js_value_t *
bare_quic_send_datagram(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 3;
  js_value_t *argv[3];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  bool queued = false;

  bare_quic_endpoint_t *endpoint = bare_quic__get_live_endpoint(env, argv[0]);

  if (endpoint) {
    uint8_t *data;
    size_t len;
    bare_quic__get_view(env, argv[2], &data, &len);

    queued = bare_quic_session_send_datagram(endpoint->quic, bare_quic__get_uint32(env, argv[1]), data, len) == 0;
  }

  js_value_t *result;
  err = js_get_boolean(env, queued, &result);
  assert(err == 0);

  return result;
}

static js_value_t *
bare_quic__create_certificate(js_env_t *env, X509 *cert) {
  int err;

  js_value_t *result;

  if (cert == NULL) {
    err = js_get_undefined(env, &result);
    assert(err == 0);

    return result;
  }

  uint8_t *der = NULL;
  int len = i2d_X509(cert, &der);

  if (len < 0) {
    err = js_get_undefined(env, &result);
    assert(err == 0);

    return result;
  }

  result = bare_quic__create_bytes(env, der, (size_t) len);

  OPENSSL_free(der);

  return result;
}

// sessionInfo(handle, session) returns an object, or null if the session is
// gone.
static js_value_t *
bare_quic_session_info_js(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 2;
  js_value_t *argv[2];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  js_value_t *result;
  err = js_get_null(env, &result);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_endpoint(env, argv[0]);
  if (endpoint->quic == NULL) return result;

  bare_quic_session_info_t session;
  err = bare_quic_session_info(endpoint->quic, bare_quic__get_uint32(env, argv[1]), &session);
  if (err < 0) return result;

  SSL *ssl = session.tls;

  err = js_create_object(env, &result);
  assert(err == 0);

  bare_quic__set_boolean(env, result, "established", session.established);

  const uint8_t *alpn;
  unsigned alpn_len;
  SSL_get0_alpn_selected(ssl, &alpn, &alpn_len);

  bare_quic__set_string(env, result, "protocol", (const char *) alpn, alpn_len);

  const char *servername = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);

  if (servername == NULL) servername = "";

  bare_quic__set_string(env, result, "servername", servername, strlen(servername));

  js_value_t *value;

  value = bare_quic__create_address(env, (struct sockaddr *) &session.local);

  err = js_set_named_property(env, result, "local", value);
  assert(err == 0);

  value = bare_quic__create_address(env, (struct sockaddr *) &session.remote);

  err = js_set_named_property(env, result, "remote", value);
  assert(err == 0);

  bare_quic__set_number(env, result, "maxDatagramSize", (double) session.max_datagram_size);

  X509 *peer = SSL_get_peer_certificate(ssl);

  if (peer) {
    value = bare_quic__create_certificate(env, peer);

    X509_free(peer);

    err = js_set_named_property(env, result, "peerCertificate", value);
    assert(err == 0);
  }

  value = bare_quic__create_certificate(env, SSL_get_certificate(ssl));

  err = js_set_named_property(env, result, "certificate", value);
  assert(err == 0);

  const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);

  if (cipher) {
    const char *name = SSL_CIPHER_get_name(cipher);

    bare_quic__set_string(env, result, "cipher", name, strlen(name));
  }

  const char *version = SSL_get_version(ssl);

  bare_quic__set_string(env, result, "cipherVersion", version, strlen(version));

  long code = SSL_get_verify_result(ssl);

  bare_quic__set_number(env, result, "validationErrorCode", (double) code);

  if (code == X509_V_OK) {
    bare_quic__set_string(env, result, "validationErrorReason", "", 0);
  } else {
    const char *reason = X509_verify_cert_error_string(code);

    bare_quic__set_string(env, result, "validationErrorReason", reason, strlen(reason));
  }

  enum ssl_early_data_reason_t early = SSL_get_early_data_reason(ssl);

  bare_quic__set_boolean(env, result, "earlyDataAttempted", early != ssl_early_data_disabled && early != ssl_early_data_no_session_offered && early != ssl_early_data_unknown);
  bare_quic__set_boolean(env, result, "earlyDataAccepted", SSL_early_data_accepted(ssl));

  uint16_t group = SSL_get_group_id(ssl);

  if (group != 0) {
    const char *name = SSL_get_group_name(group);

    if (name) bare_quic__set_string(env, result, "group", name, strlen(name));
  }

  return result;
}

static js_value_t *
bare_quic_session_stats_js(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 2;
  js_value_t *argv[2];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  js_value_t *result;
  err = js_get_null(env, &result);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_endpoint(env, argv[0]);
  if (endpoint->quic == NULL) return result;

  bare_quic_session_stats_t stats;
  err = bare_quic_session_stats(endpoint->quic, bare_quic__get_uint32(env, argv[1]), &stats);
  if (err < 0) return result;

  err = js_create_object(env, &result);
  assert(err == 0);

  bare_quic__set_bigint(env, result, "bytesReceived", stats.bytes_received);
  bare_quic__set_bigint(env, result, "bytesSent", stats.bytes_sent);
  bare_quic__set_bigint(env, result, "packetsReceived", stats.packets_received);
  bare_quic__set_bigint(env, result, "packetsSent", stats.packets_sent);
  bare_quic__set_bigint(env, result, "packetsLost", stats.packets_lost);
  bare_quic__set_bigint(env, result, "datagramsReceived", stats.datagrams_received);
  bare_quic__set_bigint(env, result, "datagramsSent", stats.datagrams_sent);
  bare_quic__set_bigint(env, result, "datagramsLost", stats.datagrams_lost);
  bare_quic__set_bigint(env, result, "cwnd", stats.cwnd);
  bare_quic__set_bigint(env, result, "smoothedRtt", stats.smoothed_rtt);
  bare_quic__set_bigint(env, result, "minRtt", stats.min_rtt);
  bare_quic__set_bigint(env, result, "rttVar", stats.rtt_var);

  return result;
}

static js_value_t *
bare_quic_peer_transport_params(js_env_t *env, js_callback_info_t *info) {
  int err;

  size_t argc = 2;
  js_value_t *argv[2];

  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);

  js_value_t *result;
  err = js_get_null(env, &result);
  assert(err == 0);

  bare_quic_endpoint_t *endpoint = bare_quic__get_endpoint(env, argv[0]);
  if (endpoint->quic == NULL) return result;

  bare_quic_transport_params_t params;
  err = bare_quic_session_peer_transport_params(endpoint->quic, bare_quic__get_uint32(env, argv[1]), &params);

  if (err < 0) return result;

  err = js_create_object(env, &result);
  assert(err == 0);

  bare_quic__set_bigint(env, result, "maxIdleTimeout", params.max_idle_timeout);
  bare_quic__set_bigint(env, result, "maxUdpPayloadSize", params.max_udp_payload_size);
  bare_quic__set_bigint(env, result, "initialMaxData", params.initial_max_data);
  bare_quic__set_bigint(env, result, "initialMaxStreamDataBidiLocal", params.initial_max_stream_data_bidi_local);
  bare_quic__set_bigint(env, result, "initialMaxStreamDataBidiRemote", params.initial_max_stream_data_bidi_remote);
  bare_quic__set_bigint(env, result, "initialMaxStreamDataUni", params.initial_max_stream_data_uni);
  bare_quic__set_bigint(env, result, "initialMaxStreamsBidi", params.initial_max_streams_bidi);
  bare_quic__set_bigint(env, result, "initialMaxStreamsUni", params.initial_max_streams_uni);
  bare_quic__set_bigint(env, result, "ackDelayExponent", params.ack_delay_exponent);
  bare_quic__set_bigint(env, result, "maxAckDelay", params.max_ack_delay);
  bare_quic__set_bigint(env, result, "activeConnectionIDLimit", params.active_connection_id_limit);
  bare_quic__set_bigint(env, result, "maxDatagramFrameSize", params.max_datagram_frame_size);
  bare_quic__set_boolean(env, result, "disableActiveMigration", params.disable_active_migration);

  return result;
}

static js_value_t *
bare_quic_hrtime(js_env_t *env, js_callback_info_t *info) {
  int err;

  js_value_t *result;
  err = js_create_bigint_uint64(env, uv_hrtime(), &result);
  assert(err == 0);

  return result;
}

static js_value_t *
bare_quic_exports(js_env_t *env, js_value_t *exports) {
  int err;

#define V(name, fn) \
  { \
    js_value_t *val; \
    err = js_create_function(env, name, -1, fn, NULL, &val); \
    assert(err == 0); \
    err = js_set_named_property(env, exports, name, val); \
    assert(err == 0); \
  }

  V("tls", bare_quic_tls)
  V("setSNI", bare_quic_set_sni)
  V("init", bare_quic_init)
  V("bind", bare_quic_bind)
  V("listen", bare_quic_listen)
  V("connect", bare_quic_connect)
  V("flush", bare_quic_flush)
  V("close", bare_quic_close)
  V("ref", bare_quic_ref)
  V("setLimits", bare_quic_set_limits)
  V("endpointStats", bare_quic_endpoint_stats_get)
  V("sessionClose", bare_quic_session_close_js)
  V("sessionShutdown", bare_quic_session_shutdown_js)
  V("openStream", bare_quic_open_stream)
  V("streamWrite", bare_quic_stream_write_js)
  V("streamRead", bare_quic_stream_read_js)
  V("streamShutdown", bare_quic_stream_shutdown_js)
  V("streamSendHeaders", bare_quic_stream_send_headers_js)
  V("streamSetPriority", bare_quic_stream_set_priority_js)
  V("streamPriority", bare_quic_stream_priority_js)
  V("sendDatagram", bare_quic_send_datagram)
  V("sessionInfo", bare_quic_session_info_js)
  V("sessionStats", bare_quic_session_stats_js)
  V("peerTransportParams", bare_quic_peer_transport_params)
  V("hrtime", bare_quic_hrtime)
#undef V

#define V(name, n) \
  { \
    js_value_t *val; \
    err = js_create_int32(env, n, &val); \
    assert(err == 0); \
    err = js_set_named_property(env, exports, name, val); \
    assert(err == 0); \
  }

  V("UV_UDP_IPV6ONLY", UV_UDP_IPV6ONLY)
  V("UV_UDP_REUSEADDR", UV_UDP_REUSEADDR)
#ifdef UV_UDP_REUSEPORT
  V("UV_UDP_REUSEPORT", UV_UDP_REUSEPORT)
#else
  V("UV_UDP_REUSEPORT", 0)
#endif
  V("CONFIG_SIZE", sizeof(bare_quic_config_t))
#undef V

  return exports;
}

BARE_MODULE(bare_quic, bare_quic_exports)
