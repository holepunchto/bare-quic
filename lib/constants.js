const binding = require('../binding')

module.exports = {
  state: {
    OPENED: 0x1,
    READING: 0x2,
    ENDED: 0x4,
    CLOSING: 0x8,
    CLOSED: 0x10
  },
  event: {
    SESSION: 1,
    HANDSHAKE: 2,
    CLOSE: 3,
    STREAM_READABLE: 4,
    STREAM_DRAIN: 5,
    STREAM_RESET: 6,
    STREAM_STOP_SENDING: 7,
    STREAM_END: 8,
    DATAGRAM: 10,
    SESSION_TICKET: 11,
    KEYLOG: 12,
    STREAMS_AVAILABLE: 13,
    STREAM_HEADERS: 14,
    STREAM_WANT_TRAILERS: 15,
    GOAWAY: 16,
    SETTINGS: 17,
    STREAM_REOPENED: 18
  },
  flags: {
    CLOSE_PEER: 1,
    CLOSE_APPLICATION: 2,
    CLOSE_IDLE: 4,
    DATAGRAM_EARLY: 1,
    WRITE_END: 1,
    WRITE_TRAILERS: 2
  },
  headers: {
    INITIAL: 0,
    INFORMATIONAL: 1,
    TRAILING: 2
  },
  priority: {
    high: 0,
    default: 3,
    low: 7
  },
  bind: {
    IPV6ONLY: binding.UV_UDP_IPV6ONLY,
    REUSEADDR: binding.UV_UDP_REUSEADDR,
    REUSEPORT: binding.UV_UDP_REUSEPORT
  },
  cc: {
    RENO: 'reno',
    CUBIC: 'cubic',
    BBR: 'bbr'
  },
  DEFAULT_GROUPS: 'X25519MLKEM768:X25519:P-256:P-384',
  NO_ERROR: 0n,
  INTERNAL_ERROR: 1n,
  H3_NO_ERROR: 0x100n,
  H3_INTERNAL_ERROR: 0x102n
}
