/**
 * Constants of the module. `cc` names the congestion control algorithms and `DEFAULT_GROUPS` the
 * key exchange groups offered by default; the rest are used internally.
 */
declare const constants: {
  state: {
    OPENED: number
    READING: number
    ENDED: number
    CLOSING: number
    CLOSED: number
  }
  event: Record<string, number>
  flags: Record<string, number>
  headers: Record<string, number>
  /** The urgency of each priority level of HTTP/3 streams. */
  priority: {
    high: 0
    default: 3
    low: 7
  }
  bind: {
    IPV6ONLY: number
    REUSEADDR: number
    REUSEPORT: number
  }
  cc: {
    RENO: 'reno'
    CUBIC: 'cubic'
    BBR: 'bbr'
  }
  /** The key exchange groups offered by default, in order of preference. */
  DEFAULT_GROUPS: string
  /** The error code of a graceful close. */
  NO_ERROR: bigint
  /** The error code sent when a stream or session is destroyed with an arbitrary error. */
  INTERNAL_ERROR: bigint
  /** The error code of a graceful close in HTTP/3. */
  H3_NO_ERROR: bigint
  /** The error code sent when an HTTP/3 stream or session is destroyed with an arbitrary error. */
  H3_INTERNAL_ERROR: bigint
}

export = constants
