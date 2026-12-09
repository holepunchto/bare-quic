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
}

export = constants
