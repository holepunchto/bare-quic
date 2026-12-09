import EventEmitter from 'bare-events'
import Buffer, { BufferEncoding } from 'bare-buffer'
import { Duplex, DuplexEvents } from 'bare-stream'
import constants from './lib/constants'
import QUICError from './lib/errors'

export { constants, QUICError, QUICError as errors }

/** Certificate or key data, in PEM or DER. */
export type QUICCredential = string | ArrayBufferView | ArrayBuffer

/** An address shaped like a `net.SocketAddress`. */
export interface QUICSocketAddress {
  address: string
  port: number
  family: 'ipv4' | 'ipv6'
  flowlabel: number
}

/**
 * An IP address and port, either as a string such as `'127.0.0.1:443'` or `'[::1]:443'`, or as
 * an object. Host names are not resolved; `'localhost'` is taken to mean `'127.0.0.1'`.
 */
export type QUICAddress = string | { address?: string; port?: number }

/** The QUIC transport parameters sent to the peer. */
export interface QUICTransportParams {
  /** Defaults to `262144`. */
  initialMaxStreamDataBidiLocal?: number | bigint
  /** Defaults to `262144`. */
  initialMaxStreamDataBidiRemote?: number | bigint
  /** Defaults to `262144`. */
  initialMaxStreamDataUni?: number | bigint
  /** Defaults to `1048576`. */
  initialMaxData?: number | bigint
  /** The number of bidirectional streams the peer may open. Defaults to `100`. */
  initialMaxStreamsBidi?: number | bigint
  /** The number of unidirectional streams the peer may open. Defaults to `3`. */
  initialMaxStreamsUni?: number | bigint
  /** The idle timeout in seconds. Defaults to `10`. */
  maxIdleTimeout?: number | bigint
  /** Defaults to `2`. */
  activeConnectionIDLimit?: number | bigint
  /** Defaults to `3`. */
  ackDelayExponent?: number | bigint
  /** The maximum delay of acknowledgements in milliseconds. Defaults to `25`. */
  maxAckDelay?: number | bigint
  /** The largest datagram to accept, or `0` to disable datagrams. Defaults to `1200`. */
  maxDatagramFrameSize?: number | bigint
}

/** The QUIC transport parameters received from the peer. */
export interface QUICRemoteTransportParams {
  maxIdleTimeout: bigint
  maxUdpPayloadSize: bigint
  initialMaxData: bigint
  initialMaxStreamDataBidiLocal: bigint
  initialMaxStreamDataBidiRemote: bigint
  initialMaxStreamDataUni: bigint
  initialMaxStreamsBidi: bigint
  initialMaxStreamsUni: bigint
  ackDelayExponent: bigint
  maxAckDelay: bigint
  activeConnectionIDLimit: bigint
  maxDatagramFrameSize: bigint
  disableActiveMigration: boolean
}

/** A certificate chain and private key. */
export interface QUICIdentity {
  /** The certificate chain, leaf first. */
  certs: QUICCredential | QUICCredential[]
  /** The private key of the leaf certificate; only the first is used. */
  keys: QUICCredential | QUICCredential[]
  /** Whether to check that the key matches the certificate. Defaults to `false`. */
  verifyPrivateKey?: boolean
}

/** Options for a `QUICEndpoint`. */
export interface QUICEndpointOptions {
  /** The local address to bind. Defaults to `'0.0.0.0:0'`. */
  address?: QUICAddress
  /** Whether to bind to IPv6 only, rather than dual stack. Defaults to `false`. */
  ipv6Only?: boolean
  /** Whether several endpoints may bind the same address and port. Defaults to `false`. */
  reusePort?: boolean
  /** The size in bytes of the receive buffer of the socket, or `0` for the system default. */
  udpReceiveBufferSize?: number
  /** The size in bytes of the send buffer of the socket, or `0` for the system default. */
  udpSendBufferSize?: number
  /** The time to live of sent packets, or `0` for the system default. */
  udpTTL?: number
  /** The number of sessions to accept from one host, or `0` for no limit. Defaults to `0`. */
  maxConnectionsPerHost?: number
  /** The number of sessions to accept in all, or `0` for no limit. Defaults to `0`. */
  maxConnectionsTotal?: number
  /**
   * Whether clients must prove their address with a retry before a session starts, which costs a
   * round trip but guards against amplification attacks. Defaults to `true`.
   */
  validateAddress?: boolean
  /** How long a retry token stays valid, in seconds. Defaults to `10`. */
  retryTokenExpiration?: number
}

/** Options shared by client and server sessions. */
export interface QUICSessionOptions {
  /** The endpoint to use, or options for a new endpoint. */
  endpoint?: QUICEndpoint | QUICEndpointOptions
  /** The transport parameters to send to the peer. */
  transportParams?: QUICTransportParams
  /** The QUIC version. Defaults to `1`. */
  version?: number
  /** The congestion control algorithm. Defaults to `'cubic'`. */
  cc?: 'reno' | 'cubic' | 'bbr'
  /** The largest UDP payload to send. Defaults to `1200`. */
  maxPayloadSize?: number
  /** The number of datagrams to queue for sending and receiving. Defaults to `128`. */
  maxPendingDatagrams?: number
  /** The largest flow control window for the session, or `0` for the default. */
  maxWindow?: number
  /** The largest flow control window for a stream, or `0` for the default. */
  maxStreamWindow?: number
  /** The round trip time to assume before one is measured, in milliseconds, or `0` for the default. */
  initialRtt?: number
  /** Whether to send or accept early data when resuming a session. Defaults to `true`. */
  enableEarlyData?: boolean
  /** Whether to emit `'keylog'` events, for debugging. Defaults to `false`. */
  keylog?: boolean
  /** The key exchange groups to offer, separated by colons. Defaults to `constants.DEFAULT_GROUPS`. */
  groups?: string
  /**
   * The certificates to trust; when provided, only these are used for verification instead of the
   * bundled Mozilla root certificates.
   */
  ca?: QUICCredential | QUICCredential[]
}

/** Options for `connect()`. */
export interface QUICConnectOptions extends QUICSessionOptions {
  /** The application protocol to negotiate. Defaults to `'h3'`. */
  alpn?: string
  /**
   * The host name to send as SNI and verify the server certificate against; IP literals are
   * matched against the IP SANs of the certificate instead. Defaults to `'localhost'`.
   */
  servername?: string
  /** A ticket from a `'sessionticket'` event, to resume that session and send early data. */
  sessionTicket?: ArrayBufferView
  /**
   * How to verify the server. `'strict'` fails the handshake on an invalid certificate, `'auto'`
   * fails the session after the handshake unless `rejectUnauthorized` is `false`, and `'manual'`
   * leaves it to the caller to check `validationErrorCode` of `session.opened`. Defaults to
   * `'auto'`.
   */
  verifyPeer?: 'strict' | 'auto' | 'manual'
  /** Whether to fail the session if the certificate of the server is invalid. Defaults to `true`. */
  rejectUnauthorized?: boolean
  /** A certificate chain to present to the server. */
  certs?: QUICCredential | QUICCredential[]
  /** The private key of the certificate to present to the server. */
  keys?: QUICCredential | QUICCredential[]
  /** Whether to check that the key matches the certificate. Defaults to `false`. */
  verifyPrivateKey?: boolean
}

/** Options for `listen()`. */
export interface QUICListenOptions extends QUICSessionOptions {
  /** The application protocols to accept, in order of preference. Defaults to `['h3']`. */
  alpn?: string | string[]
  /**
   * The identities of the server by host name. The identity at `'*'` is used when the client sends
   * no host name or one without an identity of its own; without it, such sessions fail.
   */
  sni: Record<string, QUICIdentity>
  /** Whether to require a valid certificate from clients. Defaults to `false`. */
  verifyClient?: boolean
}

/** Options for closing a session. */
export interface QUICCloseOptions {
  /** The error code to send to the peer. Defaults to `0`. */
  code?: number | bigint
  /** Whether `code` is an application or a transport error code. */
  type?: 'application' | 'transport'
  /** The reason to send to the peer. Defaults to `''`. */
  reason?: string
}

/** Details of a completed handshake. */
export interface QUICHandshakeInfo {
  local: QUICSocketAddress
  remote: QUICSocketAddress
  /** The host name sent by the client. */
  servername: string
  /** The negotiated application protocol. */
  protocol: string
  cipher: string
  cipherVersion: string
  /** Why verification of the peer certificate failed, or `''` if it passed. */
  validationErrorReason: string
  /** The X.509 verification result, `0` if verification passed. */
  validationErrorCode: number
  earlyDataAttempted: boolean
  earlyDataAccepted: boolean
}

/** Statistics of an endpoint. Times are in nanoseconds from an arbitrary point. */
export interface QUICEndpointStats {
  createdAt: bigint
  destroyedAt: bigint
  bytesReceived: bigint
  bytesSent: bigint
  packetsReceived: bigint
  packetsSent: bigint
  serverSessions: bigint
  clientSessions: bigint
  /** The number of Initial packets refused while busy. A session may start with several. */
  serverBusyCount: bigint
  retryCount: bigint
  versionNegotiationCount: bigint
  /** The number of Initial packets refused by being busy or over a limit. */
  immediateCloseCount: bigint
}

/** Statistics of a session. Round trip times are in nanoseconds. */
export interface QUICSessionStats {
  bytesReceived: bigint
  bytesSent: bigint
  packetsReceived: bigint
  packetsSent: bigint
  packetsLost: bigint
  datagramsReceived: bigint
  datagramsSent: bigint
  datagramsLost: bigint
  cwnd: bigint
  smoothedRtt: bigint
  minRtt: bigint
  rttVar: bigint
}

/** Options for a stream. */
export interface QUICStreamOptions {
  /** The number of bytes to buffer for reading and writing. Defaults to `16384`. */
  highWaterMark?: number
}

/** Events emitted by a `QUICStream`. */
export interface QUICStreamEvents extends DuplexEvents {}

/**
 * A stream of a session. Destroying the stream aborts the directions that have not finished; the
 * code sent to the peer is the `errorCode` of an error from `errors.STREAM_ABORTED()`, or
 * `INTERNAL_ERROR` for any other error. A reset from the peer destroys the stream with a
 * `STREAM_RESET` error, and a request from the peer to stop sending with a `STREAM_STOPPED` error.
 */
export interface QUICStream<M extends QUICStreamEvents = QUICStreamEvents> extends Duplex<M> {
  /** The ID of the stream, or `null` while it is pending. */
  readonly id: bigint | null
  /** Whether the stream waits for the peer to allow more streams. */
  readonly pending: boolean
  readonly direction: 'bidi' | 'uni'
  /** Whether the stream was opened before the handshake completed, as early data. */
  readonly early: boolean
  readonly session: QUICSession

  /** Stop sending and have the peer discard what is in flight. */
  resetStream(code?: number | bigint): void
  /** Ask the peer to stop sending. */
  stopSending(code?: number | bigint): void
}

export class QUICStream {}

/** Events emitted by a `QUICSession`. */
export interface QUICSessionEvents {
  /** Emitted when the handshake completes. */
  handshake: [info: QUICHandshakeInfo]
  /** Emitted when the peer opens a stream. */
  stream: [stream: QUICStream]
  /** Emitted when a datagram arrives; `early` is whether it arrived as early data. */
  datagram: [datagram: Buffer, early: boolean]
  /** Emitted with a ticket to pass as `sessionTicket` to resume the session later. */
  sessionticket: [ticket: Buffer]
  /** Emitted with a line of TLS secrets in NSS key log format, if `keylog` is set. */
  keylog: [line: Buffer]
  /**
   * Emitted when the session fails. Server sessions that fail before their handshake completes
   * report the failure only through `opened`.
   */
  error: [err: Error]
  /** Emitted when the session closes. */
  close: []
}

/** A session between a client and a server. */
export interface QUICSession extends EventEmitter<QUICSessionEvents> {
  readonly endpoint: QUICEndpoint
  /** Resolves when the handshake completes, or rejects if it fails. */
  readonly opened: Promise<QUICHandshakeInfo>
  /** Resolves when the session closes, or rejects if it closes with an error. */
  readonly closed: Promise<void>
  readonly closing: boolean
  readonly destroyed: boolean
  readonly servername: string | undefined
  readonly alpnProtocol: string | undefined
  readonly path: { local: QUICSocketAddress; remote: QUICSocketAddress } | undefined
  /** The certificate of this side, in DER. */
  readonly certificate: Buffer | undefined
  /** The certificate of the peer, in DER. */
  readonly peerCertificate: Buffer | undefined
  /** The key exchange group agreed in the handshake. */
  readonly ephemeralKeyInfo: { type: 'ECDH'; name: string } | undefined
  /** The largest datagram the peer accepts, or `0` if it accepts none. */
  readonly maxDatagramSize: number
  /** The transport parameters of the peer, once known. */
  readonly remoteTransportParams: QUICRemoteTransportParams | undefined
  /** Statistics of the session, or `null` once it is destroyed. */
  readonly stats: QUICSessionStats | null

  /**
   * Open a stream in both directions. If the peer allows no more streams, the stream stays
   * pending until it does; writes are buffered meanwhile.
   */
  createBidirectionalStream(opts?: QUICStreamOptions): Promise<QUICStream>

  /** Open a stream for sending only. Pending like `createBidirectionalStream()`. */
  createUnidirectionalStream(opts?: QUICStreamOptions): Promise<QUICStream>

  /** Send an unreliable datagram. Returns whether it was queued. */
  sendDatagram(datagram: string, encoding?: BufferEncoding): boolean
  sendDatagram(datagram: ArrayBufferView): boolean

  /**
   * Close gracefully: refuse new streams, and close once the streams that are open have finished.
   * @param opts - The code sent to the peer is an application error code by default.
   */
  close(opts?: QUICCloseOptions): Promise<void>

  /**
   * Close at once, destroying all streams with `err`.
   * @param opts - The code sent to the peer defaults to that of `err`, as for streams, and is a
   * transport error code by default.
   */
  destroy(err?: Error | null, opts?: QUICCloseOptions): void

  [Symbol.asyncDispose](): Promise<void>
}

export class QUICSession {}

/** Events emitted by a `QUICEndpoint`. */
export interface QUICEndpointEvents {
  /** Emitted when a client starts a session, before its handshake completes. */
  session: [session: QUICSession]
  /** Emitted when the endpoint is destroyed with an error. */
  error: [err: Error]
  /** Emitted when the endpoint closes. */
  close: []
}

/** A UDP socket that sessions send and receive packets on, as a client, a server, or both. */
export interface QUICEndpoint extends EventEmitter<QUICEndpointEvents> {
  /** The local address, or `undefined` once destroyed. */
  readonly address: QUICSocketAddress | undefined
  /** Whether to refuse new sessions. */
  busy: boolean
  maxConnectionsPerHost: number
  maxConnectionsTotal: number
  readonly listening: boolean
  readonly closing: boolean
  readonly destroyed: boolean
  /** Resolves when the endpoint closes, or rejects if it is destroyed with an error. */
  readonly closed: Promise<void>
  readonly stats: QUICEndpointStats

  /**
   * Add identities by host name, or replace all but the one at `'*'`.
   * @param opts - Set `replace` to replace the existing identities. Defaults to `false`.
   */
  setSNIContexts(entries: Record<string, QUICIdentity>, opts?: { replace?: boolean }): void

  /** Refuse new sessions, and close once the sessions that are open have closed. */
  close(): Promise<void>

  /** Destroy all sessions with `err` and close at once. */
  destroy(err?: Error | null): void

  ref(): this
  unref(): this

  [Symbol.asyncDispose](): Promise<void>
}

export class QUICEndpoint {
  /** Create an endpoint and bind its socket. */
  constructor(opts?: QUICEndpointOptions)
}

/**
 * Start a session with the server at `address`. Unless `opts.endpoint` is an endpoint, a new one
 * is created, which closes once its last session has closed.
 */
export function connect(address: QUICAddress, opts?: QUICConnectOptions): Promise<QUICSession>

/**
 * Listen for sessions. Unless `opts.endpoint` is an endpoint, a new one is created.
 * @param onsession - Added as a listener for the `'session'` event of the endpoint.
 */
export function listen(
  onsession: (session: QUICSession) => void,
  opts: QUICListenOptions
): Promise<QUICEndpoint>

export function listen(opts: QUICListenOptions): Promise<QUICEndpoint>

/** Get the endpoints that are open. */
export function listEndpoints(): QUICEndpoint[]
