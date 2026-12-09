/**
 * An error produced by a failed QUIC operation; `code` identifies the failure. Errors that relate
 * to the wire carry the QUIC `errorCode` and whether it is an `'application'` or a `'transport'`
 * error code.
 */
declare class QUICError extends Error {
  readonly code: string
  readonly errorCode: bigint
  readonly type: 'application' | 'transport'

  /** An argument was of the wrong type or out of range. */
  static INVALID_ARGUMENT(msg: string): QUICError

  /** The operation is not possible in the current state. */
  static INVALID_STATE(msg: string): QUICError

  /** The operation is not supported. */
  static NOT_SUPPORTED(msg: string): QUICError

  /** The endpoint is closing or closed. */
  static ENDPOINT_CLOSED(msg?: string): QUICError

  /** The session closed before its handshake completed. */
  static CONNECTION_FAILED(msg?: string): QUICError

  /** The handshake did not complete before the idle timeout. */
  static HANDSHAKE_TIMEOUT(msg?: string): QUICError

  /** The certificate of the peer failed verification. */
  static CERTIFICATE_INVALID(msg: string, errorCode: bigint): QUICError

  /** The session closed with a transport error. */
  static TRANSPORT_ERROR(msg: string, errorCode: bigint): QUICError

  /** The session closed with an application error. */
  static APPLICATION_ERROR(msg: string, errorCode: bigint): QUICError

  /**
   * Create an error to destroy a stream or session with, sending `errorCode` to the peer.
   * @param errorCode - Between `0` and `2^62 - 1`. Defaults to `0`.
   * @param type - Defaults to `'application'`.
   */
  static STREAM_ABORTED(
    msg?: string,
    errorCode?: number | bigint,
    type?: 'application' | 'transport'
  ): QUICError

  /** The peer reset the stream. */
  static STREAM_RESET(msg: string, errorCode: bigint): QUICError

  /** The peer asked to stop sending on the stream. */
  static STREAM_STOPPED(msg: string, errorCode: bigint): QUICError
}

export = QUICError
