module.exports = class QUICError extends Error {
  constructor(msg, fn = QUICError, code = fn.name, errorCode = 0n, type = 'application') {
    super(`${code}: ${msg}`)
    this.code = code
    this.errorCode = errorCode
    this.type = type

    if (Error.captureStackTrace) Error.captureStackTrace(this, fn)
  }

  get name() {
    return 'QUICError'
  }

  static INVALID_ARGUMENT(msg) {
    return new QUICError(msg, QUICError.INVALID_ARGUMENT)
  }

  static INVALID_STATE(msg) {
    return new QUICError(msg, QUICError.INVALID_STATE)
  }

  static NOT_SUPPORTED(msg) {
    return new QUICError(msg, QUICError.NOT_SUPPORTED)
  }

  static ENDPOINT_CLOSED(msg = 'Endpoint is closed') {
    return new QUICError(msg, QUICError.ENDPOINT_CLOSED)
  }

  static CONNECTION_FAILED(msg = 'Connection failed') {
    return new QUICError(msg, QUICError.CONNECTION_FAILED, undefined, 0n, 'transport')
  }

  static HANDSHAKE_TIMEOUT(msg = 'Handshake timed out') {
    return new QUICError(msg, QUICError.HANDSHAKE_TIMEOUT, undefined, 0n, 'transport')
  }

  static CERTIFICATE_INVALID(msg, errorCode) {
    return new QUICError(msg, QUICError.CERTIFICATE_INVALID, undefined, errorCode, 'transport')
  }

  static TRANSPORT_ERROR(msg, errorCode) {
    return new QUICError(msg, QUICError.TRANSPORT_ERROR, undefined, errorCode, 'transport')
  }

  static APPLICATION_ERROR(msg, errorCode) {
    return new QUICError(msg, QUICError.APPLICATION_ERROR, undefined, errorCode)
  }

  // An error to abort a stream or session with, carrying the code to send to
  // the peer.
  static STREAM_ABORTED(msg = 'Stream aborted', errorCode = 0n, type = 'application') {
    // Required here, as the validation module depends on this one.
    const validate = require('./validate')

    errorCode = validate.errorCode(errorCode, 'Error code')
    type = validate.errorType(type)

    return new QUICError(msg, QUICError.STREAM_ABORTED, undefined, errorCode, type)
  }

  static STREAM_RESET(msg, errorCode) {
    return new QUICError(msg, QUICError.STREAM_RESET, undefined, errorCode)
  }

  static STREAM_STOPPED(msg, errorCode) {
    return new QUICError(msg, QUICError.STREAM_STOPPED, undefined, errorCode)
  }
}
