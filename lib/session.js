const EventEmitter = require('bare-events')
const binding = require('../binding')
const constants = require('./constants')
const errors = require('./errors')
const validate = require('./validate')
const QUICStream = require('./stream')
const { toSocketAddress } = require('./address')

const { wireCode, isAbort } = QUICStream

// The TLS alert for a certificate that failed verification, sent as a QUIC
// crypto error. See https://www.rfc-editor.org/rfc/rfc9001#section-4.8.
const BAD_CERTIFICATE = 0x100n + 42n

module.exports = class QUICSession extends EventEmitter {
  constructor(endpoint, id, server, opts = {}) {
    super()

    const { verifyPeer = 'auto', rejectUnauthorized = true } = opts

    this._endpoint = endpoint
    this._id = id
    this._server = server

    this._state = 0

    this._verify = !server && verifyPeer === 'auto' && rejectUnauthorized

    this._streams = new Map()
    this._pendingStreams = []
    this._lastPeerStream = [-1, -1]

    this._info = null
    this._closeOptions = null

    this._opened = Promise.withResolvers()
    this._opened.promise.catch(noop)

    this._closed = Promise.withResolvers()
    this._closed.promise.catch(noop)
  }

  get endpoint() {
    return this._endpoint
  }

  get opened() {
    return this._opened.promise
  }

  get closed() {
    return this._closed.promise
  }

  get closing() {
    return (this._state & constants.state.CLOSING) !== 0
  }

  get destroyed() {
    return (this._state & constants.state.CLOSED) !== 0
  }

  get servername() {
    return this._update().servername || undefined
  }

  get alpnProtocol() {
    return this._update().protocol || undefined
  }

  get path() {
    const info = this._update()

    if (info.local === undefined) return undefined

    return { local: toSocketAddress(info.local), remote: toSocketAddress(info.remote) }
  }

  get certificate() {
    return toBuffer(this._update().certificate)
  }

  get peerCertificate() {
    return toBuffer(this._update().peerCertificate)
  }

  get ephemeralKeyInfo() {
    const { group } = this._update()

    if (group === undefined) return undefined

    return { type: 'ECDH', name: group }
  }

  get maxDatagramSize() {
    return this._update().maxDatagramSize || 0
  }

  get remoteTransportParams() {
    if (this.destroyed) return undefined

    return binding.peerTransportParams(this._endpoint._handle, this._id) || undefined
  }

  get stats() {
    if (this.destroyed) return null

    return binding.sessionStats(this._endpoint._handle, this._id)
  }

  async createBidirectionalStream(opts = {}) {
    return this._createStream('bidi', opts)
  }

  async createUnidirectionalStream(opts = {}) {
    return this._createStream('uni', opts)
  }

  sendDatagram(datagram, encoding) {
    if (this.destroyed || this.closing) return false

    if (typeof datagram === 'string') datagram = Buffer.from(datagram, encoding)

    if (!ArrayBuffer.isView(datagram)) {
      throw errors.INVALID_ARGUMENT('Datagram must be a string, buffer or view')
    }

    const sent = binding.sendDatagram(this._endpoint._handle, this._id, datagram)

    this._endpoint._flushSoon()

    return sent
  }

  // Close gracefully: no new streams are opened, and the session closes once
  // the streams that are open have finished.
  close(opts = {}) {
    if (this.destroyed || this.closing) return this.closed

    this._closeOptions = closeOptions(opts)

    this._state |= constants.state.CLOSING

    for (const stream of this._pendingStreams) {
      stream.destroy(errors.INVALID_STATE('Session is closing'))
    }

    this._pendingStreams = []

    this._closeIfIdle()

    return this.closed
  }

  destroy(err, opts = {}) {
    if (this.destroyed) return

    let { code, type, reason = '' } = opts

    if (code === undefined) code = err ? wireCode(err) : constants.NO_ERROR

    if (type === undefined) type = isAbort(err) ? err.type : 'transport'

    this._sendClose(closeOptions({ code, type, reason }))

    this._finish(err || null)
  }

  async [Symbol.asyncDispose]() {
    await this.close()
  }

  _opening() {
    return (this._state & constants.state.OPENED) === 0
  }

  _update() {
    if (this._info === null || !this._info.established) {
      const info = this.destroyed ? null : binding.sessionInfo(this._endpoint._handle, this._id)

      if (info !== null) this._info = info
    }

    return this._info || {}
  }

  _createStream(direction, opts) {
    if (this.destroyed) throw errors.INVALID_STATE('Session is destroyed')
    if (this.closing) throw errors.INVALID_STATE('Session is closing')

    const stream = new QUICStream(this, null, direction, true, opts)

    if (!this._openStream(stream)) this._pendingStreams.push(stream)

    return stream
  }

  _openStream(stream) {
    const bidi = stream.direction === 'bidi'

    const id = binding.openStream(this._endpoint._handle, this._id, bidi)

    if (id < 0) return false

    this._streams.set(id, stream)

    stream._onopen(id)

    return true
  }

  _openPendingStreams() {
    this._pendingStreams = this._pendingStreams.filter(
      (stream) => !stream.destroyed && !this._openStream(stream)
    )
  }

  _sendClose({ code, type, reason }) {
    binding.sessionClose(
      this._endpoint._handle,
      this._id,
      type === 'application',
      code,
      Buffer.from(reason)
    )

    this._endpoint._flushSoon()
  }

  _closeIfIdle() {
    if (this.destroyed || !this.closing || this._streams.size > 0) return

    this._sendClose(this._closeOptions)
  }

  _finish(err) {
    if (this.destroyed) return

    this._state |= constants.state.CLOSED

    this._opened.reject(
      err || errors.CONNECTION_FAILED('Session closed before the handshake completed')
    )

    for (const stream of [...this._pendingStreams, ...this._streams.values()]) {
      stream.destroy(err || undefined)
    }

    this._pendingStreams = []
    this._streams.clear()

    this._endpoint._onsessionclose(this)

    // Anyone can start a handshake with a server, so a failed one is not an
    // error of the server. It is still reported through `opened`.
    if (err && this._server && (this._state & constants.state.OPENED) === 0) err = null

    if (err) {
      this._closed.reject(err)

      this.emit('error', err)
    } else {
      this._closed.resolve()
    }

    this.emit('close')
  }

  _onstreamclose(stream) {
    if (stream._id !== null && this._streams.get(stream._id) === stream) {
      this._streams.delete(stream._id)
    }

    this._closeIfIdle()
  }

  _onevent(type, id, code, flags, data) {
    switch (type) {
      case constants.event.HANDSHAKE:
        return this._onhandshake()
      case constants.event.CLOSE:
        return this._onclose(code, flags, data)
      case constants.event.STREAMS_AVAILABLE:
        return this._openPendingStreams()
      case constants.event.DATAGRAM:
        return this.emit(
          'datagram',
          Buffer.from(data),
          (flags & constants.flags.DATAGRAM_EARLY) !== 0
        )
      case constants.event.SESSION_TICKET:
        return this.emit('sessionticket', Buffer.from(data))
      case constants.event.KEYLOG:
        return this.emit('keylog', Buffer.from(data))
    }

    const stream =
      type === constants.event.STREAM_READABLE ? this._peerStream(id) : this._streams.get(id)

    if (stream === undefined) return

    switch (type) {
      case constants.event.STREAM_READABLE:
        return stream._onreadable()
      case constants.event.STREAM_DRAIN:
        return stream._ondrain()
      case constants.event.STREAM_END:
        return stream._onend()
      case constants.event.STREAM_RESET:
        return stream._onreset(code)
      case constants.event.STREAM_STOP_SENDING:
        return stream._onstopsending(code)
    }
  }

  // Look up the stream with `id`, creating it if the peer just opened it.
  _peerStream(id) {
    const stream = this._streams.get(id)

    if (stream !== undefined) return stream

    // The lowest bit of a stream ID is set for streams the server opened,
    // and the second lowest for unidirectional streams.
    const local = (id & 0x1) === (this._server ? 1 : 0)
    const uni = (id & 0x2) !== 0

    if (local || this.destroyed || id <= this._lastPeerStream[uni ? 1 : 0]) return undefined

    this._lastPeerStream[uni ? 1 : 0] = id

    const created = new QUICStream(this, id, uni ? 'uni' : 'bidi', false)

    this._streams.set(id, created)

    this.emit('stream', created)

    return created
  }

  _onhandshake() {
    this._state |= constants.state.OPENED

    const info = this._update()

    const handshake = {
      local: toSocketAddress(info.local),
      remote: toSocketAddress(info.remote),
      servername: info.servername,
      protocol: info.protocol,
      cipher: info.cipher,
      cipherVersion: info.cipherVersion,
      validationErrorReason: info.validationErrorReason,
      validationErrorCode: info.validationErrorCode,
      earlyDataAttempted: info.earlyDataAttempted,
      earlyDataAccepted: info.earlyDataAccepted
    }

    if (this._verify && info.validationErrorCode !== 0) {
      const err = errors.CERTIFICATE_INVALID(info.validationErrorReason, BAD_CERTIFICATE)

      this._sendClose({ code: BAD_CERTIFICATE, type: 'transport', reason: '' })

      return this._finish(err)
    }

    this._opened.resolve(handshake)

    this.emit('handshake', handshake)

    this._openPendingStreams()
  }

  _onclose(code, flags, reason) {
    let err = null

    const application = (flags & constants.flags.CLOSE_APPLICATION) !== 0
    const peer = (flags & constants.flags.CLOSE_PEER) !== 0

    if (code !== constants.NO_ERROR) {
      const message =
        (reason ? Buffer.from(reason).toString() : '') || `Session closed with code ${code}`

      err = application
        ? errors.APPLICATION_ERROR(message, code)
        : errors.TRANSPORT_ERROR(message, code)
    } else if ((this._state & constants.state.OPENED) === 0) {
      err =
        flags & constants.flags.CLOSE_IDLE
          ? errors.HANDSHAKE_TIMEOUT()
          : errors.CONNECTION_FAILED(peer ? 'Peer closed the session' : 'Connection failed')
    }

    this._finish(err)
  }
}

function closeOptions(opts) {
  const { code = constants.NO_ERROR, type = 'application', reason = '' } = opts

  return {
    code: validate.errorCode(code, 'options.code'),
    type: validate.errorType(type),
    reason: validate.string(reason, 'options.reason')
  }
}

function toBuffer(data) {
  return data === undefined ? undefined : Buffer.from(data)
}

function noop() {}
