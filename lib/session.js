const EventEmitter = require('bare-events')
const binding = require('../binding')
const constants = require('./constants')
const errors = require('./errors')
const validate = require('./validate')
const options = require('./options')
const QUICStream = require('./stream')
const { toSocketAddress } = require('./address')

const { wireCode, isAbort } = QUICStream

// The TLS alert for a certificate that failed verification, sent as a QUIC
// crypto error. See https://www.rfc-editor.org/rfc/rfc9001#section-4.8.
const BAD_CERTIFICATE = 0x100n + 42n

module.exports = class QUICSession extends EventEmitter {
  constructor(endpoint, id, server, opts = {}, http3 = false) {
    super()

    const { verifyPeer = 'auto', rejectUnauthorized = true } = opts

    this._endpoint = endpoint
    this._id = id
    this._server = server
    this._opts = opts

    // Clients offer a single protocol, and so know it from the start.
    this._http3Offered = http3

    this._state = 0

    this._verify = !server && verifyPeer === 'auto' && rejectUnauthorized

    this._streams = new Map()
    this._pendingStreams = []
    this._lastPeerStream = [-1, -1]
    this._goaway = false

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

  get applicationOptions() {
    return options.application(this._opts.application)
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
    // The peer processes no more requests after GOAWAY.
    if (this._goaway && !this._server) {
      throw errors.INVALID_STATE('Session received GOAWAY')
    }

    return this._createStream('bidi', opts)
  }

  async createUnidirectionalStream(opts = {}) {
    if (this._http3) {
      throw errors.NOT_SUPPORTED('HTTP/3 reserves unidirectional streams for itself')
    }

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

    this._closeOptions = closeOptions(opts, this._codes)

    this._state |= constants.state.CLOSING

    // Starts the graceful close of HTTP/3, if the session speaks it.
    binding.sessionShutdown(this._endpoint._handle, this._id)

    this._endpoint._flushSoon()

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

    const codes = this._codes

    if (code === undefined) code = err ? wireCode(err, codes) : codes.NO_ERROR

    if (type === undefined) type = isAbort(err) ? err.type : codes.type

    this._sendClose(closeOptions({ code, type, reason }, codes))

    this._finish(err || null)
  }

  async [Symbol.asyncDispose]() {
    await this.close()
  }

  _opening() {
    return (this._state & constants.state.OPENED) === 0
  }

  get _http3() {
    return this._server ? this.alpnProtocol === 'h3' : this._http3Offered
  }

  // The codes of a graceful close and of an internal error, which HTTP/3
  // defines its own of.
  get _codes() {
    return this._http3 ? HTTP3_CODES : QUIC_CODES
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
    if (err && this._server && this._opening()) err = null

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
      case constants.event.GOAWAY:
        return this._ongoaway(id)
      case constants.event.SETTINGS:
        return this._onsettings(data)
    }

    let stream = this._streams.get(id)

    if (stream === undefined) {
      if (type !== constants.event.STREAM_READABLE && type !== constants.event.STREAM_HEADERS) {
        return
      }

      stream = this._peerStream(id)

      if (stream === undefined) return

      // The headers that open a request are there when the stream is emitted.
      if (type === constants.event.STREAM_HEADERS) stream._onheaders(data, flags)

      this.emit('stream', stream)

      if (type === constants.event.STREAM_READABLE) stream._onreadable()

      return
    }

    switch (type) {
      case constants.event.STREAM_READABLE:
        return stream._onreadable()
      case constants.event.STREAM_HEADERS:
        return stream._onheaders(data, flags)
      case constants.event.STREAM_WANT_TRAILERS:
        return stream._onwanttrailers()
      case constants.event.STREAM_DRAIN:
        return stream._ondrain()
      case constants.event.STREAM_END:
        return stream._onend()
      case constants.event.STREAM_RESET:
        return stream._onreset(code)
      case constants.event.STREAM_STOP_SENDING:
        return stream._onstopsending(code)
      case constants.event.STREAM_REOPENED:
        return this._onstreamreopened(stream, Number(code))
    }
  }

  _ongoaway(id) {
    if (!this._goaway && !this._server) {
      this._goaway = true

      for (const stream of this._pendingStreams) {
        stream.destroy(errors.INVALID_STATE('Session received GOAWAY'))
      }

      this._pendingStreams = []
    }

    this.emit('goaway', BigInt(id))
  }

  _onsettings(data) {
    const values = new BigUint64Array(data)

    this.emit('application', {
      maxFieldSectionSize: values[0],
      qpackMaxDTableCapacity: values[1],
      qpackBlockedStreams: values[2],
      enableConnectProtocol: values[3] !== 0n,
      enableDatagrams: values[4] !== 0n
    })
  }

  // A stream sent as early data that the server rejected is sent again under
  // a new ID.
  _onstreamreopened(stream, id) {
    this._streams.delete(stream._id)
    this._streams.set(id, stream)

    stream._id = id
    stream._early = false
  }

  // Create the stream with `id` if the peer just opened it.
  _peerStream(id) {
    // The lowest bit of a stream ID is set for streams the server opened,
    // and the second lowest for unidirectional streams.
    const local = (id & 0x1) === (this._server ? 1 : 0)
    const uni = (id & 0x2) !== 0

    if (local || this.destroyed || id <= this._lastPeerStream[uni ? 1 : 0]) return undefined

    this._lastPeerStream[uni ? 1 : 0] = id

    const created = new QUICStream(this, id, uni ? 'uni' : 'bidi', false)

    this._streams.set(id, created)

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

    const graceful = code === constants.NO_ERROR || (application && code === this._codes.NO_ERROR)

    if (!graceful) {
      const message =
        (reason ? Buffer.from(reason).toString() : '') || `Session closed with code ${code}`

      err = application
        ? errors.APPLICATION_ERROR(message, code)
        : errors.TRANSPORT_ERROR(message, code)
    } else if (this._opening()) {
      err =
        flags & constants.flags.CLOSE_IDLE
          ? errors.HANDSHAKE_TIMEOUT()
          : errors.CONNECTION_FAILED(peer ? 'Peer closed the session' : 'Connection failed')
    }

    this._finish(err)
  }
}

const QUIC_CODES = {
  type: 'transport',
  NO_ERROR: constants.NO_ERROR,
  INTERNAL_ERROR: constants.INTERNAL_ERROR
}

const HTTP3_CODES = {
  type: 'application',
  NO_ERROR: constants.H3_NO_ERROR,
  INTERNAL_ERROR: constants.H3_INTERNAL_ERROR
}

function closeOptions(opts, codes) {
  const { code = codes.NO_ERROR, type = 'application', reason = '' } = opts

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
