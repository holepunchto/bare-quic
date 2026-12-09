const EventEmitter = require('bare-events')
const binding = require('../binding')
const constants = require('./constants')
const errors = require('./errors')
const options = require('./options')
const validate = require('./validate')
const address = require('./address')
const QUICSession = require('./session')

const endpoints = new Set()

module.exports = exports = class QUICEndpoint extends EventEmitter {
  constructor(opts = {}) {
    super()

    const {
      address: local = '0.0.0.0:0',
      ipv6Only = false,
      reusePort = false,
      udpReceiveBufferSize = 0,
      udpSendBufferSize = 0,
      udpTTL = 0,
      maxConnectionsPerHost = 0,
      maxConnectionsTotal = 0,
      validateAddress = true,
      retryTokenExpiration = 10
    } = opts

    const { address: ip, port, family } = address.parse(local, 'options.address', { port: 0 })

    validate.boolean(ipv6Only, 'options.ipv6Only')
    validate.boolean(reusePort, 'options.reusePort')
    validate.boolean(validateAddress, 'options.validateAddress')

    this._state = 0
    this._busy = false
    this._maxConnectionsPerHost = validate.integer(
      maxConnectionsPerHost,
      'options.maxConnectionsPerHost',
      0,
      0xffffffff
    )
    this._maxConnectionsTotal = validate.integer(
      maxConnectionsTotal,
      'options.maxConnectionsTotal',
      0,
      0xffffffff
    )
    this._validateAddress = validateAddress
    this._retryTokenExpiration = validate.integer(
      retryTokenExpiration,
      'options.retryTokenExpiration',
      1,
      0xffffffff
    )

    this._sessions = new Map()
    this._server = null
    this._implicit = false
    this._flushing = false
    this._error = null

    this._createdAt = binding.hrtime()
    this._destroyedAt = 0n

    this._closed = Promise.withResolvers()
    this._closed.promise.catch(noop)

    let flags = 0

    if (ipv6Only) flags |= constants.bind.IPV6ONLY
    if (reusePort) flags |= constants.bind.REUSEPORT

    this._handle = binding.init(this, this._onevent, this._onclose)

    try {
      this._address = binding.bind(
        this._handle,
        port,
        ip,
        family,
        flags,
        validate.integer(udpReceiveBufferSize, 'options.udpReceiveBufferSize', 0, 0x7fffffff),
        validate.integer(udpSendBufferSize, 'options.udpSendBufferSize', 0, 0x7fffffff),
        validate.integer(udpTTL, 'options.udpTTL', 0, 255)
      )
    } catch (err) {
      binding.close(this._handle)

      throw err
    }

    this._updateLimits()

    endpoints.add(this)
  }

  get address() {
    if (this.destroyed) return undefined

    return address.toSocketAddress(this._address)
  }

  get busy() {
    return this._busy
  }

  set busy(value) {
    this._busy = validate.boolean(value, 'busy')

    this._updateLimits()
  }

  get maxConnectionsPerHost() {
    return this._maxConnectionsPerHost
  }

  set maxConnectionsPerHost(value) {
    this._maxConnectionsPerHost = validate.integer(value, 'maxConnectionsPerHost', 0, 0xffffffff)

    this._updateLimits()
  }

  get maxConnectionsTotal() {
    return this._maxConnectionsTotal
  }

  set maxConnectionsTotal(value) {
    this._maxConnectionsTotal = validate.integer(value, 'maxConnectionsTotal', 0, 0xffffffff)

    this._updateLimits()
  }

  get listening() {
    return this._server !== null && !this.closing
  }

  get closing() {
    return (this._state & constants.state.CLOSING) !== 0
  }

  get destroyed() {
    return (this._state & constants.state.CLOSED) !== 0
  }

  get closed() {
    return this._closed.promise
  }

  get stats() {
    return {
      createdAt: this._createdAt,
      destroyedAt: this._destroyedAt,
      ...binding.endpointStats(this._handle)
    }
  }

  setSNIContexts(entries, opts = {}) {
    if (this._server === null) throw errors.INVALID_STATE('Endpoint is not listening')

    const { replace = false } = opts

    validate.boolean(replace, 'options.replace')

    const next = replace ? new Map() : new Map(this._server.context.entries)

    for (const [name, entry] of Object.entries(entries)) {
      if (name === '*') throw errors.NOT_SUPPORTED('The default identity cannot be replaced')

      next.set(name.toLowerCase(), options.identity(entry, `entries['${name}']`))
    }

    options.setSNI(this._server.context, next)
  }

  close() {
    if (this.closing) return this.closed

    this._state |= constants.state.CLOSING

    this._updateLimits()

    this._closeIfIdle()

    return this.closed
  }

  destroy(err) {
    if (this.destroyed) return

    this._state |= constants.state.CLOSING

    this._error = err || null

    for (const session of this._sessions.values()) session.destroy(err)

    this._close()
  }

  ref() {
    if (!this.destroyed) binding.ref(this._handle, true)

    return this
  }

  unref() {
    if (!this.destroyed) binding.ref(this._handle, false)

    return this
  }

  async [Symbol.asyncDispose]() {
    await this.close()
  }

  _listen(onsession, opts) {
    if (this.closing) throw errors.ENDPOINT_CLOSED()
    if (this._server !== null) throw errors.INVALID_STATE('Endpoint is already listening')

    const context = options.serverTLS(opts)
    const params = options.transportParams(opts.transportParams)

    binding.listen(
      this._handle,
      context.tls,
      options.config(opts, params),
      this._validateAddress,
      this._retryTokenExpiration
    )

    this._server = { context, opts }

    if (onsession) this.on('session', onsession)
  }

  _connect(peer, opts) {
    if (this.closing) throw errors.ENDPOINT_CLOSED()

    const { servername = 'localhost', sessionTicket } = opts

    validate.string(servername, 'options.servername')

    if (sessionTicket !== undefined && !ArrayBuffer.isView(sessionTicket)) {
      throw errors.INVALID_ARGUMENT('options.sessionTicket must be a buffer or view')
    }

    const tls = options.clientTLS(opts)
    const params = options.transportParams(opts.transportParams)
    const http3 = (opts.alpn || options.DEFAULT_ALPN) === 'h3'

    const id = binding.connect(
      this._handle,
      tls,
      options.config(opts, params),
      peer.port,
      peer.address,
      peer.family,
      servername,
      sessionTicket,
      http3
    )

    const session = new QUICSession(this, id, false, opts)

    session._http3Offered = http3

    // The context must outlive the sessions created from it.
    session._tls = tls

    this._sessions.set(id, session)

    this._flushSoon()

    return session
  }

  _flushSoon() {
    if (this._flushing || this.destroyed) return

    this._flushing = true

    queueMicrotask(() => {
      this._flushing = false

      if (!this.destroyed) binding.flush(this._handle)
    })
  }

  _updateLimits() {
    if (this.destroyed) return

    binding.setLimits(
      this._handle,
      this._busy || this.closing,
      this._maxConnectionsPerHost,
      this._maxConnectionsTotal
    )
  }

  _closeIfIdle() {
    if (this.closing && this._sessions.size === 0) this._close()
  }

  _close() {
    if (this.destroyed) return

    this._state |= constants.state.CLOSED

    this._destroyedAt = binding.hrtime()

    endpoints.delete(this)

    binding.close(this._handle)
  }

  _onsessionclose(session) {
    this._sessions.delete(session._id)

    if (this._implicit && this._sessions.size === 0) this.close()
    else this._closeIfIdle()
  }

  _onevent(type, id, stream, code, flags, data) {
    let session = this._sessions.get(id)

    if (session === undefined) {
      if (type === constants.event.SESSION && this._server !== null && !this.closing) {
        session = new QUICSession(this, id, true, this._server.opts)

        this._sessions.set(id, session)

        this.emit('session', session)
      }

      return
    }

    session._onevent(type, stream, code, flags, data)
  }

  _onclose() {
    const err = this._error

    if (err) {
      this._closed.reject(err)

      this.emit('error', err)
    } else {
      this._closed.resolve()
    }

    this.emit('close')
  }
}

exports.list = function list() {
  return [...endpoints]
}

function noop() {}
