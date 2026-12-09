const { Duplex } = require('bare-stream')
const binding = require('../binding')
const constants = require('./constants')
const errors = require('./errors')
const validate = require('./validate')
const headers = require('./headers')

module.exports = class QUICStream extends Duplex {
  constructor(session, id, direction, local, opts = {}) {
    const { highWaterMark } = opts

    super({ eagerOpen: true, highWaterMark })

    this._session = session
    this._id = id
    this._direction = direction
    this._early = id !== null && session._opening()

    this._state = 0

    this._readable = direction === 'bidi' || !local
    this._writable = direction === 'bidi' || local

    this._pendingOpen = null
    this._pendingWrite = null
    this._pendingFinal = null

    this._headers = undefined
    this._headersSent = false
    this._pendingHeaders = null
    this._pendingTrailers = null
    this._terminal = false
    this._priority = { level: 'default', incremental: false }

    if (!this._readable) this.push(null)
    if (!this._writable) this.end()
  }

  get id() {
    return this._id === null ? null : BigInt(this._id)
  }

  get pending() {
    return this._id === null
  }

  get direction() {
    return this._direction
  }

  get early() {
    return this._early
  }

  get session() {
    return this._session
  }

  get headers() {
    return this._headers
  }

  get pendingTrailers() {
    return this._pendingTrailers
  }

  set pendingTrailers(value) {
    if (value !== null && typeof value !== 'object') {
      throw errors.INVALID_ARGUMENT('pendingTrailers must be an object or null')
    }

    this._pendingTrailers = value
  }

  get priority() {
    if (this._session._server && this._id !== null && this._session._http3) {
      const value = binding.streamPriority(
        this._session._endpoint._handle,
        this._session._id,
        this._id
      )

      if (value !== null) return { level: priorityLevel(value & 7), incremental: (value & 8) !== 0 }
    }

    return { ...this._priority }
  }

  sendHeaders(fields, opts = {}) {
    const { terminal = false } = opts

    validate.boolean(terminal, 'options.terminal')

    this._checkHeaders()

    if (this._headersSent) throw errors.INVALID_STATE('Headers were already sent')

    let encoded = headers.encode(fields, 'headers')

    const { level, incremental } = this._priority

    if (
      !this._session._server &&
      (level !== 'default' || incremental) &&
      !hasField(fields, 'priority')
    ) {
      encoded = Buffer.concat([
        encoded,
        headers.encode({ priority: priorityField(this._priority) })
      ])
    }

    this._headersSent = true
    this._terminal = terminal

    if (this._id === null) this._pendingHeaders = encoded
    else this._sendHeaders(constants.headers.INITIAL, encoded)

    if (terminal) this.end()

    return true
  }

  sendInformationalHeaders(fields) {
    this._checkHeaders()

    if (!this._session._server) {
      throw errors.INVALID_STATE('Only servers send informational headers')
    }

    if (this._headersSent) throw errors.INVALID_STATE('Headers were already sent')

    return this._sendHeaders(constants.headers.INFORMATIONAL, headers.encode(fields, 'headers'))
  }

  sendTrailers(fields) {
    this._checkHeaders()

    if (!this._headersSent || this._id === null) {
      throw errors.INVALID_STATE('Trailers must follow the headers')
    }

    const sent = this._sendHeaders(constants.headers.TRAILING, headers.encode(fields, 'trailers'))

    this._continueFinal(null)

    return sent
  }

  setPriority(opts = {}) {
    const { level = 'default', incremental = false } = opts

    validate.oneOf(level, 'options.level', Object.keys(constants.priority))
    validate.boolean(incremental, 'options.incremental')

    this._checkHeaders()

    this._priority = { level, incremental }

    // A client sends the priority with its headers until they are sent.
    if (this._id === null || (!this._session._server && !this._headersSent)) return

    binding.streamSetPriority(
      this._session._endpoint._handle,
      this._session._id,
      this._id,
      constants.priority[level],
      incremental
    )

    this._session._endpoint._flushSoon()
  }

  resetStream(code = 0n) {
    code = validate.errorCode(code, 'Code')

    if (this._id === null || !this._writable || this._state & constants.state.ENDED) return

    this._shutdown(false, code)
  }

  stopSending(code = 0n) {
    code = validate.errorCode(code, 'Code')

    if (this._id === null || !this._readable) return

    this._shutdown(true, code)
  }

  _checkHeaders() {
    if (!this._session._http3) {
      throw errors.NOT_SUPPORTED('Headers are only supported by HTTP/3 sessions')
    }
  }

  _sendHeaders(kind, encoded) {
    const sent = binding.streamSendHeaders(
      this._session._endpoint._handle,
      this._session._id,
      this._id,
      kind,
      encoded,
      kind === constants.headers.INITIAL && this._terminal
    )

    this._session._endpoint._flushSoon()

    return sent
  }

  _open(cb) {
    if (this._id !== null) return cb(null)

    this._pendingOpen = cb
  }

  _read() {
    this._state |= constants.state.READING

    this._pull()
  }

  _writev(batch, cb) {
    const status = binding.streamWrite(
      this._session._endpoint._handle,
      this._session._id,
      this._id,
      batch.map(toChunk),
      0
    )

    this._session._endpoint._flushSoon()

    if (status < 0) return cb(errors.INVALID_STATE('Stream is not writable'))

    if (status === 0) return cb(null)

    this._pendingWrite = cb
  }

  _final(cb) {
    if (!this._writable) return cb(null)

    this._state |= constants.state.ENDED

    if (!this._terminal) {
      let flags = constants.flags.WRITE_END

      if (this._pendingTrailers !== null) {
        this.sendTrailers(this._pendingTrailers)
      } else if (this.listenerCount('wanttrailers') > 0) {
        flags |= constants.flags.WRITE_TRAILERS
      }

      binding.streamWrite(this._session._endpoint._handle, this._session._id, this._id, [], flags)

      this._session._endpoint._flushSoon()

      // The writable side only finishes once the trailers are sent.
      if (flags & constants.flags.WRITE_TRAILERS) {
        this._pendingFinal = cb
        return
      }
    }

    cb(null)
  }

  _destroy(err, cb) {
    if (this._id !== null) {
      const codes = this._session._codes
      const code = err ? wireCode(err, codes) : codes.NO_ERROR

      if (this._writable && (this._state & constants.state.ENDED) === 0) this._shutdown(false, code)

      if (this._readable && (this._state & constants.state.CLOSED) === 0) this._shutdown(true, code)
    }

    this._continueOpen(err || errors.INVALID_STATE('Stream was destroyed before it was opened'))
    this._continueWrite(err)
    this._continueFinal(err)

    this._session._onstreamclose(this)

    cb(err)
  }

  _shutdown(read, code) {
    if (read) this._state |= constants.state.CLOSED
    else this._state |= constants.state.ENDED

    binding.streamShutdown(this._session._endpoint._handle, this._session._id, this._id, read, code)

    this._session._endpoint._flushSoon()
  }

  _pull() {
    if (this._id === null) return

    while (this._state & constants.state.READING) {
      const data = binding.streamRead(this._session._endpoint._handle, this._session._id, this._id)

      if (data === null) break

      if (this.push(Buffer.from(data)) === false) {
        this._state &= ~constants.state.READING
      }
    }

    // Reading returns flow control credit to the peer and may queue events,
    // such as the end of the stream, that a flush delivers.
    this._session._endpoint._flushSoon()
  }

  _continueOpen(err) {
    if (this._pendingOpen === null) return
    const cb = this._pendingOpen
    this._pendingOpen = null
    cb(err)
  }

  _continueFinal(err) {
    if (this._pendingFinal === null) return
    const cb = this._pendingFinal
    this._pendingFinal = null
    cb(err)
  }

  _continueWrite(err) {
    if (this._pendingWrite === null) return
    const cb = this._pendingWrite
    this._pendingWrite = null
    cb(err)
  }

  _onopen(id) {
    this._id = id
    this._early = this._session._opening()

    if (this._pendingHeaders !== null) {
      this._sendHeaders(constants.headers.INITIAL, this._pendingHeaders)

      this._pendingHeaders = null
    }

    this._continueOpen(null)
  }

  _onreadable() {
    if (this._state & constants.state.READING) this._pull()
  }

  _onend() {
    this._state |= constants.state.CLOSED

    this.push(null)
  }

  _ondrain() {
    this._continueWrite(null)
  }

  _onreset(code) {
    this._state |= constants.state.CLOSED

    this.destroy(errors.STREAM_RESET(`Stream was reset by the peer with code ${code}`, code))
  }

  // The first block is the initial headers, unless it has a 1xx status, which
  // makes it informational.
  _onheaders(data, flags) {
    const fields = headers.decode(data)

    if (flags === constants.headers.TRAILING) return this.emit('trailers', fields)

    if (this._headers === undefined && /^1\d\d$/.test(fields[':status'])) {
      return this.emit('info', fields)
    }

    this._headers = fields

    this.emit('headers', fields)
  }

  _onwanttrailers() {
    if (this._pendingTrailers !== null) this.sendTrailers(this._pendingTrailers)
    else this.emit('wanttrailers')
  }

  _onstopsending(code) {
    this._state |= constants.state.ENDED

    this.destroy(errors.STREAM_STOPPED(`Peer stopped reading with code ${code}`, code))
  }
}

// The code to abort a stream or session with for `err`: the code of an error
// made for the purpose, or the internal error of `codes` for anything else.
function wireCode(err, codes) {
  return isAbort(err) ? err.errorCode : codes.INTERNAL_ERROR
}

function isAbort(err) {
  return err instanceof errors && err.code === 'STREAM_ABORTED'
}

module.exports.wireCode = wireCode
module.exports.isAbort = isAbort

function priorityLevel(urgency) {
  if (urgency < constants.priority.default) return 'high'
  if (urgency > constants.priority.default) return 'low'
  return 'default'
}

function hasField(fields, name) {
  return Object.keys(fields).some((key) => key.toLowerCase() === name)
}

// A Priority field value, as of RFC 9218.
function priorityField({ level, incremental }) {
  return `u=${constants.priority[level]}` + (incremental ? ', i' : '')
}

function toChunk({ chunk }) {
  return typeof chunk === 'string' ? Buffer.from(chunk) : chunk
}
