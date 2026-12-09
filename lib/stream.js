const { Duplex } = require('bare-stream')
const binding = require('../binding')
const constants = require('./constants')
const errors = require('./errors')
const validate = require('./validate')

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
      false
    )

    this._session._endpoint._flushSoon()

    if (status < 0) return cb(errors.INVALID_STATE('Stream is not writable'))

    if (status === 0) return cb(null)

    this._pendingWrite = cb
  }

  _final(cb) {
    if (this._writable) {
      this._state |= constants.state.ENDED

      binding.streamWrite(this._session._endpoint._handle, this._session._id, this._id, [], true)

      this._session._endpoint._flushSoon()
    }

    cb(null)
  }

  _destroy(err, cb) {
    if (this._id !== null) {
      const code = err ? wireCode(err) : constants.NO_ERROR

      if (this._writable && (this._state & constants.state.ENDED) === 0) this._shutdown(false, code)

      if (this._readable && (this._state & constants.state.CLOSED) === 0) this._shutdown(true, code)
    }

    this._continueOpen(err || errors.INVALID_STATE('Stream was destroyed before it was opened'))
    this._continueWrite(err)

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

  _continueWrite(err) {
    if (this._pendingWrite === null) return
    const cb = this._pendingWrite
    this._pendingWrite = null
    cb(err)
  }

  _onopen(id) {
    this._id = id
    this._early = this._session._opening()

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

  _onstopsending(code) {
    this._state |= constants.state.ENDED

    this.destroy(errors.STREAM_STOPPED(`Peer stopped reading with code ${code}`, code))
  }
}

// The code to abort a stream or session with for `err`: the code of an error
// made for the purpose, or `INTERNAL_ERROR` for anything else.
function wireCode(err) {
  return isAbort(err) ? err.errorCode : constants.INTERNAL_ERROR
}

function isAbort(err) {
  return err instanceof errors && err.code === 'STREAM_ABORTED'
}

module.exports.wireCode = wireCode
module.exports.isAbort = isAbort

function toChunk({ chunk }) {
  return typeof chunk === 'string' ? Buffer.from(chunk) : chunk
}
