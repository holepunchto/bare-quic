const binding = require('../binding')
const QUICError = require('./errors')
const validate = require('./validate')

const MAX_VARINT = 2 ** 53 - 1

const cc = { reno: 0, cubic: 1, bbr: 2 }

const verify = { none: 0, strict: 1, record: 2 }

// Defaults match those of Node.js, which in turn are those of ngtcp2.
const transportDefaults = {
  initialMaxStreamDataBidiLocal: 256 * 1024,
  initialMaxStreamDataBidiRemote: 256 * 1024,
  initialMaxStreamDataUni: 256 * 1024,
  initialMaxData: 1024 * 1024,
  initialMaxStreamsBidi: 100,
  initialMaxStreamsUni: 3,
  maxIdleTimeout: 10,
  activeConnectionIDLimit: 2,
  ackDelayExponent: 3,
  maxAckDelay: 25,
  maxDatagramFrameSize: 1200
}

exports.transportParams = function transportParams(params = {}) {
  const result = {}

  for (const [key, fallback] of Object.entries(transportDefaults)) {
    const value = params[key] === undefined ? fallback : params[key]

    result[key] = validate.integer(value, `transportParams.${key}`, 0, MAX_VARINT)
  }

  if (result.ackDelayExponent > 20) {
    throw QUICError.INVALID_ARGUMENT('transportParams.ackDelayExponent must be at most 20')
  }

  if (result.activeConnectionIDLimit < 2) {
    throw QUICError.INVALID_ARGUMENT('transportParams.activeConnectionIDLimit must be at least 2')
  }

  return result
}

// Defaults match those of Node.js.
const applicationDefaults = {
  maxHeaderPairs: 128,
  maxHeaderLength: 8192,
  maxFieldSectionSize: 0,
  qpackMaxDTableCapacity: 4096,
  qpackEncoderMaxDTableCapacity: 4096,
  qpackBlockedStreams: 100
}

exports.application = function application(opts = {}) {
  const result = {}

  for (const [key, fallback] of Object.entries(applicationDefaults)) {
    const value = opts[key] === undefined ? fallback : opts[key]

    result[key] = validate.integer(value, `application.${key}`, 0, MAX_VARINT)
  }

  const { enableConnectProtocol = false } = opts

  result.enableConnectProtocol = validate.boolean(
    enableConnectProtocol,
    'application.enableConnectProtocol'
  )

  return result
}

exports.config = function config(opts, params) {
  const {
    version = 1,
    cc: algorithm = 'cubic',
    maxPayloadSize = 1200,
    maxWindow = 0,
    maxStreamWindow = 0,
    initialRtt = 0,
    maxPendingDatagrams = 128
  } = opts

  validate.oneOf(algorithm, 'options.cc', Object.keys(cc))

  const values = [
    validate.integer(version, 'options.version', 0, 0xffffffff),
    cc[algorithm],
    params.maxIdleTimeout * 1000,
    validate.integer(maxPayloadSize, 'options.maxPayloadSize', 1200, 65527),
    params.initialMaxData,
    params.initialMaxStreamDataBidiLocal,
    params.initialMaxStreamDataBidiRemote,
    params.initialMaxStreamDataUni,
    params.initialMaxStreamsBidi,
    params.initialMaxStreamsUni,
    params.ackDelayExponent,
    params.maxAckDelay,
    params.activeConnectionIDLimit,
    params.maxDatagramFrameSize,
    validate.integer(maxPendingDatagrams, 'options.maxPendingDatagrams', 0, 65535),
    validate.integer(maxWindow, 'options.maxWindow', 0, MAX_VARINT),
    validate.integer(maxStreamWindow, 'options.maxStreamWindow', 0, MAX_VARINT),
    validate.integer(initialRtt, 'options.initialRtt', 0, MAX_VARINT)
  ]

  const application = exports.application(opts.application)

  values.push(
    application.maxHeaderPairs,
    application.maxHeaderLength,
    application.maxFieldSectionSize,
    application.qpackMaxDTableCapacity,
    application.qpackEncoderMaxDTableCapacity,
    application.qpackBlockedStreams,
    application.enableConnectProtocol ? 1 : 0
  )

  const result = new BigUint64Array(binding.CONFIG_SIZE / 8)

  for (let i = 0; i < values.length; i++) result[i] = BigInt(values[i])

  return result
}

exports.alpn = function alpn(protocols, name) {
  if (typeof protocols === 'string') protocols = [protocols]

  if (!Array.isArray(protocols) || protocols.length === 0) {
    throw QUICError.INVALID_ARGUMENT(`${name} must be a string or a non-empty array of strings`)
  }

  const encoded = protocols.map((protocol) => {
    validate.string(protocol, name)

    const buffer = Buffer.from(protocol)

    if (buffer.byteLength === 0 || buffer.byteLength > 255) {
      throw QUICError.INVALID_ARGUMENT(`${name} entries must be between 1 and 255 bytes`)
    }

    return buffer
  })

  const result = Buffer.alloc(encoded.reduce((len, buffer) => len + 1 + buffer.byteLength, 0))

  let offset = 0

  for (const buffer of encoded) {
    result[offset++] = buffer.byteLength
    result.set(buffer, offset)
    offset += buffer.byteLength
  }

  return result
}

function toViews(value, name) {
  if (value === undefined) return undefined

  const list = Array.isArray(value) ? value : [value]

  return list.map((entry) => {
    if (typeof entry === 'string') return Buffer.from(entry)
    if (ArrayBuffer.isView(entry)) {
      return new Uint8Array(entry.buffer, entry.byteOffset, entry.byteLength)
    }
    if (entry instanceof ArrayBuffer) return new Uint8Array(entry)

    throw QUICError.INVALID_ARGUMENT(`${name} must contain strings, buffers or views`)
  })
}

function shared(opts) {
  const { enableEarlyData = true, keylog = false, groups } = opts

  validate.boolean(enableEarlyData, 'options.enableEarlyData')
  validate.boolean(keylog, 'options.keylog')

  if (groups !== undefined) validate.string(groups, 'options.groups')

  return {
    earlyData: enableEarlyData,
    keylog,
    ca: toViews(opts.ca, 'options.ca'),
    groups
  }
}

exports.clientTLS = function clientTLS(opts) {
  const {
    alpn = 'h3',
    verifyPeer = 'auto',
    rejectUnauthorized = true,
    verifyPrivateKey = false
  } = opts

  if (typeof alpn !== 'string') {
    throw QUICError.INVALID_ARGUMENT('options.alpn must be a string for clients')
  }

  validate.oneOf(verifyPeer, 'options.verifyPeer', ['strict', 'auto', 'manual'])
  validate.boolean(rejectUnauthorized, 'options.rejectUnauthorized')
  validate.boolean(verifyPrivateKey, 'options.verifyPrivateKey')

  const { earlyData, keylog, ca, groups } = shared(opts)

  const certs = toViews(opts.certs, 'options.certs')
  const keys = toViews(opts.keys, 'options.keys')

  if ((certs === undefined) !== (keys === undefined)) {
    throw QUICError.INVALID_ARGUMENT('options.certs and options.keys must be given together')
  }

  const mode = verifyPeer === 'strict' && rejectUnauthorized ? verify.strict : verify.record

  return binding.tls(
    false,
    exports.alpn(alpn, 'options.alpn'),
    mode,
    earlyData,
    keylog,
    ca,
    groups,
    certs,
    keys,
    verifyPrivateKey
  )
}

exports.serverTLS = function serverTLS(opts) {
  const { alpn = ['h3'], verifyClient = false, sni } = opts

  validate.boolean(verifyClient, 'options.verifyClient')

  if (typeof sni !== 'object' || sni === null || Object.keys(sni).length === 0) {
    throw QUICError.INVALID_ARGUMENT('options.sni must map at least one host name to an identity')
  }

  const settings = shared(opts)

  settings.verify = verifyClient ? verify.strict : verify.none

  const fallback = sni['*'] === undefined ? null : identity(sni['*'], "options.sni['*']")

  const tls = binding.tls(
    true,
    exports.alpn(alpn, 'options.alpn'),
    settings.verify,
    settings.earlyData,
    settings.keylog,
    settings.ca,
    settings.groups,
    fallback === null ? undefined : fallback.certs,
    fallback === null ? undefined : fallback.keys,
    fallback === null ? false : fallback.verifyPrivateKey
  )

  const entries = new Map()

  for (const [name, entry] of Object.entries(sni)) {
    if (name !== '*') entries.set(name.toLowerCase(), identity(entry, `options.sni['${name}']`))
  }

  const context = { tls, settings, entries }

  exports.setSNI(context, entries)

  return context
}

function identity(entry, name) {
  if (typeof entry !== 'object' || entry === null) {
    throw QUICError.INVALID_ARGUMENT(`${name} must be an object`)
  }

  const { verifyPrivateKey = false } = entry

  validate.boolean(verifyPrivateKey, `${name}.verifyPrivateKey`)

  const certs = toViews(entry.certs, `${name}.certs`)
  const keys = toViews(entry.keys, `${name}.keys`)

  if (certs === undefined || keys === undefined || certs.length === 0 || keys.length === 0) {
    throw QUICError.INVALID_ARGUMENT(`${name} must include keys and certs`)
  }

  return { certs, keys, verifyPrivateKey }
}

exports.identity = identity

exports.setSNI = function setSNI(context, entries) {
  const { tls, settings } = context

  binding.setSNI(
    tls,
    [...entries].map(([name, entry]) => [name, entry.certs, entry.keys, entry.verifyPrivateKey]),
    settings.verify,
    settings.earlyData,
    settings.keylog,
    settings.ca,
    settings.groups
  )

  context.entries = entries
}
