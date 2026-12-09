const QUICEndpoint = require('./lib/endpoint')
const QUICSession = require('./lib/session')
const QUICStream = require('./lib/stream')
const QUICError = require('./lib/errors')
const constants = require('./lib/constants')
const address = require('./lib/address')

exports.QUICEndpoint = QUICEndpoint
exports.QUICSession = QUICSession
exports.QUICStream = QUICStream
exports.QUICError = QUICError

exports.constants = constants
exports.errors = QUICError

exports.connect = async function connect(peer, opts = {}) {
  peer = address.parse(peer, 'address')

  let endpoint = opts.endpoint

  if (!(endpoint instanceof QUICEndpoint)) {
    endpoint = new QUICEndpoint({
      address: peer.family === 6 ? '[::]:0' : '0.0.0.0:0',
      ...endpoint
    })

    endpoint._implicit = true
  }

  try {
    return endpoint._connect(peer, opts)
  } catch (err) {
    if (endpoint._implicit) endpoint.destroy()

    throw err
  }
}

exports.listen = async function listen(onsession, opts = {}) {
  if (typeof onsession === 'object' && onsession !== null) {
    opts = onsession
    onsession = null
  }

  let endpoint = opts.endpoint

  if (!(endpoint instanceof QUICEndpoint)) endpoint = new QUICEndpoint(endpoint)

  try {
    endpoint._listen(onsession, opts)
  } catch (err) {
    if (endpoint !== opts.endpoint) endpoint.destroy()

    throw err
  }

  return endpoint
}

exports.listEndpoints = function listEndpoints() {
  return QUICEndpoint.list()
}

exports.isIP = address.isIP
