const QUICError = require('./errors')

const ipv4 =
  /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$/

const ipv6 = /^[0-9a-fA-F:.]*:[0-9a-fA-F:.]*(?:%[0-9a-zA-Z-.:_]+)?$/

exports.familyOf = function familyOf(ip) {
  if (ipv4.test(ip)) return 4
  if (ipv6.test(ip)) return 6
  return 0
}

// Parse `'<ip>:<port>'`, `'[<ipv6>]:<port>'` or `{ address, port }` into
// `{ address, port, family }` with a numeric family.
exports.parse = function parse(value, name, defaults = {}) {
  let address
  let port

  if (typeof value === 'string') {
    const match = value.match(/^\[([^\]]+)\](?::(\d+))?$/) || value.match(/^([^:]+)(?::(\d+))?$/)

    if (match) {
      address = match[1]
      port = match[2] === undefined ? defaults.port : Number(match[2])
    } else {
      address = value
      port = defaults.port
    }
  } else if (typeof value === 'object' && value !== null) {
    address = value.address === undefined ? defaults.address : value.address
    port = value.port === undefined ? defaults.port : value.port
  } else {
    throw QUICError.INVALID_ARGUMENT(`${name} must be a string or an object, got ${typeof value}`)
  }

  if (address === 'localhost') address = '127.0.0.1'

  const family = typeof address === 'string' ? exports.familyOf(address) : 0

  if (family === 0) {
    throw QUICError.INVALID_ARGUMENT(`${name} must be an IP address, got ${address}`)
  }

  if (!Number.isInteger(port) || port < 0 || port > 0xffff) {
    throw QUICError.INVALID_ARGUMENT(`${name} must have a port between 0 and 65535, got ${port}`)
  }

  return { address, port, family }
}

// Shaped like a `net.SocketAddress`.
exports.toSocketAddress = function toSocketAddress(addr) {
  if (addr === null || addr === undefined) return undefined

  return {
    address: addr.address,
    port: addr.port,
    family: addr.family === 6 ? 'ipv6' : 'ipv4',
    flowlabel: 0
  }
}
