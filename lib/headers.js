const errors = require('./errors')

// Header blocks cross to the native side as names and values in turn, each
// prefixed by its length as a big-endian 32-bit integer. Pseudo-headers must
// come first.
exports.encode = function encode(headers, name) {
  if (typeof headers !== 'object' || headers === null) {
    throw errors.INVALID_ARGUMENT(`${name} must be an object`)
  }

  const pseudo = []
  const regular = []

  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue

    const field = key.toLowerCase()
    const list = field[0] === ':' ? pseudo : regular

    for (const entry of Array.isArray(value) ? value : [value]) {
      if (typeof entry !== 'string' && typeof entry !== 'number') {
        throw errors.INVALID_ARGUMENT(`${name}['${key}'] must be a string, number or array`)
      }

      list.push(field, String(entry))
    }
  }

  const fields = pseudo.concat(regular)

  let len = 0

  for (const field of fields) len += 4 + Buffer.byteLength(field, 'latin1')

  const result = Buffer.allocUnsafe(len)

  let offset = 0

  for (const field of fields) {
    const written = result.write(field, offset + 4, 'latin1')

    result.writeUInt32BE(written, offset)

    offset += 4 + written
  }

  return result
}

// Decode a header block into an object without a prototype, with lowercase
// names and arrays for repeated fields, as Node.js does.
exports.decode = function decode(data) {
  const buffer = Buffer.from(data)
  const result = Object.create(null)

  let offset = 0

  while (offset < buffer.byteLength) {
    const nameLen = buffer.readUInt32BE(offset)
    const name = buffer.toString('latin1', offset + 4, offset + 4 + nameLen)

    offset += 4 + nameLen

    const valueLen = buffer.readUInt32BE(offset)
    const value = buffer.toString('latin1', offset + 4, offset + 4 + valueLen)

    offset += 4 + valueLen

    const existing = result[name]

    if (existing === undefined) result[name] = value
    else if (Array.isArray(existing)) existing.push(value)
    else result[name] = [existing, value]
  }

  return result
}
