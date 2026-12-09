const MAX_ERROR_CODE = 2n ** 62n - 1n

const errors = require('./errors')

exports.errorCode = function errorCode(value, name) {
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw errors.INVALID_ARGUMENT(`${name} must be an integer, got ${value}`)
    }

    value = BigInt(value)
  }

  if (typeof value !== 'bigint') {
    throw errors.INVALID_ARGUMENT(`${name} must be a bigint or number, got ${typeof value}`)
  }

  if (value < 0n || value > MAX_ERROR_CODE) {
    throw errors.INVALID_ARGUMENT(`${name} must be between 0 and 2^62 - 1, got ${value}`)
  }

  return value
}

exports.errorType = function errorType(value) {
  if (value !== 'application' && value !== 'transport') {
    throw errors.INVALID_ARGUMENT(`Error type must be 'application' or 'transport', got ${value}`)
  }

  return value
}

exports.integer = function integer(value, name, min, max) {
  if (typeof value === 'bigint') {
    if (value < BigInt(min) || value > BigInt(max)) {
      throw errors.INVALID_ARGUMENT(`${name} must be between ${min} and ${max}, got ${value}`)
    }

    return Number(value)
  }

  if (typeof value !== 'number') {
    throw errors.INVALID_ARGUMENT(`${name} must be a number, got ${typeof value}`)
  }

  if (!Number.isInteger(value) || value < min || value > max) {
    throw errors.INVALID_ARGUMENT(
      `${name} must be an integer between ${min} and ${max}, got ${value}`
    )
  }

  return value
}

exports.boolean = function boolean(value, name) {
  if (typeof value !== 'boolean') {
    throw errors.INVALID_ARGUMENT(`${name} must be a boolean, got ${typeof value}`)
  }

  return value
}

exports.string = function string(value, name) {
  if (typeof value !== 'string') {
    throw errors.INVALID_ARGUMENT(`${name} must be a string, got ${typeof value}`)
  }

  return value
}

exports.oneOf = function oneOf(value, name, values) {
  if (!values.includes(value)) {
    throw errors.INVALID_ARGUMENT(
      `${name} must be one of ${values.map((v) => `'${v}'`).join(', ')}, got ${value}`
    )
  }

  return value
}
