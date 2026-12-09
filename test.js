const test = require('brittle')
const quic = require('.')

const cert = require('./test/fixtures/cert.pem', { with: { type: 'binary' } })
const key = require('./test/fixtures/key.pem', { with: { type: 'binary' } })

const identity = { certs: [cert], keys: [key] }

test('bidirectional stream echo', async (t) => {
  const { session } = await pair(t, (session) => {
    session.on('stream', (stream) => stream.pipe(stream))
  })

  const info = await session.opened

  t.is(info.protocol, 'h3')
  t.is(info.validationErrorCode, 0)

  const stream = await session.createBidirectionalStream()

  stream.end('hello world')

  t.is((await collect(stream)).toString(), 'hello world')
})

test('unidirectional stream from client', async (t) => {
  t.plan(2)

  const { session } = await pair(t, (session) => {
    session.on('stream', async (stream) => {
      t.is(stream.direction, 'uni')
      t.is((await collect(stream)).toString(), 'one way')
    })
  })

  const stream = await session.createUnidirectionalStream()

  stream.end('one way')
})

test('server opens stream to client', async (t) => {
  t.plan(1)

  const { session } = await pair(t, async (session) => {
    await session.opened

    const stream = await session.createBidirectionalStream()

    stream.end('from server')
  })

  session.on('stream', async (stream) => {
    stream.end()

    t.is((await collect(stream)).toString(), 'from server')
  })
})

test('transfer larger than the flow control windows', async (t) => {
  const { session } = await pair(t, (session) => {
    session.on('stream', (stream) => stream.pipe(stream))
  })

  const data = Buffer.alloc(4 * 1024 * 1024)

  for (let i = 0; i < data.byteLength; i++) data[i] = i & 0xff

  const stream = await session.createBidirectionalStream()

  stream.end(data)

  t.ok((await collect(stream)).equals(data))
})

test('streams beyond the peer limit wait for credit', async (t) => {
  const { session } = await pair(
    t,
    (session) => {
      session.on('stream', (stream) => stream.pipe(stream))
    },
    { transportParams: { initialMaxStreamsBidi: 1 } }
  )

  await session.opened

  const first = await session.createBidirectionalStream()
  const second = await session.createBidirectionalStream()

  t.is(first.pending, false)
  t.is(second.pending, true)

  first.end('first')
  second.end('second')

  t.is((await collect(first)).toString(), 'first')
  t.is((await collect(second)).toString(), 'second')
})

test('datagrams', async (t) => {
  t.plan(2)

  const { session } = await pair(t, (session) => {
    session.on('datagram', (data) => {
      t.is(data.toString(), 'ping')

      session.sendDatagram('pong')
    })
  })

  session.on('datagram', (data) => t.is(data.toString(), 'pong'))

  await session.opened

  session.sendDatagram('ping')
})

test('peer resets stream', async (t) => {
  const { session } = await pair(t, (session) => {
    session.on('stream', (stream) => {
      stream.resume()
      stream.resetStream(42n)
    })
  })

  const stream = await session.createBidirectionalStream()

  stream.write('hello')

  const err = await failure(stream)

  t.is(err.code, 'STREAM_RESET')
  t.is(err.errorCode, 42n)
})

test('peer stops sending', async (t) => {
  t.plan(2)

  const { session } = await pair(t, (session) => {
    session.on('stream', (stream) => {
      stream.on('error', (err) => {
        t.is(err.code, 'STREAM_STOPPED')
        t.is(err.errorCode, 7n)
      })

      const interval = setInterval(() => stream.write('data'), 10)

      stream.on('close', () => clearInterval(interval))
    })
  })

  const stream = await session.createBidirectionalStream()

  stream.write('hello')

  stream.once('data', () => stream.stopSending(7n))
  stream.on('error', () => {})
})

test('destroy with an abort error sends its code', async (t) => {
  t.plan(2)

  const { session } = await pair(t, (session) => {
    session.on('stream', (stream) => {
      stream.on('error', (err) => {
        t.is(err.code, 'STREAM_RESET')
        t.is(err.errorCode, 99n)
      })
    })
  })

  const stream = await session.createUnidirectionalStream()

  stream.write('hello')
  stream.on('error', () => {})

  setTimeout(() => stream.destroy(quic.QUICError.STREAM_ABORTED('Aborted', 99n)), 50)
})

test('session close with application code', async (t) => {
  const { session } = await pair(t, async (session) => {
    await session.opened

    session.close({ code: 5n })
  })

  session.on('error', () => {})

  const err = await session.closed.then(
    () => null,
    (err) => err
  )

  t.is(err.code, 'APPLICATION_ERROR')
  t.is(err.errorCode, 5n)
})

test('untrusted certificate is rejected', async (t) => {
  const { session } = await pair(t, null, {}, { ca: undefined })

  session.on('error', () => {})

  const err = await session.opened.then(
    () => null,
    (err) => err
  )

  t.is(err.code, 'CERTIFICATE_INVALID')
})

test('untrusted certificate with rejectUnauthorized: false', async (t) => {
  const { session } = await pair(t, null, {}, { ca: undefined, rejectUnauthorized: false })

  const info = await session.opened

  t.not(info.validationErrorCode, 0)
})

test('certificate not matching the server name is rejected', async (t) => {
  const { session } = await pair(t, null, {}, { servername: 'example.com' })

  session.on('error', () => {})

  const err = await session.opened.then(
    () => null,
    (err) => err
  )

  t.is(err.code, 'CERTIFICATE_INVALID')
})

test('protocol mismatch fails the handshake', async (t) => {
  const { session } = await pair(t, null, { alpn: ['foo'] }, { alpn: 'bar' })

  session.on('error', () => {})

  await t.exception(session.opened)
})

test('server name selects identity', async (t) => {
  const { session } = await pair(t, null, { sni: { localhost: identity } })

  await t.execution(session.opened)
})

test('unknown server name without default identity fails', async (t) => {
  const { session } = await pair(
    t,
    null,
    { sni: { 'example.com': identity } },
    { servername: 'localhost' }
  )

  session.on('error', () => {})

  await t.exception(session.opened)
})

test('busy endpoint refuses sessions', async (t) => {
  const { server, session } = await pair(t)

  server.busy = true

  session.on('error', () => {})

  await t.exception(session.opened)

  t.ok(server.stats.serverBusyCount > 0n)
})

test('session resumption with early data', async (t) => {
  const server = await quic.listen(
    (session) => {
      session.on('stream', (stream) => stream.pipe(stream))
    },
    { endpoint: { address: '127.0.0.1:0' }, sni: { '*': identity } }
  )

  t.teardown(() => server.destroy())

  const first = await quic.connect(server.address, { ca: [cert] })

  const ticket = await new Promise((resolve) => first.once('sessionticket', resolve))

  await first.close()

  const second = await quic.connect(server.address, { ca: [cert], sessionTicket: ticket })

  t.teardown(() => second.destroy())

  const stream = await second.createBidirectionalStream()

  t.is(stream.pending, false, 'opened during early data')

  stream.end('early')

  const info = await second.opened

  t.is(info.earlyDataAccepted, true)
  t.is((await collect(stream)).toString(), 'early')
})

test('address validation retries', async (t) => {
  const { server, session } = await pair(t)

  await session.opened

  t.ok(server.stats.retryCount > 0n)
})

test('endpoint close waits for sessions', async (t) => {
  const { server, session } = await pair(t)

  await session.opened

  let closed = false

  const promise = server.close().then(() => {
    closed = true
  })

  await new Promise((resolve) => setTimeout(resolve, 100))

  t.is(closed, false)

  await session.close()
  await promise

  t.is(server.destroyed, true)
})

async function pair(t, onsession = null, serverOpts = {}, clientOpts = {}) {
  const server = await quic.listen(
    (session) => {
      session.on('error', () => {})

      if (onsession) onsession(session)
    },
    {
      endpoint: { address: '127.0.0.1:0' },
      sni: { '*': identity },
      ...serverOpts
    }
  )

  t.teardown(() => server.destroy())

  const session = await quic.connect(server.address, { ca: [cert], ...clientOpts })

  t.teardown(() => session.destroy())

  return { server, session }
}

async function collect(stream) {
  const chunks = []

  for await (const chunk of stream) chunks.push(chunk)

  return Buffer.concat(chunks)
}

function failure(stream) {
  return new Promise((resolve) => stream.on('error', resolve))
}
