const test = require('brittle')
const quic = require('.')

const cert = require('./test/fixtures/cert.pem', { with: { type: 'binary' } })
const key = require('./test/fixtures/key.pem', { with: { type: 'binary' } })

const identity = { certs: [cert], keys: [key] }

// Raw streams need a protocol other than HTTP/3.
const alpn = 'test'

test('bidirectional stream echo', async (t) => {
  const { session } = await pair(t, (session) => {
    session.on('stream', (stream) => stream.pipe(stream))
  })

  const info = await session.opened

  t.is(info.protocol, alpn)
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

test('streams blocked by flow control resume as the peer reads', async (t) => {
  const { session } = await pair(
    t,
    (session) => {
      session.on('stream', (stream) => stream.pipe(stream))
    },
    { transportParams: { initialMaxStreamDataBidiRemote: 1024 } },
    { transportParams: { initialMaxStreamDataBidiLocal: 1024 } }
  )

  const data = Buffer.alloc(64 * 1024, 'x')

  const streams = await Promise.all([
    session.createBidirectionalStream(),
    session.createBidirectionalStream()
  ])

  for (const stream of streams) stream.end(data)

  for (const stream of streams) t.alike(await collect(stream), data)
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
    { endpoint: { address: '127.0.0.1:0' }, sni: { '*': identity }, alpn }
  )

  t.teardown(() => server.destroy())

  const first = await quic.connect(server.address, { ca: [cert], alpn })

  const ticket = await new Promise((resolve) => first.once('sessionticket', resolve))

  await first.close()

  const second = await quic.connect(server.address, { ca: [cert], alpn, sessionTicket: ticket })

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

const http3 = { alpn: 'h3' }

const request = {
  ':method': 'POST',
  ':scheme': 'https',
  ':authority': 'localhost',
  ':path': '/echo'
}

test('http3 request and response with trailers', async (t) => {
  const { session } = await pair(
    t,
    (session) => {
      session.on('stream', async (stream) => {
        const body = await readAll(stream)

        stream.pendingTrailers = { 'x-path': stream.headers[':path'] }
        stream.sendHeaders({ ':status': '200', 'content-type': 'text/plain' })
        stream.end(body)
      })
    },
    http3,
    http3
  )

  const stream = await session.createBidirectionalStream()

  stream.sendHeaders(request)
  stream.end('hello')

  const headers = new Promise((resolve) => stream.once('headers', resolve))
  const trailers = new Promise((resolve) => stream.once('trailers', resolve))

  t.is((await collect(stream)).toString(), 'hello')
  t.is((await headers)[':status'], '200')
  t.is(stream.headers['content-type'], 'text/plain')
  t.alike({ ...(await trailers) }, { 'x-path': '/echo' })
})

test('http3 informational headers and a response without body', async (t) => {
  const { session } = await pair(
    t,
    (session) => {
      session.on('stream', (stream) => {
        stream.sendInformationalHeaders({ ':status': '103', link: '</style.css>' })
        stream.sendHeaders({ ':status': '204' }, { terminal: true })
      })
    },
    http3,
    http3
  )

  const stream = await session.createBidirectionalStream()

  stream.sendHeaders({ ...request, ':method': 'GET' }, { terminal: true })

  const info = new Promise((resolve) => stream.once('info', resolve))

  t.is((await collect(stream)).byteLength, 0)
  t.is((await info).link, '</style.css>')
  t.is(stream.headers[':status'], '204')
})

test('http3 trailers asked for by wanttrailers', async (t) => {
  t.plan(2)

  const { session } = await pair(
    t,
    (session) => {
      session.on('stream', (stream) => {
        stream.on('trailers', (trailers) => t.is(trailers['x-checksum'], 'abc'))

        readAll(stream).then((body) => {
          t.is(body.toString(), 'body')

          stream.sendHeaders({ ':status': '200' }, { terminal: true })
        })
      })
    },
    http3,
    http3
  )

  const stream = await session.createBidirectionalStream()

  stream.on('wanttrailers', () => stream.sendTrailers({ 'x-checksum': 'abc' }))

  stream.sendHeaders(request)
  stream.end('body')
  stream.resume()
})

test('http3 wanttrailers once the request was read', async (t) => {
  const { session } = await pair(
    t,
    (session) => {
      session.on('stream', async (stream) => {
        await readAll(stream)

        stream.on('wanttrailers', () => stream.sendTrailers({ 'x-checksum': 'abc' }))
        stream.sendHeaders({ ':status': '200' })
        stream.end('body')
      })
    },
    http3,
    http3
  )

  const stream = await session.createBidirectionalStream()

  stream.sendHeaders(request, { terminal: true })

  const trailers = new Promise((resolve) => stream.once('trailers', resolve))

  t.is((await collect(stream)).toString(), 'body')
  t.is((await trailers)['x-checksum'], 'abc')
})

test('http3 repeated headers and header limits', async (t) => {
  t.plan(2)

  const { session } = await pair(
    t,
    (session) => {
      session.on('stream', (stream) => {
        t.alike(stream.headers.cookie, ['a=1', 'b=2'])
        t.is(Object.keys(stream.headers).length, 6, 'fields beyond the limit are dropped')

        stream.sendHeaders({ ':status': '200' }, { terminal: true })
      })
    },
    { ...http3, application: { maxHeaderPairs: 7 } },
    http3
  )

  const stream = await session.createBidirectionalStream()

  stream.sendHeaders({ ...request, cookie: ['a=1', 'b=2'], 'x-dropped': 'yes' }, { terminal: true })

  stream.resume()
})

test('http3 close sends goaway', async (t) => {
  const { session } = await pair(
    t,
    async (session) => {
      await session.opened

      session.close()
    },
    http3,
    http3
  )

  await new Promise((resolve) => session.once('goaway', resolve))

  await t.exception(session.createBidirectionalStream(), /INVALID_STATE/)
  await t.execution(session.closed)
})

test('http3 refuses unidirectional streams', async (t) => {
  const { session } = await pair(t, null, http3, http3)

  await session.opened

  await t.exception(session.createUnidirectionalStream(), /NOT_SUPPORTED/)
})

test('http3 request as early data', async (t) => {
  const server = await quic.listen(
    (session) => {
      session.on('stream', (stream) => {
        stream.sendHeaders({ ':status': '200' })
        stream.end(stream.early ? 'early' : 'late')
      })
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

  stream.sendHeaders({ ...request, ':method': 'GET' }, { terminal: true })

  t.is((await collect(stream)).toString(), 'early')
  t.is((await second.opened).earlyDataAccepted, true)
})

test('http3 settings of the peer', async (t) => {
  const { session } = await pair(
    t,
    null,
    { ...http3, application: { qpackBlockedStreams: 7 } },
    http3
  )

  const settings = await new Promise((resolve) => session.once('application', resolve))

  t.is(settings.qpackBlockedStreams, 7n)
  t.is(settings.enableConnectProtocol, false)
})

test('http3 server sees the priority the client asked for', async (t) => {
  t.plan(1)

  const { session } = await pair(
    t,
    (session) => {
      session.on('stream', (stream) => {
        t.alike(stream.priority, { level: 'high', incremental: true })

        stream.sendHeaders({ ':status': '204' }, { terminal: true })
      })
    },
    http3,
    http3
  )

  const stream = await session.createBidirectionalStream()

  stream.setPriority({ level: 'high', incremental: true })
  stream.sendHeaders(request, { terminal: true })
  stream.resume()
})

test('http3 request rejected as early data is sent again', async (t) => {
  const onsession = (session) => {
    session.on('stream', async (stream) => {
      const body = await readAll(stream)

      stream.sendHeaders({ ':status': '200' })
      stream.end(`${stream.early ? 'early' : 'late'} ${body}`)
    })
  }

  const opts = { endpoint: { address: '127.0.0.1:0' }, sni: { '*': identity } }

  const first = await quic.listen(onsession, opts)
  const second = await quic.listen(onsession, opts)

  t.teardown(() => first.destroy())
  t.teardown(() => second.destroy())

  const resumed = await quic.connect(first.address, { ca: [cert] })

  const ticket = await new Promise((resolve) => resumed.once('sessionticket', resolve))

  await resumed.close()

  // The ticket of another server cannot be used, so the early data is rejected.
  const session = await quic.connect(second.address, { ca: [cert], sessionTicket: ticket })

  t.teardown(() => session.destroy())

  const stream = await session.createBidirectionalStream()

  t.ok(stream.early, 'opened as early data')

  stream.sendHeaders(request)
  stream.end('body')

  t.is((await collect(stream)).toString(), 'late body')
  t.is((await session.opened).earlyDataAccepted, false)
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
      alpn,
      ...serverOpts
    }
  )

  t.teardown(() => server.destroy())

  const session = await quic.connect(server.address, { ca: [cert], alpn, ...clientOpts })

  t.teardown(() => session.destroy())

  return { server, session }
}

async function collect(stream) {
  const chunks = []

  for await (const chunk of stream) chunks.push(chunk)

  return Buffer.concat(chunks)
}

// Read until the end, unlike async iteration, which waits for both sides to
// finish.
function readAll(stream) {
  return new Promise((resolve, reject) => {
    const chunks = []

    stream
      .on('data', (chunk) => chunks.push(chunk))
      .on('end', () => resolve(Buffer.concat(chunks)))
      .on('error', reject)
  })
}

function failure(stream) {
  return new Promise((resolve) => stream.on('error', resolve))
}
