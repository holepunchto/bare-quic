# bare-quic

QUIC transport for Bare, built on ngtcp2 and BoringSSL. Provides endpoints, sessions, and streams with an API that follows the draft `node:quic` module, along with datagrams, session resumption with early data, and address validation. Mozilla root certificates are bundled for out-of-the-box certificate verification.

```
npm i bare-quic
```

## Usage

```js
const quic = require('bare-quic')
const fs = require('bare-fs')

const server = await quic.listen(
  (session) => {
    session.on('stream', (stream) => stream.pipe(stream))
  },
  {
    endpoint: { address: '127.0.0.1:4433' },
    sni: {
      '*': {
        certs: [fs.readFileSync('cert.pem')],
        keys: [fs.readFileSync('key.pem')]
      }
    }
  }
)

const session = await quic.connect('127.0.0.1:4433', {
  ca: [fs.readFileSync('cert.pem')]
})

const stream = await session.createBidirectionalStream()

stream.on('data', (data) => console.log(data.toString())).end('ping')
```

## License

Apache-2.0
