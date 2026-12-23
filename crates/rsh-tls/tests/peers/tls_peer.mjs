// TLS client for the interoperability tests. Argument: one JSON object.
//
//   port, ca, servername ("localhost")
//   minVersion, maxVersion, ciphers, groups (OpenSSL syntax), alpn (list)
//   connections (1): each later one offers the session of the one before
//   renegotiate (0): TLS 1.2 renegotiations to perform on each connection
//   awaitRequest (false): after the first echo, wait until a renegotiation the server asked
//     for has completed, then ping once more
//
// Prints one JSON line per connection. Exits non-zero if any of them failed.

import fs from 'node:fs';
import tls from 'node:tls';

const cfg = JSON.parse(process.argv[2]);
const ca = fs.readFileSync(cfg.ca);

function connect(session) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: '127.0.0.1',
      port: cfg.port,
      servername: cfg.servername ?? 'localhost',
      ca,
      minVersion: cfg.minVersion,
      maxVersion: cfg.maxVersion,
      ciphers: cfg.ciphers,
      ecdhCurve: cfg.groups,
      ALPNProtocols: cfg.alpn,
      session,
    });
    const report = { renegotiations: 0 };
    let next = session;
    let expected = '';
    let received = '';
    let todo = cfg.renegotiate ?? 0;
    // Node emits `secure` for the first handshake and for every later one.
    let handshakes = 0;
    let onSecure = () => {};
    let awaiting = cfg.awaitRequest ?? false;
    socket.on('secure', () => {
      handshakes += 1;
      onSecure();
    });
    const ping = () => {
      expected += 'ping\n';
      socket.write('ping\n');
    };
    socket.setTimeout(20000, () => socket.destroy(new Error('timed out')));
    socket.on('session', (s) => {
      next = s;
    });
    socket.once('secureConnect', () => {
      report.protocol = socket.getProtocol();
      report.cipher = socket.getCipher().standardName;
      report.reused = socket.isSessionReused();
      report.alpn = socket.alpnProtocol || null;
      ping();
    });
    socket.on('data', (d) => {
      received += d.toString('latin1');
      if (received !== expected) return;
      if (awaiting) {
        awaiting = false;
        const resume = () => {
          if (handshakes < 2) return;
          onSecure = () => {};
          report.renegotiations = handshakes - 1;
          ping();
        };
        onSecure = resume;
        resume();
        return;
      }
      if (todo === 0) {
        socket.end();
        return;
      }
      todo -= 1;
      socket.renegotiate({ rejectUnauthorized: true }, (err) => {
        if (err) {
          socket.destroy(err);
          return;
        }
        report.renegotiations += 1;
        report.renegotiatedCipher = socket.getCipher().standardName;
        ping();
      });
    });
    socket.once('error', reject);
    socket.once('close', (hadError) => {
      if (hadError) return;
      report.echoed = received === expected && expected.length > 0;
      resolve({ report, session: next });
    });
  });
}

let session;
for (let i = 0; i < (cfg.connections ?? 1); i += 1) {
  try {
    const done = await connect(session);
    session = done.session;
    console.log(JSON.stringify(done.report));
    if (!done.report.echoed) process.exitCode = 1;
  } catch (e) {
    console.log(JSON.stringify({ error: e.code ?? e.message, detail: e.message }));
    process.exitCode = 1;
    break;
  }
}
