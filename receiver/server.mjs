import https from 'node:https';
import tls from 'node:tls';
import { constants } from 'node:crypto';
import {
  X509Certificate,
  randomBytes,
  randomUUID,
  createHash,
  timingSafeEqual,
} from 'node:crypto';
import { promises as fs, readFileSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const base = path.dirname(fileURLToPath(import.meta.url));
const staticDir = path.resolve(base, '../dist');
const db = path.resolve(process.env.STATE_DIR || './state');
const publicProbe = new URL(process.env.PROBE_URL || 'https://localhost:8443');
if (
  publicProbe.protocol !== 'https:' ||
  publicProbe.pathname !== '/' ||
  publicProbe.search ||
  publicProbe.hash ||
  publicProbe.username ||
  publicProbe.password
)
  throw Error('PROBE_URL must be an HTTPS origin');
const lifetime = 60 * 60 * 1000;
const sessions = new Map();
const rates = new Map();
const cert = readFileSync(process.env.SERVER_CERT || './tls/fullchain.pem');
const key = readFileSync(process.env.SERVER_KEY || './tls/privkey.pem');
const hash = (value) => createHash('sha256').update(value).digest('hex');
const fail = (status, message) => Object.assign(new Error(message), { status });
const file = (id) => path.join(db, id + '.json');
const pendingWrites = new Map();
let creating = 0;
let probeRequests = 0;
await fs.mkdir(db, { recursive: true, mode: 0o700 });
for (const entry of await fs.readdir(db)) {
  if (!/^[0-9a-f-]{36}\.json$/.test(entry)) continue;
  const s = JSON.parse(await fs.readFile(path.join(db, entry), 'utf8'));
  if (s.expires > Date.now()) sessions.set(s.id, s);
  else await fs.unlink(path.join(db, entry));
}
function persist(s) {
  const task = (pendingWrites.get(s.id) || Promise.resolve())
    .catch(() => {})
    .then(async () => {
      const tmp = file(s.id) + '.tmp';
      await fs.writeFile(tmp, JSON.stringify(s), { mode: 0o600 });
      await fs.rename(tmp, file(s.id));
    });
  pendingWrites.set(s.id, task);
  const cleanup = () => {
    if (pendingWrites.get(s.id) === task) pendingWrites.delete(s.id);
  };
  task.then(cleanup, cleanup);
  return task;
}
function json(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(data));
}
async function body(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 65536) throw fail(413, 'Payload too large.');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString());
  } catch {
    throw fail(400, 'Invalid JSON.');
  }
}
const tlsOptions = () => ({
  cert,
  key,
  minVersion: 'TLSv1.2',
  secureOptions: constants.SSL_OP_NO_TICKET,
  ca: [
    ...new Set(
      [...sessions.values()]
        .filter((s) => s.expires > Date.now())
        .map((s) => s.ca),
    ),
  ],
});
const receiver = https.createServer(
  {
    ...tlsOptions(),
    requestCert: true,
    rejectUnauthorized: true,
    maxHeaderSize: 16384,
  },
  async (req, res) => {
    const match = /^\/probe\/([0-9a-f-]{36})(?:\?.*)?$/.exec(req.url);
    const s = match && sessions.get(match[1]);
    if (!s || s.expires <= Date.now())
      return json(res, 404, { error: 'Unknown or expired session.' });
    const peer = req.socket.getPeerCertificate();
    if (!req.socket.authorized || !peer.raw)
      return json(res, 403, { error: 'Certificate required.' });
    if (probeRequests >= 32)
      return json(res, 429, {
        error: 'Probe busy. Try again in a moment.',
      });
    probeRequests++;
    try {
      const fingerprint = hash(peer.raw);
      let ok = fingerprint === s.fingerprint;
      if (ok) {
        try {
          await verifyLeaf(s.ca, new X509Certificate(peer.raw).toString());
        } catch (err) {
          if (err.status !== 400)
            return json(res, 503, { error: 'Verification unavailable.' });
          ok = false;
        }
      }
      const event = {
        id: randomUUID(),
        at: new Date().toISOString(),
        ok,
        fingerprint,
        protocol: req.socket.getProtocol(),
        method: req.method,
        serial: peer.serialNumber,
      };
      s.events = [event, ...s.events].slice(0, 50);
      try {
        await persist(s);
        json(res, ok ? 200 : 403, {
          verified: ok,
          session: s.id,
          receipt: event.id,
          timestamp: event.at,
        });
      } catch {
        json(res, 503, { error: 'Log unavailable.' });
      }
    } finally {
      probeRequests--;
    }
  },
);
// Keep idle webhook connections from occupying a socket indefinitely.
receiver.setTimeout(15000);
receiver.on('secureConnection', (socket) => socket.setTimeout(15000));
receiver.on('tlsClientError', (_err, socket) => socket.destroy());
function refreshTrust() {
  receiver.setSecureContext(tlsOptions());
}
function describe(s) {
  return {
    id: s.id,
    name: s.name,
    mode: s.mode,
    expires: s.expires,
    url: new URL('/probe/' + s.id, publicProbe).href,
    fingerprint: s.fingerprint,
    events: s.events,
  };
}
async function issue(id) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'mtls-'));
  const password = randomBytes(16).toString('hex');
  const run = (args) =>
    exec('openssl', args, {
      cwd: dir,
      timeout: 15000,
      env: { ...process.env, LAB_P12: password },
    });
  try {
    await run([
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=Lab CA ' + id,
      '-addext',
      'basicConstraints=critical,CA:TRUE,pathlen:0',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
      '-keyout',
      'ca.key',
      '-out',
      'ca.pem',
    ]);
    await run([
      'req',
      '-new',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
      '-nodes',
      '-subj',
      '/CN=saas-' + id,
      '-keyout',
      'client.key',
      '-out',
      'req.pem',
    ]);
    await fs.writeFile(
      path.join(dir, 'ext'),
      'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n',
    );
    await run([
      'x509',
      '-req',
      '-in',
      'req.pem',
      '-CA',
      'ca.pem',
      '-CAkey',
      'ca.key',
      '-CAcreateserial',
      '-days',
      '1',
      '-extfile',
      'ext',
      '-out',
      'client.pem',
    ]);
    await run([
      'pkcs12',
      '-export',
      '-inkey',
      'client.key',
      '-in',
      'client.pem',
      '-certfile',
      'ca.pem',
      '-out',
      'client.p12',
      '-passout',
      'env:LAB_P12',
    ]);
    const read = (name, enc) => fs.readFile(path.join(dir, name), enc);
    return {
      ca: await read('ca.pem', 'utf8'),
      leaf: await read('client.pem', 'utf8'),
      kit: {
        password,
        p12: await read('client.p12', 'base64'),
        key: await read('client.key', 'utf8'),
      },
    };
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}
async function verifyLeaf(ca, leaf) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'mtls-verify-'));
  try {
    await fs.writeFile(path.join(dir, 'ca.pem'), ca);
    await fs.writeFile(path.join(dir, 'leaf.pem'), leaf);
    await exec(
      'openssl',
      [
        'verify',
        '-no-CAfile',
        '-no-CApath',
        '-no-CAstore',
        '-purpose',
        'sslclient',
        '-partial_chain',
        '-trusted',
        'ca.pem',
        'leaf.pem',
      ],
      { cwd: dir, timeout: 5000 },
    );
  } catch (err) {
    if (typeof err.code === 'number' && err.code !== 0)
      throw fail(
        400,
        'The provided chain does not validate this certificate for client mTLS.',
      );
    throw err;
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}
function existing(input) {
  if (
    typeof input.ca !== 'string' ||
    typeof input.leaf !== 'string' ||
    /PRIVATE KEY/.test(input.ca + input.leaf)
  )
    throw fail(
      400,
      'Provide only public certificates in PEM format.',
    );
  const block = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
  try {
    const roots = input.ca.match(block) || [];
    if (
      roots.length < 1 ||
      roots.length > 5 ||
      input.ca.replace(block, '').trim() ||
      roots.some((r) => !new X509Certificate(r).ca)
    )
      throw Error();
    if (
      (input.leaf.match(block) || []).length !== 1 ||
      input.leaf.replace(block, '').trim()
    )
      throw Error();
    const leaf = new X509Certificate(input.leaf);
    if (
      leaf.ca ||
      Date.parse(leaf.validTo) <= Date.now() ||
      Date.parse(leaf.validFrom) > Date.now()
    )
      throw Error();
    tls.createSecureContext({ ca: roots });
    return { ca: roots.join('\n'), leaf: leaf.toString() };
  } catch {
    throw fail(
      400,
      'Check the CA chain and that the PEM client certificate is currently valid.',
    );
  }
}
function limit(ip) {
  const now = Date.now();
  const hits = (rates.get(ip) || []).filter((t) => t > now - lifetime);
  if (hits.length >= 20 || sessions.size + creating >= 128 || creating >= 4)
    throw fail(429, 'Creation limit reached. Try again later.');
  rates.set(ip, [...hits, now]);
}
const mime = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css',
  '.js': 'text/javascript',
  '.svg': 'image/svg+xml',
};
const pages = new Set([
  '/',
  '/index.html',
  '/style.css',
  '/app.js',
  '/mark.svg',
]);
const portal = https.createServer(
  { cert, key, minVersion: 'TLSv1.2', maxHeaderSize: 16384 },
  async (req, res) => {
    try {
      const url = new URL(req.url, 'https://localhost');
      if (!url.pathname.startsWith('/api/')) {
        if (req.method !== 'GET' || !pages.has(url.pathname))
          return json(res, 404, { error: 'Not found.' });
        const filename = path.join(
          staticDir,
          url.pathname === '/' ? 'index.html' : url.pathname.slice(1),
        );
        const bytes = await fs.readFile(filename);
        res.writeHead(200, {
          'Content-Type': mime[path.extname(filename)],
          'X-Content-Type-Options': 'nosniff',
        });
        return res.end(bytes);
      }
      const origin = req.headers.origin;
      if (origin && origin !== 'https://' + req.headers.host) {
        throw fail(403, 'Console origin not allowed.');
      }
      if (req.method === 'GET' && url.pathname === '/api/health')
        return json(res, 200, {
          service: 'mtls-lab',
          version: 1,
          probeOrigin: publicProbe.origin,
        });
      if (req.method === 'POST' && url.pathname === '/api/sessions') {
        if (!/^application\/json\b/i.test(req.headers['content-type'] || ''))
          throw fail(415, 'JSON required.');
        const input = await body(req);
        if (
          !input ||
          typeof input.name !== 'string' ||
          !input.name.trim() ||
          input.name.length > 64 ||
          !['issue', 'import'].includes(input.mode)
        )
          throw fail(400, 'Invalid test name or mode.');
        limit(req.socket.remoteAddress);
        creating++;
        try {
          const id = randomUUID();
          const data =
            input.mode === 'issue' ? await issue(id) : existing(input);
          if (input.mode === 'import') await verifyLeaf(data.ca, data.leaf);
          const token = randomBytes(32).toString('hex');
          const s = {
            id,
            name: input.name.trim(),
            mode: input.mode,
            expires: Date.now() + lifetime,
            ca: data.ca,
            fingerprint: hash(new X509Certificate(data.leaf).raw),
            tokenHash: hash(token),
            events: [],
          };
          await persist(s);
          sessions.set(id, s);
          refreshTrust();
          return json(res, 201, {
            session: describe(s),
            token,
            kit: data.kit ? { ...data.kit, certificate: data.leaf } : null,
          });
        } finally {
          creating--;
        }
      }
      const match = /^\/api\/sessions\/([0-9a-f-]{36})$/.exec(url.pathname);
      if (req.method === 'GET' && match) {
        const s = sessions.get(match[1]);
        const token = req.headers.authorization?.replace(/^Bearer /, '') || '';
        if (
          !s ||
          s.expires <= Date.now() ||
          !timingSafeEqual(Buffer.from(s.tokenHash), Buffer.from(hash(token)))
        )
          throw fail(404, 'Session not found or expired.');
        return json(res, 200, describe(s));
      }
      throw fail(404, 'Not found.');
    } catch (e) {
      json(res, e.status || 500, {
        error: e.status ? e.message : 'Receiver error.',
      });
    }
  },
);
setInterval(async () => {
  let changed = false;
  for (const [id, s] of sessions)
    if (s.expires <= Date.now()) {
      sessions.delete(id);
      changed = true;
      await pendingWrites.get(id)?.catch(() => {});
      await fs.rm(file(id), { force: true }).catch(() => {});
    }
  if (changed) refreshTrust();
  for (const [ip, hits] of rates)
    if (hits.at(-1) < Date.now() - lifetime) rates.delete(ip);
}, 60000).unref();
for (const server of [receiver, portal]) {
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;
  server.keepAliveTimeout = 3000;
  server.maxConnections = 512;
}
receiver.listen(Number(process.env.PROBE_PORT || 8443), '0.0.0.0');
portal.listen(
  Number(process.env.CONSOLE_PORT || 8080),
  process.env.CONSOLE_BIND || '0.0.0.0',
);
