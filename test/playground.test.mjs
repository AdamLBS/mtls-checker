import assert from 'node:assert/strict';
import { spawn, execFile } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import test from 'node:test';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const script = fileURLToPath(
  new URL('../receiver/server.mjs', import.meta.url),
);

async function reservePort() {
  const server = net.createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server;
}

test('The lab applies mTLS client authentication rules and logs every call', async (t) => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'mtls-public-'));
  const reserved = await Promise.all([reservePort(), reservePort()]);
  const [webPort, probePort] = reserved.map((server) => server.address().port);
  let child;
  let logs = '';
  async function stop() {
    if (!child || child.exitCode !== null || child.signalCode) return;
    const exited = once(child, 'exit');
    child.kill();
    await exited;
  }
  t.after(async () => {
    await stop();
    await rm(directory, { recursive: true, force: true });
  });
  const openssl = (...args) => exec('openssl', args, { cwd: directory });
  await openssl(
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-days',
    '1',
    '-subj',
    '/CN=localhost',
    '-addext',
    'subjectAltName=DNS:localhost,IP:127.0.0.1',
    '-keyout',
    'server.key',
    '-out',
    'server.pem',
  );
  const ca = await readFile(path.join(directory, 'server.pem'));
  const web = 'https://127.0.0.1:' + webPort;
  const probe = 'https://127.0.0.1:' + probePort;
  function request(url, options = {}, body) {
    return new Promise((resolve, reject) => {
      const req = https.request(
        url,
        { ca, agent: false, ...options },
        (res) => {
          const chunks = [];
          res
            .on('data', (chunk) => chunks.push(chunk))
            .on('error', reject)
            .on('end', () => {
              const text = Buffer.concat(chunks).toString();
              resolve({
                status: res.statusCode,
                data: res.headers['content-type']?.includes('application/json')
                  ? JSON.parse(text)
                  : text,
              });
            });
        },
      );
      req.setTimeout(10000, () => req.destroy(new Error('Timed out')));
      req.on('error', reject).end(body);
    });
  }
  async function start() {
    child = spawn(process.execPath, [script], {
      cwd: directory,
      env: {
        ...process.env,
        SERVER_KEY: 'server.key',
        SERVER_CERT: 'server.pem',
        STATE_DIR: 'state',
        CONSOLE_PORT: String(webPort),
        PROBE_PORT: String(probePort),
        PROBE_URL: probe,
        LOG_LEVEL: 'debug',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stdout.on('data', (d) => (logs += d));
    child.stderr.on('data', (d) => (logs += d));
    for (let i = 0; i < 200; i++) {
      try {
        if ((await request(web + '/api/health')).status === 200) return;
      } catch {}
      if (child.exitCode !== null)
        throw new Error('The server exited on startup:\n' + logs);
      await delay(25);
    }
    throw new Error('The server is not responding:\n' + logs);
  }
  const create = (input, origin = web) =>
    request(
      web + '/api/sessions',
      {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin },
      },
      JSON.stringify(input),
    );
  const read = (session, token = session.token) =>
    request(web + '/api/sessions/' + session.session.id, {
      headers: { authorization: 'Bearer ' + token },
    });
  const form = (fields) => ({
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(fields).toString(),
  });
  const call = (url, { body, ...options } = {}) =>
    request(url, options, body);
  const failed = (response) =>
    response.data.checks.filter((c) => !c.ok).map((c) => c.id);

  await Promise.all(
    reserved.map((server) => new Promise((resolve) => server.close(resolve))),
  );
  await start();
  const page = await request(web + '/');
  assert.equal(page.status, 200);
  assert.match(page.data, /Create the session/);
  assert.equal((await request(web + '/api/health')).data.version, 2);
  assert.equal(
    (
      await create(
        { name: 'x', method: 'ca-signed', source: 'generate' },
        'https://other.example',
      )
    ).status,
    403,
  );

  // ── Generated CA-signed identity ──────────────────────────────────────────
  const alice = (
    await create({ name: 'Alice', method: 'ca-signed', source: 'generate' })
  ).data;
  const bob = (
    await create({ name: 'Bob', method: 'ca-signed', source: 'generate' })
  ).data;
  const url = alice.session.url;
  assert.equal(new URL(url).origin, probe);
  assert.equal((await request(web + new URL(url).pathname)).status, 404);
  const chain = alice.session.registration.chain;
  assert.equal(chain.length, 2, 'the chain needs an intermediate and a root');
  assert.match(chain[0].subject, /Issuing CA/);
  assert.equal(chain[1].subject, chain[1].issuer, 'root is self-signed');
  assert.equal(alice.kit.alias, 'mtls-client');
  assert.match(alice.kit.subjectDn.CN, /^client-/);
  const short = alice.session.id.slice(0, 8);
  assert.equal(alice.kit.suggestedAlias, 'mtls-lab-' + short);
  assert.equal(alice.kit.fileStem, 'mtls-' + short);
  assert.equal(alice.kit.keyType, 'RSA 2048');
  assert.equal(alice.kit.bundle, alice.kit.key + alice.kit.certificate);
  const client = { cert: alice.kit.certificate, key: alice.kit.key };
  const probeCertificate = (await request(web + '/api/probe-certificate')).data;
  assert.equal(
    new X509Certificate(probeCertificate.leafPem).fingerprint256,
    new X509Certificate(ca).fingerprint256,
  );
  assert.equal(probeCertificate.selfSigned, true);
  assert.equal(probeCertificate.trustAnchor, 'CN=localhost');

  const anonymous = await call(url);
  assert.equal(anonymous.status, 401);
  assert.equal(anonymous.data.error, 'invalid_client');
  assert.deepEqual(failed(anonymous), ['presented']);

  const good = await call(url + '/oauth2/token', {
    ...client,
    ...form({ client_id: 'abc', grant_type: 'client_credentials' }),
  });
  assert.equal(good.status, 200, JSON.stringify(good.data));
  assert.equal(good.data.verified, true);
  assert.deepEqual(
    good.data.checks.map((c) => c.id),
    ['presented', 'possession', 'issuer', 'openssl_chain', 'validity', 'eku', 'ku'],
  );
  const other = await call(url, { cert: bob.kit.certificate, key: bob.kit.key });
  assert.equal(other.status, 401);
  assert.ok(failed(other).includes('issuer'));
  const stranger = await call(url, {
    cert: ca,
    key: await readFile(path.join(directory, 'server.key')),
  });
  assert.equal(stranger.status, 401);
  assert.ok(failed(stranger).includes('openssl_chain'));

  const expected = new X509Certificate(client.cert).fingerprint256
    .replaceAll(':', '')
    .toLowerCase();
  const log = (await read(alice)).data.events;
  assert.equal(log.length, 4);
  assert.equal(log[2].id, good.data.receipt);
  assert.equal(log[2].certificate.sha256, expected);
  assert.equal(log[2].http.path, '/oauth2/token');
  assert.equal(log[2].http.clientId, 'abc');
  assert.equal(log[2].http.grantType, 'client_credentials');
  assert.ok(log[2].certificate.extendedKeyUsage[0].startsWith('clientAuth'));
  assert.deepEqual(log[2].certificate.keyUsage, ['digitalSignature']);
  assert.equal(log[3].ok, false);
  assert.equal(log[3].certificate, null);
  assert.equal((await read(alice, bob.token)).status, 404);
  assert.equal((await read(bob)).data.events.length, 0);

  // ── Imported CA-signed chain: chain rules ─────────────────────────────────
  const chainPem = alice.session.registration.chainPem;
  const [issuingPem, rootPem] = chainPem.match(
    /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----\n?/g,
  );
  const importCa = (extra) =>
    create({ name: 'Imported', method: 'ca-signed', source: 'import', ...extra });
  const rootOnly = await importCa({ chain: rootPem });
  assert.equal(rootOnly.status, 400);
  assert.match(rootOnly.data.problems.join(), /at least one intermediate/);
  const reversed = await importCa({ chain: rootPem + issuingPem });
  assert.equal(reversed.status, 400);
  assert.match(reversed.data.problems.join(), /reversed/);
  const withLeaf = await importCa({ chain: client.cert + chainPem });
  assert.equal(withLeaf.status, 400);
  assert.match(withLeaf.data.problems.join(), /end-entity/);
  const wrongDn = await importCa({
    chain: chainPem,
    certificate: client.cert,
    subjectDn: { O: 'Someone else' },
  });
  assert.equal(wrongDn.status, 400);
  assert.match(wrongDn.data.problems.join(), /Subject O/);

  const strict = (
    await importCa({
      chain: chainPem,
      certificate: client.cert,
      subjectDn: { CN: alice.kit.subjectDn.CN, O: 'mTLS Lab' },
      clientId: 'my-client',
    })
  ).data;
  assert.equal(strict.kit, null);
  const strictUrl = strict.session.url;
  const noClientId = await call(strictUrl, client);
  assert.equal(noClientId.status, 401);
  assert.deepEqual(failed(noClientId), ['client_id']);
  const jsonClientId = await call(strictUrl, {
    ...client,
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_id: 'my-client' }),
  });
  assert.deepEqual(failed(jsonClientId), ['client_id']);
  const accepted = await call(strictUrl, {
    ...client,
    ...form({ client_id: 'my-client', grant_type: 'client_credentials' }),
  });
  assert.equal(accepted.status, 200, JSON.stringify(accepted.data));
  assert.ok(accepted.data.checks.some((c) => c.id === 'dn_CN' && c.ok));

  const dnSession = (
    await importCa({ chain: chainPem, subjectDn: { OU: 'Payments' } })
  ).data;
  const dnCall = await call(dnSession.session.url, client);
  assert.equal(dnCall.status, 401);
  assert.deepEqual(failed(dnCall), ['dn_OU']);

  // A leaf without the clientAuth EKU passes OpenSSL but not the EKU rule.
  await writeFile(
    path.join(directory, 'pki.cnf'),
    '[req]\ndistinguished_name=dn\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n[noeku]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n',
  );
  const ec = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes'];
  await openssl('req', '-x509', '-config', 'pki.cnf', '-extensions', 'ca', ...ec, '-days', '1', '-subj', '/CN=Test Root', '-keyout', 'r.key', '-out', 'r.pem');
  await openssl('req', '-new', '-config', 'pki.cnf', ...ec, '-subj', '/CN=Test Issuing', '-keyout', 'i.key', '-out', 'i.csr');
  await openssl('x509', '-req', '-in', 'i.csr', '-CA', 'r.pem', '-CAkey', 'r.key', '-CAcreateserial', '-days', '1', '-extfile', 'pki.cnf', '-extensions', 'ca', '-out', 'i.pem');
  await openssl('req', '-new', '-config', 'pki.cnf', ...ec, '-subj', '/CN=No EKU', '-keyout', 'l.key', '-out', 'l.csr');
  await openssl('x509', '-req', '-in', 'l.csr', '-CA', 'i.pem', '-CAkey', 'i.key', '-CAcreateserial', '-days', '1', '-extfile', 'pki.cnf', '-extensions', 'noeku', '-out', 'l.pem');
  const own = async (name) => readFile(path.join(directory, name), 'utf8');
  const noEkuChain = (await own('i.pem')) + (await own('r.pem'));
  const precheck = await importCa({ chain: noEkuChain, certificate: await own('l.pem') });
  assert.equal(precheck.status, 400);
  assert.match(precheck.data.problems.join(), /clientAuth/);
  const ekuSession = (await importCa({ chain: noEkuChain })).data;
  const ekuCall = await call(ekuSession.session.url, {
    cert: await own('l.pem'),
    key: await own('l.key'),
  });
  assert.equal(ekuCall.status, 401);
  assert.deepEqual(failed(ekuCall), ['eku']);

  // ── Self-signed identity and JWKS ─────────────────────────────────────────
  const carol = (
    await create({ name: 'Carol', method: 'self-signed', source: 'generate' })
  ).data;
  const jwks = JSON.parse(carol.session.registration.jwks);
  assert.equal(jwks.keys[0].kty, 'RSA');
  assert.equal(jwks.keys[0].use, 'sig');
  assert.equal(jwks.keys[0].alg, 'RS256');
  assert.ok(jwks.keys[0].x5c[0] && jwks.keys[0].kid && jwks.keys[0].n);
  const selfClient = { cert: carol.kit.certificate, key: carol.kit.key };
  const selfCall = await call(carol.session.url, selfClient);
  assert.equal(selfCall.status, 200, JSON.stringify(selfCall.data));
  assert.deepEqual(
    selfCall.data.checks.map((c) => c.id),
    ['presented', 'possession', 'self_signed', 'jwks', 'validity', 'eku', 'ku'],
  );
  assert.ok(failed(await call(carol.session.url, client)).includes('self_signed'));

  const importSelf = (extra) =>
    create({ name: 'JWKS', method: 'self-signed', source: 'import', ...extra });
  const viaJwks = (await importSelf({ jwks: carol.session.registration.jwks })).data;
  assert.equal((await call(viaJwks.session.url, selfClient)).status, 200);
  const single = await importSelf({ jwks: JSON.stringify(jwks.keys[0]) });
  assert.equal(single.status, 400);
  assert.match(single.data.error, /single JWK/);
  const secret = await importSelf({
    jwks: JSON.stringify({ keys: [{ ...jwks.keys[0], d: 'AAAA' }] }),
  });
  assert.equal(secret.status, 400);
  assert.match(secret.data.problems.join(), /private key/);
  const viaPem = (await importSelf({ certificate: carol.kit.certificate })).data;
  assert.equal(JSON.parse(viaPem.session.registration.jwks).keys[0].kid, jwks.keys[0].kid);
  assert.equal((await importSelf({ certificate: client.cert })).status, 400);

  // ── PKCS#12 bundle, TLS versions, persistence ─────────────────────────────
  const p12 = {
    pfx: Buffer.from(alice.kit.p12, 'base64'),
    passphrase: alice.kit.password,
  };
  assert.equal((await call(url, { ...p12, maxVersion: 'TLSv1.2' })).status, 200);
  assert.equal((await call(url, { ...client, minVersion: 'TLSv1.3' })).status, 200);
  await stop();
  await start();
  assert.equal((await read(alice)).data.events.length, 6);
  assert.equal((await call(url, client)).status, 200);

  for (const event of [
    'server.started',
    'tls.server_certificate',
    'session.created',
    'probe.accepted',
    'probe.rejected',
    'api.rejected',
  ])
    assert.match(logs, new RegExp(' ' + event.replace('.', '\\.') + ' '), event);
  assert.match(logs, /probe\.rejected .*failed=presented/);
});
