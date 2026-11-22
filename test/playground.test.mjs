import assert from 'node:assert/strict';
import { spawn, execFile } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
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

test('A visitor creates a test over HTTPS and only the right certificate validates the probe', async (t) => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'mtls-public-'));
  const reserved = await Promise.all([reservePort(), reservePort()]);
  const [webPort, probePort] = reserved.map((server) => server.address().port);
  let child;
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
  await exec(
    'openssl',
    [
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
    ],
    { cwd: directory },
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
      req.setTimeout(5000, () => req.destroy(new Error('Timed out')));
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
      },
      stdio: 'ignore',
    });
    for (let i = 0; i < 100; i++) {
      try {
        if ((await request(web + '/api/health')).status === 200) return;
      } catch {}
      if (child.exitCode !== null)
        throw new Error('The server exited on startup.');
      await delay(25);
    }
    throw new Error('The server is not responding.');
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
  await Promise.all(
    reserved.map((server) => new Promise((resolve) => server.close(resolve))),
  );
  await start();
  const page = await request(web + '/');
  assert.equal(page.status, 200);
  assert.match(page.data, /Create a session/);
  assert.doesNotMatch(page.data, /Connect a receiver|Management URL/);
  assert.equal(
    (await create({ name: 'test', mode: 'issue' }, 'https://other.example'))
      .status,
    403,
  );
  const alice = await create({ name: 'Alice', mode: 'issue' });
  const bob = await create({ name: 'Bob', mode: 'issue' });
  assert.equal(alice.status, 201);
  assert.equal(bob.status, 201);
  const a = alice.data,
    b = bob.data;
  const url = a.session.url;
  assert.equal(new URL(url).origin, probe);
  assert.equal((await request(web + new URL(url).pathname)).status, 404);
  await assert.rejects(
    request(url),
    /certificate required|socket hang up|alert handshake failure/i,
  );
  const client = { cert: a.kit.certificate, key: a.kit.key };
  const good = await request(url, { ...client, method: 'POST' });
  assert.equal(good.status, 200);
  assert.equal(good.data.verified, true);
  assert.equal(
    (await request(url, { cert: b.kit.certificate, key: b.kit.key })).status,
    403,
  );
  await assert.rejects(
    request(url, {
      cert: ca,
      key: await readFile(path.join(directory, 'server.key')),
    }),
    /alert|socket hang up|reset/i,
  );
  const expected = new X509Certificate(client.cert).fingerprint256
    .replaceAll(':', '')
    .toLowerCase();
  const log = (await read(a)).data.events;
  assert.equal(log.length, 2);
  assert.equal(log[0].ok, false);
  assert.equal(log[1].id, good.data.receipt);
  assert.equal(log[1].fingerprint, expected);
  assert.equal((await read(a, b.token)).status, 404);
  assert.equal((await read(b)).data.events.length, 0);
  const publicState = JSON.parse(
    await readFile(
      path.join(directory, 'state', a.session.id + '.json'),
      'utf8',
    ),
  );
  const imported = await create({
    mode: 'import',
    name: 'Existing SaaS',
    leaf: client.cert,
    ca: publicState.ca,
  });
  assert.equal(imported.status, 201);
  assert.equal(imported.data.kit, null);
  assert.equal((await request(imported.data.session.url, client)).status, 200);
  assert.equal(
    (
      await create({
        mode: 'import',
        name: 'Bad CA',
        leaf: client.cert,
        ca: ca.toString(),
      })
    ).status,
    400,
  );
  const p12 = {
    pfx: Buffer.from(a.kit.p12, 'base64'),
    passphrase: a.kit.password,
  };
  assert.equal(
    (await request(url, { ...p12, maxVersion: 'TLSv1.2' })).status,
    200,
  );
  assert.equal(
    (await request(url, { ...client, minVersion: 'TLSv1.3' })).status,
    200,
  );
  await stop();
  await start();
  assert.equal((await read(a)).data.events.length, 4);
  assert.equal((await request(url, client)).status, 200);
});
