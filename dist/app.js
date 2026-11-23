'use strict';
const $ = (id) => document.getElementById(id);
const STORE = 'mtls.lab.sessions.v2';
const METHOD = {
  'ca-signed': 'CA-signed certificate (tls_client_auth)',
  'self-signed': 'Self-signed certificate (self_signed_tls_client_auth)',
};
const fromStore = (key, fallback) => {
  try {
    return JSON.parse(localStorage.getItem(key)) ?? fallback;
  } catch {
    return fallback;
  }
};
const put = (key, value) => {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {}
};
const saved = fromStore(STORE, []);
let entries = (Array.isArray(saved) ? saved : []).filter(
  (e) => e.expires > Date.now(),
);
const origin = location.origin;
let online = false,
  selected = null,
  session = null,
  kitRegistration = '',
  readError = '',
  generation = 0,
  polling = false;
const node = (tag, content, cls) => {
  const el = document.createElement(tag);
  if (content !== undefined && content !== null) el.textContent = content;
  if (cls) el.className = cls;
  return el;
};
function toast(message) {
  $('toast').textContent = message;
  $('toast').hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => ($('toast').hidden = true), 2200);
}
async function copy(value) {
  try {
    await navigator.clipboard.writeText(value);
    toast('Copied to clipboard.');
  } catch {
    const field = node('textarea');
    field.value = value;
    document.body.append(field);
    field.select();
    const ok = document.execCommand('copy');
    field.remove();
    toast(ok ? 'Copied.' : 'Copy the displayed value manually.');
  }
}
const humanTime = (t) =>
  new Date(t).toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
const button = (label, fn, cls = 'ghost') => {
  const b = node('button', label, cls);
  b.type = 'button';
  b.onclick = fn;
  return b;
};
function page(which) {
  const guide = which === 'guide';
  $('consolePage').hidden = guide;
  $('guidePage').hidden = !guide;
  document.querySelectorAll('nav button').forEach((b) => {
    b.classList.toggle('active', b.dataset.page === which);
    b.setAttribute('aria-current', b.dataset.page === which ? 'page' : 'false');
  });
}
function goto(which) {
  location.hash = which;
  page(which);
}
document
  .querySelectorAll('[data-page]')
  .forEach((b) => (b.onclick = () => goto(b.dataset.page)));
window.addEventListener('hashchange', () =>
  page(location.hash === '#guide' ? 'guide' : 'console'),
);
page(location.hash === '#guide' ? 'guide' : 'console');
document
  .querySelectorAll('[data-close]')
  .forEach((b) => (b.onclick = () => b.closest('dialog').close()));
async function request(route, opts = {}) {
  const res = await fetch(route, {
    mode: 'same-origin',
    credentials: 'same-origin',
    cache: 'no-store',
    ...opts,
    signal: AbortSignal.timeout(30000),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) {
    const err = Error(
      data?.error || `The management API answered HTTP ${res.status}.`,
    );
    err.problems = data?.problems || [];
    throw err;
  }
  return data;
}
function showAvailability(available) {
  online = available;
  $('availability').classList.toggle('live', online);
  $('connText').textContent = online
    ? 'Service online'
    : 'Service unavailable';
}
function activeEntries() {
  return entries.filter((e) => e.origin === origin && e.expires > Date.now());
}

// ─── New session form ───────────────────────────────────────────────────────
const choice = (name) =>
  document.querySelector(`[name=${name}]:checked`).value;
function syncForm() {
  const imported = choice('source') === 'import';
  const ca = choice('method') === 'ca-signed';
  $('importCa').hidden = !(imported && ca);
  $('importSelf').hidden = !(imported && !ca);
  $('chain').required = imported && ca;
  $('jwks').required = imported && !ca;
}
document
  .querySelectorAll('[name=method],[name=source]')
  .forEach((r) => (r.onchange = syncForm));
syncForm();
function showFormError(message, problems = []) {
  const box = $('formError');
  box.replaceChildren();
  if (!message) return;
  box.append(node('strong', message));
  if (problems.length) {
    const ul = node('ul');
    for (const p of problems) ul.append(node('li', p));
    box.append(ul);
  }
}
function showNotice(lines) {
  const box = $('formNotice');
  box.replaceChildren();
  box.hidden = !lines.length;
  if (!lines.length) return;
  box.append(node('strong', 'Accepted, with remarks:'));
  const ul = node('ul');
  for (const l of lines) ul.append(node('li', l));
  box.append(ul);
}
$('newSession').onsubmit = async (ev) => {
  ev.preventDefault();
  const method = choice('method');
  const source = choice('source');
  const input = {
    name: $('name').value.trim(),
    method,
    source,
    clientId: $('clientId').value.trim() || undefined,
  };
  if (source === 'import' && method === 'ca-signed') {
    input.chain = $('chain').value;
    if ($('leaf').value.trim()) input.certificate = $('leaf').value;
    const dn = {};
    document.querySelectorAll('[data-dn]').forEach((i) => {
      if (i.value.trim()) dn[i.dataset.dn] = i.value.trim();
    });
    if (Object.keys(dn).length) input.subjectDn = dn;
  }
  if (source === 'import' && method === 'self-signed') {
    const value = $('jwks').value.trim();
    if (value.startsWith('{')) input.jwks = value;
    else input.certificate = value;
  }
  const btn = $('createBtn');
  btn.disabled = true;
  btn.textContent =
    source === 'generate' ? 'Generating the identity…' : 'Checking…';
  showFormError('');
  showNotice([]);
  try {
    const data = await request('/api/sessions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    });
    const s = data.session;
    const e = {
      id: s.id,
      origin,
      name: s.name,
      expires: s.expires,
      token: data.token,
    };
    entries = [e, ...entries.filter((v) => v.expires > Date.now())];
    put(STORE, entries);
    showAvailability(true);
    selected = e;
    session = s;
    generation++;
    readError = '';
    render();
    showNotice(data.warnings || []);
    if (data.kit) openKit(data.kit, s);
    else toast('Session created.');
  } catch (e) {
    showFormError(
      e instanceof TypeError
        ? 'The service is unreachable. Try again in a moment.'
        : e.message,
      e.problems,
    );
  } finally {
    btn.disabled = false;
    btn.textContent = 'Create the session';
  }
};

// ─── Test identity dialog ───────────────────────────────────────────────────
// One card per file of the kit, with what an import form asks for: format,
// alias, key index, passwords.
const P12_ALIAS = 'mtls-client';
const PROBE_ALIAS = 'mtls-lab-probe';
const aliasFor = (s) => 'mtls-lab-' + s.id.slice(0, 8);
let probeCert = null;
function copyable(value) {
  const wrap = node('span', undefined, 'copyable');
  wrap.append(node('code', value), button('Copy', () => copy(value), 'mini'));
  return wrap;
}
function fileCard(name, title, description, rows, data, binary = false) {
  const card = node('div', undefined, 'file');
  const head = node('div', undefined, 'row-between');
  const label = node('div');
  label.append(node('strong', title), node('code', name, 'filename'));
  head.append(label, button('Download', () => download(name, data, binary)));
  card.append(head, node('small', description), facts(rows));
  return card;
}
function openKit(k, s) {
  const ca = s.method === 'ca-signed';
  const stem = k.fileStem;
  const cert = s.certificate;
  $('kitSummary').replaceChildren(
    facts([
      ['Alias to use', copyable(k.suggestedAlias)],
      ['Version', '1'],
      ['Key', `${k.keyType}, generated for this session`],
      ['Certificate', cert.subject],
      ['Valid until', cert.notAfter],
    ]),
  );
  const files = [
    fileCard(
      `${stem}.p12`,
      'Key store (PKCS#12)',
      'Private key and client certificate in one password-protected file. Import it where the client asks for a key store (PKCS12, .p12, .pfx).',
      [
        ['Format', 'PKCS12'],
        ['Alias in the file', copyable(k.alias)],
        ['Key index', '1: the file holds a single entry (leave empty if optional)'],
        ['Keystore password', copyable(k.password)],
        ['Key password', 'Same as the keystore password'],
        ['Encryption', 'PBE-SHA1-3DES, MAC SHA-1 (readable by Java 8+, Windows, macOS)'],
      ],
      k.p12,
      true,
    ),
    fileCard(
      `${stem}-key-and-cert.pem`,
      'Private key + certificate (PEM)',
      'One PEM file holding the private key, then the client certificate, for import forms that take a single PEM file.',
      [
        ['Content', 'PRIVATE KEY (PKCS#8), then CERTIFICATE'],
        ['Password', 'None (unencrypted)'],
      ],
      k.bundle,
    ),
    fileCard(
      `${stem}-cert.pem`,
      'Client certificate (PEM)',
      'The public certificate alone, for tools that take the certificate and the key as separate files.',
      [
        ['Subject', cert.subject],
        ['Issuer', cert.issuer],
        ['SHA-256', cert.sha256, true],
      ],
      k.certificate,
    ),
  ];
  if (k.fullchain)
    files.push(
      fileCard(
        `${stem}-fullchain.pem`,
        'Certificate + intermediate (PEM)',
        'For clients that must send the issuing intermediate during the handshake. The probe does not need it.',
        [['Content', 'Client certificate, then issuing intermediate']],
        k.fullchain,
      ),
    );
  files.push(
    fileCard(
      `${stem}-key.pem`,
      'Private key (PEM)',
      'The private key alone, to pair with the certificate file. Keep it secret.',
      [
        ['Type', k.keyType],
        ['Format', 'PKCS#8 PEM (BEGIN PRIVATE KEY), unencrypted'],
        ['Pair with', `${stem}-cert.pem`],
      ],
      k.key,
    ),
    node(
      'small',
      'If an import form asks for a key ID (kid) used to sign JWTs, leave it empty: mTLS does not use it.',
      'fieldhint',
    ),
  );
  $('kitFiles').replaceChildren(...files);
  $('kitRegistrationHelp').textContent = ca
    ? 'In the client settings of your identity provider, choose mTLS with a CA-signed certificate (tls_client_auth) and register this chain:'
    : 'In the client settings of your identity provider, choose mTLS with a self-signed certificate (self_signed_tls_client_auth) and register this JWKS:';
  kitRegistration = ca ? s.registration.chainPem : s.registration.jwks;
  $('kitRegistrationFacts').replaceChildren(
    facts([
      ['Alias to use', copyable(`${k.suggestedAlias}-${ca ? 'chain' : 'jwks'}`)],
      [
        'Content',
        ca
          ? 'Issuing intermediate, then root (2 PEM certificates)'
          : `JWKS with 1 ${k.keyType} key, kid ${s.registration.keys[0].kid}`,
      ],
      [
        'Subject DN (optional)',
        ca
          ? Object.entries(k.subjectDn)
              .map(([a, v]) => `${a}=${v}`)
              .join(', ')
          : null,
      ],
    ]),
  );
  $('kitRegistration').textContent = kitRegistration;
  $('kitTrust').replaceChildren(renderTrust());
  $('kitDialog').showModal();
}
// What a client must trust to accept the probe's server certificate.
function renderTrust() {
  const box = node('div');
  const p = probeCert;
  if (!p) {
    box.append(node('small', 'The probe certificate could not be loaded.', 'fieldhint'));
    return box;
  }
  box.append(
    node(
      'small',
      p.selfSigned
        ? 'The probe uses a self-signed server certificate: your client must trust it explicitly. Add the probe certificate to its trusted certificates.'
        : 'The probe presents a public certificate chain that most clients already trust. If yours only trusts an explicit list of certificates, add the root below: it does not change when the probe certificate is renewed. Otherwise add the probe certificate itself, and replace it at each renewal.',
      'fieldhint',
    ),
    facts([
      ['Host', p.host],
      ['Root to trust', p.trustAnchor],
      ['Alias to use', copyable(PROBE_ALIAS)],
      [
        'Probe certificate',
        `${p.chain[0].subject} · until ${p.chain[0].notAfter.slice(0, 10)}`,
      ],
      ['Chain sent', p.chain.map((c, i) => `${i}. ${c.subject}`).join('\n')],
    ]),
  );
  const actions = node('div', undefined, 'downloads');
  actions.append(
    button('Probe certificate .pem', () => download(`${p.host}.pem`, p.leafPem)),
    button('Probe chain .pem', () => download(`${p.host}-chain.pem`, p.pem)),
  );
  box.append(actions);
  if (!p.selfSigned)
    box.append(
      node(
        'small',
        `The root “${p.trustAnchor}” is not sent by the probe: download it from its certificate authority's website.`,
        'fieldhint',
      ),
    );
  return box;
}
function download(name, data, isBinary = false) {
  if (!data) return;
  const bytes = isBinary
    ? Uint8Array.from(atob(data), (c) => c.charCodeAt(0))
    : data;
  const url = URL.createObjectURL(
    new Blob([bytes], { type: 'application/octet-stream' }),
  );
  const a = node('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
$('copyRegistration').onclick = () => copy(kitRegistration);
// The cards hold the private key and its password: drop them on close.
$('kitDialog').addEventListener('close', () => {
  $('kitFiles').replaceChildren();
  $('kitSummary').replaceChildren();
});

// ─── Session log ────────────────────────────────────────────────────────────
async function select(e) {
  selected = e;
  session = null;
  generation++;
  readError = '';
  render();
  await refresh();
}
async function refresh() {
  if (!selected) return;
  const current = generation;
  const e = selected;
  try {
    const data = await request('/api/sessions/' + e.id, {
      headers: { Authorization: 'Bearer ' + e.token },
    });
    if (current !== generation) return;
    session = data;
    readError = '';
  } catch (err) {
    if (current !== generation) return;
    readError =
      e.expires <= Date.now()
        ? 'This session has expired. Create a new session.'
        : err.message;
  }
  render();
}
$('refresh').onclick = refresh;
setInterval(async () => {
  if (document.hidden || !selected || polling || !online) return;
  if (selected.expires <= Date.now()) {
    readError = 'This session has expired. Create a new session.';
    render();
    return;
  }
  polling = true;
  try {
    await refresh();
  } finally {
    polling = false;
  }
}, 3500);
function facts(rows) {
  const dl = node('dl', undefined, 'facts');
  for (const [label, value, mono] of rows) {
    if (value === undefined || value === null || value === '') continue;
    const dd = node('dd', undefined, mono ? 'mono' : '');
    if (value instanceof Node) dd.append(value);
    else dd.textContent = value;
    dl.append(node('dt', label), dd);
  }
  return dl;
}
function renderIdentity(s) {
  const box = node('div', undefined, 'line');
  box.append(
    node('h4', 'Client identity (from the kit)'),
    facts([
      ['Alias to use', copyable(aliasFor(s))],
      ['Version', '1'],
      ['Alias in the .p12', copyable(P12_ALIAS)],
      ['Key index', '1 (single entry)'],
      ['Passwords', 'Keystore and key share the password shown once in the kit'],
      ['Certificate', s.certificate.subject],
      ['SHA-256', s.certificate.sha256, true],
    ]),
  );
  return box;
}
function renderChecks(checks) {
  const ul = node('ul', undefined, 'checks');
  for (const c of checks) {
    const li = node('li', undefined, c.ok ? 'pass' : 'fail');
    li.append(node('span', c.ok ? '✓' : '✗', 'mark'));
    const body = node('div');
    body.append(node('strong', c.label), node('small', c.detail));
    if (c.hint) body.append(node('small', c.hint, 'hint'));
    li.append(body);
    ul.append(li);
  }
  return ul;
}
function renderEvent(e) {
  const item = node('div', undefined, 'event');
  const head = node('div', undefined, 'row-between');
  head.append(
    node(
      'span',
      e.ok ? 'Accepted' : 'Rejected',
      e.ok ? 'pill ok' : 'pill bad',
    ),
    node('small', humanTime(e.at)),
  );
  item.append(
    head,
    node(
      'div',
      `${e.http.method} ${e.http.path}${e.http.query || ''} · ${e.tls.protocol} · from ${e.client.ip}`,
      'digest mono',
    ),
  );
  if (!e.ok) item.append(node('p', e.reason, 'reason'));
  item.append(renderChecks(e.checks));
  const tech = node('details', undefined, 'tech');
  tech.append(node('summary', 'Technical details'));
  const c = e.certificate;
  tech.append(
    facts([
      ['TLS', `${e.tls.protocol} · ${e.tls.cipher || '?'}`],
      ['SNI', e.tls.sni],
      ['Content-Type', e.http.contentType],
      ['Body', `${e.http.bodyBytes} bytes (not stored)`],
      ['client_id', e.http.clientId, true],
      ['grant_type', e.http.grantType, true],
      ['User-Agent', e.http.userAgent],
      ['Subject', c?.subject ?? 'No certificate presented'],
      ['Issuer', c?.issuer],
      ['Serial', c?.serial, true],
      ['Validity', c && `${c.notBefore} → ${c.notAfter}`],
      ['Key', c?.key],
      ['Key Usage', c && (c.keyUsage?.join(', ') || 'absent')],
      ['Ext. Key Usage', c && (c.extendedKeyUsage?.join(', ') || 'absent')],
      ['SHA-256', c?.sha256, true],
      ['x5t#S256', c?.x5tS256, true],
      ['Receipt', e.id, true],
    ]),
  );
  item.append(tech);
  return item;
}
function renderConfig(s) {
  const box = node('div', undefined, 'line');
  box.append(node('h4', 'What this session checks'));
  const t = s.registration;
  const ca = s.method === 'ca-signed';
  const rows = [['Method', METHOD[s.method]]];
  if (ca) {
    rows.push(
      [
        'Chain',
        t.chain
          .map((c, i) => `${i + 1}. ${c.subject} (until ${c.notAfter.slice(0, 10)})`)
          .join('\n'),
      ],
      [
        'Subject DN',
        t.subjectDn
          ? Object.entries(t.subjectDn)
              .map(([a, v]) => `${a}=${v}`)
              .join(', ')
          : 'Not checked',
      ],
      [
        'Rules',
        'Issued by chain certificate 1 · chains to the root · EKU clientAuth · KU digitalSignature · validity',
      ],
    );
  } else {
    rows.push(
      ['JWKS', t.keys.map((k) => `${k.kty} kid ${k.kid || '(none)'}`).join('\n')],
      [
        'Rules',
        'Self-signed · public key in the JWKS · EKU clientAuth · KU digitalSignature · validity',
      ],
    );
  }
  rows.push(['client_id', t.clientId || 'Not checked', !!t.clientId]);
  if (s.certificate) rows.push(['Certificate', s.certificate.subject]);
  box.append(facts(rows));
  const actions = node('div', undefined, 'downloads');
  if (t.chainPem)
    actions.append(button('Copy the chain', () => copy(t.chainPem)));
  if (t.jwks) actions.append(button('Copy the JWKS', () => copy(t.jwks)));
  box.append(actions);
  return box;
}
function renderHandshakes(list) {
  const box = node('div', undefined, 'line');
  box.append(
    node('h4', 'TLS handshake failures on the probe'),
    node(
      'small',
      'These failures happen before the URL is read, so they cannot be tied to a session: they come from every client of the probe.',
    ),
  );
  const ul = node('ul', undefined, 'checks');
  for (const f of list) {
    const li = node('li', undefined, 'fail');
    li.append(node('span', '✗', 'mark'));
    const body = node('div');
    body.append(
      node('strong', `${humanTime(f.at)} · ${f.ip}`),
      node('small', f.reason),
    );
    if (f.code) body.append(node('small', f.code, 'mono'));
    li.append(body);
    ul.append(li);
  }
  box.append(ul);
  return box;
}
function render() {
  const journal = $('journal');
  journal.replaceChildren();
  $('refresh').hidden = !selected;
  if (!session) {
    const c = node('div', undefined, 'empty');
    const icon = node('span', undefined, 'empty-art');
    icon.setAttribute('aria-hidden', 'true');
    c.append(
      icon,
      node(
        'strong',
        readError
          ? 'Log unavailable'
          : selected
            ? 'Loading log…'
            : 'No session selected',
      ),
      node(
        'p',
        readError ||
          'Create a session to get its URL, then call it from your client with its certificate.',
      ),
    );
    journal.append(c);
  }
  if (session) {
    const c = node('div', undefined, 'sessionBody');
    const row = node('div', undefined, 'row-between');
    row.append(
      node('h3', session.name),
      node('span', session.expires > Date.now() ? 'Open' : 'Expired', 'pill'),
    );
    c.append(
      row,
      node(
        'small',
        `${METHOD[session.method]} · ${session.source === 'generate' ? 'generated identity' : 'imported'} · expires at ${humanTime(session.expires)}`,
      ),
    );
    const endpoint = node('div', undefined, 'endpoint');
    endpoint.append(
      node('code', session.url),
      button('Copy', () => copy(session.url)),
    );
    c.append(
      endpoint,
      node(
        'small',
        'Call this URL from your client in place of the identity provider endpoint. Any sub-path is accepted, e.g. …/oauth2/token.',
      ),
    );
    if (readError) c.append(node('p', readError, 'error'));
    c.append(renderConfig(session));
    if (session.source === 'generate' && session.certificate)
      c.append(renderIdentity(session));
    if (probeCert) {
      const trust = node('div', undefined, 'line');
      trust.append(node('h4', 'Trust the probe (server certificate)'), renderTrust());
      c.append(trust);
    }
    const list = node('div', undefined, 'line');
    list.append(node('h4', `Calls received (${session.events.length})`));
    if (!session.events.length)
      list.append(
        node(
          'p',
          'Waiting for the first call. Every call that completes the TLS handshake is logged here, with or without a certificate.',
          'emptyrow',
        ),
      );
    for (const e of session.events) list.append(renderEvent(e));
    c.append(list);
    if (session.handshakeFailures?.length)
      c.append(renderHandshakes(session.handshakeFailures));
    journal.append(c);
  }
  const list = $('sessionList');
  list.replaceChildren();
  const mine = activeEntries();
  if (!mine.length)
    list.append(
      node('div', 'No active session in this browser.', 'emptyrow'),
    );
  for (const e of mine) {
    const b = button(
      '',
      () => select(e),
      'recentItem' + (selected?.id === e.id ? ' chosen' : ''),
    );
    b.append(
      node('span', e.name),
      node('small', 'Until ' + humanTime(e.expires)),
    );
    list.append(b);
  }
}
function draw() {
  const canvas = $('wave');
  const { width: w, height: h } = canvas.getBoundingClientRect();
  if (!w || !h) return;
  const d = window.devicePixelRatio || 1;
  canvas.width = w * d;
  canvas.height = h * d;
  const c = canvas.getContext('2d');
  c.scale(d, d);
  const y = h * 0.44;
  function trace(points, color, width) {
    c.beginPath();
    points.forEach(([x, v], i) =>
      i ? c.lineTo(w * x, y + h * v) : c.moveTo(w * x, y + h * v),
    );
    c.strokeStyle = color;
    c.lineWidth = width;
    c.lineJoin = 'round';
    c.stroke();
  }
  trace(
    [
      [0, 0],
      [1, 0],
    ],
    '#556c50',
    1,
  );
  trace(
    [
      [0, 0],
      [0.08, 0],
      [0.11, -0.08],
      [0.14, 0.07],
      [0.18, -0.19],
      [0.22, 0.16],
      [0.26, -0.08],
      [0.29, 0],
      [0.36, 0],
      [0.39, 0.1],
      [0.43, -0.25],
      [0.47, 0.19],
      [0.51, -0.1],
      [0.54, 0.05],
      [0.57, 0],
      [0.65, 0],
      [0.69, -0.11],
      [0.72, 0.07],
      [0.76, -0.2],
      [0.8, 0.16],
      [0.83, -0.06],
      [0.86, 0],
      [1, 0],
    ],
    '#c9f56c',
    2,
  );
  for (const x of [0.014, 0.984]) {
    c.beginPath();
    c.arc(w * x, y, 2.6, 0, Math.PI * 2);
    c.fillStyle = '#daf5b5';
    c.fill();
  }
}
new ResizeObserver(draw).observe($('wave'));
render();
async function checkAvailability() {
  try {
    const health = await request('/api/health');
    showAvailability(health.service === 'mtls-lab' && health.version === 2);
  } catch {
    showAvailability(false);
  }
}
checkAvailability();
request('/api/probe-certificate')
  .then((data) => {
    probeCert = data;
    render();
  })
  .catch(() => {});
setInterval(() => {
  if (!document.hidden) checkAvailability();
}, 30000);
const lastSession = activeEntries()[0];
if (lastSession) select(lastSession);
