'use strict';
const $ = (id) => document.getElementById(id);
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
const saved = fromStore('mtls.lab.sessions', []);
let entries = (Array.isArray(saved) ? saved : []).filter(
  (e) => e.expires > Date.now(),
);
const origin = location.origin;
let online = false,
  selected = null,
  session = null,
  kit = null,
  readError = '',
  generation = 0,
  polling = false;
const node = (tag, content, cls) => {
  const el = document.createElement(tag);
  if (content !== undefined) el.textContent = content;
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
    signal: AbortSignal.timeout(12000),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data)
    throw Error(
      data?.error || 'The management API did not return a valid response.',
    );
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
document.querySelectorAll('[name=mode]').forEach(
  (r) =>
    (r.onchange = () => {
      const imported =
        document.querySelector('[name=mode]:checked').value === 'import';
      $('importFields').hidden = !imported;
      $('ca').required = imported;
      $('leaf').required = imported;
    }),
);
$('newSession').onsubmit = async (ev) => {
  ev.preventDefault();
  const mode = document.querySelector('[name=mode]:checked').value;
  const input = { name: $('name').value.trim(), mode };
  if (mode === 'import')
    Object.assign(input, { ca: $('ca').value, leaf: $('leaf').value });
  const btn = $('createBtn');
  btn.disabled = true;
  btn.textContent = 'Creating…';
  $('formError').textContent = '';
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
    put('mtls.lab.sessions', entries);
    showAvailability(true);
    selected = e;
    session = s;
    generation++;
    readError = '';
    render();
    if (data.kit) {
      kit = data.kit;
      $('password').value = kit.password;
      $('kitDialog').showModal();
    } else toast('Session created.');
  } catch (e) {
    $('formError').textContent =
      e instanceof TypeError
        ? 'The service is unreachable. Try again in a moment.'
        : e.message;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Create a session';
  }
};
function download(name, data, isBinary = false) {
  if (!kit) return;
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
$('p12').onclick = () => download('mtls-client.p12', kit.p12, true);
$('pem').onclick = () => download('mtls-client.pem', kit.certificate);
$('key').onclick = () => download('mtls-client-key.pem', kit.key);
$('copyPass').onclick = () => copy(kit.password);
$('kitDialog').addEventListener('close', () => {
  kit = null;
  $('password').value = '';
});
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
          'Create a session to get its endpoint and follow the calls from your SaaS.',
      ),
    );
    journal.append(c);
  }
  if (session) {
    const c = node('div', undefined, 'sessionBody');
    const row = node('div', undefined, 'row-between');
    row.append(
      node('h3', session.name),
      node(
        'span',
        session.expires > Date.now() ? 'Open' : 'Expired',
        'pill',
      ),
    );
    c.append(row, node('small', 'Expires at ' + humanTime(session.expires)));
    const endpoint = node('div', undefined, 'endpoint');
    endpoint.append(
      node('code', session.url),
      button('Copy', () => copy(session.url)),
    );
    c.append(
      endpoint,
      node(
        'small',
        'Configure this URL in the SaaS, then trigger its call.',
      ),
    );
    const fp = node('div', undefined, 'line');
    fp.append(
      node('small', 'Expected SHA-256 fingerprint'),
      node('div', session.fingerprint, 'digest mono'),
    );
    c.append(fp);
    if (readError) c.append(node('p', readError, 'error'));
    const list = node('div', undefined, 'line');
    list.append(node('h3', 'Observed calls'));
    if (!session.events.length) {
      list.append(
        node(
          'p',
          'Waiting for the first call. A TLS handshake failure happens before the URL is read and does not appear in this log.',
          'emptyrow',
        ),
      );
    }
    for (const e of session.events) {
      const item = node('div', undefined, 'event');
      const r = node('div', undefined, 'row-between');
      r.append(
        node(
          'span',
          e.ok ? 'Certificate accepted' : 'Certificate rejected',
          e.ok ? 'pill ok' : 'pill bad',
        ),
        node('small', humanTime(e.at)),
      );
      item.append(
        r,
        node(
          'div',
          e.method + ' · ' + e.protocol + ' · Serial ' + e.serial,
          'digest mono',
        ),
        node('div', 'SHA-256 ' + e.fingerprint, 'digest mono'),
        node('div', 'Receipt ' + e.id, 'digest mono'),
      );
      list.append(item);
    }
    c.append(list);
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
    showAvailability(health.service === 'mtls-lab' && health.version === 1);
  } catch {
    showAvailability(false);
  }
}
checkAvailability();
setInterval(() => {
  if (!document.hidden) checkAvailability();
}, 30000);
const lastSession = activeEntries()[0];
if (lastSession) select(lastSession);
