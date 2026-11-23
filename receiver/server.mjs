import https from "node:https";
import net from "node:net";
import {
  X509Certificate,
  constants,
  createHash,
  createPublicKey,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import { promises as fs, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const exec = promisify(execFile);

// ─── Logging ────────────────────────────────────────────────────────────────
// One line per event: `<ISO time> <LEVEL> <event> key=value …`, readable in
// `docker compose logs` and easy to grep. LOG_LEVEL: debug | info | warn | error.
const LEVELS = { debug: 10, info: 20, warn: 30, error: 40 };
const threshold =
  LEVELS[String(process.env.LOG_LEVEL || "info").toLowerCase()] ?? LEVELS.info;
function log(level, event, fields = {}) {
  if (LEVELS[level] < threshold) return;
  let line = `${new Date().toISOString()} ${level.toUpperCase().padEnd(5)} ${event}`;
  for (const [name, value] of Object.entries(fields)) {
    if (value === undefined || value === null) continue;
    const text = Array.isArray(value) ? value.join(",") : String(value);
    if (!text) continue;
    line +=` ${name}=${/^[\w.:/@+,-]+$/.test(text) ? text : JSON.stringify(text)}`;
  }
  (LEVELS[level] >= LEVELS.warn ? process.stderr : process.stdout).write(
    line + "\n",
  );
}

// ─── Configuration ──────────────────────────────────────────────────────────
const base = path.dirname(fileURLToPath(import.meta.url));
const staticDir = path.resolve(base, "../dist");
const db = path.resolve(process.env.STATE_DIR || "./state");
const publicProbe = new URL(process.env.PROBE_URL || "https://localhost:8443");
if (
  publicProbe.protocol !== "https:" ||
  publicProbe.pathname !== "/" ||
  publicProbe.search ||
  publicProbe.hash ||
  publicProbe.username ||
  publicProbe.password
)
  throw Error("PROBE_URL must be an HTTPS origin");
const consolePort = Number(process.env.CONSOLE_PORT || 8089);
const probePort = Number(process.env.PROBE_PORT || 8443);
const certPath = process.env.SERVER_CERT || "./tls/fullchain.pem";
const keyPath = process.env.SERVER_KEY || "./tls/privkey.pem";
const cert = readFileSync(certPath);
const key = readFileSync(keyPath);
const lifetime = 60 * 60 * 1000;
const SESSION_FORMAT = 2;
const P12_ALIAS = "mtls-client";

// ─── Certificate helpers ────────────────────────────────────────────────────
const PEM_CERT = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
const pemBlocks = (text) => text.match(PEM_CERT) || [];
const sha256 = (data) => createHash("sha256").update(data).digest();
const fingerprint = (x) => sha256(x.raw).toString("hex");
const spkiDigest = (publicKey) =>
  sha256(publicKey.export({ type: "spki", format: "der" })).toString("hex");
const oneLine = (dn) => dn.split("\n").join(", ");
const iso = (date) => new Date(date).toISOString();
const validNow = (x, now = Date.now()) =>
  Date.parse(x.validFrom) <= now && now < Date.parse(x.validTo);
// X509Certificate.checkIssued() also requires keyCertSign, which a self-signed
// end-entity certificate does not have: compare names and verify the signature.
const isSelfSigned = (x) => x.issuer === x.subject && x.verify(x.publicKey);
const CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";
const EKU_NAMES = {
  "1.3.6.1.5.5.7.3.1": "serverAuth",
  "1.3.6.1.5.5.7.3.2": "clientAuth",
  "1.3.6.1.5.5.7.3.3": "codeSigning",
  "1.3.6.1.5.5.7.3.4": "emailProtection",
  "1.3.6.1.5.5.7.3.8": "timeStamping",
  "1.3.6.1.5.5.7.3.9": "OCSPSigning",
  "2.5.29.37.0": "anyExtendedKeyUsage",
};
const KU_NAMES = [
  "digitalSignature",
  "nonRepudiation",
  "keyEncipherment",
  "dataEncipherment",
  "keyAgreement",
  "keyCertSign",
  "cRLSign",
  "encipherOnly",
  "decipherOnly",
];
const CURVES = { prime256v1: "P-256", secp384r1: "P-384", secp521r1: "P-521" };
// Subject DN attributes an identity provider can compare (CA-signed clients).
const DN_ATTRS = {
  CN: "CN",
  O: "O",
  OU: "OU",
  C: "C",
  ST: "ST",
  L: "L",
  Email: "emailAddress",
};

// Minimal DER reader: Node exposes neither Key Usage bits nor a stable name for
// the Extended Key Usage list, so both are read from the certificate itself.
function derChildren(buf, start = 0, end = buf.length) {
  const nodes = [];
  for (let i = start; i < end; ) {
    const tag = buf[i];
    let length = buf[i + 1];
    let p = i + 2;
    if (length & 0x80) {
      const bytes = length & 0x7f;
      if (bytes < 1 || bytes > 4) throw Error("Unsupported DER length");
      length = 0;
      for (let k = 0; k < bytes; k++) length = length * 256 + buf[p++];
    }
    if (p + length > end) throw Error("Truncated DER");
    nodes.push({ tag, start: p, end: p + length });
    i = p + length;
  }
  return nodes;
}
function oid(bytes) {
  const first = bytes[0];
  const arcs = first < 80 ? [Math.floor(first / 40), first % 40] : [2, first - 80];
  let value = 0;
  for (const b of bytes.subarray(1)) {
    value = value * 128 + (b & 0x7f);
    if (!(b & 0x80)) arcs.push(value), (value = 0);
  }
  return arcs.join(".");
}
function usages(x) {
  const raw = x.raw;
  const result = { keyUsage: null, extendedKeyUsage: null };
  try {
    const [certificate] = derChildren(raw);
    const [tbs] = derChildren(raw, certificate.start, certificate.end);
    const wrapper = derChildren(raw, tbs.start, tbs.end).find((n) => n.tag === 0xa3);
    if (!wrapper) return result;
    const [list] = derChildren(raw, wrapper.start, wrapper.end);
    for (const ext of derChildren(raw, list.start, list.end)) {
      const parts = derChildren(raw, ext.start, ext.end);
      const id = oid(raw.subarray(parts[0].start, parts[0].end));
      const value = parts.at(-1);
      const [inner] = derChildren(raw, value.start, value.end);
      if (id === "2.5.29.15") {
        const bits = raw.subarray(inner.start + 1, inner.end);
        result.keyUsage = KU_NAMES.filter(
          (_, i) => (bits[i >> 3] ?? 0) & (0x80 >> (i & 7)),
        );
      } else if (id === "2.5.29.37") {
        result.extendedKeyUsage = derChildren(raw, inner.start, inner.end).map((n) =>
          oid(raw.subarray(n.start, n.end)),
        );
      }
    }
  } catch {
    // Malformed extensions: report them as absent.
  }
  return result;
}
const ekuName = (id) => (EKU_NAMES[id] ? `${EKU_NAMES[id]} (${id})` : id);
function keyLabel(publicKey) {
  const details = publicKey.asymmetricKeyDetails || {};
  if (publicKey.asymmetricKeyType.startsWith("rsa"))
    return `RSA ${details.modulusLength}`;
  if (publicKey.asymmetricKeyType === "ec")
    return `EC ${CURVES[details.namedCurve] || details.namedCurve}`;
  return publicKey.asymmetricKeyType.toUpperCase();
}
function describeCertificate(x) {
  const { keyUsage, extendedKeyUsage } = usages(x);
  return {
    subject: oneLine(x.subject),
    issuer: oneLine(x.issuer),
    serial: x.serialNumber,
    notBefore: iso(x.validFrom),
    notAfter: iso(x.validTo),
    key: keyLabel(x.publicKey),
    keyUsage,
    extendedKeyUsage: extendedKeyUsage?.map(ekuName) ?? null,
    selfSigned: isSelfSigned(x),
    sha256: fingerprint(x),
    x5tS256: sha256(x.raw).toString("base64url"),
  };
}
function dnValues(dn, attr) {
  const prefix = DN_ATTRS[attr] + "=";
  return dn
    .split("\n")
    .filter((part) => part.startsWith(prefix))
    .map((part) => part.slice(prefix.length));
}
// JWK as registered for a self-signed mTLS client (RFC 8705), with an
// RFC 7638 thumbprint as kid.
function jwkFor(x) {
  const jwk = x.publicKey.export({ format: "jwk" });
  const members = { RSA: ["e", "kty", "n"], EC: ["crv", "kty", "x", "y"], OKP: ["crv", "kty", "x"] }[
    jwk.kty
  ];
  const kid = sha256(
    JSON.stringify(Object.fromEntries(members.map((m) => [m, jwk[m]]))),
  ).toString("base64url");
  const alg =
    jwk.kty === "RSA"
      ? "RS256"
      : jwk.kty === "EC"
        ? { "P-256": "ES256", "P-384": "ES384", "P-521": "ES512" }[jwk.crv]
        : "EdDSA";
  const out = { kty: jwk.kty, use: "sig", kid, x5c: [x.raw.toString("base64")], alg };
  for (const m of members) if (m !== "kty") out[m] = jwk[m];
  return out;
}

// ─── mTLS client authentication checks ─────────────────────────────────────
const check = (id, label, ok, detail, hint) => ({
  id,
  label,
  ok,
  detail,
  ...(hint && !ok ? { hint } : {}),
});
// Rules identity providers commonly enforce for mTLS client authentication
// (RFC 8705 tls_client_auth / self_signed_tls_client_auth, FAPI 2.0).
function certificateChecks(x, s, now = Date.now()) {
  const list = [];
  if (s.method === "ca-signed") {
    const issuer = new X509Certificate(s.chain[0]);
    const named = x.issuer === issuer.subject;
    const signed = named && x.verify(issuer.publicKey);
    list.push(
      check(
        "issuer",
        "Issued by the first certificate of the chain",
        signed,
        !named
          ? `Issuer is "${oneLine(x.issuer)}" but the chain starts with "${oneLine(issuer.subject)}"`
          : signed
            ? `Signed by "${oneLine(issuer.subject)}"`
            : `Issuer name is "${oneLine(issuer.subject)}" but that key did not sign this certificate`,
        "The client certificate must be issued by the first certificate of the registered chain (the issuing intermediate).",
      ),
    );
  } else {
    const self = isSelfSigned(x);
    list.push(
      check(
        "self_signed",
        "Self-signed certificate",
        self,
        self
          ? "Issuer equals subject and the signature verifies with its own key"
          : `Issued by "${oneLine(x.issuer)}"`,
        "mTLS (self-signed) expects a self-signed certificate. Use mTLS (CA-signed) for a certificate issued by a CA.",
      ),
    );
    const digest = spkiDigest(x.publicKey);
    const match = s.keys.find((k) => k.spki === digest);
    list.push(
      check(
        "jwks",
        "Public key present in the JWKS",
        !!match,
        match
          ? `Matches kid ${match.kid || "(none)"}` +
              (match.x5t && match.x5t !== fingerprint(x)
                ? " (the JWKS x5c holds another certificate for this key)"
                : "")
          : `None of the ${s.keys.length} key(s) of the JWKS (kid ${s.keys.map((k) => k.kid || "(none)").join(", ")}) has this public key`,
        "Register at the identity provider the JWKS generated from this exact certificate.",
      ),
    );
  }
  const from = Date.parse(x.validFrom);
  const to = Date.parse(x.validTo);
  list.push(
    check(
      "validity",
      "Within its validity period",
      from <= now && now < to,
      now < from
        ? `Not valid before ${iso(from)}`
        : now >= to
          ? `Expired on ${iso(to)}`
          : `Valid until ${iso(to)}`,
      "Present a currently valid client certificate.",
    ),
  );
  const { keyUsage, extendedKeyUsage } = usages(x);
  list.push(
    check(
      "eku",
      "Extended Key Usage allows clientAuth",
      !!extendedKeyUsage?.includes(CLIENT_AUTH),
      extendedKeyUsage
        ? "EKU: " + extendedKeyUsage.map(ekuName).join(", ")
        : "No Extended Key Usage extension",
      "Reissue the certificate with extendedKeyUsage = clientAuth (OID 1.3.6.1.5.5.7.3.2).",
    ),
  );
  list.push(
    check(
      "ku",
      "Key Usage includes digitalSignature",
      !!keyUsage?.includes("digitalSignature"),
      keyUsage ? "KU: " + keyUsage.join(", ") : "No Key Usage extension",
      "Reissue the certificate with keyUsage = digitalSignature.",
    ),
  );
  if (s.method === "ca-signed")
    for (const [attr, expected] of Object.entries(s.subjectDn || {})) {
      const actual = dnValues(x.subject, attr);
      list.push(
        check(
          "dn_" + attr,
          `Subject ${attr} is "${expected}"`,
          actual.includes(expected),
          actual.length
            ? `Certificate has ${attr}=${actual.join(" / ")}`
            : `Certificate has no ${attr}`,
          "The identity provider compares the Subject DN attributes set in the client settings with the certificate.",
        ),
      );
    }
  return list;
}
const VERIFY_ERRORS = {
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: "its issuer is not in the configured chain",
  UNABLE_TO_GET_ISSUER_CERT: "its issuer is not in the configured chain",
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: "its issuer is not in the configured chain",
  DEPTH_ZERO_SELF_SIGNED_CERT: "it is self-signed",
  SELF_SIGNED_CERT_IN_CHAIN: "the chain ends with an untrusted self-signed certificate",
  CERT_HAS_EXPIRED: "a certificate of the chain has expired",
  CERT_NOT_YET_VALID: "a certificate of the chain is not yet valid",
  INVALID_PURPOSE: "it is not allowed for client authentication",
  CERT_SIGNATURE_FAILURE: "a signature of the chain is invalid",
  INVALID_CA: "an issuer of the chain is not a valid CA",
  PATH_LENGTH_EXCEEDED: "the chain exceeds a CA path length constraint",
};
// Reasons a TLS handshake can fail on the probe. Such failures happen before
// the URL is read, so they cannot be attached to a session.
function explainHandshake(err) {
  const code = String(err.code || err.message || "");
  if (/ALERT_(UNKNOWN_CA|CERTIFICATE_UNKNOWN|BAD_CERTIFICATE|CERTIFICATE_EXPIRED|UNSUPPORTED_CERTIFICATE|ACCESS_DENIED)/.test(code))
    return "The client rejected the probe's server certificate. Make the client trust it (complete public chain, or add it to the client's trust store).";
  if (/ALERT_HANDSHAKE_FAILURE/.test(code))
    return "The client aborted the handshake (handshake_failure): no common TLS version or cipher, or the client could not provide a certificate.";
  if (/PROTOCOL_VERSION|UNSUPPORTED_PROTOCOL|WRONG_VERSION_NUMBER|NO_PROTOCOLS_AVAILABLE|VERSION_TOO_LOW/.test(code))
    return "No common TLS version. The probe accepts TLS 1.2 and TLS 1.3.";
  if (/NO_SHARED_CIPHER|NO_CIPHERS/.test(code))
    return "No common cipher suite between the client and the probe.";
  if (/HTTP_REQUEST/.test(code))
    return "Plain HTTP was sent to the HTTPS probe. Use an https:// URL.";
  if (/SIGNATURE|DIGEST_CHECK/.test(code))
    return "The client's handshake signature is invalid: its private key does not match the certificate it sent.";
  if (/ECONNRESET|EPIPE|socket hang up/i.test(code))
    return "The client closed the connection during the handshake.";
  return err.message || code;
}
function maskIp(ip = "") {
  const v4 = /^(?:::ffff:)?(\d+\.\d+\.\d+)\.\d+$/.exec(ip);
  if (v4) return v4[1] + ".x";
  return ip.includes(":") ? ip.split(":").slice(0, 3).join(":") + ":…" : ip;
}

// ─── State ──────────────────────────────────────────────────────────────────
const sessions = new Map();
const rates = new Map();
const pendingWrites = new Map();
const handshakeFailures = [];
let creating = 0;
const hash = (value) => createHash("sha256").update(value).digest("hex");
const fail = (status, message, problems) =>
  Object.assign(new Error(message), { status, problems });
const file = (id) => path.join(db, id + ".json");
await fs.mkdir(db, { recursive: true, mode: 0o700 });
for (const entry of await fs.readdir(db)) {
  if (!/^[0-9a-f-]{36}\.json$/.test(entry)) continue;
  let s;
  try {
    s = JSON.parse(await fs.readFile(path.join(db, entry), "utf8"));
  } catch (err) {
    log("warn", "session.unreadable", { file: entry, error: err.message });
  }
  if (s?.format === SESSION_FORMAT && s.expires > Date.now()) {
    sessions.set(s.id, s);
    continue;
  }
  if (s && s.format !== SESSION_FORMAT)
    log("info", "session.discarded", { session: s.id, reason: "previous storage format" });
  await fs.unlink(path.join(db, entry)).catch(() => {});
}
function persist(s) {
  const task = (pendingWrites.get(s.id) || Promise.resolve())
    .catch(() => {})
    .then(async () => {
      const tmp = file(s.id) + ".tmp";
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

// ─── OpenSSL ────────────────────────────────────────────────────────────────
const OPENSSL_CONFIG = `[req]
distinguished_name = dn
[dn]
[root]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[issuing]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[selfsigned]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
`;
async function openssl(work, env = {}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "mtls-"));
  try {
    await fs.writeFile(path.join(dir, "lab.cnf"), OPENSSL_CONFIG);
    const run = (...args) =>
      exec("openssl", args, {
        cwd: dir,
        timeout: 20000,
        env: { ...process.env, ...env },
      });
    const read = (name, encoding = "utf8") =>
      fs.readFile(path.join(dir, name), encoding);
    return await work({ run, read });
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}
// Generates a test identity that meets common identity provider requirements:
// CA-signed: root CA → issuing intermediate → client (EKU clientAuth, KU digitalSignature).
// Self-signed: a single client certificate with the same extensions, plus its JWKS.
async function generateIdentity(method, id) {
  const short = id.slice(0, 8);
  const subjectDn = { CN: `client-${short}`, OU: "mTLS test", O: "mTLS Lab" };
  const subj = `/O=${subjectDn.O}/OU=${subjectDn.OU}/CN=${subjectDn.CN}`;
  const rsa = ["-newkey", "rsa:2048", "-nodes"];
  const password = randomBytes(16).toString("hex");
  return openssl(
    async ({ run, read }) => {
      let chain = [];
      if (method === "self-signed") {
        await run("req", "-x509", "-config", "lab.cnf", "-extensions", "selfsigned", ...rsa, "-days", "1", "-subj", subj, "-keyout", "client.key", "-out", "client.pem");
      } else {
        await run("req", "-x509", "-config", "lab.cnf", "-extensions", "root", ...rsa, "-days", "2", "-subj", `/O=mTLS Lab/CN=mTLS Lab Root CA ${short}`, "-keyout", "root.key", "-out", "root.pem");
        await run("req", "-new", "-config", "lab.cnf", ...rsa, "-subj", `/O=mTLS Lab/CN=mTLS Lab Issuing CA ${short}`, "-keyout", "issuing.key", "-out", "issuing.csr");
        await run("x509", "-req", "-in", "issuing.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-days", "2", "-extfile", "lab.cnf", "-extensions", "issuing", "-out", "issuing.pem");
        await run("req", "-new", "-config", "lab.cnf", ...rsa, "-subj", subj, "-keyout", "client.key", "-out", "client.csr");
        await run("x509", "-req", "-in", "client.csr", "-CA", "issuing.pem", "-CAkey", "issuing.key", "-CAcreateserial", "-days", "1", "-extfile", "lab.cnf", "-extensions", "client", "-out", "client.pem");
        chain = [
          new X509Certificate(await read("issuing.pem")).toString(),
          new X509Certificate(await read("root.pem")).toString(),
        ];
      }
      // A single entry (key + client certificate, no CA certificates): some
      // keystore readers (BouncyCastle) list CA certificates as extra entries,
      // and tools that pick "the first entry" then find no key. SHA1/3DES
      // encryption: the format every keystore reads (Java 8, macOS, Windows),
      // unlike OpenSSL 3's AES default.
      await run("pkcs12", "-export", "-inkey", "client.key", "-in", "client.pem", "-name", P12_ALIAS, "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1", "-passout", "env:LAB_P12", "-out", "client.p12");
      const leaf = new X509Certificate(await read("client.pem"));
      const privateKey = await read("client.key");
      return {
        leaf,
        chain,
        subjectDn,
        kit: {
          alias: P12_ALIAS,
          // Name proposed for the key / certificate entries in the systems
          // the developer configures (one per session, version 1).
          suggestedAlias: `mtls-lab-${short}`,
          fileStem: `mtls-${short}`,
          keyType: keyLabel(leaf.publicKey),
          password,
          p12: await read("client.p12", "base64"),
          key: privateKey,
          certificate: leaf.toString(),
          fullchain: chain.length ? leaf.toString() + chain[0] : null,
          // Key then certificate in one unencrypted PEM, for tools that import
          // "a PEM file" holding both.
          bundle: privateKey + leaf.toString(),
        },
      };
    },
    { LAB_P12: password },
  );
}
// Never-usable CA (its key is discarded) whose name is always advertised in the
// CertificateRequest. Like most identity providers, the probe therefore always
// sends a non-empty acceptable CA list, so Java, Scala and Go clients that do
// not force-send a self-signed certificate fail here as they would in production.
const placeholderCa = await openssl(async ({ run, read }) => {
  await run("req", "-x509", "-config", "lab.cnf", "-extensions", "root", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3650", "-subj", "/O=mTLS Lab/CN=mTLS Lab acceptable CA placeholder", "-keyout", "placeholder.key", "-out", "placeholder.pem");
  return new X509Certificate(await read("placeholder.pem")).toString();
});

// ─── Input validation ───────────────────────────────────────────────────────
function text(value, label, max) {
  if (value === undefined || value === null) return "";
  if (typeof value !== "string") throw fail(400, `Invalid ${label}.`);
  const trimmed = value.trim();
  if (trimmed.length > max) throw fail(400, `The ${label} is too long.`);
  return trimmed;
}
function parseSubjectDn(input) {
  if (input === undefined || input === null) return null;
  if (typeof input !== "object" || Array.isArray(input))
    throw fail(400, "Invalid Subject DN.");
  const out = {};
  for (const [attr, value] of Object.entries(input)) {
    if (!(attr in DN_ATTRS))
      throw fail(400, `Unknown Subject DN attribute "${attr}". Use ${Object.keys(DN_ATTRS).join(", ")}.`);
    const v = text(value, `Subject ${attr}`, 128);
    if (v) out[attr] = v;
  }
  return Object.keys(out).length ? out : null;
}
function parseCertificate(pem, label) {
  if (/PRIVATE KEY/.test(pem))
    throw fail(400, `The ${label} contains a private key. Paste only the public certificate.`);
  const blocks = pemBlocks(pem);
  if (blocks.length !== 1 || pem.replace(PEM_CERT, "").trim())
    throw fail(400, `Paste exactly one PEM certificate as the ${label}.`);
  try {
    return new X509Certificate(blocks[0]);
  } catch {
    throw fail(400, `The ${label} cannot be parsed.`);
  }
}
function parseChain(pem) {
  if (!pem)
    throw fail(400, "Paste the certificate chain registered at the identity provider (PEM).");
  if (/PRIVATE KEY/.test(pem))
    throw fail(400, "The chain contains a private key. Paste only public certificates.");
  const blocks = pemBlocks(pem);
  if (!blocks.length) throw fail(400, "No PEM certificate found in the chain.");
  if (blocks.length > 6) throw fail(400, "The chain holds more than 6 certificates.");
  let certs;
  try {
    certs = blocks.map((b) => new X509Certificate(b));
  } catch {
    throw fail(400, "A certificate of the chain cannot be parsed.");
  }
  const problems = [];
  if (pem.replace(PEM_CERT, "").trim())
    problems.push("The chain contains text outside the PEM certificate blocks.");
  if (certs.length < 2)
    problems.push(
      `The chain must contain at least one intermediate certificate and a root CA; this one holds ${certs.length} certificate.`,
    );
  if (certs.length > 1 && !certs[0].ca)
    problems.push(
      "The chain starts with an end-entity certificate. Paste only the intermediate(s) and the root; the client certificate has its own field.",
    );
  if (certs.length > 1 && isSelfSigned(certs[0]))
    problems.push(
      "The chain looks reversed: put the issuing intermediate first and the root last.",
    );
  certs.forEach((c, i) => {
    const name = `Certificate ${i + 1} (${oneLine(c.subject)})`;
    if (!c.ca && !(i === 0 && certs.length > 1))
      problems.push(`${name} is not a CA certificate (basicConstraints CA:TRUE).`);
    if (!validNow(c))
      problems.push(`${name} is not currently valid (${iso(c.validFrom)} → ${iso(c.validTo)}).`);
    const next = certs[i + 1];
    if (next && !(c.issuer === next.subject && c.verify(next.publicKey)))
      problems.push(
        `${name} is not issued by certificate ${i + 2} (${oneLine(next.subject)}). Order the chain from the intermediate that issues the client certificate up to the root.`,
      );
  });
  const root = certs.at(-1);
  if (!isSelfSigned(root))
    problems.push(
      `The last certificate (${oneLine(root.subject)}) must be a self-signed root CA (issuer = subject).`,
    );
  if (problems.length)
    throw fail(400, "The chain does not meet the requirements.", problems);
  return certs.map((c) => c.toString());
}
function parseJwks(raw) {
  let doc;
  try {
    doc = JSON.parse(raw);
  } catch {
    throw fail(400, "The JWKS is not valid JSON.");
  }
  if (!Array.isArray(doc?.keys))
    throw fail(
      400,
      doc?.kty
        ? 'This is a single JWK. A JWKS is expected: {"keys": [ … ]}.'
        : 'A JWKS is expected: {"keys": [ … ]}.',
    );
  if (doc.keys.length < 1 || doc.keys.length > 10)
    throw fail(400, "The JWKS must hold between 1 and 10 keys.");
  const keys = [];
  const problems = [];
  const warnings = [];
  doc.keys.forEach((jwk, i) => {
    const name = `Key ${i + 1}${jwk?.kid ? ` (kid ${jwk.kid})` : ""}`;
    if (!jwk || typeof jwk !== "object")
      return problems.push(`${name} is not a JSON object.`);
    if (["d", "p", "q", "dp", "dq", "qi", "k"].some((m) => m in jwk))
      return problems.push(`${name} contains private key material. Only the public key must be registered.`);
    let publicKey;
    try {
      publicKey = createPublicKey({ key: jwk, format: "jwk" });
    } catch (err) {
      return problems.push(`${name} is not a valid public JWK (${err.message}).`);
    }
    if (jwk.kty !== "RSA")
      warnings.push(`${name}: key type ${jwk.kty}. Some identity providers only accept RSA keys for self-signed mTLS.`);
    if (jwk.use && jwk.use !== "sig")
      warnings.push(`${name}: "use" is "${jwk.use}"; a signature key ("sig") is expected.`);
    if (!jwk.kid) warnings.push(`${name} has no "kid".`);
    const entry = { kid: jwk.kid || null, kty: jwk.kty, spki: spkiDigest(publicKey), x5t: null };
    if (jwk.x5c === undefined) {
      warnings.push(`${name} has no x5c: only its public key can be matched.`);
    } else if (!Array.isArray(jwk.x5c) || typeof jwk.x5c[0] !== "string") {
      problems.push(`${name}: x5c must be an array of base64 DER certificates.`);
    } else {
      let x;
      try {
        x = new X509Certificate(Buffer.from(jwk.x5c[0], "base64"));
      } catch {
        return problems.push(`${name}: the x5c certificate cannot be parsed (standard base64 DER expected).`);
      }
      if (spkiDigest(x.publicKey) !== entry.spki)
        return problems.push(`${name}: the x5c certificate does not hold the same public key as the JWK.`);
      entry.x5t = fingerprint(x);
      for (const c of certificateChecks(x, { method: "self-signed", keys: [entry] }))
        if (!c.ok) problems.push(`${name} (x5c): ${c.label.toLowerCase()} — ${c.detail}.`);
    }
    keys.push(entry);
  });
  if (problems.length)
    throw fail(400, "The JWKS does not meet the requirements.", problems);
  return { keys, jwks: JSON.stringify(doc, null, 2), warnings };
}

async function createSession(input) {
  if (!input || typeof input !== "object") throw fail(400, "Invalid request.");
  const name = text(input.name, "session name", 64);
  if (!name) throw fail(400, "Give the session a name.");
  if (!["ca-signed", "self-signed"].includes(input.method))
    throw fail(400, 'Choose the client authentication method: "ca-signed" or "self-signed".');
  if (!["generate", "import"].includes(input.source))
    throw fail(400, 'Choose the certificate source: "generate" or "import".');
  const id = randomUUID();
  const s = {
    format: SESSION_FORMAT,
    id,
    name,
    method: input.method,
    source: input.source,
    created: Date.now(),
    expires: Date.now() + lifetime,
    chain: [],
    keys: [],
    jwks: null,
    subjectDn: null,
    clientId: text(input.clientId, "client ID", 256) || null,
    certificate: null,
    events: [],
  };
  let kit = null;
  let warnings = [];
  if (input.source === "generate") {
    const identity = await generateIdentity(s.method, id);
    s.chain = identity.chain;
    s.certificate = describeCertificate(identity.leaf);
    if (s.method === "self-signed") {
      const jwk = jwkFor(identity.leaf);
      s.keys = [{ kid: jwk.kid, kty: jwk.kty, spki: spkiDigest(identity.leaf.publicKey), x5t: fingerprint(identity.leaf) }];
      s.jwks = JSON.stringify({ keys: [jwk] }, null, 2);
    }
    kit = { ...identity.kit, subjectDn: identity.subjectDn };
  } else if (s.method === "ca-signed") {
    s.chain = parseChain(text(input.chain, "chain", 60000));
    s.subjectDn = parseSubjectDn(input.subjectDn);
    const pem = text(input.certificate, "client certificate", 20000);
    if (pem) {
      const leaf = parseCertificate(pem, "client certificate");
      const failed = certificateChecks(leaf, s).filter((c) => !c.ok);
      if (failed.length)
        throw fail(
          400,
          "This client certificate would be rejected.",
          failed.map((c) => `${c.label} — ${c.detail}.`),
        );
      s.certificate = describeCertificate(leaf);
    }
  } else {
    const raw = text(input.jwks, "JWKS", 60000);
    const pem = text(input.certificate, "certificate", 20000);
    if (raw) {
      ({ keys: s.keys, jwks: s.jwks, warnings } = parseJwks(raw));
    } else if (pem) {
      const leaf = parseCertificate(pem, "self-signed certificate");
      const jwk = jwkFor(leaf);
      s.keys = [{ kid: jwk.kid, kty: jwk.kty, spki: spkiDigest(leaf.publicKey), x5t: fingerprint(leaf) }];
      const failed = certificateChecks(leaf, s).filter((c) => !c.ok);
      if (failed.length)
        throw fail(
          400,
          "This certificate would be rejected.",
          failed.map((c) => `${c.label} — ${c.detail}.`),
        );
      s.jwks = JSON.stringify({ keys: [jwk] }, null, 2);
      s.certificate = describeCertificate(leaf);
      if (jwk.kty !== "RSA")
        warnings.push(`Key type ${jwk.kty}: some identity providers only accept RSA keys for self-signed mTLS.`);
    } else {
      throw fail(400, "Paste the registered JWKS, or the self-signed certificate (PEM).");
    }
  }
  return { s, kit, warnings };
}

// ─── Probe (mTLS receiver) ──────────────────────────────────────────────────
function acceptableCas() {
  const pems = new Set([placeholderCa]);
  for (const s of sessions.values())
    if (s.expires > Date.now() && s.method === "ca-signed")
      for (const pem of s.chain) pems.add(pem);
  return [...pems];
}
const tlsOptions = () => ({
  cert,
  key,
  minVersion: "TLSv1.2",
  secureOptions: constants.SSL_OP_NO_TICKET,
  // Only CA-signed chains are trusted and advertised, as on most identity
  // providers: a self-signed client certificate is never in the acceptable CA list.
  ca: acceptableCas(),
});
function json(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(JSON.stringify(data, null, 2));
}
// Reads at most 64 KiB to find client_id / grant_type; the body is never stored.
async function inspectBody(req, url) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size <= 65536) chunks.push(chunk);
  }
  const type = String(req.headers["content-type"] || "").toLowerCase();
  const text = Buffer.concat(chunks).toString();
  const fields = { size, clientId: null, grantType: null, clientIdSource: null };
  const take = (get, source) => {
    if (!fields.clientId && get("client_id"))
      Object.assign(fields, { clientId: get("client_id"), clientIdSource: source });
    fields.grantType ||= get("grant_type") || null;
  };
  if (type.startsWith("application/x-www-form-urlencoded")) {
    const form = new URLSearchParams(text);
    take((n) => form.get(n), "form body");
  } else if (type.startsWith("application/json")) {
    try {
      const doc = JSON.parse(text);
      take((n) => (typeof doc?.[n] === "string" ? doc[n] : null), "JSON body");
    } catch {}
  }
  take((n) => url.searchParams.get(n), "query string");
  return fields;
}
async function handleProbe(req, res) {
  const socket = req.socket;
  const ip = socket.remoteAddress;
  const url = new URL(req.url, "https://probe.invalid");
  const match = /^\/probe\/([0-9a-f-]{36})(\/.*)?$/.exec(url.pathname);
  const s = match && sessions.get(match[1]);
  if (!s || s.expires <= Date.now()) {
    req.resume();
    log("warn", "probe.unknown_session", { ip, method: req.method, path: url.pathname });
    return json(res, 404, {
      verified: false,
      error: "unknown_session",
      error_description: match
        ? "This session does not exist or has expired. Create a new session in the console."
        : "Call the session URL shown in the console: /probe/{session id}[/any/path].",
    });
  }
  let body;
  try {
    body = await inspectBody(req, url);
  } catch (err) {
    log("info", "probe.aborted", { session: s.id, ip, error: err.message });
    return;
  }
  const x = socket.getPeerX509Certificate?.();
  const checks = [];
  if (!x) {
    checks.push(
      check(
        "presented",
        "Client certificate presented",
        false,
        "The client sent no certificate during the TLS handshake",
        s.method === "self-signed"
          ? "Like most identity providers, the probe does not list self-signed certificates among its acceptable CAs. Java, Scala and Go clients then send nothing: force-send the certificate (Java: wrap X509ExtendedKeyManager and pass null issuers; Go: GetClientCertificate). Also check that the client is configured with the certificate and key."
          : "Check that the client is configured with the certificate and its private key. Java, Scala and Go clients only send a certificate whose issuer is in the server's acceptable CA list, which contains this session's chain.",
      ),
    );
  } else {
    checks.push(
      check("presented", "Client certificate presented", true, oneLine(x.subject)),
      check(
        "possession",
        "Proof of private key possession",
        true,
        "The TLS handshake verified the client's signature (CertificateVerify)",
      ),
      ...certificateChecks(x, s),
    );
    if (s.method === "ca-signed") {
      const reason = VERIFY_ERRORS[socket.authorizationError];
      checks.splice(
        3,
        0,
        check(
          "openssl_chain",
          "Chain verifies with OpenSSL (client purpose)",
          socket.authorized,
          socket.authorized
            ? "Valid path to a configured root"
            : `${socket.authorizationError}${reason ? ": " + reason : ""}`,
          "The certificate must chain up to the root of the configured chain.",
        ),
      );
    }
  }
  if (s.clientId) {
    const sent = body.clientId;
    checks.push(
      check(
        "client_id",
        `Request client_id is "${s.clientId}"`,
        sent === s.clientId && body.clientIdSource !== "JSON body",
        sent
          ? `Received client_id=${sent} in the ${body.clientIdSource}`
          : "No client_id in the query string or form body",
        body.clientIdSource === "JSON body"
          ? "OAuth token endpoints read client_id from an application/x-www-form-urlencoded body, not JSON."
          : "The identity provider checks that the certificate belongs to the client_id sent in the request (form body of the token endpoint).",
      ),
    );
  }
  const failed = checks.filter((c) => !c.ok);
  const ok = failed.length === 0;
  const cipher = socket.getCipher?.();
  const event = {
    id: randomUUID(),
    at: new Date().toISOString(),
    ok,
    reason: ok ? null : `${failed[0].label}: ${failed[0].detail}`,
    client: { ip },
    tls: {
      protocol: socket.getProtocol(),
      cipher: cipher?.standardName || cipher?.name || null,
      sni: socket.servername || null,
    },
    http: {
      method: req.method,
      path: match[2] || "/",
      query: url.search ? url.search.slice(0, 300) : null,
      userAgent: String(req.headers["user-agent"] || "").slice(0, 200) || null,
      contentType: String(req.headers["content-type"] || "").slice(0, 100) || null,
      bodyBytes: body.size,
      clientId: body.clientId?.slice(0, 256) ?? null,
      grantType: body.grantType?.slice(0, 100) ?? null,
    },
    certificate: x ? describeCertificate(x) : null,
    checks,
  };
  log(ok ? "info" : "warn", ok ? "probe.accepted" : "probe.rejected", {
    session: s.id,
    name: s.name,
    method: s.method,
    ip,
    request: `${req.method} ${event.http.path}`,
    tls: event.tls.protocol,
    subject: event.certificate?.subject ?? "(no certificate)",
    issuer: event.certificate?.issuer,
    sha256: event.certificate?.sha256,
    client_id: event.http.clientId,
    failed: failed.map((c) => c.id),
    reason: event.reason,
    receipt: event.id,
  });
  for (const c of failed)
    log("debug", "probe.check_failed", { session: s.id, check: c.id, detail: c.detail, hint: c.hint });
  s.events = [event, ...s.events].slice(0, 50);
  try {
    await persist(s);
  } catch (err) {
    log("error", "session.persist_failed", { session: s.id, error: err.message });
    return json(res, 503, { verified: false, error: "log_unavailable" });
  }
  json(res, ok ? 200 : 401, {
    verified: ok,
    ...(ok
      ? {}
      : { error: "invalid_client", error_description: event.reason }),
    session: s.id,
    method: s.method,
    receipt: event.id,
    timestamp: event.at,
    checks: checks.map(({ id, ok, label, detail, hint }) => ({ id, ok, label, detail, hint })),
    certificate: event.certificate,
  });
}
// The certificate is requested during the handshake but not enforced there:
// the probe completes the handshake so that every call (including one without
// a certificate or with an untrusted one) reaches the session log with the
// reason of the rejection, and is answered with a 401.
const receiver = https.createServer(
  {
    ...tlsOptions(),
    requestCert: true,
    rejectUnauthorized: false,
    maxHeaderSize: 16384,
  },
  (req, res) =>
    handleProbe(req, res).catch((err) => {
      log("error", "probe.error", { error: err.stack || err.message });
      if (!res.headersSent) json(res, 500, { verified: false, error: "server_error" });
    }),
);
// Keep idle connections from occupying a socket indefinitely.
receiver.setTimeout(15000);
receiver.on("secureConnection", (socket) => {
  socket.setTimeout(15000);
  const peer = socket.getPeerX509Certificate?.();
  log("debug", "tls.handshake_ok", {
    ip: socket.remoteAddress,
    protocol: socket.getProtocol(),
    cipher: socket.getCipher()?.standardName,
    sni: socket.servername,
    client_certificate: peer ? oneLine(peer.subject) : "(none)",
    authorized: socket.authorized,
    verify_error: socket.authorizationError,
  });
});
receiver.on("tlsClientError", (err, socket) => {
  const reason = explainHandshake(err);
  const benign = /ECONNRESET|EPIPE|socket hang up/i.test(err.code || err.message);
  handshakeFailures.unshift({
    at: new Date().toISOString(),
    ip: maskIp(socket.remoteAddress),
    code: err.code || null,
    reason,
  });
  handshakeFailures.length = Math.min(handshakeFailures.length, 30);
  log(benign ? "info" : "warn", "tls.handshake_failed", {
    ip: socket.remoteAddress,
    code: err.code,
    error: err.message,
    reason,
  });
  socket.destroy();
});
function refreshTrust() {
  const options = tlsOptions();
  receiver.setSecureContext(options);
  log("debug", "tls.trust_refreshed", { acceptable_cas: options.ca.length });
}

// ─── Console + API ──────────────────────────────────────────────────────────
function describe(s) {
  return {
    id: s.id,
    name: s.name,
    method: s.method,
    source: s.source,
    created: s.created,
    expires: s.expires,
    url: new URL("/probe/" + s.id, publicProbe).href,
    registration: {
      chain: s.chain.map((pem) => {
        const x = new X509Certificate(pem);
        return { subject: oneLine(x.subject), issuer: oneLine(x.issuer), notAfter: iso(x.validTo), sha256: fingerprint(x) };
      }),
      chainPem: s.chain.join("") || null,
      jwks: s.jwks,
      keys: s.keys.map(({ kid, kty }) => ({ kid, kty })),
      subjectDn: s.subjectDn,
      clientId: s.clientId,
    },
    certificate: s.certificate,
    events: s.events,
    handshakeFailures: handshakeFailures.filter((f) => Date.parse(f.at) >= s.created),
  };
}
// Only created sessions count toward the per-IP quota, so a rejected import
// can be corrected and retried.
function recentHits(ip) {
  return (rates.get(ip) || []).filter((t) => t > Date.now() - lifetime);
}
function limit(ip) {
  if (recentHits(ip).length >= 20 || sessions.size + creating >= 128 || creating >= 4)
    throw fail(429, "Creation limit reached. Try again later.");
}
async function readJson(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 262144) throw fail(413, "Payload too large.");
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString());
  } catch {
    throw fail(400, "Invalid JSON.");
  }
}
const mime = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css",
  ".js": "text/javascript",
  ".svg": "image/svg+xml",
};
const pages = new Set(["/", "/index.html", "/style.css", "/app.js", "/mark.svg"]);
const portal = https.createServer(
  { cert, key, minVersion: "TLSv1.2", maxHeaderSize: 16384 },
  async (req, res) => {
    const started = Date.now();
    const ip = req.socket.remoteAddress;
    const url = new URL(req.url, "https://localhost");
    res.on("finish", () =>
      log("debug", "http.request", {
        ip,
        method: req.method,
        path: url.pathname,
        status: res.statusCode,
        ms: Date.now() - started,
      }),
    );
    try {
      if (!url.pathname.startsWith("/api/")) {
        if (req.method !== "GET" || !pages.has(url.pathname))
          return json(res, 404, { error: "Not found." });
        const filename = path.join(
          staticDir,
          url.pathname === "/" ? "index.html" : url.pathname.slice(1),
        );
        const bytes = await fs.readFile(filename);
        res.writeHead(200, {
          "Content-Type": mime[path.extname(filename)],
          "X-Content-Type-Options": "nosniff",
        });
        return res.end(bytes);
      }
      const origin = req.headers.origin;
      if (origin && origin !== "https://" + req.headers.host)
        throw fail(403, "Console origin not allowed.");
      if (req.method === "GET" && url.pathname === "/api/health")
        return json(res, 200, {
          service: "mtls-lab",
          version: 2,
          probeOrigin: publicProbe.origin,
        });
      if (req.method === "GET" && url.pathname === "/api/probe-certificate")
        return json(res, 200, probeCertificate);
      if (req.method === "POST" && url.pathname === "/api/sessions") {
        if (!/^application\/json\b/i.test(req.headers["content-type"] || ""))
          throw fail(415, "JSON required.");
        const input = await readJson(req);
        limit(ip);
        creating++;
        try {
          const { s, kit, warnings } = await createSession(input);
          const token = randomBytes(32).toString("hex");
          s.tokenHash = hash(token);
          await persist(s);
          sessions.set(s.id, s);
          rates.set(ip, [...recentHits(ip), Date.now()]);
          refreshTrust();
          log("info", "session.created", {
            session: s.id,
            name: s.name,
            method: s.method,
            source: s.source,
            ip,
            chain: s.chain.map((p) => oneLine(new X509Certificate(p).subject)).join(" <- "),
            kids: s.keys.map((k) => k.kid || "(none)"),
            subject_dn: s.subjectDn ? JSON.stringify(s.subjectDn) : null,
            client_id: s.clientId,
            certificate: s.certificate?.subject,
            expires: iso(s.expires),
          });
          for (const warning of warnings)
            log("info", "session.warning", { session: s.id, warning });
          return json(res, 201, { session: describe(s), token, kit, warnings });
        } finally {
          creating--;
        }
      }
      const match = /^\/api\/sessions\/([0-9a-f-]{36})$/.exec(url.pathname);
      if (req.method === "GET" && match) {
        const s = sessions.get(match[1]);
        const token = req.headers.authorization?.replace(/^Bearer /, "") || "";
        if (
          !s ||
          s.expires <= Date.now() ||
          !timingSafeEqual(Buffer.from(s.tokenHash), Buffer.from(hash(token)))
        )
          throw fail(404, "Session not found or expired.");
        return json(res, 200, describe(s));
      }
      throw fail(404, "Not found.");
    } catch (e) {
      if (e.status)
        log(e.status >= 500 ? "error" : "warn", "api.rejected", {
          ip,
          method: req.method,
          path: url.pathname,
          status: e.status,
          error: e.message,
          problems: e.problems?.join(" | "),
        });
      else
        log("error", "api.error", {
          ip,
          method: req.method,
          path: url.pathname,
          error: e.stack || e.message,
        });
      json(res, e.status || 500, {
        error: e.status ? e.message : "Receiver error.",
        ...(e.problems ? { problems: e.problems } : {}),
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
      log("info", "session.expired", { session: id, name: s.name, events: s.events.length });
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

// ─── Startup ────────────────────────────────────────────────────────────────
// The chain the probe presents, so the console can tell what a client must
// trust: the root that issued the last certificate sent (or the self-signed
// certificate itself).
const probeCertificate = (() => {
  const blocks = pemBlocks(cert.toString());
  const chain = (blocks.length ? blocks : [cert]).map((pem) => new X509Certificate(pem));
  const last = chain.at(-1);
  const selfSigned = isSelfSigned(chain[0]);
  return {
    host: publicProbe.hostname,
    selfSigned,
    trustAnchor: isSelfSigned(last) ? oneLine(last.subject) : oneLine(last.issuer),
    chain: chain.map((x) => ({
      subject: oneLine(x.subject),
      issuer: oneLine(x.issuer),
      notAfter: iso(x.validTo),
      sha256: fingerprint(x),
    })),
    pem: chain.map((x) => x.toString()).join(""),
    leafPem: chain[0].toString(),
  };
})();
function inspectServerCertificate() {
  const blocks = pemBlocks(cert.toString());
  const leaf = new X509Certificate(blocks[0] ?? cert);
  const host = publicProbe.hostname.replace(/^\[|\]$/g, "");
  const covered = net.isIP(host) ? leaf.checkIP(host) : leaf.checkHost(host);
  log("info", "tls.server_certificate", {
    file: certPath,
    subject: oneLine(leaf.subject),
    issuer: oneLine(leaf.issuer),
    san: leaf.subjectAltName,
    not_after: iso(leaf.validTo),
    chain_length: blocks.length,
    sha256: fingerprint(leaf),
  });
  if (!covered)
    log("warn", "tls.server_certificate.host_mismatch", {
      probe_host: host,
      hint: "The server certificate does not cover the PROBE_URL host: clients that verify the hostname will reject the probe.",
    });
  if (!validNow(leaf))
    log("error", "tls.server_certificate.not_valid", {
      not_before: iso(leaf.validFrom),
      not_after: iso(leaf.validTo),
    });
  if (isSelfSigned(leaf))
    log("warn", "tls.server_certificate.self_signed", {
      hint: "Clients must explicitly trust this certificate (trust store).",
    });
  else if (blocks.length < 2)
    log("warn", "tls.server_certificate.incomplete_chain", {
      hint: "SERVER_CERT holds only the leaf. Provide the full chain: Java and most HTTP clients do not fetch missing intermediates.",
    });
}
inspectServerCertificate();
await Promise.all([
  new Promise((resolve) => receiver.listen(probePort, "0.0.0.0", resolve)),
  new Promise((resolve) =>
    portal.listen(consolePort, process.env.CONSOLE_BIND || "0.0.0.0", resolve),
  ),
]);
log("info", "server.started", {
  console_port: consolePort,
  probe_port: probePort,
  probe_url: publicProbe.origin,
  state_dir: db,
  sessions_restored: sessions.size,
  log_level: Object.keys(LEVELS).find((l) => LEVELS[l] === threshold),
  node: process.version,
});
