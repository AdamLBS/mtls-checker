# mTLS Lab

Shared web playground for checking the client certificate an application presents on an outbound mTLS call, against the rules an identity provider (CIAM, OAuth authorization server) applies to mTLS client authentication ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) `tls_client_auth` / `self_signed_tls_client_auth`, FAPI 2.0). The developer opens the site, creates a session, points their client at the session URL instead of the identity provider endpoint, and triggers a call. The log shows every rule that passed or failed, with the reason and a hint.

## Application

A single Node.js instance serves the console and the API over HTTPS on one port, and receives mTLS calls on a second. This separation lets the console open without a certificate in the browser. Both listeners terminate TLS themselves. The service uses Node.js 24 and OpenSSL 3, with no npm dependencies. The browser calls the API on its own origin.

| Entry point | Behavior |
| --- | --- |
| `GET /` | Shared web **console** |
| `POST /api/sessions` | Creates a one-hour session and returns the test URL, the read token and, for a generated identity, the test kit |
| `GET /api/sessions/{id}` | Reads the session and its log with `Authorization: Bearer {token}` |
| `GET /api/probe-certificate` | Public certificate chain of the probe and the root a client must trust |
| `/probe/{id}[/any/path]` on the mTLS port | Checks the client certificate and answers `200` (accepted) or `401 invalid_client`, with every check in JSON |

### Client authentication methods

| Method | Registered at the identity provider | Rules checked on each call |
| --- | --- | --- |
| `ca-signed` | PEM chain: at least one intermediate and a self-signed root, ordered from the issuing intermediate to the root. Optional expected Subject DN (CN, O, OU, C, ST, L, Email). | Issued by the first certificate of the chain, chains to the root (OpenSSL, client purpose), Extended Key Usage `clientAuth`, Key Usage `digitalSignature`, validity, Subject DN attributes. |
| `self-signed` | JWKS (`kty`, `use`, `kid`, `x5c`, `alg`, `n`, `e`). | Self-signed, public key present in the JWKS, Extended Key Usage `clientAuth`, Key Usage `digitalSignature`, validity. |

Both methods can also check an expected `client_id`, read from an `application/x-www-form-urlencoded` body or the query string, as a token endpoint does.

Each method has two sources:

- `generate`: the lab issues a compliant RSA 2048 identity (root CA → issuing CA → client certificate, or a self-signed certificate). Generation keys are ephemeral and the private key is returned only once. The console describes each file of the kit with what an import form asks for:

  | File | Content | Import settings |
  | --- | --- | --- |
  | `mtls-{id}.p12` | PKCS#12, a single entry: private key + client certificate | Format `PKCS12`, alias in the file `mtls-client`, key index `1`, key password = keystore password, SHA1/3DES encryption (Java 8+, Windows, macOS) |
  | `mtls-{id}-key-and-cert.pem` | Private key (PKCS#8) then client certificate | Single PEM file, no password |
  | `mtls-{id}-cert.pem` | Client certificate | To pair with the key file |
  | `mtls-{id}-fullchain.pem` | Client certificate + issuing intermediate (CA-signed) | For clients that must send the intermediate |
  | `mtls-{id}-key.pem` | Private key, PKCS#8, unencrypted | To pair with the certificate file |
  | Chain or JWKS | What to register at the identity provider | — |

  Suggested aliases: `mtls-lab-{id}` (version 1) for the client key, `mtls-lab-{id}-chain` or `mtls-lab-{id}-jwks` for the registration, `mtls-lab-probe` for the probe certificate in a trust list. A key ID (kid) for JWT signing is not used by mTLS. `{id}` is the first 8 characters of the session ID.
- `import`: the developer pastes the chain (and optionally the client certificate to pre-check) or the JWKS (or the self-signed certificate, from which the JWKS is derived). Input that breaks a rule is refused with the list of problems. The private key stays in the client.

### Handshake behavior

The probe requests a client certificate but does not enforce it during the handshake: every call that completes TLS reaches the session log, including one without a certificate or with an untrusted one, and is answered with `401`. The acceptable CA list sent in the CertificateRequest contains the CA-signed chains of the active sessions plus a placeholder CA, never a self-signed client certificate. Like on most identity providers, a Java, Scala or Go client that does not force-send its self-signed certificate therefore sends nothing, and the log says so.

A client that only trusts an explicit list of certificates must trust the probe: the console shows the chain the probe sends, the root to trust (not sent by the probe when it is public) and downloads for the probe certificate and chain.

Handshake failures (client rejecting the server certificate, no common TLS version, plain HTTP…) happen before the URL is read: they are logged on the server and listed in the console for every session, with a masked IP.

Sessions and their last 50 events are kept on disk for their lifetime. An event contains the timestamp, client IP, TLS version and cipher, SNI, HTTP method, path, content type, body size, `client_id` and `grant_type`, User-Agent, the certificate details (subject, issuer, serial, validity, key, Key Usage, Extended Key Usage, SHA-256 and `x5t#S256`) and every check. Request bodies are not recorded. The browser keeps the read token for its own sessions. The server caps session creation. The model targets a single instance with a persistent volume. There is no OCSP/CRL revocation checking.

## Logs

The server writes one line per event to stdout (stderr for warnings and errors):

```
2026-11-23T15:22:56.231Z WARN  probe.rejected session=… name=Demo method=ca-signed ip=203.0.113.7 request="POST /oauth2/token" tls=TLSv1.3 subject="(no certificate)" client_id=my-app failed=presented reason="Client certificate presented: The client sent no certificate during the TLS handshake" receipt=…
```

Main events: `server.started`, `tls.server_certificate` (with warnings when the certificate does not cover the `PROBE_URL` host, is self-signed, expired, or has no intermediate), `session.created`, `session.warning`, `session.expired`, `probe.accepted`, `probe.rejected`, `probe.unknown_session`, `tls.handshake_failed`, `api.rejected`, `api.error`. `LOG_LEVEL=debug` adds every completed handshake, each failed check with its hint, trust store refreshes and console HTTP requests.

## Running and testing

- Server entry point: `node receiver/server.mjs`.
- Integration tests: `node --test test/playground.test.mjs`. They generate their certificates and data in a temporary directory and use TLS connections over loopback.
- The archive also includes a Dockerfile, a Compose file and an example environment file for the hosting provider. The service reads `PROBE_URL`, `SERVER_CERT`, `SERVER_KEY`, `STATE_DIR`, `CONSOLE_PORT`, `PROBE_PORT` and `LOG_LEVEL`. Defaults: `https://localhost:8443`, `./tls/fullchain.pem`, `./tls/privkey.pem`, `./state`, `8089`, `8443` and `info`. Both listeners use the same server certificate. The DNS name of the public URL must be covered by it, and `SERVER_CERT` should hold the full chain.
