# mTLS Lab

Shared web playground for validating a SaaS's outbound mTLS connections. The developer opens the site, creates a session, copies its URL into their SaaS and triggers a call. The log shows the identity observed by the TLS server. A visitor can complete the whole flow from their browser and their SaaS interface.

## Application

A single Node.js instance serves the console and the API over HTTPS on one port, and receives mTLS calls on a second. This separation lets the console open without a certificate in the browser, while making the certificate mandatory **from the handshake** on the probe. Both listeners terminate TLS themselves. The service uses Node.js 24 and OpenSSL 3, with no npm dependencies. The browser calls the API on its own origin.

| Entry point | Behavior |
| --- | --- |
| `GET /` | Shared web **console** |
| `POST /api/sessions` | Creates a one-hour session and returns the test URL and the read token |
| `GET /api/sessions/{id}` | Reads the log with `Authorization: Bearer {token}` |
| `/probe/{id}` on the mTLS port | Verifies the expected certificate and returns a JSON receipt |

The `issue` mode generates one identity per session. The SaaS can import it as PKCS#12 or as a PEM certificate and key. The `import` mode accepts the existing public certificate and its public CA chain. The developer keeps the existing private key in their SaaS.

The server authenticates the TLS client against the CAs of the active sessions. The session URL then checks the exact SHA-256 fingerprint and the chain associated with that session. Another session's certificate is rejected. A rejection during the handshake is visible in the SaaS client, before the URL is read. A certificate accepted by TLS but rejected by the session produces a rejection event.

Sessions and their last 50 events are kept on disk for their lifetime. The log contains the timestamp, the HTTP method, the TLS version, the serial number and the fingerprint. Generation keys are ephemeral, and webhook bodies are not recorded. The browser keeps the read token for its own sessions. The server caps session creation and concurrent verifications. The model targets a single instance with a persistent volume. Chain validation uses the certificate's dates and client usage, without OCSP/CRL revocation checking.

## Running and testing

- Server entry point: `node receiver/server.mjs`.
- Integration tests: `node --test test/playground.test.mjs`. They generate their certificates and data in a temporary directory and use TLS connections over loopback.
- The archive also includes a Dockerfile, a Compose file and an example environment file for the hosting provider. The service reads `PROBE_URL`, `SERVER_CERT`, `SERVER_KEY`, `STATE_DIR`, `CONSOLE_PORT` and `PROBE_PORT`. Defaults: `https://localhost:8443`, `./tls/fullchain.pem`, `./tls/privkey.pem`, `./state`, `8089` and `8443`. Both listeners use the same server certificate. The DNS name of the public URL must be covered by it.
