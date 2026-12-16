# Security policy

IronWall is a security product. Treat a bug that weakens inspection, authentication, or the proxy as a vulnerability.

## Supported versions

Security fixes go to the latest release on `main`. This repository is at 0.1.x.

## Reporting

Please report vulnerabilities privately through GitHub security advisories for this repository, or by contacting the maintainers listed on the repository. Do not open a public issue for an unfixed vulnerability.

Include the version (`ironwall --version`), the operating system, a minimal configuration, and a request or log line that demonstrates the problem. Redact credentials, session cookies, and customer data.

## Defaults that matter

- There is no default password. The first account is created in the setup wizard and stored with Argon2id.
- Session cookies are random, stored only as a SHA-256 hash, and marked `HttpOnly` and `SameSite=Strict`. They are `Secure` when the management UI is served over TLS.
- State-changing API calls require the per-session CSRF token.
- Sign-in is throttled per client address.
- The management UI binds to `127.0.0.1` unless `IRONWALL_BIND` says otherwise. A non-loopback bind during setup requires a token printed in the server log.
- `X-Forwarded-For` is ignored unless an administrator explicitly enables trust. Clients can spoof that header.
- Request bodies are size-limited before inspection. Matched snippets stored in the event log are truncated.
- Configuration files written by IronWall are mode `0600` on Unix because they may contain SMTP or webhook secrets.
- The proxy overwrites `X-Forwarded-For`, `X-Real-IP`, and `X-Forwarded-Proto` from the connection it actually accepted.

## Known limitations

These are not hidden. They are the current boundaries of the 0.1 release:

- The proxy speaks HTTP/1.1. HTTP/2 is not inspected.
- The rule language is inspired by the OWASP Core Rule Set. It does not execute ModSecurity SecLang.
- Sigma support is a subset: field modifiers, boolean conditions, and `count() by`. It is not a full Sigma runtime.
- Correlation windows live in memory and reset when the process restarts.
- ACME certificate issuance is not implemented. Use the generated certificate or provide PEM files.
- journald ingestion shells out to `journalctl` on Linux. Windows Event Log ingestion shells out to `wevtutil`.
