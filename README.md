# IronWall

IronWall is a free, open-source SIEM and web application firewall in one Rust binary. It sits in front of an HTTP service, blocks common web attacks, stores the traffic it sees, and runs detection rules over syslog, log files, the systemd journal, and Windows Event Log.

It is dual-licensed under MIT OR Apache-2.0. There is no default password and no phone-home.

![IronWall overview](docs/screenshots/overview.png)

## What works in 0.1

- Reverse proxy for HTTP and HTTPS upstreams, with HTTP/1.1 on the listener. TLS termination uses a generated certificate or PEM files you provide.
- Inspection for SQL injection, cross-site scripting, path traversal (including double encoding), command injection, sensitive-path probes, offensive scanner user agents, and `TRACE`.
- Block mode and detect-only mode, per site or globally.
- Per-IP rate limiting, and IP allow and deny lists. A deny entry wins if an address is in both.
- Virtual hosts: several sites can share a listen address and be chosen by the `Host` header.
- SQLite storage with FTS5 search, a retention prune, and a dashboard of requests, blocks, attackers, and alerts.
- Syslog over UDP and TCP (RFC 3164 and RFC 5424), file tailing, `journalctl` on Linux, and `wevtutil` on Windows.
- A Sigma-inspired rule subset, including count-by thresholds for SSH brute force and web-attack bursts. Alerts can be sent to a webhook or SMTP.
- A setup wizard, Argon2id passwords, hashed session cookies, CSRF tokens, and a dark/light dashboard embedded in the binary.
- One command on Linux, Windows, and macOS. `Dockerfile`, `docker-compose.yml`, and install scripts for systemd, launchd, and the Windows service manager.

Not in this release: HTTP/2, ACME, ModSecurity SecLang, a full Sigma compiler, and multi-node storage. See [SECURITY.md](SECURITY.md).

## Screenshots

| Overview | WAF events |
| --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Events](docs/screenshots/events.png) |

| Rules | Alerts |
| --- | --- |
| ![Rules](docs/screenshots/rules.png) | ![Alerts](docs/screenshots/alerts.png) |

The wizard and the log search page are included below.

![Setup](docs/screenshots/setup.png)
![Log search](docs/screenshots/logs.png)

## Quick start

Rust 1.85 or newer:

```sh
# an app to protect
python3 -m http.server 3000

# IronWall
cargo run -p ironwall -- --data-dir ./data serve
```

Open the URL printed in the terminal (by default `https://127.0.0.1:8443`). The certificate is self-signed; the log prints its SHA-256 fingerprint. Create an admin account, point the proxy at `http://127.0.0.1:3000` on `0.0.0.0:8080`, then:

```sh
curl -i 'http://127.0.0.1:8080/search?q=hello'
curl -i 'http://127.0.0.1:8080/search?id=1%27%20UNION%20SELECT%201,2,3--'
```

The second request is blocked and shows up under WAF events.

### Docker

```sh
docker compose up --build
docker compose logs ironwall
```

The compose file publishes the UI on port 8443, the proxy on 8080, and syslog on 5514/udp. In the wizard, set the upstream to `http://app:80` and the listen address to `0.0.0.0:8080`. Because the UI is not bound to loopback, the log prints a setup token. Enter that token on the first page.

### Install a service

After a GitHub release exists:

```sh
curl -fsSL https://raw.githubusercontent.com/Abdulxayev/ironwall/main/install.sh | sh
```

On Windows, from an elevated PowerShell:

```powershell
irm https://raw.githubusercontent.com/Abdulxayev/ironwall/main/install.ps1 | iex
```

Review the script before piping it into a shell. The scripts download the matching release asset, check `SHA256SUMS`, and install a systemd user or system unit, a launchd daemon, or a Windows service named `IronWall`.

Ports 8080 and 8443 do not need extra privileges. Listening on port 443 requires `CAP_NET_BIND_SERVICE` or running the proxy listener as an administrator.

## Architecture

```mermaid
flowchart LR
  client[Client] --> proxy[IronWall proxy]
  proxy --> waf[Rule engine]
  waf -->|allow or detect| upstream[Upstream app]
  waf -->|block| client
  proxy --> store[(SQLite)]
  syslog[Syslog] --> ingest[Ingest]
  files[Log files] --> ingest
  journal[journalctl / wevtutil] --> ingest
  ingest --> store
  ingest --> sigma[Sigma subset]
  sigma --> alerts[Alerts]
  alerts --> ui[Web UI]
  store --> ui
  alerts --> hook[Webhook or email]
```

The proxy buffers a request body up to `max_body_bytes` (256 KiB by default), normalizes it, and runs the bundled rules. A block returns a small HTML page and a reference id. Detect mode forwards the request and records it. Response bodies are streamed.

Every inspected transaction is an `http_events` row. Blocks and detections are also copied into the log index so Sigma rules can see them. Syslog, files, journald, and Windows events become the same `LogEvent` shape. Search uses SQLite FTS5.

The management UI is an axum server with the HTML, CSS, and JavaScript compiled into the binary. It does not load assets from a CDN.

## Configuration

IronWall writes `config.toml` in the data directory (`--data-dir`, or `./data`, or `IRONWALL_DATA`). Rewrites from the UI drop hand-written comments. On Unix the file is mode `0600`.

`IRONWALL_BIND` and `IRONWALL_TLS` override the management listener at startup and are not written back. Use them in Docker.

```toml
[management]
bind = "127.0.0.1:8443"
tls = true
# cert_file = "/etc/ironwall/cert.pem"
# key_file = "/etc/ironwall/key.pem"

[waf]
mode = "block"            # or "detect"
allow_ips = []            # skip inspection; deny still wins
deny_ips = []
rate_limit_enabled = true
rate_limit_rps = 50
rate_limit_burst = 100
max_body_bytes = 262144
log_allowed = true
trust_x_forwarded_for = false

[[sites]]
name = "app"
bind = "0.0.0.0:8080"
tls = false
hostnames = ["*"]
upstream = "http://127.0.0.1:3000"

[[sources]]
kind = "syslog"
enabled = true
bind = "0.0.0.0:5514"
protocol = "both"         # udp, tcp, or both

[[sources]]
kind = "file"
enabled = true
path = "/var/log/auth.log"

[[sources]]
kind = "journald"
enabled = false

[[sources]]
kind = "windows_event_log"
enabled = false
channels = ["Security", "Application", "System"]

[notify]
webhook_enabled = false
webhook_url = ""
webhook_secret = ""
email_enabled = false
smtp_host = ""
smtp_port = 587
smtp_username = ""
smtp_password = ""
smtp_from = ""
smtp_to = []
smtp_tls = true

retention_days = 30
```

A site `mode` overrides the global mode. Hostnames are matched without the port; `*` is the fallback site on that listener. Two sites on the same bind address must agree about TLS.

Extra WAF rules go in `<data-dir>/rules/waf/*.yaml`. Extra Sigma rules go in `<data-dir>/rules/sigma/*.yml`. A file with the same rule id replaces the bundled rule. The process loads them at startup.

### WAF rule shape

```yaml
rules:
  - id: iw-sqli-union
    name: SQL UNION SELECT
    category: sqli
    severity: critical
    description: UNION-based SQL injection
    targets: [path, query, body, headers]
    pattern: '\bunion\s+(all\s+)?select\b'
```

Targets are `path`, `query`, `body`, `headers`, `ua`, and `method`. Patterns are regular expressions over normalized text.

### Sigma subset

```yaml
title: SSH brute force
id: iw-sigma-ssh-brute
level: high
detection:
  selection:
    message|contains:
      - "failed password"
  condition: selection | count() by src_ip > 5
  timeframe: 5m
```

Supported modifiers are `contains`, `startswith`, `endswith`, and `re`. Conditions may use `and`, `or`, `not`, and `1 of` / `all of`. The aggregation form is `count() by <field> > N` inside `timeframe` (`s`, `m`, `h`, `d`).

Bundled detections: SSH brute force, web attack bursts from the WAF, a possible new privileged account, and suspicious PowerShell.

## Operations

```text
ironwall serve                         # default command
ironwall --data-dir /var/lib/ironwall serve
ironwall --data-dir ./data healthcheck
ironwall --version
```

`healthcheck` exits 0 when the management port accepts a TCP connection. Docker uses that idea via the process staying up; the compose file does not require a shell in the image.

Sign-in accepts 8 failures per client address in 10 minutes, then returns 429. Passwords must be 12 to 128 characters and must not equal the username. The first account is an admin. Admins can add `admin` and `viewer` users. Viewers can read the dashboard and cannot change policy.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

CI runs those three commands on Linux, Windows, and macOS. A tag `v*` builds release archives for Linux (x86_64 and aarch64), Windows x86_64, and macOS (arm64 and x86_64).

See [CONTRIBUTING.md](CONTRIBUTING.md) for the crate map and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

IronWall is available under the terms of either the MIT license or the Apache License 2.0, at your option. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
