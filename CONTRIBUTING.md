# Contributing to IronWall

Thanks for helping. IronWall is a security product, so small, reviewable changes are more useful than broad rewrites.

## Development

Rust 1.85 or newer is required (the stable toolchain is what CI uses).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The end-to-end test in `crates/ironwall/tests/e2e.rs` starts the management UI, completes the setup wizard, proxies a local upstream, and checks that SQL injection and XSS are blocked and counted on the dashboard.

## Layout

- `crates/ironwall-core` — configuration and shared event types
- `crates/ironwall-waf` — normalization, bundled rules, rate limiting, IP policy
- `crates/ironwall-store` — SQLite storage and FTS5 search
- `crates/ironwall-siem` — syslog, file tailing, journald, Windows Event Log, Sigma subset
- `crates/ironwall-proxy` — HTTP/1.1 reverse proxy
- `crates/ironwall` — the `ironwall` binary, authentication, and web UI
- `rules/` — bundled WAF and Sigma rules, compiled into the binary
- `assets/` — the dashboard, embedded with `include_str!`

## Pull requests

- Keep changes focused. A rule, a parser fix, and a UI page are three reviews.
- Add or update a test when behavior changes. WAF changes should include a benign request that must still pass.
- Do not add `unsafe` unless the reason is documented and there is no safe alternative.
- Do not commit `data/`, databases, or generated certificates.
- Run the three commands above before asking for review.

## Rules

WAF rules are YAML files under `rules/waf/`. Patterns run on normalized text: percent-decoded twice, HTML entities decoded, SQL block comments removed, lowercased, whitespace collapsed. Sigma rules under `rules/sigma/` use the subset described in the README. User rules dropped into the data directory's `rules/waf` and `rules/sigma` folders are loaded at startup and replace a bundled rule with the same id.
