// SPDX-License-Identifier: MIT OR Apache-2.0

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ironwall_core::config::{NotifyConfig, SiteConfig, SourceConfig, WafMode};
use ironwall_core::util::{
    ct_eq, now_ms, read_lock, sha256_hex, validate_password, validate_username, write_lock,
};
use ironwall_waf::IpPolicy;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::passwords::{self, hash_password, verify_password};
use crate::{lock_attempts, AppState, VERSION};

const INDEX: &str = include_str!("../../../assets/index.html");
const CSS: &str = include_str!("../../../assets/app.css");
const JS: &str = include_str!("../../../assets/app.js");
const FAVICON: &str = include_str!("../../../assets/favicon.svg");

struct Authed {
    username: String,
    role: String,
    csrf: String,
    token_hash: String,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/setup/status", get(setup_status))
        .route("/api/setup", post(setup))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/meta", get(meta))
        .route("/api/stats", get(stats))
        .route("/api/waf/events", get(waf_events))
        .route("/api/waf/rules", get(waf_rules))
        .route("/api/waf/rules/{id}", post(set_rule))
        .route("/api/waf/settings", get(waf_settings).put(put_waf_settings))
        .route("/api/logs", get(logs))
        .route("/api/alerts", get(alerts))
        .route("/api/alerts/{id}/ack", post(ack_alert))
        .route("/api/alerts/{id}/close", post(close_alert))
        .route("/api/sources", get(get_sources).put(put_sources))
        .route("/api/notify", get(get_notify).put(put_notify))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users/{id}", axum::routing::delete(delete_user))
        .route("/api/password", post(change_password))
        .route("/assets/app.css", get(css))
        .route("/assets/app.js", get(js))
        .route("/favicon.svg", get(favicon))
        .fallback(get(spa))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn security_headers(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self'; style-src-attr 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
    response
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok", "version": VERSION}))
}

async fn setup_status(State(state): State<AppState>) -> Json<Value> {
    let required = state.store.user_count().unwrap_or(1) == 0;
    let token_required = required && read_lock(&state.setup_token).is_some();
    Json(json!({
        "required": required,
        "token_required": token_required,
        "tls": state.secure_cookies,
        "version": VERSION,
    }))
}

#[derive(Deserialize)]
struct SetupBody {
    username: String,
    password: String,
    setup_token: Option<String>,
    site_name: String,
    listen: String,
    hostnames: Vec<String>,
    upstream: String,
    mode: String,
    tls: bool,
    syslog_enabled: bool,
    syslog_bind: Option<String>,
    files: Vec<String>,
    journald: bool,
    windows_event_log: bool,
}

async fn setup(State(state): State<AppState>, Json(body): Json<SetupBody>) -> Response {
    if state.store.user_count().unwrap_or(0) > 0 {
        return fail(StatusCode::CONFLICT, "setup is already complete");
    }
    if let Some(expected) = read_lock(&state.setup_token).clone() {
        let given = body.setup_token.unwrap_or_default();
        if !ct_eq(expected.trim(), given.trim()) {
            return fail(StatusCode::UNAUTHORIZED, "setup token does not match");
        }
    }
    if let Err(err) = validate_username(&body.username) {
        return fail(StatusCode::BAD_REQUEST, err);
    }
    if let Err(err) = validate_password(&body.username, &body.password) {
        return fail(StatusCode::BAD_REQUEST, err);
    }
    let mode = match WafMode::parse(&body.mode) {
        Ok(mode) => mode,
        Err(err) => return fail(StatusCode::BAD_REQUEST, err),
    };
    let hostnames = if body.hostnames.is_empty() {
        vec!["*".into()]
    } else {
        body.hostnames
    };
    let site = SiteConfig {
        name: if body.site_name.trim().is_empty() {
            "default".into()
        } else {
            body.site_name.trim().to_string()
        },
        bind: body.listen.trim().to_string(),
        tls: body.tls,
        hostnames,
        upstream: body.upstream.trim().to_string(),
        mode: None,
    };
    let mut sources = Vec::new();
    if body.syslog_enabled {
        sources.push(SourceConfig::Syslog {
            enabled: true,
            bind: body.syslog_bind.unwrap_or_else(|| "0.0.0.0:5514".into()),
            protocol: "both".into(),
        });
    }
    for path in body.files {
        let path = path.trim();
        if !path.is_empty() {
            sources.push(SourceConfig::File {
                enabled: true,
                path: path.into(),
            });
        }
    }
    if body.journald {
        sources.push(SourceConfig::Journald { enabled: true });
    }
    if body.windows_event_log {
        sources.push(SourceConfig::WindowsEventLog {
            enabled: true,
            channels: vec!["Security".into(), "Application".into(), "System".into()],
        });
    }
    let bound = match state.proxy.apply(vec![site.clone()]).await {
        Ok(bound) => bound,
        Err(err) => return fail(StatusCode::BAD_REQUEST, err),
    };
    let hash = match hash_password(&body.password) {
        Ok(hash) => hash,
        Err(err) => return fail(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    if let Err(err) = state.store.create_user(&body.username, &hash, "admin") {
        let _ = state.proxy.apply(Vec::new()).await;
        return fail(
            StatusCode::BAD_REQUEST,
            format!("could not create the admin account: {err}"),
        );
    }
    let ingest = {
        let mut cfg = write_lock(&state.config);
        cfg.waf.mode = mode;
        cfg.sites = vec![site];
        cfg.sources = sources.clone();
        if let Err(err) = cfg.save(&state.data_dir) {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
        }
        cfg.sources.clone()
    };
    {
        let mut waf = state.waf.write().await;
        waf.mode = mode;
    }
    let report = state.ingest.reload(ingest).await.unwrap_or_default();
    if let Some(path) = Some(state.data_dir.join("setup.token")) {
        let _ = std::fs::remove_file(path);
    }
    *write_lock(&state.setup_token) = None;
    Json(json!({
        "ok": true,
        "proxy": bound.iter().map(|addr| addr.to_string()).collect::<Vec<_>>(),
        "warnings": report.warnings,
        "endpoints": report.endpoints,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<LoginBody>,
) -> Response {
    if locked_out(&state, peer.ip()) {
        return fail(StatusCode::TOO_MANY_REQUESTS, "too many sign-in attempts");
    }
    let user = match state.store.user_by_name(body.username.trim()) {
        Ok(user) => user,
        Err(err) => return fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let valid = if let Some(user) = &user {
        verify_password(&body.password, &user.password_hash)
    } else {
        passwords::verify_missing(&body.password);
        false
    };
    let Some(user) = user.filter(|_| valid) else {
        record_failure(&state, peer.ip());
        return fail(StatusCode::UNAUTHORIZED, "invalid username or password");
    };
    clear_failures(&state, peer.ip());
    let token = ironwall_core::util::random_token();
    let csrf = ironwall_core::util::random_token();
    let expires = now_ms() + 24 * 60 * 60 * 1000;
    if let Err(err) = state
        .store
        .create_session(&user.id, &sha256_hex(&token), &csrf, expires)
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
    }
    let mut response = Json(json!({
        "authenticated": true,
        "username": user.username,
        "role": user.role,
        "csrf_token": csrf,
    }))
    .into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        header::HeaderValue::from_str(&session_cookie(&token, state.secure_cookies, 86_400))
            .unwrap(),
    );
    response
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(authed) = lookup(&state, &headers) {
        let _ = state.store.delete_session(&authed.token_hash);
    }
    let mut response = Json(json!({"ok": true})).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        header::HeaderValue::from_str(&clear_cookie(state.secure_cookies)).unwrap(),
    );
    response
}

async fn me(State(state): State<AppState>, headers: HeaderMap) -> Json<Value> {
    match lookup(&state, &headers) {
        Some(user) => Json(json!({
            "authenticated": true,
            "username": user.username,
            "role": user.role,
            "csrf_token": user.csrf,
        })),
        None => Json(json!({"authenticated": false})),
    }
}

async fn meta(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(_) = require_user(&state, &headers) else {
        return fail(StatusCode::UNAUTHORIZED, "sign in required");
    };
    let bind = read_lock(&state.config).management.bind.clone();
    Json(json!({
        "version": VERSION,
        "tls": state.secure_cookies,
        "fingerprint": state.fingerprint.as_str(),
        "bind": bind,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RangeQuery {
    range: Option<String>,
}

async fn stats(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RangeQuery>,
) -> Response {
    let Some(_) = require_user(&state, &headers) else {
        return fail(StatusCode::UNAUTHORIZED, "sign in required");
    };
    let (since, bucket) = range_window(query.range.as_deref().unwrap_or("24h"));
    match state.store.dashboard(since, bucket) {
        Ok(stats) => Json(stats).into_response(),
        Err(err) => fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[derive(Deserialize)]
struct EventQuery {
    action: Option<String>,
    q: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn waf_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventQuery>,
) -> Response {
    let Some(_) = require_user(&state, &headers) else {
        return fail(StatusCode::UNAUTHORIZED, "sign in required");
    };
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    match state.store.list_http(
        query.action.as_deref().unwrap_or(""),
        query.q.as_deref().unwrap_or(""),
        limit,
        offset,
    ) {
        Ok(events) => Json(events).into_response(),
        Err(err) => fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn waf_rules(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(_) = require_user(&state, &headers) else {
        return fail(StatusCode::UNAUTHORIZED, "sign in required");
    };
    let disabled = state.disabled.read().await.clone();
    let rules: Vec<Value> = state
        .engine
        .rules()
        .into_iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "name": rule.name,
                "category": rule.category,
                "severity": rule.severity,
                "description": rule.description,
                "enabled": !disabled.contains(&rule.id),
            })
        })
        .collect();
    Json(json!({"rules": rules, "warnings": state.engine.warnings})).into_response()
}

#[derive(Deserialize)]
struct EnabledBody {
    enabled: bool,
}

async fn set_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<EnabledBody>,
) -> Response {
    let Some(user) = require_admin(&state, &headers) else {
        return fail(StatusCode::FORBIDDEN, "admin access required");
    };
    if require_csrf(&user, &headers).is_err() {
        return fail(StatusCode::FORBIDDEN, "missing or invalid CSRF token");
    }
    if state.engine.rules().iter().all(|rule| rule.id != id) {
        return fail(StatusCode::NOT_FOUND, "unknown rule");
    }
    if let Err(err) = state.store.set_rule_enabled(&id, body.enabled) {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
    }
    let mut disabled = state.disabled.write().await;
    if body.enabled {
        disabled.remove(&id);
    } else {
        disabled.insert(id);
    }
    Json(json!({"ok": true})).into_response()
}

async fn waf_settings(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(_) = require_user(&state, &headers) else {
        return fail(StatusCode::UNAUTHORIZED, "sign in required");
    };
    let cfg = read_lock(&state.config).clone();
    Json(json!({
        "mode": cfg.waf.mode.as_str(),
        "allow_ips": cfg.waf.allow_ips,
        "deny_ips": cfg.waf.deny_ips,
        "rate_limit_enabled": cfg.waf.rate_limit_enabled,
        "rate_limit_rps": cfg.waf.rate_limit_rps,
        "rate_limit_burst": cfg.waf.rate_limit_burst,
        "log_allowed": cfg.waf.log_allowed,
        "trust_x_forwarded_for": cfg.waf.trust_x_forwarded_for,
        "max_body_bytes": cfg.waf.max_body_bytes,
        "sites": cfg.sites,
        "retention_days": cfg.retention_days,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct WafSettingsBody {
    mode: String,
    allow_ips: Vec<String>,
    deny_ips: Vec<String>,
    rate_limit_enabled: bool,
    rate_limit_rps: u32,
    rate_limit_burst: u32,
    log_allowed: bool,
    trust_x_forwarded_for: bool,
    sites: Vec<SiteConfig>,
    retention_days: Option<u32>,
}

async fn put_waf_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<WafSettingsBody>,
) -> Response {
    let Some(user) = require_admin(&state, &headers) else {
        return fail(StatusCode::FORBIDDEN, "admin access required");
    };
    if require_csrf(&user, &headers).is_err() {
        return fail(StatusCode::FORBIDDEN, "missing or invalid CSRF token");
    }
    let mode = match WafMode::parse(&body.mode) {
        Ok(mode) => mode,
        Err(err) => return fail(StatusCode::BAD_REQUEST, err),
    };
    if let Err(err) = IpPolicy::parse(&body.allow_ips, &body.deny_ips) {
        return fail(StatusCode::BAD_REQUEST, err);
    }
    if body.rate_limit_burst == 0 {
        return fail(
            StatusCode::BAD_REQUEST,
            "rate limit burst must be at least 1",
        );
    }
    let bound = match state.proxy.apply(body.sites.clone()).await {
        Ok(bound) => bound,
        Err(err) => return fail(StatusCode::BAD_REQUEST, err),
    };
    let waf = match save_waf_settings(&state, body, mode) {
        Ok(waf) => waf,
        Err(err) => return fail(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    *state.waf.write().await = waf;
    Json(json!({
        "ok": true,
        "proxy": bound.iter().map(|addr| addr.to_string()).collect::<Vec<_>>(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct LogQuery {
    q: Option<String>,
    source: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LogQuery>,
) -> Response {
    let Some(_) = require_user(&state, &headers) else {
        return fail(StatusCode::UNAUTHORIZED, "sign in required");
    };
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    match state.store.search_logs(
        query.q.as_deref().unwrap_or(""),
        query.source.as_deref().unwrap_or(""),
        limit,
        offset,
    ) {
        Ok(events) => Json(events).into_response(),
        Err(err) => fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[derive(Deserialize)]
struct AlertQuery {
    status: Option<String>,
}

async fn alerts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AlertQuery>,
) -> Response {
    let Some(_) = require_user(&state, &headers) else {
        return fail(StatusCode::UNAUTHORIZED, "sign in required");
    };
    match state
        .store
        .list_alerts(query.status.as_deref().unwrap_or(""), 100)
    {
        Ok(alerts) => Json(alerts).into_response(),
        Err(err) => fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn ack_alert(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    set_alert(&state, &headers, &id, "ack").await
}

async fn close_alert(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    set_alert(&state, &headers, &id, "closed").await
}

async fn set_alert(state: &AppState, headers: &HeaderMap, id: &str, status: &str) -> Response {
    let Some(user) = require_admin(state, headers) else {
        return fail(StatusCode::FORBIDDEN, "admin access required");
    };
    if require_csrf(&user, headers).is_err() {
        return fail(StatusCode::FORBIDDEN, "missing or invalid CSRF token");
    }
    match state.store.set_alert_status(id, status) {
        Ok(true) => Json(json!({"ok": true})).into_response(),
        Ok(false) => fail(StatusCode::NOT_FOUND, "unknown alert"),
        Err(err) => fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn get_sources(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(_) = require_user(&state, &headers) else {
        return fail(StatusCode::UNAUTHORIZED, "sign in required");
    };
    let sources = read_lock(&state.config).sources.clone();
    Json(json!({
        "sources": sources,
        "platform": std::env::consts::OS,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SourcesBody {
    sources: Vec<SourceConfig>,
}

async fn put_sources(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SourcesBody>,
) -> Response {
    let Some(user) = require_admin(&state, &headers) else {
        return fail(StatusCode::FORBIDDEN, "admin access required");
    };
    if require_csrf(&user, &headers).is_err() {
        return fail(StatusCode::FORBIDDEN, "missing or invalid CSRF token");
    }
    let report = match state.ingest.reload(body.sources.clone()).await {
        Ok(report) => report,
        Err(err) => return fail(StatusCode::BAD_REQUEST, err),
    };
    {
        let mut cfg = write_lock(&state.config);
        cfg.sources = body.sources;
        if let Err(err) = cfg.save(&state.data_dir) {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
        }
    }
    Json(json!({"ok": true, "endpoints": report.endpoints, "warnings": report.warnings}))
        .into_response()
}

async fn get_notify(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(_) = require_user(&state, &headers) else {
        return fail(StatusCode::UNAUTHORIZED, "sign in required");
    };
    let notify = read_lock(&state.config).notify.clone();
    Json(redacted_notify(&notify)).into_response()
}

async fn put_notify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut body): Json<NotifyConfig>,
) -> Response {
    let Some(user) = require_admin(&state, &headers) else {
        return fail(StatusCode::FORBIDDEN, "admin access required");
    };
    if require_csrf(&user, &headers).is_err() {
        return fail(StatusCode::FORBIDDEN, "missing or invalid CSRF token");
    }
    if body.webhook_enabled
        && !(body.webhook_url.starts_with("https://") || body.webhook_url.starts_with("http://"))
    {
        return fail(
            StatusCode::BAD_REQUEST,
            "webhook URL must start with http:// or https://",
        );
    }
    {
        let mut cfg = write_lock(&state.config);
        if body.webhook_secret == "********" {
            body.webhook_secret = cfg.notify.webhook_secret.clone();
        }
        if body.smtp_password == "********" {
            body.smtp_password = cfg.notify.smtp_password.clone();
        }
        cfg.notify = body;
        if let Err(err) = cfg.save(&state.data_dir) {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
        }
    }
    Json(json!({"ok": true})).into_response()
}

async fn list_users(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(_) = require_admin(&state, &headers) else {
        return fail(StatusCode::FORBIDDEN, "admin access required");
    };
    match state.store.list_users() {
        Ok(users) => {
            let public: Vec<Value> = users
                .into_iter()
                .map(|user| json!({"id": user.id, "username": user.username, "role": user.role, "created_at": user.created_at}))
                .collect();
            Json(json!({"users": public})).into_response()
        }
        Err(err) => fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[derive(Deserialize)]
struct NewUser {
    username: String,
    password: String,
    role: String,
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<NewUser>,
) -> Response {
    let Some(user) = require_admin(&state, &headers) else {
        return fail(StatusCode::FORBIDDEN, "admin access required");
    };
    if require_csrf(&user, &headers).is_err() {
        return fail(StatusCode::FORBIDDEN, "missing or invalid CSRF token");
    }
    if body.role != "admin" && body.role != "viewer" {
        return fail(StatusCode::BAD_REQUEST, "role must be admin or viewer");
    }
    if let Err(err) = validate_username(&body.username) {
        return fail(StatusCode::BAD_REQUEST, err);
    }
    if let Err(err) = validate_password(&body.username, &body.password) {
        return fail(StatusCode::BAD_REQUEST, err);
    }
    let hash = match hash_password(&body.password) {
        Ok(hash) => hash,
        Err(err) => return fail(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    match state.store.create_user(&body.username, &hash, &body.role) {
        Ok(id) => (StatusCode::CREATED, Json(json!({"id": id}))).into_response(),
        Err(err) => fail(StatusCode::BAD_REQUEST, err.to_string()),
    }
}

async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(user) = require_admin(&state, &headers) else {
        return fail(StatusCode::FORBIDDEN, "admin access required");
    };
    if require_csrf(&user, &headers).is_err() {
        return fail(StatusCode::FORBIDDEN, "missing or invalid CSRF token");
    }
    let users = match state.store.list_users() {
        Ok(users) => users,
        Err(err) => return fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let Some(target) = users.iter().find(|candidate| candidate.id == id) else {
        return fail(StatusCode::NOT_FOUND, "unknown user");
    };
    if target.username.eq_ignore_ascii_case(&user.username) {
        return fail(
            StatusCode::BAD_REQUEST,
            "you cannot delete the account you are signed in with",
        );
    }
    if target.role == "admin" && state.store.admin_count().unwrap_or(1) <= 1 {
        return fail(StatusCode::BAD_REQUEST, "the last admin cannot be deleted");
    }
    if let Err(err) = state.store.delete_user(&id) {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
    }
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct PasswordBody {
    current_password: String,
    new_password: String,
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PasswordBody>,
) -> Response {
    let Some(user) = require_user(&state, &headers) else {
        return fail(StatusCode::UNAUTHORIZED, "sign in required");
    };
    if require_csrf(&user, &headers).is_err() {
        return fail(StatusCode::FORBIDDEN, "missing or invalid CSRF token");
    };
    let Some(record) = state.store.user_by_name(&user.username).ok().flatten() else {
        return fail(StatusCode::UNAUTHORIZED, "sign in required");
    };
    if !verify_password(&body.current_password, &record.password_hash) {
        return fail(StatusCode::UNAUTHORIZED, "current password is wrong");
    }
    if let Err(err) = validate_password(&user.username, &body.new_password) {
        return fail(StatusCode::BAD_REQUEST, err);
    }
    let hash = match hash_password(&body.new_password) {
        Ok(hash) => hash,
        Err(err) => return fail(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    if let Err(err) = state.store.update_password(&record.id, &hash) {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
    }
    Json(json!({"ok": true})).into_response()
}

async fn css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        CSS,
    )
        .into_response()
}

async fn js() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        JS,
    )
        .into_response()
}

async fn favicon() -> Response {
    ([(header::CONTENT_TYPE, "image/svg+xml")], FAVICON).into_response()
}

async fn spa(uri: axum::http::Uri) -> Response {
    if uri.path().starts_with("/api/") {
        return fail(StatusCode::NOT_FOUND, "not found");
    }
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        INDEX,
    )
        .into_response()
}

fn require_user(state: &AppState, headers: &HeaderMap) -> Option<Authed> {
    let user = lookup(state, headers)?;
    let expires = now_ms() + 24 * 60 * 60 * 1000;
    let _ = state.store.touch_session(&user.token_hash, expires);
    Some(user)
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Option<Authed> {
    let user = require_user(state, headers)?;
    if user.role == "admin" {
        Some(user)
    } else {
        None
    }
}

fn require_csrf(user: &Authed, headers: &HeaderMap) -> Result<(), ()> {
    let given = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if ct_eq(given, &user.csrf) {
        Ok(())
    } else {
        Err(())
    }
}

fn lookup(state: &AppState, headers: &HeaderMap) -> Option<Authed> {
    let token = cookie(headers, "iw_session")?;
    let token_hash = sha256_hex(token);
    let session = state.store.session(&token_hash).ok()??;
    Some(Authed {
        username: session.username,
        role: session.role,
        csrf: session.csrf_token,
        token_hash,
    })
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    let prefix = format!("{name}=");
    raw.split(';')
        .find_map(|part| part.trim().strip_prefix(&prefix))
}

fn session_cookie(token: &str, secure: bool, max_age: u64) -> String {
    let mut cookie =
        format!("iw_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn clear_cookie(secure: bool) -> String {
    let mut cookie = "iw_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_string();
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn locked_out(state: &AppState, ip: std::net::IpAddr) -> bool {
    let mut attempts = lock_attempts(&state.login_attempts);
    let now = now_ms();
    let entries = attempts.entry(ip).or_default();
    entries.retain(|ts| now.saturating_sub(*ts) < 10 * 60 * 1000);
    entries.len() >= 8
}

fn record_failure(state: &AppState, ip: std::net::IpAddr) {
    let mut attempts = lock_attempts(&state.login_attempts);
    attempts.entry(ip).or_default().push_back(now_ms());
}

fn clear_failures(state: &AppState, ip: std::net::IpAddr) {
    lock_attempts(&state.login_attempts).remove(&ip);
}

fn range_window(range: &str) -> (i64, i64) {
    let now = now_ms();
    match range {
        "1h" => (now - 3_600_000, 60_000),
        "7d" => (now - 7 * 86_400_000, 3_600_000),
        _ => (now - 86_400_000, 900_000),
    }
}

fn clean_lines(lines: Vec<String>) -> Vec<String> {
    lines
        .into_iter()
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect()
}

fn redacted_notify(notify: &NotifyConfig) -> Value {
    json!({
        "webhook_enabled": notify.webhook_enabled,
        "webhook_url": notify.webhook_url,
        "webhook_secret": if notify.webhook_secret.is_empty() { "" } else { "********" },
        "email_enabled": notify.email_enabled,
        "smtp_host": notify.smtp_host,
        "smtp_port": notify.smtp_port,
        "smtp_username": notify.smtp_username,
        "smtp_password": if notify.smtp_password.is_empty() { "" } else { "********" },
        "smtp_from": notify.smtp_from,
        "smtp_to": notify.smtp_to,
        "smtp_tls": notify.smtp_tls,
    })
}

fn save_waf_settings(
    state: &AppState,
    body: WafSettingsBody,
    mode: WafMode,
) -> Result<ironwall_core::config::WafConfig, String> {
    let mut cfg = write_lock(&state.config);
    cfg.waf.mode = mode;
    cfg.waf.allow_ips = clean_lines(body.allow_ips);
    cfg.waf.deny_ips = clean_lines(body.deny_ips);
    cfg.waf.rate_limit_enabled = body.rate_limit_enabled;
    cfg.waf.rate_limit_rps = body.rate_limit_rps;
    cfg.waf.rate_limit_burst = body.rate_limit_burst;
    cfg.waf.log_allowed = body.log_allowed;
    cfg.waf.trust_x_forwarded_for = body.trust_x_forwarded_for;
    cfg.sites = body.sites;
    if let Some(days) = body.retention_days {
        cfg.retention_days = days.clamp(1, 3650);
    }
    cfg.save(&state.data_dir).map_err(|err| err.to_string())?;
    Ok(cfg.waf.clone())
}

fn fail(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({"error": message.into()}))).into_response()
}
