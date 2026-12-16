// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, CONNECTION, CONTENT_TYPE, HOST};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ironwall_core::config::{SiteConfig, WafConfig, WafMode};
use ironwall_core::util::{now_ms, random_id};
use ironwall_core::WafEvent;
use ironwall_waf::{InspectInput, IpDecision, IpPolicy, RateLimiter, RuleEngine};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, RwLock};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::tls;

type ProxyBody =
    http_body_util::combinators::UnsyncBoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;
type ProxyClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

const HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
];

#[derive(Clone)]
pub struct ProxyContext {
    pub engine: Arc<RuleEngine>,
    pub disabled: Arc<RwLock<HashSet<String>>>,
    pub waf: Arc<RwLock<WafConfig>>,
    pub limiter: Arc<RateLimiter>,
    pub events: mpsc::Sender<WafEvent>,
    pub client: ProxyClient,
    pub cert_pem: Arc<Vec<u8>>,
    pub key_pem: Arc<Vec<u8>>,
}

impl ProxyContext {
    pub fn new(
        engine: Arc<RuleEngine>,
        disabled: Arc<RwLock<HashSet<String>>>,
        waf: Arc<RwLock<WafConfig>>,
        limiter: Arc<RateLimiter>,
        events: mpsc::Sender<WafEvent>,
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
    ) -> Result<Self, String> {
        tls::install_crypto_provider();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(tls::ring_provider())
            .map_err(|err| format!("tls client: {err}"))?
            .https_or_http()
            .enable_http1()
            .build();
        let client = Client::builder(TokioExecutor::new()).build(connector);
        Ok(Self {
            engine,
            disabled,
            waf,
            limiter,
            events,
            client,
            cert_pem: Arc::new(cert_pem),
            key_pem: Arc::new(key_pem),
        })
    }
}

#[derive(Clone)]
pub(crate) struct LiveSite {
    name: String,
    hostnames: Vec<String>,
    upstream: Url,
    mode: Option<WafMode>,
}

pub(crate) async fn serve_listener(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    sites: Vec<LiveSite>,
    ctx: ProxyContext,
    cancel: CancellationToken,
) {
    let sites = Arc::new(sites);
    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => break,
            result = listener.accept() => result,
        };
        let Ok((stream, peer)) = accepted else {
            break;
        };
        let ctx = ctx.clone();
        let sites = Arc::clone(&sites);
        let tls = tls.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let ctx = ctx.clone();
                let sites = Arc::clone(&sites);
                async move {
                    Ok::<_, std::convert::Infallible>(handle(request, peer, &sites, &ctx).await)
                }
            });
            let result = if let Some(acceptor) = tls {
                match acceptor.accept(stream).await {
                    Ok(stream) => {
                        let io = TokioIo::new(stream);
                        tokio::select! {
                            _ = cancel.cancelled() => Ok(()),
                            result = http1::Builder::new().serve_connection(io, service) => result.map(|_| ()),
                        }
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "tls handshake failed");
                        Ok(())
                    }
                }
            } else {
                let io = TokioIo::new(stream);
                tokio::select! {
                    _ = cancel.cancelled() => Ok(()),
                    result = http1::Builder::new().serve_connection(io, service) => result.map(|_| ()),
                }
            };
            if let Err(err) = result {
                tracing::debug!(error = %err, "proxy connection closed");
            }
        });
    }
}

pub(crate) fn plan_sites(
    sites: &[SiteConfig],
) -> Result<Vec<(SocketAddr, bool, Vec<LiveSite>)>, String> {
    let mut groups: Vec<(String, bool, Vec<LiveSite>)> = Vec::new();
    for site in sites {
        let upstream = Url::parse(&site.upstream)
            .map_err(|err| format!("site {}: upstream: {err}", site.name))?;
        if !matches!(upstream.scheme(), "http" | "https") || upstream.host_str().is_none() {
            return Err(format!(
                "site {}: upstream must be an http or https URL",
                site.name
            ));
        }
        if site.hostnames.is_empty() {
            return Err(format!(
                "site {}: at least one hostname is required",
                site.name
            ));
        }
        let live = LiveSite {
            name: site.name.clone(),
            hostnames: site
                .hostnames
                .iter()
                .map(|host| host.to_ascii_lowercase())
                .collect(),
            upstream,
            mode: site.mode,
        };
        if let Some(group) = groups.iter_mut().find(|(bind, _, _)| bind == &site.bind) {
            if group.1 != site.tls {
                return Err(format!("sites on {} disagree about TLS", site.bind));
            }
            group.2.push(live);
        } else {
            let _ = ironwall_core::util::parse_socket_addr(&site.bind)
                .map_err(|err| format!("site {}: {err}", site.name))?;
            groups.push((site.bind.clone(), site.tls, vec![live]));
        }
    }
    let mut planned = Vec::new();
    for (bind, tls, live) in groups {
        let addr = ironwall_core::util::parse_socket_addr(&bind).map_err(|err| err.to_string())?;
        planned.push((addr, tls, live));
    }
    Ok(planned)
}

async fn handle(
    request: Request<Incoming>,
    peer: SocketAddr,
    sites: &[LiveSite],
    ctx: &ProxyContext,
) -> Response<ProxyBody> {
    let id = random_id();
    let method = request.method().clone();
    let host_header = request
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let path = request.uri().path().to_string();
    let query = request.uri().query().unwrap_or("").to_string();
    let user_agent = header_string(request.headers(), "user-agent");
    let content_type = header_string(request.headers(), "content-type");
    let waf = ctx.waf.read().await.clone();
    let client_ip = client_ip(peer.ip(), request.headers(), waf.trust_x_forwarded_for);
    let Some(site) = select_site(sites, &host_header) else {
        return page(
            StatusCode::NOT_FOUND,
            "No site",
            "IronWall has no site for this host.",
            &id,
        );
    };
    let mode = site.mode.unwrap_or(waf.mode);

    let policy = match IpPolicy::parse(&waf.allow_ips, &waf.deny_ips) {
        Ok(policy) => policy,
        Err(err) => {
            tracing::error!(error = %err, "IP list failed to parse");
            IpPolicy::default()
        }
    };
    let decision = policy.decide(client_ip);
    if decision == IpDecision::Deny {
        let recorded = event(
            &id,
            client_ip,
            &method,
            &host_header,
            &path,
            &query,
            &user_agent,
            "denied",
            403,
            None,
            &site.name,
        );
        emit(ctx, &waf, recorded).await;
        return page(
            StatusCode::FORBIDDEN,
            "Request blocked",
            "This address is not allowed.",
            &id,
        );
    }

    if decision != IpDecision::Allow
        && waf.rate_limit_enabled
        && !ctx.limiter.allow(
            client_ip,
            f64::from(waf.rate_limit_rps),
            f64::from(waf.rate_limit_burst),
        )
    {
        let recorded = event(
            &id,
            client_ip,
            &method,
            &host_header,
            &path,
            &query,
            &user_agent,
            "rate_limited",
            429,
            Some(("iw-rate-limit", "Rate limit", "rate")),
            &site.name,
        );
        emit(ctx, &waf, recorded).await;
        return page(
            StatusCode::TOO_MANY_REQUESTS,
            "Slow down",
            "IronWall rate limited this client.",
            &id,
        );
    }

    let max_body = waf.max_body_bytes.max(1024);
    let (parts, body) = request.into_parts();
    let Ok(body_bytes) = LimitedOrFull::read(body, max_body).await else {
        return page(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request too large",
            "The request body exceeds IronWall's inspection limit.",
            &id,
        );
    };

    if decision != IpDecision::Allow {
        let inspect_body = if textual(&content_type) {
            String::from_utf8_lossy(&body_bytes).into_owned()
        } else {
            String::new()
        };
        let header_values = header_values(&parts.headers);
        let input = InspectInput {
            method: method.as_str(),
            path: &path,
            query: &query,
            user_agent: &user_agent,
            header_values: &header_values,
            body: &inspect_body,
        };
        let disabled = ctx.disabled.read().await.clone();
        if let Some(found) = ctx.engine.inspect(&input, &disabled) {
            let blocking = mode == WafMode::Block;
            let mut recorded = event(
                &id,
                client_ip,
                &method,
                &host_header,
                &path,
                &query,
                &user_agent,
                if blocking { "blocked" } else { "detected" },
                if blocking { 403 } else { 200 },
                Some((&found.rule_id, &found.rule_name, &found.category)),
                &site.name,
            );
            recorded.matched = Some(found.snippet.clone());
            emit(ctx, &waf, recorded).await;
            if blocking {
                tracing::info!(client = %client_ip, rule = %found.rule_id, %path, "blocked request");
                return page(
                    StatusCode::FORBIDDEN,
                    "Request blocked",
                    "IronWall blocked this request.",
                    &id,
                );
            }
        }
    }

    forward_bytes(
        ctx,
        site,
        client_ip,
        &id,
        method,
        host_header,
        path,
        query,
        user_agent,
        &waf,
        decision == IpDecision::Allow,
        body_bytes,
        parts.headers,
    )
    .await
}

struct LimitedOrFull;

impl LimitedOrFull {
    async fn read(body: Incoming, max: usize) -> Result<Bytes, ()> {
        match http_body_util::Limited::new(body, max).collect().await {
            Ok(collected) => Ok(collected.to_bytes()),
            Err(_) => Err(()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_bytes(
    ctx: &ProxyContext,
    site: &LiveSite,
    client_ip: IpAddr,
    id: &str,
    method: Method,
    host_header: String,
    path: String,
    query: String,
    user_agent: String,
    waf: &WafConfig,
    allowed_by_list: bool,
    body_bytes: Bytes,
    headers: HeaderMap,
) -> Response<ProxyBody> {
    let upstream = match upstream_request(
        &method,
        &site.upstream,
        &path,
        &query,
        &headers,
        &body_bytes,
        client_ip,
        tls_of(&site.upstream),
    ) {
        Ok(request) => request,
        Err(err) => {
            tracing::warn!(error = %err, "failed to build upstream request");
            return page(
                StatusCode::BAD_GATEWAY,
                "Bad gateway",
                "IronWall could not build the upstream request.",
                id,
            );
        }
    };
    let response =
        match tokio::time::timeout(Duration::from_secs(30), ctx.client.request(upstream)).await {
            Ok(Ok(response)) => response,
            Ok(Err(err)) => {
                tracing::info!(error = %err, site = %site.name, "upstream error");
                return page(
                    StatusCode::BAD_GATEWAY,
                    "Bad gateway",
                    "The upstream did not accept the connection.",
                    id,
                );
            }
            Err(_) => {
                return page(
                    StatusCode::GATEWAY_TIMEOUT,
                    "Gateway timeout",
                    "The upstream did not respond in time.",
                    id,
                )
            }
        };
    let status = response.status();
    let proxied = proxy_response(response);
    if !allowed_by_list {
        let recorded = event(
            id,
            client_ip,
            &method,
            &host_header,
            &path,
            &query,
            &user_agent,
            "allowed",
            status.as_u16(),
            None,
            &site.name,
        );
        emit(ctx, waf, recorded).await;
    } else {
        let recorded = event(
            id,
            client_ip,
            &method,
            &host_header,
            &path,
            &query,
            &user_agent,
            "allowed",
            status.as_u16(),
            Some(("iw-allow-ip", "IP allow list", "allow")),
            &site.name,
        );
        emit(ctx, waf, recorded).await;
    }
    proxied
}

#[allow(clippy::too_many_arguments)]
fn upstream_request(
    method: &Method,
    base: &Url,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    client_ip: IpAddr,
    tls: bool,
) -> Result<Request<Full<Bytes>>, String> {
    let uri: Uri = build_uri(base, path, query)?
        .parse()
        .map_err(|err| format!("uri: {err}"))?;
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    let extra = connection_tokens(headers);
    for (name, value) in headers.iter() {
        if skip_header(name.as_str(), &extra) {
            continue;
        }
        builder = builder.header(name, value);
    }
    let host = authority(base);
    builder = builder.header(HOST, &host);
    builder = builder.header("x-forwarded-for", client_ip.to_string());
    builder = builder.header("x-forwarded-proto", if tls { "https" } else { "http" });
    builder = builder.header("x-real-ip", client_ip.to_string());
    if let Some(original) = headers.get(HOST).and_then(|value| value.to_str().ok()) {
        builder = builder.header("x-forwarded-host", original);
    }
    builder
        .body(Full::new(body.clone()))
        .map_err(|err| err.to_string())
}

fn proxy_response(response: Response<Incoming>) -> Response<ProxyBody> {
    let (parts, body) = response.into_parts();
    let mut builder = Response::builder().status(parts.status);
    let extra = connection_tokens(&parts.headers);
    for (name, value) in parts.headers.iter() {
        if skip_header(name.as_str(), &extra) || name.as_str().eq_ignore_ascii_case("server") {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder = builder.header("server", "IronWall");
    let body = boxed_incoming(body);
    builder.body(body).unwrap_or_else(|_| {
        page(
            StatusCode::BAD_GATEWAY,
            "Bad gateway",
            "IronWall could not read the upstream response.",
            "upstream",
        )
    })
}

fn boxed_incoming(body: Incoming) -> ProxyBody {
    use http_body_util::BodyExt;
    http_body_util::combinators::UnsyncBoxBody::new(
        body.map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) }),
    )
}

fn build_uri(base: &Url, path: &str, query: &str) -> Result<String, String> {
    let scheme = base.scheme();
    let host = authority(base);
    let base_path = base.path().trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    let joined = if base_path.is_empty() {
        path.to_string()
    } else if path == "/" {
        base_path.to_string()
    } else {
        format!("{base_path}{path}")
    };
    if query.is_empty() {
        Ok(format!("{scheme}://{host}{joined}"))
    } else {
        Ok(format!("{scheme}://{host}{joined}?{query}"))
    }
}

fn authority(url: &Url) -> String {
    let host = match url.host() {
        Some(url::Host::Ipv6(ip)) => format!("[{ip}]"),
        Some(host) => host.to_string(),
        None => "localhost".into(),
    };
    match (url.scheme(), url.port()) {
        ("http", None | Some(80)) | ("https", None | Some(443)) => host,
        (_, Some(port)) => format!("{host}:{port}"),
        (_, None) => host,
    }
}

fn tls_of(url: &Url) -> bool {
    url.scheme() == "https"
}

fn select_site<'a>(sites: &'a [LiveSite], host_header: &str) -> Option<&'a LiveSite> {
    let host = hostname_of(host_header).to_ascii_lowercase();
    let mut wildcard = None;
    for site in sites {
        for name in &site.hostnames {
            if name == "*" || name == "_" {
                wildcard = Some(site);
            } else if name == &host {
                return Some(site);
            }
        }
    }
    wildcard
}

fn hostname_of(host: &str) -> &str {
    let host = host.trim();
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
    }
    host.split(':').next().unwrap_or(host)
}

fn client_ip(peer: IpAddr, headers: &HeaderMap, trust: bool) -> IpAddr {
    if !trust {
        return peer;
    }
    let Some(value) = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
    else {
        return peer;
    };
    value
        .split(',')
        .next()
        .and_then(|item| item.trim().parse().ok())
        .unwrap_or(peer)
}

fn connection_tokens(headers: &HeaderMap) -> HashSet<String> {
    headers
        .get(CONNECTION)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(',')
                .map(|token| token.trim().to_ascii_lowercase())
                .filter(|token| !token.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn skip_header(name: &str, extra: &HashSet<String>) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "content-length" || HOP.contains(&lower.as_str()) || extra.contains(&lower)
}

fn header_string(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn header_values(headers: &HeaderMap) -> Vec<String> {
    headers
        .iter()
        .filter(|(name, _)| !name.as_str().eq_ignore_ascii_case("cookie") || true)
        .map(|(_, value)| {
            String::from_utf8_lossy(value.as_bytes())
                .chars()
                .take(8_192)
                .collect()
        })
        .collect()
}

fn textual(content_type: &str) -> bool {
    let lower = content_type.to_ascii_lowercase();
    lower.is_empty()
        || lower.starts_with("text/")
        || lower.contains("json")
        || lower.contains("xml")
        || lower.contains("x-www-form-urlencoded")
        || lower.contains("multipart/")
        || lower.contains("javascript")
}

#[allow(clippy::too_many_arguments)]
fn event(
    id: &str,
    client_ip: IpAddr,
    method: &Method,
    host: &str,
    path: &str,
    query: &str,
    user_agent: &str,
    action: &str,
    status: u16,
    rule: Option<(&str, &str, &str)>,
    site: &str,
) -> WafEvent {
    WafEvent {
        id: id.into(),
        ts: now_ms(),
        client_ip: client_ip.to_string(),
        method: method.to_string(),
        host: host.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        user_agent: user_agent.chars().take(512).collect(),
        action: action.into(),
        status,
        rule_id: rule.map(|(id, _, _)| id.to_string()),
        rule_name: rule.map(|(_, name, _)| name.to_string()),
        category: rule.map(|(_, _, category)| category.to_string()),
        matched: None,
        site: site.into(),
    }
}

async fn emit(ctx: &ProxyContext, waf: &WafConfig, event: WafEvent) {
    if event.action == "allowed" && !waf.log_allowed {
        return;
    }
    if ctx.events.send(event).await.is_err() {
        tracing::debug!("dropped a WAF event because the collector stopped");
    }
}

fn page(status: StatusCode, title: &str, message: &str, id: &str) -> Response<ProxyBody> {
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>\
         <style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#0c0e12;color:#e7ecf3;font:16px/1.5 system-ui,sans-serif}}\
         main{{max-width:34rem;padding:2rem}}h1{{font-size:1.6rem;margin:0 0 .5rem}}p{{color:#9aa6b8}}code{{color:#e08a45}}</style></head>\
         <body><main><h1>{title}</h1><p>{message}</p><p>Reference <code>{id}</code></p></main></body></html>"
    );
    let body = full_body(Bytes::from(html));
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header("x-ironwall-request-id", id)
        .body(body)
        .unwrap_or_else(|_| Response::new(full_body(Bytes::from_static(b"IronWall"))))
}

fn full_body(bytes: Bytes) -> ProxyBody {
    http_body_util::combinators::UnsyncBoxBody::new(
        Full::new(bytes)
            .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { match err {} }),
    )
}
