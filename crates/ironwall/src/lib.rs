// SPDX-License-Identifier: MIT OR Apache-2.0

//! IronWall is a single-binary SIEM and web application firewall.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::Router;
use ironwall_core::config::Config;
use ironwall_core::util::{lock_mutex, now_ms, parse_socket_addr, random_id, read_lock};
use ironwall_core::{LogEvent, WafEvent};
use ironwall_proxy::{install_crypto_provider, ProxyContext, ProxyHandle, RuleEngine, WafConfig};
use ironwall_siem::{ingest_event, IngestHandle, SigmaEngine};
use ironwall_store::Store;
use serde_json::{json, Map};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod api;
mod passwords;
mod tlsutil;

pub mod notify;

pub use api::router;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub config: Arc<RwLock<Config>>,
    pub engine: Arc<RuleEngine>,
    pub disabled: Arc<tokio::sync::RwLock<HashSet<String>>>,
    pub waf: Arc<tokio::sync::RwLock<WafConfig>>,
    pub sigma: Arc<Mutex<SigmaEngine>>,
    pub proxy: ProxyHandle,
    pub ingest: IngestHandle,
    pub data_dir: Arc<PathBuf>,
    pub setup_token: Arc<RwLock<Option<String>>>,
    pub login_attempts: Arc<Mutex<HashMap<IpAddr, VecDeque<i64>>>>,
    pub secure_cookies: bool,
    pub fingerprint: Arc<String>,
    pub version: &'static str,
}

pub struct Options {
    pub data_dir: PathBuf,
    pub bind: Option<String>,
    pub tls: Option<bool>,
}

pub struct Running {
    pub addr: SocketAddr,
    pub tls: bool,
    pub fingerprint: String,
    pub setup_required: bool,
    pub setup_token: Option<String>,
    cancel: CancellationToken,
    server: axum_server::Handle<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl Running {
    pub async fn shutdown(self) {
        self.cancel.cancel();
        self.server
            .graceful_shutdown(Some(Duration::from_millis(400)));
        for mut task in self.tasks {
            if tokio::time::timeout(Duration::from_secs(2), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
    }
}

pub async fn boot(options: Options) -> anyhow::Result<Running> {
    install_crypto_provider();
    std::fs::create_dir_all(&options.data_dir)?;
    let mut config = Config::load_or_default(&options.data_dir)?;
    if let Some(bind) = options.bind.or_else(|| std::env::var("IRONWALL_BIND").ok()) {
        config.management.bind = bind;
    }
    if let Some(tls) = options.tls {
        config.management.tls = tls;
    } else if let Ok(value) = std::env::var("IRONWALL_TLS") {
        config.management.tls = matches!(value.as_str(), "1" | "true" | "yes" | "on");
    }
    let secure_cookies = config.management.tls;
    let store = Store::open(&options.data_dir.join("ironwall.db"))?;
    let mut engine = RuleEngine::load_with_dir(&options.data_dir.join("rules").join("waf"))
        .map_err(anyhow::Error::msg)?;
    for warning in &engine.warnings {
        tracing::warn!(%warning, "skipped a user WAF rule");
    }
    let _ = &mut engine;
    let engine = Arc::new(engine);
    let mut disabled = store.disabled_rules()?;
    let sigma = {
        let mut sigma = SigmaEngine::bundled();
        sigma.load_dir(&options.data_dir.join("rules").join("sigma"));
        for warning in &sigma.warnings {
            tracing::warn!(%warning, "skipped a Sigma rule");
        }
        Arc::new(Mutex::new(sigma))
    };
    let disabled = Arc::new(tokio::sync::RwLock::new(std::mem::take(&mut disabled)));
    let waf = Arc::new(tokio::sync::RwLock::new(config.waf.clone()));
    let material = tlsutil::load_or_create(
        &options.data_dir,
        config.management.cert_file.as_deref(),
        config.management.key_file.as_deref(),
    )
    .map_err(anyhow::Error::msg)?;
    let (event_tx, event_rx) = mpsc::channel(2048);
    let proxy_ctx = ProxyContext::new(
        Arc::clone(&engine),
        Arc::clone(&disabled),
        Arc::clone(&waf),
        Arc::new(ironwall_proxy::RateLimiter::new()),
        event_tx,
        material.cert_pem.clone(),
        material.key_pem.clone(),
    )
    .map_err(anyhow::Error::msg)?;
    let cancel = CancellationToken::new();
    let proxy = ProxyHandle::spawn(proxy_ctx, cancel.clone());
    let config = Arc::new(RwLock::new(config));
    let on_alert = alert_hook(Arc::clone(&config));
    let ingest = IngestHandle::spawn(
        store.clone(),
        Arc::clone(&sigma),
        on_alert.clone(),
        options.data_dir.join("tails"),
        cancel.clone(),
    );
    spawn_consumer(
        event_rx,
        store.clone(),
        Arc::clone(&sigma),
        on_alert,
        cancel.clone(),
    );
    if !read_lock(&config).sites.is_empty() {
        let sites = read_lock(&config).sites.clone();
        if let Err(err) = proxy.apply(sites).await {
            tracing::error!(error = %err, "proxy did not bind; fix the site listeners in the UI");
        }
    }
    if !read_lock(&config).sources.is_empty() {
        let sources = read_lock(&config).sources.clone();
        match ingest.reload(sources).await {
            Ok(report) => {
                for warning in report.warnings {
                    tracing::warn!(%warning, "log source");
                }
            }
            Err(err) => tracing::error!(error = %err, "log ingestion did not start"),
        }
    }
    spawn_retention(store.clone(), Arc::clone(&config), cancel.clone());

    let setup_required = store.user_count()? == 0;
    let token_required = setup_required
        && !ironwall_core::util::is_loopback_bind(&read_lock(&config).management.bind);
    let setup_token = if token_required {
        Some(load_setup_token(&options.data_dir)?)
    } else {
        None
    };
    let state = AppState {
        store,
        config: Arc::clone(&config),
        engine,
        disabled,
        waf,
        sigma,
        proxy,
        ingest,
        data_dir: Arc::new(options.data_dir),
        setup_token: Arc::new(RwLock::new(setup_token.clone())),
        login_attempts: Arc::new(Mutex::new(HashMap::new())),
        secure_cookies,
        fingerprint: Arc::new(material.fingerprint.clone()),
        version: VERSION,
    };
    let app = router(state);
    let bind = read_lock(&config).management.bind.clone();
    let tls = read_lock(&config).management.tls;
    let (addr, server, task) = serve_management(app, &bind, tls, &material).await?;
    let mut tasks = vec![task];
    let cancel_watch = cancel.clone();
    let server_watch = server.clone();
    tasks.push(tokio::spawn(async move {
        cancel_watch.cancelled().await;
        server_watch.graceful_shutdown(Some(Duration::from_millis(400)));
    }));
    Ok(Running {
        addr,
        tls,
        fingerprint: material.fingerprint,
        setup_required,
        setup_token,
        cancel,
        server,
        tasks,
    })
}

fn alert_hook(config: Arc<RwLock<Config>>) -> Arc<dyn Fn(ironwall_core::Alert) + Send + Sync> {
    Arc::new(move |alert| {
        let config = Arc::clone(&config);
        tokio::spawn(async move {
            let notify = read_lock(&config).notify.clone();
            if let Err(err) = notify::dispatch(&notify, &alert).await {
                tracing::warn!(error = %err, "notification failed");
            }
        });
    })
}

fn spawn_consumer(
    mut events: mpsc::Receiver<WafEvent>,
    store: Store,
    sigma: Arc<Mutex<SigmaEngine>>,
    on_alert: Arc<dyn Fn(ironwall_core::Alert) + Send + Sync>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            let event = tokio::select! {
                _ = cancel.cancelled() => break,
                event = events.recv() => event,
            };
            let Some(event) = event else { break };
            if let Err(err) = store.insert_http(&event) {
                tracing::warn!(error = %err, "failed to store a WAF event");
                continue;
            }
            if event.action == "allowed" {
                continue;
            }
            let log = waf_to_log(&event);
            match ingest_event(&store, &sigma, &log) {
                Ok(alerts) => {
                    for alert in alerts {
                        on_alert(alert);
                    }
                }
                Err(err) => tracing::warn!(error = %err, "failed to record a WAF log"),
            }
        }
    });
}

fn spawn_retention(store: Store, config: Arc<RwLock<Config>>, cancel: CancellationToken) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(3600)) => {
                    let days = i64::from(read_lock(&config).retention_days.max(1));
                    let cutoff = now_ms().saturating_sub(days.saturating_mul(86_400_000));
                    if let Err(err) = store.prune(cutoff) {
                        tracing::warn!(error = %err, "retention prune failed");
                    }
                }
            }
        }
    });
}

fn waf_to_log(event: &WafEvent) -> LogEvent {
    let mut fields = Map::new();
    fields.insert("action".into(), json!(event.action));
    if let Some(rule) = &event.rule_id {
        fields.insert("rule_id".into(), json!(rule));
    }
    if let Some(category) = &event.category {
        fields.insert("category".into(), json!(category));
    }
    let query = if event.query.is_empty() {
        String::new()
    } else {
        format!("?{}", event.query)
    };
    LogEvent {
        id: random_id(),
        ts: event.ts,
        source: "ironwall".into(),
        source_kind: "waf".into(),
        host: event.host.clone(),
        severity: if event.action == "blocked" {
            "warning"
        } else {
            "info"
        }
        .into(),
        app: Some("ironwall-waf".into()),
        message: format!(
            "{} {} {} {}{query}",
            event.action, event.method, event.host, event.path
        ),
        raw: event.matched.clone().unwrap_or_default(),
        src_ip: Some(event.client_ip.clone()),
        fields,
    }
}

fn load_setup_token(data_dir: &std::path::Path) -> anyhow::Result<String> {
    let path = data_dir.join("setup.token");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let token = existing.trim().to_string();
        if !token.is_empty() {
            return Ok(token);
        }
    }
    let token = ironwall_core::util::random_token();
    std::fs::write(&path, &token)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(token)
}

async fn serve_management(
    app: Router,
    bind: &str,
    tls: bool,
    material: &tlsutil::Material,
) -> anyhow::Result<(SocketAddr, axum_server::Handle<SocketAddr>, JoinHandle<()>)> {
    let addr = parse_socket_addr(bind)?;
    let listener = std::net::TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let local = listener.local_addr()?;
    let handle = axum_server::Handle::new();
    tracing::info!(certificate = %material.cert_path.display(), key = %material.key_path.display(), "tls material ready");
    let task = if tls {
        let rustls = axum_server::tls_rustls::RustlsConfig::from_pem(
            material.cert_pem.clone(),
            material.key_pem.clone(),
        )
        .await?;
        let server =
            axum_server::tls_rustls::from_tcp_rustls(listener, rustls)?.handle(handle.clone());
        tokio::spawn(async move {
            if let Err(err) = server
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
            {
                tracing::error!(error = %err, "management server stopped");
            }
        })
    } else {
        let server = axum_server::from_tcp(listener)?.handle(handle.clone());
        tokio::spawn(async move {
            if let Err(err) = server
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
            {
                tracing::error!(error = %err, "management server stopped");
            }
        })
    };
    Ok((local, handle, task))
}

pub(crate) fn lock_attempts(
    attempts: &Mutex<HashMap<IpAddr, VecDeque<i64>>>,
) -> std::sync::MutexGuard<'_, HashMap<IpAddr, VecDeque<i64>>> {
    lock_mutex(attempts)
}
