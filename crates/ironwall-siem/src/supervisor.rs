// SPDX-License-Identifier: MIT OR Apache-2.0

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ironwall_core::config::SourceConfig;
use ironwall_core::util::{now_ms, parse_socket_addr, random_id};
use ironwall_core::{Alert, LogEvent};
use ironwall_store::Store;
use serde_json::{json, Map};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::journal;
use crate::pipeline::ingest_event;
use crate::sigma::SigmaEngine;
use crate::syslog::{self, parse_syslog};
use crate::tail::Tailer;
use crate::winevt;

#[derive(Debug, Clone, Default)]
pub struct IngestReport {
    pub endpoints: Vec<String>,
    pub warnings: Vec<String>,
}

enum Command {
    Reload {
        sources: Vec<SourceConfig>,
        reply: oneshot::Sender<IngestReport>,
    },
}

#[derive(Clone)]
pub struct IngestHandle {
    tx: mpsc::Sender<Command>,
}

impl IngestHandle {
    pub fn spawn(
        store: Store,
        sigma: Arc<Mutex<SigmaEngine>>,
        on_alert: Arc<dyn Fn(Alert) + Send + Sync>,
        tails_dir: PathBuf,
        cancel: CancellationToken,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel(8);
        let (log_tx, mut log_rx) = mpsc::channel::<LogEvent>(1024);
        tokio::spawn(async move {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            let mut generation = cancel.child_token();
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        generation.cancel();
                        for worker in workers {
                            worker.abort();
                        }
                        break;
                    }
                    event = log_rx.recv() => {
                        let Some(event) = event else { break };
                        match ingest_event(&store, &sigma, &event) {
                            Ok(alerts) => {
                                for alert in alerts {
                                    on_alert(alert);
                                }
                            }
                            Err(err) => tracing::warn!(error = %err, "failed to store a log event"),
                        }
                    }
                    command = rx.recv() => {
                        let Some(command) = command else { break };
                        match command {
                            Command::Reload { sources, reply } => {
                                generation.cancel();
                                for worker in workers.drain(..) {
                                    worker.abort();
                                }
                                generation = cancel.child_token();
                                let report = start_sources(
                                    &sources,
                                    &log_tx,
                                    &tails_dir,
                                    &generation,
                                    &mut workers,
                                ).await;
                                let _ = reply.send(report);
                            }
                        }
                    }
                }
            }
        });
        Self { tx }
    }

    pub async fn reload(&self, sources: Vec<SourceConfig>) -> Result<IngestReport, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Command::Reload { sources, reply })
            .await
            .map_err(|_| "log ingestion stopped".to_string())?;
        rx.await.map_err(|_| "log ingestion stopped".to_string())
    }
}

async fn start_sources(
    sources: &[SourceConfig],
    log_tx: &mpsc::Sender<LogEvent>,
    tails_dir: &std::path::Path,
    cancel: &CancellationToken,
    workers: &mut Vec<JoinHandle<()>>,
) -> IngestReport {
    let mut report = IngestReport::default();
    for source in sources {
        if !source.enabled() {
            continue;
        }
        match source {
            SourceConfig::Syslog { bind, protocol, .. } => {
                match start_syslog(bind, protocol, log_tx, cancel, workers).await {
                    Ok(endpoints) => report.endpoints.extend(endpoints),
                    Err(err) => report.warnings.push(err),
                }
            }
            SourceConfig::File { path, .. } => {
                start_file(
                    PathBuf::from(path),
                    tails_dir.to_path_buf(),
                    log_tx.clone(),
                    cancel.clone(),
                    workers,
                );
                report.endpoints.push(format!("file:{path}"));
            }
            SourceConfig::Journald { .. } => {
                if journal::available() {
                    let tx = log_tx.clone();
                    let cancel = cancel.clone();
                    workers.push(tokio::spawn(
                        async move { journal::follow(tx, cancel).await },
                    ));
                    report.endpoints.push("journald".into());
                } else if cfg!(target_os = "linux") {
                    report.warnings.push("journalctl was not found".into());
                } else {
                    report
                        .warnings
                        .push("journald ingestion is only available on Linux".into());
                }
            }
            SourceConfig::WindowsEventLog { channels, .. } => {
                if winevt::available() {
                    let tx = log_tx.clone();
                    let cancel = cancel.clone();
                    let channels = channels.clone();
                    workers.push(tokio::spawn(async move {
                        winevt::follow(channels, tx, cancel).await
                    }));
                    report.endpoints.push("windows-event-log".into());
                } else if cfg!(windows) {
                    report.warnings.push("wevtutil was not found".into());
                } else {
                    report
                        .warnings
                        .push("Windows Event Log ingestion is only available on Windows".into());
                }
            }
        }
    }
    report
}

async fn start_syslog(
    bind: &str,
    protocol: &str,
    log_tx: &mpsc::Sender<LogEvent>,
    cancel: &CancellationToken,
    workers: &mut Vec<JoinHandle<()>>,
) -> Result<Vec<String>, String> {
    let addr: SocketAddr = parse_socket_addr(bind).map_err(|err| err.to_string())?;
    let protocol = protocol.to_ascii_lowercase();
    let udp = protocol == "udp" || protocol == "both";
    let tcp = protocol == "tcp" || protocol == "both";
    if !udp && !tcp {
        return Err(format!(
            "syslog protocol '{protocol}' must be udp, tcp, or both"
        ));
    }
    let mut endpoints = Vec::new();
    if udp {
        let socket = UdpSocket::bind(addr)
            .await
            .map_err(|err| format!("syslog udp {bind}: {err}"))?;
        let local = socket
            .local_addr()
            .map_err(|err| format!("syslog udp local address: {err}"))?;
        endpoints.push(format!("udp://{local}"));
        let tx = log_tx.clone();
        let cancel = cancel.clone();
        workers.push(tokio::spawn(async move {
            syslog::serve_udp(socket, "syslog".into(), tx, cancel).await;
        }));
    }
    if tcp {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|err| format!("syslog tcp {bind}: {err}"))?;
        let local = listener
            .local_addr()
            .map_err(|err| format!("syslog tcp local address: {err}"))?;
        endpoints.push(format!("tcp://{local}"));
        let tx = log_tx.clone();
        let cancel = cancel.clone();
        workers.push(tokio::spawn(async move {
            syslog::serve_tcp(listener, "syslog".into(), tx, cancel).await;
        }));
    }
    Ok(endpoints)
}

fn start_file(
    path: PathBuf,
    tails_dir: PathBuf,
    tx: mpsc::Sender<LogEvent>,
    cancel: CancellationToken,
    workers: &mut Vec<JoinHandle<()>>,
) {
    workers.push(tokio::spawn(async move {
        let mut tailer = Tailer::open(path, &tails_dir);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {
                    match tailer.poll() {
                        Ok(lines) => {
                            for line in lines {
                                let event = file_event(tailer.path(), &line);
                                if tx.send(event).await.is_err() {
                                    return;
                                }
                            }
                            if let Err(err) = tailer.save() {
                                tracing::debug!(error = %err, "failed to save tail offset");
                            }
                        }
                        Err(err) => tracing::debug!(error = %err, path = %tailer.path().display(), "tail read failed"),
                    }
                }
            }
        }
    }));
}

fn file_event(path: &std::path::Path, line: &str) -> LogEvent {
    let looks_syslog = line.trim_start().starts_with('<') || starts_with_month(line);
    if looks_syslog {
        let mut event = parse_syslog(line, "file", &path.display().to_string());
        event.source_kind = "file".into();
        event.source = path.display().to_string();
        return event;
    }
    let mut fields = Map::new();
    fields.insert("path".into(), json!(path.display().to_string()));
    LogEvent {
        id: random_id(),
        ts: now_ms(),
        source: path.display().to_string(),
        source_kind: "file".into(),
        host: "localhost".into(),
        severity: "info".into(),
        app: None,
        message: line.to_string(),
        raw: line.to_string(),
        src_ip: None,
        fields,
    }
}

fn starts_with_month(line: &str) -> bool {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    MONTHS.iter().any(|month| line.starts_with(month))
}
