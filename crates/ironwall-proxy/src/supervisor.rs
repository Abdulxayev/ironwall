// SPDX-License-Identifier: MIT OR Apache-2.0

use std::net::SocketAddr;

use ironwall_core::config::SiteConfig;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::server::{plan_sites, serve_listener, ProxyContext};
use crate::tls;

enum Command {
    Apply {
        sites: Vec<SiteConfig>,
        reply: oneshot::Sender<Result<Vec<SocketAddr>, String>>,
    },
}

/// Owns the proxy listeners and rebinds them when the configuration changes.
#[derive(Clone)]
pub struct ProxyHandle {
    tx: mpsc::Sender<Command>,
}

impl ProxyHandle {
    pub fn spawn(ctx: ProxyContext, cancel: CancellationToken) -> Self {
        let (tx, mut rx) = mpsc::channel(8);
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
                    command = rx.recv() => {
                        let Some(command) = command else { break };
                        match command {
                            Command::Apply { sites, reply } => {
                                generation.cancel();
                                for worker in workers.drain(..) {
                                    worker.abort();
                                }
                                generation = cancel.child_token();
                                let result = bind_sites(&ctx, &sites, &generation, &mut workers).await;
                                let _ = reply.send(result);
                            }
                        }
                    }
                }
            }
        });
        Self { tx }
    }

    pub async fn apply(&self, sites: Vec<SiteConfig>) -> Result<Vec<SocketAddr>, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Command::Apply { sites, reply })
            .await
            .map_err(|_| "proxy supervisor stopped".to_string())?;
        rx.await
            .map_err(|_| "proxy supervisor stopped".to_string())?
    }
}

async fn bind_sites(
    ctx: &ProxyContext,
    sites: &[SiteConfig],
    cancel: &CancellationToken,
    workers: &mut Vec<JoinHandle<()>>,
) -> Result<Vec<SocketAddr>, String> {
    let planned = plan_sites(sites)?;
    let mut bound = Vec::new();
    for (addr, tls, live) in planned {
        let listener = bind_reuse(addr).map_err(|err| format!("bind {addr}: {err}"))?;
        let local = listener
            .local_addr()
            .map_err(|err| format!("local address: {err}"))?;
        let acceptor = if tls {
            if ctx.cert_pem.is_empty() || ctx.key_pem.is_empty() {
                return Err(format!(
                    "site on {addr} wants TLS but no certificate is loaded"
                ));
            }
            Some(tls::acceptor(&ctx.cert_pem, &ctx.key_pem)?)
        } else {
            None
        };
        let ctx = ctx.clone();
        let cancel = cancel.clone();
        workers.push(tokio::spawn(async move {
            serve_listener(listener, acceptor, live, ctx, cancel).await;
        }));
        bound.push(local);
    }
    Ok(bound)
}

fn bind_reuse(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}
