// SPDX-License-Identifier: MIT OR Apache-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use ironwall::{boot, Options, Running, VERSION};
use ironwall_core::config::Config;
use ironwall_core::util::parse_socket_addr;

#[derive(Parser)]
#[command(
    name = "ironwall",
    version,
    about = "IronWall SIEM and web application firewall"
)]
struct Cli {
    /// Directory for the database, certificates, and configuration.
    #[arg(long, global = true, env = "IRONWALL_DATA")]
    data_dir: Option<PathBuf>,

    /// Run as a Windows service. Used by the service installer.
    #[arg(long, hide = true)]
    service: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start IronWall. This is the default.
    Serve,
    /// Exit 0 when the management port accepts a TCP connection.
    Healthcheck,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ironwall=info,tower_http=info".into()),
        )
        .init();
    let cli = Cli::parse();
    if cli.service {
        #[cfg(windows)]
        {
            service::start()?;
            return Ok(());
        }
        #[cfg(not(windows))]
        anyhow::bail!("--service is only supported on Windows");
    }
    let data_dir = cli.data_dir.unwrap_or_else(|| PathBuf::from("data"));
    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => serve(data_dir).await,
        Command::Healthcheck => healthcheck(&data_dir),
    }
}

async fn serve(data_dir: PathBuf) -> anyhow::Result<()> {
    let running = boot(Options {
        data_dir,
        bind: None,
        tls: None,
    })
    .await?;
    print_banner(&running);
    shutdown_signal().await;
    running.shutdown().await;
    Ok(())
}

fn print_banner(running: &Running) {
    let scheme = if running.tls { "https" } else { "http" };
    println!("IronWall {VERSION}");
    println!("Management UI: {scheme}://{}", display_addr(running.addr));
    if running.tls {
        println!("Certificate SHA-256: {}", running.fingerprint);
    }
    if running.setup_required {
        println!(
            "Setup has not been completed. Open the management UI to create an admin account."
        );
        if let Some(token) = &running.setup_token {
            println!("Setup token (required because the UI is not bound to loopback): {token}");
        }
    }
}

fn display_addr(addr: SocketAddr) -> String {
    if addr.ip().is_unspecified() {
        format!("127.0.0.1:{}", addr.port())
    } else {
        addr.to_string()
    }
}

fn healthcheck(data_dir: &std::path::Path) -> anyhow::Result<()> {
    let config = Config::load_or_default(data_dir)?;
    let mut addr = parse_socket_addr(&config.management.bind)?;
    if addr.ip().is_unspecified() {
        let ip = if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        };
        addr.set_ip(ip);
    }
    std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

#[cfg(windows)]
mod service;
