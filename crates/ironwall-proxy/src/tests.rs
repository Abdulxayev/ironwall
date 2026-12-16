// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::HashSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::{ProxyContext, ProxyHandle, RateLimiter, RuleEngine, SiteConfig, WafConfig, WafMode};
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tokio_util::sync::CancellationToken;

async fn upstream(listener: TcpListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = service_fn(|request: Request<Incoming>| async move {
                let path = request.uri().path().to_string();
                let body = format!("upstream:{path}");
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
            });
            let _ = http1::Builder::new().serve_connection(io, service).await;
        });
    }
}

async fn raw_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buffer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buffer)).await;
    String::from_utf8_lossy(&buffer).into_owned()
}

fn status(response: &str) -> u16 {
    response
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0)
}

async fn start_proxy(
    upstream: SocketAddr,
    waf: WafConfig,
) -> (ProxyHandle, SocketAddr, CancellationToken) {
    let (tx, mut rx) = mpsc::channel(64);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let ctx = ProxyContext::new(
        Arc::new(RuleEngine::bundled().unwrap()),
        Arc::new(RwLock::new(HashSet::new())),
        Arc::new(RwLock::new(waf)),
        Arc::new(RateLimiter::new()),
        tx,
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let cancel = CancellationToken::new();
    let handle = ProxyHandle::spawn(ctx, cancel.clone());
    let bound = handle
        .apply(vec![SiteConfig {
            name: "app".into(),
            bind: "127.0.0.1:0".into(),
            tls: false,
            hostnames: vec!["*".into()],
            upstream: format!("http://{upstream}"),
            mode: None,
        }])
        .await
        .unwrap();
    (handle, bound[0], cancel)
}

#[tokio::test]
async fn blocks_common_attacks_and_proxies_benign_requests() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(upstream(listener));
    let (_handle, proxy, cancel) = start_proxy(upstream_addr, WafConfig::default()).await;

    let benign = raw_http(
        proxy,
        "GET /search?q=how+to+select+a+good+password HTTP/1.1\r\nHost: app.test\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&benign), 200, "{benign}");
    assert!(benign.contains("upstream:/search"), "{benign}");

    let sqli = raw_http(
        proxy,
        "GET /search?id=1%27%20UNION%20SELECT%20password%20FROM%20users-- HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&sqli), 403, "{sqli}");
    assert!(sqli.contains("Request blocked"), "{sqli}");
    assert!(!sqli.contains("upstream:"), "{sqli}");

    let xss = raw_http(
        proxy,
        "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&xss), 403, "{xss}");

    let traversal = raw_http(
        proxy,
        "GET /files/%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&traversal), 403, "{traversal}");

    let command = raw_http(
        proxy,
        "GET /ping?host=127.0.0.1;cat+/etc/passwd HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&command), 403, "{command}");

    let bot = raw_http(
        proxy,
        "GET / HTTP/1.1\r\nHost: app.test\r\nUser-Agent: sqlmap/1.8\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&bot), 403, "{bot}");

    cancel.cancel();
}

#[tokio::test]
async fn detect_mode_forwards_the_payload() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(upstream(listener));
    let waf = WafConfig {
        mode: WafMode::Detect,
        ..WafConfig::default()
    };
    let (_handle, proxy, cancel) = start_proxy(upstream_addr, waf).await;
    let response = raw_http(
        proxy,
        "GET /?id=1%20UNION%20SELECT%201 HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&response), 200, "{response}");
    assert!(response.contains("upstream:/"), "{response}");
    cancel.cancel();
}

#[tokio::test]
async fn rate_limit_returns_429() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(upstream(listener));
    let waf = WafConfig {
        rate_limit_rps: 0,
        rate_limit_burst: 1,
        ..WafConfig::default()
    };
    let (_handle, proxy, cancel) = start_proxy(upstream_addr, waf).await;
    let first = raw_http(
        proxy,
        "GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    let second = raw_http(
        proxy,
        "GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&first), 200, "{first}");
    assert_eq!(status(&second), 429, "{second}");
    cancel.cancel();
}
