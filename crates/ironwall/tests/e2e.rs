use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use ironwall::{boot, Options};

fn spawn_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let body = b"upstream-ok";
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body);
        }
    });
    addr
}

async fn post(addr: SocketAddr, path: &str, body: &str) -> String {
    http(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await
}

async fn http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buffer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut buffer)).await;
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

fn cookie(response: &str) -> String {
    response
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("set-cookie:")?;
            Some(rest.split(';').next().unwrap_or("").trim().to_string())
        })
        .unwrap_or_default()
}

fn json_after(response: &str) -> serde_json::Value {
    let body = response.split("\r\n\r\n").nth(1).unwrap_or("");
    serde_json::from_str(body).unwrap_or(serde_json::Value::Null)
}

#[tokio::test]
async fn wizard_blocks_attacks_and_dashboard_shows_them() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = spawn_upstream();
    let running = boot(Options {
        data_dir: dir.path().to_path_buf(),
        bind: Some("127.0.0.1:0".into()),
        tls: Some(false),
    })
    .await
    .unwrap();
    assert!(running.setup_required);
    assert!(running.setup_token.is_none());
    let health = http(
        running.addr,
        "GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        status(&health),
        200,
        "health={health:?} addr={}",
        running.addr
    );

    let setup_body = serde_json::json!({
        "username": "ada",
        "password": "correct horse battery",
        "setup_token": null,
        "site_name": "app",
        "listen": "127.0.0.1:0",
        "hostnames": ["*"],
        "upstream": format!("http://{upstream}"),
        "mode": "block",
        "tls": false,
        "syslog_enabled": true,
        "syslog_bind": "127.0.0.1:0",
        "files": [],
        "journald": false,
        "windows_event_log": false
    })
    .to_string();
    let setup = post(running.addr, "/api/setup", &setup_body).await;
    assert_eq!(status(&setup), 200, "{setup}");
    let setup_json = json_after(&setup);
    let proxy: SocketAddr = setup_json["proxy"][0].as_str().unwrap().parse().unwrap();

    let page = http(
        running.addr,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(page.contains("IronWall"), "{page}");

    let benign = http(
        proxy,
        "GET /hello HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&benign), 200, "{benign}");
    assert!(benign.contains("upstream-ok"), "{benign}");

    let sqli = http(
        proxy,
        "GET /search?id=1%27%20UNION%20SELECT%201,2,3-- HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&sqli), 403, "{sqli}");
    let xss = http(
        proxy,
        "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&xss), 403, "{xss}");

    let login = post(
        running.addr,
        "/api/login",
        r#"{"username":"ada","password":"correct horse battery"}"#,
    )
    .await;
    assert_eq!(status(&login), 200, "{login}");
    let session = cookie(&login);
    assert!(session.starts_with("iw_session="), "{login}");

    let no_csrf = http(
        running.addr,
        &format!("POST /api/alerts/missing/ack HTTP/1.1\r\nHost: localhost\r\nCookie: {session}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status(&no_csrf), 403, "{no_csrf}");

    let mut stats_json = serde_json::Value::Null;
    for _ in 0..30 {
        let stats = http(
            running.addr,
            &format!("GET /api/stats?range=1h HTTP/1.1\r\nHost: localhost\r\nCookie: {session}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(status(&stats), 200, "{stats}");
        stats_json = json_after(&stats);
        if stats_json["blocked"].as_i64().unwrap_or(0) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        stats_json["blocked"].as_i64().unwrap_or(0) >= 2,
        "{stats_json}"
    );
    assert!(
        stats_json["requests"].as_i64().unwrap_or(0) >= 3,
        "{stats_json}"
    );

    running.shutdown().await;
}
