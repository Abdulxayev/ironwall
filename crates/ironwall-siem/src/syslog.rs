// SPDX-License-Identifier: MIT OR Apache-2.0

use std::net::SocketAddr;

use chrono::{Datelike, TimeZone, Utc};
use ironwall_core::util::{now_ms, random_id};
use ironwall_core::LogEvent;
use regex::Regex;
use serde_json::{json, Map};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Parse one syslog datagram or line. Both RFC 3164 and RFC 5424 are accepted, loosely.
pub fn parse_syslog(raw: &str, peer: &str, source: &str) -> LogEvent {
    let raw_trim = raw.trim().trim_end_matches('\0');
    let (severity, body) = match split_pri(raw_trim) {
        Some((pri, rest)) => (severity_name(pri & 7), rest),
        None => ("info", raw_trim),
    };
    let parsed = if body.starts_with('1') && body.as_bytes().get(1) == Some(&b' ') {
        parse_5424(body)
    } else {
        parse_3164(body)
    };
    let message = if parsed.message.is_empty() {
        body.to_string()
    } else {
        parsed.message
    };
    let src_ip = extract_ip(&message);
    let mut fields = Map::new();
    if let Some(ip) = &src_ip {
        fields.insert("src_ip".into(), json!(ip));
    }
    fields.insert("peer".into(), json!(peer));
    LogEvent {
        id: random_id(),
        ts: parsed.ts.unwrap_or_else(now_ms),
        source: source.into(),
        source_kind: "syslog".into(),
        host: if parsed.host.is_empty() {
            peer.to_string()
        } else {
            parsed.host
        },
        severity: severity.into(),
        app: parsed.app,
        message,
        raw: raw_trim.to_string(),
        src_ip,
        fields,
    }
}

struct Parsed {
    ts: Option<i64>,
    host: String,
    app: Option<String>,
    message: String,
}

fn split_pri(raw: &str) -> Option<(u32, &str)> {
    let rest = raw.strip_prefix('<')?;
    let end = rest.find('>')?;
    let pri = rest[..end].parse().ok()?;
    Some((pri, rest[end + 1..].trim_start()))
}

fn severity_name(severity: u32) -> &'static str {
    match severity {
        0 => "emerg",
        1 => "alert",
        2 => "crit",
        3 => "err",
        4 => "warning",
        5 => "notice",
        6 => "info",
        _ => "debug",
    }
}

fn parse_3164(body: &str) -> Parsed {
    let mut parts = body.splitn(4, char::is_whitespace);
    let month = parts.next().unwrap_or("");
    let day = parts.next().unwrap_or("");
    let time = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or(body);
    if let Some(ts) = bsd_timestamp(month, day, time) {
        let mut host_and_msg = rest.splitn(2, char::is_whitespace);
        let host = host_and_msg.next().unwrap_or("").to_string();
        let after_host = host_and_msg.next().unwrap_or("");
        let (app, message) = split_tag(after_host);
        Parsed {
            ts: Some(ts),
            host,
            app,
            message,
        }
    } else {
        Parsed {
            ts: None,
            host: String::new(),
            app: None,
            message: body.to_string(),
        }
    }
}

fn split_tag(value: &str) -> (Option<String>, String) {
    if let Some((tag, message)) = value.split_once(':') {
        let tag = tag.trim();
        if !tag.is_empty() && tag.len() < 64 && !tag.contains(' ') {
            let app = tag.split('[').next().unwrap_or(tag).to_string();
            return (Some(app), message.trim().to_string());
        }
    }
    (None, value.to_string())
}

fn bsd_timestamp(month: &str, day: &str, time: &str) -> Option<i64> {
    let month = month_number(month)?;
    let day: u32 = day.parse().ok()?;
    let mut clock = time.split(':');
    let hour: u32 = clock.next()?.parse().ok()?;
    let minute: u32 = clock.next()?.parse().ok()?;
    let second: u32 = clock.next().unwrap_or("0").parse().ok()?;
    let now = Utc::now();
    let mut year = now.year();
    let candidate = Utc
        .with_ymd_and_hms(year, month, day, hour, minute, second)
        .single()?;
    if candidate.signed_duration_since(now).num_days() > 2 {
        year -= 1;
        return Some(
            Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
                .single()?
                .timestamp_millis(),
        );
    }
    Some(candidate.timestamp_millis())
}

fn month_number(name: &str) -> Option<u32> {
    Some(match name {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

fn parse_5424(body: &str) -> Parsed {
    // "1 TIMESTAMP HOST APP PROCID MSGID STRUCTURED MESSAGE"
    let mut rest = body.strip_prefix("1 ").unwrap_or(body);
    let (timestamp, after_ts) = split_token(rest);
    rest = after_ts;
    let (host, after_host) = split_token(rest);
    rest = after_host;
    let (app, after_app) = split_token(rest);
    rest = after_app;
    let (_proc, after_proc) = split_token(rest);
    rest = after_proc;
    let (_msgid, after_msgid) = split_token(rest);
    rest = after_msgid.trim_start();
    let message = if let Some(stripped) = rest.strip_prefix('-') {
        stripped.trim().to_string()
    } else if rest.starts_with('[') {
        skip_structured(rest)
    } else {
        rest.to_string()
    };
    Parsed {
        ts: chrono::DateTime::parse_from_rfc3339(timestamp)
            .ok()
            .map(|ts| ts.timestamp_millis()),
        host: nil_to_empty(host),
        app: {
            let app = nil_to_empty(app);
            if app.is_empty() {
                None
            } else {
                Some(app)
            }
        },
        message,
    }
}

fn split_token(value: &str) -> (&str, &str) {
    let value = value.trim_start();
    match value.split_once(char::is_whitespace) {
        Some((token, rest)) => (token, rest),
        None => (value, ""),
    }
}

fn nil_to_empty(value: &str) -> String {
    if value == "-" {
        String::new()
    } else {
        value.to_string()
    }
}

fn skip_structured(value: &str) -> String {
    let mut depth = 0i32;
    let bytes = value.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return value[index + 1..].trim().to_string();
                }
            }
            _ => {}
        }
    }
    value.to_string()
}

fn extract_ip(message: &str) -> Option<String> {
    static PATTERN: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let regex = PATTERN.get_or_init(|| {
        Regex::new(r"(?i)\b(?:from|rhost=|src=|ip=)\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b").unwrap()
    });
    regex
        .captures(message)
        .and_then(|caps| caps.get(1))
        .map(|item| item.as_str().to_string())
}

pub async fn serve_udp(
    socket: UdpSocket,
    source: String,
    tx: mpsc::Sender<LogEvent>,
    cancel: CancellationToken,
) {
    let mut buffer = vec![0u8; 65535];
    loop {
        let received = tokio::select! {
            _ = cancel.cancelled() => break,
            result = socket.recv_from(&mut buffer) => result,
        };
        let Ok((size, peer)) = received else {
            break;
        };
        let text = String::from_utf8_lossy(&buffer[..size]);
        let event = parse_syslog(&text, &peer.to_string(), &source);
        if tx.send(event).await.is_err() {
            break;
        }
    }
}

pub async fn serve_tcp(
    listener: TcpListener,
    source: String,
    tx: mpsc::Sender<LogEvent>,
    cancel: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => break,
            result = listener.accept() => result,
        };
        let Ok((stream, peer)) = accepted else {
            break;
        };
        let source = source.clone();
        let tx = tx.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let _ = read_tcp(stream, peer, source, tx, cancel).await;
        });
    }
}

async fn read_tcp(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    source: String,
    tx: mpsc::Sender<LogEvent>,
    cancel: CancellationToken,
) -> std::io::Result<()> {
    let mut lines = BufReader::new(stream).lines();
    loop {
        let line = tokio::select! {
            _ = cancel.cancelled() => break,
            line = lines.next_line() => line?,
        };
        let Some(line) = line else { break };
        let line = strip_octet_count(&line);
        if line.is_empty() {
            continue;
        }
        let event = parse_syslog(&line, &peer.to_string(), &source);
        if tx.send(event).await.is_err() {
            break;
        }
    }
    Ok(())
}

fn strip_octet_count(line: &str) -> String {
    let trimmed = line.trim();
    if let Some((count, rest)) = trimmed.split_once(' ') {
        if count.chars().all(|ch| ch.is_ascii_digit()) && rest.starts_with('<') {
            return rest.to_string();
        }
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bsd_ssh_failure() {
        let raw = "<86>Oct 11 22:14:15 bastion sshd[123]: Failed password for root from 203.0.113.4 port 22 ssh2";
        let event = parse_syslog(raw, "192.0.2.10:5514", "edge");
        assert_eq!(event.app.as_deref(), Some("sshd"));
        assert_eq!(event.host, "bastion");
        assert_eq!(event.src_ip.as_deref(), Some("203.0.113.4"));
        assert!(event.message.contains("Failed password"));
        assert_eq!(event.severity, "info");
    }

    #[test]
    fn parses_rfc5424() {
        let raw = "<86>1 2026-12-16T03:14:15Z gateway sshd 99 ID47 - Failed password for admin from 198.51.100.7 port 22";
        let event = parse_syslog(raw, "127.0.0.1:5514", "edge");
        assert_eq!(event.host, "gateway");
        assert_eq!(event.src_ip.as_deref(), Some("198.51.100.7"));
        assert!(event.ts > 0);
    }
}
