// SPDX-License-Identifier: MIT OR Apache-2.0

use ironwall_core::util::{now_ms, random_id};
use ironwall_core::LogEvent;
use serde_json::{json, Map};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[cfg(target_os = "linux")]
use tokio::io::{AsyncBufReadExt, BufReader};
#[cfg(target_os = "linux")]
use tokio::process::Command;

pub fn available() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("journalctl")
            .arg("--version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub async fn follow(tx: mpsc::Sender<LogEvent>, cancel: CancellationToken) {
    #[cfg(target_os = "linux")]
    {
        let mut child = match Command::new("journalctl")
            .args(["-f", "-o", "json", "-n", "0", "--no-pager"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                tracing::warn!(error = %err, "failed to start journalctl");
                return;
            }
        };
        let Some(stdout) = child.stdout.take() else {
            return;
        };
        let mut lines = BufReader::new(stdout).lines();
        loop {
            let line = tokio::select! {
                _ = cancel.cancelled() => break,
                line = lines.next_line() => line,
            };
            let Ok(Some(line)) = line else { break };
            if let Some(event) = parse_journal(&line) {
                if tx.send(event).await.is_err() {
                    break;
                }
            }
        }
        let _ = child.kill().await;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (tx, cancel);
    }
}

// The live reader is Linux-only. The parser stays compiled everywhere so its test runs on
// every CI platform; without this, non-Linux library builds treat it as unused.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_journal(line: &str) -> Option<LogEvent> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let message = value.get("MESSAGE")?.as_str()?.to_string();
    if message.is_empty() {
        return None;
    }
    let host = value
        .get("_HOSTNAME")
        .and_then(|item| item.as_str())
        .unwrap_or("localhost")
        .to_string();
    let app = value
        .get("SYSLOG_IDENTIFIER")
        .and_then(|item| item.as_str())
        .map(str::to_string);
    let ts = value
        .get("__REALTIME_TIMESTAMP")
        .and_then(|item| item.as_str())
        .and_then(|text| text.parse::<i64>().ok())
        .map(|micros| micros / 1000)
        .unwrap_or_else(now_ms);
    let priority = value
        .get("PRIORITY")
        .and_then(|item| item.as_str())
        .and_then(|text| text.parse::<u32>().ok())
        .unwrap_or(6);
    let mut fields = Map::new();
    if let Some(pid) = value.get("_PID").and_then(|item| item.as_str()) {
        fields.insert("pid".into(), json!(pid));
    }
    Some(LogEvent {
        id: random_id(),
        ts,
        source: "journald".into(),
        source_kind: "journald".into(),
        host,
        severity: priority_name(priority).into(),
        app,
        message,
        raw: line.chars().take(4000).collect(),
        src_ip: None,
        fields,
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn priority_name(priority: u32) -> &'static str {
    match priority {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_journal_json() {
        let line = r#"{"MESSAGE":"Failed password for root","_HOSTNAME":"box","SYSLOG_IDENTIFIER":"sshd","__REALTIME_TIMESTAMP":"1700000000000000","PRIORITY":"6"}"#;
        let event = parse_journal(line).unwrap();
        assert_eq!(event.message, "Failed password for root");
        assert_eq!(event.host, "box");
        assert_eq!(event.app.as_deref(), Some("sshd"));
        assert_eq!(event.ts, 1_700_000_000_000);
    }
}
