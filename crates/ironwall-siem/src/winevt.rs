// SPDX-License-Identifier: MIT OR Apache-2.0

use ironwall_core::LogEvent;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[cfg(windows)]
use ironwall_core::util::{now_ms, random_id, sha256_hex};
#[cfg(windows)]
use serde_json::{json, Map};
#[cfg(windows)]
use std::collections::VecDeque;
#[cfg(windows)]
use tokio::process::Command;

pub fn available() -> bool {
    #[cfg(windows)]
    {
        std::process::Command::new("wevtutil")
            .arg("/?")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub async fn follow(channels: Vec<String>, tx: mpsc::Sender<LogEvent>, cancel: CancellationToken) {
    #[cfg(windows)]
    {
        let mut seen = VecDeque::new();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => {
                    for channel in &channels {
                        if let Ok(events) = poll_channel(channel, &mut seen).await {
                            for event in events {
                                if tx.send(event).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (channels, tx, cancel);
    }
}

#[cfg(windows)]
async fn poll_channel(
    channel: &str,
    seen: &mut VecDeque<String>,
) -> std::io::Result<Vec<LogEvent>> {
    let output = Command::new("wevtutil")
        .args(["qe", channel, "/c:30", "/rd:true", "/f:text"])
        .output()
        .await?;
    if !output.status.success() {
        return Ok(Vec::new());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut events = Vec::new();
    for block in text.split("\r\n\r\n").chain(text.split("\n\n")) {
        let block = block.trim();
        let looks_like_event =
            block.contains("Event[") || block.to_ascii_lowercase().contains("event id");
        if block.is_empty() || !looks_like_event {
            continue;
        }
        let digest = sha256_hex(block);
        if seen.iter().any(|item| item == &digest) {
            continue;
        }
        seen.push_back(digest);
        while seen.len() > 400 {
            seen.pop_front();
        }
        events.push(event_from_block(channel, block));
    }
    Ok(events)
}

#[cfg(windows)]
fn event_from_block(channel: &str, block: &str) -> LogEvent {
    let lower = block.to_ascii_lowercase();
    let severity = if lower.contains("level: error") || lower.contains("level: critical") {
        "err"
    } else if lower.contains("level: warning") {
        "warning"
    } else {
        "info"
    };
    let mut fields = Map::new();
    fields.insert("channel".into(), json!(channel));
    LogEvent {
        id: random_id(),
        ts: now_ms(),
        source: format!("winevt:{channel}"),
        source_kind: "windows_event_log".into(),
        host: "localhost".into(),
        severity: severity.into(),
        app: Some(channel.into()),
        message: block.chars().take(2000).collect(),
        raw: block.chars().take(4000).collect(),
        src_ip: None,
        fields,
    }
}
