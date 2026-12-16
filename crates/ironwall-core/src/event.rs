// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A decision recorded for one HTTP transaction that passed through the proxy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WafEvent {
    pub id: String,
    pub ts: i64,
    pub client_ip: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub query: String,
    pub user_agent: String,
    pub action: String,
    pub status: u16,
    pub rule_id: Option<String>,
    pub rule_name: Option<String>,
    pub category: Option<String>,
    pub matched: Option<String>,
    pub site: String,
}

/// A normalized log line from syslog, a file, the journal, Windows Event Log, or the WAF.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogEvent {
    pub id: String,
    pub ts: i64,
    pub source: String,
    pub source_kind: String,
    pub host: String,
    pub severity: String,
    pub app: Option<String>,
    pub message: String,
    pub raw: String,
    pub src_ip: Option<String>,
    pub fields: serde_json::Map<String, Value>,
}

impl LogEvent {
    pub fn field(&self, name: &str) -> Option<String> {
        match name {
            "message" => Some(self.message.clone()),
            "source" => Some(self.source.clone()),
            "source_kind" => Some(self.source_kind.clone()),
            "host" => Some(self.host.clone()),
            "severity" => Some(self.severity.clone()),
            "app" => self.app.clone(),
            "src_ip" => self.src_ip.clone(),
            "raw" => Some(self.raw.clone()),
            other => self.fields.get(other).map(|value| match value {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            }),
        }
    }
}

/// An alert before it is persisted. The store assigns the id.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewAlert {
    pub ts: i64,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub entity: String,
    pub summary: String,
    pub details: Value,
}

/// A stored detection alert.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Alert {
    pub id: String,
    pub ts: i64,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub entity: String,
    pub summary: String,
    pub details: Value,
}
