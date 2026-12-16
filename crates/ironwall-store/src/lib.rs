// SPDX-License-Identifier: MIT OR Apache-2.0

//! Embedded SQLite storage. Full-text search uses FTS5, which ships with the bundled SQLite build.

#![forbid(unsafe_code)]

mod stats;

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

use ironwall_core::util::{lock_mutex, now_ms, random_id};
use ironwall_core::{Alert, LogEvent, NewAlert, WafEvent};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

pub use stats::{AttackerCount, DashboardStats, RuleCount, SeriesPoint};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Message(String),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub user_id: String,
    pub username: String,
    pub role: String,
    pub csrf_token: String,
    pub expires_at: i64,
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| Error::Message(err.to_string()))?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            ",
        )?;
        migrate(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn user_count(&self) -> Result<i64> {
        let conn = lock_mutex(&self.conn);
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
        Ok(count)
    }

    pub fn create_user(&self, username: &str, password_hash: &str, role: &str) -> Result<String> {
        let id = random_id();
        let conn = lock_mutex(&self.conn);
        conn.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, username, password_hash, role, now_ms()],
        )?;
        Ok(id)
    }

    pub fn delete_user(&self, id: &str) -> Result<()> {
        let conn = lock_mutex(&self.conn);
        conn.execute("DELETE FROM users WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn user_by_name(&self, username: &str) -> Result<Option<User>> {
        let conn = lock_mutex(&self.conn);
        let user = conn
            .query_row(
                "SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?1 COLLATE NOCASE",
                [username],
                map_user,
            )
            .optional()?;
        Ok(user)
    }

    pub fn list_users(&self) -> Result<Vec<User>> {
        let conn = lock_mutex(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT id, username, password_hash, role, created_at FROM users ORDER BY username",
        )?;
        let rows = stmt.query_map([], map_user)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    pub fn update_password(&self, id: &str, password_hash: &str) -> Result<()> {
        let conn = lock_mutex(&self.conn);
        conn.execute(
            "UPDATE users SET password_hash = ?1 WHERE id = ?2",
            params![password_hash, id],
        )?;
        Ok(())
    }

    pub fn admin_count(&self) -> Result<i64> {
        let conn = lock_mutex(&self.conn);
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM users WHERE role = 'admin'",
            [],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    pub fn create_session(
        &self,
        user_id: &str,
        token_hash: &str,
        csrf_token: &str,
        expires_at: i64,
    ) -> Result<()> {
        let conn = lock_mutex(&self.conn);
        conn.execute("DELETE FROM sessions WHERE expires_at < ?1", [now_ms()])?;
        conn.execute(
            "INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![token_hash, user_id, csrf_token, now_ms(), expires_at],
        )?;
        Ok(())
    }

    pub fn session(&self, token_hash: &str) -> Result<Option<Session>> {
        let conn = lock_mutex(&self.conn);
        let now = now_ms();
        let session = conn
            .query_row(
                "SELECT s.user_id, u.username, u.role, s.csrf_token, s.expires_at
                 FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.id = ?1 AND s.expires_at > ?2",
                params![token_hash, now],
                |row| {
                    Ok(Session {
                        user_id: row.get(0)?,
                        username: row.get(1)?,
                        role: row.get(2)?,
                        csrf_token: row.get(3)?,
                        expires_at: row.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(session)
    }

    pub fn touch_session(&self, token_hash: &str, expires_at: i64) -> Result<()> {
        let conn = lock_mutex(&self.conn);
        conn.execute(
            "UPDATE sessions SET expires_at = ?1 WHERE id = ?2",
            params![expires_at, token_hash],
        )?;
        Ok(())
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        let conn = lock_mutex(&self.conn);
        conn.execute("DELETE FROM sessions WHERE id = ?1", [token_hash])?;
        Ok(())
    }

    pub fn insert_http(&self, event: &WafEvent) -> Result<()> {
        let conn = lock_mutex(&self.conn);
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO http_events (
                id, ts, client_ip, method, host, path, query, user_agent, action, status,
                rule_id, rule_name, category, matched, site
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                event.id,
                event.ts,
                event.client_ip,
                event.method,
                event.host,
                event.path,
                event.query,
                event.user_agent,
                event.action,
                event.status,
                event.rule_id,
                event.rule_name,
                event.category,
                event.matched,
                event.site
            ],
        )?;
        tx.execute(
            "INSERT INTO http_fts (event_id, path, query, client_ip, user_agent, rule_name, matched)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                event.id,
                event.path,
                event.query,
                event.client_ip,
                event.user_agent,
                event.rule_name.as_deref().unwrap_or(""),
                event.matched.as_deref().unwrap_or("")
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_http(
        &self,
        action: &str,
        query: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<WafEvent>> {
        let conn = lock_mutex(&self.conn);
        let fts = fts_query(query);
        if fts.is_empty() {
            let mut stmt = conn.prepare(
                "SELECT id, ts, client_ip, method, host, path, query, user_agent, action, status,
                        rule_id, rule_name, category, matched, site
                 FROM http_events
                 WHERE (?1 = '' OR action = ?1)
                 ORDER BY ts DESC
                 LIMIT ?2 OFFSET ?3",
            )?;
            let rows = stmt.query_map(params![action, limit, offset], map_http)?;
            return rows
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(Error::from);
        }
        let mut stmt = conn.prepare(
            "SELECT e.id, e.ts, e.client_ip, e.method, e.host, e.path, e.query, e.user_agent,
                    e.action, e.status, e.rule_id, e.rule_name, e.category, e.matched, e.site
             FROM http_events e
             WHERE e.id IN (SELECT event_id FROM http_fts WHERE http_fts MATCH ?1)
               AND (?2 = '' OR e.action = ?2)
             ORDER BY e.ts DESC
             LIMIT ?3 OFFSET ?4",
        )?;
        let rows = stmt.query_map(params![fts, action, limit, offset], map_http)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    pub fn dashboard(&self, since: i64, bucket_ms: i64) -> Result<DashboardStats> {
        stats::dashboard(lock_mutex(&self.conn), since, bucket_ms)
    }

    pub fn insert_log(&self, event: &LogEvent) -> Result<()> {
        let conn = lock_mutex(&self.conn);
        let fields = serde_json::to_string(&event.fields)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO log_events (
                id, ts, source, source_kind, host, severity, app, message, raw, src_ip, fields
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                event.id,
                event.ts,
                event.source,
                event.source_kind,
                event.host,
                event.severity,
                event.app,
                event.message,
                event.raw,
                event.src_ip,
                fields
            ],
        )?;
        tx.execute(
            "INSERT INTO log_fts (event_id, message, host, source, raw) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![event.id, event.message, event.host, event.source, event.raw],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn search_logs(
        &self,
        query: &str,
        source_kind: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<LogEvent>> {
        let conn = lock_mutex(&self.conn);
        let fts = fts_query(query);
        if fts.is_empty() {
            let mut stmt = conn.prepare(
                "SELECT id, ts, source, source_kind, host, severity, app, message, raw, src_ip, fields
                 FROM log_events
                 WHERE (?1 = '' OR source_kind = ?1)
                 ORDER BY ts DESC
                 LIMIT ?2 OFFSET ?3",
            )?;
            let rows = stmt.query_map(params![source_kind, limit, offset], map_log)?;
            return collect_logs(rows);
        }
        let mut stmt = conn.prepare(
            "SELECT e.id, e.ts, e.source, e.source_kind, e.host, e.severity, e.app, e.message,
                    e.raw, e.src_ip, e.fields
             FROM log_events e
             WHERE e.id IN (SELECT event_id FROM log_fts WHERE log_fts MATCH ?1)
               AND (?2 = '' OR e.source_kind = ?2)
             ORDER BY e.ts DESC
             LIMIT ?3 OFFSET ?4",
        )?;
        let rows = stmt.query_map(params![fts, source_kind, limit, offset], map_log)?;
        collect_logs(rows)
    }

    /// Inserts an alert unless the same rule and entity already fired inside `dedup_ms`.
    pub fn insert_alert(&self, alert: &NewAlert, dedup_ms: i64) -> Result<Option<Alert>> {
        let conn = lock_mutex(&self.conn);
        let cutoff = alert.ts.saturating_sub(dedup_ms);
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM alerts WHERE rule_id = ?1 AND entity = ?2 AND ts >= ?3 LIMIT 1",
                params![alert.rule_id, alert.entity, cutoff],
                |row| row.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Ok(None);
        }
        let id = random_id();
        let details = serde_json::to_string(&alert.details)?;
        conn.execute(
            "INSERT INTO alerts (id, ts, rule_id, title, severity, status, entity, summary, details)
             VALUES (?1, ?2, ?3, ?4, ?5, 'open', ?6, ?7, ?8)",
            params![
                id,
                alert.ts,
                alert.rule_id,
                alert.title,
                alert.severity,
                alert.entity,
                alert.summary,
                details
            ],
        )?;
        Ok(Some(Alert {
            id,
            ts: alert.ts,
            rule_id: alert.rule_id.clone(),
            title: alert.title.clone(),
            severity: alert.severity.clone(),
            status: "open".into(),
            entity: alert.entity.clone(),
            summary: alert.summary.clone(),
            details: alert.details.clone(),
        }))
    }

    pub fn list_alerts(&self, status: &str, limit: i64) -> Result<Vec<Alert>> {
        let conn = lock_mutex(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT id, ts, rule_id, title, severity, status, entity, summary, details
             FROM alerts
             WHERE (?1 = '' OR status = ?1)
             ORDER BY ts DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![status, limit], map_alert)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    pub fn set_alert_status(&self, id: &str, status: &str) -> Result<bool> {
        let conn = lock_mutex(&self.conn);
        let changed = conn.execute(
            "UPDATE alerts SET status = ?1 WHERE id = ?2",
            params![status, id],
        )?;
        Ok(changed > 0)
    }

    pub fn disabled_rules(&self) -> Result<HashSet<String>> {
        let conn = lock_mutex(&self.conn);
        let mut stmt = conn.prepare("SELECT rule_id FROM rule_overrides WHERE enabled = 0")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<std::result::Result<HashSet<_>, _>>()
            .map_err(Error::from)
    }

    pub fn set_rule_enabled(&self, rule_id: &str, enabled: bool) -> Result<()> {
        let conn = lock_mutex(&self.conn);
        conn.execute(
            "INSERT INTO rule_overrides (rule_id, enabled) VALUES (?1, ?2)
             ON CONFLICT(rule_id) DO UPDATE SET enabled = excluded.enabled",
            params![rule_id, if enabled { 1 } else { 0 }],
        )?;
        Ok(())
    }

    pub fn prune(&self, older_than: i64) -> Result<()> {
        let conn = lock_mutex(&self.conn);
        prune_ids(&conn, "http_events", "http_fts", older_than)?;
        prune_ids(&conn, "log_events", "log_fts", older_than)?;
        conn.execute("DELETE FROM alerts WHERE ts < ?1", [older_than])?;
        conn.execute("DELETE FROM sessions WHERE expires_at < ?1", [now_ms()])?;
        Ok(())
    }
}

fn prune_ids(conn: &Connection, table: &str, fts: &str, older_than: i64) -> Result<()> {
    let sql = format!("SELECT id FROM {table} WHERE ts < ?1");
    let mut stmt = conn.prepare(&sql)?;
    let ids: Vec<String> = stmt
        .query_map([older_than], |row| row.get(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let delete_fts = format!("DELETE FROM {fts} WHERE event_id = ?1");
    for id in &ids {
        conn.execute(&delete_fts, [id])?;
    }
    let delete_rows = format!("DELETE FROM {table} WHERE ts < ?1");
    conn.execute(&delete_rows, [older_than])?;
    Ok(())
}

fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csrf_token TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS http_events (
            id TEXT PRIMARY KEY,
            ts INTEGER NOT NULL,
            client_ip TEXT NOT NULL,
            method TEXT NOT NULL,
            host TEXT NOT NULL,
            path TEXT NOT NULL,
            query TEXT NOT NULL,
            user_agent TEXT NOT NULL,
            action TEXT NOT NULL,
            status INTEGER NOT NULL,
            rule_id TEXT,
            rule_name TEXT,
            category TEXT,
            matched TEXT,
            site TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_http_ts ON http_events(ts);
        CREATE INDEX IF NOT EXISTS idx_http_action_ts ON http_events(action, ts);
        CREATE INDEX IF NOT EXISTS idx_http_ip_ts ON http_events(client_ip, ts);
        CREATE VIRTUAL TABLE IF NOT EXISTS http_fts USING fts5(
            event_id UNINDEXED,
            path,
            query,
            client_ip,
            user_agent,
            rule_name,
            matched
        );
        CREATE TABLE IF NOT EXISTS log_events (
            id TEXT PRIMARY KEY,
            ts INTEGER NOT NULL,
            source TEXT NOT NULL,
            source_kind TEXT NOT NULL,
            host TEXT NOT NULL,
            severity TEXT NOT NULL,
            app TEXT,
            message TEXT NOT NULL,
            raw TEXT NOT NULL,
            src_ip TEXT,
            fields TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_log_ts ON log_events(ts);
        CREATE INDEX IF NOT EXISTS idx_log_kind_ts ON log_events(source_kind, ts);
        CREATE VIRTUAL TABLE IF NOT EXISTS log_fts USING fts5(
            event_id UNINDEXED,
            message,
            host,
            source,
            raw
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id TEXT PRIMARY KEY,
            ts INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            entity TEXT NOT NULL,
            summary TEXT NOT NULL,
            details TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_entity ON alerts(rule_id, entity, ts);
        CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
        CREATE TABLE IF NOT EXISTS rule_overrides (
            rule_id TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL
        );
        ",
    )?;
    Ok(())
}

fn map_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        role: row.get(3)?,
        created_at: row.get(4)?,
    })
}

fn map_http(row: &rusqlite::Row<'_>) -> rusqlite::Result<WafEvent> {
    Ok(WafEvent {
        id: row.get(0)?,
        ts: row.get(1)?,
        client_ip: row.get(2)?,
        method: row.get(3)?,
        host: row.get(4)?,
        path: row.get(5)?,
        query: row.get(6)?,
        user_agent: row.get(7)?,
        action: row.get(8)?,
        status: row.get(9)?,
        rule_id: row.get(10)?,
        rule_name: row.get(11)?,
        category: row.get(12)?,
        matched: row.get(13)?,
        site: row.get(14)?,
    })
}

fn map_log(row: &rusqlite::Row<'_>) -> rusqlite::Result<(LogEvent, String)> {
    Ok((
        LogEvent {
            id: row.get(0)?,
            ts: row.get(1)?,
            source: row.get(2)?,
            source_kind: row.get(3)?,
            host: row.get(4)?,
            severity: row.get(5)?,
            app: row.get(6)?,
            message: row.get(7)?,
            raw: row.get(8)?,
            src_ip: row.get(9)?,
            fields: serde_json::Map::new(),
        },
        row.get(10)?,
    ))
}

fn collect_logs(
    rows: rusqlite::MappedRows<
        '_,
        impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<(LogEvent, String)>,
    >,
) -> Result<Vec<LogEvent>> {
    let mut events = Vec::new();
    for row in rows {
        let (mut event, fields) = row?;
        event.fields =
            serde_json::from_str::<serde_json::Map<String, Value>>(&fields).unwrap_or_default();
        events.push(event);
    }
    Ok(events)
}

pub(crate) fn map_alert(row: &rusqlite::Row<'_>) -> rusqlite::Result<Alert> {
    let details: String = row.get(8)?;
    let parsed = serde_json::from_str(&details).unwrap_or(Value::Null);
    Ok(Alert {
        id: row.get(0)?,
        ts: row.get(1)?,
        rule_id: row.get(2)?,
        title: row.get(3)?,
        severity: row.get(4)?,
        status: row.get(5)?,
        entity: row.get(6)?,
        summary: row.get(7)?,
        details: parsed,
    })
}

/// Turn free text into a conservative FTS5 prefix query. Operators typed by the user are dropped.
pub fn fts_query(query: &str) -> String {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(|token| {
            token
                .chars()
                .filter(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '.' | ':' | '-'))
                .collect::<String>()
        })
        .filter(|token| !token.is_empty())
        .map(|token| format!("\"{token}\"*"))
        .collect();
    tokens.join(" AND ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fts_escapes_operators() {
        assert_eq!(fts_query("union select"), "\"union\"* AND \"select\"*");
        assert_eq!(fts_query("***"), "");
    }

    #[test]
    fn events_are_searchable() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let store = Store::open(file.path()).unwrap();
        store
            .insert_http(&WafEvent {
                id: "e1".into(),
                ts: 10,
                client_ip: "203.0.113.8".into(),
                method: "GET".into(),
                host: "app".into(),
                path: "/search".into(),
                query: "id=1 UNION SELECT".into(),
                user_agent: "Mozilla".into(),
                action: "blocked".into(),
                status: 403,
                rule_id: Some("iw-sqli-union".into()),
                rule_name: Some("SQL UNION SELECT".into()),
                category: Some("sqli".into()),
                matched: Some("union select".into()),
                site: "app".into(),
            })
            .unwrap();
        let found = store.list_http("", "union", 10, 0).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].action, "blocked");

        let mut fields = serde_json::Map::new();
        fields.insert("action".into(), json!("blocked"));
        store
            .insert_log(&LogEvent {
                id: "l1".into(),
                ts: 11,
                source: "syslog".into(),
                source_kind: "syslog".into(),
                host: "bastion".into(),
                severity: "info".into(),
                app: Some("sshd".into()),
                message: "Failed password for root from 203.0.113.8".into(),
                raw: "raw".into(),
                src_ip: Some("203.0.113.8".into()),
                fields,
            })
            .unwrap();
        let logs = store
            .search_logs("Failed password", "syslog", 10, 0)
            .unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].src_ip.as_deref(), Some("203.0.113.8"));

        let alert = NewAlert {
            ts: 12,
            rule_id: "ssh".into(),
            title: "SSH brute force".into(),
            severity: "high".into(),
            entity: "203.0.113.8".into(),
            summary: "many failures".into(),
            details: json!({"n": 6}),
        };
        assert!(store.insert_alert(&alert, 60_000).unwrap().is_some());
        assert!(store.insert_alert(&alert, 60_000).unwrap().is_none());
    }
}
