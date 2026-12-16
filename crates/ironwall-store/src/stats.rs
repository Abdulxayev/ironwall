// SPDX-License-Identifier: MIT OR Apache-2.0

use ironwall_core::util::now_ms;
use ironwall_core::Alert;
use rusqlite::{params, Connection};
use serde::Serialize;

use crate::{map_alert, Result};

#[derive(Debug, Clone, Serialize)]
pub struct SeriesPoint {
    pub t: i64,
    pub requests: i64,
    pub blocked: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountPoint {
    pub t: i64,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttackerCount {
    pub ip: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleCount {
    pub id: String,
    pub name: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardStats {
    pub requests: i64,
    pub blocked: i64,
    pub detected: i64,
    pub allowed: i64,
    pub alerts: i64,
    pub unique_ips: i64,
    pub series: Vec<SeriesPoint>,
    pub attackers: Vec<AttackerCount>,
    pub alert_series: Vec<CountPoint>,
    pub top_rules: Vec<RuleCount>,
    pub recent_alerts: Vec<Alert>,
}

pub(crate) fn dashboard(
    conn: std::sync::MutexGuard<'_, Connection>,
    since: i64,
    bucket_ms: i64,
) -> Result<DashboardStats> {
    let bucket_ms = bucket_ms.max(1);
    let requests = count(
        &conn,
        "SELECT COUNT(*) FROM http_events WHERE ts >= ?1",
        since,
    )?;
    let blocked = count(
        &conn,
        "SELECT COUNT(*) FROM http_events WHERE ts >= ?1 AND action IN ('blocked', 'denied', 'rate_limited')",
        since,
    )?;
    let detected = count(
        &conn,
        "SELECT COUNT(*) FROM http_events WHERE ts >= ?1 AND action = 'detected'",
        since,
    )?;
    let allowed = count(
        &conn,
        "SELECT COUNT(*) FROM http_events WHERE ts >= ?1 AND action = 'allowed'",
        since,
    )?;
    let alerts = count(&conn, "SELECT COUNT(*) FROM alerts WHERE ts >= ?1", since)?;
    let unique_ips = count(
        &conn,
        "SELECT COUNT(DISTINCT client_ip) FROM http_events WHERE ts >= ?1",
        since,
    )?;

    let mut stmt = conn.prepare(
        "SELECT (ts / ?1) * ?1 AS bucket, COUNT(*) AS requests,
                SUM(CASE WHEN action IN ('blocked', 'denied', 'rate_limited') THEN 1 ELSE 0 END) AS blocked
         FROM http_events WHERE ts >= ?2
         GROUP BY bucket ORDER BY bucket",
    )?;
    let sparse: Vec<SeriesPoint> = stmt
        .query_map(params![bucket_ms, since], |row| {
            Ok(SeriesPoint {
                t: row.get(0)?,
                requests: row.get(1)?,
                blocked: row.get(2)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let series = fill_series(since, now_ms(), bucket_ms, sparse);

    let mut stmt = conn.prepare(
        "SELECT client_ip, COUNT(*) AS n FROM http_events
         WHERE ts >= ?1 AND action IN ('blocked', 'denied', 'rate_limited', 'detected')
         GROUP BY client_ip ORDER BY n DESC LIMIT 8",
    )?;
    let attackers = stmt
        .query_map([since], |row| {
            Ok(AttackerCount {
                ip: row.get(0)?,
                count: row.get(1)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let mut stmt = conn.prepare(
        "SELECT (ts / ?1) * ?1 AS bucket, COUNT(*) FROM alerts
         WHERE ts >= ?2 GROUP BY bucket ORDER BY bucket",
    )?;
    let alert_sparse: Vec<CountPoint> = stmt
        .query_map(params![bucket_ms, since], |row| {
            Ok(CountPoint {
                t: row.get(0)?,
                count: row.get(1)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let alert_series = fill_counts(since, now_ms(), bucket_ms, alert_sparse);

    let mut stmt = conn.prepare(
        "SELECT COALESCE(rule_id, ''), COALESCE(rule_name, ''), COUNT(*)
         FROM http_events
         WHERE ts >= ?1 AND rule_id IS NOT NULL AND action IN ('blocked', 'detected')
         GROUP BY rule_id, rule_name ORDER BY COUNT(*) DESC LIMIT 8",
    )?;
    let top_rules = stmt
        .query_map([since], |row| {
            Ok(RuleCount {
                id: row.get(0)?,
                name: row.get(1)?,
                count: row.get(2)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let mut stmt = conn.prepare(
        "SELECT id, ts, rule_id, title, severity, status, entity, summary, details
         FROM alerts ORDER BY ts DESC LIMIT 6",
    )?;
    let recent_alerts = stmt
        .query_map([], map_alert)?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    Ok(DashboardStats {
        requests,
        blocked,
        detected,
        allowed,
        alerts,
        unique_ips,
        series,
        attackers,
        alert_series,
        top_rules,
        recent_alerts,
    })
}

fn count(conn: &Connection, sql: &str, since: i64) -> Result<i64> {
    Ok(conn.query_row(sql, [since], |row| row.get(0))?)
}

fn fill_series(since: i64, now: i64, step: i64, sparse: Vec<SeriesPoint>) -> Vec<SeriesPoint> {
    let mut out = Vec::new();
    let mut cursor = (since / step) * step;
    let end = (now / step) * step;
    let mut index = 0;
    while cursor <= end && out.len() < 400 {
        if index < sparse.len() && sparse[index].t == cursor {
            out.push(sparse[index].clone());
            index += 1;
        } else {
            out.push(SeriesPoint {
                t: cursor,
                requests: 0,
                blocked: 0,
            });
        }
        cursor = cursor.saturating_add(step);
    }
    out
}

fn fill_counts(since: i64, now: i64, step: i64, sparse: Vec<CountPoint>) -> Vec<CountPoint> {
    let mut out = Vec::new();
    let mut cursor = (since / step) * step;
    let end = (now / step) * step;
    let mut index = 0;
    while cursor <= end && out.len() < 400 {
        if index < sparse.len() && sparse[index].t == cursor {
            out.push(sparse[index].clone());
            index += 1;
        } else {
            out.push(CountPoint {
                t: cursor,
                count: 0,
            });
        }
        cursor = cursor.saturating_add(step);
    }
    out
}
