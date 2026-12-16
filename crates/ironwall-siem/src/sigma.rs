// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::Path;

use ironwall_core::{LogEvent, NewAlert};
use noyalib::compat::serde_yaml::Value;
use regex::Regex;

const BUNDLED: &[(&str, &str)] = &[
    (
        "ssh_brute_force.yml",
        include_str!("../../../rules/sigma/ssh_brute_force.yml"),
    ),
    (
        "web_attack_burst.yml",
        include_str!("../../../rules/sigma/web_attack_burst.yml"),
    ),
    (
        "new_admin_user.yml",
        include_str!("../../../rules/sigma/new_admin_user.yml"),
    ),
    (
        "suspicious_powershell.yml",
        include_str!("../../../rules/sigma/suspicious_powershell.yml"),
    ),
];

const DEDUP_MS: i64 = 10 * 60 * 1000;

#[derive(Clone)]
struct FieldMatch {
    field: String,
    op: Op,
    values: Vec<String>,
    regexes: Vec<Regex>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    Contains,
    StartsWith,
    EndsWith,
    Re,
}

#[derive(Clone)]
struct Selection {
    fields: Vec<FieldMatch>,
}

#[derive(Clone)]
enum Cond {
    Sel(String),
    And(Vec<Cond>),
    Or(Vec<Cond>),
    Not(Box<Cond>),
    OneOf(String),
    AllOf(String),
}

#[derive(Clone)]
struct CountSpec {
    field: String,
    greater_than: u64,
}

struct Compiled {
    id: String,
    title: String,
    severity: String,
    selections: HashMap<String, Selection>,
    condition: Cond,
    count: Option<CountSpec>,
    timeframe_ms: i64,
}

struct Window {
    hits: VecDeque<i64>,
    last_alert: Option<i64>,
}

/// A small Sigma subset: field modifiers, and/or/not, `1 of`, and `count() by`.
pub struct SigmaEngine {
    rules: Vec<Compiled>,
    windows: HashMap<(String, String), Window>,
    simple_seen: HashMap<(String, String), i64>,
    pub warnings: Vec<String>,
}

impl SigmaEngine {
    pub fn bundled() -> Self {
        let mut engine = Self {
            rules: Vec::new(),
            windows: HashMap::new(),
            simple_seen: HashMap::new(),
            warnings: Vec::new(),
        };
        for (name, text) in BUNDLED {
            match parse_sigma(text) {
                Ok(rule) => engine.rules.push(rule),
                Err(err) => engine.warnings.push(format!("{name}: {err}")),
            }
        }
        engine
    }

    pub fn load_dir(&mut self, dir: &Path) {
        if !dir.exists() {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<_> = entries
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                matches!(
                    path.extension()
                        .and_then(|ext| ext.to_str())
                        .map(|ext| ext.to_ascii_lowercase())
                        .as_deref(),
                    Some("yml" | "yaml")
                )
            })
            .collect();
        paths.sort();
        for path in paths {
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            match parse_sigma(&text) {
                Ok(rule) => {
                    if let Some(existing) = self.rules.iter_mut().find(|item| item.id == rule.id) {
                        *existing = rule;
                    } else {
                        self.rules.push(rule);
                    }
                }
                Err(err) => self.warnings.push(format!("{}: {err}", path.display())),
            }
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn eval(&mut self, event: &LogEvent) -> Vec<NewAlert> {
        let mut alerts = Vec::new();
        for index in 0..self.rules.len() {
            let matched = eval_cond(
                &self.rules[index].condition,
                event,
                &self.rules[index].selections,
            );
            if !matched {
                continue;
            }
            let rule_id = self.rules[index].id.clone();
            let title = self.rules[index].title.clone();
            let severity = self.rules[index].severity.clone();
            let timeframe = self.rules[index].timeframe_ms;
            let count = self.rules[index].count.clone();
            let group_field = count
                .as_ref()
                .map(|spec| spec.field.as_str())
                .unwrap_or("src_ip");
            let entity = event
                .field(group_field)
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| event.host.clone());
            if let Some(spec) = count {
                let key = (rule_id.clone(), entity.clone());
                let window = self.windows.entry(key).or_insert_with(|| Window {
                    hits: VecDeque::new(),
                    last_alert: None,
                });
                window.hits.push_back(event.ts);
                let cutoff = event.ts.saturating_sub(timeframe);
                while window.hits.front().is_some_and(|ts| *ts < cutoff) {
                    window.hits.pop_front();
                }
                let hot = window.hits.len() as u64 > spec.greater_than;
                let cooled = window
                    .last_alert
                    .map(|last| event.ts.saturating_sub(last) >= timeframe)
                    .unwrap_or(true);
                if hot && cooled {
                    window.last_alert = Some(event.ts);
                    alerts.push(new_alert(
                        event,
                        &rule_id,
                        &title,
                        &severity,
                        &entity,
                        format!(
                            "{} events in {}s from {entity}",
                            window.hits.len(),
                            timeframe / 1000
                        ),
                    ));
                }
            } else {
                let key = (rule_id.clone(), entity.clone());
                if let Some(last) = self.simple_seen.get(&key).copied() {
                    if event.ts.saturating_sub(last) < DEDUP_MS {
                        continue;
                    }
                }
                self.simple_seen.insert(key, event.ts);
                alerts.push(new_alert(
                    event,
                    &rule_id,
                    &title,
                    &severity,
                    &entity,
                    event.message.chars().take(180).collect(),
                ));
            }
        }
        alerts
    }
}

fn new_alert(
    event: &LogEvent,
    rule_id: &str,
    title: &str,
    severity: &str,
    entity: &str,
    summary: String,
) -> NewAlert {
    NewAlert {
        ts: event.ts,
        rule_id: rule_id.into(),
        title: title.into(),
        severity: severity.into(),
        entity: entity.into(),
        summary,
        details: serde_json::json!({
            "message": event.message,
            "source": event.source,
            "source_kind": event.source_kind,
            "host": event.host,
            "src_ip": event.src_ip,
        }),
    }
}

fn eval_cond(cond: &Cond, event: &LogEvent, selections: &HashMap<String, Selection>) -> bool {
    match cond {
        Cond::Sel(name) => selections
            .get(name)
            .is_some_and(|selection| selection_matches(selection, event)),
        Cond::And(parts) => parts.iter().all(|part| eval_cond(part, event, selections)),
        Cond::Or(parts) => parts.iter().any(|part| eval_cond(part, event, selections)),
        Cond::Not(inner) => !eval_cond(inner, event, selections),
        Cond::OneOf(prefix) => named(selections, prefix)
            .into_iter()
            .any(|selection| selection_matches(selection, event)),
        Cond::AllOf(prefix) => {
            let matched = named(selections, prefix);
            !matched.is_empty()
                && matched
                    .iter()
                    .all(|selection| selection_matches(selection, event))
        }
    }
}

fn named<'a>(selections: &'a HashMap<String, Selection>, prefix: &str) -> Vec<&'a Selection> {
    let all = prefix.is_empty() || prefix == "them";
    selections
        .iter()
        .filter_map(|(name, selection)| {
            if all || name.starts_with(prefix) {
                Some(selection)
            } else {
                None
            }
        })
        .collect()
}

fn selection_matches(selection: &Selection, event: &LogEvent) -> bool {
    selection.fields.iter().all(|field| field.matches(event))
}

impl FieldMatch {
    fn matches(&self, event: &LogEvent) -> bool {
        let Some(value) = event.field(&self.field) else {
            return false;
        };
        let folded = value.to_lowercase();
        self.values.iter().enumerate().any(|(index, expected)| {
            let expected_folded = expected.to_lowercase();
            match self.op {
                Op::Eq => folded == expected_folded,
                Op::Contains => folded.contains(&expected_folded),
                Op::StartsWith => folded.starts_with(&expected_folded),
                Op::EndsWith => folded.ends_with(&expected_folded),
                Op::Re => self
                    .regexes
                    .get(index)
                    .is_some_and(|regex| regex.is_match(&value)),
            }
        })
    }
}

fn parse_sigma(text: &str) -> Result<Compiled, String> {
    let value: Value =
        noyalib::compat::serde_yaml::from_str(text).map_err(|err| err.to_string())?;
    let title = text_field(&value, "title").unwrap_or_else(|| "Sigma detection".into());
    let id = text_field(&value, "id").unwrap_or_else(|| title.clone());
    let severity = text_field(&value, "level").unwrap_or_else(|| "medium".into());
    let detection = value.get("detection").ok_or("missing detection")?;
    let map = detection.as_mapping().ok_or("detection must be a map")?;
    let mut selections = HashMap::new();
    let mut condition = None;
    let mut timeframe_ms = 5 * 60 * 1000;
    for (key, item) in map {
        let key = key.as_str();
        match key {
            "condition" => {
                condition = Some(
                    item.as_str()
                        .ok_or("condition must be a string")?
                        .to_string(),
                );
            }
            "timeframe" => {
                timeframe_ms = parse_timeframe(item.as_str().unwrap_or("5m"))?;
            }
            other => {
                selections.insert(other.to_string(), parse_selection(item)?);
            }
        }
    }
    let condition = condition.ok_or("missing condition")?;
    let (base, count) = split_count(&condition)?;
    Ok(Compiled {
        id,
        title,
        severity,
        selections,
        condition: parse_cond(base)?,
        count,
        timeframe_ms,
    })
}

fn text_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(|item| item.as_str())
        .map(str::to_string)
}

fn parse_selection(value: &Value) -> Result<Selection, String> {
    let map = value.as_mapping().ok_or("selection must be a map")?;
    let mut fields = Vec::new();
    for (key, item) in map {
        let key = key.as_str();
        let (field, op) = match key.split_once('|') {
            Some((field, op)) => (field.to_string(), parse_op(op)?),
            None => (key.to_string(), Op::Eq),
        };
        let values = yaml_strings(item)?;
        if values.is_empty() {
            return Err(format!("selection {key} has no values"));
        }
        let regexes = if op == Op::Re {
            values
                .iter()
                .map(|pattern| {
                    regex::RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .size_limit(1 << 20)
                        .build()
                        .map_err(|err| format!("bad regex in {key}: {err}"))
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        fields.push(FieldMatch {
            field,
            op,
            values,
            regexes,
        });
    }
    Ok(Selection { fields })
}

fn yaml_strings(value: &Value) -> Result<Vec<String>, String> {
    match value {
        Value::String(text) => Ok(vec![text.clone()]),
        Value::Number(number) => Ok(vec![number.to_string()]),
        Value::Bool(flag) => Ok(vec![flag.to_string()]),
        Value::Sequence(items) => {
            let mut values = Vec::new();
            for item in items {
                values.extend(yaml_strings(item)?);
            }
            Ok(values)
        }
        other => Err(format!("unsupported selection value: {other:?}")),
    }
}

fn parse_op(value: &str) -> Result<Op, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "eq" | "equals" => Ok(Op::Eq),
        "contains" => Ok(Op::Contains),
        "startswith" => Ok(Op::StartsWith),
        "endswith" => Ok(Op::EndsWith),
        "re" | "regex" => Ok(Op::Re),
        other => Err(format!("unsupported field modifier '{other}'")),
    }
}

fn split_count(condition: &str) -> Result<(&str, Option<CountSpec>), String> {
    let Some(index) = condition.find('|') else {
        return Ok((condition.trim(), None));
    };
    let base = condition[..index].trim();
    let rest = condition[index + 1..].trim();
    let mut parts = rest.split_whitespace();
    let count = parts.next().unwrap_or("");
    let by = parts.next().unwrap_or("");
    let field = parts.next().unwrap_or("");
    let op = parts.next().unwrap_or("");
    let threshold = parts.next().unwrap_or("");
    if !count.eq_ignore_ascii_case("count()") || !by.eq_ignore_ascii_case("by") || op != ">" {
        return Err(format!("unsupported aggregation '{rest}'"));
    }
    let greater_than: u64 = threshold
        .parse()
        .map_err(|_| format!("bad count threshold '{threshold}'"))?;
    Ok((
        base,
        Some(CountSpec {
            field: field.to_string(),
            greater_than,
        }),
    ))
}

fn parse_timeframe(value: &str) -> Result<i64, String> {
    let value = value.trim();
    if value.len() < 2 {
        return Err(format!("bad timeframe '{value}'"));
    }
    let (number, unit) = value.split_at(value.len() - 1);
    let number: i64 = number
        .parse()
        .map_err(|_| format!("bad timeframe '{value}'"))?;
    let ms = match unit {
        "s" => number * 1000,
        "m" => number * 60 * 1000,
        "h" => number * 60 * 60 * 1000,
        "d" => number * 24 * 60 * 60 * 1000,
        _ => return Err(format!("bad timeframe '{value}'")),
    };
    Ok(ms.max(1))
}

fn parse_cond(expr: &str) -> Result<Cond, String> {
    let expr = unwrap_parens(expr.trim());
    let ors = split_top(expr, " or ");
    if ors.len() > 1 {
        return Ok(Cond::Or(
            ors.into_iter()
                .map(parse_and)
                .collect::<Result<Vec<_>, _>>()?,
        ));
    }
    parse_and(expr)
}

fn parse_and(expr: &str) -> Result<Cond, String> {
    let expr = unwrap_parens(expr.trim());
    let ands = split_top(expr, " and ");
    if ands.len() > 1 {
        return Ok(Cond::And(
            ands.into_iter()
                .map(parse_not)
                .collect::<Result<Vec<_>, _>>()?,
        ));
    }
    parse_not(expr)
}

fn parse_not(expr: &str) -> Result<Cond, String> {
    let expr = unwrap_parens(expr.trim());
    if let Some(rest) = expr.strip_prefix("not ") {
        return Ok(Cond::Not(Box::new(parse_cond(rest)?)));
    }
    if let Some((kind, name)) = expr.split_once(" of ") {
        let kind = kind.trim();
        let name = name.trim().trim_end_matches('*');
        let prefix = if name == "them" { "" } else { name };
        return match kind {
            "1" => Ok(Cond::OneOf(prefix.to_string())),
            "all" => Ok(Cond::AllOf(prefix.to_string())),
            _ => Err(format!("unsupported quantifier '{expr}'")),
        };
    }
    if expr.is_empty() {
        return Err("empty condition".into());
    }
    Ok(Cond::Sel(expr.to_string()))
}

fn unwrap_parens(expr: &str) -> &str {
    let expr = expr.trim();
    if expr.starts_with('(') && expr.ends_with(')') && balanced(&expr[1..expr.len() - 1]) {
        unwrap_parens(&expr[1..expr.len() - 1])
    } else {
        expr
    }
}

fn balanced(expr: &str) -> bool {
    let mut depth = 0i32;
    for byte in expr.bytes() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn split_top<'a>(expr: &'a str, separator: &str) -> Vec<&'a str> {
    let sep = separator.as_bytes();
    let bytes = expr.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0i32;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && bytes[index..].starts_with(sep) => {
                parts.push(expr[start..index].trim());
                index += sep.len();
                start = index;
                continue;
            }
            _ => {}
        }
        index += 1;
    }
    parts.push(expr[start..].trim());
    parts.into_iter().filter(|part| !part.is_empty()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironwall_core::util::random_id;
    use serde_json::Map;

    fn ssh(ip: &str, ts: i64) -> LogEvent {
        LogEvent {
            id: random_id(),
            ts,
            source: "syslog".into(),
            source_kind: "syslog".into(),
            host: "bastion".into(),
            severity: "info".into(),
            app: Some("sshd".into()),
            message: format!("Failed password for root from {ip} port 22 ssh2"),
            raw: String::new(),
            src_ip: Some(ip.into()),
            fields: Map::new(),
        }
    }

    #[test]
    fn ssh_brute_force_needs_a_burst() {
        let mut engine = SigmaEngine::bundled();
        assert!(engine.warnings.is_empty(), "{:?}", engine.warnings);
        let start = 1_700_000_000_000;
        for offset in 0..5 {
            assert!(engine.eval(&ssh("203.0.113.9", start + offset)).is_empty());
        }
        let alerts = engine.eval(&ssh("203.0.113.9", start + 6));
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, "iw-sigma-ssh-brute");
        assert!(engine.eval(&ssh("203.0.113.9", start + 7)).is_empty());
    }

    #[test]
    fn powershell_rule_matches_once() {
        let mut engine = SigmaEngine::bundled();
        let mut event = ssh("203.0.113.9", 10);
        event.message = "powershell -enc SQBFAFgA".into();
        event.src_ip = None;
        let alerts = engine.eval(&event);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, "iw-sigma-powershell");
        event.ts = 11;
        assert!(engine.eval(&event).is_empty());
    }
}
