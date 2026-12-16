// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use noyalib::compat::serde_yaml;
use regex::Regex;
use serde::Deserialize;

use crate::normalize::{has_traversal, normalize_text};

const BUNDLED: &[(&str, &str)] = &[
    ("sqli.yaml", include_str!("../../../rules/waf/sqli.yaml")),
    ("xss.yaml", include_str!("../../../rules/waf/xss.yaml")),
    (
        "command.yaml",
        include_str!("../../../rules/waf/command.yaml"),
    ),
    (
        "scanner.yaml",
        include_str!("../../../rules/waf/scanner.yaml"),
    ),
];

#[derive(Debug, Clone)]
pub struct RuleInfo {
    pub id: String,
    pub name: String,
    pub category: String,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct Match {
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub severity: String,
    pub snippet: String,
}

/// Borrowed request fields. The proxy decides which body bytes are textual.
pub struct InspectInput<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub user_agent: &'a str,
    pub header_values: &'a [String],
    pub body: &'a str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Path,
    Query,
    Body,
    Headers,
    Ua,
    Method,
}

struct CompiledRule {
    info: RuleInfo,
    kind: Kind,
}

enum Kind {
    Regex { targets: Vec<Target>, regex: Regex },
    Traversal,
    Trace,
}

/// Compiled inspection rules. Bundled rules ship inside the binary.
pub struct RuleEngine {
    rules: Vec<CompiledRule>,
    pub warnings: Vec<String>,
}

impl RuleEngine {
    pub fn bundled() -> Result<Self, String> {
        Self::from_sources(BUNDLED.iter().map(|(name, text)| (*name, *text)))
    }

    /// Bundled rules, then any `*.yaml` files in `dir` (same id replaces a bundled rule).
    pub fn load_with_dir(dir: &Path) -> Result<Self, String> {
        let mut engine = Self::bundled()?;
        if !dir.exists() {
            return Ok(engine);
        }
        let mut paths: Vec<_> = fs::read_dir(dir)
            .map_err(|err| format!("read {}: {err}", dir.display()))?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
                    })
            })
            .collect();
        paths.sort();
        for path in paths {
            let text = fs::read_to_string(&path)
                .map_err(|err| format!("read {}: {err}", path.display()))?;
            let name = path.display().to_string();
            match parse_file(&name, &text) {
                Ok(rules) => {
                    for rule in rules {
                        if let Some(existing) = engine
                            .rules
                            .iter_mut()
                            .find(|item| item.info.id == rule.info.id)
                        {
                            *existing = rule;
                        } else {
                            engine.rules.push(rule);
                        }
                    }
                }
                Err(err) => engine.warnings.push(err),
            }
        }
        Ok(engine)
    }

    fn from_sources<'a>(sources: impl Iterator<Item = (&'a str, &'a str)>) -> Result<Self, String> {
        let mut rules = Vec::new();
        for (name, text) in sources {
            rules.extend(parse_file(name, text)?);
        }
        rules.push(structural(
            "iw-traversal",
            "Path traversal",
            "traversal",
            "high",
            "Directory traversal, including encoded and backslash forms",
            Kind::Traversal,
        ));
        rules.push(structural(
            "iw-trace",
            "TRACE method",
            "protocol",
            "medium",
            "HTTP TRACE is blocked",
            Kind::Trace,
        ));
        Ok(Self {
            rules,
            warnings: Vec::new(),
        })
    }

    pub fn rules(&self) -> Vec<RuleInfo> {
        self.rules.iter().map(|rule| rule.info.clone()).collect()
    }

    pub fn inspect(&self, input: &InspectInput<'_>, disabled: &HashSet<String>) -> Option<Match> {
        let norm = Normalized::from_input(input);
        let mut best: Option<(u8, Match)> = None;
        for rule in &self.rules {
            if disabled.contains(&rule.info.id) {
                continue;
            }
            if let Some(found) = rule.eval(&norm) {
                let rank = severity_rank(&rule.info.severity);
                let replace = best.as_ref().is_none_or(|(current, _)| rank > *current);
                if replace {
                    best = Some((rank, found));
                }
            }
        }
        best.map(|(_, found)| found)
    }
}

struct Normalized {
    method: String,
    path: String,
    query: String,
    body: String,
    ua: String,
    headers: String,
    raw_path: String,
    raw_query: String,
    raw_body: String,
}

impl Normalized {
    fn from_input(input: &InspectInput<'_>) -> Self {
        let headers = input.header_values.join("\n");
        Self {
            method: input.method.to_ascii_uppercase(),
            path: normalize_text(input.path, false),
            query: normalize_text(input.query, true),
            body: normalize_text(input.body, true),
            ua: normalize_text(input.user_agent, false),
            headers: normalize_text(&headers, false),
            raw_path: input.path.to_string(),
            raw_query: input.query.to_string(),
            raw_body: input.body.to_string(),
        }
    }

    fn target(&self, target: Target) -> &str {
        match target {
            Target::Path => &self.path,
            Target::Query => &self.query,
            Target::Body => &self.body,
            Target::Headers => &self.headers,
            Target::Ua => &self.ua,
            Target::Method => &self.method,
        }
    }
}

impl CompiledRule {
    fn eval(&self, input: &Normalized) -> Option<Match> {
        let snippet = match &self.kind {
            Kind::Trace => {
                if input.method == "TRACE" {
                    Some("TRACE".to_string())
                } else {
                    None
                }
            }
            Kind::Traversal => {
                if has_traversal(&input.raw_path)
                    || query_has_traversal(&input.raw_query)
                    || has_traversal(&input.raw_body)
                {
                    Some("..".to_string())
                } else {
                    None
                }
            }
            Kind::Regex { targets, regex } => targets.iter().find_map(|target| {
                let text = input.target(*target);
                regex
                    .find(text)
                    .map(|found| snippet(text, found.start(), found.end()))
            }),
        }?;
        Some(Match {
            rule_id: self.info.id.clone(),
            rule_name: self.info.name.clone(),
            category: self.info.category.clone(),
            severity: self.info.severity.clone(),
            snippet,
        })
    }
}

fn query_has_traversal(query: &str) -> bool {
    if has_traversal(query) {
        return true;
    }
    query.split('&').any(|pair| {
        let value = pair.split_once('=').map(|(_, value)| value).unwrap_or(pair);
        has_traversal(&value.replace('+', " "))
    })
}

fn snippet(text: &str, start: usize, end: usize) -> String {
    let start = floor_char(text, start.saturating_sub(24));
    let end = ceil_char(text, (end + 24).min(text.len()));
    let mut slice = text[start..end].replace(['\n', '\r', '\t'], " ");
    if slice.chars().count() > 120 {
        slice = slice.chars().take(120).collect();
    }
    slice
}

fn floor_char(text: &str, mut index: usize) -> usize {
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn ceil_char(text: &str, mut index: usize) -> usize {
    while index < text.len() && !text.is_char_boundary(index) {
        index += 1;
    }
    index
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn structural(
    id: &str,
    name: &str,
    category: &str,
    severity: &str,
    description: &str,
    kind: Kind,
) -> CompiledRule {
    CompiledRule {
        info: RuleInfo {
            id: id.into(),
            name: name.into(),
            category: category.into(),
            severity: severity.into(),
            description: description.into(),
        },
        kind,
    }
}

#[derive(Deserialize)]
struct RuleFile {
    rules: Vec<RuleDoc>,
}

#[derive(Deserialize)]
struct RuleDoc {
    id: String,
    name: String,
    category: String,
    severity: String,
    #[serde(default)]
    description: String,
    targets: Vec<String>,
    pattern: String,
}

fn parse_file(name: &str, text: &str) -> Result<Vec<CompiledRule>, String> {
    let file: RuleFile = serde_yaml::from_str(text).map_err(|err| format!("{name}: {err}"))?;
    file.rules
        .into_iter()
        .map(|doc| compile_doc(name, doc))
        .collect()
}

fn compile_doc(name: &str, doc: RuleDoc) -> Result<CompiledRule, String> {
    if doc.id.trim().is_empty() {
        return Err(format!("{name}: rule is missing an id"));
    }
    let targets = doc
        .targets
        .iter()
        .map(|target| parse_target(target))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("{name} rule {}: {err}", doc.id))?;
    if targets.is_empty() {
        return Err(format!("{name} rule {}: no targets", doc.id));
    }
    let mut builder = regex::RegexBuilder::new(&doc.pattern);
    builder.case_insensitive(true);
    builder.size_limit(1 << 20);
    builder.dfa_size_limit(1 << 20);
    let regex = builder
        .build()
        .map_err(|err| format!("{name} rule {}: invalid pattern: {err}", doc.id))?;
    Ok(CompiledRule {
        info: RuleInfo {
            id: doc.id,
            name: doc.name,
            category: doc.category,
            severity: doc.severity,
            description: doc.description,
        },
        kind: Kind::Regex { targets, regex },
    })
}

fn parse_target(value: &str) -> Result<Target, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "path" => Ok(Target::Path),
        "query" | "args" => Ok(Target::Query),
        "body" => Ok(Target::Body),
        "headers" | "header" => Ok(Target::Headers),
        "ua" | "user_agent" | "user-agent" => Ok(Target::Ua),
        "method" => Ok(Target::Method),
        other => Err(format!("unknown target '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input<'a>(
        method: &'a str,
        path: &'a str,
        query: &'a str,
        body: &'a str,
        ua: &'a str,
    ) -> InspectInput<'a> {
        InspectInput {
            method,
            path,
            query,
            user_agent: ua,
            header_values: &[],
            body,
        }
    }

    fn engine() -> RuleEngine {
        RuleEngine::bundled().expect("bundled rules compile")
    }

    #[test]
    fn blocks_attacks_and_allows_benign_text() {
        let engine = engine();
        let none = HashSet::new();
        let benign = input(
            "GET",
            "/search",
            "q=how+to+select+a+good+password",
            "union is a word and <b>hello</b> is markup",
            "Mozilla/5.0",
        );
        assert!(engine.inspect(&benign, &none).is_none());

        let sqli = input(
            "GET",
            "/search",
            "id=1%27+UNION+SELECT+password+FROM+users--",
            "",
            "Mozilla/5.0",
        );
        let found = engine.inspect(&sqli, &none).expect("sqli");
        assert_eq!(found.category, "sqli");

        let xss = input(
            "GET",
            "/",
            "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            "",
            "Mozilla/5.0",
        );
        assert_eq!(engine.inspect(&xss, &none).unwrap().category, "xss");

        let entity = input(
            "GET",
            "/",
            "q=&lt;script&gt;alert(1)&lt;/script&gt;",
            "",
            "Mozilla/5.0",
        );
        assert_eq!(engine.inspect(&entity, &none).unwrap().category, "xss");

        let traversal = input(
            "GET",
            "/files/%2e%2e/%2e%2e/etc/passwd",
            "",
            "",
            "Mozilla/5.0",
        );
        assert_eq!(
            engine.inspect(&traversal, &none).unwrap().rule_id,
            "iw-traversal"
        );

        let command = input(
            "GET",
            "/ping",
            "host=127.0.0.1;cat+/etc/passwd",
            "",
            "curl/8.0",
        );
        assert_eq!(engine.inspect(&command, &none).unwrap().category, "command");

        let bot = input("GET", "/", "", "", "sqlmap/1.8.0");
        assert_eq!(engine.inspect(&bot, &none).unwrap().category, "bot");

        let trace = input("TRACE", "/", "", "", "Mozilla/5.0");
        assert_eq!(engine.inspect(&trace, &none).unwrap().rule_id, "iw-trace");
    }

    #[test]
    fn disabled_rule_does_not_match() {
        let engine = engine();
        let mut disabled = HashSet::new();
        disabled.insert("iw-bot-scanners".into());
        let bot = input("GET", "/", "", "", "sqlmap/1.8.0");
        assert!(engine.inspect(&bot, &disabled).is_none());
    }
}
