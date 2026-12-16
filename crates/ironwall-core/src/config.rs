// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

fn default_true() -> bool {
    true
}

fn default_mgmt_bind() -> String {
    "127.0.0.1:8443".into()
}

fn default_rps() -> u32 {
    50
}

fn default_burst() -> u32 {
    100
}

fn default_max_body() -> usize {
    256 * 1024
}

fn default_retention() -> u32 {
    30
}

fn default_syslog_bind() -> String {
    "0.0.0.0:5514".into()
}

fn default_syslog_protocol() -> String {
    "both".into()
}

fn default_channels() -> Vec<String> {
    vec!["Security".into(), "Application".into(), "System".into()]
}

fn default_smtp_port() -> u16 {
    587
}

/// `block` stops matching requests. `detect` records them and still proxies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    #[default]
    Block,
    Detect,
}

impl WafMode {
    pub fn parse(value: &str) -> std::result::Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "block" => Ok(Self::Block),
            "detect" | "detect-only" | "monitor" => Ok(Self::Detect),
            other => Err(format!(
                "unknown WAF mode '{other}' (expected block or detect)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Detect => "detect",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagementConfig {
    #[serde(default = "default_mgmt_bind")]
    pub bind: String,
    #[serde(default = "default_true")]
    pub tls: bool,
    #[serde(default)]
    pub cert_file: Option<String>,
    #[serde(default)]
    pub key_file: Option<String>,
}

impl Default for ManagementConfig {
    fn default() -> Self {
        Self {
            bind: default_mgmt_bind(),
            tls: true,
            cert_file: None,
            key_file: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WafConfig {
    #[serde(default)]
    pub mode: WafMode,
    #[serde(default)]
    pub allow_ips: Vec<String>,
    #[serde(default)]
    pub deny_ips: Vec<String>,
    #[serde(default = "default_true")]
    pub rate_limit_enabled: bool,
    #[serde(default = "default_rps")]
    pub rate_limit_rps: u32,
    #[serde(default = "default_burst")]
    pub rate_limit_burst: u32,
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
    /// When false, allowed requests are not written to the event log.
    #[serde(default = "default_true")]
    pub log_allowed: bool,
    /// Honor the first address in `X-Forwarded-For`. Leave this off unless a trusted proxy sits
    /// in front of IronWall. Clients can spoof the header.
    #[serde(default)]
    pub trust_x_forwarded_for: bool,
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            mode: WafMode::Block,
            allow_ips: Vec::new(),
            deny_ips: Vec::new(),
            rate_limit_enabled: true,
            rate_limit_rps: default_rps(),
            rate_limit_burst: default_burst(),
            max_body_bytes: default_max_body(),
            log_allowed: true,
            trust_x_forwarded_for: false,
        }
    }
}

/// One protected site. Several sites may share a `bind` address and be chosen by `Host`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteConfig {
    pub name: String,
    pub bind: String,
    #[serde(default)]
    pub tls: bool,
    pub hostnames: Vec<String>,
    pub upstream: String,
    #[serde(default)]
    pub mode: Option<WafMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourceConfig {
    Syslog {
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default = "default_syslog_bind")]
        bind: String,
        /// `udp`, `tcp`, or `both`.
        #[serde(default = "default_syslog_protocol")]
        protocol: String,
    },
    File {
        #[serde(default = "default_true")]
        enabled: bool,
        path: String,
    },
    Journald {
        #[serde(default = "default_true")]
        enabled: bool,
    },
    WindowsEventLog {
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default = "default_channels")]
        channels: Vec<String>,
    },
}

impl SourceConfig {
    pub fn enabled(&self) -> bool {
        match self {
            Self::Syslog { enabled, .. }
            | Self::File { enabled, .. }
            | Self::Journald { enabled }
            | Self::WindowsEventLog { enabled, .. } => *enabled,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Syslog { .. } => "syslog",
            Self::File { .. } => "file",
            Self::Journald { .. } => "journald",
            Self::WindowsEventLog { .. } => "windows_event_log",
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Syslog { bind, protocol, .. } => format!("syslog {protocol} {bind}"),
            Self::File { path, .. } => format!("file {path}"),
            Self::Journald { .. } => "journald".into(),
            Self::WindowsEventLog { channels, .. } => {
                format!("windows event log ({})", channels.join(", "))
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotifyConfig {
    #[serde(default)]
    pub webhook_enabled: bool,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub webhook_secret: String,
    #[serde(default)]
    pub email_enabled: bool,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    #[serde(default)]
    pub smtp_username: String,
    #[serde(default)]
    pub smtp_password: String,
    #[serde(default)]
    pub smtp_from: String,
    #[serde(default)]
    pub smtp_to: Vec<String>,
    #[serde(default = "default_true")]
    pub smtp_tls: bool,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            webhook_enabled: false,
            webhook_url: String::new(),
            webhook_secret: String::new(),
            email_enabled: false,
            smtp_host: String::new(),
            smtp_port: default_smtp_port(),
            smtp_username: String::new(),
            smtp_password: String::new(),
            smtp_from: String::new(),
            smtp_to: Vec::new(),
            smtp_tls: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    #[serde(default)]
    pub management: ManagementConfig,
    #[serde(default)]
    pub waf: WafConfig,
    #[serde(default)]
    pub sites: Vec<SiteConfig>,
    #[serde(default)]
    pub sources: Vec<SourceConfig>,
    #[serde(default)]
    pub notify: NotifyConfig,
    #[serde(default = "default_retention")]
    pub retention_days: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            management: ManagementConfig::default(),
            waf: WafConfig::default(),
            sites: Vec::new(),
            sources: Vec::new(),
            notify: NotifyConfig::default(),
            retention_days: default_retention(),
        }
    }
}

impl Config {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("config.toml")
    }

    pub fn load_or_default(data_dir: &Path) -> Result<Self> {
        let path = Self::path(data_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path).map_err(|source| Error::IoPath {
            path: path.clone(),
            source,
        })?;
        toml::from_str(&text).map_err(|err| Error::Config(err.to_string()))
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        fs::create_dir_all(data_dir)?;
        let path = Self::path(data_dir);
        let body = toml::to_string_pretty(self).map_err(|err| Error::Config(err.to_string()))?;
        let text = format!(
            "# IronWall configuration.\n# Rewrites from the UI drop hand-written comments.\n\n{body}"
        );
        let tmp = data_dir.join("config.toml.tmp");
        fs::write(&tmp, text).map_err(|source| Error::IoPath {
            path: tmp.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp, &path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_file_keeps_secure_defaults() {
        let cfg: Config = toml::from_str("[waf]\nmode = \"detect\"\n").unwrap();
        assert!(cfg.management.tls);
        assert_eq!(cfg.management.bind, "127.0.0.1:8443");
        assert_eq!(cfg.waf.mode, WafMode::Detect);
        assert!(cfg.waf.rate_limit_enabled);
        assert!(!cfg.waf.trust_x_forwarded_for);
        assert_eq!(cfg.retention_days, 30);
        assert!(cfg.notify.smtp_tls);
        assert!(!cfg.notify.webhook_enabled);
    }

    #[test]
    fn sources_round_trip() {
        let mut cfg = Config::default();
        cfg.sources.push(SourceConfig::Syslog {
            enabled: true,
            bind: "127.0.0.1:5514".into(),
            protocol: "udp".into(),
        });
        cfg.sources.push(SourceConfig::File {
            enabled: true,
            path: "/var/log/auth.log".into(),
        });
        cfg.sites.push(SiteConfig {
            name: "app".into(),
            bind: "127.0.0.1:8080".into(),
            tls: false,
            hostnames: vec!["*".into()],
            upstream: "http://127.0.0.1:3000".into(),
            mode: None,
        });
        let text = toml::to_string_pretty(&cfg).unwrap();
        let back: Config = toml::from_str(&text).unwrap();
        assert_eq!(back.sources, cfg.sources);
        assert_eq!(back.sites, cfg.sites);
    }
}
