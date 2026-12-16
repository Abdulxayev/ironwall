// SPDX-License-Identifier: MIT OR Apache-2.0

//! HTTP and HTTPS reverse proxy. Inspection happens before the request is forwarded.
//!
//! HTTP/1.1 only. Response bodies are streamed. Request bodies are buffered up to the configured
//! limit so the rule engine can see them.

#![forbid(unsafe_code)]

mod server;
mod supervisor;
mod tls;

pub use ironwall_core::config::{SiteConfig, WafConfig, WafMode};
pub use ironwall_waf::{RateLimiter, RuleEngine};
pub use server::ProxyContext;
pub use supervisor::ProxyHandle;
pub use tls::{install_crypto_provider, ring_provider};

#[cfg(test)]
mod tests;
