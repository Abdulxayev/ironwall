// SPDX-License-Identifier: MIT OR Apache-2.0

//! Request inspection for IronWall.
//!
//! The engine normalizes input (percent-decoding, entities, SQL comment folding) and runs a
//! bundled ruleset inspired by the OWASP Core Rule Set. It is not a ModSecurity SecLang runtime.

#![forbid(unsafe_code)]

mod engine;
mod iplist;
mod normalize;
mod ratelimit;

pub use engine::{InspectInput, Match, RuleEngine, RuleInfo};
pub use iplist::{IpDecision, IpPolicy};
pub use normalize::{has_traversal, normalize_text};
pub use ratelimit::RateLimiter;
