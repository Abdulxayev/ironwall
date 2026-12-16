// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared types, configuration, and small security helpers used across IronWall.

#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod event;
pub mod util;

pub use config::Config;
pub use error::Error;
pub use event::{Alert, LogEvent, NewAlert, WafEvent};
