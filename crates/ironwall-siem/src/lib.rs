// SPDX-License-Identifier: MIT OR Apache-2.0

//! Log ingestion and Sigma-style detection.
//!
//! Syslog (UDP and TCP), file tailing, journald via `journalctl` on Linux, and Windows Event Log
//! via `wevtutil` on Windows all become the same [`ironwall_core::LogEvent`].

#![forbid(unsafe_code)]

mod journal;
mod pipeline;
mod sigma;
mod supervisor;
mod syslog;
mod tail;
mod winevt;

pub use pipeline::ingest_event;
pub use sigma::SigmaEngine;
pub use supervisor::{IngestHandle, IngestReport};
