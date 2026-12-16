// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::Mutex;

use ironwall_core::util::lock_mutex;
use ironwall_core::{Alert, LogEvent};
use ironwall_store::Store;

use crate::sigma::SigmaEngine;

/// Store a normalized event and return any new alerts the Sigma engine produced.
pub fn ingest_event(
    store: &Store,
    sigma: &Mutex<SigmaEngine>,
    event: &LogEvent,
) -> ironwall_store::Result<Vec<Alert>> {
    store.insert_log(event)?;
    let drafts = {
        let mut engine = lock_mutex(sigma);
        engine.eval(event)
    };
    let mut alerts = Vec::new();
    for draft in drafts {
        if let Some(alert) = store.insert_alert(&draft, 10 * 60 * 1000)? {
            alerts.push(alert);
        }
    }
    Ok(alerts)
}
