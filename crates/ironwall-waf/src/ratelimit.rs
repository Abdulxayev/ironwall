// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use ironwall_core::util::{lock_mutex, now_ms};

struct Bucket {
    tokens: f64,
    updated_ms: i64,
}

/// In-memory token bucket keyed by client address. Not shared across processes.
#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true when the request may proceed.
    pub fn allow(&self, ip: IpAddr, rps: f64, burst: f64) -> bool {
        if burst <= 0.0 {
            return false;
        }
        let now = now_ms();
        let mut buckets = lock_mutex(&self.buckets);
        if buckets.len() > 20_000 {
            buckets.clear();
        }
        let bucket = buckets.entry(ip).or_insert(Bucket {
            tokens: burst,
            updated_ms: now,
        });
        let elapsed = (now - bucket.updated_ms).max(0) as f64 / 1000.0;
        bucket.tokens = (bucket.tokens + elapsed * rps.max(0.0)).min(burst);
        bucket.updated_ms = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_block_when_refill_is_zero() {
        let limiter = RateLimiter::new();
        let ip = "203.0.113.10".parse().unwrap();
        assert!(limiter.allow(ip, 0.0, 2.0));
        assert!(limiter.allow(ip, 0.0, 2.0));
        assert!(!limiter.allow(ip, 0.0, 2.0));
    }
}
