// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngExt;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::Error;

/// Unix epoch milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// 32 hex characters from a CSPRNG. Suitable for row ids.
pub fn random_id() -> String {
    random_hex(16)
}

/// 64 hex characters from a CSPRNG. Suitable for session tokens and CSRF secrets.
pub fn random_token() -> String {
    random_hex(32)
}

fn random_hex(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    rand::rng().fill(&mut bytes);
    hex::encode(bytes)
}

/// SHA-256 of `data`, encoded as lowercase hex. Session tokens are stored this way.
pub fn sha256_hex(data: &str) -> String {
    let digest = Sha256::digest(data.as_bytes());
    hex::encode(digest)
}

/// Constant-time string compare. Length is not secret for the fixed-size tokens we use.
pub fn ct_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

pub fn lock_mutex<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

pub fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|err| err.into_inner())
}

pub fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|err| err.into_inner())
}

pub fn parse_socket_addr(value: &str) -> Result<std::net::SocketAddr, Error> {
    value.parse().map_err(|_| {
        Error::Config(format!(
            "invalid socket address '{value}' (expected ip:port, for example 127.0.0.1:8080)"
        ))
    })
}

/// Usernames are short, ASCII, and start with a letter so they are safe to display and log.
pub fn validate_username(username: &str) -> Result<(), String> {
    let ok = (3..=32).contains(&username.len())
        && username
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        && username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if ok {
        Ok(())
    } else {
        Err("username must be 3-32 characters, start with a letter, and use only letters, digits, '.', '_' or '-'".into())
    }
}

/// Passphrases are accepted. The bar is length, not a character-class checklist.
pub fn validate_password(username: &str, password: &str) -> Result<(), String> {
    if password.chars().count() < 12 {
        return Err("password must be at least 12 characters".into());
    }
    if password.chars().count() > 128 {
        return Err("password must be at most 128 characters".into());
    }
    if password.eq_ignore_ascii_case(username) {
        return Err("password must not match the username".into());
    }
    let mut chars = password.chars();
    if let Some(first) = chars.next() {
        if chars.all(|c| c == first) {
            return Err("password is too repetitive".into());
        }
    }
    Ok(())
}

pub fn is_loopback_bind(addr: &str) -> bool {
    match parse_socket_addr(addr) {
        Ok(socket) => socket.ip().is_loopback(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_policy_rejects_short_and_username() {
        assert!(validate_password("ada", "correct horse").is_ok());
        assert!(validate_password("ada", "short").is_err());
        assert!(validate_password("administrator", "administrator").is_err());
        assert!(validate_password("ada", "aaaaaaaaaaaa").is_err());
        assert!(validate_username("a").is_err());
        assert!(validate_username("ada").is_ok());
        assert!(validate_username("1ada").is_err());
    }

    #[test]
    fn tokens_are_hex_and_unique() {
        let a = random_token();
        let b = random_token();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(ct_eq(&a, &a));
        assert!(!ct_eq(&a, &b));
    }
}
