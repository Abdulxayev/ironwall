// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::OnceLock;

use argon2::{Argon2, PasswordHasher, PasswordVerifier};

pub fn hash_password(password: &str) -> Result<String, String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|err| err.to_string())
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    Argon2::default()
        .verify_password(password.as_bytes(), encoded)
        .is_ok()
}

/// Run a verification even when the user does not exist so missing accounts are not obviously faster.
pub fn verify_missing(password: &str) {
    let dummy = dummy_hash();
    let _ = verify_password(password, dummy);
}

fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        hash_password("ironwall-dummy-password-value").unwrap_or_else(|_| String::new())
    })
}
