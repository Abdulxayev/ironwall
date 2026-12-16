// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::Arc;

use rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

/// ring is the portable TLS backend (Linux, Windows, and macOS, including cross builds).
/// Its rustls constructor is deprecated because it does not offer post-quantum key exchange.
#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(provider())
}

pub fn install_crypto_provider() {
    let _ = provider().install_default();
}

pub fn acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor, String> {
    install_crypto_provider();
    let mut cert_reader = std::io::BufReader::new(cert_pem);
    let certs = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("certificate: {err}"))?;
    if certs.is_empty() {
        return Err("certificate PEM did not contain a certificate".into());
    }
    let mut key_reader = std::io::BufReader::new(key_pem);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|err| format!("private key: {err}"))?
        .ok_or_else(|| "private key PEM did not contain a key".to_string())?;
    let config = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("tls versions: {err}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| format!("tls config: {err}"))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
