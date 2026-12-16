// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose,
};
use sha2::{Digest, Sha256};

pub struct Material {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub fingerprint: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

pub fn load_or_create(
    data_dir: &Path,
    cert_file: Option<&str>,
    key_file: Option<&str>,
) -> Result<Material, String> {
    if let (Some(cert), Some(key)) = (cert_file, key_file) {
        return read_pair(PathBuf::from(cert), PathBuf::from(key));
    }
    let dir = data_dir.join("certs");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    if cert_path.exists() && key_path.exists() {
        return read_pair(cert_path, key_path);
    }
    fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    let mut params =
        CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into(), "::1".into()])
            .map_err(|err| err.to_string())?;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(397);
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "IronWall");
    name.push(DnType::OrganizationName, "IronWall");
    params.distinguished_name = name;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().map_err(|err| err.to_string())?;
    let cert = params.self_signed(&key).map_err(|err| err.to_string())?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    fs::write(&cert_path, &cert_pem).map_err(|err| err.to_string())?;
    fs::write(&key_path, &key_pem).map_err(|err| err.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    }
    Ok(Material {
        fingerprint: fingerprint(cert_pem.as_bytes())?,
        cert_pem: cert_pem.into_bytes(),
        key_pem: key_pem.into_bytes(),
        cert_path,
        key_path,
    })
}

fn read_pair(cert_path: PathBuf, key_path: PathBuf) -> Result<Material, String> {
    let cert_pem =
        fs::read(&cert_path).map_err(|err| format!("read {}: {err}", cert_path.display()))?;
    let key_pem =
        fs::read(&key_path).map_err(|err| format!("read {}: {err}", key_path.display()))?;
    let fingerprint = fingerprint(&cert_pem)?;
    Ok(Material {
        cert_pem,
        key_pem,
        fingerprint,
        cert_path,
        key_path,
    })
}

pub fn fingerprint(cert_pem: &[u8]) -> Result<String, String> {
    let mut reader = std::io::BufReader::new(cert_pem);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("certificate: {err}"))?;
    let der = certs.first().ok_or("certificate file is empty")?;
    let digest = Sha256::digest(der.as_ref());
    Ok(digest
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}
