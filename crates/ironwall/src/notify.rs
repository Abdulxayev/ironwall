// SPDX-License-Identifier: MIT OR Apache-2.0

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use ironwall_core::config::NotifyConfig;
use ironwall_core::Alert;
use ironwall_proxy::{install_crypto_provider, ring_provider};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

pub async fn dispatch(cfg: &NotifyConfig, alert: &Alert) -> Result<(), String> {
    if cfg.webhook_enabled {
        if let Err(err) = send_webhook(cfg, alert).await {
            tracing::warn!(error = %err, "webhook notification failed");
        }
    }
    if cfg.email_enabled {
        if let Err(err) = send_email(cfg, alert).await {
            tracing::warn!(error = %err, "email notification failed");
        }
    }
    Ok(())
}

async fn send_webhook(cfg: &NotifyConfig, alert: &Alert) -> Result<(), String> {
    let url = cfg.webhook_url.trim();
    if url.is_empty() {
        return Err("webhook URL is empty".into());
    }
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("webhook URL must be http or https".into());
    }
    install_crypto_provider();
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(ring_provider())
        .map_err(|err| err.to_string())?
        .https_or_http()
        .enable_http1()
        .build();
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build(connector);
    let payload = serde_json::to_vec(&serde_json::json!({
        "source": "ironwall",
        "alert": alert,
    }))
    .map_err(|err| err.to_string())?;
    let mut builder = Request::builder()
        .method("POST")
        .uri(url)
        .header("content-type", "application/json")
        .header("user-agent", "IronWall");
    if !cfg.webhook_secret.is_empty() {
        builder = builder.header("x-ironwall-token", &cfg.webhook_secret);
    }
    let request = builder
        .body(Full::new(Bytes::from(payload)))
        .map_err(|err| err.to_string())?;
    let response = tokio::time::timeout(Duration::from_secs(8), client.request(request))
        .await
        .map_err(|_| "webhook timed out".to_string())?
        .map_err(|err| err.to_string())?;
    if !response.status().is_success() {
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .map(|collected| String::from_utf8_lossy(&collected.to_bytes()).into_owned())
            .unwrap_or_default();
        return Err(format!("webhook returned {status}: {body}"));
    }
    Ok(())
}

async fn send_email(cfg: &NotifyConfig, alert: &Alert) -> Result<(), String> {
    if cfg.smtp_host.trim().is_empty() || cfg.smtp_from.trim().is_empty() || cfg.smtp_to.is_empty()
    {
        return Err("email notification is missing a host, from address, or recipient".into());
    }
    let mut builder = Message::builder()
        .from(
            cfg.smtp_from
                .parse()
                .map_err(|err| format!("from address: {err}"))?,
        )
        .subject(format!("[IronWall] {} ({})", alert.title, alert.severity));
    for recipient in &cfg.smtp_to {
        builder = builder.to(recipient
            .parse()
            .map_err(|err| format!("recipient: {err}"))?);
    }
    let body = format!(
        "{}\n\nSeverity: {}\nEntity: {}\nRule: {}\nWhen: {}\n\n{}\n",
        alert.title, alert.severity, alert.entity, alert.rule_id, alert.ts, alert.summary
    );
    let email = builder
        .header(ContentType::TEXT_PLAIN)
        .body(body)
        .map_err(|err| err.to_string())?;
    let mailer = if cfg.smtp_tls {
        let mut transport = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.smtp_host)
            .map_err(|err| err.to_string())?
            .port(cfg.smtp_port);
        if !cfg.smtp_username.is_empty() {
            transport = transport.credentials(Credentials::new(
                cfg.smtp_username.clone(),
                cfg.smtp_password.clone(),
            ));
        }
        transport.build()
    } else {
        let mut transport = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.smtp_host)
            .port(cfg.smtp_port);
        if !cfg.smtp_username.is_empty() {
            transport = transport.credentials(Credentials::new(
                cfg.smtp_username.clone(),
                cfg.smtp_password.clone(),
            ));
        }
        transport.build()
    };
    tokio::time::timeout(Duration::from_secs(15), mailer.send(email))
        .await
        .map_err(|_| "smtp timed out".to_string())?
        .map_err(|err| err.to_string())?;
    Ok(())
}
