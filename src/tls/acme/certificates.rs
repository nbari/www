//! ACME orders run independently of the listener. Each handshake selects either
//! the current serving certificate or the proof for an active TLS-ALPN-01 challenge.
use crate::tls::cache::PrivateCache;
use anyhow::{Context, Result, bail, ensure};
use axum_server::accept::Accept;
use futures_rustls::{LazyConfigAcceptor, server::TlsStream};
use futures_util::future::BoxFuture;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, Key, LetsEncrypt, NewOrder,
    OrderStatus, RetryPolicy,
};
use jiff::Timestamp;
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
};
use std::{future::Future, io, sync::Arc, time::Duration};
use tokio::{net::TcpStream, sync::watch};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use x509_parser::parse_x509_certificate;

const ACME_ALPN: &[u8] = b"acme-tls/1";

#[allow(
    deprecated,
    reason = "ring is the selected TLS provider and has no post-quantum key exchange"
)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn client_config_builder() -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>> {
    ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .context("ring provider rejected the default TLS versions")
}

fn server_config_builder() -> Result<rustls::ConfigBuilder<ServerConfig, rustls::WantsVerifier>> {
    ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .context("ring provider rejected the default TLS versions")
}

/// Settings for issuing and renewing a certificate for one DNS name.
pub struct AcmeConfig {
    domain: String,
    cache: PrivateCache,
    pub(super) directory: String,
    client: ClientConfig,
}

impl AcmeConfig {
    /// Configure the CA directory, its TLS trust settings, and private account and certificate storage.
    #[must_use]
    pub fn new(
        domain: String,
        cache: PrivateCache,
        directory: String,
        client: ClientConfig,
    ) -> Self {
        Self {
            domain,
            cache,
            directory,
            client,
        }
    }

    /// Use the bundled web PKI roots and the selected Let's Encrypt directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the ring provider rejects the default TLS versions.
    pub fn lets_encrypt(domain: String, cache: PrivateCache, staging: bool) -> Result<Self> {
        let directory = if staging {
            LetsEncrypt::Staging
        } else {
            LetsEncrypt::Production
        };
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let client = client_config_builder()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self::new(domain, cache, directory.url().to_owned(), client))
    }

    async fn account(&self) -> Result<Account> {
        // The on-disk account format is the original ECDSA PKCS#8 key.
        let der = if let Some(bytes) = self.cache.load_account(&[], &self.directory).await? {
            PrivatePkcs8KeyDer::from(bytes)
        } else {
            let (_, der) = Key::generate_pkcs8()?;
            self.cache
                .store_account(&[], &self.directory, der.secret_pkcs8_der())
                .await?;
            der
        };
        let key = Key::from_pkcs8_der(der.clone_key())?;
        let mut tls = self.client.clone();
        tls.alpn_protocols.clear();
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .build();
        let http = Client::builder(TokioExecutor::new()).build(connector);
        let (account, _) = Account::builder_with_http(Box::new(http))
            .create_from_key((key, der.into()), self.directory.clone())
            .await?;
        Ok(account)
    }

    async fn issue(
        &self,
        challenge_tls: &watch::Sender<Option<Arc<ServerConfig>>>,
    ) -> Result<Vec<u8>> {
        let account = self.account().await?;
        let domains = [Identifier::Dns(self.domain.clone())];
        let mut order = account.new_order(&NewOrder::new(&domains)).await?;
        let mut authorizations = order.authorizations();
        while let Some(auth) = authorizations.next().await {
            let mut auth = auth?;
            ensure!(
                auth.identifier().to_string() == self.domain,
                "ACME authorization for an unexpected name"
            );
            if auth.status == AuthorizationStatus::Valid {
                continue;
            }
            ensure!(
                auth.status == AuthorizationStatus::Pending,
                "ACME authorization is {:?}",
                auth.status
            );
            let mut challenge = auth
                .challenge(ChallengeType::TlsAlpn01)
                .context("missing TLS-ALPN-01 challenge")?;
            let mut params = CertificateParams::new(vec![self.domain.clone()])?;
            params
                .custom_extensions
                .push(CustomExtension::new_acme_identifier(
                    challenge.key_authorization().digest().as_ref(),
                ));
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
            let cert = params.self_signed(&key)?;
            // Rustls's ordinary end-entity parser rejects the mandatory critical
            // acmeIdentifier extension. The proof is self-signed with this exact key.
            let signing_key = rustls::crypto::ring::sign::any_supported_type(
                &PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )?;
            let proof = rustls::sign::CertifiedKey::new(vec![cert.der().clone()], signing_key);
            let mut config = server_config_builder()?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(proof)));
            config.alpn_protocols = vec![ACME_ALPN.to_vec()];
            challenge_tls.send_replace(Some(Arc::new(config)));
            challenge.set_ready().await?;
        }

        let retries = RetryPolicy::default();
        ensure!(
            order.poll_ready(&retries).await? == OrderStatus::Ready,
            "ACME order failed"
        );
        let mut params = CertificateParams::new(vec![self.domain.clone()])?;
        params.distinguished_name = DistinguishedName::new();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        order
            .finalize_csr(params.serialize_request(&key)?.der())
            .await?;
        let chain = order.poll_certificate(&retries).await?;
        Ok(format!("{}{chain}", key.serialize_pem()).into_bytes())
    }

    async fn maintain(
        self,
        serving: watch::Sender<Option<Arc<ServerConfig>>>,
        challenge: watch::Sender<Option<Arc<ServerConfig>>>,
    ) {
        let domains = std::slice::from_ref(&self.domain);
        match self.cache.load_cert(domains, &self.directory).await {
            Ok(Some(bytes)) => match deploy(&bytes, &serving) {
                Ok(delay) => tokio::time::sleep(delay).await,
                Err(error) => tracing::warn!(%error, "Invalid cached ACME certificate"),
            },
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "Could not load cached ACME certificate"),
        }
        let mut backoff = Duration::from_secs(1);
        loop {
            let result =
                tokio::time::timeout(Duration::from_secs(300), self.issue(&challenge)).await;
            challenge.send_replace(None);
            let result = result
                .context("ACME order timed out")
                .and_then(|r| r)
                .and_then(|pem| Ok((deploy(&pem, &serving)?, pem)));
            match result {
                Ok((delay, pem)) => {
                    tracing::info!("Deployed new ACME certificate");
                    if let Err(error) = self.cache.store_cert(domains, &self.directory, &pem).await
                    {
                        tracing::error!(%error, "Could not store ACME certificate");
                    }
                    backoff = Duration::from_secs(1);
                    tokio::time::sleep(delay).await;
                }
                Err(error) => {
                    tracing::error!(%error, "ACME processing failed; will retry");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(65_536));
                }
            }
        }
    }
}

fn deploy(pem: &[u8], serving: &watch::Sender<Option<Arc<ServerConfig>>>) -> Result<Duration> {
    let chain = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
    let leaf = chain.first().context("empty ACME certificate chain")?;
    let (_, cert) = parse_x509_certificate(leaf).context("invalid ACME certificate")?;
    let start = Timestamp::from_second(cert.validity().not_before.timestamp())?;
    let end = Timestamp::from_second(cert.validity().not_after.timestamp())?;
    let delay = renewal_delay(start, end, Timestamp::now())?;
    let mut config = server_config_builder()?
        .with_no_client_auth()
        .with_single_cert(chain, PrivateKeyDer::from_pem_slice(pem)?)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    serving.send_replace(Some(Arc::new(config)));
    Ok(delay)
}

// Renew with one third of the certificate lifetime remaining.
fn renewal_delay(start: Timestamp, end: Timestamp, now: Timestamp) -> Result<Duration> {
    ensure!(end > start, "invalid ACME certificate lifetime");
    let renew_at = end.checked_sub(end.duration_since(start) / 3)?;
    Ok(Duration::try_from(renew_at.duration_since(now)).unwrap_or_default())
}

#[derive(Clone)]
pub(super) struct AcmeAcceptor {
    domain: Arc<str>,
    normal: watch::Receiver<Option<Arc<ServerConfig>>>,
    challenge: watch::Receiver<Option<Arc<ServerConfig>>>,
}

impl AcmeAcceptor {
    pub(super) fn new(config: AcmeConfig) -> (Self, impl Future<Output = ()> + Send) {
        let (serving, normal) = watch::channel(None);
        let (challenge_tls, challenge) = watch::channel(None);
        (
            Self {
                domain: Arc::from(config.domain.as_str()),
                normal,
                challenge,
            },
            config.maintain(serving, challenge_tls),
        )
    }

    async fn handshake(self, socket: TcpStream) -> Result<Compat<TlsStream<Compat<TcpStream>>>> {
        let start =
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), socket.compat()).await?;
        let hello = start.client_hello();
        let validation = hello.alpn().is_some_and(|mut protocols| {
            protocols.next() == Some(ACME_ALPN) && protocols.next().is_none()
        });
        let config = if validation {
            ensure!(
                hello.server_name() == Some(&self.domain),
                "unexpected ACME challenge name"
            );
            self.challenge.borrow().clone()
        } else {
            self.normal.borrow().clone()
        }
        .context("certificate unavailable")?;
        let tls = start.into_stream(config).await?;
        if validation {
            // Validation ends with the TLS handshake. Only ordinary clients reach HTTP.
            bail!("completed TLS-ALPN-01 challenge");
        }
        Ok(tls.compat())
    }
}

impl<S: Send + 'static> Accept<TcpStream, S> for AcmeAcceptor {
    type Stream = Compat<TlsStream<Compat<TcpStream>>>;
    type Service = S;
    type Future = BoxFuture<'static, io::Result<(Self::Stream, S)>>;

    fn accept(&self, socket: TcpStream, service: S) -> Self::Future {
        let acceptor = self.clone();
        Box::pin(async move {
            Ok((
                acceptor.handshake(socket).await.map_err(io::Error::other)?,
                service,
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_preserves_subsecond_precision_and_handles_overdue_cache_entries() -> Result<()> {
        let start = Timestamp::from_second(0)?;
        let end = Timestamp::from_second(4)?;
        assert_eq!(
            renewal_delay(start, end, start)?,
            Duration::new(2, 666_666_667)
        );
        assert_eq!(renewal_delay(start, end, end)?, Duration::ZERO);
        assert!(renewal_delay(end, start, start).is_err());
        Ok(())
    }
}
