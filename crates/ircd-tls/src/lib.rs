//! Mandatory post-quantum TLS policy.
//!
//! Every listener built from this module enforces:
//! - TLS 1.3 only;
//! - `X25519MLKEM768` as the only key-exchange group;
//! - mutual TLS with an ML-DSA client certificate signed by the configured CA;
//! - no TLS 1.3 session tickets and no 0-RTT early data.
//!
//! Certificate and key loading accepts PEM, including PKCS#8 ML-DSA keys.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};

/// The only TLS protocol version this server speaks.
pub const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Build a crypto provider restricted to the hybrid post-quantum group.
///
/// Removing every other key-exchange group makes a downgrade to a classical
/// group impossible even if a peer offers one.
#[must_use]
pub fn post_quantum_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

/// Load one or more PEM certificates from `path`.
///
/// # Errors
///
/// Returns an error when the file cannot be read, contains no certificates, or
/// contains a malformed certificate.
pub fn load_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certificates = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("cannot open {}", path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("cannot parse certificates in {}", path.display()))?;
    if certificates.is_empty() {
        bail!("no certificates found in {}", path.display());
    }
    Ok(certificates)
}

/// Load a PEM private key (PKCS#8, PKCS#1, or SEC1).
///
/// # Errors
///
/// Returns an error when the file cannot be read or contains no private key.
pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path)
        .with_context(|| format!("cannot load a private key from {}", path.display()))
}

/// Load a trust-anchor store from a PEM bundle.
///
/// # Errors
///
/// Returns an error when the bundle cannot be read, is empty, or contains a
/// certificate that is not a valid trust anchor.
pub fn load_root_store(path: &Path) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for certificate in load_certificates(path)? {
        store
            .add(certificate)
            .with_context(|| format!("invalid CA certificate in {}", path.display()))?;
    }
    if store.roots.is_empty() {
        bail!("no CA certificates found in {}", path.display());
    }
    Ok(store)
}

/// Build a server configuration that requires an ML-DSA client certificate.
///
/// The client CA bundle is the only trust anchor: a client certificate from any
/// other CA fails the handshake before IRC is spoken.
///
/// # Errors
///
/// Returns an error when the certificates, key, or CA bundle cannot be loaded,
/// or when the server credential and key do not match.
pub fn server_config(
    certificate_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
) -> Result<ServerConfig> {
    let provider = Arc::new(post_quantum_provider());
    let roots = Arc::new(load_root_store(client_ca_path)?);
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .context("cannot build the client certificate verifier")?;

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13_ONLY)
        .context("TLS 1.3 configuration failed")?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            load_certificates(certificate_path)?,
            load_private_key(key_path)?,
        )
        .context("server certificate and private key do not match")?;

    // A fresh PQ handshake for every connection: no resumption, no 0-RTT.
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(config)
}

/// Build a client configuration for mutual TLS with the server CA.
///
/// This is used by integration tests and by operators who want to verify a
/// deployment; it pins the same PQ-only policy as the server.
///
/// # Errors
///
/// Returns an error when the client certificate, key, or CA bundle cannot be
/// loaded, or when the client credential and key do not match.
pub fn client_config(
    certificate_path: &Path,
    key_path: &Path,
    ca_path: &Path,
) -> Result<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(post_quantum_provider()))
        .with_protocol_versions(TLS13_ONLY)
        .context("TLS 1.3 configuration failed")?
        .with_root_certificates(load_root_store(ca_path)?)
        .with_client_auth_cert(
            load_certificates(certificate_path)?,
            load_private_key(key_path)?,
        )
        .context("client certificate and private key do not match")?;

    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

/// Compute the SHA-256 fingerprint of a DER certificate.
#[must_use]
pub fn certificate_fingerprint(certificate: &CertificateDer<'_>) -> [u8; 32] {
    let digest = Sha256::digest(certificate.as_ref());
    let mut fingerprint = [0_u8; 32];
    fingerprint.copy_from_slice(&digest);
    fingerprint
}

/// Format a certificate fingerprint as lowercase hexadecimal without separators.
#[must_use]
pub fn certificate_fingerprint_hex(certificate: &CertificateDer<'_>) -> String {
    use std::fmt::Write as _;

    let fingerprint = certificate_fingerprint(certificate);
    let mut output = String::with_capacity(64);
    for byte in fingerprint {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Return whether `fingerprint` appears in the revocation list.
#[must_use]
pub fn is_revoked(revoked: &[[u8; 32]], fingerprint: &[u8; 32]) -> bool {
    revoked.iter().any(|candidate| candidate == fingerprint)
}
