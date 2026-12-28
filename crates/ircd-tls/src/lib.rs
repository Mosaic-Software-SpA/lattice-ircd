//! Mandatory post-quantum TLS policy.
//!
//! Every listener built from this module enforces:
//! - TLS 1.3 only;
//! - `X25519MLKEM768` as the only key-exchange group;
//! - mutual TLS with an ML-DSA-65 client certificate signed by the configured CA;
//! - ML-DSA-65 as the only signature algorithm, for certificate chains and for
//!   handshake signatures, on both the server and the client side;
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
///
/// Signature verification is narrowed the same way: only ML-DSA-65 is
/// accepted, both for certificate chain signatures and for the handshake
/// `CertificateVerify`. A classical or differently-sized ML-DSA credential is
/// refused even when the trusted CA issued it.
#[must_use]
pub fn post_quantum_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider.signature_verification_algorithms =
        mldsa65_only(provider.signature_verification_algorithms);
    provider
}

/// Narrow a provider's verification algorithms to ML-DSA-65.
///
/// Fails closed: if the provider has no ML-DSA-65 entry, the result is empty
/// and every handshake is refused.
fn mldsa65_only(
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
) -> rustls::crypto::WebPkiSupportedAlgorithms {
    let position = algorithms
        .mapping
        .iter()
        .position(|(scheme, _)| *scheme == rustls::SignatureScheme::ML_DSA_65);
    let mapping = position
        .and_then(|index| algorithms.mapping.get(index..=index))
        .unwrap_or(&[]);
    let all = mapping.first().map_or(&[][..], |(_, verifiers)| *verifiers);
    rustls::crypto::WebPkiSupportedAlgorithms { all, mapping }
}

/// Load a private key and require it to be an ML-DSA-65 signing key.
fn load_mldsa65_signing_key(
    provider: &rustls::crypto::CryptoProvider,
    path: &Path,
) -> Result<PrivateKeyDer<'static>> {
    let key = load_private_key(path)?;
    let signing_key = provider
        .key_provider
        .load_private_key(key.clone_key())
        .with_context(|| format!("unsupported private key in {}", path.display()))?;
    if signing_key
        .choose_scheme(&[rustls::SignatureScheme::ML_DSA_65])
        .is_none()
    {
        bail!(
            "the private key in {} is not an ML-DSA-65 key",
            path.display()
        );
    }
    Ok(key)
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
/// when the key is not ML-DSA-65, or when the server credential and key do not
/// match.
pub fn server_config(
    certificate_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
) -> Result<ServerConfig> {
    let provider = Arc::new(post_quantum_provider());
    let key = load_mldsa65_signing_key(&provider, key_path)?;
    let roots = Arc::new(load_root_store(client_ca_path)?);
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .context("cannot build the client certificate verifier")?;

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13_ONLY)
        .context("TLS 1.3 configuration failed")?
        .with_client_cert_verifier(verifier)
        .with_single_cert(load_certificates(certificate_path)?, key)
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
/// loaded, when the key is not ML-DSA-65, or when the client credential and
/// key do not match.
pub fn client_config(
    certificate_path: &Path,
    key_path: &Path,
    ca_path: &Path,
) -> Result<ClientConfig> {
    let provider = Arc::new(post_quantum_provider());
    let key = load_mldsa65_signing_key(&provider, key_path)?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13_ONLY)
        .context("TLS 1.3 configuration failed")?
        .with_root_certificates(load_root_store(ca_path)?)
        .with_client_auth_cert(load_certificates(certificate_path)?, key)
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
    hex_encode(&certificate_fingerprint(certificate))
}

/// Encode as lowercase hexadecimal without separators.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Return whether `fingerprint` appears in the revocation list.
#[must_use]
pub fn is_revoked(revoked: &[[u8; 32]], fingerprint: &[u8; 32]) -> bool {
    revoked.iter().any(|candidate| candidate == fingerprint)
}

/// Return whether any certificate of a presented chain is revoked.
///
/// An intermediate that is needed to reach the trusted CA must be sent by the
/// client, so checking the presented chain covers it.
#[must_use]
pub fn chain_is_revoked(revoked: &[[u8; 32]], chain: &[[u8; 32]]) -> bool {
    chain
        .iter()
        .any(|fingerprint| is_revoked(revoked, fingerprint))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn a_chain_is_revoked_when_any_certificate_in_it_is_revoked() {
        let (leaf, intermediate, other) = ([1; 32], [2; 32], [3; 32]);
        let chain = [leaf, intermediate];
        assert!(chain_is_revoked(&[leaf], &chain));
        assert!(chain_is_revoked(&[other, intermediate], &chain));
        assert!(!chain_is_revoked(&[other], &chain));
        assert!(!chain_is_revoked(&[], &chain));
        assert!(!chain_is_revoked(&[leaf], &[]));
    }

    /// A file holding `contents`, and the directory that keeps it alive.
    fn file(contents: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("input.pem");
        std::fs::write(&path, contents).unwrap();
        (directory, path)
    }

    const NOT_A_CERTIFICATE: &[u8] =
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

    #[test]
    fn files_without_a_usable_certificate_are_refused() {
        for (contents, reason) in [
            (&b""[..], "no certificates found"),
            (b"plain text", "no certificates found"),
            (b"\xff\0\xfe", "no certificates found"),
            (
                b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
                "no certificates found",
            ),
            (b"-----BEGIN CERTIFICATE-----\nAAAA\n", "cannot parse"),
            (
                b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
                "cannot parse",
            ),
        ] {
            let (_directory, path) = file(contents);
            for error in [
                load_certificates(&path).unwrap_err(),
                load_root_store(&path).unwrap_err(),
            ] {
                assert!(error.to_string().contains(reason), "{contents:?}: {error}");
            }
        }
        // Well-formed PEM around something that is not a certificate.
        let (_directory, path) = file(NOT_A_CERTIFICATE);
        let error = load_root_store(&path).unwrap_err().to_string();
        assert!(error.contains("invalid CA certificate"), "{error}");
    }

    #[test]
    fn files_without_a_usable_private_key_are_refused() {
        let provider = post_quantum_provider();
        for contents in [&b""[..], b"plain text", NOT_A_CERTIFICATE] {
            let (_directory, path) = file(contents);
            let error = load_private_key(&path).unwrap_err().to_string();
            assert!(error.contains("cannot load a private key"), "{error}");
        }
        let (_directory, path) =
            file(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
        let error = load_mldsa65_signing_key(&provider, &path).unwrap_err();
        assert!(
            error.to_string().contains("unsupported private key"),
            "{error}"
        );
    }

    #[test]
    fn missing_files_are_named_and_never_leave_a_partial_configuration() {
        let missing = Path::new("/nonexistent/file.pem");
        for error in [
            load_certificates(missing).unwrap_err(),
            load_private_key(missing).unwrap_err(),
            load_root_store(missing).unwrap_err(),
            server_config(missing, missing, missing).unwrap_err(),
            client_config(missing, missing, missing).unwrap_err(),
        ] {
            assert!(
                error.to_string().contains("/nonexistent/file.pem"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_provider_without_mldsa65_verifies_nothing_rather_than_everything() {
        let none = mldsa65_only(rustls::crypto::WebPkiSupportedAlgorithms {
            all: &[],
            mapping: &[],
        });
        assert!(none.all.is_empty() && none.mapping.is_empty());
        let provider = post_quantum_provider();
        assert_eq!(provider.signature_verification_algorithms.mapping.len(), 1);
        assert_eq!(provider.kx_groups.len(), 1);
    }

    #[test]
    fn fingerprints_differ_for_any_change_and_only_exact_ones_are_revoked() {
        let fingerprint =
            |bytes: &[u8]| certificate_fingerprint(&CertificateDer::from(bytes.to_vec()));
        assert_ne!(fingerprint(b""), fingerprint(b"\0"));
        assert_ne!(fingerprint(b"a"), fingerprint(b"b"));
        assert_eq!(
            certificate_fingerprint_hex(&CertificateDer::from(Vec::new())),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut nearly = fingerprint(b"a");
        nearly[31] ^= 1;
        assert!(!is_revoked(&[nearly], &fingerprint(b"a")));
        assert!(!is_revoked(&[], &[0; 32]));
    }

    #[test]
    fn hexadecimal_output_always_has_two_lowercase_digits_per_byte() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00, 0x0a, 0xa0, 0xff]), "000aa0ff");
    }
}
