//! Certificate authority and certificate issuance for `ircd`.
//!
//! The library deliberately shells out to the system OpenSSL with argument
//! arrays (never a shell string). OpenSSL 4.x is required for ML-DSA support.
//! Private keys are created with owner-only permissions.

#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Algorithm used for the CA, server, and client keys.
pub const ALGORITHM: &str = "ML-DSA-65";

/// OpenSSL as resolved through `PATH`.
const SYSTEM_OPENSSL: &str = "openssl";

/// X.509 extensions of every client certificate.
const CLIENT_EXTENSIONS: &str = "basicConstraints=critical,CA:FALSE\n\
                                 keyUsage=critical,digitalSignature\n\
                                 extendedKeyUsage=clientAuth\n";

/// A certificate that was just issued.
#[derive(Debug, Clone)]
pub struct IssuedCertificate {
    /// Path to the certificate PEM.
    pub path: PathBuf,
    /// `sha256:<hex>` fingerprint.
    pub fingerprint: String,
}

/// Create an ML-DSA certificate authority.
///
/// # Errors
///
/// Returns an error when the name is unsafe, the directory cannot be created,
/// or the CA would overwrite existing material.
pub fn init_ca(dir: &Path, name: &str, days: u32) -> Result<()> {
    validate_ca_name(name)?;
    validate_days(days)?;
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let key = dir.join("ca-key.pem");
    let cert = dir.join("ca.pem");
    if occupied(&key) || occupied(&cert) {
        bail!(
            "refusing to overwrite the existing CA in {} (rotate deliberately)",
            dir.display()
        );
    }

    generate_key(Path::new(SYSTEM_OPENSSL), &key)?;
    let subject = format!("/CN={name}");
    let created = run(Command::new(SYSTEM_OPENSSL)
        .args(["req", "-x509", "-new", "-utf8", "-key"])
        .arg(&key)
        .args(["-days", &days.to_string(), "-subj", &subject])
        .args(["-addext", "basicConstraints=critical,CA:TRUE"])
        .args(["-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        .arg("-out")
        .arg(&cert));
    if let Err(error) = created {
        // A CA key without a certificate would make the next attempt refuse
        // to run.
        cleanup(&[&key, &cert]);
        return Err(error);
    }
    Ok(())
}

/// Issue an ML-DSA server certificate.
///
/// # Errors
///
/// Returns an error when the name or SANs are unsafe, the CA is missing, or
/// OpenSSL fails.
pub fn issue_server(dir: &Path, name: &str, sans: &[String], days: u32) -> Result<()> {
    validate_identity(name)?;
    for san in sans {
        validate_san(san)?;
    }
    validate_days(days)?;
    require_ca(dir)?;

    let key = dir.join("server-key.pem");
    let cert = dir.join("server.pem");
    let csr = dir.join("server.csr");
    let ext = dir.join("server.ext");
    if occupied(&key) || occupied(&cert) {
        bail!("refusing to overwrite the existing server certificate");
    }

    let key_created = std::cell::Cell::new(false);
    let issued = (|| {
        generate_key(Path::new(SYSTEM_OPENSSL), &key)?;
        key_created.set(true);
        let subject = format!("/CN={name}");
        run(Command::new(SYSTEM_OPENSSL)
            .args(["req", "-new", "-key"])
            .arg(&key)
            .args(["-subj", &subject, "-out"])
            .arg(&csr))?;

        fs::write(&ext, server_extensions(name, sans))
            .with_context(|| format!("cannot write {}", ext.display()))?;

        sign_csr(Path::new(SYSTEM_OPENSSL), dir, &csr, &ext, &cert, days)
    })();
    finish_issuance(issued, key_created.get(), &key, &cert, &csr, &ext)
}

/// Issue an ML-DSA client certificate with a locally generated key.
///
/// # Errors
///
/// Returns an error when the name is unsafe, the CA is missing, or OpenSSL
/// fails.
pub fn issue_client(dir: &Path, name: &str, days: u32) -> Result<()> {
    validate_identity(name)?;
    validate_days(days)?;
    require_ca(dir)?;

    let key = dir.join(format!("{name}-key.pem"));
    let cert = dir.join(format!("{name}.pem"));
    let csr = dir.join(format!("{name}.csr"));
    let ext = dir.join(format!("{name}.ext"));
    if occupied(&key) || occupied(&cert) {
        bail!("refusing to overwrite the existing client certificate for {name}");
    }

    let key_created = std::cell::Cell::new(false);
    let issued = (|| {
        generate_key(Path::new(SYSTEM_OPENSSL), &key)?;
        key_created.set(true);
        let subject = format!("/CN={name}");
        run(Command::new(SYSTEM_OPENSSL)
            .args(["req", "-new", "-key"])
            .arg(&key)
            .args(["-subj", &subject, "-out"])
            .arg(&csr))?;

        fs::write(&ext, CLIENT_EXTENSIONS)
            .with_context(|| format!("cannot write {}", ext.display()))?;

        sign_csr(Path::new(SYSTEM_OPENSSL), dir, &csr, &ext, &cert, days)
    })();
    finish_issuance(issued, key_created.get(), &key, &cert, &csr, &ext)
}

/// Issue a client certificate for a caller-supplied ML-DSA-65 public key.
///
/// The private key is never generated or read by this function. OpenSSL is
/// resolved through `PATH`; prefer [`sign_public_key_with_openssl`] when the
/// caller has an explicit tool path (for example, a versioned OpenSSL that
/// supports ML-DSA).
///
/// # Errors
///
/// Returns an error when the identity is unsafe, the CA is missing, the public
/// key is not ML-DSA-65, the destination exists, or OpenSSL fails.
pub fn sign_public_key(
    dir: &Path,
    name: &str,
    pubkey: &Path,
    days: u32,
    out: Option<&Path>,
) -> Result<IssuedCertificate> {
    sign_public_key_with_openssl(Path::new(SYSTEM_OPENSSL), dir, name, pubkey, days, out)
}

/// Issue a client certificate for a caller-supplied ML-DSA-65 public key using
/// an explicit OpenSSL binary.
///
/// The private key is never generated or read by this function. Every OpenSSL
/// invocation for this operation uses `openssl`, so a service can pin the
/// correct implementation (for example OpenSSL 3.5+ on OpenBSD, where the
/// base-system `openssl` is LibreSSL) without depending on `PATH`.
///
/// # Errors
///
/// Returns an error when the identity is unsafe, the CA is missing, the public
/// key is not ML-DSA-65, the destination exists, or OpenSSL fails.
pub fn sign_public_key_with_openssl(
    openssl: &Path,
    dir: &Path,
    name: &str,
    pubkey: &Path,
    days: u32,
    out: Option<&Path>,
) -> Result<IssuedCertificate> {
    validate_identity(name)?;
    validate_days(days)?;
    require_ca(dir)?;
    require_mldsa65_public_key(openssl, pubkey)?;

    let cert = match out {
        Some(path) => path.to_path_buf(),
        None => dir.join(format!("{name}.pem")),
    };
    if occupied(&cert) {
        bail!(
            "refusing to overwrite the existing client certificate {}",
            cert.display()
        );
    }
    let ext = dir.join(format!(".{name}-{}.ext", std::process::id()));
    if occupied(&ext) {
        bail!("temporary extension file {} already exists", ext.display());
    }

    let subject = format!("/CN={name}");
    write_new_file(&ext, CLIENT_EXTENSIONS)?;

    let serial = match random_serial(openssl) {
        Ok(serial) => serial,
        Err(error) => {
            cleanup(&[&ext]);
            return Err(error);
        }
    };
    let result = run(Command::new(openssl)
        .args(["x509", "-new", "-force_pubkey"])
        .arg(pubkey)
        .args(["-subj", &subject, "-days", &days.to_string(), "-CA"])
        .arg(dir.join("ca.pem"))
        .args(["-CAkey"])
        .arg(dir.join("ca-key.pem"))
        .args(["-set_serial", &serial])
        .args(["-extfile"])
        .arg(&ext)
        .arg("-out")
        .arg(&cert));
    cleanup(&[&ext]);

    if let Err(error) = result {
        cleanup(&[&cert]);
        return Err(error);
    }
    let checked = certificate_uses_public_key(openssl, &cert, pubkey)
        .and_then(|()| fingerprint_with(openssl, &cert));
    match checked {
        Ok(fingerprint) => Ok(IssuedCertificate {
            fingerprint,
            path: cert,
        }),
        Err(error) => {
            cleanup(&[&cert]);
            Err(error)
        }
    }
}

/// Print a human-readable summary of a certificate.
///
/// # Errors
///
/// Returns an error when the certificate cannot be read or parsed.
pub fn describe(cert: &Path) -> Result<String> {
    describe_with(Path::new(SYSTEM_OPENSSL), cert)
}

fn describe_with(openssl: &Path, cert: &Path) -> Result<String> {
    if !cert.exists() {
        bail!("certificate not found: {}", cert.display());
    }
    let summary = run(Command::new(openssl)
        .args(["x509", "-in"])
        .arg(cert)
        .args(["-noout", "-subject", "-issuer", "-dates"]))?;
    let text = run(Command::new(openssl)
        .args(["x509", "-in"])
        .arg(cert)
        .args(["-noout", "-text"]))?;
    render_description(&summary, &text, &fingerprint_with(openssl, cert)?)
}

/// Combine OpenSSL's subject/issuer/date summary and full text dump into the
/// `show` output.
fn render_description(summary: &str, text: &str, fingerprint: &str) -> Result<String> {
    let algorithm = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("Signature Algorithm: "))
        .context("certificate has no signature algorithm")?;

    let mut output = String::new();
    for line in summary.lines() {
        output.push_str(line.trim_end());
        output.push('\n');
    }
    output.push_str(&format!("signature_algorithm={algorithm}\n"));
    output.push_str(&format!("fingerprint={fingerprint}\n"));
    Ok(output)
}

/// Compute the `sha256:<hex>` fingerprint used by the revocation list.
///
/// # Errors
///
/// Returns an error when OpenSSL cannot read the certificate.
pub fn fingerprint(cert: &Path) -> Result<String> {
    fingerprint_with(Path::new(SYSTEM_OPENSSL), cert)
}

fn fingerprint_with(openssl: &Path, cert: &Path) -> Result<String> {
    let output = run(Command::new(openssl).args(["x509", "-in"]).arg(cert).args([
        "-noout",
        "-fingerprint",
        "-sha256",
    ]))?;
    parse_fingerprint(&output)
}

/// Turn `sha256 Fingerprint=AA:BB:...` into `sha256:aabb...`.
fn parse_fingerprint(output: &str) -> Result<String> {
    let value = output
        .split_once('=')
        .map(|(_, value)| value.trim())
        .context("OpenSSL did not print a fingerprint")?;
    let normalized: String = value
        .chars()
        .filter(|c| *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if normalized.len() != 64 || !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("OpenSSL returned an unexpected fingerprint: {value}");
    }
    Ok(format!("sha256:{normalized}"))
}

/// Validate a CA common name.
///
/// # Errors
///
/// Returns an error for empty, overlong, or injection-capable names.
pub fn validate_ca_name(name: &str) -> Result<()> {
    // X.509 limits a common name to 64 characters; OpenSSL refuses more.
    if name.is_empty() || name.chars().count() > 64 {
        bail!("CA name must contain between 1 and 64 characters");
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\' | '+'))
    {
        bail!("CA name contains a character that could inject a subject field");
    }
    Ok(())
}

/// Validate a client or server identity.
///
/// # Errors
///
/// Returns an error for empty, overlong, or unsafe identities.
pub fn validate_identity(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        bail!("identity must contain between 1 and 64 characters");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        bail!("identity may only contain ASCII letters, digits, '.', '-', and '_'");
    }
    if name.starts_with('.') || name.starts_with('-') {
        bail!("identity must not start with '.' or '-'");
    }
    Ok(())
}

/// Refuse a validity period that would issue an already expired certificate.
fn validate_days(days: u32) -> Result<()> {
    if days == 0 {
        bail!("validity must be at least 1 day");
    }
    Ok(())
}

/// Extension file for a server certificate: the name itself plus every
/// additional subject alternative name, without duplicates.
fn server_extensions(name: &str, sans: &[String]) -> String {
    let mut entries = vec![format!("DNS:{name}")];
    if name.parse::<IpAddr>().is_ok() {
        entries.push(format!("IP:{name}"));
    }
    for san in sans {
        if !entries.contains(san) {
            entries.push(san.clone());
        }
    }
    format!(
        "basicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature\n\
         extendedKeyUsage=serverAuth\n\
         subjectAltName={}\n",
        entries.join(",")
    )
}

fn validate_san(san: &str) -> Result<()> {
    let (kind, value) = san
        .split_once(':')
        .context("subject alternative names must look like DNS:name or IP:address")?;
    if kind != "DNS" && kind != "IP" {
        bail!("subject alternative name kind must be DNS or IP");
    }
    if value.is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
    {
        bail!("subject alternative name contains an unsafe character");
    }
    if kind == "IP" && value.parse::<IpAddr>().is_err() {
        bail!("subject alternative name {san} is not an IP address");
    }
    if kind == "DNS" && value.contains(':') {
        bail!("subject alternative name {san} is not a DNS name");
    }
    Ok(())
}

fn require_mldsa65_public_key(openssl: &Path, path: &Path) -> Result<()> {
    let metadata = fs::metadata(path)
        .with_context(|| format!("cannot read the public key {}", path.display()))?;
    if metadata.len() == 0 || metadata.len() > 65_536 {
        bail!(
            "public key {} must be between 1 and 65536 bytes",
            path.display()
        );
    }
    let text = run(Command::new(openssl)
        .args(["pkey", "-pubin", "-in"])
        .arg(path)
        .args(["-noout", "-text"]))
    .with_context(|| format!("cannot parse the public key {}", path.display()))?;
    if !text.contains("ML-DSA-65 Public-Key:") {
        bail!(
            "{} is not an ML-DSA-65 public key; this server requires ML-DSA-65",
            path.display()
        );
    }
    Ok(())
}

fn certificate_uses_public_key(openssl: &Path, cert: &Path, pubkey: &Path) -> Result<()> {
    let embedded = run(Command::new(openssl)
        .args(["x509", "-in"])
        .arg(cert)
        .args(["-pubkey", "-noout"]))?;
    let supplied =
        fs::read_to_string(pubkey).with_context(|| format!("cannot read {}", pubkey.display()))?;
    if normalize_pem(&embedded) != normalize_pem(&supplied) {
        bail!("the issued certificate does not contain the supplied public key");
    }
    Ok(())
}

fn normalize_pem(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

fn write_new_file(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write as _;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(contents.as_bytes())
        .with_context(|| format!("cannot write {}", path.display()))
}

/// A random 128-bit certificate serial number.
///
/// A serial file shared by parallel issuances can be read half-written or
/// hand out one number twice.
fn random_serial(openssl: &Path) -> Result<String> {
    let digits = run(Command::new(openssl).args(["rand", "-hex", "16"]))?;
    parse_serial(&digits)
}

fn parse_serial(output: &str) -> Result<String> {
    let digits = output.trim();
    if digits.len() != 32 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("OpenSSL returned an unusable random serial number");
    }
    Ok(format!("0x{digits}"))
}

fn sign_csr(
    openssl: &Path,
    dir: &Path,
    csr: &Path,
    ext: &Path,
    cert: &Path,
    days: u32,
) -> Result<()> {
    let serial = random_serial(openssl)?;
    run(Command::new(openssl)
        .args(["x509", "-req", "-in"])
        .arg(csr)
        .args(["-CA"])
        .arg(dir.join("ca.pem"))
        .args(["-CAkey"])
        .arg(dir.join("ca-key.pem"))
        .args(["-set_serial", &serial])
        .args(["-days", &days.to_string(), "-extfile"])
        .arg(ext)
        .arg("-out")
        .arg(cert))?;
    Ok(())
}

fn require_ca(dir: &Path) -> Result<()> {
    for file in ["ca.pem", "ca-key.pem"] {
        if !dir.join(file).exists() {
            bail!(
                "{} is not a CA directory: {} is missing (run init-ca first)",
                dir.display(),
                file
            );
        }
    }
    Ok(())
}

/// Whether something is at `path`, including a dangling symlink that a write
/// would follow.
fn occupied(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn generate_key(openssl: &Path, path: &Path) -> Result<()> {
    if occupied(path) {
        bail!("refusing to overwrite {}", path.display());
    }
    run(Command::new(openssl)
        .args(["genpkey", "-algorithm", ALGORITHM, "-out"])
        .arg(path))?;
    restrict_key_permissions(path)?;
    Ok(())
}

#[cfg(unix)]
fn restrict_key_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot restrict permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn restrict_key_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

/// Remove the request files, and on failure the key and certificate too.
///
/// A key without a certificate is useless and would make the next attempt
/// refuse to run. The key and certificate are removed only when this attempt
/// created the key: if key generation itself was refused, the files belong
/// to someone else (a concurrent run) and are left alone.
fn finish_issuance(
    issued: Result<()>,
    key_created: bool,
    key: &Path,
    cert: &Path,
    csr: &Path,
    ext: &Path,
) -> Result<()> {
    if key_created {
        cleanup(&[csr, ext]);
        if issued.is_err() {
            cleanup(&[key, cert]);
        }
    }
    issued
}

fn cleanup(files: &[&Path]) {
    for file in files {
        let _ = fs::remove_file(file);
    }
}

fn run(command: &mut Command) -> Result<String> {
    let output = command
        .output()
        .with_context(|| format!("cannot execute {command:?}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("OpenSSL failed: {}", stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stderr
    )]

    use super::*;

    /// Return whether the system OpenSSL can issue ML-DSA certificates.
    fn require_mldsa() -> bool {
        let available = Command::new("openssl")
            .args(["list", "-signature-algorithms"])
            .output()
            .is_ok_and(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("ML-DSA-65")
            });
        if !available {
            let message = "SKIP: needs OpenSSL with ML-DSA support (OpenSSL >= 3.5)";
            assert!(
                std::env::var_os("IRCD_REQUIRE_PQ_TESTS").is_none(),
                "{message}; IRCD_REQUIRE_PQ_TESTS is set, so skipping is forbidden"
            );
            eprintln!("{message}");
        }
        available
    }

    #[track_caller]
    fn assert_refused<T: std::fmt::Debug>(result: Result<T>, fragment: &str) {
        let error = format!("{:#}", result.unwrap_err());
        assert!(
            error.contains(fragment),
            "expected {fragment:?} in {error:?}"
        );
    }

    /// Install an executable shell script standing in for OpenSSL.
    ///
    /// A child process writes the file: a descriptor open for writing in this
    /// multi-threaded process could leak into a concurrent spawn and make the
    /// script fail with "text file busy".
    #[cfg(unix)]
    fn fake_openssl(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("fake-openssl");
        let written = Command::new("sh")
            .args([
                "-c",
                "printf '#!/bin/sh\\n%s\\n' \"$1\" > \"$2\" && chmod 700 \"$2\"",
                "sh",
            ])
            .arg(body)
            .arg(&path)
            .status()
            .unwrap();
        assert!(written.success());
        path
    }

    /// A directory that passes `require_ca` without holding real credentials.
    fn placeholder_ca() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("ca.pem"), "placeholder").unwrap();
        fs::write(dir.path().join("ca-key.pem"), "placeholder").unwrap();
        dir
    }

    fn public_key(dir: &Path, algorithm: &str) -> PathBuf {
        let key = dir.join(format!("{algorithm}-key.pem"));
        let public = dir.join(format!("{algorithm}-pub.pem"));
        run(Command::new("openssl")
            .args(["genpkey", "-algorithm", algorithm, "-out"])
            .arg(&key))
        .unwrap();
        run(Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&key)
            .args(["-pubout", "-out"])
            .arg(&public))
        .unwrap();
        public
    }

    fn file_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_ca_name_that_is_empty_overlong_or_could_inject_a_subject_field_is_refused() {
        for (name, fragment) in [
            (String::new(), "between 1 and 64"),
            ("x".repeat(65), "between 1 and 64"),
            ("A/O=Evil".to_owned(), "inject a subject field"),
            ("A\\O=Evil".to_owned(), "inject a subject field"),
            ("A+O=Evil".to_owned(), "inject a subject field"),
            ("A\0B".to_owned(), "inject a subject field"),
            ("A\rB".to_owned(), "inject a subject field"),
            ("A\nB".to_owned(), "inject a subject field"),
            ("A\u{7f}".to_owned(), "inject a subject field"),
        ] {
            assert_refused(validate_ca_name(&name), fragment);
        }
        for name in [
            "x",
            "Test CA, Inc. = 1",
            "-dash",
            &"x".repeat(64),
            &"é".repeat(64),
        ] {
            validate_ca_name(name).unwrap();
        }
    }

    #[test]
    fn an_identity_outside_the_safe_grammar_is_refused() {
        for (name, fragment) in [
            (String::new(), "between 1 and 64"),
            ("a".repeat(65), "between 1 and 64"),
            ("../alice".to_owned(), "may only contain"),
            ("/etc/passwd".to_owned(), "may only contain"),
            ("a\\b".to_owned(), "may only contain"),
            ("a b".to_owned(), "may only contain"),
            ("a+b".to_owned(), "may only contain"),
            ("a,b".to_owned(), "may only contain"),
            ("a\0b".to_owned(), "may only contain"),
            ("alice\r".to_owned(), "may only contain"),
            ("alice\n".to_owned(), "may only contain"),
            ("älice".to_owned(), "may only contain"),
            ("..".to_owned(), "must not start"),
            (".hidden".to_owned(), "must not start"),
            ("-out".to_owned(), "must not start"),
        ] {
            assert_refused(validate_identity(&name), fragment);
        }
        for name in ["a", "alice.dev_1-x", "_x", "127.0.0.1", &"a".repeat(64)] {
            validate_identity(name).unwrap();
        }
    }

    #[test]
    fn a_malformed_subject_alternative_name_is_refused() {
        for (san, fragment) in [
            ("", "must look like"),
            ("localhost", "must look like"),
            (":x", "kind must be DNS or IP"),
            ("dns:localhost", "kind must be DNS or IP"),
            ("email:a", "kind must be DNS or IP"),
            ("DNS:", "unsafe character"),
            ("DNS:a,IP:1.2.3.4", "unsafe character"),
            ("DNS:a\nbasicConstraints=CA:TRUE", "unsafe character"),
            ("DNS:a\r", "unsafe character"),
            ("DNS:a\0", "unsafe character"),
            ("DNS:a b", "unsafe character"),
            ("DNS:*.example", "unsafe character"),
            ("DNS:exämple", "unsafe character"),
            ("DNS:a:b", "not a DNS name"),
            ("IP:", "unsafe character"),
            ("IP:localhost", "not an IP address"),
            ("IP:256.0.0.1", "not an IP address"),
            ("IP:1.2.3", "not an IP address"),
            ("IP:::1::", "not an IP address"),
        ] {
            assert_refused(validate_san(san), fragment);
        }
        for san in [
            "DNS:irc.example.org",
            "IP:127.0.0.1",
            "IP:::1",
            "IP:2001:db8::1",
        ] {
            validate_san(san).unwrap();
        }
    }

    #[test]
    fn a_zero_day_validity_is_refused_before_any_file_is_written() {
        assert_refused(validate_days(0), "at least 1 day");
        validate_days(1).unwrap();
        let ca = placeholder_ca();
        let dir = ca.path();
        let before = file_names(dir);
        let fresh = dir.join("fresh");
        assert_refused(init_ca(&fresh, "Test CA", 0), "at least 1 day");
        assert_refused(issue_server(dir, "irc", &[], 0), "at least 1 day");
        assert_refused(issue_client(dir, "alice", 0), "at least 1 day");
        assert_refused(
            sign_public_key(dir, "alice", &dir.join("ca.pem"), 0, None),
            "at least 1 day",
        );
        assert_eq!(file_names(dir), before);
    }

    #[test]
    fn server_extensions_list_every_name_once() {
        let sans = ["DNS:irc", "IP:127.0.0.1", "IP:127.0.0.1"].map(str::to_owned);
        assert!(server_extensions("irc", &sans).ends_with("subjectAltName=DNS:irc,IP:127.0.0.1\n"));
        assert!(
            server_extensions("10.0.0.1", &["IP:10.0.0.1".to_owned()])
                .ends_with("subjectAltName=DNS:10.0.0.1,IP:10.0.0.1\n")
        );
        assert!(server_extensions("irc", &[]).contains("CA:FALSE"));
    }

    #[test]
    fn a_fingerprint_openssl_did_not_print_properly_is_refused() {
        let digest = "AB:".repeat(31) + "AB";
        assert_eq!(
            parse_fingerprint(&format!("sha256 Fingerprint={digest}\n")).unwrap(),
            format!("sha256:{}", "ab".repeat(32))
        );
        for (output, fragment) in [
            (String::new(), "did not print a fingerprint"),
            ("garbage".to_owned(), "did not print a fingerprint"),
            ("x=".to_owned(), "unexpected fingerprint"),
            (format!("x={}", "a".repeat(63)), "unexpected fingerprint"),
            (format!("x={}", "a".repeat(65)), "unexpected fingerprint"),
            (format!("x={}", "g".repeat(64)), "unexpected fingerprint"),
            (format!("x={}", "é".repeat(32)), "unexpected fingerprint"),
        ] {
            assert_refused(parse_fingerprint(&output), fragment);
        }
    }

    #[test]
    fn a_serial_number_that_is_not_128_hexadecimal_bits_is_refused() {
        assert_eq!(
            parse_serial(&format!("{}\n", "0f".repeat(16))).unwrap(),
            format!("0x{}", "0f".repeat(16))
        );
        for output in [
            String::new(),
            "a".repeat(31),
            "a".repeat(33),
            "g".repeat(32),
            "é".repeat(16),
            format!("{}\n{}", "a".repeat(16), "a".repeat(15)),
        ] {
            assert_refused(parse_serial(&output), "unusable random serial number");
        }
    }

    #[test]
    fn a_certificate_dump_without_a_signature_algorithm_is_refused() {
        assert_refused(
            render_description("subject=CN=a", "Certificate:\n", "sha256:00"),
            "no signature algorithm",
        );
        assert_eq!(
            render_description("subject=CN=a \n", "  Signature Algorithm: X\n", "sha256:00")
                .unwrap(),
            "subject=CN=a\nsignature_algorithm=X\nfingerprint=sha256:00\n"
        );
    }

    #[test]
    fn a_directory_missing_either_ca_file_is_not_a_ca_directory() {
        for missing in ["ca.pem", "ca-key.pem"] {
            let ca = placeholder_ca();
            require_ca(ca.path()).unwrap();
            fs::remove_file(ca.path().join(missing)).unwrap();
            let fragment = format!("{missing} is missing");
            assert_refused(require_ca(ca.path()), &fragment);
            assert_refused(issue_client(ca.path(), "alice", 1), &fragment);
            assert_refused(issue_server(ca.path(), "irc", &[], 1), &fragment);
            assert_refused(
                sign_public_key(ca.path(), "alice", Path::new("absent"), 1, None),
                &fragment,
            );
        }
    }

    #[test]
    fn a_ca_directory_path_occupied_by_a_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, "x").unwrap();
        assert_refused(init_ca(&file, "Test CA", 1), "cannot create");
    }

    #[test]
    fn unsafe_names_are_refused_by_every_entry_point_before_files_are_touched() {
        let ca = placeholder_ca();
        let dir = ca.path();
        let before = file_names(dir);
        assert_refused(
            init_ca(&dir.join("new"), "A/B", 1),
            "inject a subject field",
        );
        assert_refused(issue_server(dir, "../x", &[], 1), "may only contain");
        assert_refused(
            issue_server(dir, "irc", &["URI:x".to_owned()], 1),
            "kind must be DNS or IP",
        );
        assert_refused(issue_client(dir, "../x", 1), "may only contain");
        assert_refused(
            sign_public_key(dir, "../x", &dir.join("ca.pem"), 1, None),
            "may only contain",
        );
        assert_eq!(file_names(dir), before);
    }

    #[test]
    fn an_existing_key_or_certificate_is_never_overwritten() {
        for (name, existing) in [
            ("alice", "alice.pem"),
            ("alice", "alice-key.pem"),
            // An account called "ca" must not replace the CA itself.
            ("ca", "ca.pem"),
        ] {
            let ca = placeholder_ca();
            let path = ca.path().join(existing);
            fs::write(&path, "original").unwrap();
            assert_refused(issue_client(ca.path(), name, 1), "refusing to overwrite");
            assert_eq!(fs::read_to_string(&path).unwrap(), "original");
        }
        for existing in ["server.pem", "server-key.pem"] {
            let ca = placeholder_ca();
            fs::write(ca.path().join(existing), "original").unwrap();
            assert_refused(
                issue_server(ca.path(), "irc", &[], 1),
                "refusing to overwrite",
            );
        }
        for kept in ["ca.pem", "ca-key.pem"] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join(kept), "original").unwrap();
            assert_refused(init_ca(dir.path(), "Test CA", 1), "refusing to overwrite");
            assert_eq!(file_names(dir.path()), [kept]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_in_place_of_a_key_is_refused_instead_of_followed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere");
        let key = dir.path().join("ca-key.pem");
        std::os::unix::fs::symlink(&target, &key).unwrap();
        assert_refused(init_ca(dir.path(), "Test CA", 1), "refusing to overwrite");
        assert_refused(
            generate_key(Path::new("openssl"), &key),
            "refusing to overwrite",
        );
        assert!(!target.exists());
    }

    #[test]
    fn a_failed_ca_creation_leaves_no_key_behind_and_can_be_retried() {
        if !require_mldsa() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        assert_refused(init_ca(dir.path(), "Test CA", u32::MAX), "OpenSSL failed");
        assert!(file_names(dir.path()).is_empty());
        init_ca(dir.path(), "Test CA", 1).unwrap();
    }

    #[test]
    fn a_non_ascii_ca_name_is_stored_as_utf8() {
        if !require_mldsa() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        init_ca(dir.path(), "Zürich CA", 1).unwrap();
        let subject = run(Command::new("openssl")
            .args(["x509", "-in"])
            .arg(dir.path().join("ca.pem"))
            .args(["-noout", "-subject", "-nameopt", "utf8,sep_comma_plus"]))
        .unwrap();
        assert!(subject.contains("Zürich CA"), "{subject}");
    }

    #[test]
    fn an_overflowing_validity_leaves_no_credential_behind() {
        if !require_mldsa() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        init_ca(dir.path(), "Test CA", 1).unwrap();
        let public = public_key(dir.path(), "ML-DSA-65");
        let before = file_names(dir.path());
        for days in [9_000_000, u32::MAX] {
            assert_refused(issue_client(dir.path(), "alice", days), "OpenSSL failed");
            assert_refused(issue_server(dir.path(), "irc", &[], days), "OpenSSL failed");
            assert_refused(
                sign_public_key(dir.path(), "alice", &public, days, None),
                "OpenSSL failed",
            );
        }
        assert_eq!(file_names(dir.path()), before);
    }

    #[test]
    fn a_public_key_file_that_is_missing_empty_oversized_or_a_directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let openssl = Path::new("openssl");
        let path = dir.path().join("pub.pem");
        assert_refused(
            require_mldsa65_public_key(openssl, &path),
            "cannot read the public key",
        );
        for size in [0, 65_537] {
            fs::write(&path, vec![b'a'; size]).unwrap();
            assert_refused(
                require_mldsa65_public_key(openssl, &path),
                "between 1 and 65536 bytes",
            );
        }
        // At the limit the size check passes and the content is judged.
        fs::write(&path, vec![b'a'; 65_536]).unwrap();
        assert_refused(
            require_mldsa65_public_key(openssl, &path),
            "cannot parse the public key",
        );
        assert!(require_mldsa65_public_key(openssl, dir.path()).is_err());
    }

    #[test]
    fn a_public_key_of_the_wrong_kind_or_encoding_is_refused() {
        if !require_mldsa() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let openssl = Path::new("openssl");
        let valid = public_key(dir.path(), "ML-DSA-65");
        require_mldsa65_public_key(openssl, &valid).unwrap();

        for algorithm in ["ML-DSA-44", "ML-DSA-87", "ED25519"] {
            assert_refused(
                require_mldsa65_public_key(openssl, &public_key(dir.path(), algorithm)),
                "is not an ML-DSA-65 public key",
            );
        }
        let pem = fs::read_to_string(&valid).unwrap();
        let broken = dir.path().join("broken.pem");
        for contents in [
            pem.as_bytes()[..pem.len() / 2].to_vec(),
            pem.replace("PUBLIC KEY", "CERTIFICATE").into_bytes(),
            pem.replacen('M', "!", 1).into_bytes(),
            vec![0xff, 0xfe, 0x00],
        ] {
            fs::write(&broken, contents).unwrap();
            assert_refused(
                require_mldsa65_public_key(openssl, &broken),
                "cannot parse the public key",
            );
        }
    }

    #[test]
    fn a_private_key_supplied_as_the_public_key_yields_no_certificate() {
        if !require_mldsa() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        init_ca(dir.path(), "Test CA", 1).unwrap();
        public_key(dir.path(), "ML-DSA-65");
        let private = dir.path().join("ML-DSA-65-key.pem");
        // OpenSSL reads the public half of a private key file, so the
        // refusal comes from comparing the issued certificate.
        assert_refused(
            sign_public_key(dir.path(), "alice", &private, 1, None),
            "does not contain the supplied public key",
        );
        assert!(!dir.path().join("alice.pem").exists());
    }

    #[test]
    fn a_certificate_for_another_public_key_is_detected() {
        if !require_mldsa() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let openssl = Path::new("openssl");
        init_ca(dir.path(), "Test CA", 1).unwrap();
        let public = public_key(dir.path(), "ML-DSA-65");
        let cert = sign_public_key(dir.path(), "alice", &public, 1, None)
            .unwrap()
            .path;
        certificate_uses_public_key(openssl, &cert, &public).unwrap();

        let other = public_key(dir.path(), "ED25519");
        assert_refused(
            certificate_uses_public_key(openssl, &cert, &other),
            "does not contain the supplied public key",
        );
        assert_refused(
            certificate_uses_public_key(openssl, &cert, &dir.path().join("absent")),
            "cannot read",
        );
        assert_refused(
            certificate_uses_public_key(openssl, &public, &public),
            "OpenSSL failed",
        );
    }

    #[test]
    fn signing_into_an_existing_or_unwritable_destination_is_refused() {
        if !require_mldsa() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        init_ca(dir.path(), "Test CA", 1).unwrap();
        let public = public_key(dir.path(), "ML-DSA-65");
        let taken = dir.path().join("taken.pem");
        fs::write(&taken, "original").unwrap();
        assert_refused(
            sign_public_key(dir.path(), "alice", &public, 1, Some(&taken)),
            "refusing to overwrite",
        );
        assert_eq!(fs::read_to_string(&taken).unwrap(), "original");

        let orphan = dir.path().join("absent/alice.pem");
        assert_refused(
            sign_public_key(dir.path(), "alice", &public, 1, Some(&orphan)),
            "OpenSSL failed",
        );

        let ext = dir
            .path()
            .join(format!(".alice-{}.ext", std::process::id()));
        fs::write(&ext, "original").unwrap();
        assert_refused(
            sign_public_key(dir.path(), "alice", &public, 1, None),
            "already exists",
        );
        assert_eq!(fs::read_to_string(&ext).unwrap(), "original");
        assert!(!dir.path().join("alice.pem").exists());
    }

    #[test]
    fn a_certificate_file_that_is_missing_or_malformed_cannot_be_described() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert.pem");
        assert_refused(describe(&path), "certificate not found");
        assert_refused(fingerprint(&path), "OpenSSL failed");
        for contents in [
            &b""[..],
            b"not a certificate",
            b"\xff\xfe\x00",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            b"-----BEGIN CERTIFICATE-----\nMIIB",
        ] {
            fs::write(&path, contents).unwrap();
            assert_refused(describe(&path), "OpenSSL failed");
            assert_refused(fingerprint(&path), "OpenSSL failed");
        }
    }

    #[test]
    fn a_new_file_is_never_written_over_an_existing_one_or_into_a_missing_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        write_new_file(&path, "first").unwrap();
        assert_refused(write_new_file(&path, "second"), "cannot create");
        assert_eq!(fs::read_to_string(&path).unwrap(), "first");
        assert_refused(
            write_new_file(&dir.path().join("absent/file"), "x"),
            "cannot create",
        );
        assert!(restrict_key_permissions(&dir.path().join("absent")).is_err());
    }

    #[test]
    fn a_missing_openssl_binary_is_reported() {
        let ca = placeholder_ca();
        let dir = ca.path();
        let absent = dir.join("no-such-openssl");
        let file = dir.join("ca.pem");
        assert_refused(random_serial(&absent), "cannot execute");
        assert_refused(fingerprint_with(&absent, &file), "cannot execute");
        assert_refused(describe_with(&absent, &file), "cannot execute");
        assert_refused(generate_key(&absent, &dir.join("key")), "cannot execute");
        assert_refused(
            sign_csr(&absent, dir, &file, &file, &dir.join("out"), 1),
            "cannot execute",
        );
        assert_refused(
            sign_public_key_with_openssl(&absent, dir, "alice", &file, 1, None),
            "cannot execute",
        );
        assert_eq!(file_names(dir), ["ca-key.pem", "ca.pem"]);
    }

    #[cfg(unix)]
    #[test]
    fn an_openssl_that_fails_or_prints_garbage_is_reported() {
        let ca = placeholder_ca();
        let dir = ca.path();
        let file = dir.join("ca.pem");

        let failing = fake_openssl(dir, "echo 'boom ' >&2; exit 3");
        assert_refused(run(&mut Command::new(&failing)), "OpenSSL failed: boom");
        assert_refused(generate_key(&failing, &dir.join("key")), "boom");

        let garbage = fake_openssl(dir, "echo garbage");
        assert_refused(random_serial(&garbage), "unusable random serial number");
        assert_refused(
            sign_csr(&garbage, dir, &file, &file, &dir.join("out"), 1),
            "unusable random serial number",
        );
        assert_refused(
            fingerprint_with(&garbage, &file),
            "did not print a fingerprint",
        );
        assert_refused(
            sign_public_key_with_openssl(&garbage, dir, "alice", &file, 1, None),
            "is not an ML-DSA-65 public key",
        );
        // Claims success without producing the key it was asked for.
        assert_refused(
            generate_key(&garbage, &dir.join("key")),
            "cannot restrict permissions",
        );
        let binary = fake_openssl(dir, "printf '\\377\\376'");
        assert_eq!(run(&mut Command::new(&binary)).unwrap(), "\u{fffd}\u{fffd}");
    }

    #[cfg(unix)]
    #[test]
    fn a_signing_step_that_fails_midway_leaves_no_certificate_or_extension_file() {
        const KEY_OK: &str = "pkey) echo 'ML-DSA-65 Public-Key:';;";
        const RAND_OK: &str = "rand) echo 00112233445566778899aabbccddeeff;;";
        // `x509 -new ... -out <file>` writes the certificate as its last argument.
        const WRITE_CERT: &str = "for last; do :; done; echo cert > \"$last\"";
        for (steps, fragment) in [
            (
                format!("case \"$1\" in {KEY_OK} rand) echo short;; esac"),
                "unusable random serial number",
            ),
            (
                format!(
                    "case \"$1\" in {KEY_OK} {RAND_OK} x509) {WRITE_CERT}; echo no >&2; exit 1;; esac"
                ),
                "OpenSSL failed: no",
            ),
            (
                format!(
                    "case \"$*\" in *-pubkey*) echo another key;; pkey*) echo 'ML-DSA-65 Public-Key:';; rand*) echo 00112233445566778899aabbccddeeff;; *) {WRITE_CERT};; esac"
                ),
                "does not contain the supplied public key",
            ),
            (
                format!(
                    "case \"$*\" in *-pubkey*) echo placeholder;; *-fingerprint*) echo x=1;; pkey*) echo 'ML-DSA-65 Public-Key:';; rand*) echo 00112233445566778899aabbccddeeff;; *) {WRITE_CERT};; esac"
                ),
                "unexpected fingerprint",
            ),
        ] {
            let ca = placeholder_ca();
            let tools = tempfile::tempdir().unwrap();
            let openssl = fake_openssl(tools.path(), &steps);
            let public = ca.path().join("ca.pem");
            assert_refused(
                sign_public_key_with_openssl(&openssl, ca.path(), "alice", &public, 1, None),
                fragment,
            );
            assert_eq!(
                file_names(ca.path()),
                ["ca-key.pem", "ca.pem"],
                "{fragment}"
            );
        }
    }

    #[test]
    fn a_failed_issuance_removes_only_files_this_attempt_created() {
        for (failed, key_created, expected) in [
            (false, true, &["cert", "key"][..]),
            (true, true, &[]),
            (true, false, &["cert", "csr", "ext", "key"]),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let [key, cert, csr, ext] =
                ["key", "cert", "csr", "ext"].map(|name| dir.path().join(name));
            for file in [&key, &cert, &csr, &ext] {
                fs::write(file, "x").unwrap();
            }
            let issued = if failed {
                Err(anyhow::anyhow!("signing failed"))
            } else {
                Ok(())
            };
            let result = finish_issuance(issued, key_created, &key, &cert, &csr, &ext);
            assert_eq!(result.is_err(), failed);
            assert_eq!(file_names(dir.path()), expected);
        }
    }
}
