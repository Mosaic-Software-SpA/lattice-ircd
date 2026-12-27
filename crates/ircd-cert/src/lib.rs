//! Certificate authority and certificate issuance for `ircd`.
//!
//! The library deliberately shells out to the system OpenSSL with argument
//! arrays (never a shell string). OpenSSL 4.x is required for ML-DSA support.
//! Private keys are created with owner-only permissions.

#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Algorithm used for the CA, server, and client keys.
pub const ALGORITHM: &str = "ML-DSA-65";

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
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let key = dir.join("ca-key.pem");
    let cert = dir.join("ca.pem");
    if key.exists() || cert.exists() {
        bail!(
            "refusing to overwrite the existing CA in {} (rotate deliberately)",
            dir.display()
        );
    }

    generate_key(&key)?;
    let subject = format!("/CN={name}");
    run(Command::new("openssl")
        .args(["req", "-x509", "-new", "-key"])
        .arg(&key)
        .args(["-days", &days.to_string(), "-subj", &subject])
        .args(["-addext", "basicConstraints=critical,CA:TRUE"])
        .args(["-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        .arg("-out")
        .arg(&cert))?;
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
    require_ca(dir)?;

    let key = dir.join("server-key.pem");
    let cert = dir.join("server.pem");
    let csr = dir.join("server.csr");
    let ext = dir.join("server.ext");
    if key.exists() || cert.exists() {
        bail!("refusing to overwrite the existing server certificate");
    }

    let mut entries = vec![format!("DNS:{name}")];
    if name.parse::<std::net::IpAddr>().is_ok() {
        entries.push(format!("IP:{name}"));
    }
    for san in sans {
        if !entries.iter().any(|entry| entry == san) {
            entries.push(san.clone());
        }
    }
    let san_value = entries.join(",");

    let key_created = std::cell::Cell::new(false);
    let issued = (|| {
        generate_key(&key)?;
        key_created.set(true);
        let subject = format!("/CN={name}");
        run(Command::new("openssl")
            .args(["req", "-new", "-key"])
            .arg(&key)
            .args(["-subj", &subject, "-out"])
            .arg(&csr))?;

        fs::write(
            &ext,
            format!(
                "basicConstraints=critical,CA:FALSE\n\
                 keyUsage=critical,digitalSignature\n\
                 extendedKeyUsage=serverAuth\n\
                 subjectAltName={san_value}\n"
            ),
        )
        .with_context(|| format!("cannot write {}", ext.display()))?;

        sign_csr(dir, &csr, &ext, &cert, days)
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
    require_ca(dir)?;

    let key = dir.join(format!("{name}-key.pem"));
    let cert = dir.join(format!("{name}.pem"));
    let csr = dir.join(format!("{name}.csr"));
    let ext = dir.join(format!("{name}.ext"));
    if key.exists() || cert.exists() {
        bail!("refusing to overwrite the existing client certificate for {name}");
    }

    let key_created = std::cell::Cell::new(false);
    let issued = (|| {
        generate_key(&key)?;
        key_created.set(true);
        let subject = format!("/CN={name}");
        run(Command::new("openssl")
            .args(["req", "-new", "-key"])
            .arg(&key)
            .args(["-subj", &subject, "-out"])
            .arg(&csr))?;

        fs::write(
            &ext,
            "basicConstraints=critical,CA:FALSE\n\
             keyUsage=critical,digitalSignature\n\
             extendedKeyUsage=clientAuth\n",
        )
        .with_context(|| format!("cannot write {}", ext.display()))?;

        sign_csr(dir, &csr, &ext, &cert, days)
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
    sign_public_key_with_openssl(Path::new("openssl"), dir, name, pubkey, days, out)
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
    require_ca(dir)?;
    require_mldsa65_public_key(openssl, pubkey)?;

    let cert = match out {
        Some(path) => path.to_path_buf(),
        None => dir.join(format!("{name}.pem")),
    };
    if cert.exists() {
        bail!(
            "refusing to overwrite the existing client certificate {}",
            cert.display()
        );
    }
    let ext = dir.join(format!(".{name}-{}.ext", std::process::id()));
    if ext.exists() {
        bail!("temporary extension file {} already exists", ext.display());
    }

    let subject = format!("/CN={name}");
    let extension = "basicConstraints=critical,CA:FALSE\n\
                     keyUsage=critical,digitalSignature\n\
                     extendedKeyUsage=clientAuth\n";
    write_new_file(&ext, extension)?;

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
    if let Err(error) = certificate_uses_public_key(openssl, &cert, pubkey) {
        cleanup(&[&cert]);
        return Err(error);
    }

    Ok(IssuedCertificate {
        fingerprint: fingerprint_with(openssl, &cert)?,
        path: cert,
    })
}

/// Print a human-readable summary of a certificate.
///
/// # Errors
///
/// Returns an error when the certificate cannot be read or parsed.
pub fn describe(cert: &Path) -> Result<String> {
    if !cert.exists() {
        bail!("certificate not found: {}", cert.display());
    }
    let summary = run(Command::new("openssl")
        .args(["x509", "-in"])
        .arg(cert)
        .args(["-noout", "-subject", "-issuer", "-dates"]))?;
    let text = run(Command::new("openssl")
        .args(["x509", "-in"])
        .arg(cert)
        .args(["-noout", "-text"]))?;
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
    output.push_str(&format!("fingerprint={}\n", fingerprint(cert)?));
    Ok(output)
}

/// Compute the `sha256:<hex>` fingerprint used by the revocation list.
///
/// # Errors
///
/// Returns an error when OpenSSL cannot read the certificate.
pub fn fingerprint(cert: &Path) -> Result<String> {
    fingerprint_with(Path::new("openssl"), cert)
}

fn fingerprint_with(openssl: &Path, cert: &Path) -> Result<String> {
    let output = run(Command::new(openssl).args(["x509", "-in"]).arg(cert).args([
        "-noout",
        "-fingerprint",
        "-sha256",
    ]))?;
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
    if name.is_empty() || name.len() > 128 {
        bail!("CA name must contain between 1 and 128 characters");
    }
    if name
        .chars()
        .any(|c| c.is_control() || c == '/' || c == '\\')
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
    let digits = digits.trim();
    if digits.len() != 32 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("OpenSSL returned an unusable random serial number");
    }
    Ok(format!("0x{digits}"))
}

fn sign_csr(dir: &Path, csr: &Path, ext: &Path, cert: &Path, days: u32) -> Result<()> {
    let serial = random_serial(Path::new("openssl"))?;
    run(Command::new("openssl")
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

fn generate_key(path: &Path) -> Result<()> {
    if path.exists() {
        bail!("refusing to overwrite {}", path.display());
    }
    run(Command::new("openssl")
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
