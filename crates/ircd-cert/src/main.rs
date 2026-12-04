//! Certificate authority and certificate issuance for `ircd`.
//!
//! The tool deliberately shells out to the system OpenSSL with argument
//! arrays (never a shell string). OpenSSL 4.x is required for ML-DSA support.
//! Private keys are created with owner-only permissions.

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Algorithm used for the CA, server, and client keys.
const ALGORITHM: &str = "ML-DSA-65";

#[derive(Debug, Parser)]
#[command(
    name = "ircd-cert",
    version,
    about = "Post-quantum certificate authority and credential issuance for ircd"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create an ML-DSA certificate authority.
    InitCa {
        /// Directory that will hold `ca.pem` and `ca-key.pem`.
        #[arg(long)]
        dir: PathBuf,
        /// Subject common name for the CA.
        #[arg(long)]
        name: String,
        /// Validity in days.
        #[arg(long, default_value_t = 3650)]
        days: u32,
    },
    /// Issue an ML-DSA server certificate for mutual TLS.
    IssueServer {
        /// CA directory previously created by `init-ca`.
        #[arg(long)]
        dir: PathBuf,
        /// Server FQDN, used as CN and as a DNS subject alternative name.
        #[arg(long)]
        name: String,
        /// Additional subject alternative name, e.g. `IP:127.0.0.1`.
        #[arg(long = "san")]
        sans: Vec<String>,
        /// Validity in days.
        #[arg(long, default_value_t = 365)]
        days: u32,
    },
    /// Issue an ML-DSA client certificate for mutual TLS.
    IssueClient {
        /// CA directory previously created by `init-ca`.
        #[arg(long)]
        dir: PathBuf,
        /// Client identity, used as CN and as the output file stem.
        #[arg(long)]
        name: String,
        /// Validity in days; short-lived client credentials are recommended.
        #[arg(long, default_value_t = 90)]
        days: u32,
    },
    /// Print a human-readable summary of a certificate.
    Show {
        /// Certificate in PEM form.
        #[arg(long)]
        cert: PathBuf,
    },
    /// Print only the `sha256:<hex>` fingerprint used by the revocation list.
    Fingerprint {
        /// Certificate in PEM form.
        #[arg(long)]
        cert: PathBuf,
    },
    /// Read an operator password from the terminal and print an Argon2id hash.
    HashPassword,
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Commands::InitCa { dir, name, days } => init_ca(&dir, &name, days),
        Commands::IssueServer {
            dir,
            name,
            sans,
            days,
        } => issue_server(&dir, &name, &sans, days),
        Commands::IssueClient { dir, name, days } => issue_client(&dir, &name, days),
        Commands::Show { cert } => show(&cert),
        Commands::Fingerprint { cert } => {
            print_line(&fingerprint(&cert)?);
            Ok(())
        }
        Commands::HashPassword => hash_password(),
    }
}

fn init_ca(dir: &Path, name: &str, days: u32) -> Result<()> {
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

fn issue_server(dir: &Path, name: &str, sans: &[String], days: u32) -> Result<()> {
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

    generate_key(&key)?;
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

    sign_csr(dir, &csr, &ext, &cert, days)?;
    cleanup(&[&csr, &ext]);
    Ok(())
}

fn issue_client(dir: &Path, name: &str, days: u32) -> Result<()> {
    validate_identity(name)?;
    require_ca(dir)?;

    let key = dir.join(format!("{name}-key.pem"));
    let cert = dir.join(format!("{name}.pem"));
    let csr = dir.join(format!("{name}.csr"));
    let ext = dir.join(format!("{name}.ext"));
    if key.exists() || cert.exists() {
        bail!("refusing to overwrite the existing client certificate for {name}");
    }

    generate_key(&key)?;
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

    sign_csr(dir, &csr, &ext, &cert, days)?;
    cleanup(&[&csr, &ext]);
    Ok(())
}

fn sign_csr(dir: &Path, csr: &Path, ext: &Path, cert: &Path, days: u32) -> Result<()> {
    run(Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(csr)
        .args(["-CA"])
        .arg(dir.join("ca.pem"))
        .args(["-CAkey"])
        .arg(dir.join("ca-key.pem"))
        .args(["-CAcreateserial", "-CAserial"])
        .arg(dir.join("ca.srl"))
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

fn fingerprint(cert: &Path) -> Result<String> {
    let output = run(Command::new("openssl")
        .args(["x509", "-in"])
        .arg(cert)
        .args(["-noout", "-fingerprint", "-sha256"]))?;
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

fn show(cert: &Path) -> Result<()> {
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

    for line in summary.lines() {
        print_line(line.trim_end());
    }
    print_line(&format!("signature_algorithm={algorithm}"));
    print_line(&format!("fingerprint={}", fingerprint(cert)?));
    Ok(())
}

fn hash_password() -> Result<()> {
    let password = rpassword::prompt_password("New operator password: ")
        .context("cannot read the password")?;
    let confirmation = rpassword::prompt_password("Repeat operator password: ")
        .context("cannot read the password confirmation")?;
    if password != confirmation {
        bail!("passwords do not match");
    }
    let hash = ircd_core::auth::hash_password(&password).context("cannot hash the password")?;
    print_line(&hash);
    Ok(())
}

fn validate_ca_name(name: &str) -> Result<()> {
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

fn validate_identity(name: &str) -> Result<()> {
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

#[allow(clippy::print_stdout)]
fn print_line(line: &str) {
    println!("{line}");
}
