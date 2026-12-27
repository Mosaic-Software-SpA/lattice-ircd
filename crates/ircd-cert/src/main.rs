//! Command-line interface for the Lattice CA and credential tool.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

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
    /// Issue an ML-DSA client certificate for a public key supplied by the
    /// caller, without ever generating or handling the private key.
    SignPublicKey {
        /// CA directory previously created by `init-ca`.
        #[arg(long)]
        dir: PathBuf,
        /// Client identity, used as CN and as the default output file stem.
        #[arg(long)]
        name: String,
        /// PEM SubjectPublicKeyInfo for an ML-DSA-65 key.
        #[arg(long)]
        pubkey: PathBuf,
        /// Validity in days; short-lived client credentials are recommended.
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// Certificate output path; defaults to `<dir>/<name>.pem`.
        #[arg(long)]
        out: Option<PathBuf>,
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
        Commands::InitCa { dir, name, days } => ircd_cert::init_ca(&dir, &name, days),
        Commands::IssueServer {
            dir,
            name,
            sans,
            days,
        } => ircd_cert::issue_server(&dir, &name, &sans, days),
        Commands::IssueClient { dir, name, days } => ircd_cert::issue_client(&dir, &name, days),
        Commands::SignPublicKey {
            dir,
            name,
            pubkey,
            days,
            out,
        } => {
            let issued = ircd_cert::sign_public_key(&dir, &name, &pubkey, days, out.as_deref())?;
            print_line(&format!("certificate={}", issued.path.display()));
            print_line(&format!("fingerprint={}", issued.fingerprint));
            Ok(())
        }
        Commands::Show { cert } => {
            print_line(ircd_cert::describe(&cert)?.trim_end());
            Ok(())
        }
        Commands::Fingerprint { cert } => {
            print_line(&ircd_cert::fingerprint(&cert)?);
            Ok(())
        }
        Commands::HashPassword => hash_password(),
    }
}

fn hash_password() -> Result<()> {
    let password = rpassword::prompt_password("New operator password: ")
        .context("cannot read the password")?;
    let confirmation = rpassword::prompt_password("Repeat operator password: ")
        .context("cannot read the password confirmation")?;
    print_line(&hash_confirmed_password(&password, &confirmation)?);
    Ok(())
}

fn hash_confirmed_password(password: &str, confirmation: &str) -> Result<String> {
    if password != confirmation {
        anyhow::bail!("passwords do not match");
    }
    ircd_core::auth::hash_password(password).context("cannot hash the password")
}

#[allow(clippy::print_stdout)]
fn print_line(line: &str) {
    println!("{line}");
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use clap::error::ErrorKind;

    use super::*;

    #[test]
    fn malformed_command_lines_are_refused() {
        for (arguments, kind) in [
            (&[][..], ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand),
            (&["destroy-ca"], ErrorKind::InvalidSubcommand),
            (
                &["init-ca", "--dir", "d"],
                ErrorKind::MissingRequiredArgument,
            ),
            (&["show"], ErrorKind::MissingRequiredArgument),
            (
                &["show", "--cert", "c", "--key", "k"],
                ErrorKind::UnknownArgument,
            ),
            (
                &["issue-client", "--dir", "d", "--name", "a", "--days=-1"],
                ErrorKind::ValueValidation,
            ),
            (
                &[
                    "issue-client",
                    "--dir",
                    "d",
                    "--name",
                    "a",
                    "--days=4294967296",
                ],
                ErrorKind::ValueValidation,
            ),
            (
                &["issue-client", "--dir", "d", "--name", "a", "--days=1.5"],
                ErrorKind::ValueValidation,
            ),
        ] {
            let line = std::iter::once(&"ircd-cert").chain(arguments);
            let error = Cli::try_parse_from(line).unwrap_err();
            assert_eq!(error.kind(), kind, "{arguments:?}");
        }
        Cli::try_parse_from(["ircd-cert", "issue-client", "--dir", "d", "--name", "a"]).unwrap();
    }

    #[test]
    fn a_mistyped_or_empty_operator_password_is_refused() {
        for (password, confirmation, fragment) in [
            ("secret", "Secret", "do not match"),
            ("secret", "", "do not match"),
            ("secret", "secret ", "do not match"),
            ("", "", "cannot hash the password"),
        ] {
            let error = hash_confirmed_password(password, confirmation).unwrap_err();
            assert!(error.to_string().contains(fragment), "{error:#}");
        }
        let hash = hash_confirmed_password("secret", "secret").unwrap();
        assert!(hash.starts_with("$argon2id$"));
    }
}
