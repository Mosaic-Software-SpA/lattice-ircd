# Reporting a security vulnerability

Do **not** open a public issue, discussion, or pull request for a vulnerability.
Use one of the private channels below.

## Preferred: GitHub private vulnerability reporting

Open a private advisory:

<https://github.com/Mosaic-Software-SpA/lattice-ircd/security/advisories/new>

This keeps the report, reproduction, and discussion private until a coordinated
disclosure.

## Encrypted email

If private advisories are unavailable, email **cassidy@marble.sh** with an
OpenPGP-encrypted report. Send only the encrypted attachment; do not put details
in the subject or in an unencrypted message.

### Verify the key first

The public key bundle is in this repository at
[`docs/security/cassidy-marble.asc`](cassidy-marble.asc). It contains historical
keys, so select the current primary key by **full fingerprint**, not by email
address.

Current primary key:

```text
C955 8BA1 A9A3 33C5 ECE0  6D98 5335 F9AC 431B C24B
```

Key ID: `5335F9AC431BC24B`

Signing subkey: `DDC0 1924 155C 9172`
Encryption subkey: `4119 E5D4 CE06 157A`

Verify the fingerprint through a second channel you already trust (for example,
a signed message from the maintainer, the repository's signed tag, or an
in-person exchange). Do not trust a keyserver copy on its own. Historical keys
in the bundle (`B7DA55214D8C5232` and `37BFBCEACEC66518`) must not be used for a
new report.

### Import and encrypt

```bash
curl -fsSL \
  https://raw.githubusercontent.com/Mosaic-Software-SpA/lattice-ircd/main/docs/security/cassidy-marble.asc \
  -o cassidy-marble.asc

gpg --show-keys --with-fingerprint cassidy-marble.asc
# Confirm the primary fingerprint is C955 8BA1 A9A3 33C5 ECE0 6D98 5335 F9AC 431B C24B

gpg --import cassidy-marble.asc

$EDITOR report.txt
gpg --encrypt --armor \
  --recipient C9558BA1A9A333C5ECE06D985335F9AC431BC24B \
  --output report.asc report.txt

rm report.txt
# Attach report.asc to an email to cassidy@marble.sh
```

Use the full fingerprint in `--recipient`; the bundle has several identities
with the same email address. GnuPG selects the encryption subkey from the
current primary key.

## What to include

- affected version, tag, or commit;
- whether the build is source, AUR, or a prebuilt release;
- impact and the security invariant you believe is broken;
- reproduction steps or a proof of concept;
- platform, Rust version, OpenSSL version, and relevant configuration;
- whether the issue is already public and any disclosure deadline.

Use test certificates and synthetic messages. Do **not** send private keys,
operator passwords, live client certificates, or real message contents. If a
secret may have leaked, rotate it first and say so in the report.

## What to expect

Reports are acknowledged as soon as possible through the private channel. The
maintainer will confirm scope, discuss a fix and regression test, and coordinate
disclosure. Please do not publish details before a fix or mitigation is
available.

## Scope reminders

The transport is TLS 1.3 with `X25519MLKEM768` and mandatory ML-DSA-65 mutual
TLS. Reports about a deliberate configuration change that weakens the security
invariants in `SECURITY.md` are welcome, but an intentionally insecure test
configuration is not a vulnerability by itself.
