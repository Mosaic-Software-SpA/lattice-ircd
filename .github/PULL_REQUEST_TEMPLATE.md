## Summary

<!-- What changes, and which security invariant or user-visible behaviour it affects. -->

## Security review

- [ ] No security invariant in `CONTRIBUTING.md` is weakened; any change is covered by an ADR.
- [ ] Untrusted input remains bounded before allocation.
- [ ] Failure modes are fail-closed; no control silently disables on error.
- [ ] No credentials, message bodies, or private keys are logged or committed.
- [ ] New dependencies are justified and pass `cargo deny check`.
- [ ] Security-relevant reports use the private channel in `SECURITY.md`, not this PR.

## Validation

Paste the commands and their exit status. All must pass locally, in this order:

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] `cargo nextest run --all-features` (PQ tests ran, not skipped)
- [ ] `cargo test --doc --all-features`
- [ ] `cargo llvm-cov nextest --all-features --fail-under-lines 80`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`
- [ ] `cargo deny check`
- [ ] `cargo build --release`
- [ ] `scripts/reproducible-build.sh` for release-affecting changes

## Release

- [ ] Workspace version bumped.
- [ ] `CHANGELOG.md` updated.
- [ ] AUR `pkgver` and source checksum updated if the release tarball changed.
