# GitHub repository setup

Commands for `Mosaic-Software-SpA/lattice-ircd`. Run them as a repository
administrator after `gh auth login`.

## Authenticate

```bash
gh auth refresh -h github.com -s repo,workflow,security_events
```

`repo` covers repository administration, `workflow` lets the CLI manage Actions
permissions, and `security_events` is needed for secret-scanning settings.

## Create and push

If the remote repository does not exist yet:

```bash
gh repo create Mosaic-Software-SpA/lattice-ircd \
  --public \
  --description "Post-quantum IRC server with mandatory ML-DSA mutual TLS" \
  --homepage "https://github.com/Mosaic-Software-SpA/lattice-ircd" \
  --disable-wiki \
  --source . \
  --remote origin \
  --push

git push origin --tags
```

`--public` is required for the free secret-scanning and private-vulnerability
features and for AUR source downloads. The repository already exists in the
current setup; skip creation and apply the settings below.

## Repository settings

```bash
gh api --method PATCH repos/Mosaic-Software-SpA/lattice-ircd \
  -F has_issues=true \
  -F has_wiki=false \
  -F has_projects=false \
  -F has_discussions=false \
  -F allow_squash_merge=true \
  -F allow_merge_commit=false \
  -F allow_rebase_merge=true \
  -F allow_auto_merge=true \
  -F delete_branch_on_merge=true
```

## Security features

Enable Dependabot alerts and security updates, and private vulnerability
reporting:

```bash
gh api --method PUT repos/Mosaic-Software-SpA/lattice-ircd/vulnerability-alerts
gh api --method PUT repos/Mosaic-Software-SpA/lattice-ircd/automated-security-fixes
gh api --method PUT repos/Mosaic-Software-SpA/lattice-ircd/private-vulnerability-reporting
```

Enable secret scanning and push protection (public repositories):

```bash
gh api --method PATCH repos/Mosaic-Software-SpA/lattice-ircd --input - <<'JSON'
{
  "security_and_analysis": {
    "secret_scanning": {"status": "enabled"},
    "secret_scanning_push_protection": {"status": "enabled"},
    "secret_scanning_non_provider_patterns": {"status": "enabled"},
    "secret_scanning_validity_checks": {"status": "enabled"}
  }
}
JSON
```

If the API rejects an optional field on your plan, remove that field and retry.
Private repositories require GitHub Advanced Security for secret scanning.

## Code scanning triage

CodeQL default setup scans the `rust` and `actions` languages on `main`, on
pull requests, and weekly. The Rust default suite reports the test fixtures in
`crates/*/tests/` as `rust/hard-coded-cryptographic-value` because a password
literal reaches `hash_password` or `register_with_password`. Those are fake
credentials used to exercise Argon2id; they are not secrets and do not ship.

Dismiss those alerts with the GitHub reason `used in tests` and a comment such
as `Test-only fixture password; not a production credential.` Do not rewrite the
tests to hide the literals from the analyzer, and do not exclude test paths from
analysis: CodeQL must still catch real mistakes there.

```bash
# One alert; the reason is recorded for the audit trail.
gh api --method PATCH \
  repos/Mosaic-Software-SpA/lattice-ircd/code-scanning/alerts/ALERT_NUMBER \
  -f state=dismissed \
  -f dismissed_reason='used in tests' \
  -f dismissed_comment='Test-only fixture password; not a production credential.'
```

The current batch is:

```text
https://github.com/Mosaic-Software-SpA/lattice-ircd/security/code-scanning?query=is%3Aopen+rule%3Arust%2Fhard-coded-cryptographic-value
```

Any alert outside test code is a real finding. Production code must hash only
credentials supplied at runtime; a literal hash or password in
`crates/ircd-core/src/` or `crates/ircd/src/` is a defect to fix, not dismiss.

## Actions permissions

Restrict Actions to GitHub-owned actions plus the SHA-pinned actions this
project uses:

```bash
gh api --method PUT repos/Mosaic-Software-SpA/lattice-ircd/actions/permissions \
  -F enabled=true \
  -f allowed_actions=selected \
  -F sha_pinning_required=true

gh api --method PUT \
  repos/Mosaic-Software-SpA/lattice-ircd/actions/permissions/selected-actions \
  --input - <<'JSON'
{
  "github_owned_allowed": true,
  "verified_allowed": false,
  "patterns_allowed": [
    "dtolnay/rust-toolchain@*",
    "Swatinem/rust-cache@*",
    "taiki-e/install-action@*"
  ]
}
JSON

gh api --method PUT \
  repos/Mosaic-Software-SpA/lattice-ircd/actions/permissions/workflow \
  -f default_workflow_permissions=read \
  -F can_approve_pull_request_reviews=false
```

All third-party actions in this repository must remain pinned to full commit
SHAs; `sha_pinning_required` enforces that.

## Branch protection

The two required checks are the CI job names:

- `gauntlet (OpenSSL 4, PQ tests required)`
- `version and changelog`

```bash
gh api --method PUT \
  repos/Mosaic-Software-SpA/lattice-ircd/branches/main/protection \
  --input - <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": [
      "gauntlet (OpenSSL 4, PQ tests required)",
      "version and changelog"
    ]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": false,
    "required_approving_review_count": 0,
    "require_last_push_approval": false
  },
  "restrictions": null,
  "required_linear_history": true,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "block_creations": false,
  "required_conversation_resolution": true,
  "lock_branch": false,
  "allow_fork_syncing": true
}
JSON
```

`required_approving_review_count` is `0` so a solo maintainer can merge their own
PR; direct pushes and force pushes are still blocked. When a second maintainer
joins, raise it to `1` and decide whether to relax `enforce_admins`.

The repository currently has unsigned commits. Do not enable required commit
signatures until the history and future commits are signed:

```bash
# Optional, after re-signing:
gh api --method POST \
  repos/Mosaic-Software-SpA/lattice-ircd/branches/main/protection/required_signatures
```

## Protect release tags

```bash
gh api --method POST repos/Mosaic-Software-SpA/lattice-ircd/rulesets --input - <<'JSON'
{
  "name": "protect-release-tags",
  "target": "tag",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "include": ["refs/tags/v*"],
      "exclude": []
    }
  },
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"}
  ]
}
JSON
```

This prevents deleting or force-updating release tags. Create a **new** version
tag for a release fix; do not move a protected tag.

## Verify

```bash
gh api repos/Mosaic-Software-SpA/lattice-ircd \
  | jq '{private, has_issues, has_wiki, security_and_analysis}'
gh api repos/Mosaic-Software-SpA/lattice-ircd/branches/main/protection \
  | jq '{required_status_checks, enforce_admins, required_linear_history}'
gh api repos/Mosaic-Software-SpA/lattice-ircd/rulesets \
  | jq '.[] | {name, target, enforcement}'
```

Pair these settings with `SECURITY.md` and `docs/security/reporting.md`: private
vulnerability reporting should be enabled before the repository accepts public
reports.
