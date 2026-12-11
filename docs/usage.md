# gh-config-cli Usage Guide

This guide provides detailed instructions and examples for using `gh-config-cli` to manage your GitHub organization.

Organization sync reads current roles and team permissions before applying
changes, so matching values cause no writes. All organization API calls are
serialized, with at least one second between writes. Rate-limited responses
are retried up to three times using `Retry-After`, the primary rate-limit reset
time, or waits of 60, 120 and 240 seconds when neither is available. Other
authorization failures stop immediately; exhausted retries return an error.

---

## Available Commands

| Command                                 | Description                                                                                  |
|------------------------------------------|----------------------------------------------------------------------------------------------|
| `diff <config.yaml>`                     | Compare your local config file with the current GitHub org state and show differences.       |
| `sync <config.yaml>`                     | Apply your local config to GitHub, creating/updating repos, teams, users, permissions, etc.  |
| `sync <config.yaml> --dry-run`           | Validate your config without making any changes (dry run/preview mode).                      |
| `sync-from-org <config.yaml> [--org <org>]` | Export your current GitHub org state into a config file.                                 |
| `--help`                                 | Show all available options and commands.                                                     |

All commands accept `--token <your-pat>` or the `GITHUB_TOKEN` environment variable for authentication.

---

## Authentication

You can provide your GitHub Personal Access Token (PAT) in two ways:

- As a CLI argument: `--token <your-pat>`
- As an environment variable: `GITHUB_TOKEN=<your-pat>`

---

## Configuration Schema

The configuration file is written in YAML and describes your organization, repositories, teams, users, assignments, and default settings. Below is the schema with all top-level keys and their meanings.

```yaml
org: gitkb                # (string) Name of the GitHub organization

actions:                          # (object, optional) Org Actions workflow settings; absent: left alone
  default_workflow_permissions: read        # (string) read or write: a workflow's default GITHUB_TOKEN permissions
  can_approve_pull_request_reviews: false   # (bool) Whether Actions may create and approve PRs
  approval_policy: all_external_contributors # (optional) all_external_contributors, first_time_contributors, first_time_contributors_new_to_github
  self_hosted_runners:                     # (optional) Repository-level runner admission, separate from groups
    enabled_repositories: selected        # selected or none; unrestricted all is refused
    selected_repositories: [private-repo]  # Existing private repository names; never public repositories

runner_groups:                            # (optional) Only these existing groups are managed
  - name: Default
    allows_public_repositories: false
    restricted_to_workflows: false
    selected_workflows: []

repos:                            # (list) Repository configurations
  - name: my-repo                 # (string) Repository name
    actions:                      # (optional) This repository's workflow-token defaults (each field optional)
      default_workflow_permissions: read
      can_approve_pull_request_reviews: false
    settings:                     # (map) GitHub repo settings from the API mapping (see below)
      allow_merge_commit: false   # (bool) Example setting
      allow_squash_merge: true
      allow_rebase_merge: true
      # ...any supported GitHub repo setting
      allow_auto_merge: true      # (bool) Let PRs merge themselves once required checks pass
      access_level: organization  # (string, private repos only) Who may call this repo's workflows: none, user, organization
    visibility: private           # (string, optional) "public", "private", or "internal" (Enterprise); required for creation
    required_checks:              # (list, optional) Checks a PR to the default branch must pass (ruleset `Require CI`)
      - Unit Tests                # A name: any app may post it
      - {context: "gate / CI gate", app_id: 15368}  # Pinned: only this GitHub App (15368 is GitHub Actions)
    required_checks_bypass:       # (list, optional) The only teams that may merge past required_checks
      - team: core-team           # (string) Team slug
        mode: pull_request        # (string) pull_request (by merging a PR) or always (also direct pushes)
    webhook:                      # (object, optional) This repo's own webhook
      url: "http://example.com"   # (string) Webhook endpoint URL
      content_type: "json"        # (string) Payload content type
      events:                     # (list) Events that trigger the webhook
        - push
        - pull_request
    branch_protections:           # (list, optional) Branch protection rules
      - pattern: main             # (string) Branch name or glob pattern
        enforce_admins: true      # (bool)
        allow_deletions: false    # (bool)
        allow_force_pushes: false # (bool)
  - name: other-repo
    use_default_webhook: true     # (bool, optional) Give this repo default_webhook; a repo can't also have its own webhook

teams:                            # (list) Team configurations
  - name: core-team               # (string) Team name
    members:                      # (list) Usernames belonging to the team
      - alice
      - bob

users:                            # (list) User configurations
  - login: alice                  # (string) GitHub username
    role: admin                   # (string) Role in the org ("admin", "member", etc.)

assignments:                      # (list) Team-to-repo permission assignments
  - repo: my-repo                 # (string) Repository name
    team: core-team               # (string) Team name
    permission: admin             # (string) Permission ("admin", "write", "read")

default_webhook:                  # (object, optional) Webhook of repos with use_default_webhook
  url: "http://default.com"
  content_type: "json"
  events:
    - push

default_labels:                   # (list, optional) Labels every listed repo gets; sync never deletes one
  - name: ok-to-test
    color: "0e8a16"               # (string) six hex digits, no "#"
    description: Run CI on this PR # (string, optional)

default_branch_protections:       # (list, optional) Default branch protection rules
  - pattern: main
    enforce_admins: true
    allow_deletions: false
    allow_force_pushes: false
```

### Notes

- All fields marked as "optional" can be omitted.
- The `settings` map under each repo takes the repository fields in gh-config's API mapping (see [Extensible Schema](#extensible-schema-and-advanced-usage)).
- Any other key is an error: every command refuses the config before contacting GitHub and names the file, where the key is (e.g. `repos[3].archived`) and the keys allowed there.

---

## Commands and Examples

### Show Diff

Compare your local config file with the current GitHub org state.

```bash
gh-config --token <your-pat> diff config.yaml
# or
GITHUB_TOKEN=<your-pat> gh-config diff config.yaml
```

---

### Apply Changes (Sync)

Apply your local config to GitHub, creating/updating repos, teams, permissions, etc.

```bash
gh-config --token <your-pat> sync config.yaml
# or
GITHUB_TOKEN=<your-pat> gh-config sync config.yaml
```

---

### Dry Run (Validation)

Validate your config without making any changes.

```bash
gh-config --token <your-pat> sync config.yaml --dry-run
# or
GITHUB_TOKEN=<your-pat> gh-config sync config.yaml --dry-run
```

It prints every webhook it would create or update, by repo, showing the URL's host rather than the whole URL:

```text
[Dry Run] Would create webhook on gitkb/my-repo: example.com, content_type json, events ["pull_request", "push"]
```

---

### Generate Config from GitHub Org

Export your current GitHub org state into a config file.

```bash
gh-config --token <your-pat> sync-from-org config.yaml --org gitkb
# or
GITHUB_TOKEN=<your-pat> gh-config sync-from-org config.yaml --org gitkb
```

---

## Extensible Schema and Advanced Usage

A repo's `settings` take any field of GitHub's repository endpoints that is in gh-config's API mapping: an endpoint under `/repos/{owner}/{repo}` that needs nothing but the repo's name. A key that would write the org, a user or anything else is refused.

- The tool uses a mapping generated from the GitHub OpenAPI spec to translate config keys to API endpoints and payloads.
- To add a new setting, just add the field to your config. If it's present in the mapping, it will be managed automatically; if it isn't, every command refuses the config and names the setting.
- To update the mapping, run `cargo xtask gen-api-mappings --fetch` to fetch the latest API spec and regenerate the mapping (without `--fetch` it regenerates from the pinned spec in `mappings/`).

### Troubleshooting

- If a setting is refused as unknown, check that the config key matches the GitHub API field name; if it does, update the mapping as described above.
- For advanced troubleshooting, see [Architecture Overview](./architecture.md).

---

## Help

Run:

```bash
gh-config --help
```

to see all available options and commands.

---

## See also

- [Creating a PAT](./pat-setup.md)
- [GitHub Actions examples](./ci-examples.md)
- [Configuration schema](../README.md#configuration)
- [Architecture Overview](./architecture.md)

### Actions security drift guard

`gh-config diff config.yaml --security-only` reads explicitly declared Actions security policies plus admission state required for guarded creation and visibility transitions. Reading an omitted policy for safety does not manage or write that policy. Exit codes are **0** for a match, **1** for drift, and **2** for API, authentication, or validation errors. It performs no writes. Use it before automatic configuration import; any nonzero result needs attention.

Security fields are persisted intent: `sync-from-org` preserves the file's declared organization Actions settings, named runner groups, and per-repository workflow defaults. It never silently imports a weaker live policy over them. Both ordinary `diff` and the security-only guard still compare against live policy.

Omitted security blocks leave those settings unmanaged. Public creation and guarded visibility transitions still read repository-runner admission; an unreadable policy prevents those operations. Explicit `runner_groups: []` inventories every existing group as unmanaged drift; an absent block does not inspect groups. Unlisted groups are reported and left unchanged, including new vendor-created groups. A missing or inherited/read-only group is refused rather than recreated or changed. This tool does not change group membership or repository access lists.

Runner admission selects existing private repositories by name and resolves their current IDs through GitHub. Unknown repositories, public selections, and selections that this config makes public fail before any writes. When this config publishes an existing private repository, it must first remove that repository from admission; an admission write failure prevents the visibility change. A matching policy does not rewrite the allowlist. Repository-level runners remain a separate access boundary from organization runner groups.

Changing `all` admission to `selected` requires GitHub's policy write before its allowlist write; these are sequential GitHub API writes, not an atomic transaction. Existing private CI may wait for new runner registration until the allowlist is installed. Any write error stops the command. Earlier successful writes are not rolled back: for example, a newly installed private runner allowlist remains in effect if a later fork-approval update fails. A failed admission removal still stops publication. New repositories must be created before they can enter an explicit runner allowlist. An allowlisted repository made public outside this tool will be rejected at the next validation; enforce the visibility transition through reviewed configuration and monitor the security guard.

Read permissions: organization administration for fork approval/repository-runner policy and organization self-hosted runners for runner groups; repository administration for per-repository token defaults. Apply needs the corresponding write permissions. Do not grant these to untrusted PR execution.

Each field of `repos[].actions` is optional. For example, `actions: {can_approve_pull_request_reviews: false}` changes that repository's approval permission while preserving its current default token permission. Omitted fields are not written or compared, and `actions: {}` is unmanaged.

Selected-repository validation uses one paginated organization repository inventory, rather than a detail request for every selected repository. Every selected name must still resolve to exactly one live private repository. API reads and writes have a 10-second connection timeout and 60-second total request timeout; existing bounded GitHub rate-limit retries and cooldowns remain in effect.

Repository names are unique ignoring case. Do not mix `repos[].actions` with legacy workflow-token fields under the same repository's `settings`; ambiguous policy is rejected before planning. Where organization defaults are also declared, repository defaults cannot request broader permissions. Organization defaults are written before dependent repository policies.

A repository declaring workflow-token policy must already exist and be visible in the authenticated organization inventory. GitHub returns 404 for inaccessible private repositories too, so neither a 404 nor an inventory omission proves absence. Both sync and the security guard refuse unverifiable managed repositories before any writes (the guard returns exit 2). Create a new repository first without workflow-token policy, then declare its `actions` after creation. Plain non-public repository creation remains supported. Public creation additionally requires readable, safe repository-runner admission even when Actions policy is omitted. An archived repository whose workflow defaults need changing must explicitly set `settings.archived: false`; policy is applied only after successful unarchive. Existing security settings are still read during preflight. Runner admission remains restricted to repositories that already exist and are private.

Repository policy lookup/export matches GitHub's case-insensitive names. Runner-group `selected_workflows` are compared only when `restricted_to_workflows` is true; GitHub may retain an inactive list when restrictions are disabled, and that ignored list is not security drift.
A declared repository with workflow-token policy also remains in an export when it is missing from the live organization inventory, preserving pending creation or a deleted repository's explicit policy instead of silently dropping that intent.

Top-level `repos[].visibility` remains creation-only: it does not publish an existing private repository. Nevertheless, an explicitly selected repository declaring top-level `visibility: public` is a conflict for the selected-private admission policy and fails preflight. Correct that declaration to `private` or remove the repository from runner admission. Actual updates through `settings.visibility` or `settings.private` continue to require prior admission removal.

Repository names and rename targets through `settings.name` must be literal names using letters, digits, `.`, `_`, or `-`, without URL encoding or paths. A rename target cannot also name another configured repository or another rename target (ignoring case). Perform a rename and subsequent operations under its new name in separate syncs, so preflight validates the repository identity that each operation will actually affect. Standalone and case-only renames remain supported.

Legacy repository `settings.default_workflow_permissions` and `settings.can_approve_pull_request_reviews` are normalized into the same typed `actions` policy when loading configuration, so sync, drift, and export all enforce them. Do not mix legacy and `actions` declarations. Permissive repository requests are checked against the live organization ceiling when organization `actions` is omitted; omitted organization defaults are never written by sync. Export leaves them omitted when importing the live defaults would contradict retained repository intent; compatible defaults and new exports retain the existing import behavior. A completed rename is resolved through authenticated canonical metadata before moving security intent; missing or unreadable declarations remain retained.

Declaring organization `approval_policy` also verifies and enforces that exact effective policy on every current active public repository, including repositories not listed under `repos`. A matching organization setting does not conceal weaker repository overrides. Archived public repositories are included when explicitly unarchived; private/internal repositories are not queried through the public fork-approval endpoint. Any unreadable effective public policy is a verification error. This requires repository administration read/write access across that public scope.

Public creation/publication is refused while declared fork approval cannot be verified on the future public repository. Use a separate reviewed transition with Actions disabled while publishing, configure and verify the effective approval policy, then re-enable Actions and reconcile configuration. Do not publish with a weak approval policy enabled and rely on a later sync to fix it.

Selected runner admission requires explicit live and intended `private` visibility; `internal` is not private. Publication checks verify the repository still belongs to the configured organization and skip repositories that remain archived. Missing archive/visibility metadata is resolved before a managed write rather than assuming a permissive state. Exports retain an explicit unarchive opt-in needed by retained workflow policy. Before organization workflow defaults become more permissive, sync pins explicit narrower repository fields under the old ceiling; a failed guard write prevents relaxation. It then applies and verifies the final repository policies after the organization update. Archived repositories needing these guards must be unarchived in a separate sync first.

Ordinary diff and the security guard share effective public approval scope, including verified renamed-repository aliases explicitly being unarchived. Ordinary diff reports weaker overrides and unread policy as unresolved live state; the security guard retains its distinct verification-error exit code. A weaker effective approval policy is written before an archived repository is activated, including activation through a verified same-organization alias. If GitHub refuses that policy write while archived, sync stops without unarchiving; use a separately reviewed Actions-disabled transition instead.

Creation visibility is explicit: `public`, `private`, or Enterprise `internal`; unknown or malformed top-level/settings visibility is rejected. A missing or inaccessible repository cannot use an unspecified creation visibility to plan a public transition. Every new public phase is guarded, including direct public creation, private/internal-to-public transitions, and public creation followed by narrowing. Private-to-internal transitions keep the existing admission guard. Existing repository declarations retain creation-only top-level visibility semantics.

Before a guarded creation POST, sync reads back admission after applying any declared policy. The new name must be excluded, and declared admission must match the live readback. An update failure, unreadable policy, or mismatching readback leaves the repository uncreated. Dry-run previews the validated plan without pretending its unapplied changes are live. Repository-runner admission remains separate from organization runner groups and third-party provisioner scope.

Ordinary diff also verifies that declared and live runner selections resolve to existing private repositories. Internal, missing, inaccessible, or unverifiable selections are unresolved live state, even when the selected names match. Runner-group workflow fields may be omitted for unrestricted groups; a restricted managed group must return its workflow list, and malformed values remain verification errors.

Ordinary diff shows live admission removals independently of the configured future visibility, and treats duplicate runner-group names as unresolved. Export records explicit repository visibility, including Enterprise `internal`, using repository detail when inventory omits it; an ambiguous private/internal boolean alone is not enough to replace the file.

Repository workflow-token permission increases apply only after the repository settings update succeeds, including allowed-actions and selected-action restrictions. Before relaxing organization defaults, runtime visibility prerequisites are verified from repository detail and reconciled with inventory, and explicitly managed Actions controls must already match their live endpoints. Establish mismatching restrictions in a separate sync first. Creation admission readback compares preflight-validated repository IDs; a rename performed earlier in the same sync does not invalidate an unchanged selection, and the new name must still be excluded. Public security-snapshot checks validate and normalize their supplied configuration just like file-based checks.

When export retains a declared permissive repository or organization workflow policy, it also retains restrictive runtime visibility and explicitly managed Actions controls: `enabled`, `allowed_actions`, `github_owned_allowed`, `verified_allowed`, `patterns_allowed`, and `access_level`. Matching controls remain persisted intent. These dependencies follow verified aliases and retain explicit unarchive settings. Top-level creation visibility and unrelated repository settings keep their live-state export behavior. Malformed Actions settings are rejected before export reads or replaces the file.

Actions prerequisites bind to canonical repository IDs before archive exemptions; separate old/current-name rows cannot hide an unarchive of the same repository. Ordinary diff and apply read managed Actions controls from their authoritative endpoints. Matching settings produce neither false drift nor repeated writes. Selected-action patterns compare as sets, and a changed permissions request preserves explicitly managed sibling fields plus GitHub's required `enabled` value. Unreadable controls remain unresolved. Enterprise internal visibility does not match a request to make a repository private.

GitHub's selected-actions endpoint requires an existing `allowed_actions: selected` policy. During an apply transition from another mode, the prior selected settings remain unknown: sync changes the mode, writes the explicitly declared selected settings, then increases workflow permissions. A refused mode or selected-settings write blocks that increase. Diff does not claim a match for unreadable pre-transition selected settings; organization permission expansion still requires the complete profile to converge in a prior sync. See the [GitHub endpoint contract](https://docs.github.com/en/rest/actions/permissions#get-allowed-actions-and-reusable-workflows-for-a-repository).

Selected-action fields cannot be paired with an explicit `all` or `local_only` target. If GitHub omits the optional current `allowed_actions` field, apply and dry-run can establish an explicit target without treating the missing value as a match; verification remains strict. During public-to-private/internal narrowing, workflow access is unknown until the visibility change, so an explicit access restriction is applied afterward and before any workflow permission increase. Invalid access observations remain unresolved during export and cannot replace valid declarations with an unsupported value.

The selected-actions response also has optional fields. An omitted field stays unknown during apply and its explicit declaration is written before broader permissions; verify/diff does not infer a matching default. Invalid present values and unreadable responses remain errors.

Selected runner membership is verified against authenticated inventory by both ID and canonical name before projecting policy into names. Conflicting, missing, or ambiguous identities are errors in planning/security diff and unresolved in ordinary diff. Identity verification does not require a held selection to be private; an unsafe public selection can still be removed. Desired selections retain the separate private-only validation.

Held and desired runner identities use the same authenticated inventory within each operation. Ordinary diff/export reuse the inventory they already fetched; publication binds its detail ID/name to that snapshot, and creation still performs a fresh pre-creation readback. GitHub Enterprise Cloud's `access_level: enterprise` is accepted for declaration, import and revocation, following the [Enterprise endpoint contract](https://docs.github.com/en/enterprise-cloud@latest/rest/actions/permissions#set-the-level-of-access-for-workflows-outside-of-the-repository).

Both held and desired selections require a positive, unique ID and canonical name. An empty current selection does not waive validation of a desired ID that appears in contradictory or duplicate inventory rows.

Enterprise internal repositories require an explicit `visibility: private` PATCH when `settings.private: true` narrows them; their existing `private: true` metadata does not prove private visibility. Inventory and detail responses must agree on available repository identity and privacy evidence before export or selected-runner validation accepts them. Organization permission-expansion preflight also protects narrowing rows without a repository Actions block; ordinary private creation remains supported.

Visibility prerequisites of retained permissive policies also follow ID-verified repository aliases during export, including organization-only policy declarations. Missing or unreadable declarations remain retained under their original names; export does not infer an alias from a desired rename target, and conflicting identity or privacy evidence leaves the original file unchanged.

Declared fork approval independently enumerates public repository metadata without credentials at the configured API base, following bounded pagination, then reads every active public repository policy with the configured token. This covers public repositories omitted by an installation-scoped authenticated inventory. Missing coverage, inconsistent inventory evidence, or an unreadable active policy is a verification error; it is never treated as an empty or matching scope. Repositories proven to remain archived are inactive unless explicitly unarchived. Organization workflow-default expansion uses the same stay-archived decision for visibility prerequisites.

Private/internal `patterns_allowed` restrictions require a verified Enterprise organization plan at the visibility where they will apply. Sync verifies support before writing repository settings or increasing workflow permissions, including public-to-private changes; diff treats unsupported or unverifiable patterns as unresolved. Public-only patterns do not need a plan lookup. GitHub App credentials managing nonpublic patterns need the optional `Organization plan` read permission; owner OAuth/classic credentials need `admin:org` to read full organization details. See [pattern applicability](https://docs.github.com/en/enterprise-cloud@latest/rest/actions/permissions#set-allowed-actions-for-a-repository) and [organization plan visibility](https://docs.github.com/en/rest/orgs/orgs#get-an-organization).

Sync uses its mode-aware settings reader for workflow access. Ordinary diff reuses the validated access observation from its live import, including an unresolved observation, so it does not issue a second access request or mistake retained declarations for observed state.

Pattern applicability is verified before creation previews/POSTs and before an explicit unarchive, using runtime visibility declarations over creation visibility. For an existing repository, sync reads managed Actions controls before unarchiving and reuses that validated observation for the subsequent settings update. A refused or malformed access read leaves an archived repository archived; this retains one access read per normal operation. Repositories that stay archived remain untouched.

A successful nonpublic-pattern plan verification is retained only for that creation operation and organization. Post-creation settings reads reuse this proof without refetching the organization plan, while repository metadata and Actions settings are still read after creation. Unrelated operations and organizations get a fresh verification.

Workflow-access validation and the settings reader share validated live visibility evidence: `private: false` identifies public repositories even when optional `visibility` is absent. Non-`none` sharing on a repository that remains public, or whose final visibility cannot be verified, is rejected before unarchive, including dry-run. Explicit nonpublic transitions remain supported and apply visibility before sharing. Malformed or contradictory visibility evidence is rejected.

Archive observations are tied to canonical repository identities and reconciled across inventory, detail, alias resolution and the fresh apply read. Contradictory known values fail before publication, malformed/null fields are rejected, and missing evidence remains unresolved. A single verified public-transition decision controls both runner admission and the fork-approval staging guard; private-to-internal transitions remain distinct. Archive exemptions require verified ownership and a repository that remains archived. A requested archive-at-end does not exempt an active publication. Ordinary diff/export reuse their initial authenticated archive snapshot, enriched by detail reads, for approval-only policies as well as runner admission.

Verified alias observations remain available to effective fork-approval and runner-admission checks, including ordinary diff/export. Boolean privacy and exact visibility are accumulated together by repository ID across inventory, alias, canonical-detail and imported observations. Conflicting evidence fails before archive exemptions, runner admission or policy transfer; missing exact visibility may be completed by a consistent detail read, but a Boolean nonpublic flag alone never proves selected-private admission. Export binds retained policy to the imported positive repository ID before resolving aliases or replacing the file; an unknown or conflicting identity is an error. Repository names are compared without case, and a name cannot acquire a different ID within one operation.


Export previews and ordinary diffs show webhook hosts and redact repository setting values unless they are known boolean or policy-enum fields with valid shapes. This includes passwords, tokens, nested payloads, URLs and action-pattern lists. Setting names remain visible. A changed hidden value produces a value-free notice; complete original values still determine drift. Settings request logs use the same display policy. File export and API requests preserve original values; a redacted preview is not a replacement configuration.

A repository transfer (settings.new_owner) cannot be combined with an increase in its workflow-token permissions or pull-request approval authority. Preflight resolves transfer aliases by canonical repository ID and rejects duplicate declarations of that identity, including separate transfer and workflow-policy rows. An actual workflow increase also requires every transfer row to have a resolved identity: a 404 is not proof of absence or independence. Resolve, create or transfer those repositories in a separate sync first. These refusals occur before any write. Distinct verified repositories and ordinary transfer/create-only configurations remain supported. Source-owner workflow no-ops and reductions retain their behavior and do not prove the destination owner's policy. Export uses the same transfer constraints before retaining workflow intent and replacing the file. Verified no-ops, reductions and independent identities remain exportable; a conflicting increase or unread relevant workflow state leaves the original file untouched. When a positive workflow policy is retained, pending transfer declarations and their team_ids are retained too, even at a current no-op. Later syncs therefore evaluate the same transfer constraints against fresh workflow state. Missing transfer rows remain declared under that policy. Retained transfers also keep explicit runtime visibility/privacy, Actions restrictions and unarchive prerequisites, including when positive workflow intent belongs to another repository. A retained public target omits undeclared workflow sharing imported from the private snapshot; an explicit access_level: none stays declared. Creation-only visibility and nonpublic targets keep their existing import behavior.

Setting and workflow-policy validation errors report safe file/repository context, known fields and expected shapes without supplied values or opaque map keys. Unclassified repository setting names are redacted, with suggestions drawn only from supported schema names. Unknown-field diagnostics outside these credential-capable boundaries retain their existing detail. Malformed runner-group mappings, Boolean fields and workflow lists use fixed schema and row context too. Rename-target errors identify the field and conflicting rows without echoing the supplied target. Raw YAML parsing failures report only the file and numeric parser location when available, including defaults and text inputs; duplicate opaque keys are never quoted. File-open and stream-read failures retain their I/O diagnostics. Generated output passes the local archive and Actions-setting checks before preview or file replacement. Invalid export declarations leave the original file unchanged.
