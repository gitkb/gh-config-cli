# gh-config-cli

[![CI](https://github.com/gitkb/gh-config-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/gitkb/gh-config-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Releases](https://img.shields.io/github/v/release/gitkb/gh-config-cli)](https://github.com/gitkb/gh-config-cli/releases)

A fast, declarative CLI tool to manage GitHub organization configuration as code, written in Rust.

---

## Table of Contents

- [Features](#features)
- [Why use gh-config-cli?](#why-use-gh-config-cli)
- [Supported Platforms](#supported-platforms)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [GitHub Actions Integration](#github-actions-integration)
- [Local Development](#local-development)
- [Security Considerations](#security-considerations)
- [Contributing](#contributing)
- [License](#license)
- [Documentation](#documentation)
- [Getting Help](#getting-help)
---

## Features

- **Declarative YAML config** for your entire GitHub org: repos, teams, members, permissions, webhooks, branch protections.
- **Diff mode**: See what would change before applying.
- **Dry run**: Validate changes without modifying anything.
- **Sync from org**: Generate a config file from your current GitHub org state.
- **GitHub Apps**: Validate versioned manifests and register org-owned Apps through GitHub's browser approval flow.
- **Cross-platform**: Linux, macOS, Windows.
- **Fast**: Built in Rust.
- **Easy CI integration**: Automate validation and updates.
- **No vendor lock-in**: Open source under MIT license.

---

## Why use gh-config-cli?

Managing GitHub orgs manually or with scattered scripts is error-prone. `gh-config-cli` lets you:

- Version control your org structure.
- Review changes via diffs and pull requests.
- Enforce consistent settings across repos.
- Automate org management in CI/CD.
- Avoid surprises from manual changes.

---

## Supported Platforms

- Linux (x86_64, ARM64)
- macOS (Intel & Apple Silicon)
- Windows

---

## Installation

### Using [UBI](https://github.com/houseabsolute/ubi)

```bash
mkdir -p "$HOME/bin"
curl --silent --location https://raw.githubusercontent.com/houseabsolute/ubi/master/bootstrap/bootstrap-ubi.sh | sh
"$HOME/bin/ubi" --project gitkb/gh-config-cli --exe gh-config --in "$HOME/bin"
```

### From GitHub Releases

Download the latest binary for your platform from [Releases](https://github.com/gitkb/gh-config-cli/releases), make it executable, and put it in your PATH.

### With Cargo

```bash
cargo install --locked --git https://github.com/gitkb/gh-config-cli
```

### From Source

Requires Rust stable:

```bash
git clone https://github.com/gitkb/gh-config-cli.git
cd gh-config-cli
cargo build --release
./target/release/gh-config --help
```

---

## Usage

### Authentication

- Use a **GitHub Personal Access Token (PAT)** with appropriate permissions (repo admin, org admin).
- Pass via `--token` flag or `GITHUB_TOKEN` environment variable.

### Commands

To adopt [release protection](#release-protection-for-private-repositories)
for the first time, run `gh-config lock config.yaml` with `GITHUB_TOKEN` set.
Review and commit the generated `config.lock.yaml` before syncing.

- **Diff local config with GitHub:**

```bash
gh-config --token <your-pat> diff config.yaml
```

- **Apply config (sync):**

```bash
gh-config --token <your-pat> sync config.yaml
```

- **Dry run (validate):**

```bash
gh-config --token <your-pat> sync config.yaml --dry-run
```

- **Generate config from org:**

```bash
gh-config --token <your-pat> sync-from-org config.yaml --org gitkb
```

- **Register an organization-owned GitHub App:**

```bash
gh-config app validate --manifest apps/rabbit.json
gh-config app create --org gitkb --manifest apps/rabbit.json \
  --credentials-dir "$HOME/rabbit-app-credentials"
```

Open the printed loopback URL in a browser signed into GitHub with permission
to create Apps under the organization. Confirm the organization on GitHub's
creation page. The CLI rejects personal-account fallback, validates the
callback state, exchanges the one-time code and saves `credentials.json`,
`private-key.pem` and nonsecret `app.json`. No PAT is required or sent by these
App commands. The manifest's `redirect_url` is replaced with the local callback.

Credential output requires Unix, a new directory outside Git and an existing
parent. The directory is mode 0700; files are mode 0600 and never overwritten.
Move the secret files into your team's secret manager. Do not commit them or
upload them as CI artifacts. Keep only the manifest in your org-config repo.

App registration is a browser-approved operation; an owner PAT in Actions does
not bypass GitHub's registration page. Install the resulting App separately
using the printed installation URL. Registration expires locally after 15
minutes. See [GitHub's manifest flow](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest).

### Example diff output

```yaml
- allow_merge_commit: true
+ allow_merge_commit: false
```

---

## Releases

Releases use the package version declared in `Cargo.toml`. After main's checks
pass, a new version is tagged and built locally in this repository's workflows;
no private reusable workflow is required. Release builds cover Linux x86_64
and arm64, macOS Intel and Apple Silicon, and Windows x86_64. The previous
release remains available for FreeBSD, Windows arm64 and 32-bit platforms.

## Configuration

gh-config uses a declarative YAML schema. Repo `settings` take the fields of GitHub's repository endpoints in gh-config's API mapping (`src/github_api_mapping_generated.rs`): endpoints under `/repos/{owner}/{repo}` that need nothing but the repo's name. A key the mapping sends to the org or a user is refused, so a misplaced key can't change either.

Every command refuses a config with a key it doesn't know before it contacts GitHub, naming the file, where the key is and the keys allowed there:

```text
config.yaml: repos[3].settings (repo old-tool): unknown setting `archive`. Did you mean `archived`? ...
config.yaml: repos[3].settings (repo old-tool): `default_repository_permission` is not a repository setting: it would be sent to PATCH /orgs/{org}, which is not the repo. ...
config.yaml: repos[3].archived: unknown field `archived`, expected one of `name`, `settings`, `visibility`, `use_default_webhook`, `webhook`, `branch_protections`, `required_checks`, `required_checks_bypass`
```

**Example `config.yaml`:**
```yaml
org: gitkb
repos:
  - name: harmony
    settings:
      allow_merge_commit: false
      allow_squash_merge: true
      allow_rebase_merge: true
      # Any other GitHub repo setting in the API mapping
teams:
  - name: core-team
    members:
      - adminuser
      - otheruser
users:
  - login: adminuser
    role: admin
assignments:
  - repo: harmony
    team: core-team
    permission: push
```

### Archiving repos

`archived` is a repo setting like any other:

```yaml
repos:
  - name: old-tool
    settings:
      archived: true    # archive it; `archived: false` unarchives it
```

- `sync-from-org` writes `archived: true` for repos that are archived on GitHub, and nothing for the others.
- `sync` unarchives a repo before changing anything else on it, and archives repos after every other change, because GitHub makes an archived repo read-only.
- A repo that is archived on GitHub and has no `archived: false` keeps its settings and webhook: `sync` leaves them as they are and logs one line saying so (shown with `RUST_LOG=info`, like its other per-change lines). Leaving `archived` out never unarchives a repo.
- Team access (`assignments`) is sent for archived repos too, so `sync` applies what `diff` shows. GitHub's docs say an archived repo's permissions are read-only; if GitHub refuses a change, `sync` stops with GitHub's message. Unarchive the repo first (`archived: false`) or change the assignment to match GitHub.
- `diff` shows archiving and unarchiving as a change to the `archived` line. A repo archived on GitHub whose config leaves `archived` out shows `- archived: true` alone: the config doesn't record it yet (sync-from-org would add it), and `sync` leaves the repo archived.

### Creating repos

The top-level `visibility` is used only to create a repo: `sync` never changes an existing repo's visibility from it (`diff` and `sync-from-org` still compare and record it). To change an existing repo's visibility, set `settings.visibility` or `settings.private`; `sync` refuses the two when they contradict each other.

`sync` creates a repo the config lists and GitHub doesn't have, with the config's `visibility` (`public`, `private`, or Enterprise `internal`), then applies its settings, rulesets and team access. A missing repo without `visibility` is refused rather than guessed. `sync --dry-run` prints `Would create` and skips the rest of that repo, since there is nothing to read yet; every check that needs only the config runs for it too, before anything is written.

This also brings back a repo someone deleted on GitHub while the config still lists it: until the config drops it, the next `sync` recreates it empty, and the drift check then sees nothing to report. Remove a repo from `config.yaml` in the same change that deletes it. GitHub restores a deleted repo only while no other repo has its name, so restoring one that was recreated means deleting the empty one first.

### Auto-merge and Actions access

```yaml
repos:
  - name: service
    visibility: private
    settings:
      allow_auto_merge: true        # PRs may merge themselves once their required checks pass
      access_level: organization    # other private repos in the org may call this repo's reusable workflows
```

- Like `archived`, `sync-from-org` writes `allow_auto_merge: true` and an `access_level` other than `none` only when GitHub has them; `diff` treats `allow_auto_merge: false` and `access_level: none` in a config as GitHub's defaults, not differences.
- `access_level` (GitHub's `/actions/permissions/access`: `none`, `user` or `organization`) exists only for private repos. A level other than `none` on a repo that ends up public is refused. A repo ends up public by its `settings.visibility` or `settings.private`, which `sync` writes; without them it stays as it is on GitHub, or, when `sync` creates it, as its top-level `visibility`. When the settings alone decide, the refusal comes before anything is written, dry runs included; otherwise it comes when `sync` reaches that repo, before its first write. Going private, `sync` writes the visibility first and the access level after it. `sync` reads it only for repos whose config names it, and writes it only when it differs. `sync-from-org` and `diff` read it for every private repo: one extra request each. If that read fails, the repo keeps the file's value and `diff` names it and exits 1.

### Required checks

```yaml
repos:
  - name: service
    required_checks:
      - Format
      - "Clippy & Docs"
      - {context: Unit Tests, app_id: 15368}   # only GitHub Actions may post it
    required_checks_bypass:       # optional: who may merge past the checks, and how
      - team: core-team
        mode: pull_request        # only by merging a PR; `always` also allows direct pushes
```

- `sync` keeps them in the repo's own ruleset named `Require CI`: active, enforced on branch creation too, one `required_status_checks` rule. A ruleset it creates covers the default branch (`~DEFAULT_BRANCH`) and isn't strict (a PR needn't be up to date with the branch). It rewrites the ruleset when its checks (in any order), the bypass list, or those properties differ, and keeps the branches it covers and its strictness, so a rewrite never covers fewer branches or stops requiring PRs to be up to date. An existing `Require CI` ruleset is adopted by name; one that targets tags or pushes, or has no branch conditions, is refused.
- A check is its name, which any app may post, or `{context: <name>, app_id: <id>}`, which only that GitHub App may post (the ruleset's `integration_id`; GitHub Actions is `15368`). A pin is set or changed only by an `app_id` in the config: a ruleset whose check has no pin, or another app's, is rewritten by `sync` and shown by `diff`. A plain name keeps the pin the ruleset has, so `sync` never removes one; to remove a pin, change the ruleset on GitHub. `sync-from-org` writes each pin back, so `diff` shows a pin the file doesn't name until the file records it. A pin stops another app or a commit status (which has no app) from satisfying the check; it doesn't stop a workflow in the PR itself from posting a check run with the same name.
- `allow_auto_merge` is written after the repo's `Require CI` ruleset, so if the ruleset write fails, auto-merge isn't left on without the checks it waits for.
- A name listed twice is refused when the config is loaded. A `Require CI` ruleset that requires one check twice (from different apps) is refused like one with another rule: a config can't say which pin to keep.
- gh-config owns every rule in `Require CI`: if it holds any other rule, `sync` stops with an error naming the repo and the rule instead of dropping it. Keep other rules in other rulesets.
- `required_checks_bypass` is the ruleset's whole bypass list: `sync` makes it exactly these teams (by slug), so leaving it out removes every bypass, including the org's admins, apps and roles a ruleset can name but a config can't. `mode` is `pull_request` (merging a PR may skip the checks; a direct push may not) or `always`. A team that isn't in the config's `teams` (when it lists any), a team named twice, an unknown mode, or a bypass list without `required_checks` is refused when the config is loaded; `sync` creates the config's `teams` before it touches any repo, so a bypass list may name a team the same config adds. A team that neither the org nor the config's `teams` has is refused before `sync` writes anything.
- `sync --dry-run` names the checks an update would stop requiring, who may bypass them after it and who no longer may.
- A repo with no `required_checks` is left alone: `sync` doesn't read or delete its rulesets. To stop requiring checks, delete the ruleset on GitHub and the key.
- `sync-from-org` records the checks of each repo's `Require CI` ruleset, in the file's order when the file names the same ones; `diff` compares them as a set. It costs one rulesets request per repo, plus one when `Require CI` exists. A ruleset that can't be read keeps what the file has, and `diff` names the repo and exits 1. It records the bypass list too, reading team ids as slugs (one teams request in all). GitHub shows a ruleset's bypass list only to a token that can administer the repo; when it doesn't, or the list holds anything other than the org's teams, the file's list is kept and `diff` names the repo and exits 1. A ruleset that requires no checks is recorded without them and without a bypass list (a config can't hold a bypass list alone), and `sync-from-org` never writes a config that wouldn't load: it stops and leaves the file as it is. Properties other than the checks and the bypass list aren't recorded, so `diff` shows no change when only those differ; `sync` still corrects them.

### Org Actions settings

```yaml
actions:
  default_workflow_permissions: read          # read or write: what a workflow's GITHUB_TOKEN gets by default
  can_approve_pull_request_reviews: false     # whether Actions may create and approve PRs
```

- The org's Actions workflow settings (GitHub's `/orgs/{org}/actions/permissions/workflow`). Both keys are required; leave the whole block out and `sync` leaves them alone and `diff` doesn't compare them.
- `sync` reads them and writes both, with one PUT, only when they differ; `--dry-run` prints the change. It writes them after checking the config's bypass lists and before teams and repos.
- The token needs the org's administration permission: a GitHub App needs **Organization permissions → Administration: Read** for `sync-from-org` and `diff` (GET) and **Read and write** for `sync` (PUT); a classic PAT needs `admin:org`. Grant it before adding the block.
- `sync-from-org` records them for a new file and preserves explicitly declared security intent in an existing file. `diff` continues to compare against live settings. If they can't be read (no permission, an error, a response it doesn't understand), it logs the error and names them in its last line instead of reporting success. A file that has the block keeps it, and `diff` names the org and exits 1; a file without it stays without it, and `diff` doesn't compare them.

### Webhooks

A repo gets a webhook only if the config says so: its own `webhook`, or `use_default_webhook: true` for the org's `default_webhook`. Being listed connects nothing, and `sync` never deletes a webhook.

```yaml
default_webhook:
  url: https://example.com/hook
  content_type: json
  events: [push, pull_request]
repos:
  - name: on-the-feed
    use_default_webhook: true
  - name: not-on-the-feed
```

- `sync --dry-run` prints every webhook it would create or update, by repo, whatever `RUST_LOG` says. Each line shows the URL's host, not the whole URL.
- `sync-from-org` records what GitHub has. It keeps the file's `default_webhook` and sets `use_default_webhook: true` only on repos that have that webhook, so regenerating adds no repo to it. A config holds one webhook per repo, so a repo with several is recorded with its `webhook` from the file if it has that one, else the default, else its first. If the file has no default, the first webhook found becomes it. If a repo's webhooks can't be read, as with a token that can't read hooks, it stays as the file has it and the command names those repos.
- `diff` never calls webhooks it couldn't read a match: it names those repos and exits 1.
- A repo opted in but not yet synced has no webhook on GitHub, so regenerating clears its `use_default_webhook`. The same goes for an archived repo, which `sync` skips: run `sync` first, and don't opt in archived repos.
- To take a repo off the default, delete its webhook on GitHub as well as the key: while the webhook exists, `diff` reports it and `sync-from-org` opts the repo back in.
- Changing `default_webhook.url` adds a second webhook on each opted-in repo, and the old one keeps delivering until you delete it.
- A repo with both `use_default_webhook: true` and its own `webhook`, or with no `default_webhook` to use, is refused.

**Upgrading from 1.3.0:** a config with `default_webhook` and no `use_default_webhook` keeps working but connects nothing new. Add the key to each repo that should have the default, or run `sync-from-org` to mark the repos that already have it. That marks every repo holding the webhook, so delete any that shouldn't have it first.

### Labels

`default_labels` are labels every repo in `repos` gets: for a label a process depends on, such as the one a CI workflow waits for.

```yaml
default_labels:
  - name: ok-to-test
    color: "0e8a16"            # six hex digits, no `#`; quote it so YAML reads a string
    description: Run CI on this PR
```

- `sync` creates each label a repo lacks and corrects one whose color or description differs (an omitted description is none). It never deletes or renames a label, so a repo's other labels stay. Names match ignoring case, as on GitHub. Archived repos are skipped. `sync --dry-run` prints each label it would create or update.
- `diff` reads each listed repo's labels and lists what `sync` would write, exiting 1 if anything is; a repo whose labels can't be read is named. `sync-from-org` keeps the file's `default_labels`.
- Labels need a token that can write issues or pull requests (an App: `Issues` or `Pull requests`, write) for `sync`, and read them for `diff`.

### Defaults and Merging

You can provide a `defaults.config.yaml` file to specify org-wide or policy defaults. All fields are optional. The main config takes precedence over defaults.

**Example `defaults.config.yaml`:**
```yaml
repos:
  - settings:
      allow_merge_commit: true
default_webhook:
  url: https://discord.com/api/webhooks/...
  content_type: json
  events: [push, pull_request]
default_branch_protections:
  - pattern: main
    enforce_admins: true
    allow_deletions: false
    allow_force_pushes: false
```

**Merging rules:**
- If a setting exists in both main config and defaults, main config wins.
- If a setting exists only in defaults, it is used unless overridden.

**Supports:**
- All GitHub API-manageable settings (see [GitHub REST API docs](https://docs.github.com/en/rest?apiVersion=2022-11-28))
- An org-wide default webhook for the repos that opt in
- Repo settings (merge options, visibility, webhooks, etc.)
- Teams and members
- User roles
- Team-repo permissions
- Branch protection rules

---

## GitHub Actions Integration

Automate validation and updates.

### Validate on PRs, apply on main branch push

```yaml
permissions:
  contents: write
  pull-requests: write

jobs:
  validate-config:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install UBI
        run: |
          mkdir -p "$HOME/bin"
          curl --silent --location https://raw.githubusercontent.com/houseabsolute/ubi/master/bootstrap/bootstrap-ubi.sh | sh
      - name: Install gh-config
        run: |
          "$HOME/bin/ubi" --project gitkb/gh-config-cli --exe gh-config --in "$HOME/bin"
      - name: Validate config
        env:
          GITHUB_TOKEN: ${{ secrets.GH_PAT }}
        run: |
          $HOME/bin/gh-config sync config.yaml --dry-run

  apply-config:
    if: github.ref == 'refs/heads/main' && github.event_name == 'push'
    runs-on: ubuntu-latest
    needs: validate-config
    steps:
      - uses: actions/checkout@v4
      - name: Install UBI
        run: |
          mkdir -p "$HOME/bin"
          curl --silent --location https://raw.githubusercontent.com/houseabsolute/ubi/master/bootstrap/bootstrap-ubi.sh | sh
      - name: Install gh-config
        run: |
          "$HOME/bin/ubi" --project gitkb/gh-config-cli --exe gh-config --in "$HOME/bin"
      - name: Apply config
        env:
          GITHUB_TOKEN: ${{ secrets.GH_PAT }}
        run: |
          $HOME/bin/gh-config sync config.yaml
```

---

## Local Development

- Requires Rust stable (`rustup.rs`)
- Clone repo, then:

```bash
cargo build --release
./target/release/gh-config --help
```

- Use `make` targets for common tasks:

```bash
make build
make diff CONFIG_FILE=config.yaml
make sync CONFIG_FILE=config.yaml
make sync-from-github CONFIG_FILE=config.yaml GITHUB_ORG=gitkb
```

---

## Security Considerations

- Use fine-grained PATs with least privilege.
- Store tokens in environment variables or GitHub Secrets.
- Never commit secrets to version control.
- Review diffs before applying changes.

---

## Contributing
- Issues and PRs welcome!
- Please file bugs, suggest features, or contribute code.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.
- Please read and follow our [Code of Conduct](CODE_OF_CONDUCT.md).


---

## License

MIT License. See [LICENSE](LICENSE) for details.

## Documentation

- [Creating a GitHub Personal Access Token (PAT)](docs/pat-setup.md)
- [Usage Guide](docs/usage.md)
- [GitHub Actions CI Examples](docs/ci-examples.md)
- [Development Guide](docs/development.md)
- [Architecture Overview](docs/architecture.md)
- [FAQ](docs/faq.md)
- [Changelog](docs/changelog.md)

More detailed guides and examples can be found in the `docs/` directory.

## Getting Help

- See the [FAQ](docs/faq.md) for common questions.
- Open an issue on [GitHub](https://github.com/gitkb/gh-config-cli/issues).

### Runner access and fork workflow approval

The optional `actions.approval_policy`, `actions.self_hosted_runners`, top-level `runner_groups`, and `repos[].actions` blocks declare security intent. See [the schema and security guard](docs/usage.md#actions-security-drift-guard).

```yaml
actions:
  default_workflow_permissions: write # Preserve current private CI defaults while narrowing public repos individually.
  can_approve_pull_request_reviews: true
  approval_policy: all_external_contributors
  self_hosted_runners:
    enabled_repositories: selected
    selected_repositories: [private-builds]
runner_groups:
  - name: Default
    allows_public_repositories: false
    restricted_to_workflows: false
    selected_workflows: []
repos:
  - name: public-project
    actions:
      default_workflow_permissions: read
      can_approve_pull_request_reviews: false
```

For automated imports use `gh-config diff config.yaml --for-import`. Exit 0
means no change. Only exit 1 permits an import. Security or release drift,
unresolved managed state and verification errors exit 2. Stop on any other
failure. Label-only drift also exits 2. Use `sync` to reconcile labels because
export retains the label declarations. This mode checks the policies during the full diff. Follow exit 1
with `gh-config sync-from-org config.yaml --org OWNER --verified`. This
rechecks the actual export snapshot before writing. Both commands require
coverage of every configured repository and assignment target, plus matching declared
Actions settings, including access levels. A missing repo can mean a scoped
token. Resolve visibility or remove a confirmed deletion in a separate
reviewed change. Failed repository detail reads stop all exports.
Verified automation supports the three merge methods, auto-merge, archive
state and repository Actions settings. Any other declared repository
setting blocks automated import until it has a verified reader and export
representation. On Windows, use filenames without trailing periods or spaces.

GitHub [requires Contents write to view merge settings](https://docs.github.com/en/rest/repos/repos#get-a-repository).
For scheduled jobs without that permission, add `--preserve-merge-settings`
to **both** verified commands. This excludes merge, rebase, squash and auto-merge
switches from comparison and import. Existing declarations remain exactly as
configured, even explicit false values. New repositories receive no merge
declarations. Review those switches with an authorized owner separately.
Other verification requirements still apply, including team and user coverage.
Unobservable default and per-repository branch protections block verified import.
Verified imports also reject custom team roles, lost required checks, changed
explicit application pins, inactive managed rulesets and broader bypass permissions,
including new members or write grants through overlapping teams. Organization
owners must already have a reviewed admin role. Both snapshots must have unique
users, team names and team/repository pairs, ignoring case. Verified imports
require an explicit null parent for every team because a flat roster cannot
represent inherited membership.
The active `Require CI` ruleset must cover the observed default branch through
`~DEFAULT_BRANCH`, `~ALL` or an exact branch ref. Exclusions must be literal
branch refs that leave the default branch covered. Wildcard exclusions require
manual review.
First adoption requires active
standard checks and reviewed team rosters for every bypass. Team repository
assignments must report an exact built-in role. Verified exports retain explicit
default settings, including `archived: false` and `allow_auto_merge: false`. They leave undeclared
organization Actions defaults unmanaged.

Run `gh-config diff config.yaml --security-only` before importing live configuration. It exits 0 when the declared policies match, 1 for drift (including unmanaged runner groups), and 2 when verification fails. Exports preserve declared security fields; they cannot normalize away a weakened live policy.

`sync --dry-run` validates all security reads/selections before any write. It manages only named existing runner groups and admits only explicitly selected existing private repositories to repository-level runners. A repository's runner admission is removed before this tool publishes it; a failed removal stops publication. This ordering assumes no other writer changes runner admission between the command's preflight reads and publication. A separate dry-run does not lock live settings or reserve its result for a later sync. Keep runner access checks outside PR-editable workflows. These settings enforce GitHub admission; a third-party provisioner's separate installation scope and billing controls must also be restricted.

### Release protection for private repositories

Declare this optional block under an existing private repo. Check **all** OIDC
consumers before adoption because GitHub changes the entire repo's subject.

```yaml
org: example
repos:
- name: app
  visibility: private
  release_protection:
    tag_ruleset: Release tags
    tag_prefix: v
    branch: main
    tag_pattern: v*.*.*
    environments: [test, signing]
    oidc_subject: [repo, context, event_name, workflow_ref]
```

Run `gh-config lock config.yaml` once with a token that can read the protected
repositories. The command reads GitHub metadata and creates `config.lock.yaml`
next to the resolved config target. Symlinks share the target’s lock. A `.yaml` suffix becomes `.lock.yaml`, preserving extension case. For any
other filename the CLI appends `.lock`, so `settings.yml` uses `settings.yml.lock`
and `settings.yaml` uses `settings.lock.yaml`. Review the organization, owner ID and repository IDs against
your existing trust policy and commit both files together. For example, the
generated file for this config could contain

```yaml
org: example
owner_id: 12
repositories:
  app: 42
```

The lock command refuses to overwrite an existing file. To change the set of
protected repositories, copy the candidate config to a fresh directory, run
`gh-config lock` on that copy and compare the new lock with the committed one.
Investigate any changed ID before adopting it. Remove the lock with the last
release declaration. Sync, diff and import never generate or refresh pins.
The lock must cover exactly the protected repos. Existing configs with both
`repository_id` and `owner_id` inline keep working without a lock. To migrate,
remove both fields from every protected repo before generating the lock and
verify that the generated IDs match the old pins.

This policy protects creation, updates and deletion of flat tag names beginning
with the configured prefix. A single wildcard does not cover hierarchical
tags containing a slash. Only organization admins bypass those rules.
Each declared environment admits one branch and version tags matching the
prefix plus `*.*.*`. These are globs. The release workflow must validate
numeric versions and commit ancestry. The ordered subject binds the repository,
environment, event and workflow ref. Separate cloud policies must restrict
the permitted subjects and audience.

`diff` and `diff --security-only` check live state. `sync-from-org` preserves
explicit intent. `sync --dry-run` previews the same plan as `sync`. Missing
controls are added, with the subject last. Existing matches require no writes.
Apply verifies the tag and deployment controls before changing the subject,
then reads back the final state. If interrupted, inspect the live controls and
retry. Conflicting rules, unexpected refs, hidden bypasses, incomplete
inventories and different custom subjects require operator review. Existing
reviewers and unrelated rulesets stay untouched. Removing the block leaves
the live protections in place. Manage changes to the approved baseline
through a separate reviewed migration.

Reading requires repository Actions read and visibility into the ruleset's
bypass list, which may require Administration write. Applying needs repository
Administration and Actions write. For sync, set `GH_CONFIG_RELEASE_TOKEN` to
an installation token restricted to the declared release repos to avoid
giving the normal sync token Actions write. Without it sync uses its regular
token. Diff always uses the regular token.
