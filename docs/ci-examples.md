# GitHub Actions Workflows for gh-config-cli

Automate validation, syncing, and PR creation for your GitHub org configuration.

---

## Prerequisites

- Store a **fine-grained PAT** with required permissions as a secret named `GH_PAT`.
- The scheduled example uses a separate `PR_PAT` for publication in the config repository.

---

## Basic Workflow: Validate on PR, Apply on Push

```yaml
name: Validate and Apply GitHub Org Config

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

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
      - name: Validate Config (Dry Run)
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
      - name: Apply Config
        env:
          GITHUB_TOKEN: ${{ secrets.GH_PAT }}
        run: |
          $HOME/bin/gh-config sync config.yaml
```

---

## Advanced Workflow: Scheduled Diff and Auto-PR

**Inventory.** The strict commands below use `GH_PAT`. GitHub
[requires Contents write to read merge settings](https://docs.github.com/en/rest/repos/repos#get-a-repository)
on each repository where you verify those settings. If the token cannot see
a declared setting such as `allow_merge_commit`, strict verification exits 2.

Both inventory modes need these additional repository permissions on `GH_PAT`
when the corresponding policy is configured.

- For `release_protection`, grant **Actions read** on each protected private
  repository for [environment](https://docs.github.com/en/rest/deployments/environments#get-an-environment)
  and [OIDC subject](https://docs.github.com/en/rest/actions/oidc#get-the-customization-template-for-an-oidc-subject-claim-for-a-repository) checks.
- For `default_labels`, grant **Issues read** or **Pull requests read** on
  each eligible private repository so the diff can
  [list labels](https://docs.github.com/en/rest/issues/labels#list-labels-for-a-repository).

A denied read stops verified diff with exit 2. `--preserve-merge-settings`
only changes how merge settings are handled. Permissions on `PR_PAT` apply
only to publishing the PR.

With the Contents read-only token in the [PAT guide](./pat-setup.md), replace
both CLI lines below with these versions. Keep the exit handling and PR gate.
This preserves the four merge settings in the file and excludes them from the
scheduled comparison. Have an authorized owner verify them separately.

```bash
"$HOME/bin/gh-config" diff config.yaml --for-import --preserve-merge-settings || result=$?
"$HOME/bin/gh-config" sync-from-org config.yaml --org "$OWNER" --verified --preserve-merge-settings
```

**Publication.** Scope `PR_PAT` to the configuration repository with
[Contents write and Pull requests write](https://github.com/peter-evans/create-pull-request#token)
to push the update branch and open the PR. The workflow's `permissions` block
controls the built-in checkout token only.

```yaml
name: Check Diff and Create PR

on:
  schedule:
    - cron: '*/15 * * * *' # Every 15 minutes
  workflow_dispatch: # Allow manual trigger

permissions:
  contents: read

jobs:
  diff-and-pr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install UBI
        run: |
          mkdir -p "$HOME/bin"
          curl --silent --location https://raw.githubusercontent.com/houseabsolute/ubi/master/bootstrap/bootstrap-ubi.sh | sh
      - name: Install gh-config with UBI
        env:
          GITHUB_TOKEN: ${{ secrets.GH_PAT }}
        run: |
          "$HOME/bin/ubi" --project gitkb/gh-config-cli --exe gh-config --in "$HOME/bin"
      - name: Run Diff
        id: diff
        env:
          GITHUB_TOKEN: ${{ secrets.GH_PAT }}
          RUST_LOG: info
        run: |
          set -euo pipefail
          result=0
          "$HOME/bin/gh-config" diff config.yaml --for-import || result=$?
          case "$result" in
            0) echo "No changes" ;;
            1) echo "import=true" >> "$GITHUB_OUTPUT" ;;
            *) exit "$result" ;;
          esac
      - name: Generate New Config
        id: export
        if: steps.diff.outputs.import == 'true'
        env:
          GITHUB_TOKEN: ${{ secrets.GH_PAT }}
          OWNER: ${{ github.repository_owner }}
          RUST_LOG: info
        run: |
          "$HOME/bin/gh-config" sync-from-org config.yaml --org "$OWNER" --verified
      - name: Create PR
        if: success() && steps.diff.outputs.import == 'true' && steps.export.outcome == 'success'
        uses: peter-evans/create-pull-request@v7
        with:
          token: ${{ secrets.PR_PAT }}
          branch: auto-update-config
          title: "Auto-update config.yaml from GitHub state"
          body: "Verified differences detected. Review the config changes and the workflow log before merging."
          commit-message: "gh-config sync-from-org detected config.yaml differences from GitHub Org state. Updating to match."
          delete-branch: true
          add-paths: config.yaml
          labels: auto-update
```

---

## Secrets Setup

- Go to **Settings > Secrets and variables > Actions**.
- Add a new secret named `GH_PAT` with your fine-grained PAT.
- For the scheduled example, add `PR_PAT` as described above and install a CLI build supporting the selected verification flags.

---

## Notes

- Always review diffs before applying changes.
- Use branch protection rules to safeguard your main branch.
- Schedule the diff workflow as often as needed (daily, hourly, etc).

---

## See also

- [PAT Setup](./pat-setup.md)
- [Usage Guide](./usage.md)
- [Configuration Schema](../README.md#configuration)