# GitHub Actions Workflows for gh-config-cli

Automate validation, syncing, and PR creation for your GitHub org configuration.

---

## Prerequisites

- Store a **fine-grained PAT** with required permissions as a secret named `GH_PAT`.
- The built-in `GITHUB_TOKEN` is used for creating PRs.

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

```yaml
name: Check Diff and Create PR

on:
  schedule:
    - cron: '*/15 * * * *' # Every 15 minutes
  workflow_dispatch: # Allow manual trigger

permissions:
  contents: write
  pull-requests: write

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
          token: ${{ secrets.GH_PAT }}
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
- The scheduled example uses `GH_PAT` for PR creation and requires a CLI build supporting both verification flags.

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