# Creating a GitHub Personal Access Token (PAT) for gh-config-cli

`gh-config-cli` requires a fine-grained PAT with permissions to manage your organization and repositories.

---

## How to create a fine-grained PAT

1. **Log in to GitHub** and go to  
   **Settings > Developer settings > Personal access tokens > Fine-grained tokens**.

2. Click **Generate new token**.

3. **Token Name**: Enter a descriptive name, e.g., `gh-config-cli-token`.

4. **Expiration**: Choose a suitable expiration date (e.g., 90 days or no expiration).

5. **Repository Access**:
   - Select **Only select repositories** and choose all repos managed by your config,  
     or select **All repositories** under your organization.

6. **Permissions**:

### Repository Permissions

| Permission       | Access Level | Why                                         |
|------------------|--------------|----------------------------------------------|
| Administration   | Read & Write | Update repo settings, merge options, visibility |
| Contents         | Read-only    | Fetch repo details                          |
| Webhooks         | Read & Write | Manage webhooks                             |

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

For [scheduled imports](./ci-examples.md#advanced-workflow-scheduled-diff-and-auto-pr)
with Contents read-only, pass `--preserve-merge-settings` to both verified commands.
Strict verification of merge settings requires Contents write on the affected
repositories. Use a separate publication token for the config repository.

### Organization Permissions

| Permission       | Access Level | Why                                         |
|------------------|--------------|----------------------------------------------|
| Administration   | Read & Write | Manage org settings, teams                  |
| Members          | Read & Write | Manage org memberships and roles            |
| Webhooks         | Read & Write | Manage org-level webhooks                   |

7. Click **Generate token** and **copy** the token (e.g., `github_pat_...`).

---

## Usage

- **Never commit your PAT** to version control.
- Store it securely, e.g., in environment variables or GitHub Secrets.
- Pass it to `gh-config` via:
  - `--token <your-pat>` argument, or
  - `GITHUB_TOKEN=<your-pat>` environment variable.

---

## Example usage

```bash
gh-config --token <your-pat> diff config.yaml
# or
GITHUB_TOKEN=<your-pat> gh-config diff config.yaml
```

---

## More info

- [GitHub fine-grained PAT docs](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/creating-a-personal-access-token)