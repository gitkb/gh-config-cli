//! Configuration models for gh-config-cli.
//!
//! This module defines the data structures used for representing repository, team, user, and webhook
//! configuration. All structs are serializable/deserializable for use with YAML and JSON configuration files.

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use serde_yaml::Value;
use std::collections::BTreeMap;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
///
/// Configuration for a GitHub webhook.
///
/// Represents the configuration for a GitHub webhook, including the endpoint URL,
/// content type, and the list of events that trigger the webhook.
///
pub struct WebhookConfig {
    /// The webhook endpoint URL.
    pub url: String,
    /// The content type for webhook payloads (e.g., "json").
    pub content_type: String,
    /// List of events that trigger the webhook.
    pub events: Vec<String>,
}

// Extensible settings: arbitrary key-value pairs for repo settings
/// Arbitrary key-value pairs for repository settings (extensible).
pub type RepoSettings = BTreeMap<String, Value>;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
///
/// Branch protection rule for a repository.
///
/// Represents a single branch protection rule, including the branch pattern and
/// enforcement options for admins, deletions, and force pushes.
///
pub struct BranchProtectionRule {
    /// Branch name or glob pattern to match.
    pub pattern: String,
    /// Whether to enforce admin restrictions.
    #[serde(default)]
    pub enforce_admins: bool,
    /// Whether to allow branch deletions.
    #[serde(default)]
    pub allow_deletions: bool,
    /// Whether to allow force pushes.
    #[serde(default)]
    pub allow_force_pushes: bool,
}

impl Default for BranchProtectionRule {
    fn default() -> Self {
        BranchProtectionRule {
            pattern: "main".to_string(),
            enforce_admins: true,
            allow_deletions: false,
            allow_force_pushes: false,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
///
/// Repository configuration.
///
/// Represents the configuration for a single repository, including its name,
/// settings, visibility, webhook and branch protections.
///
pub struct Repo {
    /// Name of the repository.
    pub name: String,
    #[serde(default = "RepoSettings::new")]
    pub settings: RepoSettings, // Now extensible
    /// Repository workflow-token defaults. Absent: leave them alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<WorkflowSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_protection: Option<crate::release::ReleaseProtection>,
    #[serde(default)]
    pub visibility: Option<String>,
    /// Whether the repo gets the config's `default_webhook`. Being listed alone connects nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub use_default_webhook: bool,
    #[serde(default)]
    pub webhook: Option<WebhookConfig>,
    #[serde(default)]
    pub branch_protections: Vec<BranchProtectionRule>,
    /// Status checks that must pass before a PR merges to the default branch, each pinned to the app that must
    /// post it or to none, held in the repo's `Require CI` ruleset. Empty: `sync` leaves the repo's rulesets alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_checks: Vec<RequiredCheck>,
    /// The teams that may merge past `required_checks`, and how. Nobody else can: `sync` makes the ruleset's
    /// bypass list exactly this, so leaving it out removes every bypass. Needs `required_checks`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_checks_bypass: Vec<CheckBypass>,
}

/// A required status check: its name, and the GitHub App that must post it, if pinned (GitHub's `integration_id`).
/// Written as the name alone (any app may post it) or as `{context: <name>, app_id: <id>}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RequiredCheck {
    pub context: String,
    pub app_id: Option<u64>,
}

/// The pinned form of a `RequiredCheck`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedCheck {
    context: String,
    app_id: u64,
}

impl Serialize for RequiredCheck {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.app_id {
            None => serializer.serialize_str(&self.context),
            Some(app_id) => PinnedCheck { context: self.context.clone(), app_id }.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for RequiredCheck {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Check;
        impl<'de> de::Visitor<'de> for Check {
            type Value = RequiredCheck;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a check name, or `{context: <name>, app_id: <id>}`")
            }
            fn visit_str<E: de::Error>(self, name: &str) -> Result<RequiredCheck, E> {
                Ok(RequiredCheck { context: name.to_string(), app_id: None })
            }
            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<RequiredCheck, A::Error> {
                let pinned = PinnedCheck::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(RequiredCheck { context: pinned.context, app_id: Some(pinned.app_id) })
            }
        }
        deserializer.deserialize_any(Check)
    }
}

impl std::fmt::Display for RequiredCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self.app_id {
            None => f.write_str(&self.context),
            Some(app_id) => write!(f, "{} (app {app_id})", self.context),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
/// A team that may bypass a repo's `required_checks`.
pub struct CheckBypass {
    /// The team's slug, as in `teams`.
    pub team: String,
    pub mode: BypassMode,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
/// GitHub's ruleset `bypass_mode`.
pub enum BypassMode {
    /// Only by merging a PR; a direct push still has to pass the checks.
    PullRequest,
    /// By merging a PR or by pushing directly.
    Always,
}

impl BypassMode {
    pub fn as_str(self) -> &'static str {
        match self {
            BypassMode::PullRequest => "pull_request",
            BypassMode::Always => "always",
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
/// The org's Actions workflow settings (GitHub's `/orgs/{org}/actions/permissions/workflow`).
pub struct OrgActions {
    /// What the `GITHUB_TOKEN` of a workflow run may do by default.
    pub default_workflow_permissions: WorkflowPermissions,
    /// Whether Actions may create and approve pull requests.
    pub can_approve_pull_request_reviews: bool,
    /// Fork workflows requiring a maintainer's approval. Absent: leave the policy alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_policy: Option<ForkApprovalPolicy>,
    /// Repository-level self-hosted runner admission. Absent: leave it alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_hosted_runners: Option<SelfHostedRunners>,
}


/// Workflow token defaults for a repository.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkflowSettings {
    /// Omitted: preserve this repository's current workflow-token permissions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_workflow_permissions: Option<WorkflowPermissions>,
    /// Omitted: preserve whether workflows may create and approve pull requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_approve_pull_request_reviews: Option<bool>,
}

impl WorkflowSettings {
    pub fn is_managed(&self) -> bool {
        self.default_workflow_permissions.is_some() || self.can_approve_pull_request_reviews.is_some()
    }
}

/// GitHub's fork PR contributor approval policies.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ForkApprovalPolicy {
    FirstTimeContributorsNewToGithub,
    FirstTimeContributors,
    AllExternalContributors,
}

/// Admission policy for repository-level self-hosted runners.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SelfHostedRunners {
    pub enabled_repositories: RunnerAdmission,
    #[serde(default)]
    pub selected_repositories: Vec<String>,
}

/// This security policy deliberately supports deny-all or explicit private-repo admission.
/// Unrestricted (`all`) admission is read and reported as drift, but cannot be requested.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunnerAdmission {
    /// Read from GitHub for drift reporting; refused in desired configuration.
    All,
    None,
    Selected,
}

impl RunnerAdmission {
    pub fn as_str(self) -> &'static str {
        match self { Self::All => "all", Self::None => "none", Self::Selected => "selected" }
    }
}

/// Policy for an existing named organization runner group. Unlisted groups are never changed.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RunnerGroup {
    pub name: String,
    pub allows_public_repositories: bool,
    pub restricted_to_workflows: bool,
    pub selected_workflows: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// GitHub's `default_workflow_permissions`.
pub enum WorkflowPermissions {
    /// Read the repo's contents and packages.
    Read,
    /// Read and write every permission.
    Write,
}

impl WorkflowPermissions {
    pub fn as_str(self) -> &'static str {
        match self {
            WorkflowPermissions::Read => "read",
            WorkflowPermissions::Write => "write",
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
/// An issue and pull request label every repo of the config gets.
pub struct Label {
    /// The label's name. GitHub matches label names ignoring case.
    pub name: String,
    /// Six hex digits, without `#`.
    pub color: String,
    /// Empty: the label has no description.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)] // Added Clone
#[serde(deny_unknown_fields)]
///
/// Represents a team within the organization.
///
/// Each team has a name and a list of member usernames.
///
pub struct Team {
    /// Name of the team.
    pub name: String,
    /// List of usernames belonging to the team.
    pub members: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)] // Added Clone
#[serde(deny_unknown_fields)]
///
/// Represents a user within the organization.
///
/// Each user has a login (username) and a role (e.g., admin, member).
///
pub struct User {
    /// The user's GitHub login/username.
    pub login: String,
    /// The user's role within the organization.
    pub role: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)] // Added Clone
#[serde(deny_unknown_fields)]
///
/// Represents a team assignment to a repository with a specific permission level.
///
/// Each assignment links a team to a repository and specifies the permission granted.
///
pub struct Assignment {
    /// The name of the repository.
    pub repo: String,
    /// The name of the team.
    pub team: String,
    /// The permission level (e.g., admin, write, read).
    pub permission: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
///
/// Top-level configuration for gh-config-cli.
///
/// This struct represents the full configuration for an organization, including
/// repositories, teams, users, assignments, default webhook, and branch protections.
///
pub struct Config {
    /// The name of the GitHub organization.
    pub org: String,
    /// The org's Actions workflow settings. Absent: `sync` leaves them alone.
    #[serde(default)]
    pub actions: Option<OrgActions>,
    /// Existing named runner groups to manage. Absent: do not read or change groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_groups: Option<Vec<RunnerGroup>>,
    /// List of repository configurations.
    #[serde(default)]
    pub repos: Vec<Repo>,
    /// List of team configurations.
    #[serde(default)]
    pub teams: Vec<Team>,
    /// List of user configurations.
    #[serde(default)]
    pub users: Vec<User>,
    /// List of team-to-repo assignments.
    #[serde(default)]
    pub assignments: Vec<Assignment>,
    /// The webhook of every repo that sets `use_default_webhook`.
    #[serde(default)]
    pub default_webhook: Option<WebhookConfig>,
    /// Default branch protection rules for all repositories (if not overridden).
    #[serde(default)]
    pub default_branch_protections: Vec<BranchProtectionRule>,
    /// Labels every repo in `repos` gets, archived ones aside. `sync` creates a missing one and corrects its color
    /// and description; it never deletes a label, so a repo's other labels stay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_labels: Vec<Label>,
}

/// Errors at credential-capable boundaries must not quote supplied values or
/// unclassified names. Build context only from fixed schema keys.
fn config_type_error_context(path: &serde_path_to_error::Path) -> Option<String> {
    use serde_path_to_error::Segment;
    let mut segments = path.iter();
    let prefix = match segments.next()? {
        Segment::Map { key } if key == "runner_groups" => {
            let Some(Segment::Seq { index }) = segments.next() else {
                return Some(
                    "runner_groups: expected a sequence of runner-group policy mappings".into(),
                );
            };
            let prefix = format!("runner_groups[{index}]");
            return Some(match segments.next() {
                Some(Segment::Map { key })
                    if matches!(
                        key.as_str(),
                        "allows_public_repositories" | "restricted_to_workflows"
                    ) =>
                {
                    format!("{prefix}.{key}: expected true or false")
                }
                Some(Segment::Map { key }) if key == "selected_workflows" => format!(
                    "{prefix}.selected_workflows: expected a sequence of workflow selector strings"
                ),
                Some(Segment::Map { key }) if key == "name" => {
                    format!("{prefix}.name: expected a string")
                }
                _ => format!(
                    "{prefix}: expected a runner-group policy mapping with correctly typed fields"
                ),
            });
        }
        Segment::Map { key } if key == "actions" => "actions".to_string(),
        Segment::Map { key } if key == "repos" => {
            let Segment::Seq { index } = segments.next()? else {
                return None;
            };
            match segments.next()? {
                Segment::Map { key } if key == "release_protection" => {
                    return Some(format!("repos[{index}].release_protection: expected a release policy with correctly typed fields and either both inline IDs or a reviewed .lock.yaml file"));
                }
                Segment::Map { key } if key == "settings" => {
                    return Some(format!("repos[{index}].settings: expected a mapping of repository setting names to values"));
                }
                Segment::Map { key } if key == "actions" => format!("repos[{index}].actions"),
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(match segments.next() {
        Some(Segment::Map { key }) if key == "default_workflow_permissions" => {
            format!("{prefix}.default_workflow_permissions: expected read or write")
        }
        Some(Segment::Map { key }) if key == "can_approve_pull_request_reviews" => {
            format!("{prefix}.can_approve_pull_request_reviews: expected true or false")
        }
        _ => format!("{prefix}: expected an Actions policy mapping with correctly typed fields (default_workflow_permissions: read or write; can_approve_pull_request_reviews: true or false)"),
    })
}

/// Raw YAML errors can quote duplicate keys before typed diagnostics run.
/// Keep only the source label and numeric parser location at this boundary.
fn yaml_input_error(path: &str, error: serde_yaml::Error) -> crate::error::AppError {
    let location = error
        .location()
        .map(|location| format!(" at line {}, column {}", location.line(), location.column()))
        .unwrap_or_default();
    crate::error::AppError::Config(format!("{path}: invalid YAML{location}"))
}

pub(crate) fn read_config_yaml(mut reader: impl std::io::Read, path: &str) -> crate::error::AppResult<Value> {
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .map_err(crate::error::AppError::Io)?;
    serde_yaml::from_slice(&bytes).map_err(|error| yaml_input_error(path, error))
}

impl Config {
    /// Loads config from main file, optionally merging with defaults.config.yaml if present.
    pub fn from_file_with_defaults(main_path: &str, defaults_path: Option<&str>) -> crate::error::AppResult<Self> {
        Ok(Self::load_with_lock(main_path, defaults_path)?.0)
    }

    pub(crate) fn load_with_lock(main_path: &str, defaults_path: Option<&str>) -> crate::error::AppResult<(Self, Option<crate::github::identity::IdentityLock>)> {
        let main_file = std::fs::File::open(main_path).map_err(crate::error::AppError::Io)?;
        let mut main_config = read_config_yaml(main_file, main_path)?;

        if let Some(defaults_path) = defaults_path {
            if let Ok(defaults_file) = std::fs::File::open(defaults_path) {
                let defaults_config = read_config_yaml(defaults_file, defaults_path)?;
                main_config = merge_with_defaults(main_config, defaults_config);
            }
        }

        let lock = crate::github::identity::IdentityLock::load(main_path)?;
        if let Some(lock) = &lock {
            lock.bind(&mut main_config)?;
        }
        Ok((Self::from_value(main_config, main_path)?, lock))
    }

    /// Reads a config from YAML text; `main_path` names it in errors. Checked like a config file.
    pub fn from_yaml_str(text: &str, main_path: &str) -> crate::error::AppResult<Self> {
        Self::from_value(serde_yaml::from_str(text).map_err(|error| yaml_input_error(main_path, error))?, main_path)
    }

    pub(crate) fn from_value(main_config: Value, main_path: &str) -> crate::error::AppResult<Self> {
        Self::decode(main_config, main_path, false)
    }

    pub(crate) fn for_discovery(mut raw: Value, path: &str) -> crate::error::AppResult<Self> {
        crate::github::identity::prepare_discovery(&mut raw)?;
        Self::decode(raw, path, true)
    }

    fn decode(main_config: Value, main_path: &str, discovery: bool) -> crate::error::AppResult<Self> {
        // Refuse unknown/misplaced keys with file and schema context; credential-capable boundaries redact unclassified input.
        let mut config: Config = serde_path_to_error::deserialize(main_config)
            .map_err(|e| {
                crate::error::AppError::Config(match config_type_error_context(e.path()) {
                    Some(context) => format!("{main_path}: {context}"),
                    None => format!("{main_path}: {}: {}", e.path(), e.inner()),
                })
            })?;
        for (index, repo) in config.repos.iter_mut().enumerate() {
            if let Some(policy) = &repo.release_protection {
                if discovery {
                    policy.validate_declaration(&config.org, repo, index)?;
                } else {
                    policy.validate(&config.org, repo, index)?;
                }
            }
            if repo.actions.is_some() && ["default_workflow_permissions", "can_approve_pull_request_reviews"].iter().any(|key| repo.settings.contains_key(*key)) {
                return Err(crate::error::AppError::Config(format!("{main_path}: repos[{index}]: do not mix actions with legacy workflow-token fields in settings; put workflow-token policy entirely under actions")));
            }
            if repo.actions.as_ref().is_some_and(|a| !a.is_managed()) { repo.actions = None; }
            if repo.actions.is_none() && ["default_workflow_permissions", "can_approve_pull_request_reviews"].iter().any(|key| repo.settings.contains_key(*key)) {
                let fields: BTreeMap<_, _> = ["default_workflow_permissions", "can_approve_pull_request_reviews"].into_iter().filter_map(|key| repo.settings.remove(key).map(|value| (key.to_string(), value))).collect();
                repo.actions = Some(serde_yaml::from_value(serde_yaml::to_value(fields)?)
                    .map_err(|_| crate::error::AppError::Config(format!("{main_path}: repos[{index}]: invalid legacy workflow-token policy; default_workflow_permissions must be read or write; can_approve_pull_request_reviews must be true or false")))?);
            }
        }
        for (i, repo) in config.repos.iter().enumerate() {
            if repo.visibility.as_deref().is_some_and(|visibility| !matches!(visibility, "public" | "private" | "internal")) {
                return Err(crate::error::AppError::Config(format!("{main_path}: repos[{i}].visibility must be public, private, or internal")));
            }
            if repo.settings.get("visibility").is_some_and(|visibility| !matches!(visibility.as_str(), Some("public" | "private" | "internal"))) {
                return Err(crate::error::AppError::Config(format!("{main_path}: repos[{i}].settings.visibility must be public, private, or internal")));
            }
            if repo.name.is_empty() || repo.name == "." || repo.name == ".." || !repo.name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                return Err(crate::error::AppError::Config(format!("{main_path}: repos[{i}]: use a literal repository name without an owner, path, or URL encoding")));
            }
            if repo.name.trim().is_empty() || config.repos.iter().take(i).any(|r| r.name.eq_ignore_ascii_case(&repo.name)) {
                return Err(crate::error::AppError::Config(format!("{main_path}: repos[{i}]: repository names must be nonempty and unique ignoring case")));
            }
            if let Some(rename) = repo.settings.get("name") {
                // Sync processes entries in order. A rename must not make a later
                // entry address an identity that its preflight reads never saw.
                // Refuse nonliteral targets too: GitHub can normalize them into
                // another configured name before applying later settings.
                let target = rename.as_str().filter(|name| !name.is_empty() && *name != "." && *name != ".." && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)))
                    .ok_or_else(|| crate::error::AppError::Config(format!("{main_path}: repos[{i}].settings.name: rename target must be a literal repository name without an owner or path")))?;
                if let Some((j, _)) = config.repos.iter().enumerate().find(|(j, r)| *j != i && r.name.eq_ignore_ascii_case(target)) {
                    return Err(crate::error::AppError::Config(format!("{main_path}: repos[{i}].settings.name: rename target is also configured at repos[{j}]; perform the rename and subsequent operations in separate syncs")));
                }
                if let Some((j, _)) = config.repos.iter().enumerate().take(i).find(|(_, r)| r.settings.get("name").and_then(Value::as_str).is_some_and(|name| name.eq_ignore_ascii_case(target))) {
                    return Err(crate::error::AppError::Config(format!("{main_path}: repos[{i}].settings.name: rename target is shared with repos[{j}].settings.name; perform renames in separate syncs")));
                }
            }
            if let Some(actions) = &repo.actions {
                if let Some(org) = &config.actions {
                    if (org.default_workflow_permissions == WorkflowPermissions::Read && actions.default_workflow_permissions == Some(WorkflowPermissions::Write))
                        || (!org.can_approve_pull_request_reviews && actions.can_approve_pull_request_reviews == Some(true)) {
                        return Err(crate::error::AppError::Config(format!("{main_path}: repos[{i}] (repo {}): workflow-token defaults cannot be broader than the declared organization policy", repo.name)));
                    }
                }
            }
        }
        for (i, label) in config.default_labels.iter().enumerate() {
            let problem = if label.name.trim().is_empty() {
                Some("a label needs a name.".to_string())
            } else if label.color.len() != 6 || !label.color.chars().all(|c| c.is_ascii_hexdigit()) {
                Some(format!("color `{}` isn't six hex digits (write it without `#`).", label.color))
            } else if config.default_labels.iter().take(i).any(|l| l.name.eq_ignore_ascii_case(&label.name)) {
                Some("it is listed twice (GitHub matches label names ignoring case).".to_string())
            } else {
                None
            };
            if let Some(problem) = problem {
                return Err(crate::error::AppError::Config(format!("{main_path}: default_labels[{i}] (label {}): {problem}", label.name)));
            }
        }
        if let Some(groups) = &config.runner_groups {
            for (i, group) in groups.iter().enumerate() {
                if group.name.trim().is_empty() || groups.iter().take(i).any(|g| g.name == group.name) {
                    return Err(crate::error::AppError::Config(format!("{main_path}: runner_groups[{i}]: group names must be nonempty and unique")));
                }
                if group.restricted_to_workflows && group.selected_workflows.is_empty() {
                    return Err(crate::error::AppError::Config(format!("{main_path}: runner_groups[{i}]: restricted_to_workflows needs a nonempty selected_workflows list")));
                }
                if !group.restricted_to_workflows && !group.selected_workflows.is_empty() {
                    return Err(crate::error::AppError::Config(format!("{main_path}: runner_groups[{i}]: selected_workflows would be ignored without restricted_to_workflows")));
                }
                if group.selected_workflows.iter().any(|w| !valid_workflow_selector(w)) {
                    return Err(crate::error::AppError::Config(format!("{main_path}: runner_groups[{i}]: selected_workflows must name repository workflow paths pinned to a valid Git ref")));
                }
            }
        }
        if let Some(policy) = config.actions.as_ref().and_then(|a| a.self_hosted_runners.as_ref()) {
            if policy.enabled_repositories == RunnerAdmission::All {
                return Err(crate::error::AppError::Config(format!("{main_path}: actions.self_hosted_runners: unrestricted `all` admission is refused; use selected private repositories or none")));
            }
            if policy.enabled_repositories == RunnerAdmission::None && !policy.selected_repositories.is_empty() {
                return Err(crate::error::AppError::Config(format!("{main_path}: actions.self_hosted_runners: selected_repositories requires enabled_repositories: selected")));
            }
            for (i, name) in policy.selected_repositories.iter().enumerate() {
                if name.is_empty() || name == "." || name == ".." || !name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) || policy.selected_repositories.iter().take(i).any(|n| n.eq_ignore_ascii_case(name)) {
                    return Err(crate::error::AppError::Config(format!("{main_path}: actions.self_hosted_runners.selected_repositories[{i}]: use unique repository names without an owner or path")));
                }
            }
        }
        let allowed = crate::api_mapping::repo_settings();
        let all = crate::github_api_mapping_generated::get_github_api_mapping();
        for (i, repo) in config.repos.iter().enumerate() {
            let checks = &repo.required_checks;
            if let Some(dup) = checks.iter().enumerate().find_map(|(j, c)| checks.iter().take(j).any(|x| x.context == c.context).then_some(&c.context)) {
                return Err(crate::error::AppError::Config(format!(
                    "{main_path}: repos[{i}].required_checks (repo {}): `{dup}` is listed twice.",
                    repo.name
                )));
            }
            let bypass = &repo.required_checks_bypass;
            let bypass_problem = if !bypass.is_empty() && checks.is_empty() {
                Some("a bypass list needs `required_checks`: without them `sync` leaves the repo's rulesets alone.".to_string())
            } else if let Some(dup) = bypass.iter().enumerate().find_map(|(j, b)| bypass.iter().take(j).any(|x| x.team == b.team).then_some(&b.team)) {
                Some(format!("team `{dup}` is listed twice."))
            } else {
                let unknown = bypass.iter().find(|b| !config.teams.is_empty() && !config.teams.iter().any(|t| t.name == b.team));
                unknown.map(|b| format!("team `{}` isn't one of the config's `teams`.", b.team))
            };
            if let Some(problem) = bypass_problem {
                return Err(crate::error::AppError::Config(format!(
                    "{main_path}: repos[{i}].required_checks_bypass (repo {}): {problem}",
                    repo.name
                )));
            }
            if repo.use_default_webhook && (repo.webhook.is_some() || config.default_webhook.is_none()) {
                return Err(crate::error::AppError::Config(format!(
                    "{main_path}: repos[{i}] (repo {}): `use_default_webhook` needs a top-level `default_webhook` and no `webhook` of its own.",
                    repo.name
                )));
            }
            let Some(key) = repo.settings.keys().find(|k| !allowed.contains_key(k.as_str())) else { continue };
            let problem = match all.get(key.as_str()) {
                Some(m) => format!("`{key}` is not a repository setting: it would be sent to {} {}, which is not the repo.", m.method, m.endpoint),
                None => {
                    let mut close: Vec<_> = allowed.keys().filter(|k| !key.is_empty() && (k.starts_with(key.as_str()) || key.starts_with(**k))).collect();
                    close.sort();
                    let hint: Vec<_> = close.iter().take(5).map(|k| format!("`{k}`")).collect();
                    let hint = if hint.is_empty() { String::new() } else { format!(" Did you mean {}?", hint.join(" or ")) };
                    format!("unknown setting (name redacted).{hint}")
                }
            };
            return Err(crate::error::AppError::Config(format!(
                "{main_path}: repos[{i}].settings (repo {}): {problem} A repo's settings are fields of GitHub's repository endpoints, such as `allow_merge_commit` and `archived`.",
                repo.name
            )));
        }
        Ok(config)
    }

    /// Gives each repo the webhook it ends up with, events sorted, and drops the default: nothing after this needs it.
    pub fn resolve_webhooks(&mut self) {
        let default = self.default_webhook.take();
        for repo in &mut self.repos {
            if std::mem::take(&mut repo.use_default_webhook) {
                repo.webhook = default.clone();
            }
            if let Some(webhook) = repo.webhook.as_mut() {
                webhook.events.sort();
            }
        }
    }
}

fn valid_workflow_selector(selector: &str) -> bool {
    let Some((path, reference)) = selector.split_once('@') else { return false };
    let parts: Vec<_> = path.split('/').collect();
    parts.len() == 5
        && parts[2] == ".github" && parts[3] == "workflows"
        && parts[..2].iter().all(|name| !name.is_empty() && *name != "." && *name != ".." && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)))
        && !parts[4].trim().is_empty() && parts[4] != "." && parts[4] != ".."
        && (parts[4].ends_with(".yml") || parts[4].ends_with(".yaml"))
        && valid_workflow_ref(reference)
}

/// Git ref syntax with one-level branch/tag names allowed; no refspec patterns.
/// See https://git-scm.com/docs/git-check-ref-format.
fn valid_workflow_ref(reference: &str) -> bool {
    !reference.is_empty()
        && reference != "@"
        && !reference.ends_with('.')
        && !reference.contains("..")
        && !reference.contains("@{")
        && !reference.chars().any(char::is_whitespace)
        && !reference.bytes().any(|byte| {
            byte <= 0x20
                || byte == 0x7f
                || matches!(byte, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
        && reference
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

/// Recursively merges defaults into main config (main config takes precedence).
fn merge_with_defaults(main: Value, defaults: Value) -> Value {
    match (main, defaults) {
        (Value::Mapping(mut main_map), Value::Mapping(defaults_map)) => {
            for (k, v_default) in defaults_map {
                if let Some(v_main) = main_map.remove(&k) {
                    // Special case: if v_main is an empty sequence and v_default is a sequence,
                    // use v_default directly
                    let merged_value = match (v_main, &v_default) {
                        (Value::Sequence(seq), Value::Sequence(default_seq)) if seq.is_empty() && !default_seq.is_empty() => {
                            v_default.clone()
                        }
                        (v_main, _) => {
                            merge_with_defaults(v_main, v_default.clone())
                        }
                    };
                    main_map.insert(k, merged_value);
                } else {
                    main_map.insert(k, v_default);
                }
            }
            Value::Mapping(main_map)
        }
        (Value::Sequence(main_seq), Value::Sequence(defaults_seq)) => {
            // If main_seq is empty, use defaults_seq directly
            if main_seq.is_empty() {
                return Value::Sequence(defaults_seq);
            }
            // Merge lists of mappings by "name" key (for repos, teams, etc.)
            let mut merged = vec![];
            let mut used = vec![false; main_seq.len()];
            for d in &defaults_seq {
                if let Value::Mapping(d_map) = d {
                    if let Some(Value::String(d_name)) = d_map.get(&Value::String("name".to_string())) {
                        // Try to find a matching item in main_seq
                        let mut found = false;
                        for (i, m) in main_seq.iter().enumerate() {
                            if let Value::Mapping(m_map) = m {
                                if let Some(Value::String(m_name)) = m_map.get(&Value::String("name".to_string())) {
                                    if m_name == d_name {
                                        // Merge recursively
                                        merged.push(merge_with_defaults(m.clone(), d.clone()));
                                        used[i] = true;
                                        found = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if !found {
                            merged.push(d.clone());
                        }
                    } else {
                        merged.push(d.clone());
                    }
                } else {
                    merged.push(d.clone());
                }
            }
            // Add all main_seq items that were not matched
            for (i, m) in main_seq.into_iter().enumerate() {
                if !used[i] {
                    merged.push(m);
                }
            }
            Value::Sequence(merged)
        }
        (main, _) => main, // If not both mappings or sequences, main wins
    }
}

#[cfg(test)]
mod branch_protection_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_merge_with_defaults() {
        let defaults_yaml = r#"
org: test-org
repos:
  - name: repo1
    settings:
      allow_merge_commit: false
      allow_squash_merge: true
      allow_auto_merge: true
    visibility: public
"#;
        let main_yaml = r#"
org: test-org
repos:
  - name: repo1
    settings:
      allow_merge_commit: true
      allow_rebase_merge: true
    visibility: private
"#;
        let mut defaults_file = tempfile::NamedTempFile::new().expect("create temp file");
        write!(defaults_file, "{}", defaults_yaml).expect("write defaults yaml");
        let mut main_file = tempfile::NamedTempFile::new().expect("create temp file");
        write!(main_file, "{}", main_yaml).expect("write main yaml");

        let config = crate::config::Config::from_file_with_defaults(
            main_file.path().to_str().unwrap(),
            Some(defaults_file.path().to_str().unwrap())
        ).expect("parse merged config");

        // Main config takes precedence
        println!("config.repos.len() = {}", config.repos.len());
        let repo = &config.repos[0];
        assert_eq!(repo.settings.get("allow_merge_commit").unwrap().as_bool().unwrap(), true);
        assert_eq!(repo.settings.get("allow_squash_merge").unwrap().as_bool().unwrap(), true);
        assert_eq!(repo.settings.get("allow_rebase_merge").unwrap().as_bool().unwrap(), true);
        // A default is filled in
        assert!(repo.settings.get("allow_auto_merge").unwrap().as_bool().unwrap());
        // Main config wins
        assert_eq!(repo.visibility.as_deref(), Some("private"));
    }

    #[test]
    fn test_branch_protection_rule_deserialization() {
        let yaml = r#"
pattern: main
enforce_admins: true
allow_deletions: false
allow_force_pushes: false
"#;

        let rule: BranchProtectionRule = serde_yaml::from_str(yaml).expect("deserialize");
        assert_eq!(rule.pattern, "main");
        assert!(rule.enforce_admins);
        assert!(!rule.allow_deletions);
        assert!(!rule.allow_force_pushes);
    }

    #[test]
    fn a_check_listed_twice_is_refused() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, b"org: o\nrepos:\n- name: r\n  required_checks: [A, B, A]\n").unwrap();
        let err = Config::from_file_with_defaults(file.path().to_str().unwrap(), None).unwrap_err().to_string();
        assert!(err.contains("required_checks") && err.contains("`A` is listed twice"), "{err}");
    }

    #[test]
    fn a_check_is_a_name_or_a_name_pinned_to_an_app() {
        let load = |checks: &str| {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            std::io::Write::write_all(&mut file, format!("org: o\nrepos:\n- name: r\n  required_checks: {checks}\n").as_bytes()).unwrap();
            Config::from_file_with_defaults(file.path().to_str().unwrap(), None).map_err(|e| e.to_string())
        };
        let ok = load(r#"[A, {context: "gate / CI gate", app_id: 15368}]"#).unwrap();
        assert_eq!(
            ok.repos[0].required_checks,
            [RequiredCheck { context: "A".into(), app_id: None }, RequiredCheck { context: "gate / CI gate".into(), app_id: Some(15368) }]
        );
        for (checks, expected) in [
            ("[{context: A, appid: 1}]", "unknown field `appid`"),
            ("[{context: A}]", "missing field `app_id`"),
            ("[{context: A, app_id: actions}]", "required_checks[0].app_id"),
            ("[A, {context: A, app_id: 1}]", "`A` is listed twice"),
        ] {
            let err = load(checks).unwrap_err();
            assert!(err.contains("required_checks") && err.contains(expected), "{checks}: {err}");
        }
    }

    #[test]
    fn org_actions_take_both_settings_and_nothing_else() {
        let load = |actions: &str| {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            std::io::Write::write_all(&mut file, format!("org: o\nactions: {actions}\n").as_bytes()).unwrap();
            Config::from_file_with_defaults(file.path().to_str().unwrap(), None).map_err(|e| e.to_string())
        };
        let ok = load("{default_workflow_permissions: read, can_approve_pull_request_reviews: false}").unwrap();
        assert_eq!(ok.actions, Some(OrgActions { default_workflow_permissions: WorkflowPermissions::Read, can_approve_pull_request_reviews: false, approval_policy: None, self_hosted_runners: None }));
        for (actions, expected) in [
            ("{default_workflow_permissions: admin, can_approve_pull_request_reviews: false}", "default_workflow_permissions: expected read or write"),
            ("{default_workflow_permissions: read, can_approve_pull_request_reviews: false, can_approve: true}", "expected an Actions policy mapping"),
            ("{default_workflow_permissions: read}", "can_approve_pull_request_reviews: true or false"),
        ] {
            let err = load(actions).unwrap_err();
            assert!(err.contains("actions") && err.contains(expected), "{actions}: {err}");
        }
    }

    #[test]
    fn a_bypass_list_names_known_teams_once_with_a_known_mode_and_needs_checks() {
        let load = |text: &str| {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
            Config::from_file_with_defaults(file.path().to_str().unwrap(), None).map_err(|e| e.to_string())
        };
        let teams = "teams:\n- name: core\n  members: []\n";
        let ok = load(&format!("org: o\nrepos:\n- name: r\n  required_checks: [A]\n  required_checks_bypass:\n  - team: core\n    mode: pull_request\n{teams}")).unwrap();
        assert_eq!(ok.repos[0].required_checks_bypass, [CheckBypass { team: "core".into(), mode: BypassMode::PullRequest }]);
        for (bypass, expected) in [
            ("[{team: core, mode: sometimes}]", "unknown variant `sometimes`"),
            ("[{team: core, mode: always, why: x}]", "unknown field `why`"),
            ("[{team: core, mode: always}, {team: core, mode: pull_request}]", "team `core` is listed twice"),
            ("[{team: ghosts, mode: always}]", "team `ghosts` isn't one of the config's `teams`"),
        ] {
            let err = load(&format!("org: o\nrepos:\n- name: r\n  required_checks: [A]\n  required_checks_bypass: {bypass}\n{teams}")).unwrap_err();
            assert!(err.contains("required_checks_bypass") && err.contains(expected), "{bypass}: {err}");
        }
        let err = load(&format!("org: o\nrepos:\n- name: r\n  required_checks_bypass: [{{team: core, mode: always}}]\n{teams}")).unwrap_err();
        assert!(err.contains("needs `required_checks`"), "{err}");
    }

    #[test]
    fn default_labels_need_a_name_a_hex_color_and_appear_once() {
        let load = |labels: &str| {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            std::io::Write::write_all(&mut file, format!("org: o\ndefault_labels: {labels}\n").as_bytes()).unwrap();
            Config::from_file_with_defaults(file.path().to_str().unwrap(), None).map_err(|e| e.to_string())
        };
        let ok = load("[{name: ok-to-test, color: 0E8a16, description: Run CI}, {name: x, color: ffffff}]").unwrap();
        assert_eq!(ok.default_labels[0], Label { name: "ok-to-test".into(), color: "0E8a16".into(), description: "Run CI".into() });
        assert_eq!(ok.default_labels[1].description, "");
        for (labels, expected) in [
            ("[{name: a, color: '#0e8a16'}]", "isn't six hex digits"),
            ("[{name: a, color: green}]", "isn't six hex digits"),
            ("[{name: ' ', color: 0e8a16}]", "needs a name"),
            ("[{name: a, color: 0e8a16}, {name: A, color: ffffff}]", "listed twice"),
            ("[{name: a, color: 0e8a16, colour: x}]", "unknown field `colour`"),
        ] {
            let err = load(labels).unwrap_err();
            assert!(err.contains("default_labels") && err.contains(expected), "{labels}: {err}");
        }
    }

    #[test]
    fn test_config_with_branch_protections() {
        let yaml = r#"
org: test-org
default_branch_protections:
  - pattern: main
    enforce_admins: true
    allow_deletions: false
    allow_force_pushes: false
repos:
  - name: repo1
    branch_protections:
      - pattern: release/*
        enforce_admins: true
        allow_deletions: false
        allow_force_pushes: false
    settings:
      allow_merge_commit: true
      allow_squash_merge: true
      allow_rebase_merge: true
teams: []
users: []
assignments: []
"#;

        let mut tmpfile = tempfile::NamedTempFile::new().expect("create temp file");
        write!(tmpfile, "{}", yaml).expect("write yaml");

        let config = crate::config::Config::from_file_with_defaults(tmpfile.path().to_str().unwrap(), None).expect("parse config");
        assert_eq!(config.org, "test-org");
        assert_eq!(config.default_branch_protections.len(), 1);
        assert_eq!(config.repos.len(), 1);
        let repo = &config.repos[0];
        assert_eq!(repo.branch_protections.len(), 1);
        assert_eq!(repo.branch_protections[0].pattern, "release/*");
    }
}


#[cfg(test)]
mod tests {
    use std::io::Write;

    #[test]
    fn unknown_or_misplaced_keys_are_refused_with_safe_context_and_allowed_keys() {
        for (yaml, place, key, allowed) in [
            // A typo under settings.
            ("org: o\nrepos:\n- name: r\n  settings:\n    archive: true\n", "repos[0].settings", "unknown setting", "`archived`"),
            // `archived` belongs under settings, not on the repo.
            ("org: o\nrepos:\n- name: r\n  archived: true\n", "repos[0].archived", "`archived`", "`settings`"),
            ("org: o\nteam: []\n", "team", "`team`", "`teams`"),
            ("org: o\nusers:\n- login: a\n  role: admin\n  rol: member\n", "users[0].rol", "`rol`", "`role`"),
        ] {
            let mut file = tempfile::NamedTempFile::new().expect("create temp file");
            write!(file, "{}", yaml).expect("write yaml");
            let path = file.path().to_str().expect("utf-8 path");
            let err = crate::config::Config::from_file_with_defaults(path, None)
                .expect_err(&format!("accepted {key} in:\n{yaml}"))
                .to_string();
            for part in [path, place, key, allowed] {
                assert!(err.contains(part), "error for {key} doesn't name {part}: {err}");
            }
        }
    }

    #[test]
    fn test_from_file_deserializes_valid_yaml() {
        // Sample YAML content matching Config structure
        let yaml = r#"
org: test-org
repos:
  - name: repo1
    settings:
      allow_merge_commit: true
      allow_squash_merge: false
      allow_rebase_merge: true
    visibility: public
    webhook:
      url: "http://example.com"
      content_type: "json"
      events: ["push", "pull_request"]
teams:
  - name: team1
    members: ["alice", "bob"]
users:
  - login: alice
    role: admin
  - login: bob
    role: member
assignments:
  - repo: repo1
    team: team1
    permission: admin
default_webhook:
  url: "http://default.com"
  content_type: "json"
  events: ["push"]
"#;

        // Create a temporary file with the YAML content
        let mut tmpfile = tempfile::NamedTempFile::new().expect("create temp file");
        write!(tmpfile, "{}", yaml).expect("write yaml to temp file");

        // Call from_file
        let config = crate::config::Config::from_file_with_defaults(tmpfile.path().to_str().unwrap(), None).expect("parse config");

        // Basic assertions
        assert_eq!(config.org, "test-org");
        assert_eq!(config.repos.len(), 1);
        assert_eq!(config.teams.len(), 1);
        assert_eq!(config.users.len(), 2);
        assert_eq!(config.assignments.len(), 1);
        assert!(config.default_webhook.is_some());
    }
}
#[cfg(test)]
mod actions_security_tests {
    use super::*;

    #[test]
    fn security_policy_schema_preserves_omission_and_refuses_unsafe_admission() {
        let omitted = Config::from_yaml_str("org: o\nrepos:\n- name: r\n", "test").expect("legacy config");
        assert!(omitted.actions.is_none() && omitted.runner_groups.is_none() && omitted.repos[0].actions.is_none());
        let good = Config::from_yaml_str("org: o\nactions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n  approval_policy: all_external_contributors\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: [internal]}\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: []}\nrepos:\n- name: public-project\n  actions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false}\n", "test").expect("security config");
        assert_eq!(good.actions.expect("actions").approval_policy, Some(ForkApprovalPolicy::AllExternalContributors));
        assert_eq!(good.repos[0].actions.as_ref().expect("repo actions").default_workflow_permissions, Some(WorkflowPermissions::Read));
        for (policy, error) in [
            ("{enabled_repositories: all}", "unrestricted"),
            ("{enabled_repositories: none, selected_repositories: [r]}", "requires"),
            ("{enabled_repositories: selected, selected_repositories: [r, R]}", "unique"),
            ("{enabled_repositories: selected, selected_repositories: [other/r]}", "without an owner"),
        ] {
            let text = format!("org: o\nactions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n  self_hosted_runners: {policy}\n");
            assert!(Config::from_yaml_str(&text, "test").expect_err("unsafe config").to_string().contains(error));
        }
        for groups in [
            "[{name: Default, allows_public_repositories: false, restricted_to_workflows: true, selected_workflows: []}]",
            "[{name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: [o/r/.github/workflows/ci.yml@main]}]",
            "[{name: Default, allows_public_repositories: false, restricted_to_workflows: true, selected_workflows: [unversioned]}]",
        ] {
            assert!(Config::from_yaml_str(&format!("org: o\nrunner_groups: {groups}\n"), "test").is_err());
        }
    }
}

#[cfg(test)]
mod policy_conflict_tests {
    use super::*;

    #[test]
    fn repository_visibility_values_are_explicit_and_supported() {
        for visibility in ["public", "private", "internal"] {
            Config::from_yaml_str(&format!("org: o\nrepos:\n- name: r\n  visibility: {visibility}\n  settings: {{visibility: {visibility}}}\n"), "config").expect("supported visibility");
        }
        for fragment in ["visibility: unknown", "visibility: ''", "visibility: false", "settings: {visibility: unknown}", "settings: {visibility: false}", "settings: {visibility: null}"] {
            assert!(Config::from_yaml_str(&format!("org: o\nrepos:\n- name: r\n  {fragment}\n"), "config").is_err(), "{fragment}");
        }
        Config::from_yaml_str("org: o\nrepos:\n- name: existing\n", "config").expect("existing repositories may omit creation-only visibility");
    }

    #[test]
    fn runner_workflow_selectors_require_owner_repo_file_and_ref() {
        for selector in ["/.github/workflows/@", "o/r/.github/workflows/ci.txt@refs/heads/main", "o/r/.github/workflows/@main", "o/r/.github/workflows/ci.yml@", "/r/.github/workflows/ci.yml@main", "o//.github/workflows/ci.yml@main", "o/r/.github/workflows/../ci.yml@main", "o/r/.github/workflows/ci.yml@refs/heads/with space"] {
            let text = format!("org: o\nrunner_groups:\n- {{name: Default, allows_public_repositories: false, restricted_to_workflows: true, selected_workflows: ['{selector}']}}\n");
            assert!(Config::from_yaml_str(&text, "test").is_err(), "{selector}");
        }
        for selector in ["o/r/.github/workflows/ci.yml@refs/heads/main", "o/r/.github/workflows/ci.yaml@v1", "o/r/.github/workflows/ci.yml@0123456789abcdef"] {
            assert!(valid_workflow_selector(selector), "{selector}");
        }
    }

    #[test]
    fn review_entrypoints_workflow_refs_follow_git_ref_syntax() {
        let valid = [
            "main",
            "v1",
            "feature/topic",
            "refs/heads/main",
            "refs/tags/v1.2.3",
            "0123456789abcdef0123456789abcdef01234567",
            "foo./bar",
            "x.LOCK",
            "user@topic",
            "unicodé/分支",
            "x]y",
            "-tag",
        ];
        let invalid = [
            "",
            "@",
            "refs/heads/release*",
            "x..y",
            "refs//heads/main",
            "/main",
            "main/",
            "x.lock",
            "x.lock/child",
            "refs/.hidden/main",
            "main.",
            "x@{1}",
            "HEAD~1",
            "HEAD^",
            "x:y",
            "x?y",
            "x[y",
            "x\\y",
            "with space",
            "x\0y",
            "x\u{7f}y",
            "x\ty",
            "x\u{a0}y",
        ];
        for (values, expected) in [(&valid[..], true), (&invalid[..], false)] {
            for reference in values {
                let selector = format!("o/r/.github/workflows/ci.yml@{reference}");
                assert_eq!(
                    valid_workflow_selector(&selector),
                    expected,
                    "{reference:?}"
                );
                let scalar = serde_json::to_string(&selector).expect("scalar");
                let yaml = format!("org: o\nrunner_groups:\n- {{name: Default, allows_public_repositories: false, restricted_to_workflows: true, selected_workflows: [{scalar}]}}\n");
                assert_eq!(
                    Config::from_yaml_str(&yaml, "ref syntax").is_ok(),
                    expected,
                    "{reference:?}"
                );
            }
        }
        for byte in 0..=0x20u8 {
            assert!(!valid_workflow_selector(&format!(
                "o/r/.github/workflows/ci.yml@x{}y",
                char::from(byte)
            )));
        }
    }

    #[test]
    fn sequential_rename_cannot_publish_an_admitted_private_repository() {
        let text = "org: o\nactions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: [source]}\nrepos:\n- name: source\n  settings: {name: destination}\n- name: destination\n  settings: {visibility: public}\n";
        let error = Config::from_yaml_str(text, "test").expect_err("reject before live reads or writes");
        assert!(error.to_string().contains("rename target"), "{error}");
        assert!(error.to_string().contains("also configured"), "{error}");
    }

    #[test]
    fn rename_identity_conflicts_are_refused_but_standalone_renames_remain_supported() {
        for repos in [
            "[{name: source, settings: {name: DeStInAtIoN}}, {name: destination}]",
            "[{name: destination, settings: {visibility: public}}, {name: source, settings: {name: destination}}]",
            "[{name: source, settings: {name: middle}}, {name: middle, settings: {name: destination}}]",
            "[{name: source, settings: {name: destination}}, {name: other, settings: {name: DESTINATION}}]",
            "[{name: source, settings: {name: 'destination with spaces'}}]",
            "[{name: source, settings: {name: 123}}]",
            "[{name: source, settings: {name: '../destination'}}]",
        ] {
            let error = Config::from_yaml_str(&format!("org: o\nrepos: {repos}\n"), "test").expect_err("ambiguous rename");
            assert!(error.to_string().contains("rename target"), "{error}");
        }
        for repos in [
            "[{name: source, settings: {name: destination}}]",
            "[{name: source, settings: {name: SOURCE}}]",
            "[{name: source, settings: {name: destination}}, {name: unrelated, settings: {visibility: public}}]",
            "[{name: source, settings: {name: destination}}, {name: unrelated, settings: {name: another-destination}}]",
        ] {
            Config::from_yaml_str(&format!("org: o\nrepos: {repos}\n"), "test").expect("independent rename");
        }
    }

    #[test]
    fn encoded_or_normalized_repository_names_cannot_hide_a_rename_destination() {
        for name in ["%64estination", "destination/../destination", "destination?ignored", "destination#ignored", ".", "..", "destination with spaces"] {
            let text = format!("org: o\nrepos:\n- name: source\n  settings: {{name: destination}}\n- name: '{name}'\n  settings: {{visibility: public}}\n");
            let error = Config::from_yaml_str(&text, "test").expect_err("literal identities only");
            assert!(error.to_string().contains("literal repository name"), "{error}");
        }
        Config::from_yaml_str("org: o\nrepos:\n- name: .github\n- name: valid_Repo-1.2\n", "test").expect("valid literal names");
    }

    #[test]
    fn duplicate_repositories_and_ambiguous_workflow_policy_are_refused_before_planning() {
        for repos in ["[{name: repo}, {name: repo}]", "[{name: Repo}, {name: REPO}]"] {
            let error = Config::from_yaml_str(&format!("org: o\nrepos: {repos}\n"), "test").expect_err("duplicate");
            assert!(error.to_string().contains("unique ignoring case"));
        }
        for legacy in ["default_workflow_permissions: write", "can_approve_pull_request_reviews: true"] {
            let text = format!("org: o\nrepos:\n- name: r\n  settings: {{{legacy}}}\n  actions: {{default_workflow_permissions: read}}\n");
            assert!(Config::from_yaml_str(&text, "test").expect_err("mixed policy").to_string().contains("do not mix"));
        }
        let text = "org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false}\nrepos:\n- name: r\n  actions: {default_workflow_permissions: write}\n";
        assert!(Config::from_yaml_str(text, "test").expect_err("too broad").to_string().contains("broader"));
    }
}

#[cfg(test)]
mod boundary_regression_tests {
    use super::*;

    #[test]
    fn config_reader_keeps_partial_read_failures_and_successful_short_reads() {
        struct FaultingReader {
            prefix: &'static [u8],
            kind: std::io::ErrorKind,
        }
        impl std::io::Read for FaultingReader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if self.prefix.is_empty() {
                    return Err(std::io::Error::from(self.kind));
                }
                let n = buffer.len().min(self.prefix.len());
                buffer[..n].copy_from_slice(&self.prefix[..n]);
                self.prefix = &self.prefix[n..];
                Ok(n)
            }
        }
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::Other,
        ] {
            for prefix in [b"".as_slice(), b"org: o\n".as_slice()] {
                let error = read_config_yaml(FaultingReader { prefix, kind }, "config.yaml")
                    .expect_err("stream did not reach EOF");
                assert!(
                    matches!(error,crate::error::AppError::Io(ref error) if error.kind()==kind)
                );
            }
        }
        struct ShortReader {
            interrupted: bool,
            bytes: &'static [u8],
        }
        impl std::io::Read for ShortReader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                let n = buffer.len().min(self.bytes.len()).min(1);
                buffer[..n].copy_from_slice(&self.bytes[..n]);
                self.bytes = &self.bytes[n..];
                Ok(n)
            }
        }
        let value = read_config_yaml(
            ShortReader {
                interrupted: false,
                bytes: b"org: o\n",
            },
            "config.yaml",
        )
        .expect("short reads and interruption succeed");
        assert_eq!(value["org"].as_str(), Some("o"));
        let directory = tempfile::tempdir().expect("directory");
        let main = directory.path().join("main.yaml");
        std::fs::write(&main, "org: o\n").expect("main");
        assert_eq!(
            Config::from_file_with_defaults(
                main.to_str().expect("path"),
                Some(
                    directory
                        .path()
                        .join("absent.yaml")
                        .to_str()
                        .expect("missing")
                )
            )
            .expect("unopenable optional defaults stay ignored")
            .org,
            "o"
        );
    }

    #[cfg(unix)]
    #[test]
    fn directory_read_failures_remain_io_errors() {
        let directory = tempfile::tempdir().expect("directory");
        let directory_path = directory.path().to_str().expect("path");
        let error = Config::from_file_with_defaults(directory_path, None)
            .expect_err("directory cannot be read");
        assert!(matches!(error, crate::error::AppError::Io(_)), "{error}");
        let main = tempfile::NamedTempFile::new().expect("main");
        std::fs::write(main.path(), "org: o\n").expect("valid main");
        if std::fs::File::open(directory.path()).is_ok() {
            let error = Config::from_file_with_defaults(
                main.path().to_str().expect("path"),
                Some(directory_path),
            )
            .expect_err("opened defaults stream read failure");
            assert!(matches!(error, crate::error::AppError::Io(_)), "{error}");
        }
    }

    #[test]
    fn raw_yaml_parse_errors_expose_only_source_and_location() {
        const CANARY: &str = "SYNTHETIC_YAML_DUPLICATE_CREDENTIAL";
        for text in [
            format!("org: o\nrunner_groups: [{{{CANARY}: true, {CANARY}: false}}]\n"),
            format!(
                "org: o\nrepos: [{{name: r, settings: {{{CANARY}: true, {CANARY}: false}}}}]\n"
            ),
            format!("org: o\nactions: {{{CANARY}: true, {CANARY}: false}}\n"),
        ] {
            let main = tempfile::NamedTempFile::new().expect("main");
            let defaults = tempfile::NamedTempFile::new().expect("defaults");
            let main_path = main.path().to_str().expect("main path");
            let defaults_path = defaults.path().to_str().expect("defaults path");
            std::fs::write(main.path(), &text).expect("malformed main");
            let from_file = Config::from_file_with_defaults(main_path, None)
                .expect_err("duplicate key")
                .to_string();
            let from_text = Config::from_yaml_str(&text, main_path)
                .expect_err("duplicate key")
                .to_string();
            std::fs::write(main.path(), "org: o\n").expect("valid main");
            std::fs::write(defaults.path(), &text).expect("malformed defaults");
            let from_defaults = Config::from_file_with_defaults(main_path, Some(defaults_path))
                .expect_err("duplicate defaults key")
                .to_string();
            for (error, source) in [
                (from_file, main_path),
                (from_text, main_path),
                (from_defaults, defaults_path),
            ] {
                assert!(
                    error.contains(source)
                        && error.contains("invalid YAML")
                        && error.contains("line ")
                        && error.contains("column "),
                    "{error}"
                );
                assert!(!error.contains(CANARY));
            }
            let valid = format!(
                "repos: [{{name: r, settings: {{new_owner: '{CANARY}', team_ids: [11, 22]}}}}]\n"
            );
            std::fs::write(defaults.path(), valid).expect("valid defaults");
            let parsed = Config::from_file_with_defaults(main_path, Some(defaults_path))
                .expect("valid defaults still merge");
            assert_eq!(parsed.org, "o");
            assert_eq!(
                parsed.repos[0]
                    .settings
                    .get("new_owner")
                    .and_then(Value::as_str),
                Some(CANARY)
            );
            assert_eq!(
                parsed.repos[0].settings.get("team_ids"),
                Some(&serde_yaml::to_value(vec![11, 22]).expect("IDs"))
            );
        }
        let unlocated: serde_yaml::Error = serde::de::Error::custom(CANARY);
        let error = yaml_input_error("config.yaml", unlocated).to_string();
        assert!(error.contains("config.yaml: invalid YAML"));
        assert!(!error.contains(CANARY));
    }

    #[test]
    fn empty_actions_cannot_hide_mixed_legacy_policy() {
        for actions in [
            "{}",
            "{default_workflow_permissions: null}",
            "{can_approve_pull_request_reviews: null}",
            "{default_workflow_permissions: read}",
        ] {
            for legacy in [
                "default_workflow_permissions: write",
                "can_approve_pull_request_reviews: true",
                "default_workflow_permissions: null",
            ] {
                let yaml = format!(
                    "org: o\nrepos: [{{name: r, actions: {actions}, settings: {{{legacy}}}}}]\n"
                );
                let error = Config::from_yaml_str(&yaml, "mixed")
                    .expect_err("mixed policy")
                    .to_string();
                assert!(
                    error.contains("repos[0]: do not mix actions with legacy"),
                    "{error}"
                );
            }
        }
        for actions in ["{}", "{default_workflow_permissions: null}", "null"] {
            let yaml = format!("org: o\nrepos: [{{name: r, actions: {actions}}}]\n");
            assert!(Config::from_yaml_str(&yaml, "empty")
                .expect("empty policy")
                .repos[0]
                .actions
                .is_none());
        }
        for prefix in ["", "actions: null,"] {
            let yaml = format!("org: o\nrepos: [{{name: r, {prefix} settings: {{default_workflow_permissions: write, can_approve_pull_request_reviews: true}}}}]\n");
            let parsed = Config::from_yaml_str(&yaml, "legacy").expect("legacy-only policy");
            assert_eq!(
                parsed.repos[0]
                    .actions
                    .as_ref()
                    .expect("promoted")
                    .default_workflow_permissions,
                Some(WorkflowPermissions::Write)
            );
        }
    }

    #[test]
    fn rename_refusals_use_only_field_and_row_context() {
        const OPAQUE: &str = "SYNTHETIC_RENAME_SECRET";
        for reverse in [false, true] {
            for case in [OPAQUE.to_string(), OPAQUE.to_ascii_lowercase()] {
                let mut rows = [
                    format!("- name: first\n  settings: {{name: {case}}}\n"),
                    format!("- name: {OPAQUE}\n"),
                ];
                if reverse {
                    rows.reverse();
                }
                let error = Config::from_yaml_str(
                    &format!("org: o\nrepos:\n{}{}", rows[0], rows[1]),
                    "rename",
                )
                .expect_err("collision")
                .to_string();
                assert!(
                    error.contains("settings.name")
                        && error.contains("repos[0]")
                        && error.contains("repos[1]")
                        && error.contains("also configured"),
                    "{error}"
                );
                assert!(!error
                    .to_ascii_lowercase()
                    .contains(&OPAQUE.to_ascii_lowercase()));
                let yaml = format!("org: o\nrepos:\n- name: first\n  settings: {{name: {case}}}\n- name: second\n  settings: {{name: {OPAQUE}}}\n");
                let error = Config::from_yaml_str(&yaml, "rename")
                    .expect_err("shared target")
                    .to_string();
                assert!(
                    error.contains("repos[1].settings.name")
                        && error.contains("repos[0].settings.name")
                        && error.contains("shared"),
                    "{error}"
                );
                assert!(!error
                    .to_ascii_lowercase()
                    .contains(&OPAQUE.to_ascii_lowercase()));
            }
        }
        for target in ["First", OPAQUE] {
            Config::from_yaml_str(
                &format!("org: o\nrepos: [{{name: first, settings: {{name: {target}}}}}]\n"),
                "valid rename",
            )
            .expect("standalone or case-only rename");
        }
        let error = Config::from_yaml_str(
            &format!("org: o\nrepos: [{{name: first, settings: {{name: 'owner/{OPAQUE}'}}}}]\n"),
            "invalid rename",
        )
        .expect_err("nonliteral")
        .to_string();
        assert!(error.contains("repos[0].settings.name"));
        assert!(!error.contains(OPAQUE));
    }
}
