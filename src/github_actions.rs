//! Read, plan, and apply explicitly declared Actions security policies.
//!
//! Every admission decision is validated before the first write. Runner admission
//! changes precede repository visibility writes, so publishing a repo cannot retain
//! repository-level runner access by accident.

use super::*;
use crate::config::{
    ForkApprovalPolicy, RunnerAdmission, RunnerGroup, SelfHostedRunners, WorkflowSettings,
};

#[derive(Default)]
pub(super) struct ImportedActionsPolicy {
    pub repositories: std::collections::BTreeMap<u64, RepositoryObservation>,
    // Only successful live reads belong here; retained declarations are not evidence.
    pub workflows: std::collections::BTreeMap<String, WorkflowSettings>,
}

fn workflow_permissions_increase(desired: &WorkflowSettings, held: &WorkflowSettings) -> bool {
    desired.default_workflow_permissions == Some(crate::config::WorkflowPermissions::Write)
        && held.default_workflow_permissions != Some(crate::config::WorkflowPermissions::Write)
        || desired.can_approve_pull_request_reviews == Some(true)
            && held.can_approve_pull_request_reviews != Some(true)
}

fn requests_workflow_authority(policy: &WorkflowSettings) -> bool {
    policy.default_workflow_permissions == Some(crate::config::WorkflowPermissions::Write)
        || policy.can_approve_pull_request_reviews == Some(true)
}

fn retains_workflow_authority(file: &Config) -> bool {
    file.repos
        .iter()
        .filter_map(|repo| repo.actions.as_ref())
        .any(requests_workflow_authority)
}

fn verify_transfer_workflow_scope(
    config: &Config,
    repo: &Repo,
    configured: &std::collections::BTreeMap<u64, usize>,
) -> AppResult<()> {
    if config.repos.iter().enumerate().any(|(index, candidate)| {
        candidate.settings.contains_key("new_owner")
            && !configured.values().any(|known| *known == index)
    }) {
        return Err(AppError::Config(format!("Repo {}: workflow-token permission increases cannot run with unresolved transfer identities; resolve, create, or transfer those repositories in a separate sync", repo.name)));
    }
    if repo.settings.contains_key("new_owner") {
        return Err(AppError::Config(format!("Repo {}: transfer and workflow-token permission increases require separate syncs against freshly verified owners", repo.name)));
    }
    Ok(())
}

pub(super) fn has_actions_settings(repo: &Repo) -> bool {
    ACTIONS_SETTING_FIELDS
        .iter()
        .any(|(key, _)| repo.settings.contains_key(*key))
}

pub(super) fn checked_actions_setting(
    name: &str,
    key: &str,
    value: &serde_yaml::Value,
) -> AppResult<serde_yaml::Value> {
    let valid = match key {
        "enabled" | "github_owned_allowed" | "verified_allowed" => value.as_bool().is_some(),
        "allowed_actions" => matches!(value.as_str(), Some("all" | "local_only" | "selected")),
        "access_level" => matches!(
            value.as_str(),
            Some("none" | "user" | "organization" | "enterprise")
        ),
        "patterns_allowed" => {
            if let Some(mut patterns) = value.as_sequence().and_then(|values| {
                values
                    .iter()
                    .map(|v| v.as_str())
                    .collect::<Option<Vec<_>>>()
            }) {
                patterns.sort_unstable();
                patterns.dedup();
                return serde_yaml::to_value(patterns).map_err(Into::into);
            }
            false
        }
        _ => false,
    };
    if valid {
        Ok(value.clone())
    } else {
        let expected = match key {
            "enabled" | "github_owned_allowed" | "verified_allowed" => "true or false",
            "allowed_actions" => "all, local_only, or selected",
            "access_level" => "none, user, organization, or enterprise",
            "patterns_allowed" => "a sequence of strings",
            _ => "a supported Actions setting",
        };
        Err(AppError::Config(format!(
            "Repo {name}: invalid `settings.{key}`; expected {expected}"
        )))
    }
}

pub(super) fn validate_actions_settings(repo: &Repo) -> AppResult<()> {
    for (key, _) in ACTIONS_SETTING_FIELDS {
        if let Some(value) = repo.settings.get(key) {
            checked_actions_setting(&repo.name, key, value)?;
        }
    }
    let selected_fields = ACTIONS_SETTING_FIELDS.iter().any(|(key, endpoint)| {
        *endpoint == "/selected-actions" && repo.settings.contains_key(*key)
    });
    if selected_fields
        && repo
            .settings
            .get("allowed_actions")
            .is_some_and(|mode| mode.as_str() != Some("selected"))
    {
        return Err(AppError::Config(format!("Repo {}: selected-action settings require allowed_actions: selected when a target mode is declared", repo.name)));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum RepoPolicyStage {
    Ready,
    SettingsApplied,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum ActionsSettingsRead {
    Verify,
    BeforeApply,
}

#[derive(Clone, Debug)]
pub(super) struct AdmissionSnapshot {
    policy: SelfHostedRunners,
    selected_ids: Vec<u64>,
}

pub(super) fn consistent_visibility(
    name: &str,
    private: Option<bool>,
    visibility: Option<&str>,
) -> AppResult<()> {
    if visibility.is_some_and(|v| {
        !matches!(v, "public" | "private" | "internal")
            || private.is_some_and(|p| p != (v != "public"))
    }) {
        return Err(AppError::GitHubApi(format!(
            "Repo {name}: unverifiable or inconsistent live visibility"
        )));
    }
    Ok(())
}

pub(super) fn requested_visibility(repo: &Repo) -> AppResult<Option<&str>> {
    written_public(repo)?;
    Ok(repo
        .settings
        .get("visibility")
        .and_then(|v| v.as_str())
        .or_else(|| {
            repo.settings
                .get("private")
                .and_then(|v| v.as_bool())
                .map(|private| if private { "private" } else { "public" })
        }))
}

fn visibility_narrows(live: Option<&str>, desired: Option<&str>) -> bool {
    matches!(
        (live, desired),
        (Some("public"), Some("private" | "internal"))
            | (Some("internal"), Some("private"))
            | (None, Some("private" | "internal"))
    )
}

pub(super) fn detail_visibility<'a>(
    name: &str,
    details: &'a RepoSettings,
) -> AppResult<(Option<bool>, Option<&'a str>)> {
    let private = details
        .get("private")
        .map(|v| {
            v.as_bool().ok_or_else(|| {
                AppError::GitHubApi(format!("Repo {name}: malformed private visibility flag"))
            })
        })
        .transpose()?;
    let visibility = details
        .get("visibility")
        .map(|v| {
            v.as_str().ok_or_else(|| {
                AppError::GitHubApi(format!("Repo {name}: malformed visibility value"))
            })
        })
        .transpose()?;
    consistent_visibility(name, private, visibility)?;
    Ok((private, visibility))
}

pub(super) fn reconcile_visibility(
    name: &str,
    inventory: (Option<bool>, Option<&str>),
    detail: (Option<bool>, Option<&str>),
) -> AppResult<Option<String>> {
    consistent_visibility(name, inventory.0, inventory.1)?;
    consistent_visibility(name, detail.0, detail.1)?;
    if inventory.0.zip(detail.0).is_some_and(|(a, b)| a != b)
        || inventory.1.zip(detail.1).is_some_and(|(a, b)| a != b)
    {
        return Err(AppError::GitHubApi(format!(
            "Repo {name}: conflicting inventory and detail visibility evidence"
        )));
    }
    let private = inventory.0.or(detail.0);
    let visibility = inventory.1.or(detail.1);
    consistent_visibility(name, private, visibility)?;
    Ok(visibility
        .map(str::to_string)
        .or_else(|| (private == Some(false)).then(|| "public".into())))
}

pub(super) fn reconcile_archive(
    name: &str,
    inventory: Option<bool>,
    detail: Option<bool>,
) -> AppResult<Option<bool>> {
    if inventory.zip(detail).is_some_and(|(a, b)| a != b) {
        return Err(AppError::GitHubApi(format!(
            "Repo {name}: conflicting inventory and detail archive state"
        )));
    }
    Ok(detail.or(inventory))
}

/// Evidence omitted from the serialized config, bound to its canonical repository name.
#[derive(Clone, Debug)]
pub(super) struct ImportedRepositoryObservation {
    pub(super) id: Option<u64>,
    pub(super) archived: Option<bool>,
    pub(super) private: Option<bool>,
    pub(super) visibility: Option<String>,
}

#[derive(Clone, Debug)]
pub(super) struct RepositoryObservation {
    declared: String,
    canonical: String,
    archived: Option<bool>,
    private: Option<bool>,
    visibility: Option<String>,
}

pub(super) type PolicyPlan = (
    Vec<PolicyChange>,
    Vec<String>,
    Option<AdmissionSnapshot>,
    std::collections::BTreeMap<u64, RepositoryObservation>,
);

fn remember_observation(
    observed: &mut std::collections::BTreeMap<u64, RepositoryObservation>,
    id: u64,
    declared: &str,
    canonical: &str,
    privacy: (Option<bool>, Option<&str>),
    archive: Option<bool>,
) -> AppResult<()> {
    if id == 0 {
        return Err(AppError::GitHubApi(format!(
            "Repo {declared}: repository observation has no positive identity"
        )));
    }
    consistent_visibility(canonical, privacy.0, privacy.1)?;
    if observed.iter().any(|(known_id, known)| {
        *known_id != id
            && (known.canonical.eq_ignore_ascii_case(canonical)
                || known.declared.eq_ignore_ascii_case(declared))
    }) {
        return Err(AppError::GitHubApi(format!(
            "Repo {declared}: repository observation identity changed for the same name"
        )));
    }
    if let Some(known) = observed.get_mut(&id) {
        if !known.canonical.eq_ignore_ascii_case(canonical)
            || !known.declared.eq_ignore_ascii_case(declared)
        {
            return Err(AppError::GitHubApi(format!(
                "Repo {declared}: repository observation identity changed"
            )));
        }
        known.visibility = reconcile_visibility(
            canonical,
            (known.private, known.visibility.as_deref()),
            privacy,
        )?;
        known.private = known.private.or(privacy.0);
        known.archived = reconcile_archive(canonical, known.archived, archive)?;
    } else {
        observed.insert(
            id,
            RepositoryObservation {
                declared: declared.into(),
                canonical: canonical.into(),
                archived: archive,
                private: privacy.0,
                visibility: reconcile_visibility(canonical, (None, None), privacy)?,
            },
        );
    }
    Ok(())
}

pub(super) fn merge_imported_repository_observations(
    imported: &mut std::collections::BTreeMap<String, ImportedRepositoryObservation>,
    observed: std::collections::BTreeMap<u64, RepositoryObservation>,
) -> AppResult<()> {
    for (id, observed) in observed {
        if let Some(known) = imported.get_mut(&observed.canonical.to_ascii_lowercase()) {
            if known.id != Some(id) {
                return Err(AppError::GitHubApi(format!(
                    "Repo {}: policy observation differs from the imported repository identity",
                    observed.canonical
                )));
            }
            known.archived =
                reconcile_archive(&observed.canonical, known.archived, observed.archived)?;
            known.visibility = reconcile_visibility(
                &observed.canonical,
                (known.private, known.visibility.as_deref()),
                (observed.private, observed.visibility.as_deref()),
            )?;
            known.private = known.private.or(observed.private);
        }
    }
    Ok(())
}

fn deserialize_optional_archive<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<bool>, D::Error> {
    // Omission is unknown; a present null or non-Boolean value is malformed.
    bool::deserialize(deserializer).map(Some)
}

#[derive(Debug)]
pub(super) struct PolicyChange {
    method: Method,
    url: String,
    body: serde_json::Value,
    description: String,
    /// Bound to a repository operation instead of the global immediate stage.
    after_repo_ready: Option<String>,
    stage: RepoPolicyStage,
    /// Recheck explicit repository restrictions after an organization relaxation.
    verify_workflow: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub(super) struct AdmissionRepo {
    id: u64,
    name: String,
    private: bool,
    #[serde(default, deserialize_with = "deserialize_optional_archive")]
    archived: Option<bool>,
    #[serde(default)]
    visibility: Option<String>,
}

pub(super) fn update_import_archive(
    inventory: &mut [AdmissionRepo],
    name: &str,
    archive: Option<bool>,
) -> AppResult<()> {
    if let Some(known) = inventory
        .iter_mut()
        .find(|known| known.name.eq_ignore_ascii_case(name))
    {
        known.archived = reconcile_archive(name, known.archived, archive)?;
    }
    Ok(())
}

pub(super) fn update_import_visibility(
    inventory: &mut [AdmissionRepo],
    name: &str,
    id: Option<u64>,
    privacy: (Option<bool>, Option<&str>),
) -> AppResult<()> {
    let id = id.filter(|id| *id > 0).ok_or_else(|| {
        AppError::GitHubApi(format!(
            "Repo {name}: imported visibility has no positive identity"
        ))
    })?;
    verified_inventory_identity(inventory, name, id)?;
    let known = inventory
        .iter_mut()
        .find(|known| known.id == id)
        .ok_or_else(|| {
            AppError::GitHubApi(format!(
                "Repo {name}: imported visibility is absent from inventory"
            ))
        })?;
    known.visibility = reconcile_visibility(
        name,
        (Some(known.private), known.visibility.as_deref()),
        privacy,
    )?;
    Ok(())
}

fn verified_inventory_identity<'a>(
    inventory: &'a [AdmissionRepo],
    name: &str,
    id: u64,
) -> AppResult<&'a AdmissionRepo> {
    let by_id: Vec<_> = inventory.iter().filter(|repo| repo.id == id).collect();
    let by_name: Vec<_> = inventory
        .iter()
        .filter(|repo| repo.name.eq_ignore_ascii_case(name))
        .collect();
    if id == 0 || by_id.len() != 1 || by_name.len() != 1 || by_name[0].id != id {
        return Err(AppError::GitHubApi(format!(
            "Repo {name}: conflicting or unverifiable inventory identity for ID {id}"
        )));
    }
    Ok(by_id[0])
}

#[derive(Debug, Deserialize)]
struct LiveGroup {
    id: u64,
    name: String,
    allows_public_repositories: bool,
    #[serde(default)]
    restricted_to_workflows: bool,
    #[serde(default, deserialize_with = "present_workflows")]
    selected_workflows: Option<Vec<String>>,
    inherited: bool,
    #[serde(default)]
    workflow_restrictions_read_only: bool,
}

fn present_workflows<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Vec::<String>::deserialize(deserializer).map(Some)
}

impl LiveGroup {
    /// Enterprise inheritance establishes ownership; read-only status only limits writes.
    fn verify_workflow_owners(&self, organization: &str, desired: &RunnerGroup) -> AppResult<()> {
        if !self.inherited {
            for selector in &desired.selected_workflows {
                if !selector
                    .split_once('/')
                    .is_some_and(|(owner, _)| owner.eq_ignore_ascii_case(organization))
                {
                    return Err(AppError::Config(format!(
                        "Runner group `{}` is organization-owned; selected workflow `{selector}` must belong to organization {organization}", self.name
                    )));
                }
            }
        }
        Ok(())
    }

    fn policy(&self) -> AppResult<RunnerGroup> {
        Ok(RunnerGroup {
            name: self.name.clone(),
            allows_public_repositories: self.allows_public_repositories,
            restricted_to_workflows: self.restricted_to_workflows,
            selected_workflows: if self.restricted_to_workflows {
                sorted(self.selected_workflows.as_ref().ok_or_else(|| {
                    AppError::GitHubApi(format!(
                        "Runner group `{}` omits its restricted workflow list",
                        self.name
                    ))
                })?)
            } else {
                Vec::new()
            },
        })
    }
}

fn unique_runner_group<'a>(groups: &'a [LiveGroup], name: &str) -> AppResult<&'a LiveGroup> {
    let matches: Vec<_> = groups.iter().filter(|group| group.name == name).collect();
    let [live] = matches.as_slice() else {
        return Err(AppError::Config(format!(
            "Runner group `{name}` must name exactly one existing group; found {}",
            matches.len()
        )));
    };
    Ok(live)
}

fn normalized_policy(mut policy: SelfHostedRunners) -> SelfHostedRunners {
    for name in &mut policy.selected_repositories {
        name.make_ascii_lowercase();
    }
    policy
        .selected_repositories
        .sort_by_key(|n| n.to_ascii_lowercase());
    policy
}

/// A replacement must satisfy the same existence contract as an initially missing repository.
pub(super) fn requires_existing_security_scope(
    config: &Config,
    repo: &Repo,
    observed: &std::collections::BTreeMap<u64, RepositoryObservation>,
) -> AppResult<bool> {
    Ok(observed
        .values()
        .any(|known| known.declared.eq_ignore_ascii_case(&repo.name))
        || repo.release_protection.is_some()
        || repo.actions.as_ref().is_some_and(|p| p.is_managed())
        || config
            .actions
            .as_ref()
            .and_then(|p| p.self_hosted_runners.as_ref())
            .is_some_and(|p| {
                p.enabled_repositories == RunnerAdmission::Selected
                    && p.selected_repositories
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(&repo.name))
            })
        || config
            .actions
            .as_ref()
            .is_some_and(|p| p.approval_policy.is_some())
            && (repo.visibility.as_deref() == Some("public")
                || written_public(repo)? == Some(true)))
}

pub(super) fn missing_security_scope(repo: &Repo) -> AppError {
    AppError::GitHubApi(format!("Repo {} is missing or inaccessible; cannot verify its managed security policy or treat a replacement as the previously verified repository. Create the repository first without repository workflow/runner-selection policy. Public fork-approval scope requires a separate Actions disabled staged transition.", repo.name))
}

/// Minted only by an authenticated Enterprise plan read; scoped to this operation's organization.
pub(super) struct VerifiedPatternSupport {
    organization: String,
}

impl GitHubClient {
    pub(super) async fn verify_action_pattern_support(
        &self,
        repo: &Repo,
        public: bool,
    ) -> AppResult<Option<VerifiedPatternSupport>> {
        if repo.settings.contains_key("patterns_allowed") && !public {
            // A matching value alone does not prove enforcement: GitHub ignores private
            // repository patterns outside Enterprise, including after a visibility PATCH.
            let organization = self.actions_value(&format!("/orgs/{}", self.org)).await?;
            if !organization["login"]
                .as_str()
                .is_some_and(|login| login.eq_ignore_ascii_case(&self.org))
                || organization["id"].as_u64().is_none_or(|id| id == 0)
                || organization["type"].as_str() != Some("Organization")
                || organization["plan"]["name"].as_str() != Some("enterprise")
            {
                return Err(AppError::GitHubApi(format!("Repo {}: patterns_allowed on nonpublic repositories requires a verified Enterprise organization plan; GitHub App credentials need Organization plan read permission", repo.name)));
            }
            return Ok(Some(VerifiedPatternSupport {
                organization: self.org.clone(),
            }));
        }
        Ok(None)
    }

    pub(super) async fn read_declared_actions_settings(
        &self,
        repo: &Repo,
        public: bool,
        purpose: ActionsSettingsRead,
    ) -> AppResult<RepoSettings> {
        self.read_declared_actions_settings_with_support(repo, public, purpose, None)
            .await
    }

    pub(super) async fn read_declared_actions_settings_with_support(
        &self,
        repo: &Repo,
        public: bool,
        purpose: ActionsSettingsRead,
        support: Option<&VerifiedPatternSupport>,
    ) -> AppResult<RepoSettings> {
        let target_public = if purpose == ActionsSettingsRead::BeforeApply {
            requested_visibility(repo)?.map_or(public, |visibility| visibility == "public")
        } else {
            public
        };
        if !support.is_some_and(|proof| proof.organization.eq_ignore_ascii_case(&self.org)) {
            self.verify_action_pattern_support(repo, target_public)
                .await?;
        }
        let mut endpoints = std::collections::BTreeMap::<&str, Vec<&str>>::new();
        let mut settings = RepoSettings::new();
        for (key, endpoint) in ACTIONS_SETTING_FIELDS {
            if repo.settings.contains_key(key) {
                if key == ACCESS_LEVEL && public {
                    if purpose == ActionsSettingsRead::BeforeApply
                        && matches!(requested_visibility(repo)?, Some("private" | "internal"))
                    {
                        // Public access is undefined until the visibility PATCH.
                        // Leave it unknown so the declared restriction is written afterward.
                        continue;
                    }
                    settings.insert(key.into(), serde_yaml::Value::String("none".into()));
                } else {
                    endpoints.entry(endpoint).or_default().push(key);
                }
            }
        }
        // GitHub exposes selected-action settings only after selecting that mode.
        // For an apply transition, unavailable fields stay unknown so the later
        // settings stage writes them after the mode PUT has succeeded.
        let selecting = endpoints.contains_key("/selected-actions");
        if selecting {
            endpoints.entry("").or_default();
        }
        let mut selected_mode = false;
        for (endpoint, keys) in endpoints {
            if endpoint == "/selected-actions" && !selected_mode {
                if purpose == ActionsSettingsRead::BeforeApply
                    && repo
                        .settings
                        .get("allowed_actions")
                        .and_then(|v| v.as_str())
                        == Some("selected")
                {
                    continue;
                }
                return Err(AppError::GitHubApi(format!("Repo {}: selected-action settings are unreadable until allowed_actions is selected", repo.name)));
            }
            let value = if endpoint == "/access" {
                json!({"access_level": self.get_access_level(&repo.name).await?})
            } else {
                self.actions_value(&format!(
                    "/repos/{}/{}/actions/permissions{endpoint}",
                    self.org, repo.name
                ))
                .await?
            };
            if endpoint.is_empty() && selecting {
                if let Some(mode) = value.get("allowed_actions") {
                    selected_mode = checked_actions_setting(
                        &repo.name,
                        "allowed_actions",
                        &serde_yaml::to_value(mode)?,
                    )
                    .map_err(|_| {
                        AppError::GitHubApi(format!(
                            "Repo {}: unreadable live allowed_actions mode",
                            repo.name
                        ))
                    })?
                    .as_str()
                        == Some("selected");
                } else if purpose != ActionsSettingsRead::BeforeApply
                    || !repo.settings.contains_key("allowed_actions")
                {
                    return Err(AppError::GitHubApi(format!(
                        "Repo {}: missing live allowed_actions mode",
                        repo.name
                    )));
                }
            }
            for key in keys {
                if value
                    .as_object()
                    .is_some_and(|object| !object.contains_key(key))
                    && purpose == ActionsSettingsRead::BeforeApply
                    && (key == "allowed_actions" || endpoint == "/selected-actions")
                    && repo.settings.contains_key(key)
                {
                    // Optional in GitHub's response: an explicit target establishes it.
                    continue;
                }
                let observed = serde_yaml::to_value(value.get(key).ok_or_else(|| {
                    AppError::GitHubApi(format!(
                        "Repo {}: unreadable Actions setting {key}",
                        repo.name
                    ))
                })?)?;
                let observed =
                    checked_actions_setting(&repo.name, key, &observed).map_err(|_| {
                        AppError::GitHubApi(format!(
                            "Unreadable live Actions setting {key} for repo {}",
                            repo.name
                        ))
                    })?;
                settings.insert(key.into(), observed);
            }
        }
        Ok(settings)
    }

    async fn actions_value(&self, path: &str) -> AppResult<serde_json::Value> {
        let url = format!("{}{}", self.api_url, path);
        serde_json::from_str(&self.get(&url).await?.text().await?)
            .map_err(|e| AppError::GitHubApi(format!("Unexpected response from {url}: {e}")))
    }

    /// GitHub's enveloped lists need pagination just like bare-array endpoints.
    async fn actions_list<T: DeserializeOwned>(&self, path: &str, key: &str) -> AppResult<Vec<T>> {
        let mut result = Vec::new();
        let mut next = Some(format!("{}{}", self.api_url, path));
        let mut expected = None;
        let mut visited = std::collections::HashSet::new();
        let mut identities = std::collections::HashSet::new();
        while let Some(url) = next {
            if !visited.insert(url.clone()) {
                return Err(AppError::GitHubApi(format!(
                    "Repeated Actions page URL {url}"
                )));
            }
            let response = self.get(&url).await?;
            next = next_page(response.headers())?
                .map(|target| {
                    reqwest::Url::parse(&url)
                        .and_then(|base| base.join(&target))
                        .map(|url| url.to_string())
                        .map_err(|e| {
                            AppError::GitHubApi(format!("Invalid next page of {url}: {e}"))
                        })
                })
                .transpose()?;
            if next
                .as_ref()
                .is_some_and(|url| !url.starts_with(&format!("{}/", self.api_url)))
            {
                return Err(AppError::GitHubApi(
                    "Refusing an Actions pagination URL outside the API".into(),
                ));
            }
            let body: serde_json::Value = serde_json::from_str(&response.text().await?)?;
            let count = body["total_count"]
                .as_u64()
                .ok_or_else(|| AppError::GitHubApi(format!("Missing total_count from {url}")))?;
            if expected.is_some_and(|n| n != count) {
                return Err(AppError::GitHubApi(format!(
                    "Actions list changed while reading {url}; inspect the policy again"
                )));
            }
            expected = Some(count);
            if matches!(key, "repositories" | "runner_groups") {
                let rows = body[key]
                    .as_array()
                    .ok_or_else(|| AppError::GitHubApi(format!("Invalid {key} from {url}")))?;
                for row in rows {
                    let id = row["id"].as_u64().filter(|id| *id > 0).ok_or_else(|| {
                        AppError::GitHubApi(format!("Missing {key} identity from {url}"))
                    })?;
                    if !identities.insert(id) {
                        return Err(AppError::GitHubApi(format!(
                            "Repeated {key} identity {id}; membership changed during pagination"
                        )));
                    }
                }
            }
            let entries: Vec<T> = serde_json::from_value(body[key].clone())
                .map_err(|_| AppError::GitHubApi(format!("Invalid {key} from {url}")))?;
            if entries.is_empty() && next.is_some() {
                return Err(AppError::GitHubApi(format!(
                    "Empty Actions page {url} has a next page; cannot verify progress"
                )));
            }
            result.extend(entries);
            if result.len() as u64 > count {
                return Err(AppError::GitHubApi(format!(
                    "Actions list {path} exceeds total_count {count}"
                )));
            }
        }
        if expected != Some(result.len() as u64) {
            return Err(AppError::GitHubApi(format!(
                "Incomplete Actions list {path}: read {} entries, expected {expected:?}",
                result.len()
            )));
        }
        Ok(result)
    }

    async fn runner_admission(&self) -> AppResult<AdmissionSnapshot> {
        let mut inventory = None;
        self.runner_admission_with_inventory(&mut inventory).await
    }

    async fn runner_admission_with_inventory(
        &self,
        inventory: &mut Option<Vec<AdmissionRepo>>,
    ) -> AppResult<AdmissionSnapshot> {
        let path = format!("/orgs/{}/actions/permissions/self-hosted-runners", self.org);
        let state = self.actions_value(&path).await?;
        let mode: RunnerAdmission = serde_json::from_value(state["enabled_repositories"].clone())
            .map_err(|_| {
            AppError::GitHubApi(format!("Invalid runner-admission mode from {path}"))
        })?;
        let mut selected_ids = Vec::new();
        let selected_repositories = if mode == RunnerAdmission::Selected {
            let repos: Vec<serde_json::Value> = self
                .actions_list(&format!("{path}/repositories?per_page=100"), "repositories")
                .await?;
            // Validate identities before projecting the membership into names.
            // Held public selections must remain removable, so privacy is not
            // part of this identity-only verification.
            // Retain the first authenticated snapshot for later operation guards.
            // Empty held membership needs no inventory and must not cache absence.
            if inventory.is_none() && !repos.is_empty() {
                *inventory = Some(
                    self.get_all(&format!(
                        "{}/orgs/{}/repos?type=all&per_page=100",
                        self.api_url, self.org
                    ))
                    .await?,
                );
            }
            let inventory = inventory.as_deref().unwrap_or(&[]);
            repos
                .into_iter()
                .map(|r| {
                    let id = r["id"].as_u64().ok_or_else(|| {
                        AppError::GitHubApi("Selected runner repository has no ID".into())
                    })?;
                    let name = r["name"].as_str().ok_or_else(|| {
                        AppError::GitHubApi("Selected runner repository has no name".into())
                    })?;
                    verified_inventory_identity(inventory, name, id)?;
                    selected_ids.push(id);
                    Ok(name.to_string())
                })
                .collect::<AppResult<Vec<_>>>()?
        } else {
            Vec::new()
        };
        selected_ids.sort_unstable();
        Ok(AdmissionSnapshot {
            policy: normalized_policy(SelfHostedRunners {
                enabled_repositories: mode,
                selected_repositories,
            }),
            selected_ids,
        })
    }

    async fn fork_approval(&self) -> AppResult<ForkApprovalPolicy> {
        let state = self
            .actions_value(&format!(
                "/orgs/{}/actions/permissions/fork-pr-contributor-approval",
                self.org
            ))
            .await?;
        serde_json::from_value(state["approval_policy"].clone()).map_err(|_| {
            AppError::GitHubApi(format!(
                "Invalid fork-PR approval policy for organization {}",
                self.org
            ))
        })
    }

    async fn workflow_settings(&self, repo: &str) -> AppResult<WorkflowSettings> {
        let state = self
            .actions_value(&format!(
                "/repos/{}/{repo}/actions/permissions/workflow",
                self.org
            ))
            .await?;
        Ok(WorkflowSettings {
            default_workflow_permissions: Some(
                serde_json::from_value(state["default_workflow_permissions"].clone()).map_err(
                    |_| {
                        AppError::GitHubApi(format!(
                            "Repo {repo}: invalid live default_workflow_permissions"
                        ))
                    },
                )?,
            ),
            can_approve_pull_request_reviews: Some(
                state["can_approve_pull_request_reviews"]
                    .as_bool()
                    .ok_or_else(|| {
                        AppError::GitHubApi(format!(
                            "Repo {repo}: missing can_approve_pull_request_reviews"
                        ))
                    })?,
            ),
        })
    }

    /// Applied admission must be observable before a newly created repository
    /// can have a public phase. A failed readback leaves creation untouched.
    pub(super) async fn verify_creation_admission(
        &self,
        repo: &Repo,
        desired: Option<&AdmissionSnapshot>,
    ) -> AppResult<()> {
        let visibility = repo.visibility.as_deref().ok_or_else(|| {
            AppError::Config(format!(
                "Repo {} needs an explicit creation visibility (public, private, or internal)",
                repo.name
            ))
        })?;
        if !matches!(visibility, "public" | "private" | "internal") {
            return Err(AppError::Config(format!(
                "Repo {} has an unsupported creation visibility",
                repo.name
            )));
        }
        let guarded = visibility == "public"
            || written_public(repo)? == Some(true)
            || visibility == "private"
                && repo.settings.get("visibility").and_then(|v| v.as_str()) == Some("internal");
        if !guarded {
            return Ok(());
        }
        let held = self.runner_admission().await?;
        let excluded = held.policy.enabled_repositories != RunnerAdmission::All
            && !held
                .policy
                .selected_repositories
                .iter()
                .any(|name| name.eq_ignore_ascii_case(&repo.name));
        if !excluded
            || desired.is_some_and(|wanted| {
                wanted.policy.enabled_repositories != held.policy.enabled_repositories
                    || wanted.selected_ids != held.selected_ids
            })
        {
            return Err(AppError::GitHubApi(format!("Repo {}: live runner-admission readback did not confirm safe creation; repository was not created", repo.name)));
        }
        Ok(())
    }

    pub(super) fn verify_repository_detail_identity(
        &self,
        name: &str,
        id: Option<u64>,
        detail: &RepoSettings,
    ) -> AppResult<()> {
        if id.is_some_and(|id| detail.get("id").and_then(|v| v.as_u64()) != Some(id))
            || detail.get("name").is_some_and(|v| {
                !v.as_str()
                    .is_some_and(|value| value.eq_ignore_ascii_case(name))
            })
            || detail.get("full_name").is_some_and(|v| {
                !v.as_str().is_some_and(|value| {
                    value.eq_ignore_ascii_case(&format!("{}/{name}", self.org))
                })
            })
        {
            return Err(AppError::GitHubApi(format!(
                "Repo {name}: conflicting inventory and detail repository identity"
            )));
        }
        Ok(())
    }

    fn publication_identity<'a>(
        &self,
        requested: &str,
        detail: &'a RepoSettings,
    ) -> AppResult<(u64, &'a str)> {
        let id = detail
            .get("id")
            .and_then(|v| v.as_u64())
            .filter(|id| *id > 0)
            .ok_or_else(|| {
                AppError::GitHubApi(format!(
                    "Repo {requested}: publication metadata has no positive repository ID"
                ))
            })?;
        let name = detail
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|name| {
                !name.is_empty()
                    && *name != "."
                    && *name != ".."
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
            })
            .ok_or_else(|| {
                AppError::GitHubApi(format!(
                    "Repo {requested}: publication metadata has no literal canonical name"
                ))
            })?;
        if !detail
            .get("full_name")
            .and_then(|v| v.as_str())
            .is_some_and(|full| full.eq_ignore_ascii_case(&format!("{}/{name}", self.org)))
        {
            return Err(AppError::GitHubApi(format!(
                "Repo {requested}: publication metadata does not verify ownership by {}",
                self.org
            )));
        }
        self.verify_repository_detail_identity(name, Some(id), detail)?;
        Ok((id, name))
    }

    async fn configured_repository_ids(
        &self,
        config: &Config,
        inventory: &[AdmissionRepo],
        observed: &mut std::collections::BTreeMap<u64, RepositoryObservation>,
    ) -> AppResult<std::collections::BTreeMap<u64, usize>> {
        let mut configured = std::collections::BTreeMap::new();
        let release_scope = config.repos.iter().any(|r| r.release_protection.is_some());
        for (index, repo) in config.repos.iter().enumerate() {
            let live = inventory
                .iter()
                .find(|r| r.name.eq_ignore_ascii_case(&repo.name));
            let id = if let Some(live) = live {
                Some(live.id)
            } else if archived(&repo.settings, &repo.name)? == Some(false)
                || written_public(repo)?.is_some()
                || has_actions_settings(repo)
                || repo.settings.contains_key("new_owner")
                || release_scope // any otherwise unmanaged old name may alias a protected repository
                || repo.visibility.as_deref().is_some_and(|v| v != "private")
            {
                let state = match self.get_repo_settings(&repo.name).await {
                    Ok(state) => Some(state),
                    Err(AppError::GitHubResponse {
                        status: reqwest::StatusCode::NOT_FOUND,
                        ..
                    }) => None,
                    Err(error) => return Err(error),
                };
                if let Some(state) = state {
                    let id = state
                        .get("id")
                        .and_then(|v| v.as_u64())
                        .filter(|id| *id > 0);
                    let name = state.get("name").and_then(|v| v.as_str());
                    let full = state.get("full_name").and_then(|v| v.as_str());
                    let (Some(id), Some(name), Some(full)) = (id, name, full) else {
                        return Err(AppError::GitHubApi(format!(
                            "Repo {}: unverifiable canonical identity",
                            repo.name
                        )));
                    };
                    if !full.eq_ignore_ascii_case(&format!("{}/{name}", self.org))
                        || !inventory
                            .iter()
                            .any(|r| r.id == id && r.name.eq_ignore_ascii_case(name))
                    {
                        return Err(AppError::GitHubApi(format!(
                            "Repo {}: canonical ownership or inventory identity does not match",
                            repo.name
                        )));
                    }
                    let canonical = self.get_repo_settings(name).await?;
                    if canonical.get("id").and_then(|v| v.as_u64()) != Some(id)
                        || canonical.get("name").and_then(|v| v.as_str()) != Some(name)
                        || !canonical
                            .get("full_name")
                            .and_then(|v| v.as_str())
                            .is_some_and(|value| value.eq_ignore_ascii_case(full))
                    {
                        return Err(AppError::GitHubApi(format!(
                            "Repo {}: canonical identity changed during preflight",
                            repo.name
                        )));
                    }
                    let known = verified_inventory_identity(inventory, name, id)?;
                    if configured.contains_key(&id) {
                        return Err(AppError::Config("Multiple repository declarations address the same canonical repository; reconcile aliases before syncing".into()));
                    }
                    remember_observation(
                        observed,
                        id,
                        &repo.name,
                        name,
                        (Some(known.private), known.visibility.as_deref()),
                        known.archived,
                    )?;
                    remember_observation(
                        observed,
                        id,
                        &repo.name,
                        name,
                        detail_visibility(&repo.name, &state)?,
                        archived(&state, &repo.name)?,
                    )?;
                    remember_observation(
                        observed,
                        id,
                        &repo.name,
                        name,
                        detail_visibility(name, &canonical)?,
                        archived(&canonical, name)?,
                    )?;
                    Some(id)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(id) = id {
                if configured.insert(id, index).is_some() {
                    return Err(AppError::Config("Multiple repository declarations address the same canonical repository; reconcile aliases before syncing".into()));
                }
                let known = inventory.iter().find(|live| live.id == id).ok_or_else(|| {
                    AppError::GitHubApi("Configured repository missing from inventory".into())
                })?;
                verified_inventory_identity(inventory, &known.name, id)?;
                // Join the pinned release identity to the same evidence used by
                // workflow, publication, and runner policy before any writes.
                if let Some(policy) = &repo.release_protection {
                    if id != policy.repository_id || known.name != repo.name {
                        return Err(AppError::GitHubApi("Release repository identity changed. Review migration first.".into()));
                    }
                    remember_observation(observed, id, &repo.name, &repo.name,
                        (Some(true), Some("private")), Some(false))?;
                }
                remember_observation(
                    observed,
                    id,
                    &repo.name,
                    &known.name,
                    (Some(known.private), known.visibility.as_deref()),
                    known.archived,
                )?;
            }
        }
        Ok(configured)
    }

    async fn complete_public_inventory(&self, inventory: &mut Vec<AdmissionRepo>) -> AppResult<()> {
        let public: Vec<AdmissionRepo> = self
            .get_all_public(&format!(
                "{}/orgs/{}/repos?type=public&per_page=100",
                self.api_url, self.org
            ))
            .await?;
        let mut ids = std::collections::HashSet::new();
        let mut names = std::collections::HashSet::new();
        for repo in &public {
            consistent_visibility(&repo.name, Some(repo.private), repo.visibility.as_deref())?;
            if repo.private
                || repo.id == 0
                || !ids.insert(repo.id)
                || !names.insert(repo.name.to_ascii_lowercase())
            {
                return Err(AppError::GitHubApi("Public inventory contains non-public, missing, or duplicate repository identity".into()));
            }
        }
        for repo in inventory.iter() {
            consistent_visibility(&repo.name, Some(repo.private), repo.visibility.as_deref())?;
            if !repo.private
                && !public
                    .iter()
                    .any(|p| p.id == repo.id && p.name.eq_ignore_ascii_case(&repo.name))
            {
                return Err(AppError::GitHubApi(format!(
                    "Public inventory does not cover authenticated public repository {}",
                    repo.name
                )));
            }
        }
        for repo in public {
            if let Some(known) = inventory
                .iter_mut()
                .find(|known| known.id == repo.id || known.name.eq_ignore_ascii_case(&repo.name))
            {
                if known.id != repo.id
                    || !known.name.eq_ignore_ascii_case(&repo.name)
                    || known
                        .archived
                        .zip(repo.archived)
                        .is_some_and(|(a, b)| a != b)
                {
                    return Err(AppError::GitHubApi(format!("Repo {}: conflicting authenticated and public inventory identity or archive state", repo.name)));
                }
                reconcile_visibility(
                    &repo.name,
                    (Some(known.private), known.visibility.as_deref()),
                    (Some(repo.private), repo.visibility.as_deref()),
                )?;
                known.visibility = known.visibility.clone().or(repo.visibility);
                known.archived = known.archived.or(repo.archived);
            } else {
                inventory.push(repo);
            }
        }
        Ok(())
    }

    async fn public_fork_approval_plan(
        &self,
        config: &Config,
        inventory: &[AdmissionRepo],
        desired: ForkApprovalPolicy,
        configured: &std::collections::BTreeMap<u64, usize>,
        observed: &mut std::collections::BTreeMap<u64, RepositoryObservation>,
    ) -> AppResult<Vec<PolicyChange>> {
        let mut plan = Vec::new();
        // Repository overrides can weaken an otherwise matching organization
        // policy. Every active public repository belongs to this declaration's
        // scope, including repositories absent from explicit config rows.
        for repo in inventory {
            consistent_visibility(&repo.name, Some(repo.private), repo.visibility.as_deref())?;
            if repo.private {
                continue;
            }
            if repo.visibility.as_deref().is_some_and(|v| v != "public") {
                return Err(AppError::GitHubApi(format!(
                    "Repo {}: inconsistent public visibility metadata",
                    repo.name
                )));
            }
            let declared = configured.get(&repo.id).map(|index| &config.repos[*index]);
            let declared_name = declared.map_or(repo.name.as_str(), |row| row.name.as_str());
            remember_observation(
                observed,
                repo.id,
                declared_name,
                &repo.name,
                (Some(repo.private), repo.visibility.as_deref()),
                repo.archived,
            )?;
            // Alias resolution may already have completed the optional archive
            // field. Reuse that verified evidence rather than discard it and read again.
            if observed
                .get(&repo.id)
                .and_then(|known| known.archived)
                .is_none()
            {
                let detail = self.get_repo_settings(&repo.name).await?;
                self.verify_repository_detail_identity(&repo.name, Some(repo.id), &detail)?;
                remember_observation(
                    observed,
                    repo.id,
                    declared_name,
                    &repo.name,
                    detail_visibility(&repo.name, &detail)?,
                    archived(&detail, &repo.name)?,
                )?;
            }
            let is_archived = observed
                .get(&repo.id)
                .and_then(|known| known.archived)
                .ok_or_else(|| {
                    AppError::GitHubApi(format!(
                        "Repo {}: unable to verify archive state",
                        repo.name
                    ))
                })?;
            let unarchives = declared
                .map(|r| archived(&r.settings, &r.name))
                .transpose()?
                .flatten()
                == Some(false);
            if is_archived && !unarchives {
                continue;
            }
            let path = format!(
                "/repos/{}/{}/actions/permissions/fork-pr-contributor-approval",
                self.org, repo.name
            );
            let live = self.actions_value(&path).await?;
            let held: ForkApprovalPolicy = serde_json::from_value(live["approval_policy"].clone())
                .map_err(|_| {
                    AppError::GitHubApi(format!(
                        "Invalid effective fork-PR approval policy from {path}"
                    ))
                })?;
            if held != desired {
                plan.push(PolicyChange {
                    stage: RepoPolicyStage::Ready,
                    method: Method::PUT,
                    url: format!("{}{}", self.api_url, path),
                    body: json!({"approval_policy":desired}),
                    description: format!(
                        "set {}/{} effective fork-PR approval policy to {}",
                        self.org,
                        repo.name,
                        serde_json::to_string(&desired)?
                    ),
                    // A failure must leave an archived repository inactive.
                    // Attempt approval first; if GitHub refuses an archived write,
                    // the operator needs a separate Actions-disabled transition.
                    after_repo_ready: None,
                    verify_workflow: None,
                });
            }
        }
        Ok(plan)
    }

    async fn validate_runner_selections(
        &self,
        config: &Config,
        inventory: &[AdmissionRepo],
        configured: Option<&std::collections::BTreeMap<u64, usize>>,
        policy: &SelfHostedRunners,
        observed: &mut std::collections::BTreeMap<u64, RepositoryObservation>,
    ) -> AppResult<Vec<u64>> {
        let mut selected_ids = Vec::new();
        for name in &policy.selected_repositories {
            let matches: Vec<_> = inventory
                .iter()
                .filter(|r| r.name.eq_ignore_ascii_case(name))
                .collect();
            let [live] = matches.as_slice() else {
                return Err(AppError::Config(format!("Runner admission selects {name}, which is missing, inaccessible, or ambiguous in the live organization inventory")));
            };
            verified_inventory_identity(inventory, name, live.id)?;
            let desired = configured
                .and_then(|rows| rows.get(&live.id))
                .map(|index| &config.repos[*index]);
            if desired.is_some_and(|r| r.visibility.as_deref().is_some_and(|v| v != "private")) {
                let visibility = desired
                    .and_then(|r| r.visibility.as_deref())
                    .unwrap_or("unknown");
                return Err(AppError::Config(format!("Runner admission selects {name}, whose top-level visibility is {visibility}. That field is creation-only for an existing repository, but selected-private admission requires a private declaration. Set visibility: private or remove the repository from admission.")));
            }
            let declared = observed
                .get(&live.id)
                .map(|known| known.declared.clone())
                .unwrap_or_else(|| live.name.clone());
            remember_observation(
                observed,
                live.id,
                &declared,
                &live.name,
                (Some(live.private), live.visibility.as_deref()),
                live.archived,
            )?;
            if observed[&live.id].private == Some(true) && observed[&live.id].visibility.is_none() {
                let detail = self.get_repo_settings(name).await?;
                self.verify_repository_detail_identity(name, Some(live.id), &detail)?;
                remember_observation(
                    observed,
                    live.id,
                    &declared,
                    &live.name,
                    detail_visibility(name, &detail)?,
                    archived(&detail, name)?,
                )?;
            }
            let known = &observed[&live.id];
            if known.private != Some(true)
                || known.visibility.as_deref() != Some("private")
                || desired.is_some_and(|r| {
                    r.settings
                        .get("visibility")
                        .is_some_and(|v| v.as_str() != Some("private"))
                })
                || desired.map(written_public).transpose()?.flatten() == Some(true)
            {
                return Err(AppError::Config(format!("Runner admission selects {name}, which is public/internal, has unverifiable private visibility, or is being made non-private. Remove it from actions.self_hosted_runners.selected_repositories before publishing it.")));
            }
            selected_ids.push(live.id);
        }
        Ok(selected_ids)
    }

    /// Bind fresh detail evidence and return the accumulated observation after validation.
    fn remember_repository_detail(
        &self,
        observed: &mut std::collections::BTreeMap<u64, RepositoryObservation>,
        repo: &Repo,
        known: Option<&AdmissionRepo>,
        current: &RepoSettings,
    ) -> AppResult<RepositoryObservation> {
        let canonical = current
            .get("name")
            .and_then(|value| value.as_str())
            .ok_or_else(|| {
                AppError::GitHubApi(format!("Repo {}: missing canonical name", repo.name))
            })?;
        let id = current
            .get("id")
            .and_then(|value| value.as_u64())
            .filter(|id| *id > 0)
            .ok_or_else(|| {
                AppError::GitHubApi(format!(
                    "Repo {}: missing positive repository identity",
                    repo.name
                ))
            })?;
        self.verify_repository_detail_identity(
            known.map_or(canonical, |known| known.name.as_str()),
            Some(known.map_or(id, |known| known.id)),
            current,
        )?;
        let privacy = detail_visibility(&repo.name, current)?;
        if let Some(known) = known {
            reconcile_visibility(
                &repo.name,
                (Some(known.private), known.visibility.as_deref()),
                privacy,
            )?;
            reconcile_archive(&repo.name, known.archived, archived(current, &repo.name)?)?;
        }
        remember_observation(
            observed,
            id,
            &repo.name,
            canonical,
            privacy,
            archived(current, &repo.name)?,
        )?;
        observed.get(&id).cloned().ok_or_else(|| {
            AppError::GitHubApi(format!(
                "Repo {}: missing verified repository observation",
                repo.name
            ))
        })
    }

    /// Complete an active visibility prerequisite from this operation's inventory.
    /// Call only after fresh validation and any inactive-repository exemption.
    async fn complete_repository_visibility(
        &self,
        repo: &Repo,
        current: &RepoSettings,
        observation: RepositoryObservation,
        observed: &mut std::collections::BTreeMap<u64, RepositoryObservation>,
        inventory: &mut Option<Vec<AdmissionRepo>>,
    ) -> AppResult<RepositoryObservation> {
        if observation.visibility.is_some() {
            return Ok(observation);
        }
        let id = current
            .get("id")
            .and_then(|value| value.as_u64())
            .filter(|id| *id > 0)
            .ok_or_else(|| {
                AppError::GitHubApi(format!(
                    "Repo {}: missing positive repository identity",
                    repo.name
                ))
            })?;
        self.verify_repository_detail_identity(&observation.canonical, Some(id), current)?;
        if inventory.is_none() {
            *inventory = Some(
                self.get_all(&format!(
                    "{}/orgs/{}/repos?type=all&per_page=100",
                    self.api_url, self.org
                ))
                .await?,
            );
        }
        let inventory = inventory.as_deref().ok_or_else(|| {
            AppError::GitHubApi("Missing authenticated repository inventory".into())
        })?;
        let live = verified_inventory_identity(inventory, &observation.canonical, id)?;
        remember_observation(
            observed,
            id,
            &observation.declared,
            &observation.canonical,
            (Some(live.private), live.visibility.as_deref()),
            live.archived,
        )?;
        observed.get(&id).cloned().ok_or_else(|| {
            AppError::GitHubApi(format!(
                "Repo {}: missing verified repository observation",
                repo.name
            ))
        })
    }

    /// Verify fresh identity, privacy and archive evidence before retaining reconciled
    /// exact visibility for the subsequent settings comparison.
    pub(super) fn verify_repository_observation_before_apply(
        &self,
        repo: &Repo,
        current: &mut RepoSettings,
        observed: &std::collections::BTreeMap<u64, RepositoryObservation>,
    ) -> AppResult<()> {
        let security_sensitive = written_public(repo)?.is_some()
            || has_actions_settings(repo)
            || repo
                .actions
                .as_ref()
                .is_some_and(|policy| policy.is_managed())
            || repo.settings.contains_key(ARCHIVED);
        let current_archive = archived(current, &repo.name)?;
        if let Some((id, known)) = observed
            .iter()
            .find(|(_, known)| known.declared.eq_ignore_ascii_case(&repo.name))
        {
            self.verify_repository_detail_identity(&known.canonical, Some(*id), current)?;
            let visibility = reconcile_visibility(
                &repo.name,
                (known.private, known.visibility.as_deref()),
                detail_visibility(&repo.name, current)?,
            )?;
            if security_sensitive || known.archived.is_some() {
                let archive = current_archive.ok_or_else(|| {
                    AppError::GitHubApi(format!(
                        "Repo {}: unable to verify fresh archive state before apply",
                        repo.name
                    ))
                })?;
                reconcile_archive(&repo.name, known.archived, Some(archive))?;
            }
            if let Some(visibility) = visibility {
                current.insert("visibility".into(), serde_yaml::Value::String(visibility));
            }
        } else if security_sensitive && current_archive.is_none() {
            return Err(AppError::GitHubApi(format!(
                "Repo {}: unable to verify archive state before apply",
                repo.name
            )));
        }
        Ok(())
    }

    /// Preflight security policy reads and validation before performing any writes.
    pub(super) async fn plan_actions_policy(&self, config: &Config) -> AppResult<PolicyPlan> {
        check_archived(config)?;
        check_access_levels(config)?;
        if !config.org.eq_ignore_ascii_case(&self.org) {
            return Err(AppError::Config(format!(
                "Config organization {} does not match client organization {}",
                config.org, self.org
            )));
        }
        let mut plan = Vec::new();
        let mut unmanaged = Vec::new();
        let desired_admission = config
            .actions
            .as_ref()
            .and_then(|a| a.self_hosted_runners.as_ref());
        let mut selected_ids = Vec::new();
        // One complete inventory supplies current privacy and archive state. Missing
        // entries never imply permission to admit or create a repository.
        let needs_inventory = config.repos.iter().any(|r| r.release_protection.is_some())
            || desired_admission
                .is_some_and(|p| !p.selected_repositories.is_empty())
            || config
                .actions
                .as_ref()
                .is_some_and(|a| a.approval_policy.is_some())
            || config
                .repos
                .iter()
                .any(|r| r.actions.as_ref().is_some_and(|a| a.is_managed()))
            || config
                .repos
                .iter()
                .any(|r| has_permissive_policy(config, r) && has_actions_settings(r))
            || config.repos.len() > 1
                && config.repos.iter().any(|r| {
                    r.settings.contains_key("visibility")
                        || r.settings.contains_key("private")
                        || has_actions_settings(r)
                });
        let mut inventory: Vec<AdmissionRepo> = if needs_inventory {
            let url = format!("{}/orgs/{}/repos?type=all&per_page=100", self.api_url, self.org);
            if config.repos.iter().any(|r| r.release_protection.is_some()) {
                // Validate ownership and canonical spelling before projecting the
                // response onto the smaller runner-admission schema.
                let rows = self.get_all::<serde_json::Value>(&url).await?;
                release::check_release_inventory(config, &rows)?;
                rows.into_iter().map(serde_json::from_value).collect::<Result<_, _>>()
                    .map_err(|_| AppError::GitHubApi("Invalid release repository inventory".into()))?
            } else {
                self.get_all(&url).await?
            }
        } else {
            Vec::new()
        };
        let mut admission_inventory = needs_inventory.then(|| inventory.clone());
        if config
            .actions
            .as_ref()
            .is_some_and(|policy| policy.approval_policy.is_some())
        {
            self.complete_public_inventory(&mut inventory).await?;
        }
        let mut observed = std::collections::BTreeMap::new();
        let configured = if needs_inventory {
            self.configured_repository_ids(config, &inventory, &mut observed)
                .await?
        } else {
            std::collections::BTreeMap::new()
        };
        for (index, repo) in config.repos.iter().enumerate() {
            if !configured.values().any(|known| *known == index)
                && requires_existing_security_scope(config, repo, &observed)?
            {
                return Err(missing_security_scope(repo));
            }
        }
        if let Some(policy) = desired_admission.filter(|p| !p.selected_repositories.is_empty()) {
            selected_ids = self
                .validate_runner_selections(
                    config,
                    admission_inventory.as_deref().unwrap_or(&inventory),
                    Some(&configured),
                    policy,
                    &mut observed,
                )
                .await?;
        }
        selected_ids.sort_unstable();
        // Also protect visibility changes when this config does not manage runner admission.
        let mut publishes = Vec::new();
        let mut publication_identities = Vec::new();
        let mut enters_public = std::collections::HashSet::new();
        let mut public_creations = std::collections::HashSet::new();
        for repo in &config.repos {
            let writes_public = written_public(repo)? == Some(true);
            let writes_internal =
                repo.settings.get("visibility").and_then(|v| v.as_str()) == Some("internal");
            let public_creation = repo.visibility.as_deref() == Some("public");
            if !writes_public
                && !writes_internal
                && (!public_creation
                    || inventory
                        .iter()
                        .any(|r| r.name.eq_ignore_ascii_case(&repo.name)))
            {
                continue;
            }
            match self.get_repo_settings(&repo.name).await {
                Ok(state) if writes_public || writes_internal => {
                    let privacy = detail_visibility(&repo.name, &state)?;
                    if privacy.0.is_none() && privacy.1.is_none() {
                        return Err(AppError::GitHubApi(format!(
                            "Repo {}: unverifiable live visibility before changing visibility",
                            repo.name
                        )));
                    }
                    let (id, name) = self.publication_identity(&repo.name, &state)?;
                    if !inventory.is_empty() {
                        verified_inventory_identity(&inventory, name, id)?;
                    }
                    let detail_archive = archived(&state, &repo.name)?;
                    remember_observation(
                        &mut observed,
                        id,
                        &repo.name,
                        name,
                        privacy,
                        detail_archive,
                    )?;
                    let snapshot = observed.get(&id).ok_or_else(|| {
                        AppError::GitHubApi(format!(
                            "Repo {}: missing verified repository observation",
                            repo.name
                        ))
                    })?;
                    let archive = snapshot.archived.ok_or_else(|| {
                        AppError::GitHubApi(format!(
                            "Repo {}: unable to verify archive state before visibility planning",
                            repo.name
                        ))
                    })?;
                    // Any later guard uses this reconciled snapshot, rather than a stale inventory exemption.
                    if let Some(live) = inventory.iter_mut().find(|live| live.id == id) {
                        live.archived = snapshot.archived;
                        live.visibility = snapshot.visibility.clone();
                    }
                    if snapshot.visibility.as_deref() == Some("public")
                        || snapshot.private == Some(false)
                    {
                        continue;
                    }
                    if archive && archived(&repo.settings, &repo.name)? != Some(false) {
                        continue;
                    }
                    if writes_internal && snapshot.visibility.as_deref() == Some("internal") {
                        continue;
                    }
                    if writes_public {
                        enters_public.insert(id);
                    }
                    publication_identities.push((id, name.to_string()));
                    publishes.push(name.to_string());
                }
                Err(AppError::GitHubResponse {
                    status: reqwest::StatusCode::NOT_FOUND,
                    ..
                }) => {
                    if requires_existing_security_scope(config, repo, &observed)? {
                        return Err(missing_security_scope(repo));
                    }
                    // A 404 can mean absence or inaccessible metadata. It never
                    // proves identity; if creation succeeds, however, any public
                    // phase must already have safe owning-organization admission.
                    if repo.visibility.as_deref() == Some("public") || writes_public {
                        public_creations.insert(repo.name.to_ascii_lowercase());
                    }
                    match repo.visibility.as_deref() {
                        Some("public") => publishes.push(repo.name.clone()),
                        Some("private") if writes_public || writes_internal => publishes.push(repo.name.clone()),
                        Some("internal") if writes_public => publishes.push(repo.name.clone()),
                        Some("private" | "internal") => {},
                        _ => return Err(AppError::Config(format!("Repo {} is missing or inaccessible: an explicit supported creation visibility (public, private, or internal) is required before planning its visibility transition", repo.name))),
                    }
                }
                Ok(state) => {
                    let (id, name) = self.publication_identity(&repo.name, &state)?;
                    if !inventory.is_empty() {
                        verified_inventory_identity(&inventory, name, id)?;
                    }
                    remember_observation(&mut observed, id, &repo.name, name, (None, None), None)?;
                }
                Err(e) => return Err(e),
            }
        }
        if desired_admission.is_some() || !publishes.is_empty() {
            if !publication_identities.is_empty() && admission_inventory.is_none() {
                admission_inventory = Some(
                    self.get_all(&format!(
                        "{}/orgs/{}/repos?type=all&per_page=100",
                        self.api_url, self.org
                    ))
                    .await?,
                );
            }
            if let Some(inventory) = admission_inventory.as_deref() {
                for (id, name) in &publication_identities {
                    let by_id: Vec<_> = inventory.iter().filter(|repo| repo.id == *id).collect();
                    let by_name: Vec<_> = inventory
                        .iter()
                        .filter(|repo| repo.name.eq_ignore_ascii_case(name))
                        .collect();
                    if by_id.len() != 1 || by_name.len() != 1 || by_name[0].id != *id {
                        return Err(AppError::GitHubApi(format!("Repo {name}: publication identity conflicts with the runner-admission inventory")));
                    }
                    let declared = observed
                        .get(id)
                        .ok_or_else(|| {
                            AppError::GitHubApi(format!(
                                "Repo {name}: missing verified repository observation"
                            ))
                        })?
                        .declared
                        .clone();
                    remember_observation(
                        &mut observed,
                        *id,
                        &declared,
                        name,
                        (Some(by_id[0].private), by_id[0].visibility.as_deref()),
                        by_id[0].archived,
                    )?;
                }
            }
            // Internal targets can become verified no-ops only after the late
            // inventory read. Preserve real public transitions and creation names.
            let unchanged_internal: std::collections::HashSet<_> = publication_identities
                .iter()
                .filter(|(id, _)| {
                    !enters_public.contains(id)
                        && observed
                            .get(id)
                            .is_some_and(|known| known.visibility.as_deref() == Some("internal"))
                })
                .map(|(_, name)| name.to_ascii_lowercase())
                .collect();
            publication_identities
                .retain(|(_, name)| !unchanged_internal.contains(&name.to_ascii_lowercase()));
            publishes.retain(|name| !unchanged_internal.contains(&name.to_ascii_lowercase()));
        }
        if desired_admission.is_some() || !publishes.is_empty() {
            let held_snapshot = self
                .runner_admission_with_inventory(&mut admission_inventory)
                .await?;
            let held = &held_snapshot.policy;
            if let Some(desired) = desired_admission {
                if publication_identities
                    .iter()
                    .any(|(id, _)| selected_ids.contains(id))
                {
                    return Err(AppError::Config("Publication retains a repository ID in runner admission; remove it before changing visibility".into()));
                }
                for name in &publishes {
                    if desired
                        .selected_repositories
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(name))
                    {
                        return Err(AppError::Config(format!("Repo {name} is being made public through a repository name or alias while remaining selected for runners. Remove its canonical name from admission before publishing it.")));
                    }
                }
            }
            if desired_admission.is_none() {
                for name in &publishes {
                    if held.enabled_repositories == RunnerAdmission::All
                        || publication_identities
                            .iter()
                            .any(|(id, _)| held_snapshot.selected_ids.contains(id))
                        || held
                            .selected_repositories
                            .iter()
                            .any(|n| n.eq_ignore_ascii_case(name))
                    {
                        return Err(AppError::Config(format!("Repo {name} is being made public while repository-level runners are allowed. Declare a runner admission policy that removes it before changing visibility.")));
                    }
                }
            }
            if let Some(desired) = desired_admission {
                let desired = normalized_policy(desired.clone());
                let base = format!(
                    "{}/orgs/{}/actions/permissions/self-hosted-runners",
                    self.api_url, self.org
                );
                if held.enabled_repositories != desired.enabled_repositories {
                    plan.push(PolicyChange {
                        stage: RepoPolicyStage::Ready,
                        after_repo_ready: None,
                        verify_workflow: None,
                        method: Method::PUT,
                        url: base.clone(),
                        body: json!({"enabled_repositories": desired.enabled_repositories}),
                        description: format!(
                            "set {} repository-runner admission to {} (now {})",
                            self.org,
                            desired.enabled_repositories.as_str(),
                            held.enabled_repositories.as_str()
                        ),
                    });
                }
                if desired.enabled_repositories == RunnerAdmission::Selected
                    && (held.enabled_repositories != RunnerAdmission::Selected
                        || held != &desired
                        || held_snapshot.selected_ids != selected_ids)
                {
                    selected_ids.sort();
                    plan.push(PolicyChange {
                        stage: RepoPolicyStage::Ready,
                        after_repo_ready: None,
                        verify_workflow: None,
                        method: Method::PUT,
                        url: format!("{base}/repositories"),
                        body: json!({"selected_repository_ids": selected_ids}),
                        description: format!(
                            "set {} repository-runner private allowlist to {:?}",
                            self.org, desired.selected_repositories
                        ),
                    });
                }
            }
        }
        if let Some(desired) = config.actions.as_ref().and_then(|a| a.approval_policy) {
            for (row_index, repo) in config.repos.iter().enumerate() {
                if public_creations.contains(&repo.name.to_ascii_lowercase())
                    || configured
                        .iter()
                        .any(|(id, index)| *index == row_index && enters_public.contains(id))
                {
                    return Err(AppError::Config(format!("Repo {}: cannot verify effective fork-PR approval before public creation or publication. Use a separate reviewed transition with Actions disabled, configure and verify fork approval after publication, then re-enable Actions and reconcile policy.", repo.name)));
                }
            }
            let held = self.fork_approval().await?;
            if held != desired {
                plan.push(PolicyChange {
                    stage: RepoPolicyStage::Ready,
                    after_repo_ready: None,
                    verify_workflow: None,
                    method: Method::PUT,
                    url: format!(
                        "{}/orgs/{}/actions/permissions/fork-pr-contributor-approval",
                        self.api_url, self.org
                    ),
                    body: json!({"approval_policy": desired}),
                    description: format!(
                        "set {} fork-PR approval policy to {} (now {})",
                        self.org,
                        serde_json::to_string(&desired)?,
                        serde_json::to_string(&held)?
                    ),
                });
            }
            plan.extend(
                self.public_fork_approval_plan(
                    config,
                    &inventory,
                    desired,
                    &configured,
                    &mut observed,
                )
                .await?,
            );
        }
        if let Some(groups) = &config.runner_groups {
            let held: Vec<LiveGroup> = self
                .actions_list(
                    &format!("/orgs/{}/actions/runner-groups?per_page=100", self.org),
                    "runner_groups",
                )
                .await?;
            for group in &held {
                if !groups.iter().any(|g| g.name == group.name) {
                    unmanaged.push(format!("Unmanaged runner group `{}` (allows_public_repositories: {}): left unchanged", group.name, group.allows_public_repositories));
                }
            }
            for desired in groups {
                let live = unique_runner_group(&held, &desired.name)?;
                live.verify_workflow_owners(&self.org, desired)?;
                let mut desired = desired.clone();
                desired.selected_workflows.sort();
                if live.policy()? == desired {
                    continue;
                }
                if live.inherited || live.workflow_restrictions_read_only {
                    return Err(AppError::Config(format!(
                        "Runner group `{}` is inherited or its workflow restrictions are read-only",
                        desired.name
                    )));
                }
                plan.push(PolicyChange {
                    stage: RepoPolicyStage::Ready,
                    after_repo_ready: None,
                    verify_workflow: None,
                    method: Method::PATCH,
                    url: format!(
                        "{}/orgs/{}/actions/runner-groups/{}",
                        self.api_url, self.org, live.id
                    ),
                    body: serde_json::to_value(&desired)?,
                    description: format!(
                        "set runner group `{}` policy to {}",
                        desired.name,
                        serde_json::to_string(&desired)?
                    ),
                });
            }
        }
        let org_held = if config.actions.is_some()
            || config.repos.iter().any(|r| {
                r.actions.as_ref().is_some_and(|a| {
                    a.default_workflow_permissions
                        == Some(crate::config::WorkflowPermissions::Write)
                        || a.can_approve_pull_request_reviews == Some(true)
                })
            }) {
            Some(self.read_org_actions().await?)
        } else {
            None
        };
        let org_expands =
            config
                .actions
                .as_ref()
                .zip(org_held.as_ref())
                .is_some_and(|(wanted, held)| {
                    held.default_workflow_permissions == crate::config::WorkflowPermissions::Read
                        && wanted.default_workflow_permissions
                            == crate::config::WorkflowPermissions::Write
                        || !held.can_approve_pull_request_reviews
                            && wanted.can_approve_pull_request_reviews
                });
        if org_expands {
            for (index, repo) in config.repos.iter().enumerate() {
                if !has_actions_settings(repo) {
                    continue;
                }
                let current = self.get_repo_settings(&repo.name).await?;
                let known = configured
                    .iter()
                    .find(|(_, row)| **row == index)
                    .and_then(|(id, _)| inventory.iter().find(|repo| repo.id == *id))
                    .ok_or_else(|| AppError::GitHubApi(format!("Repo {}: cannot bind Actions disablement to a verified organization repository", repo.name)))?;
                let canonical = known.name.as_str();
                self.verify_repository_detail_identity(canonical, Some(known.id), &current)?;
                let observation =
                    self.remember_repository_detail(&mut observed, repo, Some(known), &current)?;
                let is_archived = archived(&current, &repo.name)?.ok_or_else(|| {
                    AppError::GitHubApi(format!("Repo {}: unable to verify archive state before organization permission expansion", repo.name))
                })?;
                if is_archived && archived(&repo.settings, &repo.name)? != Some(false) {
                    continue;
                }
                let mut canonical_repo = repo.clone();
                canonical_repo.name = canonical.to_string();
                let permissions = self
                    .read_declared_actions_settings(
                        &canonical_repo,
                        observation.visibility.as_deref() == Some("public"),
                        ActionsSettingsRead::Verify,
                    )
                    .await?;
                for (key, live) in permissions {
                    let desired = checked_actions_setting(&repo.name, &key, &repo.settings[&key])?;
                    if desired != live {
                        return Err(AppError::Config(format!("Repo {}: establish Actions restrictions in a separate sync before relaxing organization workflow defaults ({key})", repo.name)));
                    }
                }
            }
            for (index, repo) in config.repos.iter().enumerate() {
                let target = requested_visibility(repo)?;
                if !matches!(target, Some("private" | "internal")) {
                    continue;
                }
                let known = configured
                    .iter()
                    .find(|(_, row)| **row == index)
                    .and_then(|(id, _)| inventory.iter().find(|repo| repo.id == *id));
                let unarchives = archived(&repo.settings, &repo.name)? == Some(false);
                let current = match self.get_repo_settings(&repo.name).await {
                    Ok(current) => current,
                    Err(AppError::GitHubResponse { status: reqwest::StatusCode::NOT_FOUND, .. }) => return Err(AppError::GitHubApi(format!("Repo {}: unable to verify runtime visibility prerequisite before organization permission expansion; narrow visibility in a separate sync", repo.name))),
                    Err(error) => return Err(error),
                };
                let is_archived = archived(&current, &repo.name)?.ok_or_else(|| AppError::GitHubApi(format!("Repo {}: unable to verify archive state before organization permission expansion", repo.name)))?;
                let canonical = known
                    .map(|repo| repo.name.as_str())
                    .or_else(|| current.get("name").and_then(|value| value.as_str()))
                    .unwrap_or(&repo.name);
                self.verify_repository_detail_identity(
                    canonical,
                    known.map(|repo| repo.id),
                    &current,
                )?;
                // A fallback inventory used to verify held runner membership is
                // already evidence, even when detail now supplies exact visibility.
                // Reconcile it before the inactive-repository exemption as well.
                let known = match (known, admission_inventory.as_deref()) {
                    (Some(known), _) => Some(known),
                    (None, Some(inventory)) => {
                        let id = current
                            .get("id")
                            .and_then(|value| value.as_u64())
                            .filter(|id| *id > 0)
                            .ok_or_else(|| {
                                AppError::GitHubApi(format!(
                                    "Repo {}: missing positive repository identity",
                                    repo.name
                                ))
                            })?;
                        Some(verified_inventory_identity(inventory, canonical, id)?)
                    }
                    (None, None) => None,
                };
                let observation =
                    self.remember_repository_detail(&mut observed, repo, known, &current)?;
                if is_archived && !unarchives {
                    continue;
                }
                let observation = self
                    .complete_repository_visibility(
                        repo,
                        &current,
                        observation,
                        &mut observed,
                        &mut admission_inventory,
                    )
                    .await?;
                if visibility_narrows(observation.visibility.as_deref(), target) {
                    return Err(AppError::Config(format!("Repo {}: narrow visibility in a separate sync before relaxing organization workflow defaults; inherited permission increases cannot precede that restriction", repo.name)));
                }
            }
        }
        let mut org_relaxation_guards = Vec::new();
        for repo in &config.repos {
            let Some(desired) = repo.actions.as_ref().filter(|a| a.is_managed()) else {
                continue;
            };
            if let Some(ceiling) = org_held.as_ref().filter(|_| config.actions.is_none()) {
                if (ceiling.default_workflow_permissions
                    == crate::config::WorkflowPermissions::Read
                    && desired.default_workflow_permissions
                        == Some(crate::config::WorkflowPermissions::Write))
                    || (!ceiling.can_approve_pull_request_reviews
                        && desired.can_approve_pull_request_reviews == Some(true))
                {
                    return Err(AppError::Config(format!("Repo {}: workflow-token policy cannot be broader than the live organization policy; declare compatible repository settings or an organization policy change", repo.name)));
                }
            }
            let live = configured
                .iter()
                .find(|(_, index)| config.repos[**index].name.eq_ignore_ascii_case(&repo.name))
                .and_then(|(id, _)| inventory.iter().find(|r| r.id == *id));
            let (changed, after_repo_ready, verify_workflow, after_settings) = match live {
                Some(live) => {
                    let held = self.workflow_settings(&repo.name).await?;
                    let parent_relaxes =
                        config.actions.as_ref().zip(org_held.as_ref()).is_some_and(
                            |(wanted, held)| {
                                (held.default_workflow_permissions
                                    == crate::config::WorkflowPermissions::Read
                                    && wanted.default_workflow_permissions
                                        == crate::config::WorkflowPermissions::Write
                                    && desired.default_workflow_permissions
                                        == Some(crate::config::WorkflowPermissions::Read))
                                    || (!held.can_approve_pull_request_reviews
                                        && wanted.can_approve_pull_request_reviews
                                        && desired.can_approve_pull_request_reviews == Some(false))
                            },
                        );
                    let increases_permissions = workflow_permissions_increase(desired, &held);
                    // Transfers invalidate source-owner evidence; unresolved rows
                    // cannot prove that another declaration is independent either.
                    if increases_permissions {
                        verify_transfer_workflow_scope(config, repo, &configured)?;
                    }
                    consistent_visibility(
                        &repo.name,
                        Some(live.private),
                        live.visibility.as_deref(),
                    )?;
                    if increases_permissions
                        && requested_visibility(repo)?.is_some()
                        && live.visibility.is_none()
                    {
                        let current = self.get_repo_settings(&repo.name).await?;
                        self.verify_repository_detail_identity(
                            &live.name,
                            Some(live.id),
                            &current,
                        )?;
                        self.remember_repository_detail(&mut observed, repo, Some(live), &current)?;
                    }
                    // Restore ordering for every supported repository setting,
                    // including allowed-actions and selected-actions restrictions.
                    let after_settings = increases_permissions;
                    let changed = parent_relaxes
                        || desired
                            .default_workflow_permissions
                            .is_some_and(|v| Some(v) != held.default_workflow_permissions)
                        || desired
                            .can_approve_pull_request_reviews
                            .is_some_and(|v| Some(v) != held.can_approve_pull_request_reviews);
                    let is_archived = match live.archived {
                        Some(value) => value,
                        None if changed => {
                            let current = self.get_repo_settings(&repo.name).await?;
                            self.remember_repository_detail(
                                &mut observed,
                                repo,
                                Some(live),
                                &current,
                            )?;
                            archived(&current, &repo.name)?.ok_or_else(|| {
                                AppError::GitHubApi(format!(
                                    "Repo {}: unable to verify archive state",
                                    repo.name
                                ))
                            })?
                        }
                        None => false,
                    };
                    if changed
                        && is_archived
                        && archived(&repo.settings, &repo.name)? != Some(false)
                    {
                        return Err(AppError::Config(format!("Repo {} is archived: set settings.archived: false before applying its workflow-token policy", repo.name)));
                    }
                    if parent_relaxes {
                        if is_archived {
                            return Err(AppError::Config(format!("Repo {} must be unarchived in a separate sync before relaxing organization defaults; its narrower policy must be pinned before that relaxation", repo.name)));
                        }
                        let mut guard = WorkflowSettings {
                            default_workflow_permissions: None,
                            can_approve_pull_request_reviews: None,
                        };
                        if let Some((wanted, parent)) =
                            config.actions.as_ref().zip(org_held.as_ref())
                        {
                            if parent.default_workflow_permissions
                                == crate::config::WorkflowPermissions::Read
                                && wanted.default_workflow_permissions
                                    == crate::config::WorkflowPermissions::Write
                                && desired.default_workflow_permissions
                                    == Some(crate::config::WorkflowPermissions::Read)
                            {
                                guard.default_workflow_permissions =
                                    desired.default_workflow_permissions;
                            }
                            if !parent.can_approve_pull_request_reviews
                                && wanted.can_approve_pull_request_reviews
                                && desired.can_approve_pull_request_reviews == Some(false)
                            {
                                guard.can_approve_pull_request_reviews = Some(false);
                            }
                        }
                        org_relaxation_guards.push(PolicyChange {
                            stage: RepoPolicyStage::Ready,
                            method: Method::PUT,
                            url: format!("{}/repos/{}/{}/actions/permissions/workflow", self.api_url, self.org, repo.name),
                            body: serde_json::to_value(guard)?,
                            description: format!("pin {}/{} narrower workflow-token fields before organization relaxation", self.org, repo.name),
                            after_repo_ready: None,
                            verify_workflow: None,
                        });
                    }
                    (
                        changed,
                        (is_archived || after_settings).then(|| repo.name.clone()),
                        parent_relaxes,
                        after_settings,
                    )
                }
                None => {
                    // GitHub deliberately returns 404 for inaccessible private
                    // repositories. Neither a scoped inventory nor another 404
                    // proves absence, so creation cannot bypass security reads.
                    return Err(AppError::GitHubApi(format!("Repo {} is missing or inaccessible in the live organization inventory; cannot verify its workflow policy. Create the repository first without workflow-token policy, then declare actions after it is visible to this token.", repo.name)));
                }
            };
            if changed {
                plan.push(PolicyChange {
                    stage: if after_settings {
                        RepoPolicyStage::SettingsApplied
                    } else {
                        RepoPolicyStage::Ready
                    },
                    method: Method::PUT,
                    url: format!(
                        "{}/repos/{}/{}/actions/permissions/workflow",
                        self.api_url, self.org, repo.name
                    ),
                    body: serde_json::to_value(desired)?,
                    description: format!(
                        "set {}/{} workflow-token defaults to {}",
                        self.org,
                        repo.name,
                        serde_json::to_string(desired)?
                    ),
                    after_repo_ready,
                    verify_workflow: verify_workflow.then(|| repo.name.clone()),
                });
            }
        }
        if let (Some(desired), Some(held)) = (&config.actions, &org_held) {
            if held.default_workflow_permissions != desired.default_workflow_permissions
                || held.can_approve_pull_request_reviews != desired.can_approve_pull_request_reviews
            {
                plan.insert(0, PolicyChange {
                    stage: RepoPolicyStage::Ready,
                    after_repo_ready: None,
                    verify_workflow: None,
                    method: Method::PUT,
                    url: format!("{}/orgs/{}/actions/permissions/workflow", self.api_url, self.org),
                    body: json!({"default_workflow_permissions": desired.default_workflow_permissions, "can_approve_pull_request_reviews": desired.can_approve_pull_request_reviews}),
                    description: format!("set {} organization workflow-token defaults", self.org),
                });
            }
        }
        org_relaxation_guards.extend(plan);
        selected_ids.sort_unstable();
        let admission = desired_admission.map(|policy| AdmissionSnapshot {
            policy: normalized_policy(policy.clone()),
            selected_ids,
        });
        Ok((org_relaxation_guards, unmanaged, admission, observed))
    }

    async fn apply_action_change(&self, change: &PolicyChange, dry_run: bool) -> AppResult<()> {
        if dry_run {
            println!("[Dry Run] Would {}", change.description);
        } else {
            self.client
                .request(
                    change.method.clone(),
                    &change.url,
                    "application/vnd.github+json",
                    Some(change.body.clone()),
                )
                .await?;
            if let Some(repo) = &change.verify_workflow {
                let held = self.workflow_settings(repo).await?;
                let desired: WorkflowSettings = serde_json::from_value(change.body.clone())?;
                if desired
                    .default_workflow_permissions
                    .is_some_and(|v| Some(v) != held.default_workflow_permissions)
                    || desired
                        .can_approve_pull_request_reviews
                        .is_some_and(|v| Some(v) != held.can_approve_pull_request_reviews)
                {
                    return Err(AppError::GitHubApi(format!("Repo {repo}: workflow-token policy did not converge after organization relaxation")));
                }
            }
            info!("Applied: {}", change.description);
        }
        Ok(())
    }

    pub(super) async fn apply_actions_policy(
        &self,
        (plan, unmanaged, _, _): PolicyPlan,
        dry_run: bool,
    ) -> AppResult<Vec<PolicyChange>> {
        for warning in unmanaged {
            println!("{warning}");
        }
        let mut pending = Vec::new();
        for change in plan {
            if change.after_repo_ready.is_some() {
                pending.push(change);
            } else {
                self.apply_action_change(&change, dry_run).await?;
            }
        }
        Ok(pending)
    }

    pub(super) async fn apply_repo_actions(
        &self,
        pending: &[PolicyChange],
        repo: &str,
        stage: RepoPolicyStage,
        dry_run: bool,
    ) -> AppResult<()> {
        for change in pending.iter().filter(|c| {
            c.stage == stage
                && c.after_repo_ready
                    .as_ref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(repo))
        }) {
            self.apply_action_change(change, dry_run).await?;
        }
        Ok(())
    }

    /// Read-only security drift check. Missing permissions and invalid selections are
    /// errors, never a false match; unknown runner groups are reported as drift.
    pub async fn diff_security(&self, config_path: &str) -> AppResult<bool> {
        let config = Config::from_file_with_defaults(config_path, None)?;
        self.diff_security_config(&config).await
    }

    /// Check a previously parsed declaration without rereading a mutable file.
    pub async fn diff_security_config(&self, config: &Config) -> AppResult<bool> {
        let config = Config::from_yaml_str(
            &serde_yaml::to_string(config)?,
            "parsed security configuration",
        )?;
        let (plan, unmanaged, _, _) = self.plan_actions_policy(&config).await?;
        let release = self.release_plan(&config).await?;
        let drift = !plan.is_empty() || !unmanaged.is_empty() || !release.is_empty();
        for change in release {
            println!("Release drift: would {}", change.describe());
        }
        for warning in unmanaged {
            println!("{warning}");
        }
        for change in plan {
            println!("Security drift: would {}", change.description);
        }
        if !drift {
            println!("Declared Actions security policies match GitHub.");
        }
        Ok(drift)
    }

    /// Populate only security settings the file explicitly manages. Unreadable settings
    /// remain declared, but are marked unread so diff cannot falsely report convergence.
    pub(super) async fn populate_actions_policy(
        &self,
        config: &mut Config,
        file: Option<&Config>,
        unread: &mut Vec<String>,
        supplied_inventory: Option<&[AdmissionRepo]>,
    ) -> AppResult<ImportedActionsPolicy> {
        let Some(file) = file else {
            return Ok(ImportedActionsPolicy::default());
        };
        let mut observed = std::collections::BTreeMap::new();
        let mut workflows = std::collections::BTreeMap::new();
        if let Some(declared) = &file.actions {
            if let Some(actions) = config.actions.as_mut() {
                if declared.approval_policy.is_some() {
                    actions.approval_policy = match self.fork_approval().await {
                        Ok(policy) => Some(policy),
                        Err(e) => {
                            error!("Unable to read fork approval: {e}");
                            unread.push("fork approval".into());
                            declared.approval_policy
                        }
                    };
                }
                if let Some(desired) = declared.self_hosted_runners.as_ref() {
                    actions.self_hosted_runners = match async {
                        let fetched;
                        let inventory = if let Some(inventory) = supplied_inventory {
                            inventory
                        } else {
                            fetched = self
                                .get_all(&format!(
                                    "{}/orgs/{}/repos?type=all&per_page=100",
                                    self.api_url, self.org
                                ))
                                .await?;
                            &fetched
                        };
                        let held = self
                            .runner_admission_with_inventory(&mut Some(inventory.to_vec()))
                            .await?;
                        let policy = held.policy;
                        if !policy.selected_repositories.is_empty()
                            || !desired.selected_repositories.is_empty()
                        {
                            let configured = self
                                .configured_repository_ids(file, inventory, &mut observed)
                                .await?;
                            self.validate_runner_selections(
                                file,
                                inventory,
                                Some(&configured),
                                desired,
                                &mut observed,
                            )
                            .await?;
                            let mut held_ids = self
                                .validate_runner_selections(
                                    file,
                                    inventory,
                                    None,
                                    &policy,
                                    &mut observed,
                                )
                                .await?;
                            held_ids.sort_unstable();
                            if held_ids != held.selected_ids {
                                return Err(AppError::GitHubApi(
                                    "Runner membership IDs conflict with the operation inventory"
                                        .into(),
                                ));
                            }
                        }
                        Ok::<_, AppError>(policy)
                    }
                    .await
                    {
                        Ok(policy) => Some(policy),
                        Err(e) => {
                            error!("Unable to read repository runner admission: {e}");
                            unread.push("repository runner admission".into());
                            declared.self_hosted_runners.clone()
                        }
                    };
                }
            }
        }
        if let Some(desired) = file.actions.as_ref().and_then(|a| a.approval_policy) {
            let result = async {
                let mut inventory: Vec<AdmissionRepo> = if let Some(inventory) = supplied_inventory
                {
                    inventory.to_vec()
                } else {
                    self.get_all(&format!(
                        "{}/orgs/{}/repos?type=all&per_page=100",
                        self.api_url, self.org
                    ))
                    .await?
                };
                self.complete_public_inventory(&mut inventory).await?;
                let configured = self
                    .configured_repository_ids(file, &inventory, &mut observed)
                    .await?;
                self.public_fork_approval_plan(
                    file,
                    &inventory,
                    desired,
                    &configured,
                    &mut observed,
                )
                .await
            }
            .await;
            match result {
                Ok(changes) => unread.extend(changes.into_iter().map(|change| {
                    format!(
                        "effective public fork-PR approval differs: {}",
                        change.description
                    )
                })),
                Err(error) => {
                    error!("Unable to verify effective public fork-PR approval: {error}");
                    unread.push(format!(
                        "effective public fork-PR approval could not be verified: {error}"
                    ));
                }
            }
        }
        if let Some(declared) = &file.runner_groups {
            config.runner_groups = Some(
                match self
                    .actions_list::<LiveGroup>(
                        &format!("/orgs/{}/actions/runner-groups?per_page=100", self.org),
                        "runner_groups",
                    )
                    .await
                {
                    Ok(groups) => {
                        for group in &groups {
                            if !declared.iter().any(|g| g.name == group.name) {
                                unread.push(format!("unmanaged runner group `{}` (allows_public_repositories: {}; left unchanged)", group.name, group.allows_public_repositories));
                            }
                        }
                        declared
                            .iter()
                            .map(|g| {
                                match unique_runner_group(&groups, &g.name).and_then(|live| {
                                    live.verify_workflow_owners(&self.org, g)?;
                                    live.policy()
                                }) {
                                    Ok(policy) => policy,
                                    Err(error) => {
                                        unread.push(format!("runner group `{}`: {error}", g.name));
                                        g.clone()
                                    }
                                }
                            })
                            .collect()
                    }
                    Err(e) => {
                        error!("Unable to read runner groups: {e}");
                        unread.push("runner groups".into());
                        declared.clone()
                    }
                },
            );
        }
        for repo in &mut config.repos {
            if let Some(declared) = file
                .repos
                .iter()
                .find(|r| r.name.eq_ignore_ascii_case(&repo.name))
                .and_then(|r| r.actions.as_ref())
                .filter(|a| a.is_managed())
            {
                repo.actions = Some(match self.workflow_settings(&repo.name).await {
                    Ok(mut settings) => {
                        workflows.insert(repo.name.to_ascii_lowercase(), settings.clone());
                        if declared.default_workflow_permissions.is_none() {
                            settings.default_workflow_permissions = None;
                        }
                        if declared.can_approve_pull_request_reviews.is_none() {
                            settings.can_approve_pull_request_reviews = None;
                        }
                        settings
                    }
                    Err(e) => {
                        error!("Unable to read {} workflow defaults: {e}", repo.name);
                        unread.push(format!("{} workflow defaults", repo.name));
                        declared.clone()
                    }
                });
            }
        }
        Ok(ImportedActionsPolicy {
            repositories: observed,
            workflows,
        })
    }

    /// Follow authenticated repository redirects before preserving missing intent.
    /// A configured rename target alone is never evidence of repository identity.
    pub(super) async fn canonicalize_export_policy(
        &self,
        live: &Config,
        file: Option<&Config>,
        unread: &mut Vec<String>,
        repository_observations: &std::collections::BTreeMap<String, ImportedRepositoryObservation>,
    ) -> AppResult<Option<Config>> {
        let Some(mut file) = file.cloned() else {
            return Ok(None);
        };
        let selected = file
            .actions
            .as_ref()
            .and_then(|a| a.self_hosted_runners.as_ref())
            .map(|a| a.selected_repositories.clone())
            .unwrap_or_default();
        let fork_scope = file
            .actions
            .as_ref()
            .is_some_and(|a| a.approval_policy.is_some());
        let mut names: Vec<_> = file
            .repos
            .iter()
            .filter(|r| {
                r.actions.as_ref().is_some_and(|a| a.is_managed())
                    || r.settings.contains_key("new_owner") && retains_workflow_authority(&file)
                    || has_policy_dependency(&file, r)
                    || fork_scope
                        && r.settings.get("archived").and_then(|v| v.as_bool()) == Some(false)
            })
            .map(|r| r.name.clone())
            .chain(selected)
            .collect();
        names.sort_by_key(|name| name.to_ascii_lowercase());
        names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        let mut aliases = std::collections::BTreeMap::new();
        for name in names {
            if live
                .repos
                .iter()
                .any(|r| r.name.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            let state = match self.get_repo_settings(&name).await {
                Ok(state) => state,
                Err(_) => {
                    unread.push(format!(
                        "{name} canonical repository identity; declaration retained"
                    ));
                    continue;
                }
            };
            let canonical = state.get("name").and_then(|v| v.as_str());
            let full_name = state.get("full_name").and_then(|v| v.as_str());
            let (Some(canonical), Some(full_name), Some(id)) = (
                canonical,
                full_name,
                state
                    .get("id")
                    .and_then(|v| v.as_u64())
                    .filter(|id| *id > 0),
            ) else {
                return Err(AppError::GitHubApi(format!(
                    "Repo {name}: cannot verify canonical repository identity for export"
                )));
            };
            if !full_name.eq_ignore_ascii_case(&format!("{}/{canonical}", self.org)) {
                return Err(AppError::GitHubApi(format!("Repo {name} redirects outside the configured organization; refusing to transfer security intent")));
            }
            if !live
                .repos
                .iter()
                .any(|r| r.name.eq_ignore_ascii_case(canonical))
            {
                unread.push(format!("{name} canonical repository is absent from the organization inventory; declaration retained"));
                continue;
            }
            let imported = repository_observations.get(&canonical.to_ascii_lowercase())
                .ok_or_else(|| AppError::GitHubApi(format!(
                    "Repo {name}: missing imported repository identity; refusing to transfer security intent"
                )))?;
            if imported.id != Some(id) {
                return Err(AppError::GitHubApi(format!(
                    "Repo {name}: canonical identity differs from the imported repository; refusing to transfer security intent"
                )));
            }
            let current = self.get_repo_settings(canonical).await?;
            if current.get("id").and_then(|v| v.as_u64()) != Some(id)
                || current.get("name").and_then(|v| v.as_str()) != Some(canonical)
                || !current
                    .get("full_name")
                    .and_then(|v| v.as_str())
                    .is_some_and(|full| full.eq_ignore_ascii_case(full_name))
            {
                return Err(AppError::GitHubApi(format!("Repo {name}: canonical identity changed during export; refusing to transfer security intent")));
            }
            let mut alias_observations = std::collections::BTreeMap::new();
            remember_observation(
                &mut alias_observations,
                id,
                &name,
                canonical,
                (imported.private, imported.visibility.as_deref()),
                imported.archived,
            )?;
            remember_observation(
                &mut alias_observations,
                id,
                &name,
                canonical,
                detail_visibility(&name, &state)?,
                archived(&state, &name)?,
            )?;
            remember_observation(
                &mut alias_observations,
                id,
                &name,
                canonical,
                detail_visibility(canonical, &current)?,
                archived(&current, canonical)?,
            )?;
            if let Some(known) = live
                .repos
                .iter()
                .find(|repo| repo.name.eq_ignore_ascii_case(canonical))
            {
                remember_observation(
                    &mut alias_observations,
                    id,
                    &name,
                    canonical,
                    (
                        known.visibility.as_deref().map(|v| v != "public"),
                        known.visibility.as_deref(),
                    ),
                    archived(&known.settings, &known.name)?,
                )?;
            }
            aliases.insert(name.to_ascii_lowercase(), canonical.to_string());
        }
        for repo in &mut file.repos {
            if let Some(canonical) = aliases.get(&repo.name.to_ascii_lowercase()) {
                if repo.release_protection.is_some() {
                    return Err(AppError::Config("Release repository renamed. Review the OIDC subject and migrate the declaration before export.".into()));
                }
                repo.name = canonical.clone();
                if repo
                    .settings
                    .get("name")
                    .and_then(|v| v.as_str())
                    .is_some_and(|target| target.eq_ignore_ascii_case(canonical))
                {
                    repo.settings.remove("name");
                }
            }
        }
        let mut seen = std::collections::HashSet::new();
        if file
            .repos
            .iter()
            .any(|r| !seen.insert(r.name.to_ascii_lowercase()))
        {
            return Err(AppError::Config("Multiple repository declarations resolve to the same canonical identity; reconcile their policy before exporting".into()));
        }
        if let Some(policy) = file
            .actions
            .as_mut()
            .and_then(|a| a.self_hosted_runners.as_mut())
        {
            for name in &mut policy.selected_repositories {
                if let Some(canonical) = aliases.get(&name.to_ascii_lowercase()) {
                    *name = canonical.clone();
                }
            }
            // Input names were unique. Any duplicates introduced here therefore
            // came from aliases proven to name the same canonical repository.
            let mut selected = std::collections::HashSet::new();
            policy
                .selected_repositories
                .retain(|name| selected.insert(name.to_ascii_lowercase()));
        }
        Ok(Some(file))
    }
}

impl GitHubClient {
    /// Export must not erase a transfer that constrains retained workflow intent.
    /// This checks only identity and workflow evidence, without mutation preflight.
    pub(super) async fn verify_export_transfer_scope(
        &self,
        file: Option<&Config>,
        identities: &std::collections::BTreeMap<String, ImportedRepositoryObservation>,
        workflows: &std::collections::BTreeMap<String, WorkflowSettings>,
    ) -> AppResult<()> {
        let Some(file) = file.filter(|file| {
            retains_workflow_authority(file)
                && file
                    .repos
                    .iter()
                    .any(|r| r.settings.contains_key("new_owner"))
        }) else {
            return Ok(());
        };
        let mut configured = std::collections::BTreeMap::new();
        for (index, repo) in file.repos.iter().enumerate() {
            if let Some(id) = identities
                .get(&repo.name.to_ascii_lowercase())
                .and_then(|known| known.id)
                .filter(|id| *id > 0)
            {
                if configured.insert(id, index).is_some() {
                    return Err(AppError::Config("Multiple repository declarations resolve to the same canonical identity; reconcile their policy before exporting".into()));
                }
            }
        }
        for (index, repo) in file.repos.iter().enumerate() {
            let Some(desired) = repo
                .actions
                .as_ref()
                .filter(|policy| requests_workflow_authority(policy))
            else {
                continue;
            };
            if !configured.values().any(|known| *known == index) {
                return Err(AppError::GitHubApi(format!("Repo {}: cannot verify workflow repository identity before removing transfer intent from export; original file retained", repo.name)));
            }
            if let Err(conflict) = verify_transfer_workflow_scope(file, repo, &configured) {
                let fetched;
                let held = if let Some(held) = workflows.get(&repo.name.to_ascii_lowercase()) {
                    held
                } else {
                    fetched = self.workflow_settings(&repo.name).await.map_err(|_| AppError::GitHubApi(format!("Repo {}: cannot verify workflow defaults before removing transfer intent from export; original file retained", repo.name)))?;
                    &fetched
                };
                if workflow_permissions_increase(desired, held) {
                    return Err(conflict);
                }
            }
        }
        Ok(())
    }
}

fn has_permissive_policy(file: &Config, repo: &Repo) -> bool {
    file.actions.as_ref().is_some_and(|policy| {
        policy.default_workflow_permissions == crate::config::WorkflowPermissions::Write
            || policy.can_approve_pull_request_reviews
    }) || repo.actions.as_ref().is_some_and(|policy| {
        policy.default_workflow_permissions == Some(crate::config::WorkflowPermissions::Write)
            || policy.can_approve_pull_request_reviews == Some(true)
    })
}

fn has_visibility_policy_dependency(file: &Config, repo: &Repo) -> bool {
    let restrictive_target = matches!(
        repo.settings.get("visibility").and_then(|v| v.as_str()),
        Some("private" | "internal")
    ) || repo.settings.get("private").and_then(|v| v.as_bool())
        == Some(true);
    restrictive_target && has_permissive_policy(file, repo)
}

fn has_policy_dependency(file: &Config, repo: &Repo) -> bool {
    repo.release_protection.is_some() || has_visibility_policy_dependency(file, repo)
        || has_actions_settings(repo) && has_permissive_policy(file, repo)
}

/// These fields are persisted intent: exporting live state must not silently weaken them.
pub(super) fn preserve_declared_policy(config: &mut Config, file: Option<&Config>) {
    let Some(file) = file else {
        return;
    };
    let retain_transfers = retains_workflow_authority(file);
    if let Some(declared) = &file.actions {
        config.actions = Some(declared.clone());
    } else if config.actions.as_ref().is_some_and(|live| {
        file.repos
            .iter()
            .filter_map(|r| r.actions.as_ref())
            .any(|repo| {
                (live.default_workflow_permissions == crate::config::WorkflowPermissions::Read
                    && repo.default_workflow_permissions
                        == Some(crate::config::WorkflowPermissions::Write))
                    || (!live.can_approve_pull_request_reviews
                        && repo.can_approve_pull_request_reviews == Some(true))
            })
    }) {
        // Preserve the existing import behavior unless adding previously unmanaged
        // organization defaults would invalidate retained repository intent.
        config.actions = None;
    }
    config.runner_groups.clone_from(&file.runner_groups);
    for repo in &mut config.repos {
        let declared = file
            .repos
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case(&repo.name));
        let retained_transfer =
            retain_transfers && declared.is_some_and(|row| row.settings.contains_key("new_owner"));
        repo.actions = declared.and_then(|r| r.actions.clone());
        // A current no-op is only a snapshot. Keep pending transfer requests so
        // future workflow drift still receives the original pre-write guards.
        if let Some(declared) = declared.filter(|_| retained_transfer) {
            for key in ["new_owner", "team_ids"] {
                if let Some(value) = declared.settings.get(key) {
                    repo.settings.insert(key.into(), value.clone());
                }
            }
        }
        // Retained authority and transfers keep their security prerequisites.
        // Other repository settings still import live state.
        if retained_transfer
            || declared.is_some_and(|row| has_visibility_policy_dependency(file, row))
        {
            if let Some(declared) = declared {
                for key in ["visibility", "private"] {
                    if let Some(value) = declared.settings.get(key) {
                        repo.settings.insert(key.into(), value.clone());
                    }
                }
            }
        }
        if let Some(declared) =
            declared.filter(|row| retained_transfer || has_permissive_policy(file, row))
        {
            for (key, _) in ACTIONS_SETTING_FIELDS {
                if let Some(value) = declared.settings.get(key) {
                    repo.settings.insert(key.into(), value.clone());
                }
            }
        }
        // Private snapshot sharing does not apply to an explicitly retained
        // public target. Preserve any declaration; discard only imported scope.
        if retained_transfer
            && declared.is_some_and(|row| !row.settings.contains_key(ACCESS_LEVEL))
            && written_public(repo).is_ok_and(|public| public == Some(true))
        {
            repo.settings.remove(ACCESS_LEVEL);
        }
        if (repo.actions.as_ref().is_some_and(|a| a.is_managed())
            || retained_transfer
            || declared.is_some_and(|row| has_policy_dependency(file, row))
            || file
                .actions
                .as_ref()
                .is_some_and(|a| a.approval_policy.is_some())
                && repo.visibility.as_deref() == Some("public"))
            && declared.is_some_and(|r| {
                r.settings.get("archived").and_then(|v| v.as_bool()) == Some(false)
            })
        {
            repo.settings
                .insert("archived".into(), serde_yaml::Value::Bool(false));
        }
    }
    // A declaration for a repository not created yet (or deleted remotely) is
    // still security intent. Do not drop the entire entry while exporting live state.
    for declared in file.repos.iter().filter(|r| {
        r.release_protection.is_some()
            || r.actions.as_ref().is_some_and(|a| a.is_managed())
            || retain_transfers && r.settings.contains_key("new_owner")
            || has_policy_dependency(file, r)
            || file
                .actions
                .as_ref()
                .is_some_and(|a| a.approval_policy.is_some())
                && r.settings.get("archived").and_then(|v| v.as_bool()) == Some(false)
    }) {
        if !config
            .repos
            .iter()
            .any(|r| r.name.eq_ignore_ascii_case(&declared.name))
        {
            config.repos.push(declared.clone());
        }
    }
    // Retained repository intent can reference teams absent from the live import.
    // Keep those declared dependencies without replacing any live team data.
    for team in &file.teams {
        if !config.teams.iter().any(|live| live.name == team.name)
            && config.repos.iter().any(|repo| {
                repo.required_checks_bypass
                    .iter()
                    .any(|bypass| bypass.team == team.name)
            })
        {
            config.teams.push(team.clone());
        }
    }
}

#[cfg(test)]
fn complete_repository_fixture(mut body: serde_json::Value) -> serde_json::Value {
    if let Some(items) = body.as_array_mut() {
        for item in items {
            *item = complete_repository_fixture(item.take());
        }
    } else if let (Some(private), Some(name)) = (
        body["private"].as_bool(),
        body["name"].as_str().map(str::to_string),
    ) {
        let object = body.as_object_mut().expect("repository object");
        object
            .entry("visibility")
            .or_insert(json!(if private { "private" } else { "public" }));
        object.entry("archived").or_insert(json!(false));
        object
            .entry("full_name")
            .or_insert(json!(format!("o/{name}")));
    }
    body
}

#[cfg(test)]
async fn public_inventory_fixture(
    server: &mut mockito::ServerGuard,
    path: &str,
    body: &serde_json::Value,
) {
    if path == "/orgs/o/repos?type=all&per_page=100" {
        let public: Vec<_> = body
            .as_array()
            .into_iter()
            .flatten()
            .filter(|repo| repo["private"] == false)
            .cloned()
            .collect();
        let _public = server
            .mock("GET", "/orgs/o/repos?type=public&per_page=100")
            .match_header("authorization", mockito::Matcher::Missing)
            .with_body(serde_json::to_string(&public).expect("public fixture"))
            .create_async()
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mockito::{Matcher, Server, ServerGuard};
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    fn client(server: &ServerGuard) -> GitHubClient {
        let mut client = GitHubClient::new("test-token", "o");
        client.api_url = server.url();
        client
    }

    fn file(yaml: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().expect("file");
        write!(file, "{yaml}").expect("write");
        file
    }

    async fn get(server: &mut ServerGuard, path: &str, body: serde_json::Value) -> mockito::Mock {
        let body = complete_repository_fixture(body);
        public_inventory_fixture(server, path, &body).await;
        server
            .mock("GET", path)
            .with_body(body.to_string())
            .create_async()
            .await
    }

    async fn record(
        server: &mut ServerGuard,
        writes: &Arc<Mutex<Vec<String>>>,
        method: &str,
        path: &str,
    ) -> mockito::Mock {
        let writes = Arc::clone(writes);
        let method = method.to_string();
        let path = path.to_string();
        server
            .mock(method.as_str(), path.as_str())
            .with_body_from_request(move |r| {
                writes.lock().expect("lock").push(format!(
                    "{} {} {}",
                    r.method(),
                    r.path(),
                    String::from_utf8_lossy(r.body().expect("body"))
                ));
                Vec::new()
            })
            .create_async()
            .await
    }

    const WORKFLOW: &str = "/orgs/o/actions/permissions/workflow";
    const RUNNERS: &str = "/orgs/o/actions/permissions/self-hosted-runners";
    const SELECTED: &str =
        "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100";
    const SELECTED_WRITE: &str = "/orgs/o/actions/permissions/self-hosted-runners/repositories";
    const GROUPS: &str = "/orgs/o/actions/runner-groups?per_page=100";
    const APPROVAL: &str = "/orgs/o/actions/permissions/fork-pr-contributor-approval";

    fn actions(extra: &str) -> String {
        format!("org: o\nactions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n{extra}")
    }

    #[tokio::test]
    async fn omitted_security_blocks_make_no_security_requests() {
        let server = Server::new_async().await;
        let config = Config::from_yaml_str("org: o\n", "test").expect("config");
        let (plan, unmanaged, _admission, _observed) = client(&server)
            .plan_actions_policy(&config)
            .await
            .expect("plan");
        assert!(plan.is_empty() && unmanaged.is_empty());
    }

    #[tokio::test]
    async fn private_selection_approval_groups_and_repo_tokens_are_planned_read_only() {
        let mut server = Server::new_async().await;
        let _org_defaults = get(
            &mut server,
            WORKFLOW,
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let _repo = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id": 7, "name":"r", "private": true}]),
        )
        .await;
        let _runners = get(&mut server, RUNNERS, json!({"enabled_repositories": "all"})).await;
        let _approval = get(
            &mut server,
            APPROVAL,
            json!({"approval_policy": "first_time_contributors"}),
        )
        .await;
        let _groups = get(&mut server, GROUPS, json!({"total_count": 2, "runner_groups": [
            {"id": 1, "name": "Default", "inherited":false,"allows_public_repositories": true, "restricted_to_workflows": false, "selected_workflows": []},
            {"id": 2, "name": "vendor-new", "inherited":false,"allows_public_repositories": true, "restricted_to_workflows": false, "selected_workflows": []}
        ]})).await;
        let _workflow = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions": "write", "can_approve_pull_request_reviews": true})).await;
        let config = Config::from_yaml_str(&actions("  approval_policy: all_external_contributors\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: [r]}\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: []}\nrepos:\n- name: r\n  actions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false}\n"), "test").expect("config");
        let (plan, unmanaged, _admission, _observed) = client(&server)
            .plan_actions_policy(&config)
            .await
            .expect("plan");
        assert_eq!(plan.len(), 5);
        assert_eq!(plan[0].body, json!({"enabled_repositories": "selected"}));
        assert_eq!(plan[1].body, json!({"selected_repository_ids": [7]}));
        assert_eq!(
            plan[2].body,
            json!({"approval_policy": "all_external_contributors"})
        );
        assert!(plan[3].url.ends_with("/runner-groups/1"));
        assert!(plan[4]
            .url
            .ends_with("/repos/o/r/actions/permissions/workflow"));
        assert_eq!(unmanaged.len(), 1);
        assert!(unmanaged[0].contains("vendor-new") && unmanaged[0].contains("true"));
        // No write mock exists: planning and dry-run must stay entirely read-only.
        client(&server)
            .apply_actions_policy((plan, unmanaged, _admission, _observed), true)
            .await
            .expect("dry run");
    }

    #[tokio::test]
    async fn public_nonexistent_and_planned_public_selections_fail_before_any_write() {
        for (private, publish, status) in
            [(false, false, 200), (true, true, 200), (true, false, 404)]
        {
            let mut server = Server::new_async().await;
            let _repo = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_status(status)
                .with_body(
                    complete_repository_fixture(json!([{"id": 7, "name":"r", "private": private}]))
                        .to_string(),
                )
                .create_async()
                .await;
            let writes = server
                .mock("PUT", Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let yaml = actions(&format!("  self_hosted_runners: {{enabled_repositories: selected, selected_repositories: [r]}}\n{}", if publish { "repos:\n- name: r\n  settings: {visibility: public}\n" } else { "" }));
            let config = file(&yaml);
            let error = client(&server)
                .sync(config.path().to_str().expect("path"), false)
                .await
                .expect_err("refuse admission");
            assert!(
                error
                    .to_string()
                    .contains(if status == 404 { "404" } else { "public" }),
                "{error}"
            );
            writes.assert_async().await;
        }
    }

    #[tokio::test]
    async fn publishing_a_selected_repo_without_removing_admission_is_refused() {
        let mut server = Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"r","private":true}]),
        )
        .await;
        let _repo = get(
            &mut server,
            "/repos/o/r",
            json!({"id": 7, "name":"r", "private": true, "visibility": "private"}),
        )
        .await;
        let _runners = get(
            &mut server,
            RUNNERS,
            json!({"enabled_repositories": "selected"}),
        )
        .await;
        let _selected = get(
            &mut server,
            SELECTED,
            json!({"total_count": 1, "repositories": [{"id": 7, "name": "r"}]}),
        )
        .await;
        let writes = server
            .mock("PATCH", Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let config = file("org: o\nrepos:\n- name: r\n  settings: {visibility: public}\n");
        let err = client(&server)
            .sync(config.path().to_str().expect("path"), false)
            .await
            .expect_err("must remove access");
        assert!(
            err.to_string().contains("before changing visibility"),
            "{err}"
        );
        writes.assert_async().await;
    }

    #[tokio::test]
    async fn admission_removal_precedes_visibility_and_a_failed_removal_blocks_publication() {
        for status in [204, 403] {
            let mut server = Server::new_async().await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":7,"name":"r","private":true}]),
            )
            .await;
            let _repo = get(
                &mut server,
                "/repos/o/r",
                json!({"id": 7, "name":"r", "private": true, "visibility": "private", "archived": false}),
            )
            .await;
            let _runners = get(
                &mut server,
                RUNNERS,
                json!({"enabled_repositories": "selected"}),
            )
            .await;
            let _selected = get(
                &mut server,
                SELECTED,
                json!({"total_count": 1, "repositories": [{"id": 7, "name": "r"}]}),
            )
            .await;
            let _workflow = get(&mut server, WORKFLOW, json!({"default_workflow_permissions": "write", "can_approve_pull_request_reviews": true})).await;
            let writes = Arc::new(Mutex::new(Vec::new()));
            let w = Arc::clone(&writes);
            let _remove = server
                .mock("PUT", SELECTED_WRITE)
                .match_body(Matcher::Json(json!({"selected_repository_ids": []})))
                .with_status(status)
                .with_body_from_request(move |_| {
                    w.lock().expect("lock").push("remove".into());
                    Vec::new()
                })
                .create_async()
                .await;
            let _publish = record(&mut server, &writes, "PATCH", "/repos/o/r").await;
            let config = file(&actions("  self_hosted_runners: {enabled_repositories: selected, selected_repositories: []}\nrepos:\n- name: r\n  settings: {visibility: public}\n"));
            let result = client(&server)
                .sync(config.path().to_str().expect("path"), false)
                .await;
            let held = writes.lock().expect("lock");
            assert_eq!(held.first().map(String::as_str), Some("remove"));
            if status == 204 {
                result.expect("safe publication");
                assert_eq!(held.len(), 2);
                assert!(held[1].starts_with("PATCH /repos/o/r "));
            } else {
                assert!(result
                    .expect_err("failed removal")
                    .to_string()
                    .contains("403"));
                assert_eq!(
                    held.len(),
                    1,
                    "visibility changed after failed admission removal"
                );
            }
        }
    }

    #[tokio::test]
    async fn enveloped_pagination_checks_every_page_and_unknown_groups_are_security_drift() {
        let mut server = Server::new_async().await;
        let _page1 = server.mock("GET", GROUPS).with_header("link", &format!("<{}/orgs/o/actions/runner-groups?per_page=100&page=2>; rel=\"next\"", server.url())).with_body(json!({"total_count":2,"runner_groups":[{"id":1,"name":"Default","inherited":false,"allows_public_repositories":false,"restricted_to_workflows":false,"selected_workflows":[]}]}).to_string()).create_async().await;
        let _page2 = get(&mut server, "/orgs/o/actions/runner-groups?per_page=100&page=2", json!({"total_count":2,"runner_groups":[{"id":2,"name":"unmanaged","inherited":false,"allows_public_repositories":true,"restricted_to_workflows":false,"selected_workflows":[]}]})).await;
        let config = file("org: o\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: []}\n");
        assert!(client(&server)
            .diff_security(config.path().to_str().expect("path"))
            .await
            .expect("drift"));
    }

    #[tokio::test]
    async fn matching_declared_policies_are_not_rewritten() {
        let mut server = Server::new_async().await;
        let _repo = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id": 7, "name":"r", "private": true}]),
        )
        .await;
        let _policy = get(
            &mut server,
            RUNNERS,
            json!({"enabled_repositories": "selected"}),
        )
        .await;
        let _selected = get(
            &mut server,
            SELECTED,
            json!({"total_count": 1, "repositories": [{"name": "r", "id": 7}]}),
        )
        .await;
        let _approval = get(
            &mut server,
            APPROVAL,
            json!({"approval_policy": "all_external_contributors"}),
        )
        .await;
        let _groups = get(&mut server, GROUPS, json!({"total_count": 1, "runner_groups": [{"id":1,"name":"Default","inherited":false,"allows_public_repositories":false,"restricted_to_workflows":false,"selected_workflows":[]}]})).await;
        let _org = get(
            &mut server,
            WORKFLOW,
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let _repo_token = get(
            &mut server,
            "/repos/o/r/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let config = file(&actions("  approval_policy: all_external_contributors\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: [r]}\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: []}\nrepos:\n- name: r\n  actions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false}\n"));
        let path = config.path().to_str().expect("path");
        let (plan, unmanaged, _admission, _observed) = client(&server)
            .plan_actions_policy(&Config::from_file_with_defaults(path, None).expect("config"))
            .await
            .expect("matching plan");
        assert!(plan.is_empty() && unmanaged.is_empty());
        assert!(!client(&server)
            .diff_security(path)
            .await
            .expect("matching guard"));
    }

    #[tokio::test]
    async fn incomplete_lists_and_unreadable_security_state_are_errors() {
        let mut server = Server::new_async().await;
        let page = get(
            &mut server,
            GROUPS,
            json!({"total_count":1,"runner_groups":[]}),
        )
        .await;
        let config = file("org: o\nrunner_groups: []\n");
        assert!(client(&server)
            .diff_security(config.path().to_str().expect("path"))
            .await
            .expect_err("incomplete")
            .to_string()
            .contains("Incomplete"));
        page.remove_async().await;
        let _denied = server
            .mock("GET", GROUPS)
            .with_status(403)
            .with_body("Forbidden")
            .create_async()
            .await;
        assert!(client(&server)
            .diff_security(config.path().to_str().expect("path"))
            .await
            .expect_err("denied")
            .to_string()
            .contains("403"));
    }

    #[tokio::test]
    async fn export_preserves_declared_security_intent_but_security_diff_reads_live_drift() {
        let mut server = Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([]),
        )
        .await;
        let _workflow = get(
            &mut server,
            WORKFLOW,
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let _teams = get(&mut server, "/orgs/o/teams?per_page=100", json!([])).await;
        let _members = get(&mut server, "/orgs/o/members?per_page=100", json!([])).await;
        let _repos = get(&mut server, "/orgs/o/repos?per_page=100", json!([])).await;
        let _approval = get(
            &mut server,
            APPROVAL,
            json!({"approval_policy":"first_time_contributors"}),
        )
        .await;
        let _runners = get(&mut server, RUNNERS, json!({"enabled_repositories":"all"})).await;
        let _groups = get(&mut server, GROUPS, json!({"total_count":1,"runner_groups":[{"id":1,"name":"Default","inherited":false,"allows_public_repositories":true,"restricted_to_workflows":false,"selected_workflows":[]}]})).await;
        let text = "org: o\nactions:\n  default_workflow_permissions: read\n  can_approve_pull_request_reviews: false\n  approval_policy: all_external_contributors\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: []}\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: []}\n";
        let config = file(text);
        let path = config.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("export");
        let exported = Config::from_file_with_defaults(path, None).expect("reload");
        let expected = Config::from_yaml_str(text, "expected").expect("expected");
        assert_eq!(exported.actions, expected.actions);
        assert_eq!(exported.runner_groups, expected.runner_groups);
        assert!(client(&server)
            .diff_security(path)
            .await
            .expect("must report live drift"));
    }
}

#[cfg(test)]
mod partial_repo_tests {
    use super::*;

    #[tokio::test]
    async fn omitted_repo_token_fields_are_not_compared_written_or_imported() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = server
            .mock("GET", "/orgs/o/repos?type=all&per_page=100")
            .with_body(
                r#"[{"id":7,"name":"r","private":false,"visibility":"public","archived":false}]"#,
            )
            .create_async()
            .await;
        let endpoint = "/repos/o/r/actions/permissions/workflow";
        let live = server.mock("GET", endpoint)
            .with_body(r#"{"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}"#)
            .create_async().await;
        let mut client = GitHubClient::new("test-token", "o");
        client.api_url = server.url();
        let config = Config::from_yaml_str(
            "org: o\nrepos:\n- name: r\n  actions: {can_approve_pull_request_reviews: false}\n",
            "test",
        )
        .expect("partial settings");
        let (plan, unmanaged, _admission, _observed) =
            client.plan_actions_policy(&config).await.expect("plan");
        assert!(unmanaged.is_empty());
        assert_eq!(plan.len(), 1);
        assert_eq!(
            plan[0].body,
            json!({"can_approve_pull_request_reviews":false})
        );
        let mut remote = config.clone();
        let mut unread = Vec::new();
        client
            .populate_actions_policy(&mut remote, Some(&config), &mut unread, None)
            .await
            .expect("populate");
        let fields = remote.repos[0].actions.as_ref().expect("settings");
        assert!(fields.default_workflow_permissions.is_none());
        assert_eq!(fields.can_approve_pull_request_reviews, Some(true));
        live.remove_async().await;
        let _matching = server.mock("GET", endpoint).with_body(r#"{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}"#).create_async().await;
        assert!(
            client
                .plan_actions_policy(&config)
                .await
                .expect("same approval")
                .0
                .is_empty(),
            "an omitted default permission must not cause a write"
        );
        let empty = Config::from_yaml_str("org: o\nrepos:\n- name: r\n  actions: {}\n", "test")
            .expect("empty actions");
        assert!(
            empty.repos[0].actions.is_none(),
            "empty policy must normalize to unmanaged"
        );
        assert!(client
            .plan_actions_policy(&empty)
            .await
            .expect("unmanaged")
            .0
            .is_empty());
    }

    #[tokio::test]
    async fn unreadable_org_defaults_prevent_all_policy_writes() {
        let mut server = mockito::Server::new_async().await;
        let _groups = server.mock("GET", "/orgs/o/actions/runner-groups?per_page=100")
            .with_body(r#"{"total_count":1,"runner_groups":[{"id":1,"name":"Default","inherited":false,"allows_public_repositories":true,"restricted_to_workflows":false,"selected_workflows":[]}]}"#).create_async().await;
        let _denied = server
            .mock("GET", "/orgs/o/actions/permissions/workflow")
            .with_status(403)
            .with_body("Forbidden")
            .create_async()
            .await;
        let writes = server
            .mock("PATCH", "/orgs/o/actions/runner-groups/1")
            .expect(0)
            .create_async()
            .await;
        let mut client = GitHubClient::new("test-token", "o");
        client.api_url = server.url();
        let config = Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false}\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: []}\n", "test").expect("config");
        assert!(client
            .plan_actions_policy(&config)
            .await
            .expect_err("read denial")
            .to_string()
            .contains("403"));
        writes.assert_async().await;
    }
}

#[cfg(test)]
mod inventory_tests {
    use super::*;

    #[tokio::test]
    async fn selected_repository_validation_uses_every_inventory_page_without_detail_requests() {
        let mut server = mockito::Server::new_async().await;
        let page1 = server
            .mock("GET", "/orgs/o/repos?type=all&per_page=100")
            .with_header(
                "link",
                &format!(
                    "<{}/orgs/o/repos?type=all&per_page=100&page=2>; rel=\"next\"",
                    server.url()
                ),
            )
            .with_body(r#"[{"id":1,"name":"first","private":true,"visibility":"private"}]"#)
            .expect(1)
            .create_async()
            .await;
        let page2 = server
            .mock("GET", "/orgs/o/repos?type=all&per_page=100&page=2")
            .with_body(r#"[{"id":2,"name":"second","private":true,"visibility":"private"}]"#)
            .expect(1)
            .create_async()
            .await;
        let _policy = server
            .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
            .with_body(r#"{"enabled_repositories":"none"}"#)
            .create_async()
            .await;
        let _workflow = server.mock("GET", "/orgs/o/actions/permissions/workflow")
            .with_body(r#"{"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}"#).create_async().await;
        let no_details = server
            .mock("GET", mockito::Matcher::Regex("^/repos/o/".into()))
            .expect(0)
            .create_async()
            .await;
        let mut client = GitHubClient::new("test-token", "o");
        client.api_url = server.url();
        let config = Config::from_yaml_str("org: o\nactions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: [second, first]}\n", "test").expect("config");
        let (plan, _, _, _) = client
            .plan_actions_policy(&config)
            .await
            .expect("complete inventory");
        assert_eq!(plan[1].body, json!({"selected_repository_ids":[1,2]}));
        page1.assert_async().await;
        page2.assert_async().await;
        no_details.assert_async().await;
    }

    #[tokio::test]
    async fn inventory_permission_failures_and_missing_repositories_fail_closed() {
        for status in [200, 403] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_status(status)
                .with_body("[]")
                .create_async()
                .await;
            let writes = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let mut client = GitHubClient::new("test-token", "o");
            client.api_url = server.url();
            let config = Config::from_yaml_str("org: o\nactions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: [missing]}\n", "test").expect("config");
            assert!(client.plan_actions_policy(&config).await.is_err());
            writes.assert_async().await;
        }
    }
}

#[cfg(test)]
mod review_regressions {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    fn client(server: &mockito::ServerGuard) -> GitHubClient {
        let mut client = GitHubClient::new("test-token", "o");
        client.api_url = server.url();
        client
    }

    fn file(text: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().expect("file");
        write!(file, "{text}").expect("write");
        file
    }

    async fn get(
        server: &mut mockito::ServerGuard,
        path: &str,
        body: serde_json::Value,
    ) -> mockito::Mock {
        let body = complete_repository_fixture(body);
        public_inventory_fixture(server, path, &body).await;
        server
            .mock("GET", path)
            .with_body(body.to_string())
            .create_async()
            .await
    }

    async fn record(
        server: &mut mockito::ServerGuard,
        writes: &Arc<Mutex<Vec<String>>>,
        method: &str,
        path: &str,
    ) -> mockito::Mock {
        let writes = Arc::clone(writes);
        server
            .mock(method, path)
            .with_body_from_request(move |request| {
                writes.lock().expect("lock").push(format!(
                    "{} {}",
                    request.method(),
                    request.path()
                ));
                Vec::new()
            })
            .create_async()
            .await
    }

    #[tokio::test]
    async fn legacy_workflow_fields_use_the_same_guard_and_partial_put_plan() {
        for (field, held) in [
            ("default_workflow_permissions: read", "write"),
            ("can_approve_pull_request_reviews: false", "write"),
        ] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":1,"name":"r","private":false}]),
            )
            .await;
            let _workflow = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":held,"can_approve_pull_request_reviews":true})).await;
            let text = format!("org: o\nrepos:\n- name: r\n  settings: {{{field}}}\n");
            let config = Config::from_yaml_str(&text, "legacy").expect("legacy config");
            assert!(
                config.repos[0].settings.is_empty(),
                "generic writes must not repeat policy"
            );
            let (plan, _, _, _) = client(&server)
                .plan_actions_policy(&config)
                .await
                .expect("same planner");
            assert_eq!(plan.len(), 1);
            assert_eq!(plan[0].body.as_object().expect("partial body").len(), 1);
            let saved = file(&text);
            assert!(client(&server)
                .diff_security(saved.path().to_str().expect("path"))
                .await
                .expect("guard detects drift"));
        }
    }

    #[tokio::test]
    async fn omitted_org_policy_reads_live_ceiling_only_for_permissive_requests() {
        for (field, broad) in [
            ("default_workflow_permissions: write", true),
            ("can_approve_pull_request_reviews: true", true),
            ("default_workflow_permissions: read", false),
            ("can_approve_pull_request_reviews: false", false),
        ] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":1,"name":"r","private":false}]),
            )
            .await;
            let org = server.mock("GET", "/orgs/o/actions/permissions/workflow").with_body(r#"{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}"#).expect(usize::from(broad)).create_async().await;
            let _workflow = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
            let config = Config::from_yaml_str(
                &format!("org: o\nrepos:\n- name: r\n  actions: {{{field}}}\n"),
                "config",
            )
            .expect("config");
            let result = client(&server).plan_actions_policy(&config).await;
            if broad {
                assert!(result
                    .expect_err("live ceiling")
                    .to_string()
                    .contains("live organization policy"));
            } else {
                let (plan, _, _, _) = result.expect("tightening does not read org policy");
                assert!(
                    plan.iter().all(|change| !change.url.contains("/orgs/")),
                    "omitted organization policy is never written"
                );
            }
            org.assert_async().await;
        }
    }

    #[tokio::test]
    async fn every_public_creation_phase_and_private_to_internal_transition_checks_admission() {
        for initial in ["private", "internal", "public"] {
            for target in [None, Some("private"), Some("internal"), Some("public")] {
                let guarded = initial == "public"
                    || target == Some("public")
                    || initial == "private" && target == Some("internal");
                let probes_creation =
                    target == Some("public") || target == Some("internal") || initial == "public";
                let mut server = mockito::Server::new_async().await;
                let missing = server
                    .mock("GET", "/repos/o/new")
                    .with_status(404)
                    .expect(usize::from(probes_creation))
                    .create_async()
                    .await;
                let runners = server
                    .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
                    .with_body(r#"{"enabled_repositories":"all"}"#)
                    .expect(usize::from(guarded))
                    .create_async()
                    .await;
                let post = server
                    .mock("POST", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let patch = server
                    .mock("PATCH", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let settings = target
                    .map(|value| format!("  settings: {{visibility: {value}}}\n"))
                    .unwrap_or_default();
                let text =
                    format!("org: o\nrepos:\n- name: new\n  visibility: {initial}\n{settings}");
                if guarded {
                    let saved = file(&text);
                    let error = client(&server)
                        .sync(saved.path().to_str().expect("path"), false)
                        .await
                        .expect_err("unsafe creation must stop before writes");
                    assert!(
                        error.to_string().contains("before changing visibility"),
                        "{initial} -> {target:?}: {error}"
                    );
                } else {
                    let config = Config::from_yaml_str(&text, "config").expect("config");
                    assert!(client(&server)
                        .plan_actions_policy(&config)
                        .await
                        .expect("non-public creation has no public phase")
                        .0
                        .is_empty());
                }
                missing.assert_async().await;
                runners.assert_async().await;
                post.assert_async().await;
                patch.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn missing_creation_visibility_cannot_guess_a_public_transition_from_404() {
        let mut server = mockito::Server::new_async().await;
        let _missing = server
            .mock("GET", "/repos/o/new")
            .with_status(404)
            .create_async()
            .await;
        let post = server
            .mock("POST", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let config = file("org: o\nrepos:\n- name: new\n  settings: {visibility: public}\n");
        assert!(client(&server)
            .sync(config.path().to_str().expect("path"), false)
            .await
            .expect_err("404 does not establish creation intent")
            .to_string()
            .contains("explicit supported creation visibility"));
        post.assert_async().await;
    }

    #[tokio::test]
    async fn public_creation_requires_applied_and_verified_admission_before_post() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        for outcome in ["ok", "put_failure", "stale_readback"] {
            let mut server = mockito::Server::new_async().await;
            let _missing = server
                .mock("GET", "/repos/o/new")
                .with_status(404)
                .expect(if outcome == "put_failure" { 1 } else { 2 })
                .create_async()
                .await;
            let _created = server.mock("GET", "/repos/o/new").with_body(r#"{"id":7,"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":false}"#).expect(usize::from(outcome == "ok")).create_async().await;
            let _defaults = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
            let state = Arc::new(AtomicBool::new(false));
            let reads = Arc::new(AtomicUsize::new(0));
            let events = Arc::new(Mutex::new(Vec::<String>::new()));
            let read_state = Arc::clone(&state);
            let read_count = Arc::clone(&reads);
            let read_events = Arc::clone(&events);
            let policy = server
                .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
                .with_body_from_request(move |_| {
                    let index = read_count.fetch_add(1, Ordering::SeqCst);
                    let excluded = read_state.load(Ordering::SeqCst);
                    read_events.lock().expect("events").push(if index == 0 {
                        "preflight".into()
                    } else if excluded {
                        "verified".into()
                    } else {
                        "unverified".into()
                    });
                    json!({"enabled_repositories": if excluded {"none"} else {"all"}})
                        .to_string()
                        .into_bytes()
                })
                .expect(if outcome == "put_failure" { 1 } else { 2 })
                .create_async()
                .await;
            let write_state = Arc::clone(&state);
            let write_events = Arc::clone(&events);
            let update = server
                .mock("PUT", "/orgs/o/actions/permissions/self-hosted-runners")
                .match_body(mockito::Matcher::Json(
                    json!({"enabled_repositories":"none"}),
                ))
                .with_status(if outcome == "put_failure" { 403 } else { 204 })
                .with_body_from_request(move |_| {
                    write_events.lock().expect("events").push("update".into());
                    if outcome == "ok" {
                        write_state.store(true, Ordering::SeqCst);
                    }
                    Vec::new()
                })
                .expect(1)
                .create_async()
                .await;
            let create_events = Arc::clone(&events);
            let creation = server
                .mock("POST", "/orgs/o/repos")
                .match_body(mockito::Matcher::Json(
                    json!({"name":"new","visibility":"public"}),
                ))
                .with_status(201)
                .with_body_from_request(move |_| {
                    create_events.lock().expect("events").push("create".into());
                    Vec::new()
                })
                .expect(usize::from(outcome == "ok"))
                .create_async()
                .await;
            let config = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true, self_hosted_runners: {enabled_repositories: none}}\nrepos:\n- name: new\n  visibility: public\n");
            let result = client(&server)
                .sync(config.path().to_str().expect("path"), false)
                .await;
            if outcome == "ok" {
                result.expect("safe registration verified before public creation");
                assert_eq!(
                    *events.lock().expect("events"),
                    ["preflight", "update", "verified", "create"]
                );
            } else {
                assert!(result.is_err());
                assert!(!events
                    .lock()
                    .expect("events")
                    .iter()
                    .any(|event| event == "create"));
            }
            policy.assert_async().await;
            update.assert_async().await;
            creation.assert_async().await;
        }
    }

    #[tokio::test]
    async fn actions_pagination_rejects_cycles_and_total_count_overflow() {
        for overflow in [false, true] {
            let mut server = mockito::Server::new_async().await;
            let page = server
                .mock("GET", "/pages")
                .with_body(json!({"total_count":if overflow {0} else {10},"items":[1]}).to_string())
                .with_header("link", &format!("<{}/pages>; rel=\"next\"", server.url()))
                .expect(1)
                .create_async()
                .await;
            let error = client(&server)
                .actions_list::<serde_json::Value>("/pages", "items")
                .await
                .expect_err("bounded pagination");
            assert!(
                error.to_string().contains(if overflow {
                    "exceeds total_count"
                } else {
                    "Repeated Actions page URL"
                }),
                "{error}"
            );
            page.assert_async().await;
        }
        let mut server = mockito::Server::new_async().await;
        let empty = server
            .mock("GET", "/empty")
            .with_body(r#"{"total_count":1,"items":[]}"#)
            .with_header("link", &format!("<{}/another>; rel=\"next\"", server.url()))
            .expect(1)
            .create_async()
            .await;
        let next = server
            .mock("GET", "/another")
            .expect(0)
            .create_async()
            .await;
        assert!(client(&server)
            .actions_list::<serde_json::Value>("/empty", "items")
            .await
            .expect_err("no progress")
            .to_string()
            .contains("cannot verify progress"));
        empty.assert_async().await;
        next.assert_async().await;
    }

    #[tokio::test]
    async fn publication_alias_cannot_follow_a_separate_canonical_unarchive() {
        for fork_policy in [false, true] {
            let mut server = mockito::Server::new_async().await;
            let state = json!({"id":7,"name":"new","full_name":"o/new","private":true,"visibility":"private","archived":true});
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([state.clone()]),
            )
            .await;
            let _alias = get(&mut server, "/repos/o/old", state.clone()).await;
            let _canonical = get(&mut server, "/repos/o/new", state).await;
            let patch = server
                .mock("PATCH", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let put = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let org = if fork_policy {
                "actions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\n"
            } else {
                ""
            };
            let config = file(&format!("org: o\n{org}repos:\n- name: new\n  settings: {{archived: false}}\n- name: old\n  settings: {{visibility: public}}\n"));
            let error = client(&server)
                .sync(config.path().to_str().expect("path"), false)
                .await
                .expect_err("same physical repository cannot have staged declarations");
            assert!(
                error.to_string().contains("same canonical repository"),
                "{error}"
            );
            patch.assert_async().await;
            put.assert_async().await;
        }
    }

    #[tokio::test]
    async fn creation_only_public_alias_preserves_existing_private_identity() {
        let mut server = mockito::Server::new_async().await;
        let state = json!({"id":7,"name":"new","full_name":"o/new","private":true,"visibility":"private","archived":false});
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([state.clone()]),
        )
        .await;
        let _alias = get(&mut server, "/repos/o/old", state.clone()).await;
        let _canonical = get(&mut server, "/repos/o/new", state).await;
        let _org = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let _approval = get(
            &mut server,
            "/orgs/o/actions/permissions/fork-pr-contributor-approval",
            json!({"approval_policy":"all_external_contributors"}),
        )
        .await;
        let effective = server
            .mock(
                "GET",
                "/repos/o/new/actions/permissions/fork-pr-contributor-approval",
            )
            .expect(0)
            .create_async()
            .await;
        let config = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\nrepos:\n- name: old\n  visibility: public\n");
        client(&server)
            .sync(config.path().to_str().expect("path"), false)
            .await
            .expect("creation-only field does not publish existing private alias");
        effective.assert_async().await;
    }

    #[tokio::test]
    async fn runtime_missing_security_repository_never_recreates_a_replacement() {
        for scope in ["workflow", "fork", "selection"] {
            for dry_run in [false, true] {
                let mut server = mockito::Server::new_async().await;
                let private = scope != "fork";
                let _inventory = get(
                    &mut server,
                    "/orgs/o/repos?type=all&per_page=100",
                    json!([{"id":7,"name":"r","private":private}]),
                )
                .await;
                let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                let _workflow = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                let _approval = get(
                    &mut server,
                    "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                    json!({"approval_policy":"all_external_contributors"}),
                )
                .await;
                let _effective = get(
                    &mut server,
                    "/repos/o/r/actions/permissions/fork-pr-contributor-approval",
                    json!({"approval_policy":"all_external_contributors"}),
                )
                .await;
                let _runners = get(
                    &mut server,
                    "/orgs/o/actions/permissions/self-hosted-runners",
                    json!({"enabled_repositories":"selected"}),
                )
                .await;
                let _selected = get(
                    &mut server,
                    "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
                    json!({"total_count":1,"repositories":[{"id":7,"name":"r"}]}),
                )
                .await;
                let missing = server
                    .mock("GET", "/repos/o/r")
                    .with_status(404)
                    .expect(1)
                    .create_async()
                    .await;
                let post = server
                    .mock("POST", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let put = server
                    .mock("PUT", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let yaml = match scope {
                    "workflow" => "org: o\nrepos:\n- name: r\n  visibility: private\n  actions: {default_workflow_permissions: read}\n",
                    "fork" => "org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\nrepos:\n- name: r\n  visibility: public\n",
                    _ => "org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: selected, selected_repositories: [r]}}\nrepos:\n- name: r\n  visibility: private\n",
                };
                let config = file(yaml);
                let error = client(&server)
                    .sync(config.path().to_str().expect("path"), dry_run)
                    .await
                    .expect_err("replacement cannot inherit checked identity");
                assert!(
                    error.to_string().contains("replacement"),
                    "{scope}: {error}"
                );
                missing.assert_async().await;
                post.assert_async().await;
                put.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn generic_inventory_repeated_next_page_is_rejected_without_a_second_request() {
        let mut server = mockito::Server::new_async().await;
        let page = server
            .mock("GET", "/inventory")
            .with_header(
                "link",
                &format!("<{}/inventory>; rel=\"next\"", server.url()),
            )
            .with_body("[]")
            .expect(1)
            .create_async()
            .await;
        let error = client(&server)
            .get_all::<serde_json::Value>(&format!("{}/inventory", server.url()))
            .await
            .expect_err("cycle must terminate");
        assert!(error
            .to_string()
            .contains("Repeated GitHub inventory page URL"));
        page.assert_async().await;
    }

    #[tokio::test]
    async fn actual_export_retains_missing_repositories_and_their_team_dependencies() {
        for fork_only in [false, true] {
            let mut server = mockito::Server::new_async().await;
            let mut mocks = Vec::new();
            for (path, body) in [
                (
                    "/orgs/o/actions/permissions/workflow",
                    json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
                ),
                (
                    "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                    json!({"approval_policy":"all_external_contributors"}),
                ),
                ("/orgs/o/teams?per_page=100", json!([{"id":9,"slug":"ops"}])),
                ("/orgs/o/teams/ops/members?per_page=100", json!([])),
                ("/orgs/o/teams/ops/repos?per_page=100", json!([])),
                ("/orgs/o/repos?per_page=100", json!([])),
                ("/orgs/o/members?per_page=100", json!([])),
            ] {
                mocks.push(get(&mut server, path, body).await);
            }
            let _missing = server
                .mock("GET", "/repos/o/missing")
                .with_status(404)
                .create_async()
                .await;
            let _other = server
                .mock("GET", "/repos/o/other")
                .with_status(404)
                .create_async()
                .await;
            let org_policy = if fork_only {
                "actions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\n"
            } else {
                ""
            };
            let repo_policy = if fork_only {
                ""
            } else {
                "  actions: {default_workflow_permissions: read}\n"
            };
            let saved = file(&format!("org: o\n{org_policy}teams:\n- {{name: ops, members: [do-not-restore]}}\n- {{name: release, members: [alice]}}\n- {{name: unused, members: [eve]}}\nrepos:\n- name: missing\n{repo_policy}  settings: {{archived: false}}\n  required_checks: [CI]\n  required_checks_bypass:\n  - {{team: release, mode: pull_request}}\n  - {{team: ops, mode: always}}\n- name: other\n{repo_policy}  settings: {{archived: false}}\n  required_checks: [CI]\n  required_checks_bypass:\n  - {{team: release, mode: always}}\n"));
            let path = saved.path().to_str().expect("path");
            client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect("retained repository dependencies remain loadable");
            let exported =
                Config::from_file_with_defaults(path, None).expect("reload actual export");
            assert_eq!(exported.repos.len(), 2);
            assert_eq!(
                exported.teams.len(),
                2,
                "only referenced missing teams are retained, once"
            );
            assert!(
                exported
                    .teams
                    .iter()
                    .find(|team| team.name == "ops")
                    .expect("live team")
                    .members
                    .is_empty(),
                "live membership is not overwritten"
            );
            assert_eq!(
                exported
                    .teams
                    .iter()
                    .find(|team| team.name == "release")
                    .expect("declared dependency")
                    .members,
                ["alice"]
            );
            assert!(exported.repos.iter().all(|repo| repo
                .settings
                .get("archived")
                .and_then(|v| v.as_bool())
                == Some(false)));
        }
    }

    #[tokio::test]
    async fn actual_export_round_trips_numeric_retained_team_and_member_names() {
        for fork_only in [false, true] {
            let mut server = mockito::Server::new_async().await;
            let mut mocks = Vec::new();
            for (path, body) in [
                (
                    "/orgs/o/actions/permissions/workflow",
                    json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
                ),
                (
                    "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                    json!({"approval_policy":"all_external_contributors"}),
                ),
                ("/orgs/o/teams?per_page=100", json!([{"id":9,"slug":"ops"}])),
                ("/orgs/o/teams/ops/members?per_page=100", json!([])),
                ("/orgs/o/teams/ops/repos?per_page=100", json!([])),
                ("/orgs/o/repos?per_page=100", json!([])),
                ("/orgs/o/members?per_page=100", json!([])),
            ] {
                mocks.push(get(&mut server, path, body).await);
            }
            let _missing = server
                .mock("GET", "/repos/o/missing")
                .with_status(404)
                .create_async()
                .await;
            let _other = server
                .mock("GET", "/repos/o/other")
                .with_status(404)
                .create_async()
                .await;
            let org_policy = if fork_only {
                "actions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\n"
            } else {
                ""
            };
            let repo_policy = if fork_only {
                ""
            } else {
                "  actions: {default_workflow_permissions: read}\n"
            };
            let saved = file(&format!("org: o\n{org_policy}teams:\n- {{name: ops, members: [do-not-restore]}}\n- {{name: '2026', members: ['2027']}}\n- {{name: unused, members: [eve]}}\nrepos:\n- name: missing\n{repo_policy}  settings: {{archived: false}}\n  required_checks: [CI]\n  required_checks_bypass:\n  - {{team: '2026', mode: pull_request}}\n  - {{team: ops, mode: always}}\n- name: other\n{repo_policy}  settings: {{archived: false}}\n  required_checks: [CI]\n  required_checks_bypass:\n  - {{team: '2026', mode: always}}\n"));
            let path = saved.path().to_str().expect("path");
            client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect("retained repository dependencies remain loadable");
            let exported =
                Config::from_file_with_defaults(path, None).expect("reload actual export");
            assert_eq!(exported.repos.len(), 2);
            assert_eq!(
                exported.teams.len(),
                2,
                "only referenced missing teams are retained, once"
            );
            assert!(
                exported
                    .teams
                    .iter()
                    .find(|team| team.name == "ops")
                    .expect("live team")
                    .members
                    .is_empty(),
                "live membership is not overwritten"
            );
            assert_eq!(
                exported
                    .teams
                    .iter()
                    .find(|team| team.name == "2026")
                    .expect("declared dependency")
                    .members,
                ["2027"]
            );
            assert!(exported.repos.iter().all(|repo| repo
                .settings
                .get("archived")
                .and_then(|v| v.as_bool())
                == Some(false)));
        }
    }

    #[tokio::test]
    async fn actual_export_preserves_fork_only_unarchive_intent_including_completed_aliases() {
        for (name, opt_in) in [("new", true), ("old", true), ("new", false)] {
            let mut server = mockito::Server::new_async().await;
            let _fixture = export_fixture_state(&mut server, "new", true).await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":7,"name":"new","private":false,"archived":true}]),
            )
            .await;
            let _org = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let _effective = get(
                &mut server,
                "/repos/o/new/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"first_time_contributors"}),
            )
            .await;
            let _alias = get(&mut server, "/repos/o/old", json!({"id":7,"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":true})).await;
            let settings = if opt_in {
                "  settings: {archived: false}\n"
            } else {
                ""
            };
            let saved = file(&format!("org: o\nactions: {{default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}}\nrepos:\n- name: {name}\n{settings}"));
            let path = saved.path().to_str().expect("path");
            client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect("actual fork-only export");
            let exported = Config::from_yaml_str(
                &std::fs::read_to_string(path).expect("read export"),
                "export",
            )
            .expect("reload actual YAML");
            assert_eq!(exported.repos.len(), 1);
            assert_eq!(exported.repos[0].name, "new");
            assert_eq!(
                exported.repos[0]
                    .settings
                    .get("archived")
                    .and_then(|v| v.as_bool()),
                Some(!opt_in)
            );
            assert!(exported.repos[0].actions.is_none());
            assert_eq!(
                exported.actions.as_ref().and_then(|a| a.approval_policy),
                Some(ForkApprovalPolicy::AllExternalContributors)
            );
        }
    }

    async fn export_fixture(server: &mut mockito::ServerGuard, name: &str) -> Vec<mockito::Mock> {
        export_fixture_state(server, name, false).await
    }

    async fn export_fixture_state(
        server: &mut mockito::ServerGuard,
        name: &str,
        archived: bool,
    ) -> Vec<mockito::Mock> {
        export_fixture_visibility(server, name, archived, "public").await
    }

    async fn export_fixture_visibility(
        server: &mut mockito::ServerGuard,
        name: &str,
        archived: bool,
        visibility: &str,
    ) -> Vec<mockito::Mock> {
        let mut mocks = Vec::new();
        let private = visibility != "public";
        if private {
            mocks.push(
                get(
                    server,
                    &format!("/repos/o/{name}/actions/permissions/access"),
                    json!({"access_level":"none"}),
                )
                .await,
            );
        }
        for (path, body) in [
            (
                "/orgs/o/actions/permissions/workflow".to_string(),
                json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
            ),
            ("/orgs/o/teams?per_page=100".to_string(), json!([])),
            (
                "/orgs/o/repos?per_page=100".to_string(),
                json!([{"id":7,"name":name,"private":private,"visibility":visibility,"archived":archived}]),
            ),
            ("/orgs/o/members?per_page=100".to_string(), json!([])),
            (
                format!("/repos/o/{name}"),
                json!({"id":7,"name":name,"full_name":format!("o/{name}"),"private":private,"visibility":visibility,"archived":archived}),
            ),
            (format!("/repos/o/{name}/hooks?per_page=100"), json!([])),
            (
                format!("/repos/o/{name}/rulesets?includes_parents=false&per_page=100"),
                json!([]),
            ),
            (
                format!("/repos/o/{name}/actions/permissions/workflow"),
                json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
            ),
        ] {
            mocks.push(get(server, &path, body).await);
        }
        if private {
            mocks.push(
                get(
                    server,
                    "/orgs/o",
                    json!({"id":1,"login":"o","type":"Organization","plan":{"name":"enterprise"}}),
                )
                .await,
            );
        }
        mocks
    }

    async fn retained_publication_fixture(
        server: &mut mockito::ServerGuard,
        sharing: &str,
    ) -> Vec<mockito::Mock> {
        let transfer = json!({"id":7,"name":"t","full_name":"o/t","private":true,"visibility":"private","archived":false});
        let workflow = json!({"id":8,"name":"w","full_name":"o/w","private":false,"visibility":"public","archived":false});
        let mut routes = vec![
            (
                "/orgs/o/actions/permissions/workflow".to_string(),
                json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
            ),
            ("/orgs/o/teams?per_page=100".to_string(), json!([])),
            ("/orgs/o/members?per_page=100".to_string(), json!([])),
            (
                "/orgs/o/repos?per_page=100".to_string(),
                json!([transfer.clone(), workflow.clone()]),
            ),
            ("/repos/o/t".to_string(), transfer.clone()),
            ("/repos/o/old".to_string(), transfer),
            ("/repos/o/w".to_string(), workflow),
            (
                "/repos/o/t/actions/permissions/access".to_string(),
                json!({"access_level":sharing}),
            ),
        ];
        for name in ["t", "w"] {
            routes.push((format!("/repos/o/{name}/hooks?per_page=100"), json!([])));
            routes.push((
                format!("/repos/o/{name}/rulesets?includes_parents=false&per_page=100"),
                json!([]),
            ));
            routes.push((format!("/repos/o/{name}/actions/permissions/workflow"),json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})));
        }
        let mut mocks = Vec::new();
        for (path, body) in routes {
            mocks.push(
                server
                    .mock("GET", path.as_str())
                    .with_body(body.to_string())
                    .expect_at_least(0)
                    .create_async()
                    .await,
            );
        }
        mocks
    }

    fn retained_publication_text(
        alias: bool,
        on_transfer: bool,
        legacy: bool,
        target: &str,
        access: Option<&str>,
    ) -> String {
        let name = if alias { "old" } else { "t" };
        let mut settings = "new_owner: destination".to_string();
        if !target.is_empty() {
            settings.push_str(&format!(", {target}"));
        }
        if let Some(access) = access {
            settings.push_str(&format!(", access_level: {access}"));
        }
        if on_transfer && legacy {
            settings.push_str(", default_workflow_permissions: write");
        }
        let transfer_policy = if on_transfer && !legacy {
            "  actions: {default_workflow_permissions: write}\n"
        } else {
            ""
        };
        let workflow_policy = if on_transfer {
            String::new()
        } else {
            format!(
                "  {}: {{default_workflow_permissions: write}}\n",
                if legacy { "settings" } else { "actions" }
            )
        };
        format!("org: o\nrepos:\n- name: {name}\n  settings: {{{settings}}}\n{transfer_policy}- name: w\n{workflow_policy}")
    }

    #[tokio::test]
    async fn exported_retained_publication_does_not_acquire_private_only_sharing() {
        for sharing in ["user", "organization", "enterprise"] {
            for target in ["visibility: public", "private: false"] {
                for alias in [false, true] {
                    for on_transfer in [false, true] {
                        for legacy in [false, true] {
                            for explicit_none in [false, true] {
                                let mut server = mockito::Server::new_async().await;
                                let mut forbidden = Vec::new();
                                for method in ["GET", "POST", "PATCH", "PUT", "DELETE"] {
                                    forbidden.push(
                                        server
                                            .mock(method, mockito::Matcher::Any)
                                            .expect(0)
                                            .create_async()
                                            .await,
                                    );
                                }
                                let _fixture =
                                    retained_publication_fixture(&mut server, sharing).await;
                                let text = retained_publication_text(
                                    alias,
                                    on_transfer,
                                    legacy,
                                    target,
                                    explicit_none.then_some("none"),
                                );
                                let saved = file(&text);
                                let path = saved.path().to_str().expect("path");
                                client(&server)
                                    .generate_config_and_write(path, true)
                                    .await
                                    .expect("valid publication preview");
                                assert_eq!(
                                    std::fs::read_to_string(path).expect("preview unchanged"),
                                    text
                                );
                                client(&server)
                                    .generate_config_and_write(path, false)
                                    .await
                                    .expect("valid publication export");
                                let exported = Config::from_file_with_defaults(path, None)
                                    .expect("reload export");
                                check_archived(&exported).expect("valid archive intent");
                                check_access_levels(&exported).expect(
                                    "export must remain accepted by sync/security input validation",
                                );
                                let transfer = exported
                                    .repos
                                    .iter()
                                    .find(|r| r.name == "t")
                                    .expect("canonical transfer");
                                assert_eq!(
                                    written_public(transfer).expect("public target"),
                                    Some(true)
                                );
                                assert_eq!(
                                    transfer.settings.get(ACCESS_LEVEL).and_then(|v| v.as_str()),
                                    explicit_none.then_some("none")
                                );
                                assert_eq!(
                                    transfer.settings.get("new_owner").and_then(|v| v.as_str()),
                                    Some("destination")
                                );
                                for mock in forbidden {
                                    mock.assert_async().await;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn retained_publication_preserves_nonpublic_and_invalid_sharing_controls() {
        for target in ["visibility: private", "visibility: internal", ""] {
            for sharing in ["user", "organization", "enterprise"] {
                for alias in [false, true] {
                    for unread in [false, true] {
                        let mut server = mockito::Server::new_async().await;
                        let mut forbidden = Vec::new();
                        for method in ["GET", "POST", "PATCH", "PUT", "DELETE"] {
                            forbidden.push(
                                server
                                    .mock(method, mockito::Matcher::Any)
                                    .expect(0)
                                    .create_async()
                                    .await,
                            );
                        }
                        let fixture = retained_publication_fixture(&mut server, sharing).await;
                        let _unread = if unread {
                            fixture[7].remove_async().await;
                            Some(
                                server
                                    .mock("GET", "/repos/o/t/actions/permissions/access")
                                    .with_status(403)
                                    .expect_at_least(0)
                                    .create_async()
                                    .await,
                            )
                        } else {
                            None
                        };
                        let text = retained_publication_text(
                            alias,
                            false,
                            alias,
                            target,
                            unread.then_some(sharing),
                        );
                        let saved = file(&text);
                        let path = saved.path().to_str().expect("path");
                        client(&server)
                            .generate_config_and_write(path, false)
                            .await
                            .expect("nonpublic or unread declaration export");
                        let exported = Config::from_file_with_defaults(path, None).expect("reload");
                        check_access_levels(&exported).expect("valid local settings");
                        let repo = exported
                            .repos
                            .iter()
                            .find(|r| r.name == "t")
                            .expect("transfer");
                        assert_ne!(written_public(repo).expect("target"), Some(true));
                        assert_eq!(
                            repo.settings.get(ACCESS_LEVEL).and_then(|v| v.as_str()),
                            Some(sharing)
                        );
                        for mock in forbidden {
                            mock.assert_async().await;
                        }
                    }
                }
            }
        }
        let mut server = mockito::Server::new_async().await;
        let mut forbidden = Vec::new();
        for method in ["GET", "POST", "PATCH", "PUT", "DELETE"] {
            forbidden.push(
                server
                    .mock(method, mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await,
            );
        }
        let _fixture = retained_publication_fixture(&mut server, "organization").await;
        let text = retained_publication_text(false, false, false, "", None).replacen(
            "  settings:",
            "  visibility: public\n  settings:",
            1,
        );
        let saved = file(&text);
        let path = saved.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("creation-only visibility still imports current private state");
        let exported = Config::from_file_with_defaults(path, None).expect("reload");
        let repo = exported.repos.iter().find(|r| r.name == "t").expect("repo");
        assert_eq!(repo.visibility.as_deref(), Some("private"));
        assert_eq!(
            repo.settings.get(ACCESS_LEVEL).and_then(|v| v.as_str()),
            Some("organization")
        );
        for mock in forbidden {
            mock.assert_async().await;
        }
        for target in ["visibility: public", "private: false"] {
            for sharing in ["user", "organization", "enterprise"] {
                let mut server = mockito::Server::new_async().await;
                let mut forbidden = Vec::new();
                for method in ["GET", "POST", "PATCH", "PUT", "DELETE"] {
                    forbidden.push(
                        server
                            .mock(method, mockito::Matcher::Any)
                            .expect(0)
                            .create_async()
                            .await,
                    );
                }
                let text = retained_publication_text(false, false, false, target, Some(sharing));
                let saved = file(&text);
                let path = saved.path().to_str().expect("path");
                let mut api = client(&server);
                for operation in ["preview", "export", "security", "dry-run", "apply"] {
                    let result = match operation {
                        "preview" => api.generate_config_and_write(path, true).await,
                        "export" => api.generate_config_and_write(path, false).await,
                        "security" => api.diff_security(path).await.map(|_| ()),
                        _ => api.sync(path, operation == "dry-run").await,
                    };
                    assert!(result
                        .expect_err("explicit incompatible sharing is never normalized away")
                        .to_string()
                        .contains(ACCESS_LEVEL));
                    assert_eq!(std::fs::read_to_string(path).expect("unchanged"), text);
                }
                for mock in forbidden {
                    mock.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn retained_publication_original_and_exported_commands_enforce_fresh_admission() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        };
        for (alias, target, explicit_none) in [
            (false, "visibility: public", false),
            (true, "private: false", false),
            (false, "private: false", true),
            (true, "visibility: public", true),
        ] {
            let mut exporting = mockito::Server::new_async().await;
            let mut export_forbidden = Vec::new();
            for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                export_forbidden.push(
                    exporting
                        .mock(method, mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await,
                );
            }
            let _fixture = retained_publication_fixture(&mut exporting, "organization").await;
            let text = retained_publication_text(
                alias,
                false,
                alias,
                target,
                explicit_none.then_some("none"),
            );
            let original = file(&text);
            let saved = file(&text);
            let exported_path = saved.path().to_str().expect("path");
            client(&exporting)
                .generate_config_and_write(exported_path, false)
                .await
                .expect("usable publication export");
            for path in [original.path().to_str().expect("original"), exported_path] {
                for safe in [false, true] {
                    let mut fresh = mockito::Server::new_async().await;
                    let mut forbidden = Vec::new();
                    for method in ["GET", "POST", "PATCH", "PUT", "DELETE"] {
                        forbidden.push(
                            fresh
                                .mock(method, mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await,
                        );
                    }
                    let parsed = Config::from_file_with_defaults(path, None).expect("config");
                    let name = parsed
                        .repos
                        .iter()
                        .find(|r| r.settings.contains_key("new_owner"))
                        .expect("transfer")
                        .name
                        .clone();
                    let published = Arc::new(AtomicBool::new(false));
                    let events = Arc::new(Mutex::new(Vec::new()));
                    let mut mocks = Vec::new();
                    for endpoint in ["/repos/o/t", "/repos/o/old"] {
                        let state = Arc::clone(&published);
                        mocks.push(fresh.mock("GET",endpoint).with_body_from_request(move |_|json!({"id":7,"name":"t","full_name":"o/t","private":!state.load(Ordering::SeqCst),"visibility":if state.load(Ordering::SeqCst){"public"}else{"private"},"archived":false}).to_string().into_bytes()).expect_at_least(0).create_async().await);
                    }
                    let state = Arc::clone(&published);
                    mocks.push(fresh.mock("GET","/orgs/o/repos?type=all&per_page=100").with_body_from_request(move |_|json!([{"id":7,"name":"t","full_name":"o/t","private":!state.load(Ordering::SeqCst),"visibility":if state.load(Ordering::SeqCst){"public"}else{"private"},"archived":false},{"id":8,"name":"w","full_name":"o/w","private":false,"visibility":"public","archived":false}]).to_string().into_bytes()).expect_at_least(0).create_async().await);
                    for (endpoint, body) in [
                        (
                            "/repos/o/w",
                            json!({"id":8,"name":"w","full_name":"o/w","private":false,"visibility":"public","archived":false}),
                        ),
                        (
                            "/orgs/o/actions/permissions/workflow",
                            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
                        ),
                        (
                            "/repos/o/w/actions/permissions/workflow",
                            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
                        ),
                        (
                            "/orgs/o/actions/permissions/self-hosted-runners",
                            json!({"enabled_repositories":if safe{"none"}else{"all"}}),
                        ),
                    ] {
                        mocks.push(
                            fresh
                                .mock("GET", endpoint)
                                .with_body(body.to_string())
                                .expect_at_least(0)
                                .create_async()
                                .await,
                        );
                    }
                    let state = Arc::clone(&published);
                    let recorded = Arc::clone(&events);
                    mocks.push(
                        fresh
                            .mock("PATCH", format!("/repos/o/{name}").as_str())
                            .match_body(mockito::Matcher::Json(if target == "private: false" {
                                json!({"private":false})
                            } else {
                                json!({"visibility":"public"})
                            }))
                            .with_body_from_request(move |_| {
                                state.store(true, Ordering::SeqCst);
                                recorded.lock().expect("events").push("publication");
                                b"{}".to_vec()
                            })
                            .expect(usize::from(safe))
                            .create_async()
                            .await,
                    );
                    let recorded = Arc::clone(&events);
                    mocks.push(
                        fresh
                            .mock("POST", format!("/repos/o/{name}/transfer").as_str())
                            .match_body(mockito::Matcher::Json(json!({"new_owner":"destination"})))
                            .with_status(202)
                            .with_body_from_request(move |_| {
                                recorded.lock().expect("events").push("transfer");
                                b"{}".to_vec()
                            })
                            .expect(usize::from(safe))
                            .create_async()
                            .await,
                    );
                    let mut api = client(&fresh);
                    for operation in ["plan", "security", "dry-run", "apply"] {
                        let result = match operation {
                            "plan" => api.plan_actions_policy(&parsed).await.map(|_| ()),
                            "security" => api.diff_security(path).await.map(|_| ()),
                            _ => api.sync(path, operation == "dry-run").await,
                        };
                        if safe {
                            result.expect("original and roundtrip command acceptance");
                        } else {
                            assert!(result
                                .expect_err("unsafe live runner admission refuses publication")
                                .to_string()
                                .to_ascii_lowercase()
                                .contains("runner"));
                        }
                        if operation != "apply" {
                            assert!(events.lock().expect("events").is_empty());
                        }
                    }
                    assert_eq!(
                        *events.lock().expect("events"),
                        if safe {
                            vec!["publication", "transfer"]
                        } else {
                            vec![]
                        }
                    );
                    assert_eq!(published.load(Ordering::SeqCst), safe);
                    for mock in mocks.into_iter().chain(forbidden) {
                        mock.assert_async().await;
                    }
                }
            }
            for mock in export_forbidden {
                mock.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn retained_transfer_export_keeps_prerequisites_and_fresh_sync_order() {
        use std::sync::{Arc, Mutex};
        let cases = [
            (false, false, "private", None),
            (true, false, "boolean", None),
            (false, true, "internal", None),
            (true, true, "private", None),
            (false, false, "access", None),
            (false, false, "private", Some(0)),
            (false, false, "private", Some(1)),
            (false, false, "private", Some(2)),
            (false, false, "private", Some(3)),
            (false, false, "private", Some(4)),
        ];
        for (alias, legacy, mode, failed_stage) in cases {
            let mut server = mockito::Server::new_async().await;
            let transfer = json!({"id":7,"name":"t","full_name":"o/t","private":mode=="access","visibility":if mode=="access"{"private"}else{"public"},"archived":true,"allow_squash_merge":false});
            let workflow = json!({"id":8,"name":"w","full_name":"o/w","private":false,"visibility":"public","archived":false});
            let mut fixture = vec![
                get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await,
                get(&mut server, "/orgs/o/teams?per_page=100", json!([])).await,
                get(&mut server, "/orgs/o/members?per_page=100", json!([])).await,
                get(&mut server, "/orgs/o/repos?per_page=100", json!([transfer.clone(),workflow.clone()])).await,
                get(&mut server, "/repos/o/t", transfer.clone()).await,
                get(&mut server, "/repos/o/w", workflow.clone()).await,
                get(&mut server, "/repos/o/w/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await,
            ];
            for name in ["t", "w"] {
                fixture.push(
                    get(
                        &mut server,
                        &format!("/repos/o/{name}/hooks?per_page=100"),
                        json!([]),
                    )
                    .await,
                );
                fixture.push(
                    get(
                        &mut server,
                        &format!("/repos/o/{name}/rulesets?includes_parents=false&per_page=100"),
                        json!([]),
                    )
                    .await,
                );
            }
            if mode == "access" {
                fixture.push(
                    get(
                        &mut server,
                        "/repos/o/t/actions/permissions/access",
                        json!({"access_level":"organization"}),
                    )
                    .await,
                );
            }
            if alias {
                fixture.push(get(&mut server, "/repos/o/old", transfer.clone()).await);
            }
            let name = if alias { "old" } else { "t" };
            let policy = if legacy { "settings" } else { "actions" };
            let visibility_field = match mode {
                "boolean" => "private: true",
                "internal" => "visibility: internal",
                _ => "visibility: private",
            };
            let text=format!("org: o\nrepos:\n- name: {name}\n  settings: {{new_owner: destination, team_ids: [11], archived: false, {visibility_field}, enabled: false, allowed_actions: selected, github_owned_allowed: false, verified_allowed: false, patterns_allowed: ['safe/*'], access_level: none, allow_squash_merge: true}}\n- name: w\n  {policy}: {{default_workflow_permissions: write}}\n");
            let saved = file(&text);
            let path = saved.path().to_str().expect("path");
            client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect("distinct positive workflow no-op export");
            let exported = Config::from_file_with_defaults(path, None).expect("reload export");
            let retained = exported
                .repos
                .iter()
                .find(|r| r.name == "t")
                .expect("transfer");
            if mode == "boolean" {
                assert_eq!(
                    retained.settings.get("private").and_then(|v| v.as_bool()),
                    Some(true)
                );
            } else {
                assert_eq!(
                    retained.settings.get("visibility").and_then(|v| v.as_str()),
                    Some(if mode == "internal" {
                        "internal"
                    } else {
                        "private"
                    })
                );
            }
            assert_eq!(
                retained.settings.get("archived").and_then(|v| v.as_bool()),
                Some(false)
            );
            assert_eq!(
                retained.settings.get("enabled").and_then(|v| v.as_bool()),
                Some(false)
            );
            assert_eq!(
                retained.settings.get("patterns_allowed"),
                Some(&serde_yaml::to_value(vec!["safe/*"]).expect("patterns"))
            );
            assert_eq!(
                retained
                    .settings
                    .get("access_level")
                    .and_then(|v| v.as_str()),
                Some("none")
            );
            assert_eq!(
                retained
                    .settings
                    .get("allow_squash_merge")
                    .and_then(|v| v.as_bool()),
                Some(false),
                "unrelated live import behavior"
            );
            assert!(retained.actions.is_none());
            assert!(exported.actions.is_none());
            let mut fresh = mockito::Server::new_async().await;
            let mut mocks=vec![
                get(&mut fresh,"/orgs/o/repos?type=all&per_page=100",json!([transfer.clone(),workflow.clone()])).await,
                fresh.mock("GET","/repos/o/t").with_body(transfer.to_string()).expect(if mode=="internal"{2}else{1}).create_async().await,
                fresh.mock("GET","/repos/o/w").with_body(workflow.to_string()).expect(usize::from(failed_stage.is_none())).create_async().await,
                get(&mut fresh,"/orgs/o/actions/permissions/workflow",json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await,
                get(&mut fresh,"/repos/o/w/actions/permissions/workflow",json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await,
                get(&mut fresh,"/repos/o/t/actions/permissions",json!({"enabled":true,"allowed_actions":"all"})).await,
            ];
            if mode == "access" {
                mocks.push(
                    get(
                        &mut fresh,
                        "/repos/o/t/actions/permissions/access",
                        json!({"access_level":"organization"}),
                    )
                    .await,
                );
            }
            mocks.push(
                get(
                    &mut fresh,
                    "/orgs/o",
                    json!({"id":1,"login":"o","type":"Organization","plan":{"name":"enterprise"}}),
                )
                .await,
            );
            let mut stages = vec![
                (
                    "PATCH",
                    "/repos/o/t",
                    json!({"archived":false}),
                    "unarchive",
                ),
                (
                    "PATCH",
                    "/repos/o/t",
                    if mode == "boolean" {
                        json!({"private":true})
                    } else {
                        json!({"visibility":if mode=="internal"{"internal"}else{"private"}})
                    },
                    "visibility",
                ),
                (
                    "PUT",
                    "/repos/o/t/actions/permissions",
                    json!({"enabled":false,"allowed_actions":"selected"}),
                    "permissions",
                ),
                (
                    "PUT",
                    "/repos/o/t/actions/permissions/access",
                    json!({"access_level":"none"}),
                    "access",
                ),
                (
                    "PUT",
                    "/repos/o/t/actions/permissions/selected-actions",
                    json!({"github_owned_allowed":false,"verified_allowed":false,"patterns_allowed":["safe/*"]}),
                    "selected",
                ),
                (
                    "POST",
                    "/repos/o/t/transfer",
                    json!({"new_owner":"destination","team_ids":[11]}),
                    "transfer",
                ),
            ];
            if mode == "access" {
                stages.remove(1);
            }
            let events = Arc::new(Mutex::new(Vec::new()));
            for (index, (method, endpoint, body, label)) in stages.iter().enumerate() {
                let recorded = Arc::clone(&events);
                let label = *label;
                mocks.push(
                    fresh
                        .mock(method, *endpoint)
                        .match_body(mockito::Matcher::Json(body.clone()))
                        .with_status(if failed_stage == Some(index) {
                            403
                        } else {
                            200
                        })
                        .with_body_from_request(move |_| {
                            recorded.lock().expect("events").push(label);
                            b"{}".to_vec()
                        })
                        .expect(usize::from(
                            failed_stage.is_none_or(|failure| index <= failure),
                        ))
                        .create_async()
                        .await,
                );
            }
            for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                mocks.push(
                    fresh
                        .mock(method, mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await,
                );
            }
            let result = client(&fresh).sync(path, false).await;
            if failed_stage.is_some() {
                assert!(result
                    .expect_err("prerequisite failure stops transfer")
                    .to_string()
                    .contains("403"));
            } else {
                result.expect("prerequisites then transfer");
            }
            let expected = stages
                .iter()
                .take(failed_stage.map_or(stages.len(), |stage| stage + 1))
                .map(|s| s.3)
                .collect::<Vec<_>>();
            assert_eq!(*events.lock().expect("events"), expected);
            for mock in mocks {
                mock.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn exported_noop_keeps_transfer_guard_after_future_workflow_drift() {
        for legacy in [false, true] {
            for alias in [false, true] {
                for missing_transfer in [false, true] {
                    for wanted in [
                        "default_workflow_permissions: write",
                        "can_approve_pull_request_reviews: true",
                    ] {
                        let mut server = mockito::Server::new_async().await;
                        let fixture = export_fixture(&mut server, "r").await;
                        fixture[7].remove_async().await;
                        let _workflow = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                        let _alias = if alias {
                            Some(get(&mut server, "/repos/o/old", json!({"id":7,"name":"r","full_name":"o/r","private":false,"visibility":"public","archived":false})).await)
                        } else {
                            None
                        };
                        let _missing = if missing_transfer {
                            Some(
                                server
                                    .mock("GET", "/repos/o/pending-transfer")
                                    .with_status(404)
                                    .create_async()
                                    .await,
                            )
                        } else {
                            None
                        };
                        let name = if alias { "old" } else { "r" };
                        let transfer_fields = "new_owner: destination, team_ids: [11, 22]";
                        let settings = if missing_transfer {
                            String::new()
                        } else {
                            transfer_fields.to_string()
                        };
                        let policy_row = if legacy {
                            format!(
                                "- name: {name}\n  settings: {{{settings}{}{wanted}}}\n",
                                if settings.is_empty() { "" } else { ", " }
                            )
                        } else {
                            format!("- name: {name}\n  settings: {{{settings}}}\n  actions: {{{wanted}}}\n")
                        };
                        let extra = if missing_transfer {
                            format!("- name: pending-transfer\n  settings: {{{transfer_fields}}}\n")
                        } else {
                            String::new()
                        };
                        let text = format!("org: o\nrepos:\n{policy_row}{extra}");
                        let saved = file(&text);
                        let path = saved.path().to_str().expect("path");
                        client(&server)
                            .generate_config_and_write(path, false)
                            .await
                            .expect("verified workflow no-op remains exportable");
                        let exported =
                            Config::from_file_with_defaults(path, None).expect("reload export");
                        let transfer_name = if missing_transfer {
                            "pending-transfer"
                        } else {
                            "r"
                        };
                        let transfer = exported
                            .repos
                            .iter()
                            .find(|r| r.name == transfer_name)
                            .expect("transfer row retained");
                        assert_eq!(
                            transfer.settings.get("new_owner").and_then(|v| v.as_str()),
                            Some("destination")
                        );
                        assert_eq!(
                            transfer.settings.get("team_ids"),
                            Some(&serde_yaml::to_value(vec![11, 22]).expect("team IDs"))
                        );
                        for operation in ["plan", "security", "dry-run", "apply"] {
                            let mut future = mockito::Server::new_async().await;
                            let mut mocks = vec![
                                future.mock("GET", "/orgs/o/repos?type=all&per_page=100").with_body(json!([{"id":7,"name":"r","full_name":"o/r","private":false,"visibility":"public","archived":false}]).to_string()).expect(1).create_async().await,
                                future.mock("GET", "/orgs/o/actions/permissions/workflow").with_body(json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}).to_string()).expect(1).create_async().await,
                                future.mock("GET", "/repos/o/r/actions/permissions/workflow").with_body(json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}).to_string()).expect(1).create_async().await,
                            ];
                            if missing_transfer {
                                mocks.push(
                                    future
                                        .mock("GET", "/repos/o/pending-transfer")
                                        .with_status(404)
                                        .expect(1)
                                        .create_async()
                                        .await,
                                );
                            }
                            for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                                mocks.push(
                                    future
                                        .mock(method, mockito::Matcher::Any)
                                        .expect(0)
                                        .create_async()
                                        .await,
                                );
                            }
                            let mut api = client(&future);
                            let result = match operation {
                                "plan" => api.plan_actions_policy(&exported).await.map(|_| ()),
                                "security" => api.diff_security(path).await.map(|_| ()),
                                _ => api.sync(path, operation == "dry-run").await,
                            };
                            let error = result
                                .expect_err(
                                    "future drift must retain original pre-write transfer refusal",
                                )
                                .to_string();
                            assert!(
                                error.contains("transfer"),
                                "{operation}/{legacy}/{alias}/{missing_transfer}: {error}"
                            );
                            for mock in mocks {
                                mock.assert_async().await;
                            }
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn transfer_only_export_does_not_resolve_unmanaged_aliases() {
        for workflow in ["", "  actions: {}\n"] {
            let mut server = mockito::Server::new_async().await;
            let _fixture = export_fixture(&mut server, "r").await;
            let alias = server
                .mock("GET", "/repos/o/old")
                .with_body(
                    json!({"id":99,"name":"elsewhere","full_name":"destination/elsewhere"})
                        .to_string(),
                )
                .expect(0)
                .create_async()
                .await;
            let saved = file(&format!(
                "org: o\nrepos:\n- name: old\n  settings: {{new_owner: destination}}\n{workflow}"
            ));
            client(&server)
                .generate_config_and_write(saved.path().to_str().expect("path"), false)
                .await
                .expect("ordinary transfer-only export retains existing read scope");
            alias.assert_async().await;
        }
    }

    #[tokio::test]
    async fn export_refuses_unresolved_workflow_identity_with_transfers() {
        for status in [403, 404] {
            let mut server = mockito::Server::new_async().await;
            let _fixture = export_fixture(&mut server, "r").await;
            let identity = server
                .mock("GET", "/repos/o/old")
                .with_status(status)
                .with_body("{}")
                .expect(1)
                .create_async()
                .await;
            let text = "org: o\nrepos:\n- name: r\n  settings: {new_owner: destination}\n- name: old\n  actions: {default_workflow_permissions: write}\n";
            let saved = file(text);
            let path = saved.path().to_str().expect("path");
            client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect_err("unverified workflow identity cannot prove independence");
            assert_eq!(
                std::fs::read_to_string(path).expect("original retained"),
                text
            );
            identity.assert_async().await;
        }
    }

    #[tokio::test]
    async fn export_cannot_launder_transfer_workflow_conflicts() {
        for legacy in [false, true] {
            for alias in [false, true] {
                for dry_run in [false, true] {
                    for (held, wanted, refused) in [
                        (json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}), "default_workflow_permissions: write", true),
                        (json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}), "can_approve_pull_request_reviews: true", true),
                        (json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}), "default_workflow_permissions: write, can_approve_pull_request_reviews: true", false),
                        (json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}), "default_workflow_permissions: read, can_approve_pull_request_reviews: false", false),
                    ] {
                        let mut server = mockito::Server::new_async().await;
                        let fixture = export_fixture(&mut server, "r").await;
                        fixture[7].remove_async().await;
                        let workflow = get(&mut server, "/repos/o/r/actions/permissions/workflow", held).await;
                        let alias_read = if alias { Some(get(&mut server, "/repos/o/old", json!({"id":7,"name":"r","full_name":"o/r","private":false,"visibility":"public","archived":false})).await) } else { None };
                        let name = if alias { "old" } else { "r" };
                        let text = if legacy {
                            format!("org: o\nrepos:\n- name: {name}\n  settings: {{new_owner: destination, {wanted}}}\n")
                        } else {
                            format!("org: o\nrepos:\n- name: {name}\n  settings: {{new_owner: destination}}\n  actions: {{{wanted}}}\n")
                        };
                        let saved = file(&text);
                        let path = saved.path().to_str().expect("path");
                        let mut forbidden = Vec::new();
                        for method in ["POST", "PUT", "PATCH", "DELETE"] {
                            forbidden.push(server.mock(method, mockito::Matcher::Any).expect(0).create_async().await);
                        }
                        let result = client(&server).generate_config_and_write(path, dry_run).await;
                        if refused {
                            assert!(result.expect_err("transfer conflict must survive export").to_string().contains("transfer"));
                            assert_eq!(std::fs::read_to_string(path).expect("unchanged"), text);
                        } else {
                            result.expect("verified no-op or reduction remains exportable");
                            if !dry_run {
                                let exported = Config::from_file_with_defaults(path, None).expect("reload export");
                                assert_eq!(exported.repos[0].name, "r");
                                assert_eq!(exported.repos[0].actions, Config::from_yaml_str(&text, "before").expect("original").repos[0].actions);
                            }
                        }
                        for mock in forbidden { mock.assert_async().await; }
                        drop((fixture, workflow, alias_read));
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn export_does_not_use_retained_policy_as_live_workflow_evidence() {
        for status in [403, 404, 200] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture(&mut server, "r").await;
            fixture[7].remove_async().await;
            let _workflow = server
                .mock("GET", "/repos/o/r/actions/permissions/workflow")
                .with_status(status)
                .with_body("{}")
                .create_async()
                .await;
            let text = "org: o\nrepos:\n- name: r\n  settings: {new_owner: destination}\n  actions: {default_workflow_permissions: write}\n";
            let saved = file(text);
            let path = saved.path().to_str().expect("path");
            let error = client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect_err("unread evidence")
                .to_string();
            assert!(error.contains("cannot verify workflow defaults"), "{error}");
            assert_eq!(
                std::fs::read_to_string(path).expect("original retained"),
                text
            );
        }
    }

    #[tokio::test]
    async fn export_checks_transfer_aliases_and_preserves_independent_scope() {
        for missing in [false, true] {
            for reverse in [false, true] {
                let mut server = mockito::Server::new_async().await;
                let _fixture = export_fixture(&mut server, "r").await;
                let _workflow = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                let _transfer = server
                    .mock("GET", "/repos/o/transfer")
                    .with_status(if missing { 404 } else { 200 })
                    .with_body(
                        json!({"id":7,"name":"r","full_name":"o/r","private":false}).to_string(),
                    )
                    .create_async()
                    .await;
                let transfer = "- name: transfer\n  settings: {new_owner: destination}\n";
                let workflow = "- name: r\n  actions: {default_workflow_permissions: write}\n";
                let text = format!(
                    "org: o\nrepos:\n{}{}",
                    if reverse { workflow } else { transfer },
                    if reverse { transfer } else { workflow }
                );
                let saved = file(&text);
                let path = saved.path().to_str().expect("path");
                assert!(
                    client(&server)
                        .generate_config_and_write(path, false)
                        .await
                        .is_err(),
                    "aliases or unresolved transfers cannot lose constraints"
                );
                assert_eq!(std::fs::read_to_string(path).expect("unchanged"), text);
            }
        }
        // A proven distinct transfer imposes no ordering constraint on this workflow.
        for workflow_unread in [false, true] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture(&mut server, "r").await;
            fixture[2].remove_async().await;
            let _unread = if workflow_unread {
                fixture[7].remove_async().await;
                Some(
                    server
                        .mock("GET", "/repos/o/r/actions/permissions/workflow")
                        .with_status(403)
                        .with_body("{}")
                        .expect(1)
                        .create_async()
                        .await,
                )
            } else {
                None
            };
            let inventory = get(&mut server, "/orgs/o/repos?per_page=100", json!([
            {"id":7,"name":"r","full_name":"o/r","private":false,"visibility":"public","archived":false},
            {"id":8,"name":"transfer","full_name":"o/transfer","private":false,"visibility":"public","archived":false}
        ])).await;
            let _transfer = get(&mut server, "/repos/o/transfer", json!({"id":8,"name":"transfer","full_name":"o/transfer","private":false,"visibility":"public","archived":false})).await;
            let _hooks = get(
                &mut server,
                "/repos/o/transfer/hooks?per_page=100",
                json!([]),
            )
            .await;
            let _rulesets = get(
                &mut server,
                "/repos/o/transfer/rulesets?includes_parents=false&per_page=100",
                json!([]),
            )
            .await;
            let saved = file("org: o\nrepos:\n- name: transfer\n  settings: {new_owner: destination}\n- name: r\n  actions: {default_workflow_permissions: write}\n");
            let path = saved.path().to_str().expect("path");
            client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect("independent verified transfer");
            assert_eq!(
                Config::from_file_with_defaults(path, None)
                    .expect("reload")
                    .repos
                    .iter()
                    .find(|r| r.name == "r")
                    .expect("repo")
                    .actions
                    .as_ref()
                    .expect("policy")
                    .default_workflow_permissions,
                Some(crate::config::WorkflowPermissions::Write)
            );
            inventory.assert_async().await;
        }
    }

    #[tokio::test]
    async fn public_creation_existence_requires_complete_identity_without_extra_scope() {
        let valid = json!({"id":7,"name":"canonical","full_name":"O/CANONICAL"});
        let mut cases = vec![json!({})];
        for key in ["id", "name", "full_name"] {
            let mut absent = valid.clone();
            absent.as_object_mut().expect("map").remove(key);
            cases.push(absent);
            for value in [json!(null), json!(false), json!([]), json!({})] {
                let mut malformed = valid.clone();
                malformed[key] = value;
                cases.push(malformed);
            }
        }
        for (key, value) in [
            ("id", json!(0)),
            ("id", json!(-1)),
            ("id", json!("7")),
            ("name", json!("")),
            ("name", json!(".")),
            ("name", json!("owner/repo")),
            ("full_name", json!("foreign/canonical")),
            ("full_name", json!("o/other")),
        ] {
            let mut malformed = valid.clone();
            malformed[key] = value;
            cases.push(malformed);
        }
        for state in cases {
            for operation in ["plan", "security", "sync-preview", "sync-apply"] {
                let mut server = mockito::Server::new_async().await;
                let metadata = server
                    .mock("GET", "/repos/o/old")
                    .with_body(state.to_string())
                    .expect(1)
                    .create_async()
                    .await;
                let mut forbidden = Vec::new();
                for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                    forbidden.push(
                        server
                            .mock(method, mockito::Matcher::Any)
                            .expect(0)
                            .create_async()
                            .await,
                    );
                }
                let text = "org: o\nrepos:\n- name: old\n  visibility: public\n";
                let saved = file(text);
                let path = saved.path().to_str().expect("path");
                let parsed = Config::from_yaml_str(text, "creation").expect("config");
                let mut api = client(&server);
                let result = match operation {
                    "plan" => api.plan_actions_policy(&parsed).await.map(|_| ()),
                    "security" => api.diff_security(path).await.map(|_| ()),
                    "sync-preview" => api.sync(path, true).await,
                    _ => api.sync(path, false).await,
                };
                assert!(
                    result.is_err(),
                    "{state}/{operation}: incomplete metadata accepted"
                );
                metadata.assert_async().await;
                for mock in forbidden {
                    mock.assert_async().await;
                }
            }
        }
        // Complete redirected identity proves existence, without privacy/archive or runner-admin reads.
        let mut server = mockito::Server::new_async().await;
        let metadata = server
            .mock("GET", "/repos/o/old")
            .with_body(valid.to_string())
            .expect(2)
            .create_async()
            .await;
        let extra = server
            .mock("GET", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let saved = file("org: o\nrepos:\n- name: old\n  visibility: public\n");
        let parsed = Config::from_file_with_defaults(saved.path().to_str().expect("path"), None)
            .expect("config");
        assert!(client(&server)
            .plan_actions_policy(&parsed)
            .await
            .expect("complete alias")
            .0
            .is_empty());
        assert!(!client(&server)
            .diff_security(saved.path().to_str().expect("path"))
            .await
            .expect("existing alias"));
        metadata.assert_async().await;
        extra.assert_async().await;
    }

    #[tokio::test]
    async fn export_refuses_release_rename_before_replacing_file() {
        let mut server = mockito::Server::new_async().await;
        let _fixture = export_fixture_visibility(&mut server, "new", false, "private").await;
        get(&mut server, "/repos/o/app",
            json!({"id":7,"name":"new","full_name":"o/new","private":true,"visibility":"private","archived":false})).await;
        let original = crate::github::release::tests::CONFIG.replace("42", "7")
            .replace("  visibility:", "  actions: {default_workflow_permissions: read}\n  visibility:");
        let saved = file(&original);
        let path = saved.path().to_str().unwrap();
        let err = client(&server).generate_config_and_write(path, false).await.unwrap_err();
        assert!(err.to_string().contains("Release repository renamed"), "{err}");
        assert_eq!(std::fs::read_to_string(path).unwrap(), original);
    }

    #[tokio::test]
    async fn actual_export_transfers_completed_rename_policy_without_an_invalid_old_entry() {
        let mut server = mockito::Server::new_async().await;
        let _fixture = export_fixture(&mut server, "new").await;
        let old = get(
            &mut server,
            "/repos/o/old",
            json!({"id":7,"name":"new","full_name":"o/new","private":false}),
        )
        .await;
        let saved = file("org: o\nrepos:\n- name: old\n  settings: {name: new}\n  actions: {default_workflow_permissions: write}\n");
        let path = saved.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("actual export");
        let exported = Config::from_file_with_defaults(path, None).expect("reload written file");
        assert_eq!(exported.repos.len(), 1);
        assert_eq!(exported.repos[0].name, "new");
        assert!(!exported.repos[0].settings.contains_key("name"));
        assert_eq!(
            exported.repos[0]
                .actions
                .as_ref()
                .expect("preserved policy")
                .default_workflow_permissions,
            Some(crate::config::WorkflowPermissions::Write)
        );
        assert!(
            exported.actions.is_none(),
            "omitted org policy must stay omitted"
        );
        old.assert_async().await;
    }

    #[tokio::test]
    async fn export_does_not_infer_a_completed_rename_from_its_configured_target_or_clobber_intent()
    {
        let mut server = mockito::Server::new_async().await;
        let _fixture = export_fixture(&mut server, "new").await;
        let missing = server
            .mock("GET", "/repos/o/old")
            .with_status(404)
            .create_async()
            .await;
        let text = "org: o\nrepos:\n- name: old\n  settings: {name: new}\n  actions: {default_workflow_permissions: read}\n";
        let saved = file(text);
        let path = saved.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect_err("cannot prove identity transfer");
        assert_eq!(std::fs::read_to_string(path).expect("original file"), text);
        missing.assert_async().await;
    }

    #[tokio::test]
    async fn actual_export_preserves_omitted_org_policy_but_records_defaults_for_new_files() {
        let mut server = mockito::Server::new_async().await;
        let _fixture = export_fixture(&mut server, "r").await;
        let saved =
            file("org: o\nrepos:\n- name: r\n  actions: {default_workflow_permissions: write}\n");
        let path = saved.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("retained repo intent is compatible with omitted org");
        let exported = Config::from_file_with_defaults(path, None).expect("reload");
        assert!(exported.actions.is_none());
        assert_eq!(
            exported.repos[0]
                .actions
                .as_ref()
                .expect("repo")
                .default_workflow_permissions,
            Some(crate::config::WorkflowPermissions::Write)
        );
        let directory = tempfile::tempdir().expect("directory");
        let new_path = directory.path().join("new.yaml");
        client(&server)
            .generate_config_and_write(new_path.to_str().expect("path"), false)
            .await
            .expect("new export");
        assert!(
            Config::from_file_with_defaults(new_path.to_str().expect("path"), None)
                .expect("new file")
                .actions
                .is_some()
        );
    }

    #[tokio::test]
    async fn export_aliases_preserve_admission_identity_and_refuse_ambiguous_or_foreign_identities()
    {
        let mut server = mockito::Server::new_async().await;
        let _old = get(
            &mut server,
            "/repos/o/old",
            json!({"id":7,"name":"new","full_name":"o/new"}),
        )
        .await;
        let _new = get(
            &mut server,
            "/repos/o/new",
            json!({"id":7,"name":"new","full_name":"o/new"}),
        )
        .await;
        let live = Config::from_yaml_str("org: o\nrepos:\n- name: new\n", "live").expect("live");
        let declared = Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true, self_hosted_runners: {enabled_repositories: selected, selected_repositories: [old, new]}}\nrepos:\n- name: old\n  settings: {name: new}\n  actions: {default_workflow_permissions: read}\n", "file").expect("declared");
        let mut unread = Vec::new();
        let canonical = client(&server)
            .canonicalize_export_policy(
                &live,
                Some(&declared),
                &mut unread,
                &std::collections::BTreeMap::from([(
                    "new".into(),
                    ImportedRepositoryObservation {
                        id: Some(7),
                        archived: None,
                        private: None,
                        visibility: None,
                    },
                )]),
            )
            .await
            .expect("resolve")
            .expect("file");
        Config::from_yaml_str(
            &serde_yaml::to_string(&canonical).expect("serialize deduplicated intent"),
            "export",
        )
        .expect("resolved aliases remain loadable");
        assert_eq!(
            canonical
                .actions
                .expect("actions")
                .self_hosted_runners
                .expect("admission")
                .selected_repositories,
            ["new"]
        );
        assert!(unread.is_empty());
        let mut conflicting = declared.clone();
        conflicting.repos[0].settings.remove("name");
        let mut second = conflicting.repos[0].clone();
        second.name = "new".into();
        conflicting.repos.push(second);
        assert!(client(&server)
            .canonicalize_export_policy(
                &live,
                Some(&conflicting),
                &mut unread,
                &std::collections::BTreeMap::from([(
                    "new".into(),
                    ImportedRepositoryObservation {
                        id: Some(7),
                        archived: None,
                        private: None,
                        visibility: None,
                    }
                )])
            )
            .await
            .expect_err("ambiguous intent")
            .to_string()
            .contains("same canonical identity"));
        let _foreign = get(
            &mut server,
            "/repos/o/foreign",
            json!({"id":8,"name":"new","full_name":"other/new"}),
        )
        .await;
        let foreign = Config::from_yaml_str(
            "org: o\nrepos:\n- name: foreign\n  actions: {default_workflow_permissions: read}\n",
            "file",
        )
        .expect("foreign");
        assert!(client(&server)
            .canonicalize_export_policy(
                &live,
                Some(&foreign),
                &mut unread,
                &std::collections::BTreeMap::from([(
                    "new".into(),
                    ImportedRepositoryObservation {
                        id: Some(7),
                        archived: None,
                        private: None,
                        visibility: None,
                    }
                )])
            )
            .await
            .expect_err("foreign organization")
            .to_string()
            .contains("outside the configured organization"));
    }

    #[tokio::test]
    async fn admission_requires_live_and_declared_private_visibility_including_internal_cases() {
        for (live_visibility, desired_visibility) in
            [("internal", None), ("private", Some("internal"))]
        {
            let mut server = mockito::Server::new_async().await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":7,"name":"r","private":true,"visibility":live_visibility}]),
            )
            .await;
            let config = Config::from_yaml_str(&format!("org: o\nactions: {{default_workflow_permissions: write, can_approve_pull_request_reviews: true, self_hosted_runners: {{enabled_repositories: selected, selected_repositories: [r]}}}}\nrepos:\n- name: r\n{}", desired_visibility.map(|v| format!("  settings: {{visibility: {v}}}\n")).unwrap_or_default()), "config").expect("config");
            assert!(
                client(&server).plan_actions_policy(&config).await.is_err(),
                "internal is not private"
            );
        }
    }

    #[tokio::test]
    async fn publication_archive_exemptions_require_verified_ownership() {
        for archived_state in [false, true] {
            for owner in [
                None,
                Some(json!(null)),
                Some(json!(7)),
                Some(json!("other/r")),
            ] {
                for operation in ["plan", "security", "dry-run", "apply"] {
                    let mut server = mockito::Server::new_async().await;
                    let mut details =
                        json!({"id":7,"name":"r","private":true,"archived":archived_state});
                    if let Some(owner) = &owner {
                        details["full_name"] = owner.clone();
                    }
                    let _repo = server
                        .mock("GET", "/repos/o/r")
                        .with_body(details.to_string())
                        .create_async()
                        .await;
                    let mut writes = Vec::new();
                    for method in ["PUT", "PATCH", "POST", "DELETE"] {
                        writes.push(
                            server
                                .mock(method, mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await,
                        );
                    }
                    let saved =
                        file("org: o\nrepos:\n- name: r\n  settings: {visibility: public}\n");
                    let path = saved.path().to_str().expect("path");
                    let config = Config::from_file_with_defaults(path, None).expect("config");
                    let mut api = client(&server);
                    let error = match operation {
                        "plan" => api
                            .plan_actions_policy(&config)
                            .await
                            .expect_err("owner required")
                            .to_string(),
                        "security" => api
                            .diff_security(path)
                            .await
                            .expect_err("owner required")
                            .to_string(),
                        _ => api
                            .sync(path, operation == "dry-run")
                            .await
                            .expect_err("owner required")
                            .to_string(),
                    };
                    assert!(error.contains("ownership by o"), "{operation}: {error}");
                    for write in writes {
                        write.assert_async().await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn ordinary_runner_admission_reuses_imported_exact_visibility() {
        for redundant_status in [200, 403] {
            let mut server = mockito::Server::new_async().await;
            let fixtures = export_fixture_visibility(&mut server, "r", false, "private").await;
            fixtures[3].remove_async().await;
            fixtures[5].remove_async().await;
            let _inventory = server
                .mock("GET", "/orgs/o/repos?per_page=100")
                .with_body(json!([{"id":7,"name":"r","private":true,"archived":false}]).to_string())
                .create_async()
                .await;
            let initial = server.mock("GET", "/repos/o/r")
                .with_body(json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false}).to_string())
                .expect(1).create_async().await;
            let redundant = server
                .mock("GET", "/repos/o/r")
                .with_status(redundant_status)
                .with_body(
                    json!({"id":7,"name":"r","full_name":"o/r","private":true,"archived":false})
                        .to_string(),
                )
                .expect(0)
                .create_async()
                .await;
            let _mode = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners",
                json!({"enabled_repositories":"selected"}),
            )
            .await;
            let _selected = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
                json!({"total_count":1,"repositories":[{"id":7,"name":"r"}]}),
            )
            .await;
            let mut writes = Vec::new();
            for method in ["PUT", "PATCH", "POST", "DELETE"] {
                writes.push(
                    server
                        .mock(method, mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await,
                );
            }
            let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: selected, selected_repositories: [r]}}\nrepos:\n- name: r\n  visibility: private\n");
            assert!(!client(&server)
                .diff(saved.path().to_str().expect("path"))
                .await
                .expect("verified imported visibility matches"));
            initial.assert_async().await;
            redundant.assert_async().await;
            for write in writes {
                write.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn organization_relaxation_reapplies_and_verifies_matching_explicit_repo_restrictions() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"r","private":false}]),
        )
        .await;
        let _org = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let reads = server.mock("GET", "/repos/o/r/actions/permissions/workflow").with_body(r#"{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}"#).expect(2).create_async().await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let _org_put = record(
            &mut server,
            &writes,
            "PUT",
            "/orgs/o/actions/permissions/workflow",
        )
        .await;
        let _repo_put = record(
            &mut server,
            &writes,
            "PUT",
            "/repos/o/r/actions/permissions/workflow",
        )
        .await;
        let config = Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\nrepos:\n- name: r\n  actions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false}\n", "config").expect("config");
        let client = client(&server);
        let plan = client.plan_actions_policy(&config).await.expect("plan");
        assert_eq!(
            plan.0.len(),
            3,
            "narrow guard precedes organization relaxation and final verification"
        );
        client
            .apply_actions_policy(plan, false)
            .await
            .expect("apply and verify");
        assert_eq!(
            *writes.lock().expect("writes"),
            [
                "PUT /repos/o/r/actions/permissions/workflow",
                "PUT /orgs/o/actions/permissions/workflow",
                "PUT /repos/o/r/actions/permissions/workflow"
            ]
        );
        reads.assert_async().await;
    }

    #[tokio::test]
    async fn failed_narrow_preguard_blocks_org_relaxation_and_does_not_request_newly_permitted_fields(
    ) {
        let mut server = mockito::Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"r","private":false}]),
        )
        .await;
        let _org = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let _repo = get(
            &mut server,
            "/repos/o/r/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let denied = server
            .mock("PUT", "/repos/o/r/actions/permissions/workflow")
            .match_body(mockito::Matcher::Json(
                json!({"default_workflow_permissions":"read"}),
            ))
            .with_status(403)
            .with_body("Forbidden")
            .expect(1)
            .create_async()
            .await;
        let no_relaxation = server
            .mock("PUT", "/orgs/o/actions/permissions/workflow")
            .expect(0)
            .create_async()
            .await;
        let config = Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\nrepos:\n- name: r\n  actions: {default_workflow_permissions: read, can_approve_pull_request_reviews: true}\n", "config").expect("mixed narrow and newly permissive fields");
        let client = client(&server);
        let plan = client.plan_actions_policy(&config).await.expect("plan");
        assert_eq!(
            plan.0[0].body,
            json!({"default_workflow_permissions":"read"})
        );
        assert!(client
            .apply_actions_policy(plan, false)
            .await
            .expect_err("failed preguard")
            .to_string()
            .contains("403"));
        denied.assert_async().await;
        no_relaxation.assert_async().await;
    }

    #[tokio::test]
    async fn missing_archive_metadata_is_resolved_before_writing_workflow_policy() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = server
            .mock("GET", "/orgs/o/repos?type=all&per_page=100")
            .with_body(r#"[{"id":7,"name":"r","private":true,"visibility":"private"}]"#)
            .create_async()
            .await;
        let _repo = get(
            &mut server,
            "/repos/o/r",
            json!({"id":7,"name":"r","private":true,"archived":true}),
        )
        .await;
        let _workflow = get(
            &mut server,
            "/repos/o/r/actions/permissions/workflow",
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let config = Config::from_yaml_str("org: o\nrepos:\n- name: r\n  settings: {archived: false}\n  actions: {default_workflow_permissions: read}\n", "config").expect("config");
        let plan = client(&server)
            .plan_actions_policy(&config)
            .await
            .expect("known archive state");
        assert_eq!(plan.0[0].after_repo_ready.as_deref(), Some("r"));
        let mut exported = Config::from_yaml_str(
            "org: o\nrepos:\n- name: r\n  settings: {archived: true}\n",
            "remote",
        )
        .expect("remote");
        preserve_declared_policy(&mut exported, Some(&config));
        assert_eq!(
            exported.repos[0].settings["archived"].as_bool(),
            Some(false)
        );
    }

    #[tokio::test]
    async fn pending_numeric_repository_names_survive_the_actual_yaml_writer() {
        let mut server = mockito::Server::new_async().await;
        let _org = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let _teams = get(&mut server, "/orgs/o/teams?per_page=100", json!([])).await;
        let _repos = get(&mut server, "/orgs/o/repos?per_page=100", json!([])).await;
        let _members = get(&mut server, "/orgs/o/members?per_page=100", json!([])).await;
        let _missing = server
            .mock("GET", "/repos/o/2026")
            .with_status(404)
            .create_async()
            .await;
        let saved = file("org: o\nrepos:\n- name: '2026'\n  visibility: private\n  actions: {default_workflow_permissions: read}\n");
        let path = saved.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("write quoted string");
        assert_eq!(
            Config::from_file_with_defaults(path, None)
                .expect("reload")
                .repos[0]
                .name,
            "2026"
        );
    }

    #[tokio::test]
    async fn diff_entry_points_reject_mismatched_organizations_before_api_reads() {
        let server = mockito::Server::new_async().await;
        let saved = file("org: other\n");
        let path = saved.path().to_str().expect("path");
        assert!(client(&server)
            .diff_security(path)
            .await
            .expect_err("wrong organization")
            .to_string()
            .contains("does not match"));
        assert!(client(&server)
            .diff(path)
            .await
            .expect_err("wrong organization")
            .to_string()
            .contains("does not match"));
        let parsed = Config::from_file_with_defaults(path, None).expect("snapshot");
        std::fs::write(path, "org: o\n").expect("replace file after parse");
        assert!(client(&server)
            .diff_security_config(&parsed)
            .await
            .expect_err("same snapshot")
            .to_string()
            .contains("does not match"));
    }

    #[tokio::test]
    async fn effective_fork_approval_covers_all_active_public_repos_and_fails_on_unreadable_policy()
    {
        for (policy, status, drift) in [
            ("all_external_contributors", 200, false),
            ("first_time_contributors", 200, true),
            ("all_external_contributors", 403, false),
        ] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = get(&mut server, "/orgs/o/repos?type=all&per_page=100", json!([{"id":7,"name":"unlisted-public","private":false},{"id":8,"name":"internal","private":true,"visibility":"internal"},{"id":9,"name":"archived-public","private":false,"archived":true}])).await;
            let _org_defaults = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
            let _org_approval = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let effective = server
                .mock(
                    "GET",
                    "/repos/o/unlisted-public/actions/permissions/fork-pr-contributor-approval",
                )
                .with_status(status)
                .with_body(json!({"approval_policy":policy}).to_string())
                .expect(1)
                .create_async()
                .await;
            let no_private = server
                .mock(
                    "GET",
                    "/repos/o/internal/actions/permissions/fork-pr-contributor-approval",
                )
                .expect(0)
                .create_async()
                .await;
            let no_archived = server
                .mock(
                    "GET",
                    "/repos/o/archived-public/actions/permissions/fork-pr-contributor-approval",
                )
                .expect(0)
                .create_async()
                .await;
            let config = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true, approval_policy: all_external_contributors}\n");
            let result = client(&server)
                .diff_security(config.path().to_str().expect("path"))
                .await;
            if status == 200 {
                assert_eq!(result.expect("effective policy"), drift);
            } else {
                assert!(result
                    .expect_err("permission failure is not a match")
                    .to_string()
                    .contains("403"));
            }
            effective.assert_async().await;
            no_private.assert_async().await;
            no_archived.assert_async().await;
        }
    }

    #[tokio::test]
    async fn declared_fork_approval_refuses_unverifiable_public_creation_or_publication_before_writes(
    ) {
        for existing_private in [true, false] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                if existing_private {
                    json!([{"id":7,"name":"r","private":true}])
                } else {
                    json!([])
                },
            )
            .await;
            let post = server
                .mock("POST", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let config = Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true, approval_policy: all_external_contributors}\nrepos:\n- name: r\n  visibility: public\n", "config").expect("config");
            if !existing_private {
                let _missing = server
                    .mock("GET", "/repos/o/r")
                    .with_status(404)
                    .create_async()
                    .await;
                let _admission = get(
                    &mut server,
                    "/orgs/o/actions/permissions/self-hosted-runners",
                    json!({"enabled_repositories":"none"}),
                )
                .await;
                assert!(client(&server)
                    .plan_actions_policy(&config)
                    .await
                    .expect_err("new public policy cannot be verified")
                    .to_string()
                    .contains("Actions disabled"));
            } else {
                // A top-level public declaration is creation-only for an existing
                // private repo: it does not itself publish or call the public API.
                let _org_defaults = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                let _org_approval = get(
                    &mut server,
                    "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                    json!({"approval_policy":"all_external_contributors"}),
                )
                .await;
                assert!(client(&server)
                    .plan_actions_policy(&config)
                    .await
                    .expect("no publication")
                    .0
                    .is_empty());
                let _repo = get(
                    &mut server,
                    "/repos/o/r",
                    json!({"id":7,"name":"r","private":true}),
                )
                .await;
                let _admission = get(
                    &mut server,
                    "/orgs/o/actions/permissions/self-hosted-runners",
                    json!({"enabled_repositories":"none"}),
                )
                .await;
                let mut publication = config.clone();
                publication.repos[0].settings.insert(
                    "visibility".into(),
                    serde_yaml::Value::String("public".into()),
                );
                assert!(client(&server)
                    .plan_actions_policy(&publication)
                    .await
                    .expect_err("private endpoint cannot verify future public policy")
                    .to_string()
                    .contains("Actions disabled"));
            }
            post.assert_async().await;
        }
    }

    #[tokio::test]
    async fn effective_fork_approval_is_written_for_unlisted_public_repos_before_unarchive() {
        for is_archived in [false, true] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":7,"name":"r","private":false,"archived":is_archived}]),
            )
            .await;
            let _org_defaults = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
            let _org_policy = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let _repo_policy = get(
                &mut server,
                "/repos/o/r/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"first_time_contributors"}),
            )
            .await;
            let written = server
                .mock(
                    "PUT",
                    "/repos/o/r/actions/permissions/fork-pr-contributor-approval",
                )
                .match_body(mockito::Matcher::Json(
                    json!({"approval_policy":"all_external_contributors"}),
                ))
                .expect(1)
                .create_async()
                .await;
            let config = Config::from_yaml_str(&format!("org: o\nactions: {{default_workflow_permissions: write, can_approve_pull_request_reviews: true, approval_policy: all_external_contributors}}\n{}", if is_archived { "repos:\n- name: r\n  settings: {archived: false}\n" } else { "" }), "config").expect("config");
            let client = client(&server);
            let plan = client
                .plan_actions_policy(&config)
                .await
                .expect("effective policy plan");
            assert_eq!(plan.0.len(), 1);
            assert_eq!(plan.0[0].after_repo_ready.as_deref(), None);
            let pending = client
                .apply_actions_policy(plan, false)
                .await
                .expect("immediate policy");
            if is_archived {
                client
                    .apply_repo_actions(&pending, "r", RepoPolicyStage::Ready, false)
                    .await
                    .expect("policy after unarchive");
            }
            written.assert_async().await;
        }
    }

    #[tokio::test]
    async fn contradictory_archive_observations_never_exempt_publication_in_any_operation() {
        for (inventory_archive, detail_archive) in [(true, false), (false, true)] {
            for alias in [false, true] {
                for operation in ["plan", "security", "apply", "dry-run", "diff", "export"] {
                    let mut server = mockito::Server::new_async().await;
                    let fixture =
                        export_fixture_visibility(&mut server, "r", inventory_archive, "private")
                            .await;
                    fixture[5].remove_async().await;
                    let detail = json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":detail_archive});
                    let _canonical = server
                        .mock("GET", "/repos/o/r")
                        .with_body(detail.to_string())
                        .create_async()
                        .await;
                    let _alias = server
                        .mock("GET", "/repos/o/old")
                        .with_body(detail.to_string())
                        .create_async()
                        .await;
                    let _inventory = get(&mut server, "/orgs/o/repos?type=all&per_page=100", json!([{"id":7,"name":"r","private":true,"visibility":"private","archived":inventory_archive}])).await;
                    let _public = get(
                        &mut server,
                        "/orgs/o/repos?type=public&per_page=100",
                        json!([]),
                    )
                    .await;
                    let patches = server
                        .mock("PATCH", mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await;
                    let puts = server
                        .mock("PUT", mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await;
                    let original = format!("org: o\nactions: {{default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}}\nrepos:\n- name: {}\n  settings: {{visibility: public}}\n", if alias {"old"} else {"r"});
                    let saved = file(&original);
                    let path = saved.path().to_str().expect("path");
                    let config = Config::from_file_with_defaults(path, None).expect("config");
                    let c = client(&server);
                    let error = match operation {
                        "plan" => c.plan_actions_policy(&config).await.expect_err("conflict"),
                        "security" => c.diff_security_config(&config).await.expect_err("conflict"),
                        "apply" | "dry-run" => client(&server)
                            .sync(path, operation == "dry-run")
                            .await
                            .expect_err("conflict"),
                        "diff" => c.diff(path).await.expect_err("conflict"),
                        _ => c
                            .generate_config_and_write(path, false)
                            .await
                            .expect_err("conflict"),
                    };
                    assert!(
                        error.to_string().contains("archive"),
                        "{operation}, alias={alias}, {inventory_archive}/{detail_archive}: {error}"
                    );
                    assert_eq!(std::fs::read_to_string(path).expect("file"), original);
                    patches.assert_async().await;
                    puts.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn unknown_or_malformed_archive_evidence_cannot_authorize_publication() {
        for source in ["inventory", "detail", "both"] {
            for value in [None, Some(json!(null)), Some(json!("true")), Some(json!(1))] {
                let mut server = mockito::Server::new_async().await;
                let mut row = json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false});
                let mut detail = row.clone();
                for target in
                    [&mut row, &mut detail]
                        .into_iter()
                        .enumerate()
                        .filter_map(|(index, target)| {
                            ((source == "both")
                                || (index == 0 && source == "inventory")
                                || (index == 1 && source == "detail"))
                                .then_some(target)
                        })
                {
                    match &value {
                        Some(value) => {
                            target["archived"] = value.clone();
                        }
                        None => {
                            target.as_object_mut().expect("row").remove("archived");
                        }
                    }
                }
                let _inventory = server
                    .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                    .with_body(json!([row]).to_string())
                    .create_async()
                    .await;
                let _public = get(
                    &mut server,
                    "/orgs/o/repos?type=public&per_page=100",
                    json!([]),
                )
                .await;
                let _detail = server
                    .mock("GET", "/repos/o/r")
                    .with_body(detail.to_string())
                    .create_async()
                    .await;
                let _admission = get(
                    &mut server,
                    "/orgs/o/actions/permissions/self-hosted-runners",
                    json!({"enabled_repositories":"none"}),
                )
                .await;
                let config=Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\nrepos:\n- name: r\n  settings: {visibility: public}\n","config").expect("config");
                let result = client(&server).plan_actions_policy(&config).await;
                // A single omitted field can be completed by the other authenticated observation;
                // publication still fails the effective-approval staging guard.
                let error = result.expect_err("publication cannot bypass approval");
                if value.is_none() && source != "both" {
                    assert!(
                        error.to_string().contains("effective fork"),
                        "{source}: {error}"
                    );
                }
                if value.is_some() && source != "detail" {
                    // Typed inventory errors retain endpoint context without echoing values.
                    assert!(
                        error.to_string().contains("Failed to parse response from")
                            && error.to_string().contains("/orgs/o/repos?type=all"),
                        "{source}, {value:?}: {error}"
                    );
                } else if value.is_some() || source == "both" {
                    assert!(
                        error.to_string().contains("archiv"),
                        "{source}, {value:?}: {error}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn fresh_apply_archive_disagreement_or_unknown_cannot_publish_after_an_exemption() {
        for fresh in [Some(false), None] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":7,"name":"r","private":true,"visibility":"private","archived":true}]),
            )
            .await;
            let _public = get(
                &mut server,
                "/orgs/o/repos?type=public&per_page=100",
                json!([]),
            )
            .await;
            let _first=server.mock("GET","/repos/o/r").with_body(r#"{"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":true}"#).expect(1).create_async().await;
            let mut current =
                json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private"});
            if let Some(value) = fresh {
                current["archived"] = json!(value);
            }
            let _fresh = server
                .mock("GET", "/repos/o/r")
                .with_body(current.to_string())
                .expect(1)
                .create_async()
                .await;
            let _org=get(&mut server,"/orgs/o/actions/permissions/workflow",json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
            let _approval = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let writes = server
                .mock("PATCH", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved=file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\nrepos:\n- name: r\n  settings: {visibility: public}\n");
            let error = client(&server)
                .sync(saved.path().to_str().expect("path"), false)
                .await
                .expect_err("fresh archive is not the exempted state");
            assert!(error.to_string().contains("archive"), "{fresh:?}: {error}");
            writes.assert_async().await;
        }
    }

    #[tokio::test]
    async fn archive_fallback_identity_cannot_exempt_a_public_repository() {
        for detail in [
            json!({"id":99,"name":"r","full_name":"o/r"}),
            json!({"id":7,"name":"other","full_name":"o/other"}),
            json!({"id":7,"name":"r","full_name":"elsewhere/r"}),
        ] {
            let mut server = mockito::Server::new_async().await;
            let row = json!({"id":7,"name":"r","private":false,"visibility":"public"});
            let _inventory = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_body(json!([row.clone()]).to_string())
                .create_async()
                .await;
            let _public = server
                .mock("GET", "/orgs/o/repos?type=public&per_page=100")
                .match_header("authorization", mockito::Matcher::Missing)
                .with_body(json!([row]).to_string())
                .create_async()
                .await;
            let mut detail = detail;
            detail["private"] = json!(false);
            detail["visibility"] = json!("public");
            detail["archived"] = json!(true);
            let detail_mock = server
                .mock("GET", "/repos/o/r")
                .with_body(detail.to_string())
                .create_async()
                .await;
            let _approval = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let config=Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\n","config").expect("config");
            let error = client(&server)
                .plan_actions_policy(&config)
                .await
                .expect_err("another identity cannot prove archive exemption");
            assert!(!error.to_string().contains("501"), "{error}");
            detail_mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn approval_only_export_and_diff_reuse_the_import_archive_observation() {
        let mut server = mockito::Server::new_async().await;
        let fixture = export_fixture_visibility(&mut server, "r", false, "public").await;
        fixture[2].remove_async().await;
        let row = json!({"id":7,"name":"r","private":false,"visibility":"public"});
        let _initial = server
            .mock("GET", "/orgs/o/repos?per_page=100")
            .with_body(json!([row]).to_string())
            .create_async()
            .await;
        let unexpected = server
            .mock("GET", "/orgs/o/repos?type=all&per_page=100")
            .with_body(
                r#"[{"id":7,"name":"r","private":false,"visibility":"public","archived":true}]"#,
            )
            .expect(0)
            .create_async()
            .await;
        let _public = get(
            &mut server,
            "/orgs/o/repos?type=public&per_page=100",
            json!([{"id":7,"name":"r","private":false,"visibility":"public","archived":false}]),
        )
        .await;
        let _approval = get(
            &mut server,
            "/orgs/o/actions/permissions/fork-pr-contributor-approval",
            json!({"approval_policy":"all_external_contributors"}),
        )
        .await;
        let effective = server
            .mock(
                "GET",
                "/repos/o/r/actions/permissions/fork-pr-contributor-approval",
            )
            .with_body(json!({"approval_policy":"first_time_contributors"}).to_string())
            .expect(3)
            .create_async()
            .await;
        let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\nrepos:\n- name: r\n");
        let path = saved.path().to_str().expect("path");
        let cfg = Config::from_file_with_defaults(path, None).expect("config");
        let state = client(&server)
            .generate_unfiltered_config_from_org(Some(&cfg))
            .await
            .expect("import");
        assert!(state
            .unread
            .iter()
            .any(|value| value.contains("effective public fork-PR approval differs")));
        assert_eq!(
            state
                .repository_observations
                .get("r")
                .map(|known| (known.id, known.archived)),
            Some((Some(7), Some(false)))
        );
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("retain approval intent");
        assert!(client(&server)
            .diff(path)
            .await
            .expect("effective approval remains drift"));
        unexpected.assert_async().await;
        effective.assert_async().await;
    }

    #[tokio::test]
    async fn alias_archive_observations_survive_every_fork_approval_read_path() {
        for operation in ["plan", "security-diff", "dry-run", "apply", "populate"] {
            let mut server = mockito::Server::new_async().await;
            let row = json!({"id":7,"name":"new","private":false,"visibility":"public"});
            let _inventory = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_body(json!([row.clone()]).to_string())
                .create_async()
                .await;
            let _public = server
                .mock("GET", "/orgs/o/repos?type=public&per_page=100")
                .with_body(json!([row]).to_string())
                .create_async()
                .await;
            let detail = json!({"id":7,"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":false});
            let _alias = get(&mut server, "/repos/o/old", detail.clone()).await;
            let canonical = server
                .mock("GET", "/repos/o/new")
                .with_body(detail.to_string())
                .expect(1)
                .create_async()
                .await;
            let redundant = server.mock("GET", "/repos/o/new").with_body(r#"{"id":7,"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":true}"#).expect(0).create_async().await;
            let _approval = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let effective = server
                .mock(
                    "GET",
                    "/repos/o/new/actions/permissions/fork-pr-contributor-approval",
                )
                .with_status(403)
                .expect(1)
                .create_async()
                .await;
            let mut writes = Vec::new();
            for method in ["PATCH", "POST", "PUT", "DELETE"] {
                writes.push(
                    server
                        .mock(method, mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await,
                );
            }
            let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\nrepos:\n- name: old\n  settings: {enabled: false}\n");
            let path = saved.path().to_str().expect("path");
            let config = Config::from_file_with_defaults(path, None).expect("config");
            let mut client = client(&server);
            let error = match operation {
                "plan" => client
                    .plan_actions_policy(&config)
                    .await
                    .expect_err("effective policy must be read")
                    .to_string(),
                "security-diff" => client
                    .diff_security(path)
                    .await
                    .expect_err("unread policy cannot converge")
                    .to_string(),
                "dry-run" | "apply" => client
                    .sync(path, operation == "dry-run")
                    .await
                    .expect_err("preflight must refuse unread policy")
                    .to_string(),
                _ => {
                    assert_eq!(operation, "populate");
                    let mut live = config.clone();
                    let mut unread = Vec::new();
                    client
                        .populate_actions_policy(&mut live, Some(&config), &mut unread, None)
                        .await
                        .expect("retain unread declaration");
                    unread.join("; ")
                }
            };
            assert!(error.contains("403"), "{operation}: {error}");
            effective.assert_async().await;
            canonical.assert_async().await;
            redundant.assert_async().await;
            for write in writes {
                write.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn alias_boolean_privacy_conflicts_precede_archive_exemptions() {
        for operation in [
            "plan", "security", "ordinary", "dry-run", "apply", "populate",
        ] {
            let mut server = mockito::Server::new_async().await;
            let fixtures = export_fixture_visibility(&mut server, "new", true, "public").await;
            fixtures[4].remove_async().await;
            let row =
                json!({"id":7,"name":"new","private":false,"visibility":"public","archived":true});
            let mut reads = Vec::new();
            for path in [
                "/orgs/o/repos?type=all&per_page=100",
                "/orgs/o/repos?type=public&per_page=100",
            ] {
                reads.push(
                    server
                        .mock("GET", path)
                        .with_body(json!([row.clone()]).to_string())
                        .create_async()
                        .await,
                );
            }
            // Preserve omitted optional fields: get() completes repository fixtures.
            let detail =
                json!({"id":7,"name":"new","full_name":"o/new","private":true,"archived":true});
            for path in ["/repos/o/old", "/repos/o/new"] {
                reads.push(
                    server
                        .mock("GET", path)
                        .with_body(detail.to_string())
                        .create_async()
                        .await,
                );
            }
            let _approval = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let mut writes = Vec::new();
            for method in ["PUT", "PATCH", "POST", "DELETE"] {
                writes.push(
                    server
                        .mock(method, mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await,
                );
            }
            let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\nrepos:\n- name: old\n  settings: {archived: true, enabled: false}\n");
            let path = saved.path().to_str().expect("path");
            let config = Config::from_file_with_defaults(path, None).expect("config");
            let mut api = client(&server);
            let error = match operation {
                "plan" => api
                    .plan_actions_policy(&config)
                    .await
                    .expect_err("conflicting Boolean evidence")
                    .to_string(),
                "security" => api
                    .diff_security(path)
                    .await
                    .expect_err("conflicting Boolean evidence")
                    .to_string(),
                "ordinary" => match api.diff(path).await {
                    Err(error) => error.to_string(),
                    Ok(drift) => {
                        assert!(drift, "conflicting visibility cannot converge");
                        String::new()
                    }
                },
                "dry-run" | "apply" => api
                    .sync(path, operation == "dry-run")
                    .await
                    .expect_err("no writes before reconciliation")
                    .to_string(),
                _ => {
                    let mut live = config.clone();
                    let mut unread = Vec::new();
                    api.populate_actions_policy(&mut live, Some(&config), &mut unread, None)
                        .await
                        .expect("retain unread declaration");
                    unread.join("; ")
                }
            };
            assert!(
                operation == "ordinary" || error.contains("visibility"),
                "{operation}: {error}"
            );
            for write in writes {
                write.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn export_reconciles_import_alias_and_partial_canonical_visibility_together() {
        let mut server = mockito::Server::new_async().await;
        let fixtures = export_fixture_visibility(&mut server, "new", false, "private").await;
        fixtures[5].remove_async().await;
        let imported = json!({"id":7,"name":"new","full_name":"o/new","private":true,"visibility":"private","archived":false});
        let first = server
            .mock("GET", "/repos/o/new")
            .with_body(imported.to_string())
            .expect(1)
            .create_async()
            .await;
        let later = server
            .mock("GET", "/repos/o/new")
            .with_body(
                json!({"id":7,"name":"new","full_name":"o/new","private":true,"archived":false})
                    .to_string(),
            )
            .expect(1)
            .create_async()
            .await;
        let _alias = get(&mut server, "/repos/o/old", json!({"id":7,"name":"new","full_name":"o/new","private":true,"visibility":"internal","archived":false})).await;
        let mut writes = Vec::new();
        for method in ["PUT", "PATCH", "POST", "DELETE"] {
            writes.push(
                server
                    .mock(method, mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await,
            );
        }
        let original = "org: o\nrepos:\n- name: old\n  settings: {name: new}\n  actions: {default_workflow_permissions: write}\n";
        let saved = file(original);
        let error = client(&server)
            .generate_config_and_write(saved.path().to_str().expect("path"), false)
            .await
            .expect_err("conflicting imported and alias visibility");
        assert!(error.to_string().contains("visibility"), "{error}");
        assert_eq!(
            std::fs::read_to_string(saved.path()).expect("original file"),
            original
        );
        first.assert_async().await;
        later.assert_async().await;
        for write in writes {
            write.assert_async().await;
        }
    }

    #[tokio::test]
    async fn runner_admission_consumes_alias_visibility_before_detail_completion() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for operation in [
            "plan", "security", "ordinary", "dry-run", "apply", "populate",
        ] {
            let mut server = mockito::Server::new_async().await;
            let fixtures = export_fixture_visibility(&mut server, "new", false, "internal").await;
            for index in [3, 5] {
                fixtures[index].remove_async().await;
            }
            let row = json!({"id":7,"name":"new","private":true,"archived":false});
            let mut reads = Vec::new();
            for path in [
                "/orgs/o/repos?per_page=100",
                "/orgs/o/repos?type=all&per_page=100",
            ] {
                reads.push(
                    server
                        .mock("GET", path)
                        .with_body(json!([row.clone()]).to_string())
                        .create_async()
                        .await,
                );
            }
            let canonical_reads = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&canonical_reads);
            let expected_reads = if operation == "ordinary" { 2 } else { 1 };
            reads.push(server.mock("GET", "/repos/o/new").with_body_from_request(move |_| {
                let index = counter.fetch_add(1, Ordering::SeqCst);
                json!({"id":7,"name":"new","full_name":"o/new","private":true,"visibility":if index < expected_reads {"internal"} else {"private"},"archived":false}).to_string().into_bytes()
            }).create_async().await);
            let _alias = get(&mut server, "/repos/o/old", json!({"id":7,"name":"new","full_name":"o/new","private":true,"visibility":"internal","archived":false})).await;
            let _workflow = get(&mut server, "/repos/o/old/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
            let _enabled = get(
                &mut server,
                "/repos/o/old/actions/permissions",
                json!({"enabled":false}),
            )
            .await;
            let _mode = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners",
                json!({"enabled_repositories":"none"}),
            )
            .await;
            let mut writes = Vec::new();
            for method in ["PUT", "PATCH", "POST", "DELETE"] {
                writes.push(
                    server
                        .mock(method, mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await,
                );
            }
            let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: selected, selected_repositories: [new]}}\nrepos:\n- name: old\n  visibility: private\n  settings: {enabled: false}\n  actions: {default_workflow_permissions: read}\n");
            let path = saved.path().to_str().expect("path");
            let config = Config::from_file_with_defaults(path, None).expect("config");
            let mut api = client(&server);
            match operation {
                "plan" => {
                    assert!(api.plan_actions_policy(&config).await.is_err());
                }
                "security" => {
                    assert!(api.diff_security(path).await.is_err());
                }
                "ordinary" => {
                    assert!(api.diff(path).await.unwrap_or(true));
                }
                "dry-run" | "apply" => {
                    assert!(api.sync(path, operation == "dry-run").await.is_err());
                }
                _ => {
                    let mut live = config.clone();
                    let mut unread = Vec::new();
                    api.populate_actions_policy(&mut live, Some(&config), &mut unread, None)
                        .await
                        .expect("retain unread declaration");
                    assert!(
                        unread
                            .iter()
                            .any(|value| value.contains("runner admission")),
                        "{unread:?}"
                    );
                }
            }
            assert_eq!(
                canonical_reads.load(Ordering::SeqCst),
                expected_reads,
                "{operation}: prior internal visibility prevents an independent private fallback"
            );
            for write in writes {
                write.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn runner_alias_partial_visibility_completes_without_losing_boolean_evidence() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for exact_private in [true, false] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_body(
                    json!([{"id":7,"name":"new","private":true,"archived":false}]).to_string(),
                )
                .create_async()
                .await;
            let _alias = server.mock("GET", "/repos/o/old").with_body(json!({"id":7,"name":"new","full_name":"o/new","private":true,"archived":false}).to_string()).create_async().await;
            let count = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&count);
            let canonical = server.mock("GET", "/repos/o/new").with_body_from_request(move |_| {
                let mut detail = json!({"id":7,"name":"new","full_name":"o/new","private":true,"archived":false});
                if counter.fetch_add(1, Ordering::SeqCst) > 0 && exact_private {detail["visibility"] = json!("private");}
                detail.to_string().into_bytes()
            }).expect(2).create_async().await;
            let _mode = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners",
                json!({"enabled_repositories":"none"}),
            )
            .await;
            let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
            let _workflow = get(&mut server, "/repos/o/old/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
            let _enabled = get(
                &mut server,
                "/repos/o/old/actions/permissions",
                json!({"enabled":false}),
            )
            .await;
            let puts = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let config = Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: selected, selected_repositories: [new]}}\nrepos:\n- name: old\n  visibility: private\n  settings: {enabled: false}\n  actions: {default_workflow_permissions: read}\n", "partial alias").expect("config");
            let result = client(&server).plan_actions_policy(&config).await;
            if exact_private {
                let (_, _, admission, observed) =
                    result.expect("consistent partial evidence completed");
                assert_eq!(admission.expect("admission").selected_ids, vec![7]);
                assert_eq!(observed[&7].declared, "old");
                assert_eq!(observed[&7].private, Some(true));
                assert_eq!(observed[&7].visibility.as_deref(), Some("private"));
            } else {
                assert!(
                    result.is_err(),
                    "Boolean-only non-public evidence is insufficient"
                );
            }
            assert_eq!(count.load(Ordering::SeqCst), 2);
            canonical.assert_async().await;
            puts.assert_async().await;
        }
    }

    #[tokio::test]
    async fn export_binds_alias_to_imported_id_before_replacing_the_file() {
        for (inventory_id, detail_id, alias_id, canonical_id, succeeds) in [
            (Some(7), Some(7), json!(8), 8, false),
            (None, Some(7), json!(8), 8, false),
            (None, None, json!(7), 7, false),
            (Some(7), Some(7), json!(7), 8, false),
            (Some(7), Some(7), json!(0), 0, false),
            (Some(7), Some(7), serde_json::Value::Null, 7, false),
            (Some(7), Some(7), json!("7"), 7, false),
            (Some(7), Some(7), json!(7), 7, true),
            (None, Some(7), json!(7), 7, true),
        ] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture_visibility(&mut server, "new", false, "public").await;
            fixture[2].remove_async().await;
            fixture[4].remove_async().await;
            let mut row =
                json!({"name":"new","private":false,"visibility":"public","archived":false});
            if let Some(id) = inventory_id {
                row["id"] = json!(id);
            }
            let _inventory = get(&mut server, "/orgs/o/repos?per_page=100", json!([row])).await;
            let mut detail = json!({"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":false,"allow_squash_merge":true});
            if let Some(id) = detail_id {
                detail["id"] = json!(id);
            }
            let first = server
                .mock("GET", "/repos/o/new")
                .with_body(detail.to_string())
                .expect(1)
                .create_async()
                .await;
            let later = server.mock("GET", "/repos/o/new").with_body(json!({"id":canonical_id,"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":false}).to_string()).expect(usize::from(alias_id == json!(7) && (inventory_id.or(detail_id) == Some(7)))).create_async().await;
            let _alias = get(&mut server, "/repos/o/old", json!({"id":alias_id,"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":false})).await;
            let original = "org: o\nrepos:\n- name: old\n  settings: {name: new}\n  actions: {default_workflow_permissions: write}\n";
            let saved = file(original);
            let path = saved.path().to_str().expect("path");
            let result = client(&server).generate_config_and_write(path, false).await;
            if succeeds {
                result.expect("same-ID alias preserves live config and declared policy");
                let exported = Config::from_file_with_defaults(path, None).expect("reload");
                assert_eq!(exported.repos.len(), 1);
                assert_eq!(exported.repos[0].name, "new");
                assert_eq!(
                    exported.repos[0].settings.get("allow_squash_merge"),
                    Some(&serde_yaml::Value::Bool(true))
                );
                assert_eq!(
                    exported.repos[0]
                        .actions
                        .as_ref()
                        .expect("policy")
                        .default_workflow_permissions,
                    Some(crate::config::WorkflowPermissions::Write)
                );
            } else {
                let error = result.expect_err("inconsistent or unknown imported identity");
                assert!(error.to_string().contains("identity"), "{error}");
                assert_eq!(std::fs::read_to_string(path).expect("unchanged"), original);
            }
            first.assert_async().await;
            later.assert_async().await;
        }
    }

    #[test]
    fn repository_observations_reject_name_reuse_under_another_id() {
        let mut observed = std::collections::BTreeMap::new();
        remember_observation(
            &mut observed,
            7,
            "old",
            "new",
            (Some(false), Some("public")),
            Some(false),
        )
        .expect("first observation");
        remember_observation(
            &mut observed,
            7,
            "OLD",
            "NEW",
            (Some(false), Some("public")),
            None,
        )
        .expect("same identity, case-insensitive names");
        for (declared, canonical) in [("different", "NEW"), ("OLD", "different")] {
            assert!(remember_observation(
                &mut observed,
                8,
                declared,
                canonical,
                (Some(false), Some("public")),
                Some(false)
            )
            .expect_err("name cannot change ID")
            .to_string()
            .contains("identity changed"));
        }
        assert_eq!(observed.len(), 1);
    }

    #[tokio::test]
    async fn export_retains_archive_evidence_completed_during_policy_population() {
        for (first_archive, conflict) in
            [(false, true), (true, true), (false, false), (true, false)]
        {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture_visibility(&mut server, "new", false, "public").await;
            fixture[2].remove_async().await;
            fixture[4].remove_async().await;
            let row = json!([{"id":7,"name":"new","private":false,"visibility":"public"}]);
            let _inventory = server
                .mock("GET", "/orgs/o/repos?per_page=100")
                .with_body(row.to_string())
                .create_async()
                .await;
            let _public = server
                .mock("GET", "/orgs/o/repos?type=public&per_page=100")
                .with_body(row.to_string())
                .create_async()
                .await;
            let initial = server.mock("GET", "/repos/o/new").with_body(r#"{"id":7,"name":"new","full_name":"o/new","private":false,"visibility":"public"}"#).expect(1).create_async().await;
            let detail = json!({"id":7,"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":first_archive});
            let policy = server
                .mock("GET", "/repos/o/new")
                .with_body(detail.to_string())
                .expect(1)
                .create_async()
                .await;
            let alias = server
                .mock("GET", "/repos/o/old")
                .with_body(detail.to_string())
                .expect(1)
                .create_async()
                .await;
            let mut changed = detail;
            changed["archived"] = json!(if conflict {
                !first_archive
            } else {
                first_archive
            });
            let later = server
                .mock("GET", "/repos/o/new")
                .with_body(changed.to_string())
                .expect(1)
                .create_async()
                .await;
            let later_alias = server
                .mock("GET", "/repos/o/old")
                .with_body(changed.to_string())
                .expect(1)
                .create_async()
                .await;
            let _approval = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let effective = server
                .mock(
                    "GET",
                    "/repos/o/new/actions/permissions/fork-pr-contributor-approval",
                )
                .with_body(r#"{"approval_policy":"all_external_contributors"}"#)
                .expect(usize::from(!first_archive))
                .create_async()
                .await;
            let original = "org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\nrepos:\n- name: old\n  settings: {enabled: false}\n  actions: {default_workflow_permissions: read}\n";
            let saved = file(original);
            let path = saved.path().to_str().expect("path");
            let result = client(&server).generate_config_and_write(path, false).await;
            if conflict {
                let error =
                    result.expect_err("later export must reconcile populated archive evidence");
                assert!(error.to_string().contains("archive"), "{error}");
                assert_eq!(std::fs::read_to_string(path).expect("unchanged"), original);
            } else {
                result.expect("consistent completed archive evidence");
                let exported = Config::from_file_with_defaults(path, None).expect("reload export");
                assert_eq!(exported.repos.len(), 1);
                assert_eq!(
                    exported.repos[0]
                        .settings
                        .get("archived")
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false),
                    first_archive
                );
            }
            initial.assert_async().await;
            policy.assert_async().await;
            alias.assert_async().await;
            later.assert_async().await;
            later_alias.assert_async().await;
            effective.assert_async().await;
        }
    }

    #[tokio::test]
    async fn import_materializes_completed_archive_without_hiding_unread_policy() {
        for archive in [false, true] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture_visibility(&mut server, "new", false, "public").await;
            fixture[2].remove_async().await;
            fixture[4].remove_async().await;
            let row = json!([{"id":7,"name":"new","private":false,"visibility":"public"}]);
            let _inventory = server
                .mock("GET", "/orgs/o/repos?per_page=100")
                .with_body(row.to_string())
                .create_async()
                .await;
            let _public = server
                .mock("GET", "/orgs/o/repos?type=public&per_page=100")
                .with_body(row.to_string())
                .create_async()
                .await;
            let first = server.mock("GET", "/repos/o/new").with_body(r#"{"id":7,"name":"new","full_name":"o/new","private":false,"visibility":"public"}"#).expect(1).create_async().await;
            let detail = json!({"id":7,"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":archive});
            let canonical = server
                .mock("GET", "/repos/o/new")
                .with_body(detail.to_string())
                .expect(1)
                .create_async()
                .await;
            let _alias = get(&mut server, "/repos/o/old", detail).await;
            let _approval = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let effective = server
                .mock(
                    "GET",
                    "/repos/o/new/actions/permissions/fork-pr-contributor-approval",
                )
                .with_status(403)
                .expect(usize::from(!archive))
                .create_async()
                .await;
            let config = Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\nrepos:\n- name: old\n  settings: {enabled: false}\n", "config").expect("config");
            let state = client(&server)
                .generate_unfiltered_config_from_org(Some(&config))
                .await
                .expect("retain unread effective policy");
            assert_eq!(
                state.config.repos[0]
                    .settings
                    .get("archived")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false),
                archive
            );
            assert_eq!(state.repository_observations["new"].archived, Some(archive));
            assert!(!state
                .unread
                .iter()
                .any(|value| value == "new (archive state)"));
            assert_eq!(
                state.unread.iter().any(|value| value
                    .contains("effective public fork-PR approval could not be verified")
                    && value.contains("403")),
                !archive
            );
            first.assert_async().await;
            canonical.assert_async().await;
            effective.assert_async().await;
        }
    }

    #[tokio::test]
    async fn export_refuses_archive_disagreement_between_import_and_alias_resolution() {
        let mut server = mockito::Server::new_async().await;
        let fixture = export_fixture_visibility(&mut server, "new", false, "public").await;
        fixture[4].remove_async().await;
        let first = server.mock("GET","/repos/o/new").with_body(r#"{"id":7,"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":false}"#).expect(1).create_async().await;
        let later = server.mock("GET","/repos/o/new").with_body(r#"{"id":7,"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":true}"#).expect(1).create_async().await;
        let _alias = get(&mut server,"/repos/o/old",json!({"id":7,"name":"new","full_name":"o/new","private":false,"visibility":"public","archived":true})).await;
        let original = "org: o\nrepos:\n- name: old\n  settings: {archived: false}\n  actions: {default_workflow_permissions: write}\n";
        let saved = file(original);
        let path = saved.path().to_str().expect("path");
        let error = client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect_err("archive observations disagree");
        assert!(error.to_string().contains("archive"), "{error}");
        assert_eq!(std::fs::read_to_string(path).expect("original"), original);
        first.assert_async().await;
        later.assert_async().await;
    }

    #[tokio::test]
    async fn only_verified_inactive_publication_is_exempt_and_archive_at_end_does_not_exempt() {
        for active in [false, true] {
            for target in ["", ", archived: true", ", archived: false"] {
                let mut server = mockito::Server::new_async().await;
                let row = json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":!active});
                let _inventory = get(
                    &mut server,
                    "/orgs/o/repos?type=all&per_page=100",
                    json!([row.clone()]),
                )
                .await;
                let _detail = get(&mut server, "/repos/o/r", row).await;
                let _public = get(
                    &mut server,
                    "/orgs/o/repos?type=public&per_page=100",
                    json!([]),
                )
                .await;
                let _admission = get(
                    &mut server,
                    "/orgs/o/actions/permissions/self-hosted-runners",
                    json!({"enabled_repositories":"none"}),
                )
                .await;
                let _defaults=get(&mut server,"/orgs/o/actions/permissions/workflow",json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                let _approval = get(
                    &mut server,
                    "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                    json!({"approval_policy":"all_external_contributors"}),
                )
                .await;
                let config=Config::from_yaml_str(&format!("org: o\nactions: {{default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}}\nrepos:\n- name: r\n  settings: {{visibility: public{target}}}\n"),"config").expect("config");
                let result = client(&server).plan_actions_policy(&config).await;
                let remains_inactive = !active && target != ", archived: false";
                assert_eq!(
                    result.is_ok(),
                    remains_inactive,
                    "active={active}, {target}: {result:?}"
                );
                if let Err(error) = result {
                    assert!(
                        error.to_string().contains("effective fork-PR approval"),
                        "{error}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn effective_approval_planning_respects_a_private_repo_that_detail_confirms_stays_archived(
    ) {
        let mut server = mockito::Server::new_async().await;
        let _public = server
            .mock("GET", "/orgs/o/repos?type=public&per_page=100")
            .match_header("authorization", mockito::Matcher::Missing)
            .with_body("[]")
            .create_async()
            .await;
        let _inventory = server
            .mock("GET", "/orgs/o/repos?type=all&per_page=100")
            .with_body(r#"[{"id":7,"name":"r","private":true,"visibility":"private"}]"#)
            .create_async()
            .await;
        let _detail = get(
            &mut server,
            "/repos/o/r",
            json!({"id":7,"name":"r","private":true,"archived":true}),
        )
        .await;
        let _defaults = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let _approval = get(
            &mut server,
            "/orgs/o/actions/permissions/fork-pr-contributor-approval",
            json!({"approval_policy":"all_external_contributors"}),
        )
        .await;
        let private_approval = server
            .mock(
                "GET",
                "/repos/o/r/actions/permissions/fork-pr-contributor-approval",
            )
            .expect(0)
            .create_async()
            .await;
        let config = Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true, approval_policy: all_external_contributors}\nrepos:\n- name: r\n  settings: {visibility: public}\n", "config").expect("config");
        assert!(client(&server)
            .plan_actions_policy(&config)
            .await
            .expect("archived repo is not published")
            .0
            .is_empty());
        private_approval.assert_async().await;
    }

    #[tokio::test]
    async fn renamed_archived_public_repo_gets_effective_approval_before_unarchive_via_declared_alias(
    ) {
        let mut server = mockito::Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"new","private":false,"archived":true}]),
        )
        .await;
        let metadata =
            json!({"id":7,"name":"new","full_name":"o/new","private":false,"archived":true});
        let _old = get(&mut server, "/repos/o/OLD", metadata.clone()).await;
        let _new = get(&mut server, "/repos/o/new", metadata).await;
        let _defaults = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let _approval = get(
            &mut server,
            "/orgs/o/actions/permissions/fork-pr-contributor-approval",
            json!({"approval_policy":"all_external_contributors"}),
        )
        .await;
        let _effective = get(
            &mut server,
            "/repos/o/new/actions/permissions/fork-pr-contributor-approval",
            json!({"approval_policy":"first_time_contributors"}),
        )
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let _unarchive = record(&mut server, &writes, "PATCH", "/repos/o/OLD").await;
        let _policy = record(
            &mut server,
            &writes,
            "PUT",
            "/repos/o/new/actions/permissions/fork-pr-contributor-approval",
        )
        .await;
        let config = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true, approval_policy: all_external_contributors}\nrepos:\n- name: OLD\n  settings: {archived: false}\n");
        client(&server)
            .sync(config.path().to_str().expect("path"), false)
            .await
            .expect("guard approval before unarchive through original sync alias");
        assert_eq!(
            *writes.lock().expect("writes"),
            [
                "PUT /repos/o/new/actions/permissions/fork-pr-contributor-approval",
                "PATCH /repos/o/OLD"
            ]
        );
    }

    #[tokio::test]
    async fn unarchive_aliases_require_same_org_same_id_and_unambiguous_config() {
        for (id, owner) in [(8, "o"), (7, "other")] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":7,"name":"new","private":false,"archived":true}]),
            )
            .await;
            let _alias = get(&mut server, "/repos/o/old", json!({"id":id,"name":"new","full_name":format!("{owner}/new"),"private":false,"archived":true})).await;
            let config = Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true, approval_policy: all_external_contributors}\nrepos:\n- name: old\n  settings: {archived: false}\n", "config").expect("config");
            assert!(client(&server)
                .plan_actions_policy(&config)
                .await
                .expect_err("unverified alias")
                .to_string()
                .contains("canonical ownership or inventory identity"));
        }
    }

    #[tokio::test]
    async fn ordinary_diff_uses_the_same_effective_public_approval_scope_as_the_security_guard() {
        let mut server = mockito::Server::new_async().await;
        let _fixture = export_fixture(&mut server, "r").await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"r","private":false}]),
        )
        .await;
        let _org = get(
            &mut server,
            "/orgs/o/actions/permissions/fork-pr-contributor-approval",
            json!({"approval_policy":"all_external_contributors"}),
        )
        .await;
        let endpoint = "/repos/o/r/actions/permissions/fork-pr-contributor-approval";
        let matching = get(
            &mut server,
            endpoint,
            json!({"approval_policy":"all_external_contributors"}),
        )
        .await;
        let config = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\n");
        let path = config.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("ordinary export baseline");
        assert!(!client(&server).diff(path).await.expect("ordinary match"));
        assert!(!client(&server)
            .diff_security(path)
            .await
            .expect("security match"));
        matching.remove_async().await;
        let weak = get(
            &mut server,
            endpoint,
            json!({"approval_policy":"first_time_contributors"}),
        )
        .await;
        assert!(client(&server)
            .diff(path)
            .await
            .expect("ordinary effective drift"));
        assert!(client(&server)
            .diff_security(path)
            .await
            .expect("security effective drift"));
        weak.remove_async().await;
        let _denied = server
            .mock("GET", endpoint)
            .with_status(403)
            .with_body("Forbidden")
            .create_async()
            .await;
        assert!(client(&server)
            .diff(path)
            .await
            .expect("ordinary unread state is reported, never a match"));
        assert!(client(&server)
            .diff_security(path)
            .await
            .expect_err("security verification error")
            .to_string()
            .contains("403"));
    }

    #[tokio::test]
    async fn failed_effective_approval_guard_keeps_an_aliased_public_repo_archived() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"new","private":false,"archived":true}]),
        )
        .await;
        let metadata =
            json!({"id":7,"name":"new","full_name":"o/new","private":false,"archived":true});
        let _old = get(&mut server, "/repos/o/old", metadata.clone()).await;
        let _new = get(&mut server, "/repos/o/new", metadata).await;
        let _defaults = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let _approval = get(
            &mut server,
            "/orgs/o/actions/permissions/fork-pr-contributor-approval",
            json!({"approval_policy":"all_external_contributors"}),
        )
        .await;
        let _effective = get(
            &mut server,
            "/repos/o/new/actions/permissions/fork-pr-contributor-approval",
            json!({"approval_policy":"first_time_contributors"}),
        )
        .await;
        let rejected = server
            .mock(
                "PUT",
                "/repos/o/new/actions/permissions/fork-pr-contributor-approval",
            )
            .with_status(403)
            .with_body("Repository is archived")
            .expect(1)
            .create_async()
            .await;
        let stays_archived = server
            .mock("PATCH", "/repos/o/old")
            .expect(0)
            .create_async()
            .await;
        let config = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true, approval_policy: all_external_contributors}\nrepos:\n- name: old\n  settings: {archived: false}\n");
        assert!(client(&server)
            .sync(config.path().to_str().expect("path"), false)
            .await
            .expect_err("no activation after failed guard")
            .to_string()
            .contains("403"));
        rejected.assert_async().await;
        stays_archived.assert_async().await;
    }

    #[tokio::test]
    async fn repeated_selected_repository_identity_between_pages_blocks_publication() {
        let mut server = mockito::Server::new_async().await;
        let _admission_inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":9,"name":"unsafe","private":true},{"id":7,"name":"first","private":true}]),
        )
        .await;
        let _repo = get(
            &mut server,
            "/repos/o/unsafe",
            json!({"id":9,"name":"unsafe","private":true}),
        )
        .await;
        let _policy = get(
            &mut server,
            "/orgs/o/actions/permissions/self-hosted-runners",
            json!({"enabled_repositories":"selected"}),
        )
        .await;
        let path = "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100";
        let page = server
            .mock("GET", path)
            .with_body(r#"{"total_count":2,"repositories":[{"id":7,"name":"first"}]}"#)
            .with_header(
                "link",
                &format!("<{}{path}&page=2>; rel=\"next\"", server.url()),
            )
            .create_async()
            .await;
        let repeated = server
            .mock("GET", format!("{path}&page=2").as_str())
            .with_body(r#"{"total_count":2,"repositories":[{"id":7,"name":"first"}]}"#)
            .create_async()
            .await;
        let publication = server
            .mock("PATCH", "/repos/o/unsafe")
            .expect(0)
            .create_async()
            .await;
        let config = file("org: o\nrepos:\n- name: unsafe\n  settings: {visibility: public}\n");
        assert!(client(&server)
            .sync(config.path().to_str().expect("path"), false)
            .await
            .expect_err("incomplete distinct membership")
            .to_string()
            .contains("Repeated repositories identity 7"));
        page.assert_async().await;
        repeated.assert_async().await;
        publication.assert_async().await;
    }

    #[tokio::test]
    async fn unchanged_internal_visibility_skips_admission_but_private_and_unknown_transitions_do_not(
    ) {
        for visibility in [Some("internal"), Some("private"), None, Some("public")] {
            let mut server = mockito::Server::new_async().await;
            let _admission_inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":7,"name":"r","private":true}]),
            )
            .await;
            let mut metadata =
                json!({"id":7,"name":"r","full_name":"o/r","private":true,"archived":false});
            if let Some(visibility) = visibility {
                metadata["visibility"] = json!(visibility);
            }
            let _metadata = server
                .mock("GET", "/repos/o/r")
                .with_body(metadata.to_string())
                .create_async()
                .await;
            let guarded = matches!(visibility, Some("private") | None);
            let policy = server
                .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
                .with_body(r#"{"enabled_repositories":"all"}"#)
                .expect(if guarded { 2 } else { 0 })
                .create_async()
                .await;
            let patch = server
                .mock("PATCH", "/repos/o/r")
                .expect(0)
                .create_async()
                .await;
            let config = file("org: o\nrepos:\n- name: r\n  settings: {visibility: internal}\n");
            let path = config.path().to_str().expect("path");
            let result = client(&server).sync(path, false).await;
            let drift = client(&server).diff_security(path).await;
            if visibility == Some("public") {
                assert!(result
                    .expect_err("inconsistent visibility")
                    .to_string()
                    .contains("inconsistent live visibility"));
                assert!(drift.is_err());
            } else if guarded {
                assert!(result
                    .expect_err("possible widening still guarded")
                    .to_string()
                    .contains("before changing visibility"));
                assert!(drift.is_err());
            } else {
                result.expect("known internal visibility is unchanged");
                assert!(!drift.expect("known internal security match"));
            }
            policy.assert_async().await;
            patch.assert_async().await;
        }
    }

    #[tokio::test]
    async fn internal_visibility_noop_reuses_verified_inventory_when_detail_omits_visibility() {
        for repo_count in [1, 2] {
            for target_visibility in ["internal", "public"] {
                for visibility in [Some("internal"), Some("private"), None] {
                    for held_admission in ["all", "none"] {
                        for operation in ["plan", "security-diff", "dry-run", "apply"] {
                            let mut server = mockito::Server::new_async().await;
                            let mut repository =
                                json!({"id":7,"name":"r","private":true,"archived":false});
                            if let Some(visibility) = visibility {
                                repository["visibility"] = json!(visibility);
                            }
                            let inventory = server
                            .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                            .with_body(json!([repository, {"id":8,"name":"other","private":true,"visibility":"private","archived":false}]).to_string())
                            .expect(1)
                            .create_async()
                            .await;
                            let _detail = server
                            .mock("GET", "/repos/o/r")
                            .with_body(json!({"id":7,"name":"r","full_name":"o/r","private":true,"archived":false}).to_string())
                            .create_async()
                            .await;
                            let _other = server
                            .mock("GET", "/repos/o/other")
                            .with_body(json!({"id":8,"name":"other","full_name":"o/other","private":true,"visibility":"private","archived":false}).to_string())
                            .create_async()
                            .await;
                            let unchanged =
                                target_visibility == "internal" && visibility == Some("internal");
                            let guarded = !unchanged && held_admission == "all";
                            let admission = server
                                .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
                                .with_body(
                                    json!({"enabled_repositories":held_admission}).to_string(),
                                )
                                .expect(usize::from(!unchanged))
                                .create_async()
                                .await;
                            let patch = server
                                .mock("PATCH", "/repos/o/r")
                                .match_body(mockito::Matcher::Json(
                                    json!({"visibility":target_visibility}),
                                ))
                                .with_body("{}")
                                .expect(usize::from(!unchanged && !guarded && operation == "apply"))
                                .create_async()
                                .await;
                            let other_patch = server
                                .mock("PATCH", "/repos/o/other")
                                .expect(0)
                                .create_async()
                                .await;
                            let yaml = format!(
                            "org: o\nrepos:\n- name: r\n  settings: {{visibility: {target_visibility}}}\n{}",
                            if repo_count == 2 {
                                "- name: other\n"
                            } else {
                                ""
                            }
                        );
                            let config = file(&yaml);
                            let path = config.path().to_str().expect("path");
                            let mut client = client(&server);
                            let result = match operation {
                                "plan" => client
                                    .plan_actions_policy(
                                        &serde_yaml::from_str(&yaml).expect("config"),
                                    )
                                    .await
                                    .map(|_| false),
                                "security-diff" => client.diff_security(path).await,
                                "dry-run" => client.sync(path, true).await.map(|_| false),
                                _ => client.sync(path, false).await.map(|_| false),
                            };
                            if guarded {
                                assert!(result
                                    .expect_err(
                                        "unproven internal visibility must retain admission guard"
                                    )
                                    .to_string()
                                    .contains("before changing visibility"));
                            } else {
                                assert!(!result.unwrap_or_else(|error| panic!("{repo_count} repos/{operation}/{visibility:?}/{held_admission}/{target_visibility}: {error}")));
                            }
                            inventory.assert_async().await;
                            admission.assert_async().await;
                            patch.assert_async().await;
                            other_patch.assert_async().await;
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn visibility_reuse_rejects_fresh_identity_privacy_and_archive_conflicts_before_writes() {
        for repo_count in [1, 2] {
            for (case, fresh, error) in [
                (
                    "id",
                    json!({"id":9,"name":"r","full_name":"o/r","private":true,"archived":false}),
                    "repository identity",
                ),
                (
                    "owner",
                    json!({"id":7,"name":"r","full_name":"foreign/r","private":true,"archived":false}),
                    "repository identity",
                ),
                (
                    "exact visibility",
                    json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false}),
                    "visibility evidence",
                ),
                (
                    "privacy",
                    json!({"id":7,"name":"r","full_name":"o/r","private":false,"visibility":"public","archived":false}),
                    "visibility evidence",
                ),
                (
                    "archive",
                    json!({"id":7,"name":"r","full_name":"o/r","private":true,"archived":true}),
                    "archive state",
                ),
                (
                    "missing archive",
                    json!({"id":7,"name":"r","full_name":"o/r","private":true}),
                    "fresh archive state",
                ),
            ] {
                let mut server = mockito::Server::new_async().await;
                let _inventory = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_body(json!([
                    {"id":7,"name":"r","private":true,"visibility":"internal","archived":false},
                    {"id":8,"name":"other","private":true,"visibility":"private","archived":false}
                ]).to_string())
                .create_async()
                .await;
                let reads = Arc::new(Mutex::new(0));
                let seen = Arc::clone(&reads);
                let detail = server
                    .mock("GET", "/repos/o/r")
                    .with_body_from_request(move |_| {
                        let mut count = seen.lock().expect("reads");
                        *count += 1;
                        if *count == 1 {
                        json!({"id":7,"name":"r","full_name":"o/r","private":true,"archived":false})
                    } else {
                        fresh.clone()
                    }
                    .to_string()
                    .into_bytes()
                    })
                    .expect(2)
                    .create_async()
                    .await;
                let admission = server
                    .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
                    .expect(0)
                    .create_async()
                    .await;
                let patch = server
                    .mock("PATCH", "/repos/o/r")
                    .expect(0)
                    .create_async()
                    .await;
                let yaml = format!(
                    "org: o\nrepos:\n- name: r\n  settings: {{visibility: internal}}\n{}",
                    if repo_count == 2 {
                        "- name: other\n"
                    } else {
                        ""
                    }
                );
                let config = file(&yaml);
                let result = client(&server)
                    .sync(config.path().to_str().expect("path"), false)
                    .await
                    .expect_err("fresh conflicting evidence must block settings writes")
                    .to_string();
                assert!(
                    result.contains(error),
                    "{repo_count} repos/{case}: {result}"
                );
                assert_eq!(*reads.lock().expect("reads"), 2, "{case}");
                detail.assert_async().await;
                admission.assert_async().await;
                patch.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn late_inventory_preserves_internal_alias_noops_and_explicit_admission_reads() {
        for managed in [None, Some("none"), Some("selected")] {
            for operation in ["plan", "security-diff", "dry-run", "apply"] {
                let mut server = mockito::Server::new_async().await;
                let workflow = server
                    .mock("GET", "/orgs/o/actions/permissions/workflow")
                    .with_body(r#"{"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}"#)
                    .expect(usize::from(managed.is_some()))
                    .create_async()
                    .await;
                let inventory = server
                    .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                    .with_body(r#"[{"id":7,"name":"new","private":true,"visibility":"internal","archived":false}]"#)
                    .expect(1)
                    .create_async()
                    .await;
                let _detail = server
                    .mock("GET", "/repos/o/old")
                    .with_body(r#"{"id":7,"name":"new","full_name":"o/new","private":true,"archived":false}"#)
                    .create_async()
                    .await;
                let admission = server
                    .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
                    .with_body(json!({"enabled_repositories":managed.unwrap_or("all")}).to_string())
                    .expect(usize::from(managed.is_some()))
                    .create_async()
                    .await;
                let members = server
                    .mock(
                        "GET",
                        "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
                    )
                    .with_body(r#"{"total_count":0,"repositories":[]}"#)
                    .expect(usize::from(managed == Some("selected")))
                    .create_async()
                    .await;
                let patch_old = server
                    .mock("PATCH", "/repos/o/old")
                    .expect(0)
                    .create_async()
                    .await;
                let patch_new = server
                    .mock("PATCH", "/repos/o/new")
                    .expect(0)
                    .create_async()
                    .await;
                let policy_write = server
                    .mock("PUT", "/orgs/o/actions/permissions/self-hosted-runners")
                    .expect(0)
                    .create_async()
                    .await;
                let yaml = format!(
                    "org: o\n{}repos:\n- name: old\n  settings: {{visibility: internal}}\n",
                    managed
                        .map(|mode| format!(
                            "actions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n  self_hosted_runners:\n    enabled_repositories: {mode}\n"
                        ))
                        .unwrap_or_default()
                );
                let config = file(&yaml);
                let path = config.path().to_str().expect("path");
                let mut client = client(&server);
                match operation {
                    "plan" => {
                        let plan = client
                            .plan_actions_policy(
                                &Config::from_yaml_str(&yaml, "alias no-op").expect("config"),
                            )
                            .await
                            .expect("alias no-op plan");
                        assert!(plan.0.is_empty());
                        let observation = &plan.3[&7];
                        assert_eq!(observation.declared, "old");
                        assert_eq!(observation.canonical, "new");
                        assert_eq!(observation.visibility.as_deref(), Some("internal"));
                    }
                    "security-diff" => assert!(!client
                        .diff_security(path)
                        .await
                        .expect("alias security match")),
                    "dry-run" => client.sync(path, true).await.expect("alias preview no-op"),
                    _ => client.sync(path, false).await.expect("alias apply no-op"),
                }
                inventory.assert_async().await;
                workflow.assert_async().await;
                admission.assert_async().await;
                members.assert_async().await;
                patch_old.assert_async().await;
                patch_new.assert_async().await;
                policy_write.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn organization_permission_expansion_precedes_dependent_repo_writes() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":1,"name":"r","private":false}]),
        )
        .await;
        let _org = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let _repo = get(
            &mut server,
            "/repos/o/r/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let _put_org = record(
            &mut server,
            &writes,
            "PUT",
            "/orgs/o/actions/permissions/workflow",
        )
        .await;
        let _put_repo = record(
            &mut server,
            &writes,
            "PUT",
            "/repos/o/r/actions/permissions/workflow",
        )
        .await;
        let config = Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\nrepos:\n- name: r\n  actions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\n", "test").expect("config");
        let client = client(&server);
        let plan = client.plan_actions_policy(&config).await.expect("plan");
        let pending = client
            .apply_actions_policy(plan, false)
            .await
            .expect("apply organization");
        assert_eq!(
            *writes.lock().expect("lock"),
            ["PUT /orgs/o/actions/permissions/workflow"]
        );
        client
            .apply_repo_actions(&pending, "r", RepoPolicyStage::SettingsApplied, false)
            .await
            .expect("apply repository after settings");
        assert_eq!(
            *writes.lock().expect("lock"),
            [
                "PUT /orgs/o/actions/permissions/workflow",
                "PUT /repos/o/r/actions/permissions/workflow"
            ]
        );
    }

    #[tokio::test]
    async fn archived_repository_policy_is_written_only_after_unarchive() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":1,"name":"r","private":true,"archived":true}]),
        )
        .await;
        let _repo = get(
            &mut server,
            "/repos/o/r",
            json!({"id":1,"name":"r","private":true,"visibility":"private","archived":true}),
        )
        .await;
        let _defaults = get(
            &mut server,
            "/repos/o/r/actions/permissions/workflow",
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let _unarchive = record(&mut server, &writes, "PATCH", "/repos/o/r").await;
        let _policy = record(
            &mut server,
            &writes,
            "PUT",
            "/repos/o/r/actions/permissions/workflow",
        )
        .await;
        let config = file("org: o\nrepos:\n- name: r\n  settings: {archived: false}\n  actions: {default_workflow_permissions: read}\n");
        client(&server)
            .sync(config.path().to_str().expect("path"), false)
            .await
            .expect("sync");
        assert_eq!(
            *writes.lock().expect("lock"),
            [
                "PATCH /repos/o/r",
                "PUT /repos/o/r/actions/permissions/workflow"
            ]
        );
    }

    #[tokio::test]
    async fn missing_or_inaccessible_managed_repository_fails_closed_without_creation() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([]),
        )
        .await;
        // A scoped token can get this same 404 for an existing private repo.
        // Even another 404 cannot establish absence, so no creation is planned.
        let not_found = server
            .mock("GET", "/repos/o/new")
            .with_status(404)
            .expect(0)
            .create_async()
            .await;
        let post = server
            .mock("POST", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let put = server
            .mock("PUT", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let config = file("org: o\nrepos:\n- name: new\n  visibility: private\n  actions: {default_workflow_permissions: read}\n");
        let path = config.path().to_str().expect("path");
        let error = client(&server)
            .diff_security(path)
            .await
            .expect_err("unverifiable security guard");
        assert!(
            error.to_string().contains("missing or inaccessible"),
            "{error}"
        );
        let error = client(&server)
            .sync(path, false)
            .await
            .expect_err("no creation bypass");
        assert!(
            error.to_string().contains("Create the repository first"),
            "{error}"
        );
        not_found.assert_async().await;
        post.assert_async().await;
        put.assert_async().await;
    }

    #[tokio::test]
    async fn export_and_live_policy_lookup_preserve_case_insensitive_repo_intent() {
        let mut server = mockito::Server::new_async().await;
        let _live = get(
            &mut server,
            "/repos/o/Repo/actions/permissions/workflow",
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let declared = Config::from_yaml_str(
            "org: o\nrepos:\n- name: REPO\n  actions: {can_approve_pull_request_reviews: false}\n",
            "test",
        )
        .expect("declared");
        let mut remote =
            Config::from_yaml_str("org: o\nrepos:\n- name: Repo\n", "test").expect("live");
        let mut unread = Vec::new();
        client(&server)
            .populate_actions_policy(&mut remote, Some(&declared), &mut unread, None)
            .await
            .expect("live fields");
        assert_eq!(
            remote.repos[0]
                .actions
                .as_ref()
                .expect("actions")
                .can_approve_pull_request_reviews,
            Some(true)
        );
        preserve_declared_policy(&mut remote, Some(&declared));
        assert_eq!(remote.repos[0].actions, declared.repos[0].actions);
    }

    #[test]
    fn export_retains_declared_policy_for_a_missing_or_not_yet_created_repo() {
        let declared = Config::from_yaml_str("org: o\nrepos:\n- name: future\n  visibility: private\n  actions: {default_workflow_permissions: read}\n", "test").expect("declared");
        let mut remote = Config::from_yaml_str("org: o\n", "test").expect("empty inventory");
        preserve_declared_policy(&mut remote, Some(&declared));
        assert_eq!(remote.repos.len(), 1);
        assert_eq!(remote.repos[0].name, "future");
        assert_eq!(remote.repos[0].visibility.as_deref(), Some("private"));
        assert_eq!(remote.repos[0].actions, declared.repos[0].actions);
        Config::from_yaml_str(&serde_yaml::to_string(&remote).expect("export"), "export")
            .expect("preserved export loads");
    }

    #[tokio::test]
    async fn actual_export_round_trips_all_settings_of_a_retained_repository() {
        let mut server = mockito::Server::new_async().await;
        let _defaults = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let _teams = get(&mut server, "/orgs/o/teams?per_page=100", json!([])).await;
        let _repos = get(&mut server, "/orgs/o/repos?per_page=100", json!([])).await;
        let _members = get(&mut server, "/orgs/o/members?per_page=100", json!([])).await;
        let text = "org: o\nrepos:\n- name: pending\n  visibility: private\n  actions: {default_workflow_permissions: read}\n  settings:\n    delete_branch_on_merge: true\n    description: |\n      first line\n      second line\n    security_and_analysis:\n      secret_scanning: {status: enabled}\n  branch_protections:\n  - {pattern: main, enforce_admins: true, allow_deletions: false, allow_force_pushes: false}\n";
        let declared = Config::from_yaml_str(text, "declared").expect("declared config");
        let saved = file(text);
        let path = saved.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("actual export");
        let exported = Config::from_file_with_defaults(path, None).expect("reload written YAML");
        assert_eq!(exported.repos.len(), 1);
        assert_eq!(exported.repos[0].settings, declared.repos[0].settings);
        assert_eq!(exported.repos[0].actions, declared.repos[0].actions);
        assert_eq!(exported.repos[0].visibility, declared.repos[0].visibility);
        assert_eq!(
            exported.repos[0].branch_protections,
            declared.repos[0].branch_protections
        );
    }

    #[tokio::test]
    async fn visibility_transitions_without_private_flag_are_guarded_or_fail_verification() {
        for target in ["public", "internal"] {
            for visibility in [Some("private"), None, Some("unknown")] {
                let mut server = mockito::Server::new_async().await;
                let _admission_inventory = get(
                    &mut server,
                    "/orgs/o/repos?type=all&per_page=100",
                    json!([{"id":7,"name":"r","private":true}]),
                )
                .await;
                let mut metadata = json!({"id":7,"name":"r","full_name":"o/r","archived":false});
                if let Some(visibility) = visibility {
                    metadata["visibility"] = json!(visibility);
                }
                let _metadata = server
                    .mock("GET", "/repos/o/r")
                    .with_body(metadata.to_string())
                    .create_async()
                    .await;
                let admission = server
                    .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
                    .with_body(r#"{"enabled_repositories":"all"}"#)
                    .expect(if visibility == Some("private") { 2 } else { 0 })
                    .create_async()
                    .await;
                let patch = server
                    .mock("PATCH", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let config = file(&format!(
                    "org: o\nrepos:\n- name: r\n  settings: {{visibility: {target}}}\n"
                ));
                let path = config.path().to_str().expect("path");
                assert!(client(&server).diff_security(path).await.is_err());
                assert!(client(&server).sync(path, false).await.is_err());
                admission.assert_async().await;
                patch.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn selected_canonical_repository_rejects_non_private_creation_intent_on_its_alias() {
        for visibility in ["public", "internal"] {
            let mut server = mockito::Server::new_async().await;
            let metadata = json!({"id":7,"name":"new","full_name":"o/new","private":true,"visibility":"private","archived":false});
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([metadata.clone()]),
            )
            .await;
            let _old = get(&mut server, "/repos/o/old", metadata.clone()).await;
            let _new = get(&mut server, "/repos/o/new", metadata).await;
            let put = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let patch = server
                .mock("PATCH", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let config = file(&format!("org: o\nactions:\n  default_workflow_permissions: read\n  can_approve_pull_request_reviews: false\n  self_hosted_runners: {{enabled_repositories: selected, selected_repositories: [new]}}\nrepos:\n- name: old\n  visibility: {visibility}\n"));
            let path = config.path().to_str().expect("path");
            let error = client(&server)
                .diff_security(path)
                .await
                .expect_err("alias conflict");
            assert!(
                error
                    .to_string()
                    .contains(&format!("top-level visibility is {visibility}")),
                "{error}"
            );
            assert!(client(&server)
                .sync(path, false)
                .await
                .expect_err("alias conflict")
                .to_string()
                .contains(&format!("top-level visibility is {visibility}")));
            put.assert_async().await;
            patch.assert_async().await;
        }
    }

    #[tokio::test]
    async fn ordinary_diff_refuses_internal_or_unreadable_runner_selections() {
        for visibility in [Some("private"), Some("internal"), None] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
            let extra_inventory = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_status(403)
                .expect(0)
                .create_async()
                .await;
            let _runners = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners",
                json!({"enabled_repositories":"selected"}),
            )
            .await;
            let _selected = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
                json!({"total_count":1,"repositories":[{"id":7,"name":"r"}]}),
            )
            .await;
            let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: selected, selected_repositories: [r]}}\n");
            let path = saved.path().to_str().expect("path");
            client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect("baseline export");
            fixture[3].remove_async().await;
            let _shared = server.mock("GET", "/orgs/o/repos?per_page=100").with_status(if visibility.is_some() {200} else {403}).with_body(json!([{"id":7,"name":"r","private":true,"visibility":visibility,"archived":false}]).to_string()).create_async().await;
            fixture[5].remove_async().await;
            let _detail = get(&mut server, "/repos/o/r", json!({"id":7,"name":"r","private":true,"visibility":visibility.unwrap_or("private")})).await;
            let result = client(&server).diff(path).await;
            if visibility.is_none() {
                assert!(result.is_err(), "unread shared inventory cannot match");
            } else {
                assert_eq!(
                    result.expect("ordinary comparison"),
                    visibility != Some("private")
                );
            }
            extra_inventory.assert_async().await;
        }
    }

    #[tokio::test]
    async fn ordinary_diff_reports_ambiguous_runner_group_names_instead_of_matching_the_first() {
        let mut server = mockito::Server::new_async().await;
        let _fixture = export_fixture(&mut server, "r").await;
        let _groups = get(
            &mut server,
            "/orgs/o/actions/runner-groups?per_page=100",
            json!({"total_count":2,"runner_groups":[
                {"id":1,"name":"Default","inherited":false,"allows_public_repositories":false},
                {"id":2,"name":"Default","allows_public_repositories":true,"inherited":true}
            ]}),
        )
        .await;
        let saved = file("org: o\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: []}\n");
        let path = saved.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("preserved export");
        assert!(client(&server)
            .diff(path)
            .await
            .expect("ordinary unresolved ambiguity"));
        assert!(client(&server)
            .diff_security(path)
            .await
            .expect_err("security ambiguity")
            .to_string()
            .contains("exactly one existing group; found 2"));
        let declared = Config::from_file_with_defaults(path, None).expect("declared");
        let mut remote = declared.clone();
        let mut unread = Vec::new();
        client(&server)
            .populate_actions_policy(&mut remote, Some(&declared), &mut unread, None)
            .await
            .expect("ordinary read");
        assert!(unread
            .iter()
            .any(|s| s.contains("exactly one existing group; found 2")));
    }

    #[tokio::test]
    async fn ordinary_diff_keeps_live_runner_removal_visible_before_planned_publication() {
        let mut server = mockito::Server::new_async().await;
        let _fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"r","private":true,"visibility":"private"}]),
        )
        .await;
        let _runners = get(
            &mut server,
            "/orgs/o/actions/permissions/self-hosted-runners",
            json!({"enabled_repositories":"selected"}),
        )
        .await;
        let _selected = get(
            &mut server,
            "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
            json!({"total_count":1,"repositories":[{"id":7,"name":"r"}]}),
        )
        .await;
        let saved = file("org: o\nactions:\n  default_workflow_permissions: read\n  can_approve_pull_request_reviews: false\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: []}\n");
        let path = saved.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("baseline export");
        let mut declared = Config::from_file_with_defaults(path, None).expect("declared");
        declared.repos[0].settings.insert(
            "visibility".into(),
            serde_yaml::Value::String("public".into()),
        );
        std::fs::write(path, serde_yaml::to_string(&declared).expect("config YAML"))
            .expect("save declaration");
        let plan = client(&server)
            .plan_actions_policy(&declared)
            .await
            .expect("removal before publication is supported");
        assert!(plan.0.iter().any(
            |p| p.url.ends_with("/self-hosted-runners/repositories") && p.method == Method::PUT
        ));
        let mut remote = declared.clone();
        let mut unread = Vec::new();
        client(&server)
            .populate_actions_policy(&mut remote, Some(&declared), &mut unread, None)
            .await
            .expect("ordinary read");
        assert!(
            unread.is_empty(),
            "safe live selection must not be hidden: {unread:?}"
        );
        assert_eq!(
            remote
                .actions
                .as_ref()
                .expect("actions")
                .self_hosted_runners
                .as_ref()
                .expect("live admission")
                .selected_repositories,
            ["r"]
        );
        assert!(client(&server)
            .diff(path)
            .await
            .expect("ordinary diff shows removal"));
    }

    #[tokio::test]
    async fn internal_visibility_survives_actual_export_and_matching_ordinary_diff() {
        for inventory_has_visibility in [true, false] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture_visibility(&mut server, "r", false, "internal").await;
            fixture[3].remove_async().await; // Replace the fixture inventory.
            let mut inventory = json!({"id":7,"name":"r","private":true,"archived":false});
            if inventory_has_visibility {
                inventory["visibility"] = json!("internal");
            }
            let _inventory = server
                .mock("GET", "/orgs/o/repos?per_page=100")
                .with_body(json!([inventory]).to_string())
                .create_async()
                .await;
            let saved = file("org: o\nrepos:\n- name: r\n  visibility: internal\n");
            let path = saved.path().to_str().expect("path");
            client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect("actual internal export");
            let exported =
                Config::from_file_with_defaults(path, None).expect("reload actual export");
            assert_eq!(exported.repos[0].visibility.as_deref(), Some("internal"));
            assert!(!client(&server)
                .diff(path)
                .await
                .expect("matching internal visibility"));
        }
    }

    #[tokio::test]
    async fn export_does_not_guess_private_when_internal_visibility_cannot_be_distinguished() {
        let mut server = mockito::Server::new_async().await;
        let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
        fixture[3].remove_async().await; // Inventory after access/defaults/teams.
        fixture[5].remove_async().await; // Detail after members.
        let _inventory = server
            .mock("GET", "/orgs/o/repos?per_page=100")
            .with_body(r#"[{"name":"r","private":true}]"#)
            .create_async()
            .await;
        let _detail = server
            .mock("GET", "/repos/o/r")
            .with_body(r#"{"id":7,"name":"r","private":true,"archived":false}"#)
            .create_async()
            .await;
        let text = "org: o\nrepos:\n- name: r\n  visibility: internal\n";
        let saved = file(text);
        let path = saved.path().to_str().expect("path");
        assert!(client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect_err("unverifiable private/internal visibility")
            .to_string()
            .contains("cannot verify live repository visibility"));
        assert_eq!(
            std::fs::read_to_string(path).expect("original config"),
            text
        );
        assert!(client(&server).diff(path).await.is_err());
    }

    #[tokio::test]
    async fn workflow_permission_increases_wait_for_successful_visibility_narrowing() {
        for (live_visibility, visibility_setting) in [
            ("public", "visibility: private"),
            ("public", "private: true"),
            ("internal", "private: true"),
        ] {
            for wanted in [
                "default_workflow_permissions: write",
                "can_approve_pull_request_reviews: true",
            ] {
                for status in [204, 403] {
                    let mut server = mockito::Server::new_async().await;
                    let _inventory = get(&mut server, "/orgs/o/repos?type=all&per_page=100", json!([{"id":7,"name":"r","private":live_visibility != "public","visibility":live_visibility,"archived":false}])).await;
                    let _detail = get(&mut server, "/repos/o/r", json!({"id":7,"name":"r","full_name":"o/r","private":live_visibility != "public","visibility":live_visibility,"archived":false})).await;
                    let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                    let _held = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                    let writes = Arc::new(Mutex::new(Vec::new()));
                    let events = Arc::clone(&writes);
                    let expected = if live_visibility == "internal"
                        || visibility_setting.starts_with("visibility:")
                    {
                        json!({"visibility":"private"})
                    } else {
                        json!({"private":true})
                    };
                    let patch = server
                        .mock("PATCH", "/repos/o/r")
                        .match_body(mockito::Matcher::Json(expected))
                        .with_status(status)
                        .with_body_from_request(move |_| {
                            events.lock().expect("writes").push("narrow".to_string());
                            Vec::new()
                        })
                        .expect(1)
                        .create_async()
                        .await;
                    let events = Arc::clone(&writes);
                    let token = server
                        .mock("PUT", "/repos/o/r/actions/permissions/workflow")
                        .with_status(204)
                        .with_body_from_request(move |_| {
                            events.lock().expect("writes").push("workflow".to_string());
                            Vec::new()
                        })
                        .expect(usize::from(status == 204))
                        .create_async()
                        .await;
                    let config = file(&format!("org: o\nrepos:\n- name: r\n  settings: {{{visibility_setting}}}\n  actions: {{{wanted}}}\n"));
                    let result = client(&server)
                        .sync(config.path().to_str().expect("path"), false)
                        .await;
                    if status == 204 {
                        result.expect("narrow before increasing permissions");
                        assert_eq!(*writes.lock().expect("writes"), ["narrow", "workflow"]);
                    } else {
                        assert!(result.is_err());
                        assert_eq!(*writes.lock().expect("writes"), ["narrow"]);
                    }
                    patch.assert_async().await;
                    token.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn inherited_permission_expansion_requires_prior_visibility_narrowing() {
        for visibility in ["public", "internal", "private"] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = get(&mut server, "/orgs/o/repos?type=all&per_page=100", json!([{"id":7,"name":"r","private":visibility != "public","visibility":visibility,"archived":false}])).await;
            let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
            let _held = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
            let _detail = get(&mut server, "/repos/o/r", json!({"id":7,"name":"r","private":visibility != "public","visibility":visibility,"archived":false})).await;
            let config = Config::from_yaml_str("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\nrepos:\n- name: r\n  settings: {visibility: private}\n  actions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\n", "config").expect("config");
            let result = client(&server).plan_actions_policy(&config).await;
            if visibility == "private" {
                result.expect("already private remains supported");
            } else {
                assert!(result
                    .expect_err("parent inheritance cannot bypass the restriction stage")
                    .to_string()
                    .contains("narrow visibility in a separate sync"));
            }
        }
    }

    #[tokio::test]
    async fn contradictory_visibility_cannot_replace_config_or_skip_effective_approval() {
        for (private, visibility) in [(true, "public"), (false, "private"), (false, "internal")] {
            let mut server = mockito::Server::new_async().await;
            let _public = server
                .mock("GET", "/orgs/o/repos?type=public&per_page=100")
                .match_header("authorization", mockito::Matcher::Missing)
                .with_body("[]")
                .create_async()
                .await;
            let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
            fixture[3].remove_async().await;
            let row = json!({"id":7,"name":"r","private":private,"visibility":visibility,"archived":false});
            let _inventory = server
                .mock("GET", "/orgs/o/repos?per_page=100")
                .with_body(json!([row.clone()]).to_string())
                .create_async()
                .await;
            let _security_inventory = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_body(json!([row]).to_string())
                .create_async()
                .await;
            let _org = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let text = "org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\nrepos:\n- name: r\n  visibility: private\n";
            let saved = file(text);
            let path = saved.path().to_str().expect("path");
            assert!(client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect_err("conflicting inventory")
                .to_string()
                .contains("inconsistent live visibility"));
            assert_eq!(
                std::fs::read_to_string(path).expect("original config"),
                text
            );
            assert!(client(&server)
                .diff_security(path)
                .await
                .expect_err("cannot silently exclude contradictory public scope")
                .to_string()
                .contains("inconsistent live visibility"));
        }
    }

    #[tokio::test]
    async fn creation_admission_readback_tracks_ids_through_this_syncs_repository_rename() {
        use std::sync::atomic::{AtomicBool, Ordering};
        for outcome in ["same_id", "changed_id", "new_name_selected"] {
            let mut server = mockito::Server::new_async().await;
            let _old = get(&mut server, "/repos/o/old", json!({"id":7,"name":"old","full_name":"o/old","private":true,"visibility":"private","archived":false})).await;
            let _missing = server
                .mock("GET", "/repos/o/fresh")
                .with_status(404)
                .expect(3)
                .create_async()
                .await;
            let _created = server.mock("GET", "/repos/o/fresh").with_body(r#"{"id":9,"name":"fresh","full_name":"o/fresh","private":false,"visibility":"public","archived":false}"#).expect(usize::from(outcome == "same_id")).create_async().await;
            let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
            let _mode = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners",
                json!({"enabled_repositories":"selected"}),
            )
            .await;
            let renamed = Arc::new(AtomicBool::new(false));
            let inventory_name = Arc::clone(&renamed);
            let _inventory = server.mock("GET", "/orgs/o/repos?type=all&per_page=100").with_body_from_request(move |_| {
                json!([{"id":7,"name":if inventory_name.load(Ordering::SeqCst) {"renamed"} else {"old"},"private":true,"visibility":"private","archived":false}]).to_string().into_bytes()
            }).create_async().await;
            let events = Arc::new(Mutex::new(Vec::new()));
            let renamed_read = Arc::clone(&renamed);
            let read_events = Arc::clone(&events);
            let _selected = server.mock("GET", "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100").with_body_from_request(move |_| {
                let renamed = renamed_read.load(Ordering::SeqCst);
                if renamed { read_events.lock().expect("events").push("readback".to_string()); }
                json!({"total_count":1,"repositories":[{"id":if renamed && outcome == "changed_id" {8} else {7},"name":if renamed {if outcome == "new_name_selected" {"fresh"} else {"renamed"}} else {"old"}}]}).to_string().into_bytes()
            }).expect(2).create_async().await;
            let renamed_write = Arc::clone(&renamed);
            let write_events = Arc::clone(&events);
            let _rename = server
                .mock("PATCH", "/repos/o/old")
                .with_status(204)
                .with_body_from_request(move |_| {
                    renamed_write.store(true, Ordering::SeqCst);
                    write_events
                        .lock()
                        .expect("events")
                        .push("rename".to_string());
                    Vec::new()
                })
                .expect(1)
                .create_async()
                .await;
            let create_events = Arc::clone(&events);
            let post = server
                .mock("POST", "/orgs/o/repos")
                .with_status(201)
                .with_body_from_request(move |_| {
                    create_events
                        .lock()
                        .expect("events")
                        .push("create".to_string());
                    Vec::new()
                })
                .expect(usize::from(outcome == "same_id"))
                .create_async()
                .await;
            let config = file("org: o\nactions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: [old]}\nrepos:\n- name: old\n  settings: {name: renamed}\n- name: fresh\n  visibility: public\n");
            let result = client(&server)
                .sync(config.path().to_str().expect("path"), false)
                .await;
            if outcome == "same_id" {
                result.expect("this sync renamed the same admitted identity");
                assert_eq!(
                    *events.lock().expect("events"),
                    ["rename", "readback", "create"]
                );
            } else {
                let error = result
                    .expect_err("identity drift or unsafe new name")
                    .to_string();
                assert!(
                    error.contains("live runner-admission readback")
                        || error.contains("inventory identity"),
                    "{error}"
                );
                assert_eq!(*events.lock().expect("events"), ["rename", "readback"]);
            }
            post.assert_async().await;
        }
    }

    #[tokio::test]
    async fn public_security_snapshot_normalizes_raw_serde_legacy_policy_before_comparing() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"r","private":true,"visibility":"private","archived":false}]),
        )
        .await;
        let read = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":false})).await;
        let raw: Config = serde_yaml::from_str(
            "org: o\nrepos:\n- name: r\n  settings: {default_workflow_permissions: read}\n",
        )
        .expect("unchecked Serde input");
        assert!(raw.repos[0].actions.is_none());
        assert!(client(&server)
            .diff_security_config(&raw)
            .await
            .expect("legacy policy is drift, not a match"));
        read.assert_async().await;
        let invalid: Config = serde_yaml::from_str(
            "org: o\nrepos:\n- name: r\n  settings: {default_workflow_permissions: invalid}\n",
        )
        .expect("unchecked invalid field");
        assert!(client(&server)
            .diff_security_config(&invalid)
            .await
            .expect_err("checked snapshot rejects invalid legacy policy")
            .to_string()
            .contains("invalid legacy workflow-token policy"));
    }

    #[tokio::test]
    async fn actual_export_keeps_visibility_restrictions_before_retained_permission_increases() {
        for (live_visibility, restriction) in [
            ("public", "visibility: private"),
            ("public", "visibility: internal"),
            ("public", "private: true"),
            ("internal", "visibility: private"),
            ("internal", "private: true"),
        ] {
            for permission in [
                "default_workflow_permissions: write",
                "can_approve_pull_request_reviews: true",
            ] {
                for declares_org_defaults in [false, true] {
                    let mut server = mockito::Server::new_async().await;
                    let fixture =
                        export_fixture_visibility(&mut server, "r", false, live_visibility).await;
                    fixture[usize::from(live_visibility != "public")]
                        .remove_async()
                        .await;
                    let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                    let _inventory = get(&mut server, "/orgs/o/repos?type=all&per_page=100", json!([{"id":7,"name":"r","private":live_visibility != "public","visibility":live_visibility,"archived":false}])).await;
                    let writes = Arc::new(Mutex::new(Vec::new()));
                    let _narrow = record(&mut server, &writes, "PATCH", "/repos/o/r").await;
                    let _workflow = record(
                        &mut server,
                        &writes,
                        "PUT",
                        "/repos/o/r/actions/permissions/workflow",
                    )
                    .await;
                    let org = if declares_org_defaults {
                        "actions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\n"
                    } else {
                        ""
                    };
                    let saved = file(&format!("org: o\n{org}repos:\n- name: r\n  settings: {{{restriction}}}\n  actions: {{{permission}}}\n"));
                    let path = saved.path().to_str().expect("path");
                    client(&server)
                        .generate_config_and_write(path, false)
                        .await
                        .expect("export declared permission intent");
                    let exported =
                        Config::from_file_with_defaults(path, None).expect("reload actual export");
                    assert_eq!(
                        exported.repos[0].visibility.as_deref(),
                        Some(live_visibility),
                        "top-level creation visibility still records live state"
                    );
                    assert!(exported.repos[0].settings.contains_key(
                        if restriction.starts_with("private:") {
                            "private"
                        } else {
                            "visibility"
                        }
                    ));
                    client(&server)
                        .sync(path, false)
                        .await
                        .expect("apply exported declaration");
                    assert_eq!(*writes.lock().expect("writes"), ["PATCH /repos/o/r", "PUT /repos/o/r/actions/permissions/workflow"], "export must preserve the visibility restriction that precedes the retained permission increase");
                }
            }
        }
    }

    #[tokio::test]
    async fn actions_disable_precedes_permission_increases_directly_and_after_export() {
        for permission in [
            "default_workflow_permissions: write",
            "can_approve_pull_request_reviews: true",
        ] {
            for export in [false, true] {
                for status in [204, 403] {
                    let mut server = mockito::Server::new_async().await;
                    let fixture = export_fixture(&mut server, "r").await;
                    fixture[0].remove_async().await;
                    let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                    let _inventory = get(
                        &mut server,
                        "/orgs/o/repos?type=all&per_page=100",
                        json!([{"id":7,"name":"r","private":false}]),
                    )
                    .await;
                    let _enabled = get(
                        &mut server,
                        "/repos/o/r/actions/permissions",
                        json!({"enabled":true}),
                    )
                    .await;
                    let writes = Arc::new(Mutex::new(Vec::new()));
                    let disabled_events = Arc::clone(&writes);
                    let disable = server
                        .mock("PUT", "/repos/o/r/actions/permissions")
                        .match_body(mockito::Matcher::Json(json!({"enabled":false})))
                        .with_status(status)
                        .with_body_from_request(move |_| {
                            disabled_events
                                .lock()
                                .expect("events")
                                .push("disable".to_string());
                            Vec::new()
                        })
                        .expect(1)
                        .create_async()
                        .await;
                    let workflow_events = Arc::clone(&writes);
                    let workflow = server
                        .mock("PUT", "/repos/o/r/actions/permissions/workflow")
                        .with_status(204)
                        .with_body_from_request(move |_| {
                            workflow_events
                                .lock()
                                .expect("events")
                                .push("workflow".to_string());
                            Vec::new()
                        })
                        .expect(usize::from(status == 204))
                        .create_async()
                        .await;
                    let saved = file(&format!("org: o\nrepos:\n- name: r\n  settings: {{enabled: false}}\n  actions: {{{permission}}}\n"));
                    let path = saved.path().to_str().expect("path");
                    if export {
                        client(&server)
                            .generate_config_and_write(path, false)
                            .await
                            .expect("export");
                        assert!(actions_disabled(
                            &Config::from_file_with_defaults(path, None)
                                .expect("reload")
                                .repos[0]
                        )
                        .expect("Boolean"));
                    }
                    let result = client(&server).sync(path, false).await;
                    assert_eq!(
                        result.is_ok(),
                        status == 204,
                        "{permission}, export={export}: {result:?}"
                    );
                    assert_eq!(
                        *writes.lock().expect("events"),
                        if status == 204 {
                            vec!["disable", "workflow"]
                        } else {
                            vec!["disable"]
                        }
                    );
                    disable.assert_async().await;
                    workflow.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn converged_visibility_prerequisites_survive_export_and_later_public_drift() {
        for (visibility, setting) in [
            ("private", "visibility: private"),
            ("internal", "visibility: internal"),
            ("private", "private: true"),
        ] {
            for org_only in [false, true] {
                for permission in [
                    "default_workflow_permissions: write",
                    "can_approve_pull_request_reviews: true",
                ] {
                    let mut server = mockito::Server::new_async().await;
                    let fixture =
                        export_fixture_visibility(&mut server, "r", false, visibility).await;
                    // Repository policies may expand under this live ceiling;
                    // organization-only policies expand from the fixture's read ceiling.
                    let _ceiling = if !org_only {
                        fixture[1].remove_async().await;
                        Some(get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await)
                    } else {
                        None
                    };
                    let (org, repo) = if org_only {
                        (format!("actions: {{default_workflow_permissions: {}, can_approve_pull_request_reviews: {}}}\n", if permission.starts_with("default") {"write"} else {"read"}, !permission.starts_with("default")), String::new())
                    } else {
                        (String::new(), format!("  actions: {{{permission}}}\n"))
                    };
                    let saved = file(&format!(
                        "org: o\n{org}repos:\n- name: r\n  settings: {{{setting}}}\n{repo}"
                    ));
                    let path = saved.path().to_str().expect("path");
                    client(&server)
                        .generate_config_and_write(path, false)
                        .await
                        .expect("export converged restriction");
                    let exported = Config::from_file_with_defaults(path, None).expect("reload");
                    assert!(requested_visibility(&exported.repos[0])
                        .expect("restriction")
                        .is_some());
                    fixture[5].remove_async().await;
                    let _public = get(
                        &mut server,
                        "/repos/o/r",
                        json!({"id":7,"name":"r","private":false}),
                    )
                    .await;
                    let _inventory = get(
                        &mut server,
                        "/orgs/o/repos?type=all&per_page=100",
                        json!([{"id":7,"name":"r","private":false}]),
                    )
                    .await;
                    let patch = server
                        .mock("PATCH", "/repos/o/r")
                        .with_status(403)
                        .expect(usize::from(!org_only))
                        .create_async()
                        .await;
                    let put = server
                        .mock("PUT", mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await;
                    assert!(
                        client(&server).sync(path, false).await.is_err(),
                        "refused restriction must block retained permission increase"
                    );
                    patch.assert_async().await;
                    put.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn organization_expansion_requires_verified_prior_actions_disablement() {
        for permission in [
            "default_workflow_permissions: write, can_approve_pull_request_reviews: false",
            "default_workflow_permissions: read, can_approve_pull_request_reviews: true",
        ] {
            for export in [false, true] {
                for (status, enabled) in [
                    (200, json!(false)),
                    (200, json!(true)),
                    (200, json!(null)),
                    (200, json!("false")),
                    (403, json!(false)),
                ] {
                    let mut server = mockito::Server::new_async().await;
                    let _fixture = export_fixture(&mut server, "r").await;
                    let _inventory = get(
                        &mut server,
                        "/orgs/o/repos?type=all&per_page=100",
                        json!([{"id":7,"name":"r","private":false}]),
                    )
                    .await;
                    let verified = status == 200 && enabled == false;
                    let read = server
                        .mock("GET", "/repos/o/r/actions/permissions")
                        .with_status(status)
                        .with_body(json!({"enabled":enabled}).to_string())
                        .expect(if verified { 2 } else { 1 })
                        .create_async()
                        .await;
                    let put = server
                        .mock("PUT", mockito::Matcher::Any)
                        .with_status(204)
                        .expect(if verified { 1 } else { 0 })
                        .create_async()
                        .await;
                    let saved = file(&format!("org: o\nactions: {{{permission}}}\nrepos:\n- name: r\n  settings: {{enabled: false}}\n"));
                    let path = saved.path().to_str().expect("path");
                    if export {
                        client(&server)
                            .generate_config_and_write(path, false)
                            .await
                            .expect("export organization prerequisite");
                        assert!(actions_disabled(
                            &Config::from_file_with_defaults(path, None)
                                .expect("reload")
                                .repos[0]
                        )
                        .expect("Boolean"));
                    }
                    let result = client(&server).sync(path, false).await;
                    assert_eq!(
                        result.is_ok(),
                        verified,
                        "{permission}, {status}, export={export}: {result:?}"
                    );
                    read.assert_async().await;
                    put.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn organization_disable_dependency_follows_verified_alias_and_unarchive_on_export() {
        let mut server = mockito::Server::new_async().await;
        let _fixture = export_fixture_state(&mut server, "new", true).await;
        let _alias = get(
            &mut server,
            "/repos/o/old",
            json!({"id":7,"name":"new","full_name":"o/new","private":false,"archived":true}),
        )
        .await;
        let saved = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: false}\nrepos:\n- name: old\n  settings: {enabled: false, archived: false}\n");
        let path = saved.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("actual alias export");
        let exported = Config::from_file_with_defaults(path, None).expect("reload");
        assert_eq!(exported.repos.len(), 1);
        assert_eq!(exported.repos[0].name, "new");
        assert!(actions_disabled(&exported.repos[0]).expect("Boolean"));
        assert_eq!(
            archived(&exported.repos[0].settings, "new").expect("Boolean"),
            Some(false)
        );
    }

    #[tokio::test]
    async fn disablement_aliases_cannot_hide_a_canonical_unarchive_before_org_expansion() {
        for permission in [
            "default_workflow_permissions: write, can_approve_pull_request_reviews: false",
            "default_workflow_permissions: read, can_approve_pull_request_reviews: true",
        ] {
            for reverse in [false, true] {
                let mut server = mockito::Server::new_async().await;
                let _inventory = get(
                    &mut server,
                    "/orgs/o/repos?type=all&per_page=100",
                    json!([{"id":7,"name":"new","private":false,"archived":true}]),
                )
                .await;
                let state = json!({"id":7,"name":"new","full_name":"o/new","private":false,"archived":true});
                let _old = get(&mut server, "/repos/o/old", state.clone()).await;
                let _new = get(&mut server, "/repos/o/new", state).await;
                let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                let reads = server
                    .mock("GET", "/repos/o/new/actions/permissions")
                    .expect(0)
                    .create_async()
                    .await;
                let puts = server
                    .mock("PUT", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let patches = server
                    .mock("PATCH", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let mut rows = [
                    "- name: old\n  settings: {enabled: false}\n",
                    "- name: new\n  settings: {archived: false}\n",
                ];
                if reverse {
                    rows.reverse();
                }
                let saved = file(&format!(
                    "org: o\nactions: {{{permission}}}\nrepos:\n{}",
                    rows.concat()
                ));
                assert!(client(&server)
                    .sync(saved.path().to_str().expect("path"), false)
                    .await
                    .expect_err("canonical conflict before archive exemption")
                    .to_string()
                    .contains("same canonical repository"));
                reads.assert_async().await;
                puts.assert_async().await;
                patches.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn verified_disabled_dependency_that_stays_archived_keeps_its_exemption() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"new","private":false,"archived":true}]),
        )
        .await;
        let state =
            json!({"id":7,"name":"new","full_name":"o/new","private":false,"archived":true});
        let _old = get(&mut server, "/repos/o/old", state.clone()).await;
        let _new = get(&mut server, "/repos/o/new", state).await;
        let _org = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let reads = server
            .mock("GET", "/repos/o/new/actions/permissions")
            .expect(0)
            .create_async()
            .await;
        let put = server
            .mock("PUT", "/orgs/o/actions/permissions/workflow")
            .with_status(204)
            .expect(1)
            .create_async()
            .await;
        let patch = server
            .mock("PATCH", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let saved = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: false}\nrepos:\n- name: old\n  settings: {enabled: false}\n");
        client(&server)
            .sync(saved.path().to_str().expect("path"), false)
            .await
            .expect("verified archived identity remains inactive");
        reads.assert_async().await;
        put.assert_async().await;
        patch.assert_async().await;
    }

    #[tokio::test]
    async fn ordinary_diff_compares_retained_safeguards_with_observed_settings() {
        for (visibility, setting) in [
            ("private", "visibility: private"),
            ("internal", "visibility: internal"),
            ("private", "private: true"),
            ("public", "private: false"),
        ] {
            for (status, enabled, drift) in [
                (200, json!(false), false),
                (200, json!(true), true),
                (200, json!(null), true),
                (200, json!("false"), true),
                (403, json!(false), true),
            ] {
                let mut server = mockito::Server::new_async().await;
                let fixture = export_fixture_visibility(&mut server, "r", false, visibility).await;
                let offset = usize::from(visibility != "public");
                fixture[offset].remove_async().await;
                fixture[offset + 7].remove_async().await;
                let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                let _workflow = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                let read = server
                    .mock("GET", "/repos/o/r/actions/permissions")
                    .with_status(status)
                    .with_body(json!({"enabled":enabled}).to_string())
                    .expect(1)
                    .create_async()
                    .await;
                let saved = file(&format!("org: o\nrepos:\n- name: r\n  settings: {{{setting}, enabled: false}}\n  actions: {{default_workflow_permissions: write, can_approve_pull_request_reviews: true}}\n"));
                let path = saved.path().to_str().expect("path");
                client(&server)
                    .generate_config_and_write(path, false)
                    .await
                    .expect("actual export");
                // Public creation intent is imported normally; retain the runtime
                // alias too so this case exercises ordinary comparison directly.
                let mut exported = Config::from_file_with_defaults(path, None).expect("reload");
                if setting == "private: false" {
                    exported.repos[0]
                        .settings
                        .insert("private".into(), serde_yaml::Value::Bool(false));
                }
                assert_eq!(
                    client(&server)
                        .diff_config(&exported)
                        .await
                        .expect("resolved or explicitly unreadable comparison"),
                    drift,
                    "{visibility}, {setting}, {status}, enabled={enabled}"
                );
                read.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn ordinary_diff_does_not_treat_internal_as_converged_private_alias() {
        let mut server = mockito::Server::new_async().await;
        let _fixture = export_fixture_visibility(&mut server, "r", false, "internal").await;
        let saved = file(
            "org: o\nrepos:\n- name: r\n  visibility: internal\n  settings: {private: true}\n",
        );
        assert!(client(&server)
            .diff(saved.path().to_str().expect("path"))
            .await
            .expect("internal requires exact private narrowing"));
    }

    #[tokio::test]
    async fn retained_actions_controls_all_precede_workflow_increases_and_survive_export() {
        for (settings, endpoints) in [
            ("enabled: true, allowed_actions: local_only", vec![""]),
            ("allowed_actions: local_only", vec![""]),
            ("enabled: true, allowed_actions: selected, github_owned_allowed: false, verified_allowed: false, patterns_allowed: ['o/trusted@*']", vec!["", "/selected-actions"]),
            ("enabled: true, allowed_actions: selected, github_owned_allowed: true, verified_allowed: false, patterns_allowed: ['o/trusted@*']", vec!["", "/selected-actions"]),
            ("access_level: none", vec!["/access"]),
        ] {
            for permission in ["default_workflow_permissions: write", "can_approve_pull_request_reviews: true"] {
                for export in [false, true] {
                    for refuse in [false, true] {
                        let mut server = mockito::Server::new_async().await;
                        let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
                        fixture[0].remove_async().await;
                        fixture[1].remove_async().await;
                        let _access = get(&mut server, "/repos/o/r/actions/permissions/access", json!({"access_level":"user"})).await;
                        let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                        let _inventory = get(&mut server, "/orgs/o/repos?type=all&per_page=100", json!([{"id":7,"name":"r","private":true}])).await;
                        let _profile = get(&mut server, "/repos/o/r/actions/permissions", json!({"enabled":true,"allowed_actions":"all"})).await;
                        let _selection = get(&mut server, "/repos/o/r/actions/permissions/selected-actions", json!({"github_owned_allowed":true,"verified_allowed":true,"patterns_allowed":["*"]})).await;
                        let original = format!("org: o\nrepos:\n- name: r\n  settings: {{{settings}}}\n  actions: {{{permission}}}\n");
                        let declared = Config::from_yaml_str(&original, "declared").expect("config");
                        let events = Arc::new(Mutex::new(Vec::new()));
                        let mut mocks = Vec::new();
                        for (index, endpoint) in endpoints.iter().enumerate() {
                            let observed = Arc::clone(&events);
                            let path = format!("/repos/o/r/actions/permissions{endpoint}");
                            let mut body = serde_json::Map::new();
                            for (key, suffix) in ACTIONS_SETTING_FIELDS {
                                if suffix == *endpoint {
                                    if let Some(value) = declared.repos[0].settings.get(key) {body.insert(key.into(), serde_json::to_value(value).expect("field"));}
                                }
                            }
                            if endpoint.is_empty() {body.entry("enabled".to_string()).or_insert(json!(true));}
                            mocks.push(server.mock("PUT", path.as_str()).match_body(mockito::Matcher::Json(serde_json::Value::Object(body))).with_status(if refuse && index == endpoints.len()-1 {403} else {204}).with_body_from_request(move |request| {
                                observed.lock().expect("events").push(request.path().to_string()); Vec::new()
                            }).expect(1).create_async().await);
                        }
                        let observed = Arc::clone(&events);
                        let workflow = server.mock("PUT", "/repos/o/r/actions/permissions/workflow").with_status(204).with_body_from_request(move |request| { observed.lock().expect("events").push(request.path().to_string()); Vec::new() }).expect(usize::from(!refuse)).create_async().await;
                        let saved = file(&original);let path = saved.path().to_str().expect("path");
                        if export {
                            client(&server).generate_config_and_write(path, false).await.expect("actual export");
                            let exported = Config::from_file_with_defaults(path, None).expect("reload");
                            for (key, value) in &declared.repos[0].settings {assert_eq!(exported.repos[0].settings.get(key), Some(value), "retained {key}");}
                        }
                        let result = client(&server).sync(path, false).await;
                        assert_eq!(result.is_ok(), !refuse, "{settings}, {permission}, export={export}: {result:?}");
                        let mut expected: Vec<_> = endpoints.iter().map(|suffix| format!("/repos/o/r/actions/permissions{suffix}")).collect();
                        if !refuse {expected.push("/repos/o/r/actions/permissions/workflow".into());}
                        assert_eq!(*events.lock().expect("events"), expected);
                        for mock in mocks {mock.assert_async().await;} workflow.assert_async().await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn org_expansion_requires_the_complete_declared_actions_profile_to_converge_first() {
        for permission in [
            "default_workflow_permissions: write, can_approve_pull_request_reviews: false",
            "default_workflow_permissions: read, can_approve_pull_request_reviews: true",
        ] {
            for outcome in [
                "matching",
                "reordered",
                "mode_drift",
                "pattern_drift",
                "unreadable",
                "malformed",
                "omitted",
            ] {
                let mut server = mockito::Server::new_async().await;
                let _fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
                let _inventory = get(
                    &mut server,
                    "/orgs/o/repos?type=all&per_page=100",
                    json!([{"id":7,"name":"r","private":true}]),
                )
                .await;
                let _permissions = server.mock("GET", "/repos/o/r/actions/permissions").with_status(if outcome == "unreadable" {403} else {200}).with_body(json!({"enabled":true,"allowed_actions":if outcome == "mode_drift" {"all"} else {"selected"}}).to_string()).create_async().await;
                let patterns = match outcome {
                    "pattern_drift" => json!(["*"]),
                    "malformed" => json!([true]),
                    "reordered" => json!(["o/b@*", "o/a@*", "o/a@*"]),
                    _ => json!(["o/a@*", "o/b@*"]),
                };
                let _selected = get(&mut server, "/repos/o/r/actions/permissions/selected-actions", if outcome == "omitted" {json!({})} else {json!({"github_owned_allowed":false,"verified_allowed":false,"patterns_allowed":patterns})}).await;
                let converged = matches!(outcome, "matching" | "reordered");
                let puts = server
                    .mock("PUT", mockito::Matcher::Any)
                    .with_status(204)
                    .expect(if converged { 1 } else { 0 })
                    .create_async()
                    .await;
                let saved = file(&format!("org: o\nactions: {{{permission}}}\nrepos:\n- name: r\n  settings: {{enabled: true, allowed_actions: selected, github_owned_allowed: false, verified_allowed: false, patterns_allowed: ['o/a@*', 'o/b@*']}}\n"));
                let result = client(&server)
                    .sync(saved.path().to_str().expect("path"), false)
                    .await;
                assert_eq!(result.is_ok(), converged, "{outcome}: {result:?}");
                puts.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn ordinary_diff_reads_the_complete_retained_actions_profile_after_export() {
        for outcome in [
            "matching",
            "reordered",
            "mode_drift",
            "pattern_drift",
            "unreadable",
            "malformed",
            "omitted",
        ] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
            fixture[1].remove_async().await;
            fixture[8].remove_async().await;
            let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
            let _workflow = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
            let _permissions = server.mock("GET", "/repos/o/r/actions/permissions").with_status(if outcome == "unreadable" {403} else {200}).with_body(json!({"enabled":true,"allowed_actions":if outcome == "mode_drift" {"all"} else {"selected"}}).to_string()).create_async().await;
            let patterns = match outcome {
                "pattern_drift" => json!(["*"]),
                "malformed" => json!(true),
                "reordered" => json!(["o/b@*", "o/a@*", "o/a@*"]),
                _ => json!(["o/a@*", "o/b@*"]),
            };
            let _selected = get(&mut server, "/repos/o/r/actions/permissions/selected-actions", if outcome == "omitted" {json!({})} else {json!({"github_owned_allowed":false,"verified_allowed":false,"patterns_allowed":patterns})}).await;
            let saved = file("org: o\nrepos:\n- name: r\n  settings: {visibility: private, enabled: true, allowed_actions: selected, github_owned_allowed: false, verified_allowed: false, patterns_allowed: ['o/a@*', 'o/b@*'], access_level: none}\n  actions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\n");
            let path = saved.path().to_str().expect("path");
            client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect("actual export");
            assert_eq!(
                client(&server)
                    .diff(path)
                    .await
                    .expect("compare live profile"),
                !matches!(outcome, "matching" | "reordered"),
                "{outcome}"
            );
        }
    }

    #[tokio::test]
    async fn pattern_support_is_checked_before_creation_and_unarchive_including_dry_run() {
        for lifecycle in ["create", "unarchive"] {
            for plan_name in ["enterprise", "team", "unknown"] {
                for dry_run in [false, true] {
                    let mut server = mockito::Server::new_async().await;
                    let fixture =
                        export_fixture_visibility(&mut server, "r", true, "private").await;
                    fixture.last().expect("plan").remove_async().await;
                    let create = lifecycle == "create";
                    let mut metadata = Vec::new();
                    if create {
                        fixture[5].remove_async().await;
                        metadata.push(
                            server
                                .mock("GET", "/repos/o/r")
                                .with_status(404)
                                .expect(1)
                                .create_async()
                                .await,
                        );
                        metadata.push(server.mock("GET", "/repos/o/r").with_body(json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false}).to_string()).expect(usize::from(plan_name == "enterprise" && !dry_run)).create_async().await);
                    }
                    let events = Arc::new(Mutex::new(Vec::new()));
                    let observed = Arc::clone(&events);
                    let supported = plan_name == "enterprise";
                    let plan = server.mock("GET", "/orgs/o").with_body(json!({"id":1,"login":"o","type":"Organization","plan":{"name":plan_name}}).to_string()).with_body_from_request(move |_| {
                        observed.lock().expect("events").push("plan");
                        json!({"id":1,"login":"o","type":"Organization","plan":{"name":plan_name}}).to_string().into_bytes()
                    }).expect(1).create_async().await;
                    let _root = get(
                        &mut server,
                        "/repos/o/r/actions/permissions",
                        json!({"enabled":true,"allowed_actions":"selected"}),
                    )
                    .await;
                    let _selected = get(
                        &mut server,
                        "/repos/o/r/actions/permissions/selected-actions",
                        json!({"patterns_allowed":["o/trusted@*"]}),
                    )
                    .await;
                    let observed = Arc::clone(&events);
                    let post = server
                        .mock("POST", "/orgs/o/repos")
                        .with_status(201)
                        .with_body_from_request(move |_| {
                            observed.lock().expect("events").push("create");
                            Vec::new()
                        })
                        .expect(usize::from(create && supported && !dry_run))
                        .create_async()
                        .await;
                    let observed = Arc::clone(&events);
                    let patch = server
                        .mock("PATCH", "/repos/o/r")
                        .match_body(mockito::Matcher::Json(json!({"archived":false})))
                        .with_status(204)
                        .with_body_from_request(move |_| {
                            observed.lock().expect("events").push("unarchive");
                            Vec::new()
                        })
                        .expect(usize::from(!create && supported && !dry_run))
                        .create_async()
                        .await;
                    let puts = server
                        .mock("PUT", mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await;
                    let archive = if create { "" } else { "archived: false, " };
                    let saved = file(&format!("org: o\nrepos:\n- name: r\n  visibility: private\n  settings: {{{archive}allowed_actions: selected, patterns_allowed: ['o/trusted@*']}}\n"));
                    let result = client(&server)
                        .sync(saved.path().to_str().expect("path"), dry_run)
                        .await;
                    assert_eq!(
                        result.is_ok(),
                        supported,
                        "{lifecycle}, {plan_name}, dry_run={dry_run}: {result:?}"
                    );
                    assert_eq!(
                        *events.lock().expect("events"),
                        if !supported || dry_run {
                            vec!["plan"]
                        } else if create {
                            vec!["plan", "create"]
                        } else {
                            vec!["plan", "unarchive"]
                        }
                    );
                    plan.assert_async().await;
                    post.assert_async().await;
                    patch.assert_async().await;
                    puts.assert_async().await;
                    for mock in metadata {
                        mock.assert_async().await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn public_creation_reuses_verified_plan_and_still_reads_repository_settings() {
        let mut server = mockito::Server::new_async().await;
        let events = Arc::new(Mutex::new(Vec::new()));
        let missing = server
            .mock("GET", "/repos/o/r")
            .with_status(404)
            .expect(2)
            .create_async()
            .await;
        let current = server.mock("GET", "/repos/o/r").with_body(json!({"id":7,"name":"r","full_name":"o/r","private":false,"visibility":"public","archived":false}).to_string()).expect(1).create_async().await;
        let _admission = get(
            &mut server,
            "/orgs/o/actions/permissions/self-hosted-runners",
            json!({"enabled_repositories":"none"}),
        )
        .await;
        let observed = Arc::clone(&events);
        let plan = server
            .mock("GET", "/orgs/o")
            .with_body_from_request(move |_| {
                observed.lock().expect("events").push("plan");
                br#"{"id":1,"login":"o","type":"Organization","plan":{"name":"enterprise"}}"#
                    .to_vec()
            })
            .expect(1)
            .create_async()
            .await;
        let repeated = server
            .mock("GET", "/orgs/o")
            .with_status(503)
            .expect(0)
            .create_async()
            .await;
        let observed = Arc::clone(&events);
        let post = server
            .mock("POST", "/orgs/o/repos")
            .match_body(mockito::Matcher::Json(
                json!({"name":"r","visibility":"public"}),
            ))
            .with_status(201)
            .with_body_from_request(move |_| {
                observed.lock().expect("events").push("create");
                Vec::new()
            })
            .expect(1)
            .create_async()
            .await;
        let observed = Arc::clone(&events);
        let root = server
            .mock("GET", "/repos/o/r/actions/permissions")
            .with_body_from_request(move |_| {
                observed.lock().expect("events").push("permissions");
                br#"{"enabled":true,"allowed_actions":"selected"}"#.to_vec()
            })
            .expect(1)
            .create_async()
            .await;
        let observed = Arc::clone(&events);
        let selected = server
            .mock("GET", "/repos/o/r/actions/permissions/selected-actions")
            .with_body_from_request(move |_| {
                observed.lock().expect("events").push("patterns");
                br#"{"patterns_allowed":["o/trusted@*"]}"#.to_vec()
            })
            .expect(1)
            .create_async()
            .await;
        let observed = Arc::clone(&events);
        let patch = server
            .mock("PATCH", "/repos/o/r")
            .match_body(mockito::Matcher::Json(json!({"visibility":"private"})))
            .with_status(204)
            .with_body_from_request(move |_| {
                observed.lock().expect("events").push("private");
                Vec::new()
            })
            .expect(1)
            .create_async()
            .await;
        let puts = server
            .mock("PUT", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let saved = file("org: o\nrepos:\n- name: r\n  visibility: public\n  settings: {visibility: private, allowed_actions: selected, patterns_allowed: ['o/trusted@*']}\n");
        client(&server)
            .sync(saved.path().to_str().expect("path"), false)
            .await
            .expect("verified plan survives a later plan outage");
        assert_eq!(
            *events.lock().expect("events"),
            vec!["plan", "create", "permissions", "patterns", "private"]
        );
        for mock in [
            missing, current, plan, repeated, post, root, selected, patch, puts,
        ] {
            mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn public_creation_with_nonpublic_pattern_target_is_rejected_before_post() {
        for dry_run in [false, true] {
            let mut server = mockito::Server::new_async().await;
            let _missing = server
                .mock("GET", "/repos/o/r")
                .with_status(404)
                .create_async()
                .await;
            let _plan = get(
                &mut server,
                "/orgs/o",
                json!({"id":1,"login":"o","type":"Organization","plan":{"name":"team"}}),
            )
            .await;
            let _admission = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners",
                json!({"enabled_repositories":"none"}),
            )
            .await;
            let writes = server
                .mock("POST", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved = file("org: o\nrepos:\n- name: r\n  visibility: public\n  settings: {visibility: private, allowed_actions: selected, patterns_allowed: ['o/trusted@*']}\n");
            let error = client(&server)
                .sync(saved.path().to_str().expect("path"), dry_run)
                .await
                .expect_err("effective nonpublic target needs Enterprise before creation");
            assert!(error.to_string().contains("verified Enterprise"), "{error}");
            writes.assert_async().await;
        }
    }

    #[tokio::test]
    async fn access_validation_uses_private_flag_when_visibility_is_omitted_before_activation() {
        for archived in [false, true] {
            for level in ["none", "organization", "user", "enterprise"] {
                for dry_run in [false, true] {
                    let mut server = mockito::Server::new_async().await;
                    let _repo = server.mock("GET", "/repos/o/r").with_body(json!({"id":7,"name":"r","full_name":"o/r","private":false,"archived":archived}).to_string()).create_async().await;
                    let reads = server
                        .mock("GET", "/repos/o/r/actions/permissions/access")
                        .with_status(404)
                        .expect(0)
                        .create_async()
                        .await;
                    let patch = server
                        .mock("PATCH", "/repos/o/r")
                        .match_body(mockito::Matcher::Json(json!({"archived":false})))
                        .with_status(204)
                        .expect(usize::from(level == "none" && archived && !dry_run))
                        .create_async()
                        .await;
                    let sharing = server
                        .mock("PUT", "/repos/o/r/actions/permissions/access")
                        .with_status(403)
                        .expect(0)
                        .create_async()
                        .await;
                    let saved = file(&format!("org: o\nrepos:\n- name: r\n  settings: {{archived: false, access_level: {level}}}\n"));
                    let result = client(&server)
                        .sync(saved.path().to_str().expect("path"), dry_run)
                        .await;
                    assert_eq!(
                        result.is_ok(),
                        level == "none",
                        "archived={archived}, {level}, dry_run={dry_run}: {result:?}"
                    );
                    if let Err(error) = result {
                        assert!(error.to_string().contains("public"), "{error}");
                    }
                    reads.assert_async().await;
                    patch.assert_async().await;
                    sharing.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn omitted_visibility_still_allows_explicit_narrowing_before_workflow_sharing() {
        for target in [
            "visibility: private",
            "private: true",
            "visibility: internal",
        ] {
            let mut server = mockito::Server::new_async().await;
            let _repo = server
                .mock("GET", "/repos/o/r")
                .with_body(
                    r#"{"id":7,"name":"r","full_name":"o/r","private":false,"archived":true}"#,
                )
                .create_async()
                .await;
            let reads = server
                .mock("GET", "/repos/o/r/actions/permissions/access")
                .with_status(404)
                .expect(0)
                .create_async()
                .await;
            let events = Arc::new(Mutex::new(Vec::new()));
            let observed = Arc::clone(&events);
            let unarchive = server
                .mock("PATCH", "/repos/o/r")
                .match_body(mockito::Matcher::Json(json!({"archived":false})))
                .with_status(204)
                .with_body_from_request(move |_| {
                    observed.lock().expect("events").push("unarchive");
                    Vec::new()
                })
                .expect(1)
                .create_async()
                .await;
            let desired = match target {
                "private: true" => json!({"private":true}),
                "visibility: internal" => json!({"visibility":"internal"}),
                _ => json!({"visibility":"private"}),
            };
            let observed = Arc::clone(&events);
            let visibility = server
                .mock("PATCH", "/repos/o/r")
                .match_body(mockito::Matcher::Json(desired))
                .with_status(204)
                .with_body_from_request(move |_| {
                    observed.lock().expect("events").push("visibility");
                    Vec::new()
                })
                .expect(1)
                .create_async()
                .await;
            let observed = Arc::clone(&events);
            let sharing = server
                .mock("PUT", "/repos/o/r/actions/permissions/access")
                .match_body(mockito::Matcher::Json(
                    json!({"access_level":"organization"}),
                ))
                .with_status(204)
                .with_body_from_request(move |_| {
                    observed.lock().expect("events").push("sharing");
                    Vec::new()
                })
                .expect(1)
                .create_async()
                .await;
            let saved = file(&format!("org: o\nrepos:\n- name: r\n  settings: {{archived: false, {target}, access_level: organization}}\n"));
            client(&server)
                .sync(saved.path().to_str().expect("path"), false)
                .await
                .expect("narrow before applying sharing");
            assert_eq!(
                *events.lock().expect("events"),
                vec!["unarchive", "visibility", "sharing"]
            );
            for mock in [reads, unarchive, visibility, sharing] {
                mock.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn unknown_or_malformed_visibility_cannot_activate_workflow_sharing() {
        for state in [
            json!({}),
            json!({"private":"false"}),
            json!({"private":null}),
            json!({"private":false,"visibility":"private"}),
        ] {
            for dry_run in [false, true] {
                let mut server = mockito::Server::new_async().await;
                let mut metadata = json!({"id":7,"name":"r","full_name":"o/r","archived":true});
                metadata
                    .as_object_mut()
                    .expect("repo")
                    .extend(state.as_object().expect("state").clone());
                let _repo = server
                    .mock("GET", "/repos/o/r")
                    .with_body(metadata.to_string())
                    .create_async()
                    .await;
                let reads = server
                    .mock("GET", "/repos/o/r/actions/permissions/access")
                    .with_status(200)
                    .with_body(r#"{"access_level":"organization"}"#)
                    .expect(0)
                    .create_async()
                    .await;
                let patches = server
                    .mock("PATCH", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let puts = server
                    .mock("PUT", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let saved = file("org: o\nrepos:\n- name: r\n  settings: {archived: false, access_level: organization}\n");
                client(&server)
                    .sync(saved.path().to_str().expect("path"), dry_run)
                    .await
                    .expect_err("unverified visibility cannot activate sharing");
                for mock in [reads, patches, puts] {
                    mock.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn unarchive_reuses_one_validated_access_observation_and_failure_leaves_it_archived() {
        for outcome in ["matching", "narrowing", "refused", "invalid"] {
            for dry_run in [false, true] {
                let mut server = mockito::Server::new_async().await;
                let fixture = export_fixture_visibility(&mut server, "r", true, "private").await;
                fixture[0].remove_async().await;
                fixture[1].remove_async().await;
                let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":false})).await;
                let _inventory = get(
                    &mut server,
                    "/orgs/o/repos?type=all&per_page=100",
                    json!([{"id":7,"name":"r","private":true,"archived":true}]),
                )
                .await;
                let success = matches!(outcome, "matching" | "narrowing");
                let events = Arc::new(Mutex::new(Vec::new()));
                let observed = Arc::clone(&events);
                let access = server.mock("GET", "/repos/o/r/actions/permissions/access").with_status(if outcome == "refused" {500} else {200}).with_body_from_request(move |_| {
                    observed.lock().expect("events").push("read");
                    json!({"access_level":match outcome {"matching"=>"none","narrowing"=>"user",_=>"invalid"}}).to_string().into_bytes()
                }).expect(1).create_async().await;
                let observed = Arc::clone(&events);
                let patch = server
                    .mock("PATCH", "/repos/o/r")
                    .match_body(mockito::Matcher::Json(json!({"archived":false})))
                    .with_status(204)
                    .with_body_from_request(move |_| {
                        observed.lock().expect("events").push("unarchive");
                        Vec::new()
                    })
                    .expect(usize::from(success && !dry_run))
                    .create_async()
                    .await;
                let observed = Arc::clone(&events);
                let restriction = server
                    .mock("PUT", "/repos/o/r/actions/permissions/access")
                    .match_body(mockito::Matcher::Json(json!({"access_level":"none"})))
                    .with_status(204)
                    .with_body_from_request(move |_| {
                        observed.lock().expect("events").push("restriction");
                        Vec::new()
                    })
                    .expect(usize::from(outcome == "narrowing" && !dry_run))
                    .create_async()
                    .await;
                let observed = Arc::clone(&events);
                let workflow = server
                    .mock("PUT", "/repos/o/r/actions/permissions/workflow")
                    .with_status(204)
                    .with_body_from_request(move |_| {
                        observed.lock().expect("events").push("workflow");
                        Vec::new()
                    })
                    .expect(usize::from(success && !dry_run))
                    .create_async()
                    .await;
                let saved = file("org: o\nrepos:\n- name: r\n  settings: {archived: false, access_level: none}\n  actions: {default_workflow_permissions: write}\n");
                let result = client(&server)
                    .sync(saved.path().to_str().expect("path"), dry_run)
                    .await;
                assert_eq!(
                    result.is_ok(),
                    success,
                    "{outcome}, dry_run={dry_run}: {result:?}"
                );
                assert_eq!(
                    *events.lock().expect("events"),
                    if !success || dry_run {
                        vec!["read"]
                    } else if outcome == "narrowing" {
                        vec!["read", "unarchive", "restriction", "workflow"]
                    } else {
                        vec!["read", "unarchive", "workflow"]
                    }
                );
                access.assert_async().await;
                patch.assert_async().await;
                restriction.assert_async().await;
                workflow.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn nonpublic_action_patterns_require_verified_enterprise_support_before_writes() {
        for live in ["public", "private", "internal"] {
            for target in [
                "visibility: private",
                "private: true",
                "visibility: internal",
            ] {
                for outcome in [
                    "enterprise",
                    "team",
                    "missing",
                    "wrong-org",
                    "bad-id",
                    "refused",
                ] {
                    for dry_run in [false, true] {
                        let mut server = mockito::Server::new_async().await;
                        let fixture =
                            export_fixture_visibility(&mut server, "r", false, live).await;
                        let private = live != "public";
                        fixture[usize::from(private)].remove_async().await;
                        if private {
                            fixture.last().expect("plan").remove_async().await;
                        }
                        let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":false})).await;
                        let _inventory = get(
                            &mut server,
                            "/orgs/o/repos?type=all&per_page=100",
                            json!([{"id":7,"name":"r","private":private,"visibility":live}]),
                        )
                        .await;
                        let _admission = get(
                            &mut server,
                            "/orgs/o/actions/permissions/self-hosted-runners",
                            json!({"enabled_repositories":"none"}),
                        )
                        .await;
                        let _root = get(
                            &mut server,
                            "/repos/o/r/actions/permissions",
                            json!({"enabled":true,"allowed_actions":"selected"}),
                        )
                        .await;
                        let _selected = get(
                            &mut server,
                            "/repos/o/r/actions/permissions/selected-actions",
                            json!({"patterns_allowed":["o/trusted@*"]}),
                        )
                        .await;
                        let mut profile = json!({"id":1,"login":"o","type":"Organization","plan":{"name":outcome}});
                        match outcome {
                            "missing" => {
                                profile.as_object_mut().expect("profile").remove("plan");
                            }
                            "wrong-org" => profile["login"] = json!("another"),
                            "bad-id" => profile["id"] = json!(0),
                            _ => {}
                        }
                        if matches!(outcome, "wrong-org" | "bad-id") {
                            profile["plan"]["name"] = json!("enterprise");
                        }
                        let plan = server
                            .mock("GET", "/orgs/o")
                            .with_status(if outcome == "refused" { 403 } else { 200 })
                            .with_body(profile.to_string())
                            .expect(1)
                            .create_async()
                            .await;
                        let supported = outcome == "enterprise";
                        let events = Arc::new(Mutex::new(Vec::new()));
                        let observed = Arc::clone(&events);
                        let patch_needed = match target {
                            "visibility: internal" => live != "internal",
                            "visibility: private" => live != "private",
                            _ => live != "private",
                        };
                        let patch = server
                            .mock("PATCH", "/repos/o/r")
                            .with_status(204)
                            .with_body_from_request(move |_| {
                                observed.lock().expect("events").push("visibility");
                                Vec::new()
                            })
                            .expect(usize::from(supported && !dry_run && patch_needed))
                            .create_async()
                            .await;
                        let observed = Arc::clone(&events);
                        let workflow = server
                            .mock("PUT", "/repos/o/r/actions/permissions/workflow")
                            .with_status(204)
                            .with_body_from_request(move |_| {
                                observed.lock().expect("events").push("workflow");
                                Vec::new()
                            })
                            .expect(usize::from(supported && !dry_run))
                            .create_async()
                            .await;
                        let selected = server
                            .mock("PUT", "/repos/o/r/actions/permissions/selected-actions")
                            .with_status(204)
                            .expect(0)
                            .create_async()
                            .await;
                        let saved = file(&format!("org: o\nrepos:\n- name: r\n  settings: {{{target}, allowed_actions: selected, patterns_allowed: ['o/trusted@*']}}\n  actions: {{default_workflow_permissions: write}}\n"));
                        let result = client(&server)
                            .sync(saved.path().to_str().expect("path"), dry_run)
                            .await;
                        assert_eq!(
                            result.is_ok(),
                            supported,
                            "{live}, {target}, {outcome}, dry_run={dry_run}: {result:?}"
                        );
                        if supported && !dry_run {
                            let expected = if patch_needed {
                                vec!["visibility", "workflow"]
                            } else {
                                vec!["workflow"]
                            };
                            assert_eq!(*events.lock().expect("events"), expected);
                        } else {
                            assert!(events.lock().expect("events").is_empty());
                        }
                        plan.assert_async().await;
                        patch.assert_async().await;
                        workflow.assert_async().await;
                        selected.assert_async().await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn pattern_scope_is_verified_for_org_expansion_and_diff_but_public_needs_no_plan() {
        for operation in ["org-expansion", "private-diff", "public-diff"] {
            let public = operation == "public-diff";
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture_visibility(
                &mut server,
                "r",
                false,
                if public { "public" } else { "private" },
            )
            .await;
            if !public {
                fixture.last().expect("plan").remove_async().await;
            }
            let plan = server
                .mock("GET", "/orgs/o")
                .with_body(
                    json!({"id":1,"login":"o","type":"Organization","plan":{"name":"team"}})
                        .to_string(),
                )
                .expect(usize::from(!public))
                .create_async()
                .await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":7,"name":"r","private":!public}]),
            )
            .await;
            let _root = get(
                &mut server,
                "/repos/o/r/actions/permissions",
                json!({"enabled":true,"allowed_actions":"selected"}),
            )
            .await;
            let _selected = get(
                &mut server,
                "/repos/o/r/actions/permissions/selected-actions",
                json!({"patterns_allowed":["o/trusted@*"]}),
            )
            .await;
            let writes = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let org = if operation == "org-expansion" {
                "actions: {default_workflow_permissions: write, can_approve_pull_request_reviews: false}\n"
            } else {
                ""
            };
            let saved = file(&format!("org: o\n{org}repos:\n- name: r\n  visibility: {}\n  settings: {{allowed_actions: selected, patterns_allowed: ['o/trusted@*']}}\n", if public {"public"} else {"private"}));
            let path = saved.path().to_str().expect("path");
            if operation == "org-expansion" {
                let error = client(&server)
                    .sync(path, false)
                    .await
                    .expect_err("unsupported private pattern cannot guard organization expansion");
                assert!(error.to_string().contains("verified Enterprise"), "{error}");
            } else {
                assert_eq!(client(&server).diff(path).await.expect("diff"), !public);
            }
            plan.assert_async().await;
            writes.assert_async().await;
        }
    }

    #[tokio::test]
    async fn diff_reuses_a_failed_access_observation_without_retrying() {
        for status in [200, 403] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
            fixture[0].remove_async().await;
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let observed = Arc::clone(&calls);
            let access = server
                .mock("GET", "/repos/o/r/actions/permissions/access")
                .with_status(status)
                .with_body_from_request(move |_| {
                    observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    br#"{"access_level":"invalid"}"#.to_vec()
                })
                .expect(1)
                .create_async()
                .await;
            let writes = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved = file("org: o\nrepos:\n- name: r\n  visibility: private\n  settings: {access_level: none}\n");
            assert!(client(&server)
                .diff(saved.path().to_str().expect("path"))
                .await
                .expect("unresolved access is drift"));
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            access.assert_async().await;
            writes.assert_async().await;
        }
    }

    #[tokio::test]
    async fn matching_authoritative_actions_settings_need_no_repository_write() {
        let mut server = mockito::Server::new_async().await;
        let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
        fixture[0].remove_async().await;
        let access = server
            .mock("GET", "/repos/o/r/actions/permissions/access")
            .with_body(json!({"access_level":"none"}).to_string())
            .expect(3)
            .create_async()
            .await;
        fixture[1].remove_async().await;
        fixture[8].remove_async().await;
        let _org = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let _workflow = get(
            &mut server,
            "/repos/o/r/actions/permissions/workflow",
            json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),
        )
        .await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"r","private":true}]),
        )
        .await;
        let root = server
            .mock("GET", "/repos/o/r/actions/permissions")
            .with_body(json!({"enabled":false,"allowed_actions":"selected"}).to_string())
            .expect(3)
            .create_async()
            .await;
        let selected = server.mock("GET", "/repos/o/r/actions/permissions/selected-actions").with_body(json!({"github_owned_allowed":false,"verified_allowed":false,"patterns_allowed":["o/a@*","o/b@*"]}).to_string()).expect(3).create_async().await;
        let puts = server
            .mock("PUT", mockito::Matcher::Any)
            .with_status(403)
            .expect(0)
            .create_async()
            .await;
        let saved = file("org: o\nrepos:\n- name: r\n  visibility: private\n  settings: {enabled: false, allowed_actions: selected, github_owned_allowed: false, verified_allowed: false, patterns_allowed: ['o/b@*', 'o/a@*', 'o/a@*'], access_level: none}\n  actions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\n");
        let path = saved.path().to_str().expect("path");
        for _ in 0..2 {
            client(&server)
                .sync(path, false)
                .await
                .expect("read access suffices for matching repository settings");
        }
        assert!(!client(&server)
            .diff(path)
            .await
            .expect("same authoritative comparison"));
        access.assert_async().await;
        root.assert_async().await;
        selected.assert_async().await;
        puts.assert_async().await;
    }

    #[tokio::test]
    async fn selected_mode_transition_does_not_require_a_premature_selected_actions_read() {
        for held_mode in ["all", "local_only", "omitted"] {
            for permission in [
                "default_workflow_permissions: write",
                "can_approve_pull_request_reviews: true",
            ] {
                for export in [false, true] {
                    for refusal in ["none", "mode", "selection"] {
                        let mut server = mockito::Server::new_async().await;
                        let fixture =
                            export_fixture_visibility(&mut server, "r", false, "private").await;
                        fixture[1].remove_async().await;
                        let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                        let _inventory = get(
                            &mut server,
                            "/orgs/o/repos?type=all&per_page=100",
                            json!([{"id":7,"name":"r","private":true}]),
                        )
                        .await;
                        let _permissions = get(
                            &mut server,
                            "/repos/o/r/actions/permissions",
                            if held_mode == "omitted" {
                                json!({"enabled":false})
                            } else {
                                json!({"enabled":true,"allowed_actions":held_mode})
                            },
                        )
                        .await;
                        // GitHub requires selected mode before this endpoint exists.
                        let premature = server
                            .mock("GET", "/repos/o/r/actions/permissions/selected-actions")
                            .with_status(403)
                            .expect(0)
                            .create_async()
                            .await;
                        let events = Arc::new(Mutex::new(Vec::new()));
                        let observed = Arc::clone(&events);
                        let mode = server
                            .mock("PUT", "/repos/o/r/actions/permissions")
                            .match_body(mockito::Matcher::Json(
                                json!({"enabled":true,"allowed_actions":"selected"}),
                            ))
                            .with_status(if refusal == "mode" { 403 } else { 204 })
                            .with_body_from_request(move |_| {
                                observed.lock().expect("events").push("mode");
                                Vec::new()
                            })
                            .expect(1)
                            .create_async()
                            .await;
                        let observed = Arc::clone(&events);
                        let selection = server.mock("PUT", "/repos/o/r/actions/permissions/selected-actions").match_body(mockito::Matcher::Json(json!({"github_owned_allowed":false,"verified_allowed":false,"patterns_allowed":["o/trusted@*"]}))).with_status(if refusal == "selection" {403} else {204}).with_body_from_request(move |_| {observed.lock().expect("events").push("selection");Vec::new()}).expect(usize::from(refusal != "mode")).create_async().await;
                        let observed = Arc::clone(&events);
                        let workflow = server
                            .mock("PUT", "/repos/o/r/actions/permissions/workflow")
                            .with_status(204)
                            .with_body_from_request(move |_| {
                                observed.lock().expect("events").push("workflow");
                                Vec::new()
                            })
                            .expect(usize::from(refusal == "none"))
                            .create_async()
                            .await;
                        let saved = file(&format!("org: o\nrepos:\n- name: r\n  settings: {{enabled: true, allowed_actions: selected, github_owned_allowed: false, verified_allowed: false, patterns_allowed: ['o/trusted@*']}}\n  actions: {{{permission}}}\n"));
                        let path = saved.path().to_str().expect("path");
                        if export {
                            client(&server)
                                .generate_config_and_write(path, false)
                                .await
                                .expect("export preserves transition");
                        }
                        if held_mode == "omitted" {
                            client(&server).sync(path, true).await.expect(
                                "preview can establish explicit mode from unknown prior state",
                            );
                            assert!(events.lock().expect("events").is_empty());
                        }
                        let result = client(&server).sync(path, false).await;
                        assert_eq!(
                            result.is_ok(),
                            refusal == "none",
                            "{held_mode}, {permission}, export={export}, {refusal}: {result:?}"
                        );
                        assert_eq!(
                            *events.lock().expect("events"),
                            match refusal {
                                "mode" => vec!["mode"],
                                "selection" => vec!["mode", "selection"],
                                _ => vec!["mode", "selection", "workflow"],
                            }
                        );
                        premature.assert_async().await;
                        mode.assert_async().await;
                        selection.assert_async().await;
                        workflow.assert_async().await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn organization_access_prerequisite_reconciles_inventory_and_detail_privacy() {
        for permission in [
            "default_workflow_permissions: write, can_approve_pull_request_reviews: false",
            "default_workflow_permissions: read, can_approve_pull_request_reviews: true",
        ] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":7,"name":"r","private":false}]),
            )
            .await;
            let _detail = get(
                &mut server,
                "/repos/o/r",
                json!({"id":7,"name":"r","private":true}),
            )
            .await;
            let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
            let access = server
                .mock("GET", "/repos/o/r/actions/permissions/access")
                .with_body(r#"{"access_level":"user"}"#)
                .expect(0)
                .create_async()
                .await;
            let puts = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved = file(&format!("org: o\nactions: {{{permission}}}\nrepos:\n- name: r\n  settings: {{access_level: none}}\n"));
            assert!(client(&server)
                .sync(saved.path().to_str().expect("path"), false)
                .await
                .expect_err("public inventory cannot hide private workflow sharing")
                .to_string()
                .contains("conflicting inventory and detail visibility"));
            access.assert_async().await;
            puts.assert_async().await;
        }
    }

    #[tokio::test]
    async fn mismatching_inventory_and_detail_never_precede_a_permission_increase() {
        for (private, visibility, _valid_public) in [
            (false, "public", true),
            (false, "private", false),
            (true, "public", false),
        ] {
            for org in [false, true] {
                for permission in [
                    "default_workflow_permissions: write",
                    "can_approve_pull_request_reviews: true",
                ] {
                    let mut server = mockito::Server::new_async().await;
                    let _inventory = get(
                    &mut server,
                    "/orgs/o/repos?type=all&per_page=100",
                    json!([{"id":7,"name":"r","private":true},{"id":8,"name":"s","private":true}]),
                )
                .await;
                    let _detail = get(
                        &mut server,
                        "/repos/o/r",
                        json!({"id":7,"name":"r","private":private,"visibility":visibility}),
                    )
                    .await;
                    let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":if org {"read"} else {"write"},"can_approve_pull_request_reviews":!org})).await;
                    let _workflow = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                    let puts = server
                        .mock("PUT", mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await;
                    let patch = server
                        .mock("PATCH", "/repos/o/r")
                        .with_status(403)
                        .expect(0)
                        .create_async()
                        .await;
                    let (organization, repository) = if org {
                        (format!("actions: {{default_workflow_permissions: {}, can_approve_pull_request_reviews: {}}}\n", if permission.starts_with("default") {"write"} else {"read"}, !permission.starts_with("default")), String::new())
                    } else {
                        (String::new(), format!("  actions: {{{permission}}}\n"))
                    };
                    let saved = file(&format!("org: o\n{organization}repos:\n- name: r\n  settings: {{visibility: private}}\n{repository}- name: s\n"));
                    assert!(client(&server)
                        .sync(saved.path().to_str().expect("path"), false)
                        .await
                        .is_err());
                    puts.assert_async().await;
                    patch.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn runner_membership_id_conflicts_are_unresolved_across_all_readers() {
        for (inventory, selected, valid) in [
            (
                json!([{"id":7,"name":"r","private":true}]),
                json!({"id":8,"name":"r"}),
                false,
            ),
            (
                json!([{"id":7,"name":"r","private":true}]),
                json!({"id":7,"name":"other"}),
                false,
            ),
            (
                json!([{"id":7,"name":"r","private":true},{"id":8,"name":"R","private":true}]),
                json!({"id":7,"name":"r"}),
                false,
            ),
            (
                json!([{"id":7,"name":"r","private":true},{"id":8,"name":"s","private":true}]),
                json!({"id":8,"name":"r"}),
                false,
            ),
            (
                json!([{"id":7,"name":"r","private":true}]),
                json!({"id":7,"name":"R"}),
                true,
            ),
        ] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
            fixture[3].remove_async().await;
            let _shared = get(&mut server, "/orgs/o/repos?per_page=100", inventory.clone()).await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                inventory,
            )
            .await;
            let _mode = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners",
                json!({"enabled_repositories":"selected"}),
            )
            .await;
            let _selected = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
                json!({"total_count":1,"repositories":[selected]}),
            )
            .await;
            let puts = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let patches = server
                .mock("PATCH", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: selected, selected_repositories: [r]}}\nrepos:\n- name: r\n  visibility: private\n");
            let path = saved.path().to_str().expect("path");
            let config = Config::from_file_with_defaults(path, None).expect("config");
            assert_eq!(
                client(&server).plan_actions_policy(&config).await.is_ok(),
                valid
            );
            assert_eq!(
                client(&server).diff_security_config(&config).await.is_ok(),
                valid
            );
            assert_eq!(client(&server).sync(path, false).await.is_ok(), valid);
            let ordinary = client(&server).diff(path).await;
            if valid {
                assert!(!ordinary.expect("valid identity matches"));
            } else {
                assert!(ordinary.unwrap_or(true), "unverified identity cannot match");
            }
            puts.assert_async().await;
            patches.assert_async().await;
        }
    }

    #[tokio::test]
    async fn identity_verification_still_permits_removal_of_a_held_public_selection() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"public","private":false}]),
        )
        .await;
        let _org = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let _mode = get(
            &mut server,
            "/orgs/o/actions/permissions/self-hosted-runners",
            json!({"enabled_repositories":"selected"}),
        )
        .await;
        let _selected = get(
            &mut server,
            "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
            json!({"total_count":1,"repositories":[{"id":7,"name":"public"}]}),
        )
        .await;
        let remove = server
            .mock(
                "PUT",
                "/orgs/o/actions/permissions/self-hosted-runners/repositories",
            )
            .match_body(mockito::Matcher::Json(
                json!({"selected_repository_ids":[]}),
            ))
            .with_status(204)
            .expect(1)
            .create_async()
            .await;
        let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: selected, selected_repositories: []}}\n");
        client(&server)
            .sync(saved.path().to_str().expect("path"), false)
            .await
            .expect("remove unsafe held admission");
        remove.assert_async().await;
    }

    #[tokio::test]
    async fn admission_operations_do_not_mix_replacement_inventory_snapshots() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for operation in ["plan", "security", "sync", "ordinary"] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
            fixture[3].remove_async().await;
            let root_reads = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&root_reads);
            let _root = server.mock("GET", "/orgs/o/repos?per_page=100").with_body_from_request(move |_| {counter.fetch_add(1, Ordering::SeqCst);json!([{"id":7,"name":"r","private":true,"visibility":"private","archived":false}]).to_string().into_bytes()}).create_async().await;
            let security_reads = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&security_reads);
            let _inventory = server.mock("GET", "/orgs/o/repos?type=all&per_page=100").with_body_from_request(move |_| {
                let number = counter.fetch_add(1, Ordering::SeqCst);
                json!([{"id":if operation == "ordinary" || number > 0 {8} else {7},"name":"r","private":true,"visibility":"private","archived":false}]).to_string().into_bytes()
            }).create_async().await;
            let _mode = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners",
                json!({"enabled_repositories":"selected"}),
            )
            .await;
            let _selected = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
                json!({"total_count":1,"repositories":[{"id":8,"name":"r"}]}),
            )
            .await;
            let puts = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: selected, selected_repositories: [r]}}\nrepos:\n- name: r\n  visibility: private\n");
            let path = saved.path().to_str().expect("path");
            let config = Config::from_file_with_defaults(path, None).expect("config");
            match operation {
                "plan" => assert!(client(&server).plan_actions_policy(&config).await.is_err()),
                "security" => assert!(client(&server).diff_security_config(&config).await.is_err()),
                "sync" => assert!(client(&server).sync(path, false).await.is_err()),
                _ => assert!(client(&server)
                    .diff(path)
                    .await
                    .expect("unresolved membership cannot match")),
            }
            assert_eq!(
                security_reads.load(Ordering::SeqCst),
                usize::from(operation != "ordinary"),
                "one runner inventory in {operation}"
            );
            assert_eq!(
                root_reads.load(Ordering::SeqCst),
                usize::from(operation == "ordinary"),
                "ordinary diff reuses its initial authenticated inventory"
            );
            puts.assert_async().await;
        }
    }

    #[tokio::test]
    async fn publication_only_guard_binds_detail_id_and_name_to_its_admission_snapshot() {
        for (id, name) in [(7, "other"), (8, "r")] {
            let mut server = mockito::Server::new_async().await;
            let _detail = get(
                &mut server,
                "/repos/o/r",
                json!({"id":7,"name":"r","private":true}),
            )
            .await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                json!([{"id":id,"name":name,"private":true}]),
            )
            .await;
            let mode = server
                .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
                .with_body(r#"{"enabled_repositories":"selected"}"#)
                .expect(0)
                .create_async()
                .await;
            let patch = server
                .mock("PATCH", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved = file("org: o\nrepos:\n- name: r\n  settings: {visibility: public}\n");
            assert!(client(&server)
                .sync(saved.path().to_str().expect("path"), false)
                .await
                .expect_err("publication identity must share the inventory")
                .to_string()
                .contains("publication identity conflicts"));
            mode.assert_async().await;
            patch.assert_async().await;
        }
    }

    #[tokio::test]
    async fn enterprise_workflow_access_can_be_declared_or_revoked_after_export() {
        for held in ["none", "enterprise"] {
            for desired in ["none", "enterprise"] {
                for export in [false, true] {
                    let mut server = mockito::Server::new_async().await;
                    let fixture =
                        export_fixture_visibility(&mut server, "r", false, "private").await;
                    fixture[0].remove_async().await;
                    fixture[1].remove_async().await;
                    let _access = get(
                        &mut server,
                        "/repos/o/r/actions/permissions/access",
                        json!({"access_level":held}),
                    )
                    .await;
                    let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                    let _inventory = get(
                        &mut server,
                        "/orgs/o/repos?type=all&per_page=100",
                        json!([{"id":7,"name":"r","private":true}]),
                    )
                    .await;
                    let events = Arc::new(Mutex::new(Vec::new()));
                    let observed = Arc::clone(&events);
                    let access = server
                        .mock("PUT", "/repos/o/r/actions/permissions/access")
                        .match_body(mockito::Matcher::Json(json!({"access_level":desired})))
                        .with_status(204)
                        .with_body_from_request(move |_| {
                            observed.lock().expect("events").push("access");
                            Vec::new()
                        })
                        .expect(usize::from(held != desired))
                        .create_async()
                        .await;
                    let observed = Arc::clone(&events);
                    let workflow = server
                        .mock("PUT", "/repos/o/r/actions/permissions/workflow")
                        .with_status(204)
                        .with_body_from_request(move |_| {
                            observed.lock().expect("events").push("workflow");
                            Vec::new()
                        })
                        .expect(1)
                        .create_async()
                        .await;
                    let saved = file(&format!("org: o\nrepos:\n- name: r\n  settings: {{access_level: {desired}}}\n  actions: {{default_workflow_permissions: write}}\n"));
                    let path = saved.path().to_str().expect("path");
                    if export {
                        client(&server)
                            .generate_config_and_write(path, false)
                            .await
                            .expect("valid Enterprise access export");
                    }
                    client(&server)
                        .sync(path, false)
                        .await
                        .expect("apply or retain valid Enterprise setting");
                    assert_eq!(
                        *events.lock().expect("events"),
                        if held == desired {
                            vec!["workflow"]
                        } else {
                            vec!["access", "workflow"]
                        }
                    );
                    access.assert_async().await;
                    workflow.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn imported_enterprise_access_remains_valid_for_matching_diff_and_sync() {
        let mut server = mockito::Server::new_async().await;
        let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
        fixture[0].remove_async().await;
        let _access = get(
            &mut server,
            "/repos/o/r/actions/permissions/access",
            json!({"access_level":"enterprise"}),
        )
        .await;
        let puts = server
            .mock("PUT", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let saved = file("org: o\nrepos:\n- name: r\n  visibility: private\n");
        let path = saved.path().to_str().expect("path");
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("import Enterprise value");
        assert_eq!(
            Config::from_file_with_defaults(path, None)
                .expect("reload")
                .repos[0]
                .settings["access_level"]
                .as_str(),
            Some("enterprise")
        );
        assert!(!client(&server)
            .diff(path)
            .await
            .expect("matching Enterprise diff"));
        client(&server)
            .sync(path, false)
            .await
            .expect("matching Enterprise sync");
        puts.assert_async().await;
    }

    #[tokio::test]
    async fn desired_runner_selection_requires_positive_unique_id_and_name() {
        for inventory in [
            json!([{"id":7,"name":"r","private":true},{"id":7,"name":"other","private":false}]),
            json!([{"id":7,"name":"r","private":true},{"id":7,"name":"other","private":true}]),
            json!([{"id":0,"name":"r","private":true}]),
        ] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = get(
                &mut server,
                "/orgs/o/repos?type=all&per_page=100",
                inventory,
            )
            .await;
            let _mode = get(
                &mut server,
                "/orgs/o/actions/permissions/self-hosted-runners",
                json!({"enabled_repositories":"none"}),
            )
            .await;
            let puts = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: selected, selected_repositories: [r]}}\n");
            let path = saved.path().to_str().expect("path");
            let config = Config::from_file_with_defaults(path, None).expect("config");
            assert!(client(&server)
                .plan_actions_policy(&config)
                .await
                .expect_err("desired ID cannot be ambiguous")
                .to_string()
                .contains("inventory identity"));
            assert!(client(&server).diff_security_config(&config).await.is_err());
            assert!(client(&server).sync(path, false).await.is_err());
            puts.assert_async().await;
        }
    }

    #[tokio::test]
    async fn narrowing_public_visibility_applies_explicit_access_before_workflow_increase() {
        for (restriction, patch_body) in [
            ("visibility: private", json!({"visibility":"private"})),
            ("private: true", json!({"private":true})),
            ("visibility: internal", json!({"visibility":"internal"})),
        ] {
            for permission in [
                "default_workflow_permissions: write",
                "can_approve_pull_request_reviews: true",
            ] {
                for export in [false, true] {
                    if export && restriction != "visibility: private" {
                        continue;
                    }
                    for refusal in ["none", "visibility", "access"] {
                        let mut server = mockito::Server::new_async().await;
                        let fixture = export_fixture(&mut server, "r").await;
                        fixture[0].remove_async().await;
                        let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                        let _inventory = get(
                            &mut server,
                            "/orgs/o/repos?type=all&per_page=100",
                            json!([{"id":7,"name":"r","private":false}]),
                        )
                        .await;
                        let premature = server
                            .mock("GET", "/repos/o/r/actions/permissions/access")
                            .with_status(404)
                            .expect(0)
                            .create_async()
                            .await;
                        let events = Arc::new(Mutex::new(Vec::new()));
                        let observed = Arc::clone(&events);
                        let patch = server
                            .mock("PATCH", "/repos/o/r")
                            .match_body(mockito::Matcher::Json(patch_body.clone()))
                            .with_status(if refusal == "visibility" { 403 } else { 204 })
                            .with_body_from_request(move |_| {
                                observed.lock().expect("events").push("visibility");
                                Vec::new()
                            })
                            .expect(1)
                            .create_async()
                            .await;
                        let observed = Arc::clone(&events);
                        let access = server
                            .mock("PUT", "/repos/o/r/actions/permissions/access")
                            .match_body(mockito::Matcher::Json(json!({"access_level":"none"})))
                            .with_status(if refusal == "access" { 403 } else { 204 })
                            .with_body_from_request(move |_| {
                                observed.lock().expect("events").push("access");
                                Vec::new()
                            })
                            .expect(usize::from(refusal != "visibility"))
                            .create_async()
                            .await;
                        let observed = Arc::clone(&events);
                        let workflow = server
                            .mock("PUT", "/repos/o/r/actions/permissions/workflow")
                            .with_status(204)
                            .with_body_from_request(move |_| {
                                observed.lock().expect("events").push("workflow");
                                Vec::new()
                            })
                            .expect(usize::from(refusal == "none"))
                            .create_async()
                            .await;
                        let saved = file(&format!("org: o\nrepos:\n- name: r\n  settings: {{{restriction}, access_level: none}}\n  actions: {{{permission}}}\n"));
                        let path = saved.path().to_str().expect("path");
                        if export {
                            client(&server)
                                .generate_config_and_write(path, false)
                                .await
                                .expect("retain narrowing and sharing restriction");
                        }
                        let result = client(&server).sync(path, false).await;
                        assert_eq!(
                            result.is_ok(),
                            refusal == "none",
                            "{restriction}, {permission}, export={export}, {refusal}: {result:?}"
                        );
                        assert_eq!(
                            *events.lock().expect("events"),
                            match refusal {
                                "visibility" => vec!["visibility"],
                                "access" => vec!["visibility", "access"],
                                _ => vec!["visibility", "access", "workflow"],
                            }
                        );
                        premature.assert_async().await;
                        patch.assert_async().await;
                        access.assert_async().await;
                        workflow.assert_async().await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn invalid_live_access_never_poisons_an_actual_export() {
        for invalid in [
            json!("unsupported"),
            json!(null),
            json!(true),
            json!(1),
            json!([]),
        ] {
            for declared in [None, Some("none"), Some("organization")] {
                let mut server = mockito::Server::new_async().await;
                let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
                fixture[0].remove_async().await;
                let _access = get(
                    &mut server,
                    "/repos/o/r/actions/permissions/access",
                    json!({"access_level":invalid}),
                )
                .await;
                let settings = declared
                    .map(|level| format!("  settings: {{access_level: {level}}}\n"))
                    .unwrap_or_default();
                let saved = file(&format!(
                    "org: o\nrepos:\n- name: r\n  visibility: private\n{settings}"
                ));
                let path = saved.path().to_str().expect("path");
                client(&server)
                    .generate_config_and_write(path, false)
                    .await
                    .expect("unread access keeps valid file intent");
                let exported =
                    Config::from_file_with_defaults(path, None).expect("load exported file");
                check_access_levels(&exported).expect("output values remain valid input");
                assert_eq!(
                    exported.repos[0]
                        .settings
                        .get("access_level")
                        .and_then(|v| v.as_str()),
                    declared
                );
                assert!(client(&server)
                    .diff(path)
                    .await
                    .expect("invalid live access remains unresolved"));
            }
        }
    }

    #[tokio::test]
    async fn omitted_optional_selected_fields_are_unknown_until_explicit_apply() {
        for export in [false, true] {
            for refuse in [false, true] {
                let mut server = mockito::Server::new_async().await;
                let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
                fixture[1].remove_async().await;
                let _org = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})).await;
                let _inventory = get(
                    &mut server,
                    "/orgs/o/repos?type=all&per_page=100",
                    json!([{"id":7,"name":"r","private":true}]),
                )
                .await;
                let _root = get(
                    &mut server,
                    "/repos/o/r/actions/permissions",
                    json!({"enabled":true,"allowed_actions":"selected"}),
                )
                .await;
                let _observed = get(
                    &mut server,
                    "/repos/o/r/actions/permissions/selected-actions",
                    json!({}),
                )
                .await;
                let events = Arc::new(Mutex::new(Vec::new()));
                let observed = Arc::clone(&events);
                let selected = server.mock("PUT", "/repos/o/r/actions/permissions/selected-actions").match_body(mockito::Matcher::Json(json!({"github_owned_allowed":false,"verified_allowed":false,"patterns_allowed":[]}))).with_status(if refuse {403} else {204}).with_body_from_request(move |_| {observed.lock().expect("events").push("selected");Vec::new()}).expect(1).create_async().await;
                let observed = Arc::clone(&events);
                let workflow = server
                    .mock("PUT", "/repos/o/r/actions/permissions/workflow")
                    .with_status(204)
                    .with_body_from_request(move |_| {
                        observed.lock().expect("events").push("workflow");
                        Vec::new()
                    })
                    .expect(usize::from(!refuse))
                    .create_async()
                    .await;
                let saved = file("org: o\nrepos:\n- name: r\n  settings: {enabled: true, allowed_actions: selected, github_owned_allowed: false, verified_allowed: false, patterns_allowed: []}\n  actions: {default_workflow_permissions: write}\n");
                let path = saved.path().to_str().expect("path");
                if export {
                    client(&server)
                        .generate_config_and_write(path, false)
                        .await
                        .expect("retain explicit optional controls");
                }
                let result = client(&server).sync(path, false).await;
                assert_eq!(result.is_ok(), !refuse, "export={export}: {result:?}");
                assert_eq!(
                    *events.lock().expect("events"),
                    if refuse {
                        vec!["selected"]
                    } else {
                        vec!["selected", "workflow"]
                    }
                );
                selected.assert_async().await;
                workflow.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn export_still_imports_live_visibility_without_a_retained_permission_dependency() {
        for policy in ["", "  actions: {default_workflow_permissions: read}\n"] {
            let mut server = mockito::Server::new_async().await;
            let _fixture = export_fixture(&mut server, "r").await;
            let saved = file(&format!(
                "org: o\nrepos:\n- name: r\n  settings: {{visibility: private}}\n{policy}"
            ));
            let path = saved.path().to_str().expect("path");
            client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect("ordinary live-state export");
            let exported = Config::from_file_with_defaults(path, None).expect("reload export");
            assert_eq!(exported.repos[0].visibility.as_deref(), Some("public"));
            assert!(!exported.repos[0].settings.contains_key("visibility"));
        }
    }

    #[tokio::test]
    async fn retained_org_expansion_keeps_narrowing_and_refuses_direct_or_exported_apply() {
        for permissions in [
            "default_workflow_permissions: write, can_approve_pull_request_reviews: false",
            "default_workflow_permissions: read, can_approve_pull_request_reviews: true",
        ] {
            for restriction in ["visibility: private", "private: true"] {
                let mut server = mockito::Server::new_async().await;
                let _fixture = export_fixture(&mut server, "r").await;
                let put = server
                    .mock("PUT", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let patch = server
                    .mock("PATCH", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let saved = file(&format!("org: o\nactions: {{{permissions}}}\nrepos:\n- name: r\n  settings: {{{restriction}}}\n"));
                let path = saved.path().to_str().expect("path");
                assert!(client(&server)
                    .sync(path, false)
                    .await
                    .expect_err("no repository actions block is needed for inheritance")
                    .to_string()
                    .contains("narrow visibility in a separate sync"));
                client(&server)
                    .generate_config_and_write(path, false)
                    .await
                    .expect("retain declared organization intent and dependency");
                let exported = Config::from_file_with_defaults(path, None).expect("reload export");
                assert!(exported.repos[0].actions.is_none());
                assert!(exported.repos[0].settings.contains_key(
                    if restriction.starts_with("private:") {
                        "private"
                    } else {
                        "visibility"
                    }
                ));
                assert!(client(&server)
                    .sync(path, false)
                    .await
                    .expect_err("export cannot erase the inheritance guard")
                    .to_string()
                    .contains("narrow visibility in a separate sync"));
                put.assert_async().await;
                patch.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn organization_permission_expansion_still_allows_plain_private_creation() {
        let mut server = mockito::Server::new_async().await;
        let _held = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let _missing = server
            .mock("GET", "/repos/o/new")
            .with_status(404)
            .expect(1)
            .create_async()
            .await;
        let _created = server.mock("GET", "/repos/o/new").with_body(r#"{"id":9,"name":"new","full_name":"o/new","private":true,"visibility":"private","archived":false}"#).expect(1).create_async().await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let _org = record(
            &mut server,
            &writes,
            "PUT",
            "/orgs/o/actions/permissions/workflow",
        )
        .await;
        let post = record(&mut server, &writes, "POST", "/orgs/o/repos").await;
        let saved = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\nrepos:\n- name: new\n  visibility: private\n");
        client(&server)
            .sync(saved.path().to_str().expect("path"), false)
            .await
            .expect(
                "organization defaults do not turn private creation into a managed existing row",
            );
        assert_eq!(
            *writes.lock().expect("writes"),
            [
                "PUT /orgs/o/actions/permissions/workflow",
                "POST /orgs/o/repos"
            ]
        );
        post.assert_async().await;
    }

    #[tokio::test]
    async fn runner_group_scope_uses_inheritance_not_mutability_for_ownership() {
        for workflows in [
            vec!["o/r/.github/workflows/ci.yml@refs/heads/main"],
            vec!["O/r/.github/workflows/CI.yaml@refs/heads/Main"],
            vec!["other/r/.github/workflows/ci.yml@refs/heads/main"],
            vec!["o-other/r/.github/workflows/ci.yml@refs/heads/main"],
            vec![
                "o/r/.github/workflows/ci.yml@main",
                "other/r/.github/workflows/ci.yml@main",
            ],
        ] {
            let same_owner = workflows.iter().all(|selector| {
                selector
                    .split('/')
                    .next()
                    .expect("owner")
                    .eq_ignore_ascii_case("o")
            });
            for inherited in [false, true] {
                for read_only in [false, true] {
                    for matching in [false, true] {
                        for operation in ["plan", "security", "dry-run", "apply"] {
                            let allowed =
                                (inherited || same_owner) && (matching || !inherited && !read_only);
                            let mut server = mockito::Server::new_async().await;
                            let selected = if matching {
                                json!(workflows)
                            } else {
                                json!([])
                            };
                            let _groups = get(&mut server, "/orgs/o/actions/runner-groups?per_page=100", json!({"total_count":1,"runner_groups":[{"id":1,"name":"Default","allows_public_repositories":false,"restricted_to_workflows":matching,"selected_workflows":selected,"inherited":inherited,"workflow_restrictions_read_only":read_only}]})).await;
                            let _workflow = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                            let put = server
                                .mock("PUT", mockito::Matcher::Any)
                                .with_status(204)
                                .expect(usize::from(allowed && operation == "apply"))
                                .create_async()
                                .await;
                            let patch = server.mock("PATCH", "/orgs/o/actions/runner-groups/1")
                                .match_body(mockito::Matcher::Json(json!({"name":"Default","allows_public_repositories":false,"restricted_to_workflows":true,"selected_workflows":workflows})))
                                .with_status(204).expect(usize::from(allowed && !matching && operation == "apply")).create_async().await;
                            let post = server
                                .mock("POST", mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await;
                            let selectors = serde_json::to_string(&workflows).expect("selectors");
                            let yaml = format!("org: o\nactions: {{default_workflow_permissions: write, can_approve_pull_request_reviews: false}}\nrunner_groups:\n- {{name: Default, allows_public_repositories: false, restricted_to_workflows: true, selected_workflows: {selectors}}}\n");
                            let saved = file(&yaml);
                            let path = saved.path().to_str().expect("path");
                            let mut client = client(&server);
                            let result = match operation {
                                "plan" => client
                                    .plan_actions_policy(
                                        &Config::from_yaml_str(&yaml, "group ownership")
                                            .expect("config"),
                                    )
                                    .await
                                    .map(|_| true),
                                "security" => client.diff_security(path).await,
                                "dry-run" => client.sync(path, true).await.map(|_| true),
                                _ => client.sync(path, false).await.map(|_| true),
                            };
                            if allowed {
                                result.unwrap_or_else(|e| panic!("{workflows:?}/{inherited}/{read_only}/{matching}/{operation}: {e}"));
                            } else {
                                let error = result.expect_err(
                                    "unsupported scope or protected changes must fail preflight",
                                );
                                assert!(
                                    error.to_string().contains(if !inherited && !same_owner {
                                        "organization-owned"
                                    } else {
                                        "read-only"
                                    }),
                                    "{error}"
                                );
                            }
                            put.assert_async().await;
                            patch.assert_async().await;
                            post.assert_async().await;
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn runner_group_scope_allows_repair_and_preserves_unmanaged_enterprise_groups() {
        for restricted in [false, true] {
            for operation in ["plan", "security", "dry-run", "apply"] {
                let mut server = mockito::Server::new_async().await;
                let _groups = get(&mut server, "/orgs/o/actions/runner-groups?per_page=100", json!({"total_count":2,"runner_groups":[
                    {"id":1,"name":"Default","allows_public_repositories":false,"restricted_to_workflows":true,"selected_workflows":["other/r/.github/workflows/ci.yml@main"],"inherited":false},
                    {"id":2,"name":"enterprise","allows_public_repositories":false,"restricted_to_workflows":true,"selected_workflows":["other/r/.github/workflows/ci.yml@main"],"inherited":true,"workflow_restrictions_read_only":true}
                ]})).await;
                let workflows = if restricted {
                    vec!["O/r/.github/workflows/CI.yml@refs/heads/Main"]
                } else {
                    vec![]
                };
                let patch = server.mock("PATCH", "/orgs/o/actions/runner-groups/1")
                    .match_body(mockito::Matcher::Json(json!({"name":"Default","allows_public_repositories":false,"restricted_to_workflows":restricted,"selected_workflows":workflows})))
                    .with_status(204).expect(usize::from(operation == "apply")).create_async().await;
                let untouched = server
                    .mock("PATCH", "/orgs/o/actions/runner-groups/2")
                    .expect(0)
                    .create_async()
                    .await;
                let selectors = serde_json::to_string(&workflows).expect("selectors");
                let yaml = format!("org: o\nrunner_groups:\n- {{name: Default, allows_public_repositories: false, restricted_to_workflows: {restricted}, selected_workflows: {selectors}}}\n");
                let saved = file(&yaml);
                let path = saved.path().to_str().expect("path");
                let mut client = client(&server);
                match operation {
                    "plan" => client.plan_actions_policy(&Config::from_yaml_str(&yaml, "repair").expect("config")).await.map(|plan| {assert_eq!(plan.0.len(),1);assert_eq!(plan.1.len(),1);true}),
                    "security" => client.diff_security(path).await,
                    "dry-run" => client.sync(path, true).await.map(|_| true),
                    _ => client.sync(path, false).await.map(|_| true),
                }.expect("valid repair must not validate obsolete or unmanaged selectors as desired intent");
                patch.assert_async().await;
                untouched.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn runner_group_scope_ordinary_diff_and_export_keep_ownership_unresolved() {
        for inherited in [false, true] {
            for read_only in [false, true] {
                let mut server = mockito::Server::new_async().await;
                let groups = server.mock("GET", "/orgs/o/actions/runner-groups?per_page=100")
                    .with_body(json!({"total_count":1,"runner_groups":[{"id":1,"name":"Default","allows_public_repositories":false,"restricted_to_workflows":true,"selected_workflows":["other/r/.github/workflows/ci.yml@main"],"inherited":inherited,"workflow_restrictions_read_only":read_only}]}).to_string()).expect(3).create_async().await;
                let _workflow = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                let _teams = get(&mut server, "/orgs/o/teams?per_page=100", json!([])).await;
                let _repos = get(&mut server, "/orgs/o/repos?per_page=100", json!([])).await;
                let _members = get(&mut server, "/orgs/o/members?per_page=100", json!([])).await;
                let put = server
                    .mock("PUT", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let patch = server
                    .mock("PATCH", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let post = server
                    .mock("POST", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let saved = file("org: o\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: true, selected_workflows: ['other/r/.github/workflows/ci.yml@main']}\n");
                let path = saved.path().to_str().expect("path");
                let declared = Config::from_file_with_defaults(path, None)
                    .expect("enterprise intent remains representable");
                let client = client(&server);
                assert_eq!(
                    client.diff(path).await.expect("ordinary live comparison"),
                    !inherited,
                    "owned foreign scope is unresolved even when held values match"
                );
                client
                    .generate_config_and_write(path, false)
                    .await
                    .expect("actual export retains intent");
                let exported = Config::from_file_with_defaults(path, None).expect("reload");
                assert_eq!(exported.runner_groups, declared.runner_groups);
                let result = client.diff_security(path).await;
                if inherited {
                    assert!(!result.expect("verified enterprise no-op"));
                } else {
                    assert!(result
                        .expect_err("export cannot bless unsupported ownership")
                        .to_string()
                        .contains("organization-owned"));
                }
                groups.assert_async().await;
                put.assert_async().await;
                patch.assert_async().await;
                post.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn runner_group_scope_requires_inheritance_evidence_and_preserves_unread_export() {
        for value in [
            None,
            Some(json!(null)),
            Some(json!("false")),
            Some(json!(0)),
        ] {
            let mut server = mockito::Server::new_async().await;
            let mut group = json!({"id":1,"name":"Default","allows_public_repositories":false,"restricted_to_workflows":false,"selected_workflows":[]});
            if let Some(value) = value {
                group["inherited"] = value;
            }
            let groups = server
                .mock("GET", "/orgs/o/actions/runner-groups?per_page=100")
                .with_body(json!({"total_count":1,"runner_groups":[group]}).to_string())
                .expect(7)
                .create_async()
                .await;
            let _workflow = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
            let _teams = get(&mut server, "/orgs/o/teams?per_page=100", json!([])).await;
            let _repos = get(&mut server, "/orgs/o/repos?per_page=100", json!([])).await;
            let _members = get(&mut server, "/orgs/o/members?per_page=100", json!([])).await;
            let put = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let patch = server
                .mock("PATCH", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let post = server
                .mock("POST", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let yaml = "org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: false}\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: []}\n";
            let saved = file(yaml);
            let path = saved.path().to_str().expect("path");
            let declared = Config::from_yaml_str(yaml, "inheritance evidence").expect("config");
            let mut client = client(&server);
            for operation in ["plan", "security", "dry-run", "apply"] {
                let result = match operation {
                    "plan" => client.plan_actions_policy(&declared).await.map(|_| true),
                    "security" => client.diff_security(path).await,
                    "dry-run" => client.sync(path, true).await.map(|_| true),
                    _ => client.sync(path, false).await.map(|_| true),
                };
                assert!(result
                    .expect_err("missing/malformed inheritance is unknown ownership")
                    .to_string()
                    .contains("Invalid runner_groups"));
            }
            let mut remote = declared.clone();
            let mut unread = Vec::new();
            client
                .populate_actions_policy(&mut remote, Some(&declared), &mut unread, None)
                .await
                .expect("unresolved read preserves intent");
            assert_eq!(remote.runner_groups, declared.runner_groups);
            assert_eq!(unread, vec!["runner groups"]);
            client
                .generate_config_and_write(path, false)
                .await
                .expect("actual export preserves declarations");
            let exported = Config::from_file_with_defaults(path, None).expect("reload");
            assert_eq!(exported.runner_groups, declared.runner_groups);
            assert!(
                client.diff_security(path).await.is_err(),
                "export cannot bless missing ownership evidence"
            );
            groups.assert_async().await;
            put.assert_async().await;
            patch.assert_async().await;
            post.assert_async().await;
        }
    }

    #[tokio::test]
    async fn review_entrypoints_known_publication_404_refuses_before_any_write() {
        for alias in [false, true] {
            for target in ["public", "internal"] {
                for creation in ["private", "internal", "public"] {
                    for expands in [false, true] {
                        for operation in ["plan", "security", "dry-run", "apply"] {
                            let mut server = mockito::Server::new_async().await;
                            let declared = if alias { "old" } else { "r" };
                            let canonical = if alias { "new" } else { "r" };
                            let state = json!({"id":7,"name":canonical,"full_name":format!("o/{canonical}"),"private":true,"visibility":"private","archived":false});
                            let _inventory = get(&mut server, "/orgs/o/repos?type=all&per_page=100", json!([state.clone(),{"id":8,"name":"other","private":true,"visibility":"private","archived":false}])).await;
                            let _alias = if alias {
                                Some(
                                    server
                                        .mock("GET", "/repos/o/old")
                                        .with_body(state.to_string())
                                        .expect(1)
                                        .create_async()
                                        .await,
                                )
                            } else {
                                None
                            };
                            let _canonical = if alias {
                                Some(
                                    server
                                        .mock("GET", "/repos/o/new")
                                        .with_body(state.to_string())
                                        .expect(1)
                                        .create_async()
                                        .await,
                                )
                            } else {
                                None
                            };
                            let missing = server
                                .mock("GET", format!("/repos/o/{declared}").as_str())
                                .with_status(404)
                                .expect(1)
                                .create_async()
                                .await;
                            let _admission = get(
                                &mut server,
                                "/orgs/o/actions/permissions/self-hosted-runners",
                                json!({"enabled_repositories":"none"}),
                            )
                            .await;
                            let _workflow = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                            let put = server
                                .mock("PUT", mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await;
                            let post = server
                                .mock("POST", mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await;
                            let patch = server
                                .mock("PATCH", mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await;
                            let permission = if expands { "write" } else { "read" };
                            let yaml = format!("org: o\nactions: {{default_workflow_permissions: {permission}, can_approve_pull_request_reviews: false}}\nrepos:\n- name: {declared}\n  visibility: {creation}\n  settings: {{visibility: {target}}}\n- name: other\n");
                            let saved = file(&yaml);
                            let path = saved.path().to_str().expect("path");
                            let mut client = client(&server);
                            let result = match operation {
                                "plan" => client
                                    .plan_actions_policy(
                                        &Config::from_yaml_str(&yaml, "known publication")
                                            .expect("config"),
                                    )
                                    .await
                                    .map(|_| true),
                                "security" => client.diff_security(path).await,
                                "dry-run" => client.sync(path, true).await.map(|_| true),
                                _ => client.sync(path, false).await.map(|_| true),
                            };
                            let error = result.expect_err(
                                "an inventory-bound identity cannot become creation intent",
                            );
                            assert!(
                                error.to_string().contains("replacement"),
                                "{alias}/{target}/{creation}/{expands}/{operation}: {error}"
                            );
                            missing.assert_async().await;
                            put.assert_async().await;
                            post.assert_async().await;
                            patch.assert_async().await;
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn review_entrypoints_raw_snapshots_share_validation_before_reads() {
        for yaml in [
            "org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: all}}\n",
            "org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: none, selected_repositories: [r]}}\n",
            "org: o\nrepos: [{name: r}, {name: R}]\n",
            "org: o\nrepos: [{name: 'r%2Fother'}]\n",
            "org: o\nrepos: [{name: r, visibility: unknown}]\n",
            "org: o\nrepos: [{name: r, settings: {default_workflow_permissions: invalid}}]\n",
            "org: o\nrepos: [{name: r, actions: {default_workflow_permissions: read}, settings: {default_workflow_permissions: read}}]\n",
            "org: o\nrunner_groups: [{name: Default, allows_public_repositories: false, restricted_to_workflows: true, selected_workflows: ['o/r/.github/workflows/ci.yml@refs/heads/release*']}]\n",
        ] {
            for security in [false, true] {
                let mut server = mockito::Server::new_async().await;
                let get = server.mock("GET", mockito::Matcher::Any).expect(0).create_async().await;
                let raw: Config = serde_yaml::from_str(yaml).expect("unchecked snapshot");
                let result = if security { client(&server).diff_security_config(&raw).await }
                    else { client(&server).diff_config(&raw).await };
                let error = result.expect_err("snapshot validation precedes GitHub reads");
                let context = if security { "parsed security configuration" } else { "parsed diff configuration" };
                assert!(error.to_string().contains(context), "{context}: {error}");
                get.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn review_entrypoints_ordinary_snapshot_normalizes_legacy_like_file_loading() {
        for permission in ["read", "write"] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture(&mut server, "r").await;
            fixture[0].remove_async().await;
            fixture[7].remove_async().await;
            let _org_workflow = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":false})).await;
            let workflow = server.mock("GET", "/repos/o/r/actions/permissions/workflow")
                .with_body(r#"{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}"#)
                .expect(2).create_async().await;
            let client = client(&server);
            let mut raw = client
                .generate_unfiltered_config_from_org(None)
                .await
                .expect("live snapshot")
                .config;
            raw.repos[0].actions = None;
            raw.repos[0].settings.insert(
                "default_workflow_permissions".into(),
                serde_yaml::Value::String(permission.into()),
            );
            let normalized = Config::from_yaml_str(
                &serde_yaml::to_string(&raw).expect("yaml"),
                "file normalization",
            )
            .expect("checked config");
            let expected = client
                .diff_config(&normalized)
                .await
                .expect("checked snapshot");
            let actual = client.diff_config(&raw).await.expect("raw legacy snapshot");
            assert_eq!(expected, permission == "write");
            assert_eq!(actual, expected, "raw and file-loaded intent must match");
            assert!(
                raw.repos[0].actions.is_none(),
                "borrowed input remains unchanged"
            );
            workflow.assert_async().await;
        }
    }

    #[tokio::test]
    async fn admission_visibility_reuses_held_inventory_before_org_expansion() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for visibility in [Some("private"), Some("internal"), None, Some("public")] {
            for exact_detail in [false, true] {
                for admission in ["none", "selected"] {
                    for alias in [false, true] {
                        for operation in ["plan", "security", "dry-run", "apply"] {
                            let mut server = mockito::Server::new_async().await;
                            let declared = if alias { "old" } else { "r" };
                            let canonical = if alias { "new" } else { "r" };
                            let allowed = visibility == Some("private")
                                || visibility.is_none() && exact_detail;
                            let reads = Arc::new(AtomicUsize::new(0));
                            let counter = Arc::clone(&reads);
                            let inventory = server.mock("GET", "/orgs/o/repos?type=all&per_page=100")
                                .with_body_from_request(move |_| {
                                    let number = counter.fetch_add(1, Ordering::SeqCst);
                                    let mut row = json!({"id":7,"name":canonical,"private":number > 0 || visibility != Some("public"),"archived":false});
                                    if number > 0 { row["visibility"] = json!("private"); }
                                    else if let Some(value) = visibility { row["visibility"] = json!(value); }
                                    json!([row]).to_string().into_bytes()
                                }).create_async().await;
                            let mut detail = json!({"id":7,"name":canonical,"full_name":format!("o/{canonical}"),"private":true,"archived":false});
                            if exact_detail {
                                detail["visibility"] = json!("private");
                            }
                            let _detail = server
                                .mock("GET", format!("/repos/o/{declared}").as_str())
                                .with_body(detail.to_string())
                                .create_async()
                                .await;
                            let _canonical = server
                                .mock("GET", format!("/repos/o/{canonical}").as_str())
                                .with_body(detail.to_string())
                                .create_async()
                                .await;
                            let _admission = get(
                                &mut server,
                                "/orgs/o/actions/permissions/self-hosted-runners",
                                json!({"enabled_repositories":"selected"}),
                            )
                            .await;
                            let _selected = get(&mut server, "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100", json!({"total_count":1,"repositories":[{"id":7,"name":canonical}]})).await;
                            let _workflow = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                            let writes = server
                                .mock("PUT", mockito::Matcher::Any)
                                .with_status(204)
                                .expect_at_least(0)
                                .expect_at_most(if allowed && operation == "apply" {
                                    3
                                } else {
                                    0
                                })
                                .create_async()
                                .await;
                            let patch = server
                                .mock("PATCH", mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await;
                            let yaml = format!("org: o\nactions: {{default_workflow_permissions: write, can_approve_pull_request_reviews: false, self_hosted_runners: {{enabled_repositories: {admission}, selected_repositories: []}}}}\nrepos:\n- name: {declared}\n  settings: {{visibility: private}}\n");
                            let saved = file(&yaml);
                            let path = saved.path().to_str().expect("path");
                            let mut client = client(&server);
                            let result = match operation {
                                "plan" => client
                                    .plan_actions_policy(
                                        &Config::from_yaml_str(&yaml, "held inventory")
                                            .expect("config"),
                                    )
                                    .await
                                    .map(|_| true),
                                "security" => client.diff_security(path).await,
                                "dry-run" => client.sync(path, true).await.map(|_| true),
                                _ => client.sync(path, false).await.map(|_| true),
                            };
                            if allowed {
                                result.unwrap_or_else(|e| panic!("{visibility:?}/{exact_detail}/{admission}/{alias}/{operation}: {e}"));
                            } else {
                                assert!(result.is_err(), "earlier evidence must remain authoritative: {visibility:?}/{exact_detail}/{admission}/{alias}/{operation}; inventory reads={}", reads.load(Ordering::SeqCst));
                            }
                            assert_eq!(reads.load(Ordering::SeqCst), 1, "reuse first inventory: {visibility:?}/{exact_detail}/{admission}/{alias}/{operation}");
                            inventory.assert_async().await;
                            writes.assert_async().await;
                            patch.assert_async().await;
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn admission_visibility_empty_held_membership_keeps_inventory_unknown() {
        for admission in ["none", "selected"] {
            for operation in ["plan", "security", "dry-run", "apply"] {
                let mut server = mockito::Server::new_async().await;
                let inventory = server.mock("GET", "/orgs/o/repos?type=all&per_page=100")
                    .with_body(r#"[{"id":7,"name":"r","private":true,"visibility":"private","archived":false}]"#)
                    .expect(1).create_async().await;
                let _detail = server
                    .mock("GET", "/repos/o/r")
                    .with_body(
                        r#"{"id":7,"name":"r","full_name":"o/r","private":true,"archived":false}"#,
                    )
                    .create_async()
                    .await;
                let _admission = get(
                    &mut server,
                    "/orgs/o/actions/permissions/self-hosted-runners",
                    json!({"enabled_repositories":"selected"}),
                )
                .await;
                let _selected = get(
                    &mut server,
                    "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
                    json!({"total_count":0,"repositories":[]}),
                )
                .await;
                let _workflow = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                let _put = server
                    .mock("PUT", mockito::Matcher::Any)
                    .with_status(204)
                    .create_async()
                    .await;
                let patch = server
                    .mock("PATCH", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let yaml = format!("org: o\nactions: {{default_workflow_permissions: write, can_approve_pull_request_reviews: false, self_hosted_runners: {{enabled_repositories: {admission}, selected_repositories: []}}}}\nrepos:\n- name: r\n  settings: {{visibility: private}}\n");
                let saved = file(&yaml);
                let path = saved.path().to_str().expect("path");
                let mut client = client(&server);
                match operation {
                    "plan" => client
                        .plan_actions_policy(
                            &Config::from_yaml_str(&yaml, "empty held").expect("config"),
                        )
                        .await
                        .map(|_| true),
                    "security" => client.diff_security(path).await,
                    "dry-run" => client.sync(path, true).await.map(|_| true),
                    _ => client.sync(path, false).await.map(|_| true),
                }
                .unwrap_or_else(|e| panic!("{admission}/{operation}: {e}"));
                inventory.assert_async().await;
                patch.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn admission_visibility_cached_conflicts_fail_before_org_writes() {
        for case in [
            "missing",
            "id",
            "name",
            "duplicate",
            "privacy",
            "archive",
            "inactive-archive",
        ] {
            for alias in [false, true] {
                for operation in ["plan", "security", "dry-run", "apply"] {
                    let mut server = mockito::Server::new_async().await;
                    let declared = if alias { "old" } else { "r" };
                    let canonical = if alias { "new" } else { "r" };
                    let held = json!({"id":8,"name":"held","private":true,"visibility":"private","archived":false});
                    let mut row = json!({"id":7,"name":canonical,"private":true,"visibility":"private","archived":case == "archive"});
                    match case {
                        "id" => row["id"] = json!(9),
                        "name" => row["name"] = json!("other"),
                        "privacy" => {
                            row["private"] = json!(false);
                            row["visibility"] = json!("public");
                        }
                        _ => {}
                    }
                    let rows = match case {
                        "missing" => json!([held]),
                        "duplicate" => json!([held, row.clone(), row]),
                        _ => json!([held, row]),
                    };
                    let inventory = server
                        .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                        .with_body(rows.to_string())
                        .expect(1)
                        .create_async()
                        .await;
                    let detail = json!({"id":7,"name":canonical,"full_name":format!("o/{canonical}"),"private":true,"visibility":"private","archived":case == "inactive-archive"});
                    let _detail = get(&mut server, &format!("/repos/o/{declared}"), detail).await;
                    let _admission = get(
                        &mut server,
                        "/orgs/o/actions/permissions/self-hosted-runners",
                        json!({"enabled_repositories":"selected"}),
                    )
                    .await;
                    let _selected = get(
                        &mut server,
                        "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
                        json!({"total_count":1,"repositories":[{"id":8,"name":"held"}]}),
                    )
                    .await;
                    let _workflow = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                    let put = server
                        .mock("PUT", mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await;
                    let patch = server
                        .mock("PATCH", mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await;
                    let yaml = format!("org: o\nactions: {{default_workflow_permissions: write, can_approve_pull_request_reviews: false, self_hosted_runners: {{enabled_repositories: none}}}}\nrepos:\n- name: {declared}\n  settings: {{visibility: private}}\n");
                    let saved = file(&yaml);
                    let path = saved.path().to_str().expect("path");
                    let mut client = client(&server);
                    let result = match operation {
                        "plan" => client
                            .plan_actions_policy(
                                &Config::from_yaml_str(&yaml, "cached conflict").expect("config"),
                            )
                            .await
                            .map(|_| true),
                        "security" => client.diff_security(path).await,
                        "dry-run" => client.sync(path, true).await.map(|_| true),
                        _ => client.sync(path, false).await.map(|_| true),
                    };
                    assert!(result.is_err(), "{case}/{alias}/{operation}");
                    inventory.assert_async().await;
                    put.assert_async().await;
                    patch.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn admission_visibility_observation_never_becomes_creation() {
        for alias in [false, true] {
            for dry_run in [false, true] {
                for exact_detail in [false, true] {
                    for creation_visibility in ["private", "internal", "public"] {
                        let mut server = mockito::Server::new_async().await;
                        let declared = if alias { "old" } else { "r" };
                        let canonical = if alias { "new" } else { "r" };
                        let _inventory = get(&mut server, "/orgs/o/repos?type=all&per_page=100", json!([{"id":7,"name":canonical,"private":true,"visibility":"private","archived":false}])).await;
                        let mut detail = json!({"id":7,"name":canonical,"full_name":format!("o/{canonical}"),"private":true,"archived":false});
                        if exact_detail {
                            detail["visibility"] = json!("private");
                        }
                        let preflight = server
                            .mock("GET", format!("/repos/o/{declared}").as_str())
                            .with_body(detail.to_string())
                            .expect(1 + usize::from(creation_visibility == "public"))
                            .create_async()
                            .await;
                        let missing = server
                            .mock("GET", format!("/repos/o/{declared}").as_str())
                            .with_status(404)
                            .expect(1)
                            .create_async()
                            .await;
                        let _workflow = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                        let _admission = get(
                            &mut server,
                            "/orgs/o/actions/permissions/self-hosted-runners",
                            json!({"enabled_repositories":"none"}),
                        )
                        .await;
                        let org = server
                            .mock("PUT", "/orgs/o/actions/permissions/workflow")
                            .with_status(204)
                            .expect(usize::from(!dry_run))
                            .create_async()
                            .await;
                        let post = server
                            .mock("POST", mockito::Matcher::Any)
                            .expect(0)
                            .create_async()
                            .await;
                        let patch = server
                            .mock("PATCH", mockito::Matcher::Any)
                            .expect(0)
                            .create_async()
                            .await;
                        let saved = file(&format!("org: o\nactions: {{default_workflow_permissions: write, can_approve_pull_request_reviews: false}}\nrepos:\n- name: {declared}\n  visibility: {creation_visibility}\n  settings: {{visibility: private}}\n"));
                        let error = client(&server)
                            .sync(saved.path().to_str().expect("path"), dry_run)
                            .await
                            .expect_err(
                                "a verified existing identity cannot become creation intent",
                            );
                        assert!(
                            error.to_string().contains("replacement"),
                            "{alias}/{dry_run}/{exact_detail}/{creation_visibility}: {error}"
                        );
                        preflight.assert_async().await;
                        missing.assert_async().await;
                        org.assert_async().await;
                        post.assert_async().await;
                        patch.assert_async().await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn organization_permission_expansion_completes_verified_visibility() {
        for target_visibility in ["private", "internal"] {
            for repo_count in [1, 2] {
                for alias in [false, true] {
                    for visibility in [Some("private"), Some("internal"), None, Some("public")] {
                        for operation in ["plan", "security-diff", "dry-run", "apply"] {
                            let mut server = mockito::Server::new_async().await;
                            let declared = if alias { "old" } else { "r" };
                            let canonical = if alias { "new" } else { "r" };
                            let private = visibility != Some("public");
                            let allowed = visibility == Some("private")
                                || (visibility == Some("internal")
                                    && target_visibility == "internal");
                            let mut row =
                                json!({"id":7,"name":canonical,"private":private,"archived":false});
                            if let Some(visibility) = visibility {
                                row["visibility"] = json!(visibility);
                            }
                            let inventory = server
                            .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                            .with_body(json!([row,{"id":8,"name":"other","private":true,"visibility":"private","archived":false}]).to_string())
                            .expect(usize::from(repo_count == 2 || private))
                            .create_async().await;
                            let detail = json!({"id":7,"name":canonical,"full_name":format!("o/{canonical}"),"private":private,"archived":false});
                            let _detail = server
                                .mock("GET", format!("/repos/o/{declared}").as_str())
                                .with_body(detail.to_string())
                                .create_async()
                                .await;
                            let _canonical = if alias {
                                Some(
                                    server
                                        .mock("GET", "/repos/o/new")
                                        .with_body(detail.to_string())
                                        .create_async()
                                        .await,
                                )
                            } else {
                                None
                            };
                            let _other = server.mock("GET", "/repos/o/other")
                            .with_body(r#"{"id":8,"name":"other","full_name":"o/other","private":true,"visibility":"private","archived":false}"#)
                            .create_async().await;
                            let admission = server
                                .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
                                .with_body(r#"{"enabled_repositories":"none"}"#)
                                .expect(usize::from(
                                    target_visibility == "internal"
                                        && private
                                        && visibility != Some("internal"),
                                ))
                                .create_async()
                                .await;
                            let workflow = server.mock("GET", "/orgs/o/actions/permissions/workflow")
                            .with_body(r#"{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}"#)
                            .expect(1).create_async().await;
                            let write = server.mock("PUT", "/orgs/o/actions/permissions/workflow")
                            .match_body(mockito::Matcher::Json(json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":false})))
                            .with_status(204).expect(usize::from(allowed && operation == "apply"))
                            .create_async().await;
                            let extra_patch = server
                                .mock("PATCH", mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await;
                            let patch = server
                                .mock("PATCH", format!("/repos/o/{declared}").as_str())
                                .match_body(mockito::Matcher::Json(
                                    json!({"visibility":target_visibility}),
                                ))
                                .with_body("{}")
                                .expect(usize::from(
                                    allowed
                                        && visibility != Some(target_visibility)
                                        && operation == "apply",
                                ))
                                .create_async()
                                .await;
                            let yaml = format!("org: o\nactions: {{default_workflow_permissions: write, can_approve_pull_request_reviews: false}}\nrepos:\n- name: {declared}\n  settings: {{visibility: {target_visibility}}}\n{}",
                            if repo_count == 2 { "- name: other\n" } else { "" });
                            let saved = file(&yaml);
                            let path = saved.path().to_str().expect("path");
                            let mut client = client(&server);
                            let result = match operation {
                                "plan" => client
                                    .plan_actions_policy(
                                        &Config::from_yaml_str(&yaml, "org visibility")
                                            .expect("config"),
                                    )
                                    .await
                                    .map(|plan| {
                                        assert_eq!(plan.0.len(), 1);
                                        true
                                    }),
                                "security-diff" => client.diff_security(path).await,
                                "dry-run" => client.sync(path, true).await.map(|_| true),
                                _ => client.sync(path, false).await.map(|_| true),
                            };
                            if allowed {
                                assert!(result.unwrap_or_else(|error| panic!(
                                "{target_visibility}/{repo_count} repos/{alias}/{operation}: {error}"
                            )));
                            } else {
                                assert!(result.expect_err("unproven or actual narrowing must precede organization expansion").to_string().contains("narrow visibility"));
                            }
                            inventory.assert_async().await;
                            admission.assert_async().await;
                            workflow.assert_async().await;
                            write.assert_async().await;
                            patch.assert_async().await;
                            extra_patch.assert_async().await;
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn private_visibility_completion_rejects_unreadable_or_conflicting_inventory_before_writes(
    ) {
        for (case, status, body) in [
            ("denied", 403, json!({"message":"denied"})),
            ("missing", 200, json!([])),
            (
                "id",
                200,
                json!([{"id":9,"name":"r","private":true,"visibility":"private","archived":false}]),
            ),
            (
                "name",
                200,
                json!([{"id":7,"name":"other","private":true,"visibility":"private","archived":false}]),
            ),
            (
                "duplicate",
                200,
                json!([{"id":7,"name":"r","private":true,"visibility":"private","archived":false},{"id":7,"name":"r","private":true,"visibility":"private","archived":false}]),
            ),
            (
                "privacy",
                200,
                json!([{"id":7,"name":"r","private":false,"visibility":"public","archived":false}]),
            ),
            (
                "archive",
                200,
                json!([{"id":7,"name":"r","private":true,"visibility":"private","archived":true}]),
            ),
            (
                "incomplete",
                200,
                json!([{"id":7,"name":"r","private":true,"archived":false}]),
            ),
        ] {
            let mut server = mockito::Server::new_async().await;
            let inventory = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_status(status)
                .with_body(body.to_string())
                .expect(1)
                .create_async()
                .await;
            let detail = server
                .mock("GET", "/repos/o/r")
                .with_body(
                    r#"{"id":7,"name":"r","full_name":"o/r","private":true,"archived":false}"#,
                )
                .expect(1)
                .create_async()
                .await;
            let workflow = server.mock("GET", "/orgs/o/actions/permissions/workflow")
                .with_body(r#"{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}"#)
                .expect(1).create_async().await;
            let write = server
                .mock("PUT", "/orgs/o/actions/permissions/workflow")
                .expect(0)
                .create_async()
                .await;
            let patch = server
                .mock("PATCH", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let config = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: false}\nrepos:\n- name: r\n  settings: {visibility: private}\n");
            client(&server)
                .sync(config.path().to_str().expect("path"), false)
                .await
                .expect_err(&format!(
                    "{case}: unverified inventory must not authorize an organization write"
                ));
            inventory.assert_async().await;
            detail.assert_async().await;
            workflow.assert_async().await;
            write.assert_async().await;
            patch.assert_async().await;
        }
    }

    #[tokio::test]
    async fn archived_visibility_prerequisite_does_not_require_inventory_for_organization_expansion(
    ) {
        for operation in ["plan", "security-diff", "dry-run", "apply"] {
            let mut server = mockito::Server::new_async().await;
            let inventory = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_status(403)
                .with_body(r#"{"message":"not needed"}"#)
                .expect(0)
                .create_async()
                .await;
            let detail = server
                .mock("GET", "/repos/o/r")
                .with_body(
                    r#"{"id":7,"name":"r","full_name":"o/r","private":true,"archived":true}"#,
                )
                .expect(if operation == "plan" || operation == "security-diff" {
                    1
                } else {
                    2
                })
                .create_async()
                .await;
            let workflow = server.mock("GET", "/orgs/o/actions/permissions/workflow")
                .with_body(r#"{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}"#)
                .expect(1).create_async().await;
            let write = server
                .mock("PUT", "/orgs/o/actions/permissions/workflow")
                .with_status(204)
                .expect(usize::from(operation == "apply"))
                .create_async()
                .await;
            let patch = server
                .mock("PATCH", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let yaml = "org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: false}\nrepos:\n- name: r\n  settings: {visibility: private}\n";
            let config = file(yaml);
            let path = config.path().to_str().expect("path");
            let mut client = client(&server);
            match operation {
                "plan" => assert_eq!(
                    client
                        .plan_actions_policy(
                            &Config::from_yaml_str(yaml, "archived").expect("config")
                        )
                        .await
                        .expect("inactive exemption")
                        .0
                        .len(),
                    1
                ),
                "security-diff" => assert!(client.diff_security(path).await.expect("org drift")),
                "dry-run" => client.sync(path, true).await.expect("inactive preview"),
                _ => client.sync(path, false).await.expect("inactive apply"),
            }
            inventory.assert_async().await;
            detail.assert_async().await;
            workflow.assert_async().await;
            write.assert_async().await;
            patch.assert_async().await;
        }
    }

    #[tokio::test]
    async fn organization_expansion_rejects_conflicting_fresh_observations_before_writes() {
        for (case, fresh, error) in [
            (
                "id",
                json!({"id":9,"name":"r","full_name":"o/r","private":true,"archived":false}),
                "identity",
            ),
            (
                "owner",
                json!({"id":7,"name":"r","full_name":"foreign/r","private":true,"archived":false}),
                "identity",
            ),
            (
                "exact visibility",
                json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false}),
                "visibility",
            ),
            (
                "privacy",
                json!({"id":7,"name":"r","full_name":"o/r","private":false,"visibility":"public","archived":false}),
                "visibility",
            ),
            (
                "archive",
                json!({"id":7,"name":"r","full_name":"o/r","private":true,"archived":true}),
                "archive",
            ),
            (
                "missing archive",
                json!({"id":7,"name":"r","full_name":"o/r","private":true}),
                "archive",
            ),
        ] {
            let mut server = mockito::Server::new_async().await;
            let inventory = server.mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_body(r#"[{"id":7,"name":"r","private":true,"visibility":"internal","archived":false}]"#)
                .expect(1).create_async().await;
            let reads = Arc::new(Mutex::new(0));
            let seen = Arc::clone(&reads);
            let detail =
                server
                    .mock("GET", "/repos/o/r")
                    .with_body_from_request(move |_| {
                        let mut reads = seen.lock().expect("reads");
                        *reads += 1;
                        if *reads == 1 {
                    json!({"id":7,"name":"r","full_name":"o/r","private":true,"archived":false})
                } else { fresh.clone() }.to_string().into_bytes()
                    })
                    .expect(2)
                    .create_async()
                    .await;
            let admission = server
                .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
                .expect(0)
                .create_async()
                .await;
            let workflow = server.mock("GET", "/orgs/o/actions/permissions/workflow")
                .with_body(r#"{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}"#)
                .expect(1).create_async().await;
            let write = server
                .mock("PUT", "/orgs/o/actions/permissions/workflow")
                .with_status(204)
                .expect(0)
                .create_async()
                .await;
            let patch = server
                .mock("PATCH", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let config = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: false}\nrepos:\n- name: r\n  settings: {visibility: internal}\n");
            let failure = client(&server)
                .sync(config.path().to_str().expect("path"), false)
                .await
                .expect_err("fresh contradictions must block the organization increase")
                .to_string();
            assert!(failure.contains(error), "{case}: {failure}");
            inventory.assert_async().await;
            detail.assert_async().await;
            admission.assert_async().await;
            workflow.assert_async().await;
            write.assert_async().await;
            patch.assert_async().await;
        }
    }

    #[tokio::test]
    async fn internal_visibility_noop_does_not_block_organization_permission_expansion() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = get(
            &mut server,
            "/orgs/o/repos?type=all&per_page=100",
            json!([{"id":7,"name":"r","private":true,"visibility":"internal","archived":false}]),
        )
        .await;
        let _detail = get(
            &mut server,
            "/repos/o/r",
            json!({"id":7,"name":"r","private":true,"visibility":"internal","archived":false}),
        )
        .await;
        let _held = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let _repo = get(
            &mut server,
            "/repos/o/r/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let _org = record(
            &mut server,
            &writes,
            "PUT",
            "/orgs/o/actions/permissions/workflow",
        )
        .await;
        let _workflow = record(
            &mut server,
            &writes,
            "PUT",
            "/repos/o/r/actions/permissions/workflow",
        )
        .await;
        let patch = server
            .mock("PATCH", "/repos/o/r")
            .expect(0)
            .create_async()
            .await;
        let saved = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\nrepos:\n- name: r\n  settings: {visibility: internal}\n  actions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\n");
        client(&server)
            .sync(saved.path().to_str().expect("path"), false)
            .await
            .expect("internal-to-internal is not a restriction");
        assert_eq!(writes.lock().expect("writes").len(), 2);
        patch.assert_async().await;
    }

    #[tokio::test]
    async fn export_refuses_conflicting_visibility_and_identity_across_inventory_and_detail() {
        for (inventory_visibility, overrides) in [
            ("public", json!({})),
            ("private", json!({"private":false,"visibility":"public"})),
            ("internal", json!({})),
            ("private", json!({"id":8})),
            ("private", json!({"name":"other","full_name":"o/other"})),
            ("private", json!({"full_name":"foreign/r"})),
            ("private", json!({"private":"true"})),
        ] {
            let mut server = mockito::Server::new_async().await;
            let fixture = export_fixture_visibility(&mut server, "r", false, "private").await;
            fixture[3].remove_async().await;
            fixture[5].remove_async().await;
            let _inventory = server.mock("GET", "/orgs/o/repos?per_page=100").with_body(json!([{"id":7,"name":"r","full_name":"o/r","private":inventory_visibility != "public","visibility":inventory_visibility,"archived":false}]).to_string()).create_async().await;
            let mut detail = json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false});
            detail
                .as_object_mut()
                .expect("detail")
                .extend(overrides.as_object().expect("overrides").clone());
            let _detail = server
                .mock("GET", "/repos/o/r")
                .with_body(detail.to_string())
                .create_async()
                .await;
            let text = "org: o\nrepos:\n- name: r\n  visibility: private\n";
            let saved = file(text);
            let path = saved.path().to_str().expect("path");
            assert!(client(&server)
                .generate_config_and_write(path, false)
                .await
                .is_err());
            assert_eq!(std::fs::read_to_string(path).expect("original file"), text);
            assert!(client(&server).diff(path).await.is_err());
        }
    }

    #[tokio::test]
    async fn selected_visibility_fallback_checks_detail_identity_and_all_privacy_signals() {
        for overrides in [
            json!({"private":false}),
            json!({"private":false,"visibility":"public"}),
            json!({"id":8}),
            json!({"full_name":"foreign/r"}),
            json!({"name":"other","full_name":"o/other"}),
            json!({"private":"true"}),
        ] {
            let mut server = mockito::Server::new_async().await;
            let _inventory = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_body(r#"[{"id":7,"name":"r","private":true,"archived":false}]"#)
                .create_async()
                .await;
            let mut detail = json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false});
            detail
                .as_object_mut()
                .expect("detail")
                .extend(overrides.as_object().expect("overrides").clone());
            let _detail = server
                .mock("GET", "/repos/o/r")
                .with_body(detail.to_string())
                .create_async()
                .await;
            let put = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved = file("org: o\nactions:\n  default_workflow_permissions: read\n  can_approve_pull_request_reviews: false\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: [r]}\n");
            let path = saved.path().to_str().expect("path");
            assert!(client(&server).diff_security(path).await.is_err());
            assert!(client(&server).sync(path, false).await.is_err());
            put.assert_async().await;
        }
    }

    #[tokio::test]
    async fn org_only_narrowing_alias_is_verified_and_preserved_through_actual_export() {
        for permissions in [
            "default_workflow_permissions: write, can_approve_pull_request_reviews: false",
            "default_workflow_permissions: read, can_approve_pull_request_reviews: true",
        ] {
            for restriction in ["visibility: private", "private: true"] {
                let mut server = mockito::Server::new_async().await;
                let _fixture = export_fixture(&mut server, "r").await;
                let old = get(&mut server, "/repos/o/old", json!({"id":7,"name":"r","full_name":"o/r","private":false,"visibility":"public","archived":false})).await;
                let writes = Arc::new(Mutex::new(Vec::new()));
                let _org = record(
                    &mut server,
                    &writes,
                    "PUT",
                    "/orgs/o/actions/permissions/workflow",
                )
                .await;
                let _patch = record(&mut server, &writes, "PATCH", "/repos/o/r").await;
                let saved = file(&format!("org: o\nactions: {{{permissions}}}\nrepos:\n- name: old\n  settings: {{{restriction}}}\n"));
                let path = saved.path().to_str().expect("path");
                client(&server)
                    .generate_config_and_write(path, false)
                    .await
                    .expect("actual export of an old-name declaration");
                let exported = Config::from_file_with_defaults(path, None).expect("reload export");
                let result = client(&server).sync(path, false).await;
                assert!(result
                    .expect_err("export cannot erase old-name visibility dependency")
                    .to_string()
                    .contains("narrow visibility in a separate sync"));
                assert_eq!(exported.repos.len(), 1);
                assert_eq!(exported.repos[0].name, "r");
                assert!(exported.repos[0].settings.contains_key(
                    if restriction.starts_with("private:") {
                        "private"
                    } else {
                        "visibility"
                    }
                ));
                assert!(writes.lock().expect("writes").is_empty());
                old.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn unresolved_org_only_visibility_dependencies_are_retained_without_inventing_aliases() {
        for status in [403, 404] {
            let mut server = mockito::Server::new_async().await;
            let _fixture = export_fixture(&mut server, "r").await;
            let old = server
                .mock("GET", "/repos/o/old")
                .with_status(status)
                .expect(1)
                .create_async()
                .await;
            let saved = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\nrepos:\n- name: old\n  visibility: private\n  settings: {visibility: private}\n");
            let path = saved.path().to_str().expect("path");
            client(&server)
                .generate_config_and_write(path, false)
                .await
                .expect("retain unresolved intent");
            let exported =
                Config::from_file_with_defaults(path, None).expect("reload retained declaration");
            assert_eq!(exported.repos.len(), 2);
            let retained = exported
                .repos
                .iter()
                .find(|repo| repo.name == "old")
                .expect("unresolved original name");
            assert_eq!(retained.visibility.as_deref(), Some("private"));
            assert_eq!(
                retained.settings.get("visibility").and_then(|v| v.as_str()),
                Some("private")
            );
            assert!(!exported
                .repos
                .iter()
                .find(|repo| repo.name == "r")
                .expect("live row")
                .settings
                .contains_key("visibility"));
            old.assert_async().await;
        }
    }

    #[tokio::test]
    async fn org_only_alias_export_refuses_conflicting_owner_id_or_privacy_evidence() {
        for overrides in [
            json!({"full_name":"foreign/r"}),
            json!({"id":8}),
            json!({"private":true,"visibility":"private"}),
        ] {
            let mut server = mockito::Server::new_async().await;
            let _fixture = export_fixture(&mut server, "r").await;
            let mut metadata = json!({"id":7,"name":"r","full_name":"o/r","private":false,"visibility":"public","archived":false});
            metadata
                .as_object_mut()
                .expect("metadata")
                .extend(overrides.as_object().expect("overrides").clone());
            let _old = server
                .mock("GET", "/repos/o/old")
                .with_body(metadata.to_string())
                .create_async()
                .await;
            let text = "org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\nrepos:\n- name: old\n  settings: {visibility: private}\n";
            let saved = file(text);
            let path = saved.path().to_str().expect("path");
            assert!(client(&server)
                .generate_config_and_write(path, false)
                .await
                .is_err());
            assert_eq!(std::fs::read_to_string(path).expect("original file"), text);
        }
    }

    #[tokio::test]
    async fn actions_envelopes_follow_next_in_later_link_fields() {
        for (path, key) in [
            (
                "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
                "repositories",
            ),
            (
                "/orgs/o/actions/runner-groups?per_page=100",
                "runner_groups",
            ),
            (
                "/orgs/o/actions/runner-groups/7/workflows?per_page=100",
                "workflows",
            ),
        ] {
            let mut server = mockito::Server::new_async().await;
            let second = format!("{path}&page=2");
            let first = server
                .mock("GET", path)
                .match_header("authorization", "Bearer test-token")
                .with_header("link", "</previous>; rel=prev; title=\"a,b;c\"")
                .with_header("link", &format!("<{second}>; ReL=\"prev NEXT\""))
                .with_body(json!({"total_count":2,key:[{"id":1}]}).to_string())
                .expect(1)
                .create_async()
                .await;
            let last = server
                .mock("GET", second.as_str())
                .match_header("authorization", "Bearer test-token")
                .with_body(json!({"total_count":2,key:[{"id":2}]}).to_string())
                .expect(1)
                .create_async()
                .await;
            let rows: Vec<serde_json::Value> = client(&server)
                .actions_list(path, key)
                .await
                .expect("all pages");
            assert_eq!(rows, vec![json!({"id":1}), json!({"id":2})]);
            first.assert_async().await;
            last.assert_async().await;
        }
    }

    #[tokio::test]
    async fn actions_envelopes_reject_missing_relation_even_when_count_matches() {
        for key in ["repositories", "runner_groups", "workflows"] {
            let mut server = mockito::Server::new_async().await;
            let _page = server
                .mock("GET", "/list")
                .with_header("link", "</previous>; rel=prev")
                .with_header("link", "</next>; title=\"next page\"")
                .with_body(json!({"total_count":1,key:[{"id":1}]}).to_string())
                .create_async()
                .await;
            let error = client(&server)
                .actions_list::<serde_json::Value>("/list", key)
                .await
                .expect_err("count alone cannot verify continuation metadata");
            assert!(error.to_string().contains("Invalid Link"));
        }
    }

    #[tokio::test]
    async fn independent_public_inventory_covers_unselected_repositories_on_every_page() {
        let mut server = mockito::Server::new_async().await;
        let authenticated = server
            .mock("GET", "/orgs/o/repos?type=all&per_page=100")
            .match_header("authorization", "Bearer test-token")
            .with_body("[]")
            .expect(2)
            .create_async()
            .await;
        let public = server.mock("GET", "/orgs/o/repos?type=public&per_page=100").match_header("authorization", mockito::Matcher::Missing)
            .with_header("link", "</previous>; rel=\"prev\"; title=\"first, field\"")
            .with_header("link", "</orgs/o/repos?type=public&per_page=100&page=2>; ReL=\"prev NEXT\"")
            .with_body(r#"[{"id":7,"name":"hidden","private":false,"visibility":"public","archived":false}]"#).expect(3).create_async().await;
        let page2 = server.mock("GET", "/orgs/o/repos?type=public&per_page=100&page=2").match_header("authorization", mockito::Matcher::Missing)
            .with_body(r#"[{"id":8,"name":"hidden-second","private":false,"visibility":"public","archived":false}]"#).expect(2).create_async().await;
        let _defaults = get(
            &mut server,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        let _org = get(
            &mut server,
            "/orgs/o/actions/permissions/fork-pr-contributor-approval",
            json!({"approval_policy":"all_external_contributors"}),
        )
        .await;
        let first = server
            .mock(
                "GET",
                "/repos/o/hidden/actions/permissions/fork-pr-contributor-approval",
            )
            .match_header("authorization", "Bearer test-token")
            .with_body(r#"{"approval_policy":"all_external_contributors"}"#)
            .expect(2)
            .create_async()
            .await;
        let second = server
            .mock(
                "GET",
                "/repos/o/hidden-second/actions/permissions/fork-pr-contributor-approval",
            )
            .match_header("authorization", "Bearer test-token")
            .with_body(r#"{"approval_policy":"first_time_contributors"}"#)
            .expect(2)
            .create_async()
            .await;
        let update = server
            .mock(
                "PUT",
                "/repos/o/hidden-second/actions/permissions/fork-pr-contributor-approval",
            )
            .match_header("authorization", "Bearer test-token")
            .with_status(204)
            .expect(1)
            .create_async()
            .await;
        let probe = client(&server)
            .client
            .public_get(&format!(
                "{}/orgs/o/repos?type=public&per_page=100",
                server.url()
            ))
            .await
            .expect("public response");
        assert_eq!(
            probe
                .headers()
                .get_all(reqwest::header::LINK)
                .iter()
                .count(),
            2,
            "regression requires two actual HTTP fields"
        );
        drop(probe);
        let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\n");
        let path = saved.path().to_str().expect("path");
        assert!(client(&server)
            .diff_security(path)
            .await
            .expect("hidden public override is drift"));
        client(&server)
            .sync(path, false)
            .await
            .expect("enforce the independently visible public scope");
        for mock in [authenticated, public, page2, first, second, update] {
            mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn independent_public_inventory_errors_never_become_a_clean_policy_result() {
        for (case, expected) in [
            ("denied", "403"),
            ("server_error", "500"),
            ("empty_mismatch", "does not cover"),
            ("cycle", "Repeated GitHub inventory"),
            ("empty_progress", "empty page"),
            ("duplicate", "duplicate repository"),
            ("foreign_link", "outside"),
            ("invalid_link", "Invalid Link"),
            ("invalid_relation", "Invalid Link"),
            ("missing_relation", "Invalid Link"),
            ("conflicting_links", "Conflicting Link"),
            ("identity_mismatch", "does not cover"),
        ] {
            let mut server = mockito::Server::new_async().await;
            let authenticated_body = if matches!(case, "empty_mismatch" | "identity_mismatch") {
                json!([{"id":1,"name":"p","private":false,"visibility":"public","archived":false}])
            } else {
                json!([])
            };
            let _authenticated = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_body(authenticated_body.to_string())
                .create_async()
                .await;
            let mut public = server
                .mock("GET", "/orgs/o/repos?type=public&per_page=100")
                .match_header("authorization", mockito::Matcher::Missing);
            let body = match case {
                "duplicate" => {
                    json!([{"id":2,"name":"p","private":false,"archived":false},{"id":2,"name":"p2","private":false,"archived":false}])
                }
                "identity_mismatch" | "cycle" | "foreign_link" | "missing_relation" => {
                    json!([{"id":2,"name":"p","private":false,"archived":false}])
                }
                _ => json!([]),
            };
            public = public
                .with_body(body.to_string())
                .with_status(if case == "denied" {
                    403
                } else if case == "server_error" {
                    500
                } else {
                    200
                });
            if case == "cycle" {
                public = public.with_header(
                    "link",
                    "</orgs/o/repos?type=public&per_page=100>; rel=\"next\"",
                );
            }
            if case == "empty_progress" {
                public = public.with_header(
                    "link",
                    "</orgs/o/repos?type=public&per_page=100&page=2>; rel=\"next\"",
                );
            }
            if case == "foreign_link" {
                public =
                    public.with_header("link", "<https://example.invalid/repos>; rel=\"next\"");
            }
            if case == "invalid_link" {
                public = public
                    .with_header("link", "</previous>; rel=prev")
                    .with_header("link", "</next>; rel=\"next");
            }
            if case == "invalid_relation" {
                public = public
                    .with_header("link", "</previous>; rel=prev")
                    .with_header("link", "</next>; rel=\"next,next\"");
            }
            if case == "missing_relation" {
                public = public
                    .with_header("link", "</previous>; rel=prev")
                    .with_header("link", "</next>; title=\"next page\"");
            }
            if case == "conflicting_links" {
                public = public
                    .with_header("link", "</next>; rel=next")
                    .with_header("link", "</other>; rel=next");
            }
            let _public = public.create_async().await;
            let _defaults = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
            let _approval = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let _first_approval = get(
                &mut server,
                "/repos/o/p/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let _hidden_page = server
                .mock("GET", "/next")
                .match_header("authorization", mockito::Matcher::Missing)
                .with_body(r#"[{"id":3,"name":"hidden","private":false,"archived":false}]"#)
                .expect(0)
                .create_async()
                .await;
            let _hidden_approval = get(
                &mut server,
                "/repos/o/hidden/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"first_time_contributors"}),
            )
            .await;
            let put = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\n");
            let path = saved.path().to_str().expect("path");
            assert!(
                client(&server)
                    .diff_security(path)
                    .await
                    .expect_err("coverage cannot be proved")
                    .to_string()
                    .contains(expected),
                "{case}"
            );
            assert!(
                client(&server)
                    .sync(path, false)
                    .await
                    .expect_err("coverage failure must stop all writes")
                    .to_string()
                    .contains(expected),
                "{case}"
            );
            put.assert_async().await;
        }
    }

    #[tokio::test]
    async fn unselected_active_public_approval_must_be_read_before_sync_or_unarchive() {
        for status in [403, 404] {
            for unarchives in [false, true] {
                let mut server = mockito::Server::new_async().await;
                let _authenticated = server
                    .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                    .with_body("[]")
                    .create_async()
                    .await;
                let _public = server.mock("GET", "/orgs/o/repos?type=public&per_page=100").match_header("authorization", mockito::Matcher::Missing).with_body(json!([{"id":7,"name":"hidden","private":false,"visibility":"public","archived":unarchives}]).to_string()).create_async().await;
                let _defaults = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                let _org = get(
                    &mut server,
                    "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                    json!({"approval_policy":"all_external_contributors"}),
                )
                .await;
                let read = server
                    .mock(
                        "GET",
                        "/repos/o/hidden/actions/permissions/fork-pr-contributor-approval",
                    )
                    .match_header("authorization", "Bearer test-token")
                    .with_status(status)
                    .with_body("not permitted")
                    .expect(2)
                    .create_async()
                    .await;
                let put = server
                    .mock("PUT", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let patch = server
                    .mock("PATCH", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let saved = file(&format!("org: o\nactions: {{default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}}\n{}", if unarchives {"repos:\n- name: hidden\n  settings: {archived: false}\n"} else {""}));
                let path = saved.path().to_str().expect("path");
                assert!(client(&server)
                    .diff_security(path)
                    .await
                    .expect_err("unreadable public policy")
                    .to_string()
                    .contains(&status.to_string()));
                assert!(client(&server)
                    .sync(path, false)
                    .await
                    .expect_err("no activation or other writes")
                    .to_string()
                    .contains(&status.to_string()));
                for mock in [read, put, patch] {
                    mock.assert_async().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn independently_empty_or_inactive_public_scope_can_match_without_repository_admin_reads()
    {
        for archived_public in [false, true] {
            let mut server = mockito::Server::new_async().await;
            let _authenticated = server
                .mock("GET", "/orgs/o/repos?type=all&per_page=100")
                .with_body("[]")
                .create_async()
                .await;
            let _public = server.mock("GET", "/orgs/o/repos?type=public&per_page=100").match_header("authorization", mockito::Matcher::Missing).with_body(if archived_public {r#"[{"id":7,"name":"hidden","private":false,"visibility":"public","archived":true}]"#} else {"[]"}).create_async().await;
            let _defaults = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
            let _org = get(
                &mut server,
                "/orgs/o/actions/permissions/fork-pr-contributor-approval",
                json!({"approval_policy":"all_external_contributors"}),
            )
            .await;
            let read = server
                .mock(
                    "GET",
                    "/repos/o/hidden/actions/permissions/fork-pr-contributor-approval",
                )
                .expect(0)
                .create_async()
                .await;
            let put = server
                .mock("PUT", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved = file("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, approval_policy: all_external_contributors}\n");
            let path = saved.path().to_str().expect("path");
            assert!(!client(&server)
                .diff_security(path)
                .await
                .expect("independent coverage proves the active scope is empty"));
            client(&server)
                .sync(path, false)
                .await
                .expect("verified empty active scope");
            read.assert_async().await;
            put.assert_async().await;
        }
    }

    #[tokio::test]
    async fn organization_expansion_skips_only_repositories_that_stay_archived() {
        for (archive, unarchive, allowed) in [
            (Some(json!(true)), None, true),
            (Some(json!(true)), Some(true), true),
            (Some(json!(true)), Some(false), false),
            (Some(json!(false)), None, false),
            (Some(json!("false")), None, false),
            (Some(json!(null)), None, false),
            (None, None, false),
        ] {
            let mut server = mockito::Server::new_async().await;
            let _defaults = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
            let mut metadata =
                json!({"id":7,"name":"r","full_name":"o/r","private":false,"visibility":"public"});
            if let Some(archive) = archive {
                metadata["archived"] = archive;
            }
            let _detail = server
                .mock("GET", "/repos/o/r")
                .with_body(metadata.to_string())
                .create_async()
                .await;
            let put = server
                .mock("PUT", "/orgs/o/actions/permissions/workflow")
                .with_status(204)
                .expect(usize::from(allowed))
                .create_async()
                .await;
            let patch = server
                .mock("PATCH", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let saved = file(&format!("org: o\nactions: {{default_workflow_permissions: write, can_approve_pull_request_reviews: true}}\nrepos:\n- name: r\n  settings:\n    visibility: private\n{}", unarchive.map(|value| format!("    archived: {value}\n")).unwrap_or_default()));
            let result = client(&server)
                .sync(saved.path().to_str().expect("path"), false)
                .await;
            if allowed {
                result.expect("apply skips a repository that remains archived");
            } else {
                assert!(result.is_err());
            }
            put.assert_async().await;
            patch.assert_async().await;
        }
    }

    #[tokio::test]
    async fn unknown_visibility_prerequisite_without_creation_intent_never_changes_org_policy() {
        for status in [403, 404, 500] {
            for creation in ["", "  visibility: private\n"] {
                for restriction in ["visibility: private", "private: true"] {
                    let mut server = mockito::Server::new_async().await;
                    let _defaults = get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})).await;
                    let _unknown = server
                        .mock("GET", "/repos/o/r")
                        .with_status(status)
                        .create_async()
                        .await;
                    let _teams = get(&mut server, "/orgs/o/teams?per_page=100", json!([])).await;
                    let _repos = get(&mut server, "/orgs/o/repos?per_page=100", json!([])).await;
                    let _members =
                        get(&mut server, "/orgs/o/members?per_page=100", json!([])).await;
                    let writes = Arc::new(Mutex::new(Vec::new()));
                    let _org = record(
                        &mut server,
                        &writes,
                        "PUT",
                        "/orgs/o/actions/permissions/workflow",
                    )
                    .await;
                    let saved = file(&format!("org: o\nactions: {{default_workflow_permissions: write, can_approve_pull_request_reviews: true}}\nrepos:\n- name: r\n{creation}  settings: {{{restriction}}}\n"));
                    assert!(client(&server)
                        .sync(saved.path().to_str().expect("path"), false)
                        .await
                        .is_err());
                    let path = saved.path().to_str().expect("path");
                    client(&server)
                        .generate_config_and_write(path, false)
                        .await
                        .expect("export retains inaccessible prerequisite");
                    let exported =
                        Config::from_file_with_defaults(path, None).expect("reload export");
                    assert_eq!(exported.repos.len(), 1, "missing declaration retained");
                    assert!(requested_visibility(&exported.repos[0])
                        .expect("runtime target")
                        .is_some());
                    assert!(
                        client(&server).sync(path, false).await.is_err(),
                        "replay refuses unverifiable runtime prerequisite"
                    );
                    let observed = writes.lock().expect("writes").clone();
                    assert!(observed.is_empty(), "unknown runtime prerequisite changed org policy for HTTP{status}: {observed:?}");
                }
            }
        }
    }

    #[tokio::test]
    async fn malformed_visibility_cannot_be_laundered_through_actual_export() {
        for permissions in [
            "default_workflow_permissions: write, can_approve_pull_request_reviews: false",
            "default_workflow_permissions: read, can_approve_pull_request_reviews: true",
        ] {
            for settings in [
                "private: \"true\"",
                "private: \"false\"",
                "private: null",
                "private: 1",
                "private: []",
                "visibility: private, private: false",
                "visibility: public, private: true",
                "visibility: internal, private: false",
                "visibility: false",
                "visibility: invalid",
                "visibility: private, archived: \"false\"",
                "visibility: private, archived: null",
                "enabled: \"false\"",
                "enabled: \"true\"",
                "enabled: null",
                "enabled: 0",
                "enabled: []",
                "allowed_actions: unknown",
                "allowed_actions: false",
                "github_owned_allowed: \"false\"",
                "verified_allowed: null",
                "patterns_allowed: [true]",
                "patterns_allowed: \"*\"",
                "access_level: invalid",
                "allowed_actions: all, github_owned_allowed: false",
                "allowed_actions: local_only, verified_allowed: true",
                "allowed_actions: all, patterns_allowed: []",
            ] {
                let mut server = mockito::Server::new_async().await;
                let reads = server
                    .mock("GET", mockito::Matcher::Any)
                    .with_status(418)
                    .expect(0)
                    .create_async()
                    .await;
                let _fixture = export_fixture(&mut server, "r").await;
                let writes = Arc::new(Mutex::new(Vec::new()));
                let _put = record(
                    &mut server,
                    &writes,
                    "PUT",
                    "/orgs/o/actions/permissions/workflow",
                )
                .await;
                let original = format!("org: o\nactions: {{{permissions}}}\nrepos:\n- name: r\n  settings: {{{settings}}}\n");
                let saved = file(&original);
                let path = saved.path().to_str().expect("path");
                assert!(
                    client(&server).sync(path, false).await.is_err(),
                    "direct validation: {settings}"
                );
                let exported = client(&server).generate_config_and_write(path, false).await;
                if exported.is_ok() {
                    drop(client(&server).sync(path, false).await);
                }
                assert!(
                    exported.is_err(),
                    "export laundered {settings}; writes {:?}; file {}",
                    *writes.lock().expect("writes"),
                    std::fs::read_to_string(path).expect("file")
                );
                assert_eq!(
                    std::fs::read_to_string(path).expect("original file"),
                    original
                );
                assert!(writes.lock().expect("writes").is_empty());
                reads.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn org_only_visibility_dependency_keeps_explicit_unarchive_through_actual_export() {
        let mut server = mockito::Server::new_async().await;
        let _fixture = export_fixture_state(&mut server, "r", true).await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let _org = record(
            &mut server,
            &writes,
            "PUT",
            "/orgs/o/actions/permissions/workflow",
        )
        .await;
        let _patch = record(&mut server, &writes, "PATCH", "/repos/o/r").await;
        let saved = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\nrepos:\n- name: r\n  settings: {visibility: private, archived: false}\n");
        let path = saved.path().to_str().expect("path");
        assert!(client(&server)
            .sync(path, false)
            .await
            .expect_err("original narrowing/unarchive must precede inherited expansion")
            .to_string()
            .contains("narrow visibility in a separate sync"));
        client(&server)
            .generate_config_and_write(path, false)
            .await
            .expect("actual archived export");
        let exported = Config::from_file_with_defaults(path, None).expect("reload export");
        let result = client(&server).sync(path, false).await;
        assert!(
            result.is_err(),
            "export deactivated narrowing: settings {:?}, writes {:?}",
            exported.repos[0].settings,
            *writes.lock().expect("writes")
        );
        assert_eq!(
            exported.repos[0]
                .settings
                .get("archived")
                .and_then(|v| v.as_bool()),
            Some(false)
        );
        assert!(writes.lock().expect("writes").is_empty());
    }

    #[tokio::test]
    async fn runner_group_optional_workflow_fields_follow_pinned_schema_without_hiding_invalid_data(
    ) {
        for (extra, valid) in [
            (json!({}), true),
            (json!({"restricted_to_workflows":false}), true),
            (json!({"restricted_to_workflows":true}), false),
            (
                json!({"restricted_to_workflows":true,"selected_workflows":[]}),
                true,
            ),
            (json!({"restricted_to_workflows":null}), false),
            (json!({"restricted_to_workflows":"false"}), false),
            (json!({"selected_workflows":null}), false),
            (json!({"selected_workflows":"not-an-array"}), false),
        ] {
            let mut server = mockito::Server::new_async().await;
            let mut group = json!({"id":1,"name":"Default","inherited":false,"allows_public_repositories":false});
            group
                .as_object_mut()
                .expect("group")
                .extend(extra.as_object().expect("extra").clone());
            let _groups = get(
                &mut server,
                "/orgs/o/actions/runner-groups?per_page=100",
                json!({"total_count":1,"runner_groups":[group]}),
            )
            .await;
            let config = file("org: o\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: []}\n");
            let path = config.path().to_str().expect("path");
            let result = client(&server).diff_security(path).await;
            if valid {
                assert_eq!(
                    result.expect("valid workflow response"),
                    extra["restricted_to_workflows"] == true
                );
            } else {
                assert!(result.is_err(), "malformed or unverifiable restrictions");
            }
            let declared = Config::from_file_with_defaults(path, None).expect("config");
            let mut remote = declared.clone();
            let mut unread = Vec::new();
            client(&server)
                .populate_actions_policy(&mut remote, Some(&declared), &mut unread, None)
                .await
                .expect("ordinary policy read");
            assert_eq!(unread.is_empty(), valid);
        }
        let mut server = mockito::Server::new_async().await;
        let _groups = get(&mut server, "/orgs/o/actions/runner-groups?per_page=100", json!({"total_count":1,"runner_groups":[{"id":1,"name":"unlisted","inherited":false,"allows_public_repositories":false}]})).await;
        let config = file("org: o\nrunner_groups: []\n");
        assert!(client(&server)
            .diff_security(config.path().to_str().expect("path"))
            .await
            .expect("valid unlisted group is drift, not a parse error"));
    }

    #[tokio::test]
    async fn inactive_runner_workflow_selections_do_not_cause_permanent_drift() {
        let mut server = mockito::Server::new_async().await;
        let _groups = get(&mut server, "/orgs/o/actions/runner-groups?per_page=100", json!({"total_count":1,"runner_groups":[{"id":1,"name":"Default","inherited":false,"allows_public_repositories":false,"restricted_to_workflows":false,"selected_workflows":["o/r/.github/workflows/old.yml@main"]}]})).await;
        let config = file("org: o\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: []}\n");
        assert!(!client(&server)
            .diff_security(config.path().to_str().expect("path"))
            .await
            .expect("inactive selection is ignored by GitHub"));
    }
}

#[cfg(test)]
mod canonical_identity_tests {
    use super::*;

    #[tokio::test]
    async fn a_renamed_repository_alias_cannot_bypass_admission_removal() {
        let mut server = mockito::Server::new_async().await;
        let _inventory = server
            .mock("GET", "/orgs/o/repos?type=all&per_page=100")
            .with_body(r#"[{"id":7,"name":"canonical","private":true,"visibility":"private"}]"#)
            .create_async()
            .await;
        let _alias = server
            .mock("GET", "/repos/o/old-name")
            .with_body(r#"{"id":7,"name":"canonical","full_name":"o/canonical","private":true,"visibility":"private"}"#)
            .create_async()
            .await;
        let _canonical = server
            .mock("GET", "/repos/o/canonical")
            .with_body(r#"{"id":7,"name":"canonical","full_name":"o/canonical","private":true,"visibility":"private","archived":false}"#)
            .create_async()
            .await;
        let _policy = server
            .mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
            .with_body(r#"{"enabled_repositories":"selected"}"#)
            .create_async()
            .await;
        let _selected = server
            .mock(
                "GET",
                "/orgs/o/actions/permissions/self-hosted-runners/repositories?per_page=100",
            )
            .with_body(r#"{"total_count":1,"repositories":[{"id":7,"name":"canonical"}]}"#)
            .create_async()
            .await;
        let writes = server
            .mock("PUT", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let mut client = GitHubClient::new("test-token", "o");
        client.api_url = server.url();
        let config = Config::from_yaml_str("org: o\nactions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: [canonical]}\nrepos:\n- name: old-name\n  settings: {visibility: public}\n", "test").expect("config");
        let error = client
            .plan_actions_policy(&config)
            .await
            .expect_err("canonical identity remains admitted");
        assert!(
            error.to_string().contains("being made non-private"),
            "{error}"
        );
        writes.assert_async().await;
    }
}

#[cfg(test)]
mod declared_visibility_tests {
    use super::*;

    #[tokio::test]
    async fn selected_live_private_repo_with_top_level_public_visibility_is_refused() {
        let mut server = mockito::Server::new_async().await;
        let inventory = server
            .mock("GET", "/orgs/o/repos?type=all&per_page=100")
            .with_body(r#"[{"id":7,"name":"r","private":true}]"#)
            .expect(1)
            .create_async()
            .await;
        let writes = server
            .mock("PUT", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let mut client = GitHubClient::new("test-token", "o");
        client.api_url = server.url();
        let config = Config::from_yaml_str("org: o\nactions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: [r]}\nrepos:\n- name: r\n  visibility: public\n", "test").expect("legacy creation-only declaration parses");
        let error = client
            .plan_actions_policy(&config)
            .await
            .expect_err("conflicting declared visibility");
        assert!(
            error.to_string().contains("top-level visibility is public"),
            "{error}"
        );
        assert!(
            error.to_string().contains("creation-only"),
            "must not claim current sync publishes it: {error}"
        );
        inventory.assert_async().await;
        writes.assert_async().await;
    }

    #[test]
    fn top_level_visibility_keeps_legacy_creation_only_update_semantics() {
        let config =
            Config::from_yaml_str("org: o\nrepos:\n- name: r\n  visibility: public\n", "test")
                .expect("config");
        let repo = &config.repos[0];
        let current = RepoSettings::from([(
            "visibility".into(),
            serde_yaml::Value::String("private".into()),
        )]);
        assert_eq!(written_public(repo).expect("writes"), None);
        assert_eq!(
            ends_public(repo, Some(&current)).expect("existing"),
            Some(false)
        );
        assert_eq!(ends_public(repo, None).expect("new"), Some(true));
    }
}

#[cfg(test)]
mod credential_log_tests {
    use super::*;

    const CHILD_API: &str = "GH_CONFIG_LOG_TEST_CHILD_API";
    const CHILD_CASE: &str = "GH_CONFIG_LOG_TEST_CHILD_CASE";
    const AUTH: &str = "SYNTHETIC_LOG_AUTH_CREDENTIAL";
    const TEMP: &str = "SYNTHETIC_LOG_TEMP_CREDENTIAL";
    const OPAQUE: &str = "SYNTHETIC_LOG_OPAQUE_RESPONSE";
    const PASSWORD: &str = "SYNTHETIC_LOG_WEBHOOK_PASSWORD";
    const QUERY: &str = "SYNTHETIC_LOG_WEBHOOK_QUERY";
    const TEST: &str = "github::actions::credential_log_tests::api_diagnostics_keep_credentials_out_of_debug_and_trace_output";

    fn config(text: &str) -> Config {
        Config::from_yaml_str(text, "logging regression").expect("valid fixture")
    }

    async fn child(api: String, scenario: &str) {
        env_logger::try_init().expect("isolated logger");
        let client = GitHubClient {
            client: crate::github_http::GitHubHttp::new(AUTH),
            org: "o".into(),
            api_url: api,
        };
        let publication =
            "org: o\nrepos:\n- name: r\n  visibility: private\n  settings: {visibility: public}\n";
        let result: AppResult<()> = match scenario {
            "publication" => client.diff_security_config(&config(publication)).await.map(|drift| {
                assert!(!drift, "safe publication prerequisites match");
            }),
            "sync" => {
                let saved = tempfile::NamedTempFile::new().expect("config file");
                std::fs::write(saved.path(), publication).expect("write config");
                let mut client = client;
                client.sync(saved.path().to_str().expect("path"), true).await
            }
            "http_json" | "http_html" | "malformed_repo" => client.get_repo_settings("r").await.map(|_| ()),
            "access_level" => client.get_access_level("r").await.map(|_| ()),
            "live_mode" | "live_enabled" => {
                let yaml = if scenario == "live_mode" {
                    "org: o\nrepos: [{name: r, settings: {allowed_actions: selected, github_owned_allowed: false}}]\n"
                } else {
                    "org: o\nrepos: [{name: r, settings: {enabled: true}}]\n"
                };
                client.read_declared_actions_settings(&config(yaml).repos[0], false, ActionsSettingsRead::Verify).await.map(|_| ())
            }
            "webhook_payloads" => {
                let webhook = crate::config::WebhookConfig {
                    url: format!("https://synthetic-user:{PASSWORD}@example.invalid/hook?signature={QUERY}"),
                    content_type: "json".into(),
                    events: vec!["push".into()],
                };
                client.create_webhook("r", &webhook).await.expect("create");
                client.update_webhook("r", 9, &webhook).await
            }
            "org_policy" => client.read_org_actions().await.map(|_| ()),
            "admission_mode" => client.runner_admission().await.map(|_| ()),
            "fork_approval" => client.fork_approval().await.map(|_| ()),
            "workflow_settings" => client.workflow_settings("r").await.map(|_| ()),
            "inventory_typed" => client.get_all::<AdmissionRepo>(&format!("{}/orgs/o/repos?type=all&per_page=100", client.api_url)).await.map(|_| ()),
            "group_list" => client.actions_list::<LiveGroup>("/orgs/o/actions/runner-groups?per_page=100", "runner_groups").await.map(|_| ()),
            "webhook_inventory" => client.get_webhooks("r").await.map(|_| ()),
            "team" => client.get_team("t").await.map(|_| ()),
            "membership" => client.get_user_membership("u").await.map(|_| ()),
            "team_permissions" => client.get_team_repo_permission("t", "r").await.map(|_| ()) ,
            "projection" => client.diff_config(&config("org: o\nactions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false, self_hosted_runners: {enabled_repositories: none}}\n")).await.map(|_| ()),
            _ => panic!("unknown test scenario"),
        };
        if matches!(scenario, "publication" | "sync" | "webhook_payloads") {
            result.expect("successful operation");
        } else {
            let error = result.expect_err("malformed or rejected API response remains an error");
            log::error!("Application error: {error}");
        }
    }

    async fn response(
        server: &mut mockito::ServerGuard,
        method: &str,
        path: &str,
        status: usize,
        body: String,
        count: usize,
    ) -> mockito::Mock {
        server
            .mock(method, path)
            .match_header("authorization", format!("Bearer {AUTH}").as_str())
            .with_status(status)
            .with_body(body)
            .expect(count)
            .create_async()
            .await
    }

    #[tokio::test]
    async fn api_diagnostics_keep_credentials_out_of_debug_and_trace_output() {
        if let Ok(api) = std::env::var(CHILD_API) {
            child(api, &std::env::var(CHILD_CASE).expect("child scenario")).await;
            return;
        }
        for level in ["debug", "trace"] {
            for scenario in [
                "publication",
                "sync",
                "http_json",
                "http_html",
                "malformed_repo",
                "access_level",
                "live_mode",
                "live_enabled",
                "webhook_payloads",
                "org_policy",
                "admission_mode",
                "fork_approval",
                "workflow_settings",
                "inventory_typed",
                "group_list",
                "webhook_inventory",
                "team",
                "membership",
                "team_permissions",
                "projection",
            ] {
                let mut server = mockito::Server::new_async().await;
                let mut mocks = Vec::new();
                let repository = json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false,"temp_clone_token":TEMP,"future_sensitive_field":OPAQUE});
                match scenario {
                    "publication" | "sync" => {
                        mocks.push(response(&mut server, "GET", "/repos/o/r", 200, repository.to_string(), if scenario == "sync" {2} else {1}).await);
                        mocks.push(response(&mut server, "GET", "/orgs/o/repos?type=all&per_page=100", 200, json!([repository]).to_string(), 1).await);
                        mocks.push(response(&mut server, "GET", "/orgs/o/actions/permissions/self-hosted-runners", 200, json!({"enabled_repositories":"none"}).to_string(), 1).await);
                    }
                    "http_json" => mocks.push(response(&mut server, "GET", "/repos/o/r", 403, json!({"message":OPAQUE,"temp_clone_token":TEMP}).to_string(), 1).await),
                    "http_html" => mocks.push(response(&mut server, "GET", "/repos/o/r", 502, format!("<html>{TEMP} {OPAQUE}</html>"), 1).await),
                    "malformed_repo" => mocks.push(response(&mut server, "GET", "/repos/o/r", 200, format!("{{\"temp_clone_token\":\"{TEMP}\", BROKEN"), 1).await),
                    "access_level" => mocks.push(response(&mut server, "GET", "/repos/o/r/actions/permissions/access", 200, json!({"access_level":TEMP,"future_sensitive_field":OPAQUE}).to_string(), 1).await),
                    "live_mode" | "live_enabled" => {
                        let body = if scenario == "live_mode" {json!({"enabled":true,"allowed_actions":TEMP})} else {json!({"enabled":TEMP,"allowed_actions":"all"})};
                        mocks.push(response(&mut server, "GET", "/repos/o/r/actions/permissions", 200, body.to_string(), 1).await);
                    }
                    "webhook_payloads" => {
                        mocks.push(response(&mut server, "POST", "/repos/o/r/hooks", 204, String::new(), 1).await);
                        mocks.push(response(&mut server, "PATCH", "/repos/o/r/hooks/9", 204, String::new(), 1).await);
                    }
                    "org_policy" => mocks.push(response(&mut server, "GET", "/orgs/o/actions/permissions/workflow", 200, json!({"default_workflow_permissions":TEMP,"can_approve_pull_request_reviews":false}).to_string(), 1).await),
                    "admission_mode" => mocks.push(response(&mut server, "GET", "/orgs/o/actions/permissions/self-hosted-runners", 200, json!({"enabled_repositories":TEMP}).to_string(), 1).await),
                    "fork_approval" => mocks.push(response(&mut server, "GET", "/orgs/o/actions/permissions/fork-pr-contributor-approval", 200, json!({"approval_policy":TEMP}).to_string(), 1).await),
                    "workflow_settings" => mocks.push(response(&mut server, "GET", "/repos/o/r/actions/permissions/workflow", 200, json!({"default_workflow_permissions":TEMP,"can_approve_pull_request_reviews":false}).to_string(), 1).await),
                    "inventory_typed" => mocks.push(response(&mut server, "GET", "/orgs/o/repos?type=all&per_page=100", 200, json!([{"id":7,"name":"r","private":TEMP}]).to_string(), 1).await),
                    "group_list" => mocks.push(response(&mut server, "GET", "/orgs/o/actions/runner-groups?per_page=100", 200, json!({"total_count":1,"runner_groups":[{"id":1,"name":"Default","allows_public_repositories":false,"inherited":TEMP}]}).to_string(), 1).await),
                    "webhook_inventory" => mocks.push(response(&mut server, "GET", "/repos/o/r/hooks?per_page=100", 200, json!([{"id":TEMP,"url":"https://api.github.com/repos/o/r/hooks/9","name":"web","active":true,"events":["push"],"config":{"url":"https://example.invalid/hook","content_type":"json"}}]).to_string(), 1).await),
                    "team" => mocks.push(response(&mut server, "GET", "/orgs/o/teams/t", 200, json!(TEMP).to_string(), 1).await),
                    "membership" => mocks.push(response(&mut server, "GET", "/orgs/o/memberships/u", 200, json!(TEMP).to_string(), 1).await),
                    "team_permissions" => mocks.push(response(&mut server, "GET", "/orgs/o/teams/t/repos/o/r", 200, json!(TEMP).to_string(), 1).await),
                    "projection" => {
                        mocks.push(response(&mut server, "GET", "/orgs/o/actions/permissions/workflow", 200, json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}).to_string(), 1).await);
                        mocks.push(response(&mut server, "GET", "/orgs/o/teams?per_page=100", 200, "[]".into(), 1).await);
                        mocks.push(response(&mut server, "GET", "/orgs/o/repos?per_page=100", 200, json!([{"id":7,"name":"r","private":TEMP}]).to_string(), 1).await);
                    }
                    _ => panic!("unknown scenario"),
                }
                mocks.push(
                    server
                        .mock("GET", mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await,
                );
                if scenario != "webhook_payloads" {
                    for method in ["POST", "PUT", "PATCH"] {
                        mocks.push(
                            server
                                .mock(method, mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await,
                        );
                    }
                }
                let output =
                    tokio::process::Command::new(std::env::current_exe().expect("test executable"))
                        .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                        .env(CHILD_API, server.url())
                        .env(CHILD_CASE, scenario)
                        .env("RUST_LOG", level)
                        .env_remove("GITHUB_TOKEN")
                        .env_remove("GH_TOKEN")
                        .output()
                        .await
                        .expect("isolated logging subprocess");
                assert!(
                    output.status.success(),
                    "{scenario}/{level}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let combined = format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                for canary in [AUTH, TEMP, OPAQUE, PASSWORD, QUERY] {
                    assert!(
                        !combined.contains(canary),
                        "synthetic credential escaped in {scenario}/{level}"
                    );
                }
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("returned"),
                    "safe HTTP diagnostics remain visible: {scenario}/{level}"
                );
                for mock in mocks {
                    mock.assert_async().await;
                }
            }
        }
    }
}

#[cfg(test)]
mod transfer_workflow_tests {
    use super::*;

    fn client(server: &mockito::ServerGuard) -> GitHubClient {
        GitHubClient {
            client: GitHubHttp::new("synthetic-transfer-auth"),
            org: "o".into(),
            api_url: server.url(),
        }
    }

    #[tokio::test]
    async fn transfers_refuse_workflow_increases_before_any_write() {
        for legacy in [false, true] {
            for alias in [false, true] {
                for (held, wanted) in [
                    (json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}), "default_workflow_permissions: write"),
                    (json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}), "can_approve_pull_request_reviews: true"),
                    (json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":true}), "default_workflow_permissions: write, can_approve_pull_request_reviews: false"),
                    (json!({}), "can_approve_pull_request_reviews: true"),
                ] {
                    for operation in ["plan", "security", "dry-run", "apply"] {
                        let mut server = mockito::Server::new_async().await;
                        let name = if alias { "old" } else { "r" };
                        let inventory = server.mock("GET", "/orgs/o/repos?type=all&per_page=100").with_body(json!([{"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false}]).to_string()).expect(1).create_async().await;
                        let org = server.mock("GET", "/orgs/o/actions/permissions/workflow").with_body(json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}).to_string()).expect(1).create_async().await;
                        let workflow = server.mock("GET", format!("/repos/o/{name}/actions/permissions/workflow").as_str()).with_body(held.to_string()).expect(1).create_async().await;
                        let mut reads = vec![inventory, org, workflow];
                        for path in ["/repos/o/old", "/repos/o/r"] {
                            reads.push(server.mock("GET", path).with_body(json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false}).to_string()).expect(usize::from(alias)).create_async().await);
                        }
                        let mut forbidden = Vec::new();
                        for method in ["GET", "PUT", "PATCH", "POST", "DELETE"] {
                            forbidden.push(server.mock(method,mockito::Matcher::Any).expect(0).create_async().await);
                        }
                        let settings = if legacy { format!("new_owner: other, {wanted}") } else { "new_owner: other".into() };
                        let actions = if legacy { String::new() } else { format!("  actions: {{{wanted}}}\n") };
                        let text = format!("org: o\nteams: [{{name: t, members: []}}]\nrepos:\n- name: {name}\n  settings: {{{settings}}}\n{actions}");
                        let config = Config::from_yaml_str(&text,"transfer regression").expect("supported canonical/legacy declaration");
                        let file = tempfile::NamedTempFile::new().expect("file");
                        std::fs::write(file.path(),text).expect("write");
                        let mut api = client(&server);
                        let error = match operation {
                            "plan" => api.plan_actions_policy(&config).await.expect_err("transfer must be refused").to_string(),
                            "security" => api.diff_security(file.path().to_str().expect("path")).await.expect_err("transfer must be refused").to_string(),
                            _ => api.sync(file.path().to_str().expect("path"),operation=="dry-run").await.expect_err("transfer must be refused").to_string(),
                        };
                        if held.as_object().is_some_and(|fields| fields.is_empty()) { assert!(error.contains("invalid live default_workflow_permissions"), "{error}"); } else { assert!(error.contains("transfer") && error.contains("separate"), "{operation}/{legacy}/{alias}: {error}"); }
                        for mock in reads.into_iter().chain(forbidden) { mock.assert_async().await; }
                    }
                }
            }
        }
    }
    #[tokio::test]
    async fn transfers_preserve_source_noops_and_reduction_order() {
        use std::sync::{Arc, Mutex};
        for legacy in [false, true] {
            for mode in ["noop", "reduce", "empty", "omitted"] {
                for dry_run in [false, true] {
                    let mut server = mockito::Server::new_async().await;
                    let managed = matches!(mode, "noop" | "reduce");
                    let mut mocks = Vec::new();
                    mocks.push(server.mock("GET", "/orgs/o/repos?type=all&per_page=100").with_body(json!([{"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false}]).to_string()).expect(usize::from(managed)).create_async().await);
                    mocks.push(server.mock("GET", "/orgs/o/actions/permissions/workflow").with_body(json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}).to_string()).expect(usize::from(mode=="noop")).create_async().await);
                    mocks.push(server.mock("GET", "/repos/o/r/actions/permissions/workflow").with_body(json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}).to_string()).expect(usize::from(managed)).create_async().await);
                    mocks.push(server.mock("GET", "/repos/o/r").with_body(json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false}).to_string()).expect(1).create_async().await);
                    let events = Arc::new(Mutex::new(Vec::new()));
                    let recorded = Arc::clone(&events);
                    mocks.push(server.mock("PUT", "/repos/o/r/actions/permissions/workflow").match_body(mockito::Matcher::Json(json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}))).with_status(204).with_body_from_request(move |_| { recorded.lock().expect("events").push("workflow"); Vec::new() }).expect(usize::from(!dry_run && mode=="reduce")).create_async().await);
                    let recorded = Arc::clone(&events);
                    mocks.push(
                        server
                            .mock("POST", "/repos/o/r/transfer")
                            .match_body(mockito::Matcher::Json(json!({"new_owner":"other"})))
                            .with_status(202)
                            .with_body("{}")
                            .with_body_from_request(move |_| {
                                recorded.lock().expect("events").push("transfer");
                                b"{}".to_vec()
                            })
                            .expect(usize::from(!dry_run))
                            .create_async()
                            .await,
                    );
                    for method in ["GET", "POST", "PATCH", "PUT", "DELETE"] {
                        mocks.push(
                            server
                                .mock(method, mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await,
                        );
                    }
                    let wanted = if mode == "reduce" {
                        "default_workflow_permissions: read, can_approve_pull_request_reviews: false"
                    } else {
                        "default_workflow_permissions: write, can_approve_pull_request_reviews: true"
                    };
                    let settings = if legacy && managed {
                        format!("new_owner: other, {wanted}")
                    } else {
                        "new_owner: other".into()
                    };
                    let actions = if !legacy && managed {
                        format!("  actions: {{{wanted}}}\n")
                    } else if mode == "empty" {
                        "  actions: {}\n".into()
                    } else {
                        String::new()
                    };
                    let text =
                        format!("org: o\nrepos:\n- name: r\n  settings: {{{settings}}}\n{actions}");
                    let file = tempfile::NamedTempFile::new().expect("file");
                    std::fs::write(file.path(), text).expect("write");
                    client(&server)
                        .sync(file.path().to_str().expect("path"), dry_run)
                        .await
                        .expect("source no-op/reduction supported");
                    let expected = if dry_run {
                        vec![]
                    } else if mode == "reduce" {
                        vec!["workflow", "transfer"]
                    } else {
                        vec!["transfer"]
                    };
                    assert_eq!(
                        *events.lock().expect("events"),
                        expected,
                        "{mode}/{legacy}/{dry_run}"
                    );
                    for mock in mocks {
                        mock.assert_async().await;
                    }
                }
            }
        }
    }
    #[tokio::test]
    async fn cross_row_transfer_aliases_refuse_before_any_write() {
        for legacy in [false, true] {
            for transfer_first in [false, true] {
                for alias in ["old", "OLD"] {
                    for wanted in [
                        "default_workflow_permissions: write",
                        "can_approve_pull_request_reviews: true",
                    ] {
                        for operation in ["plan", "security", "dry-run", "apply"] {
                            let mut server = mockito::Server::new_async().await;
                            let mut mocks = Vec::new();
                            mocks.push(server.mock("GET", "/orgs/o/repos?type=all&per_page=100").with_body(json!([{"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false}]).to_string()).expect(1).create_async().await);
                            let detail = json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false});
                            mocks.push(
                                server
                                    .mock("GET", format!("/repos/o/{alias}").as_str())
                                    .with_body(detail.to_string())
                                    .expect(1)
                                    .create_async()
                                    .await,
                            );
                            mocks.push(
                                server
                                    .mock("GET", "/repos/o/r")
                                    .with_body(detail.to_string())
                                    .expect(1)
                                    .create_async()
                                    .await,
                            );
                            mocks.push(server.mock("GET","/orgs/o/actions/permissions/workflow").with_body(json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}).to_string()).expect_at_least(0).expect_at_most(1).create_async().await);
                            mocks.push(server.mock("GET","/repos/o/r/actions/permissions/workflow").with_body(json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}).to_string()).expect_at_least(0).expect_at_most(1).create_async().await);
                            for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                                mocks.push(
                                    server
                                        .mock(method, mockito::Matcher::Any)
                                        .expect(0)
                                        .create_async()
                                        .await,
                                );
                            }
                            let transfer =
                                format!("- name: {alias}\n  settings: {{new_owner: other}}\n");
                            let workflow = if legacy {
                                format!("- name: r\n  settings: {{{wanted}}}\n")
                            } else {
                                format!("- name: r\n  actions: {{{wanted}}}\n")
                            };
                            let rows = if transfer_first {
                                transfer + &workflow
                            } else {
                                workflow + &transfer
                            };
                            let text = format!(
                                "org: o\nteams: [{{name: t, members: []}}]\nrepos:\n{rows}"
                            );
                            let parsed = Config::from_yaml_str(&text, "cross-row transfer")
                                .expect("distinct declarations");
                            let file = tempfile::NamedTempFile::new().expect("file");
                            std::fs::write(file.path(), text).expect("write");
                            let mut api = client(&server);
                            let error = match operation {
                                "plan" => api
                                    .plan_actions_policy(&parsed)
                                    .await
                                    .expect_err("duplicate canonical identity must be refused")
                                    .to_string(),
                                "security" => api
                                    .diff_security(file.path().to_str().expect("path"))
                                    .await
                                    .expect_err("duplicate canonical identity must be refused")
                                    .to_string(),
                                _ => api
                                    .sync(
                                        file.path().to_str().expect("path"),
                                        operation == "dry-run",
                                    )
                                    .await
                                    .expect_err("duplicate canonical identity must be refused")
                                    .to_string(),
                            };
                            assert!(
                                error.contains("same canonical repository"),
                                "{operation}/{legacy}/{transfer_first}/{alias}: {error}"
                            );
                            for mock in mocks {
                                mock.assert_async().await;
                            }
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn unresolved_transfer_identity_blocks_actual_workflow_increases() {
        for legacy in [false, true] {
            for transfer_first in [false, true] {
                for wanted in [
                    "default_workflow_permissions: write",
                    "can_approve_pull_request_reviews: true",
                ] {
                    for operation in ["plan", "security", "dry-run", "apply"] {
                        let mut server = mockito::Server::new_async().await;
                        let mut mocks = Vec::new();
                        mocks.push(server.mock("GET","/orgs/o/repos?type=all&per_page=100").with_body(json!([{"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false}]).to_string()).expect(1).create_async().await);
                        mocks.push(
                            server
                                .mock("GET", "/repos/o/old")
                                .with_status(404)
                                .expect(1)
                                .create_async()
                                .await,
                        );
                        // A later read could expose the guarded repository; planning must refuse first.
                        mocks.push(server.mock("GET","/repos/o/old").with_body(json!({"id":7,"name":"r","full_name":"o/r","private":true,"visibility":"private","archived":false}).to_string()).expect(0).create_async().await);
                        mocks.push(server.mock("GET","/orgs/o/actions/permissions/workflow").with_body(json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}).to_string()).expect(1).create_async().await);
                        mocks.push(server.mock("GET","/repos/o/r/actions/permissions/workflow").with_body(json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}).to_string()).expect(1).create_async().await);
                        for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                            mocks.push(
                                server
                                    .mock(method, mockito::Matcher::Any)
                                    .expect(0)
                                    .create_async()
                                    .await,
                            );
                        }
                        let transfer =
                            "- name: old\n  visibility: private\n  settings: {new_owner: other}\n"
                                .to_string();
                        let workflow = if legacy {
                            format!("- name: r\n  settings: {{{wanted}}}\n")
                        } else {
                            format!("- name: r\n  actions: {{{wanted}}}\n")
                        };
                        let rows = if transfer_first {
                            transfer + &workflow
                        } else {
                            workflow + &transfer
                        };
                        let text = format!("org: o\nrepos:\n{rows}");
                        let parsed =
                            Config::from_yaml_str(&text, "unresolved transfer").expect("config");
                        let file = tempfile::NamedTempFile::new().expect("file");
                        std::fs::write(file.path(), text).expect("write");
                        let mut api = client(&server);
                        let error = match operation {
                            "plan" => api
                                .plan_actions_policy(&parsed)
                                .await
                                .expect_err("unresolved transfer must be refused")
                                .to_string(),
                            "security" => api
                                .diff_security(file.path().to_str().expect("path"))
                                .await
                                .expect_err("unresolved transfer must be refused")
                                .to_string(),
                            _ => api
                                .sync(file.path().to_str().expect("path"), operation == "dry-run")
                                .await
                                .expect_err("unresolved transfer must be refused")
                                .to_string(),
                        };
                        assert!(
                            error.contains("unresolved transfer"),
                            "{operation}/{legacy}/{transfer_first}: {error}"
                        );
                        for mock in mocks {
                            mock.assert_async().await;
                        }
                    }
                }
            }
        }
    }

    fn detail(name: &str, id: u64) -> serde_json::Value {
        json!({"id":id,"name":name,"full_name":format!("o/{name}"),"private":true,"visibility":"private","archived":false})
    }
    async fn mock_get(
        server: &mut mockito::ServerGuard,
        path: &str,
        body: serde_json::Value,
        count: usize,
    ) -> mockito::Mock {
        server
            .mock("GET", path)
            .with_body(body.to_string())
            .expect(count)
            .create_async()
            .await
    }

    #[tokio::test]
    async fn distinct_transfer_and_workflow_ids_keep_sync_order() {
        use std::sync::{Arc, Mutex};
        for legacy in [false, true] {
            for transfer_first in [false, true] {
                for dry_run in [false, true] {
                    let mut server = mockito::Server::new_async().await;
                    let mut mocks = Vec::new();
                    mocks.push(
                        mock_get(
                            &mut server,
                            "/orgs/o/repos?type=all&per_page=100",
                            json!([detail("r", 7), detail("t", 8)]),
                            1,
                        )
                        .await,
                    );
                    mocks.push(mock_get(&mut server, "/repos/o/old", detail("t", 8), 2).await);
                    mocks.push(mock_get(&mut server, "/repos/o/t", detail("t", 8), 1).await);
                    mocks.push(mock_get(&mut server, "/repos/o/r", detail("r", 7), 1).await);
                    mocks.push(mock_get(&mut server,"/orgs/o/actions/permissions/workflow",json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),1).await);
                    mocks.push(mock_get(&mut server,"/repos/o/r/actions/permissions/workflow",json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),1).await);
                    let events = Arc::new(Mutex::new(Vec::new()));
                    let recorded = Arc::clone(&events);
                    mocks.push(
                        server
                            .mock("POST", "/repos/o/old/transfer")
                            .match_body(mockito::Matcher::Json(json!({"new_owner":"other"})))
                            .with_status(202)
                            .with_body_from_request(move |_| {
                                recorded.lock().expect("events").push("transfer");
                                b"{}".to_vec()
                            })
                            .expect(usize::from(!dry_run))
                            .create_async()
                            .await,
                    );
                    let recorded = Arc::clone(&events);
                    mocks.push(server.mock("PUT","/repos/o/r/actions/permissions/workflow").match_body(mockito::Matcher::Json(json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}))).with_status(204).with_body_from_request(move |_| {recorded.lock().expect("events").push("workflow");Vec::new()}).expect(usize::from(!dry_run)).create_async().await);
                    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                        mocks.push(
                            server
                                .mock(method, mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await,
                        );
                    }
                    let transfer = "- name: old\n  settings: {new_owner: other}\n".to_string();
                    let policy="default_workflow_permissions: write, can_approve_pull_request_reviews: true";
                    let workflow = if legacy {
                        format!("- name: r\n  settings: {{{policy}}}\n")
                    } else {
                        format!("- name: r\n  actions: {{{policy}}}\n")
                    };
                    let rows = if transfer_first {
                        transfer + &workflow
                    } else {
                        workflow + &transfer
                    };
                    let file = tempfile::NamedTempFile::new().expect("file");
                    std::fs::write(file.path(), format!("org: o\nrepos:\n{rows}")).expect("write");
                    client(&server)
                        .sync(file.path().to_str().expect("path"), dry_run)
                        .await
                        .expect("distinct owned repositories remain supported");
                    let expected = if dry_run {
                        vec![]
                    } else if transfer_first {
                        vec!["transfer", "workflow"]
                    } else {
                        vec!["workflow", "transfer"]
                    };
                    assert_eq!(*events.lock().expect("events"), expected);
                    for mock in mocks {
                        mock.assert_async().await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn unresolved_transfers_keep_noop_reduction_and_creation_scope() {
        for legacy in [false, true] {
            for mode in ["transfer-only", "noop", "reduce", "ordinary-creation"] {
                for operation in ["plan", "security"] {
                    let managed = mode != "transfer-only";
                    let transfer = mode != "ordinary-creation";
                    let mut server = mockito::Server::new_async().await;
                    let mut mocks = Vec::new();
                    mocks.push(
                        mock_get(
                            &mut server,
                            "/orgs/o/repos?type=all&per_page=100",
                            json!([detail("r", 7)]),
                            usize::from(managed),
                        )
                        .await,
                    );
                    mocks.push(
                        server
                            .mock("GET", "/repos/o/new")
                            .with_status(404)
                            .expect(usize::from(managed && transfer))
                            .create_async()
                            .await,
                    );
                    mocks.push(mock_get(&mut server,"/orgs/o/actions/permissions/workflow",json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}),usize::from(matches!(mode,"noop"|"ordinary-creation"))).await);
                    let held = if mode == "ordinary-creation" {
                        json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false})
                    } else {
                        json!({"default_workflow_permissions":"write","can_approve_pull_request_reviews":true})
                    };
                    mocks.push(
                        mock_get(
                            &mut server,
                            "/repos/o/r/actions/permissions/workflow",
                            held,
                            usize::from(managed),
                        )
                        .await,
                    );
                    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                        mocks.push(
                            server
                                .mock(method, mockito::Matcher::Any)
                                .expect(0)
                                .create_async()
                                .await,
                        );
                    }
                    let new_settings = if transfer { "new_owner: other" } else { "" };
                    let mut rows = format!(
                        "- name: new\n  visibility: private\n  settings: {{{new_settings}}}\n"
                    );
                    if managed {
                        let wanted = if mode == "reduce" {
                            "default_workflow_permissions: read, can_approve_pull_request_reviews: false"
                        } else {
                            "default_workflow_permissions: write, can_approve_pull_request_reviews: true"
                        };
                        rows += &if legacy {
                            format!("- name: r\n  settings: {{{wanted}}}\n")
                        } else {
                            format!("- name: r\n  actions: {{{wanted}}}\n")
                        };
                    }
                    let text = format!("org: o\nrepos:\n{rows}");
                    let expected = matches!(mode, "reduce" | "ordinary-creation");
                    let file = tempfile::NamedTempFile::new().expect("file");
                    std::fs::write(file.path(), &text).expect("write");
                    let api = client(&server);
                    if operation == "plan" {
                        let parsed =
                            Config::from_yaml_str(&text, "scope controls").expect("config");
                        let plan = api
                            .plan_actions_policy(&parsed)
                            .await
                            .expect("supported scope");
                        assert_eq!(plan.0.len(), usize::from(expected));
                    } else {
                        assert_eq!(
                            api.diff_security(file.path().to_str().expect("path"))
                                .await
                                .expect("supported scope"),
                            expected
                        );
                    }
                    for mock in mocks {
                        mock.assert_async().await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn transfer_alias_identity_errors_refuse_before_writes() {
        for failure in [
            "forbidden",
            "malformed",
            "wrong-owner",
            "canonical-forbidden",
            "canonical-missing",
            "canonical-changed",
        ] {
            for operation in ["plan", "security", "dry-run", "apply"] {
                let mut server = mockito::Server::new_async().await;
                let mut mocks = Vec::new();
                mocks.push(
                    mock_get(
                        &mut server,
                        "/orgs/o/repos?type=all&per_page=100",
                        json!([detail("r", 7), detail("t", 8)]),
                        1,
                    )
                    .await,
                );
                let mut alias = detail("t", 8);
                if failure == "malformed" {
                    alias["id"] = json!(0);
                }
                if failure == "wrong-owner" {
                    alias["full_name"] = json!("other/t");
                }
                mocks.push(
                    server
                        .mock("GET", "/repos/o/old")
                        .with_status(if failure == "forbidden" { 403 } else { 200 })
                        .with_body(alias.to_string())
                        .expect(1)
                        .create_async()
                        .await,
                );
                let canonical_status = match failure {
                    "canonical-forbidden" => 403,
                    "canonical-missing" => 404,
                    _ => 200,
                };
                mocks.push(
                    server
                        .mock("GET", "/repos/o/t")
                        .with_status(canonical_status)
                        .with_body(
                            detail("t", if failure == "canonical-changed" { 9 } else { 8 })
                                .to_string(),
                        )
                        .expect(usize::from(failure.starts_with("canonical-")))
                        .create_async()
                        .await,
                );
                for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                    mocks.push(
                        server
                            .mock(method, mockito::Matcher::Any)
                            .expect(0)
                            .create_async()
                            .await,
                    );
                }
                let text="org: o\nrepos:\n- name: old\n  settings: {new_owner: other}\n- name: r\n  actions: {default_workflow_permissions: write}\n";
                let file = tempfile::NamedTempFile::new().expect("file");
                std::fs::write(file.path(), text).expect("write");
                let mut api = client(&server);
                let error = match operation {
                    "plan" => api
                        .plan_actions_policy(
                            &Config::from_yaml_str(text, "identity errors").expect("config"),
                        )
                        .await
                        .expect_err("identity failure")
                        .to_string(),
                    "security" => api
                        .diff_security(file.path().to_str().expect("path"))
                        .await
                        .expect_err("identity failure")
                        .to_string(),
                    _ => api
                        .sync(file.path().to_str().expect("path"), operation == "dry-run")
                        .await
                        .expect_err("identity failure")
                        .to_string(),
                };
                assert!(
                    error.contains("canonical") || error.contains("403") || error.contains("404"),
                    "{failure}/{operation}: {error}"
                );
                for mock in mocks {
                    mock.assert_async().await;
                }
            }
        }
    }
}
