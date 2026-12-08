//! Read, plan, and apply explicitly declared Actions security policies.
//!
//! Every admission decision is validated before the first write. Runner admission
//! changes precede repository visibility writes, so publishing a repo cannot retain
//! repository-level runner access by accident.

use super::*;
use crate::config::{
    ForkApprovalPolicy, RunnerAdmission, RunnerGroup, SelfHostedRunners, WorkflowSettings,
};

#[derive(Debug)]
pub(super) struct PolicyChange {
    method: Method,
    url: String,
    body: serde_json::Value,
    description: String,
    /// New/archived repositories get this policy only after creation/unarchive.
    after_repo_ready: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AdmissionRepo {
    id: u64,
    name: String,
    private: bool,
    #[serde(default)]
    archived: bool,
}

#[derive(Debug, Deserialize)]
struct LiveGroup {
    id: u64,
    name: String,
    allows_public_repositories: bool,
    restricted_to_workflows: bool,
    selected_workflows: Vec<String>,
    #[serde(default)]
    inherited: bool,
    #[serde(default)]
    workflow_restrictions_read_only: bool,
}

impl LiveGroup {
    fn policy(&self) -> RunnerGroup {
        RunnerGroup {
            name: self.name.clone(),
            allows_public_repositories: self.allows_public_repositories,
            restricted_to_workflows: self.restricted_to_workflows,
            selected_workflows: if self.restricted_to_workflows {
                sorted(&self.selected_workflows)
            } else {
                Vec::new()
            },
        }
    }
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

impl GitHubClient {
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
        while let Some(url) = next {
            let response = self.get(&url).await?;
            next = next_page(response.headers())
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
            let entries: Vec<T> = serde_json::from_value(body[key].clone())
                .map_err(|e| AppError::GitHubApi(format!("Invalid {key} from {url}: {e}")))?;
            result.extend(entries);
        }
        if expected != Some(result.len() as u64) {
            return Err(AppError::GitHubApi(format!(
                "Incomplete Actions list {path}: read {} entries, expected {expected:?}",
                result.len()
            )));
        }
        Ok(result)
    }

    async fn runner_policy(&self) -> AppResult<SelfHostedRunners> {
        let path = format!("/orgs/{}/actions/permissions/self-hosted-runners", self.org);
        let state = self.actions_value(&path).await?;
        let mode: RunnerAdmission = serde_json::from_value(state["enabled_repositories"].clone())?;
        let selected_repositories = if mode == RunnerAdmission::Selected {
            let repos: Vec<serde_json::Value> = self
                .actions_list(&format!("{path}/repositories?per_page=100"), "repositories")
                .await?;
            repos
                .into_iter()
                .map(|r| {
                    r["name"].as_str().map(String::from).ok_or_else(|| {
                        AppError::GitHubApi("Selected runner repository has no name".into())
                    })
                })
                .collect::<AppResult<Vec<_>>>()?
        } else {
            Vec::new()
        };
        Ok(normalized_policy(SelfHostedRunners {
            enabled_repositories: mode,
            selected_repositories,
        }))
    }

    async fn fork_approval(&self) -> AppResult<ForkApprovalPolicy> {
        let state = self
            .actions_value(&format!(
                "/orgs/{}/actions/permissions/fork-pr-contributor-approval",
                self.org
            ))
            .await?;
        serde_json::from_value(state["approval_policy"].clone()).map_err(AppError::Json)
    }

    async fn workflow_settings(&self, repo: &str) -> AppResult<WorkflowSettings> {
        let state = self
            .actions_value(&format!(
                "/repos/{}/{repo}/actions/permissions/workflow",
                self.org
            ))
            .await?;
        Ok(WorkflowSettings {
            default_workflow_permissions: Some(serde_json::from_value(
                state["default_workflow_permissions"].clone(),
            )?),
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

    /// Preflight *all* security policy reads and validation before performing any writes.
    pub(super) async fn plan_actions_policy(
        &self,
        config: &Config,
    ) -> AppResult<(Vec<PolicyChange>, Vec<String>)> {
        let mut plan = Vec::new();
        let mut unmanaged = Vec::new();
        let desired_admission = config
            .actions
            .as_ref()
            .and_then(|a| a.self_hosted_runners.as_ref());
        let mut selected_ids = Vec::new();
        // One complete inventory supplies current privacy and archive state. Missing
        // entries never imply permission to admit or create a repository.
        let needs_inventory = desired_admission
            .is_some_and(|p| !p.selected_repositories.is_empty())
            || config
                .repos
                .iter()
                .any(|r| r.actions.as_ref().is_some_and(|a| a.is_managed()));
        let inventory: Vec<AdmissionRepo> = if needs_inventory {
            self.get_all(&format!(
                "{}/orgs/{}/repos?type=all&per_page=100",
                self.api_url, self.org
            ))
            .await?
        } else {
            Vec::new()
        };
        if let Some(policy) = desired_admission.filter(|p| !p.selected_repositories.is_empty()) {
            for name in &policy.selected_repositories {
                let matches: Vec<_> = inventory
                    .iter()
                    .filter(|r| r.name.eq_ignore_ascii_case(name))
                    .collect();
                let [live] = matches.as_slice() else {
                    return Err(AppError::Config(format!("Runner admission selects {name}, which is missing, inaccessible, or ambiguous in the live organization inventory")));
                };
                let desired = config
                    .repos
                    .iter()
                    .find(|r| r.name.eq_ignore_ascii_case(name));
                if desired.is_some_and(|r| r.visibility.as_deref() == Some("public")) {
                    return Err(AppError::Config(format!("Runner admission selects {name}, whose top-level visibility is public. That field is creation-only for an existing repository, but selected-private admission requires a private declaration. Set visibility: private or remove the repository from admission.")));
                }
                if !live.private || desired.map(written_public).transpose()?.flatten() == Some(true)
                {
                    return Err(AppError::Config(format!("Runner admission selects {name}, which is public or is being made public. Remove it from actions.self_hosted_runners.selected_repositories before publishing it.")));
                }
                selected_ids.push(live.id);
            }
        }
        // Also protect visibility changes when this config does not manage runner admission.
        let mut publishes = Vec::new();
        for repo in &config.repos {
            if written_public(repo)? != Some(true) {
                continue;
            }
            match self.get_repo_settings(&repo.name).await {
                Ok(state) if state.get("private").and_then(|v| v.as_bool()) == Some(true) => {
                    // GitHub keeps old names as redirects after a rename. Check the
                    // canonical live identity so an alias cannot evade admission removal.
                    let name = state.get("name").and_then(|v| v.as_str()).ok_or_else(|| {
                        AppError::GitHubApi(format!("Repo {} has no canonical name", repo.name))
                    })?;
                    publishes.push(name.to_string());
                }
                Ok(_)
                | Err(AppError::GitHubResponse {
                    status: reqwest::StatusCode::NOT_FOUND,
                    ..
                }) => {}
                Err(e) => return Err(e),
            }
        }
        if desired_admission.is_some() || !publishes.is_empty() {
            let held = self.runner_policy().await?;
            if let Some(desired) = desired_admission {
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
                for name in publishes {
                    if held.enabled_repositories == RunnerAdmission::All
                        || held
                            .selected_repositories
                            .iter()
                            .any(|n| n.eq_ignore_ascii_case(&name))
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
                        after_repo_ready: None,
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
                    && (held.enabled_repositories != RunnerAdmission::Selected || held != desired)
                {
                    selected_ids.sort();
                    plan.push(PolicyChange {
                        after_repo_ready: None,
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
            let held = self.fork_approval().await?;
            if held != desired {
                plan.push(PolicyChange {
                    after_repo_ready: None,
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
                let matches: Vec<_> = held.iter().filter(|g| g.name == desired.name).collect();
                let [live] = matches.as_slice() else {
                    return Err(AppError::Config(format!(
                        "Runner group `{}` must name exactly one existing group; found {}",
                        desired.name,
                        matches.len()
                    )));
                };
                let mut desired = desired.clone();
                desired.selected_workflows.sort();
                if live.policy() == desired {
                    continue;
                }
                if live.inherited || live.workflow_restrictions_read_only {
                    return Err(AppError::Config(format!(
                        "Runner group `{}` is inherited or its workflow restrictions are read-only",
                        desired.name
                    )));
                }
                plan.push(PolicyChange {
                    after_repo_ready: None,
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
        for repo in &config.repos {
            let Some(desired) = repo.actions.as_ref().filter(|a| a.is_managed()) else {
                continue;
            };
            let live = inventory
                .iter()
                .find(|r| r.name.eq_ignore_ascii_case(&repo.name));
            let (changed, after_repo_ready) = match live {
                Some(live) => {
                    let held = self.workflow_settings(&repo.name).await?;
                    let changed = desired
                        .default_workflow_permissions
                        .is_some_and(|v| Some(v) != held.default_workflow_permissions)
                        || desired
                            .can_approve_pull_request_reviews
                            .is_some_and(|v| Some(v) != held.can_approve_pull_request_reviews);
                    if changed
                        && live.archived
                        && archived(&repo.settings, &repo.name)? != Some(false)
                    {
                        return Err(AppError::Config(format!("Repo {} is archived: set settings.archived: false before applying its workflow-token policy", repo.name)));
                    }
                    (changed, live.archived.then(|| repo.name.clone()))
                }
                None => {
                    // An incomplete installation inventory must not turn an existing
                    // inaccessible repo into a new one. Confirm a real repository 404.
                    match self.get_repo_settings(&repo.name).await {
                        Err(AppError::GitHubResponse { status: reqwest::StatusCode::NOT_FOUND, .. }) => {},
                        Err(e) => return Err(e),
                        Ok(_) => return Err(AppError::GitHubApi(format!("Repo {} is missing from the organization inventory but exists; cannot verify its workflow policy", repo.name))),
                    }
                    if !matches!(repo.visibility.as_deref(), Some("public" | "private")) {
                        return Err(AppError::Config(format!("Repo {} does not exist: give visibility: public or private before applying its workflow-token policy", repo.name)));
                    }
                    (true, Some(repo.name.clone()))
                }
            };
            if changed {
                plan.push(PolicyChange {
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
                });
            }
        }
        if let Some(desired) = &config.actions {
            let held = self.read_org_actions().await?;
            if held.default_workflow_permissions != desired.default_workflow_permissions
                || held.can_approve_pull_request_reviews != desired.can_approve_pull_request_reviews
            {
                plan.insert(0, PolicyChange {
                    after_repo_ready: None,
                    method: Method::PUT,
                    url: format!("{}/orgs/{}/actions/permissions/workflow", self.api_url, self.org),
                    body: json!({"default_workflow_permissions": desired.default_workflow_permissions, "can_approve_pull_request_reviews": desired.can_approve_pull_request_reviews}),
                    description: format!("set {} organization workflow-token defaults", self.org),
                });
            }
        }
        Ok((plan, unmanaged))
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
            info!("Applied: {}", change.description);
        }
        Ok(())
    }

    pub(super) async fn apply_actions_policy(
        &self,
        (plan, unmanaged): (Vec<PolicyChange>, Vec<String>),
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
        dry_run: bool,
    ) -> AppResult<()> {
        for change in pending.iter().filter(|c| {
            c.after_repo_ready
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
        let (plan, unmanaged) = self.plan_actions_policy(&config).await?;
        let drift = !plan.is_empty() || !unmanaged.is_empty();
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
    ) -> AppResult<()> {
        let Some(file) = file else {
            return Ok(());
        };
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
                if declared.self_hosted_runners.is_some() {
                    actions.self_hosted_runners = match self.runner_policy().await {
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
                            .map(|g| match groups.iter().find(|r| r.name == g.name) {
                                Some(live) => live.policy(),
                                None => {
                                    unread.push(format!("runner group `{}` is missing", g.name));
                                    g.clone()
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
        Ok(())
    }
}

/// These fields are persisted intent: exporting live state must not silently weaken them.
pub(super) fn preserve_declared_policy(config: &mut Config, file: Option<&Config>) {
    let Some(file) = file else {
        return;
    };
    if let (Some(live), Some(declared)) = (&mut config.actions, &file.actions) {
        *live = declared.clone();
    }
    config.runner_groups.clone_from(&file.runner_groups);
    for repo in &mut config.repos {
        repo.actions = file
            .repos
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case(&repo.name))
            .and_then(|r| r.actions.clone());
    }
    // A declaration for a repository not created yet (or deleted remotely) is
    // still security intent. Do not drop the entire entry while exporting live state.
    for declared in file
        .repos
        .iter()
        .filter(|r| r.actions.as_ref().is_some_and(|a| a.is_managed()))
    {
        if !config
            .repos
            .iter()
            .any(|r| r.name.eq_ignore_ascii_case(&declared.name))
        {
            config.repos.push(declared.clone());
        }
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
        let (plan, unmanaged) = client(&server)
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
            {"id": 1, "name": "Default", "allows_public_repositories": true, "restricted_to_workflows": false, "selected_workflows": []},
            {"id": 2, "name": "vendor-new", "allows_public_repositories": true, "restricted_to_workflows": false, "selected_workflows": []}
        ]})).await;
        let _workflow = get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions": "write", "can_approve_pull_request_reviews": true})).await;
        let config = Config::from_yaml_str(&actions("  approval_policy: all_external_contributors\n  self_hosted_runners: {enabled_repositories: selected, selected_repositories: [r]}\nrunner_groups:\n- {name: Default, allows_public_repositories: false, restricted_to_workflows: false, selected_workflows: []}\nrepos:\n- name: r\n  actions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false}\n"), "test").expect("config");
        let (plan, unmanaged) = client(&server)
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
            .apply_actions_policy((plan, unmanaged), true)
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
                .with_body(json!([{"id": 7, "name":"r", "private": private}]).to_string())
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
        let _page1 = server.mock("GET", GROUPS).with_header("link", &format!("<{}/orgs/o/actions/runner-groups?per_page=100&page=2>; rel=\"next\"", server.url())).with_body(json!({"total_count":2,"runner_groups":[{"id":1,"name":"Default","allows_public_repositories":false,"restricted_to_workflows":false,"selected_workflows":[]}]}).to_string()).create_async().await;
        let _page2 = get(&mut server, "/orgs/o/actions/runner-groups?per_page=100&page=2", json!({"total_count":2,"runner_groups":[{"id":2,"name":"unmanaged","allows_public_repositories":true,"restricted_to_workflows":false,"selected_workflows":[]}]})).await;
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
        let _groups = get(&mut server, GROUPS, json!({"total_count": 1, "runner_groups": [{"id":1,"name":"Default","allows_public_repositories":false,"restricted_to_workflows":false,"selected_workflows":[]}]})).await;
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
        let (plan, unmanaged) = client(&server)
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
        let _groups = get(&mut server, GROUPS, json!({"total_count":1,"runner_groups":[{"id":1,"name":"Default","allows_public_repositories":true,"restricted_to_workflows":false,"selected_workflows":[]}]})).await;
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
            .with_body(r#"[{"id":7,"name":"r","private":false}]"#)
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
        let (plan, unmanaged) = client.plan_actions_policy(&config).await.expect("plan");
        assert!(unmanaged.is_empty());
        assert_eq!(plan.len(), 1);
        assert_eq!(
            plan[0].body,
            json!({"can_approve_pull_request_reviews":false})
        );
        let mut remote = config.clone();
        let mut unread = Vec::new();
        client
            .populate_actions_policy(&mut remote, Some(&config), &mut unread)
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
            .with_body(r#"{"total_count":1,"runner_groups":[{"id":1,"name":"Default","allows_public_repositories":true,"restricted_to_workflows":false,"selected_workflows":[]}]}"#).create_async().await;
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
            .with_body(r#"[{"id":1,"name":"first","private":true}]"#)
            .expect(1)
            .create_async()
            .await;
        let page2 = server
            .mock("GET", "/orgs/o/repos?type=all&per_page=100&page=2")
            .with_body(r#"[{"id":2,"name":"second","private":true}]"#)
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
        let (plan, _) = client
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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
        client
            .apply_actions_policy(plan, false)
            .await
            .expect("apply");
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
    async fn new_repository_workflow_settings_follow_confirmed_creation() {
        // Script the repository 404s and creation explicitly; no workflow-permission
        // read is possible before creation and no policy PUT may precede it.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let address = listener.local_addr().expect("address");
        let scripted = vec![
            ("GET /orgs/o/repos?type=all&per_page=100", 200, "[]"),
            ("GET /repos/o/new", 404, r#"{"message":"Not Found"}"#),
            (
                "GET /orgs/o/actions/permissions/workflow",
                200,
                r#"{"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}"#,
            ),
            ("GET /repos/o/new", 404, r#"{"message":"Not Found"}"#),
            ("POST /orgs/o/repos", 201, "{}"),
            (
                "GET /repos/o/new",
                200,
                r#"{"id":1,"name":"new","private":true,"visibility":"private","archived":false}"#,
            ),
            ("PUT /repos/o/new/actions/permissions/workflow", 204, ""),
        ];
        let peer = tokio::spawn(async move {
            for (expected, status, body) in scripted {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut request = Vec::new();
                loop {
                    let mut buffer = [0; 4096];
                    let n = socket.read(&mut buffer).await.expect("read");
                    assert_ne!(n, 0);
                    request.extend_from_slice(&buffer[..n]);
                    if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                        let length = head
                            .lines()
                            .find_map(|s| s.strip_prefix("content-length: "))
                            .map(|s| s.parse::<usize>().expect("length"))
                            .unwrap_or(0);
                        if request.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                let request = String::from_utf8(request).expect("request");
                assert!(
                    request.starts_with(&format!("{expected} HTTP/")),
                    "expected {expected}, got {request}"
                );
                socket.write_all(format!("HTTP/1.1 {status} Test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.expect("respond");
            }
        });
        let mut client = GitHubClient::new("test-token", "o");
        client.api_url = format!("http://{address}");
        let config = file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\nrepos:\n- name: new\n  visibility: private\n  actions: {default_workflow_permissions: read, can_approve_pull_request_reviews: false}\n");
        client
            .sync(config.path().to_str().expect("path"), false)
            .await
            .expect("create and configure");
        peer.await.expect("scripted peer");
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
            .populate_actions_policy(&mut remote, Some(&declared), &mut unread)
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
    async fn inactive_runner_workflow_selections_do_not_cause_permanent_drift() {
        let mut server = mockito::Server::new_async().await;
        let _groups = get(&mut server, "/orgs/o/actions/runner-groups?per_page=100", json!({"total_count":1,"runner_groups":[{"id":1,"name":"Default","allows_public_repositories":false,"restricted_to_workflows":false,"selected_workflows":["o/r/.github/workflows/old.yml@main"]}]})).await;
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
            .with_body(r#"[{"id":7,"name":"canonical","private":true}]"#)
            .create_async()
            .await;
        let _alias = server
            .mock("GET", "/repos/o/old-name")
            .with_body(r#"{"id":7,"name":"canonical","private":true,"visibility":"private"}"#)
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
            error.to_string().contains("canonical name from admission"),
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
