/*!
    GitHub API client module.

    This module provides the `GitHubClient` struct and related types for interacting with the GitHub REST API.
    It supports operations such as updating repository settings, managing teams, users, and webhooks, and
    generating configuration from a GitHub organization. Policy requests are authenticated; public inventory
    coverage is read without credentials. Dry-run mode previews changes.

    Public APIs are documented for maintainability. Internal response structs are used for deserialization.
*/

#[path = "github_actions.rs"]
mod actions;
#[path = "github_release.rs"]
mod release;
#[path = "github_import.rs"]
mod import;
#[path = "github_identity.rs"]
pub(crate) mod identity;

use crate::config::{Assignment, BypassMode, CheckBypass, Config, Label, OrgActions, Repo, RepoSettings, RequiredCheck, Team, User, WebhookConfig};
use crate::error::{AppError, AppResult};
use colored::*;
use log::{debug, info, error};
use crate::github_http::GitHubHttp;
use reqwest::Method;
use serde_json::json;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::HashSet;
use similar::{ChangeTag, TextDiff};
use std::fs::File;
use std::io::Write;

const GITHUB_API_BASE_URL: &str = "https://api.github.com";
/// The repo setting that archives (true) or unarchives (false) a repo.
const ARCHIVED: &str = "archived";
/// The repo setting that lets PRs merge themselves once their requirements are met.
const ALLOW_AUTO_MERGE: &str = "allow_auto_merge";
/// Who outside a private repo may use its workflows: `none`, `user`, `organization` or Enterprise `enterprise`.
const ACCESS_LEVEL: &str = "access_level";
/// Actions controls whose declared intent must survive a retained permission increase.
const ACTIONS_SETTING_FIELDS: [(&str, &str); 6] = [
    ("enabled", ""), ("allowed_actions", ""),
    ("github_owned_allowed", "/selected-actions"),
    ("verified_allowed", "/selected-actions"),
    ("patterns_allowed", "/selected-actions"),
    (ACCESS_LEVEL, "/access"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ImportMode {
    Ordinary,
    Verified,
    PreserveMergeSettings,
}

struct UnfilteredConfig {
    config: Config,
    unread: Vec<String>,
    unrecorded: Vec<String>,
    access_observations: std::collections::BTreeMap<String, Option<String>>,
    repository_observations: std::collections::BTreeMap<String, actions::ImportedRepositoryObservation>,
    workflow_observations: std::collections::BTreeMap<String, crate::config::WorkflowSettings>,
}
/// The repo ruleset `required_checks` is kept in. gh-config owns every rule in it.
const REQUIRE_CI: &str = "Require CI";
const REQUIRED_STATUS_CHECKS: &str = "required_status_checks";

/// Settings a generated config writes only when they aren't GitHub's default, with that default. `diff` gives
/// GitHub's side the default of each one a config names, so writing the default out is no difference.
fn omitted_defaults() -> [(&'static str, serde_yaml::Value); 3] {
    [
        (ARCHIVED, serde_yaml::Value::Bool(false)),
        (ALLOW_AUTO_MERGE, serde_yaml::Value::Bool(false)),
        (ACCESS_LEVEL, serde_yaml::Value::String("none".into())),
    ]
}

/// One entry of a ruleset's bypass list, as GitHub holds it: a team, an app, a role, the org's admins...
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct BypassActor {
    actor_type: String,
    actor_id: Option<u64>,
    mode: String,
}

/// The org's teams, `(slug, id)`: a config names a team by slug, a ruleset by id.
type TeamIds = [(String, u64)];

impl BypassActor {
    fn team(id: u64, mode: BypassMode) -> Self {
        BypassActor { actor_type: "Team".into(), actor_id: Some(id), mode: mode.as_str().into() }
    }

    /// The config entry for this actor, if a config can name it: a team the org has, with a known mode.
    fn as_config(&self, teams: &TeamIds) -> Option<CheckBypass> {
        let team = teams.iter().find(|(_, id)| self.actor_type == "Team" && Some(*id) == self.actor_id)?.0.clone();
        let mode = serde_yaml::from_value(serde_yaml::Value::String(self.mode.clone())).ok()?;
        Some(CheckBypass { team, mode })
    }

    /// For people to read.
    fn describe(&self, teams: &TeamIds) -> String {
        match (self.as_config(teams), self.actor_id) {
            (Some(b), _) => format!("{} ({})", b.team, self.mode),
            (None, Some(id)) => format!("{} #{id} ({})", self.actor_type, self.mode),
            (None, None) => format!("{} ({})", self.actor_type, self.mode),
        }
    }
}

/// The bypass list a config's entries stand for, sorted. A team the org doesn't have is refused.
fn bypass_actors(org: &str, repo: &Repo, teams: &TeamIds) -> AppResult<Vec<BypassActor>> {
    let mut actors = repo
        .required_checks_bypass
        .iter()
        .map(|b| {
            let id = teams.iter().find(|(slug, _)| *slug == b.team).map(|(_, id)| *id).ok_or_else(|| {
                AppError::Config(format!(
                    "Repo {}: `required_checks_bypass` names team `{}`, which neither {org} nor the config's `teams` has.",
                    repo.name, b.team
                ))
            })?;
            Ok(BypassActor::team(id, b.mode))
        })
        .collect::<AppResult<Vec<_>>>()?;
    actors.sort();
    Ok(actors)
}

/// The bypass part of a dry run's line: who may bypass after the write, and who no longer may.
fn bypass_change(bypass: &[BypassActor], held: Option<&[BypassActor]>, exists: bool, teams: &TeamIds) -> String {
    let named = |actors: &[&BypassActor]| actors.iter().map(|a| a.describe(teams)).collect::<Vec<_>>().join(", ");
    let allowed = if bypass.is_empty() { "nobody".to_string() } else { named(&bypass.iter().collect::<Vec<_>>()) };
    let dropped = match held {
        Some(held) => {
            let gone: Vec<_> = held.iter().filter(|a| !bypass.contains(a)).collect();
            if gone.is_empty() { String::new() } else { format!("; no longer bypassing: {}", named(&gone)) }
        }
        None if exists => "; its current bypass list can't be read with this token".to_string(),
        None => String::new(),
    };
    format!("bypass: {allowed}{dropped}")
}

/// A repo's `Require CI` ruleset as GitHub holds it.
struct RequireCi {
    id: u64,
    checks: Vec<RequiredCheck>,
    /// Sorted. `None` when GitHub didn't say: it shows a ruleset's bypass list only to tokens that can administer the repo.
    bypass: Option<Vec<BypassActor>>,
    /// The branches it covers (`conditions`) and whether a PR must be up to date first. `sync` keeps both.
    conditions: serde_json::Value,
    strict: bool,
    /// Whether everything else is what `sync` writes: active, enforced on branch creation too.
    standard: bool,
}

/// The `Require CI` ruleset `sync` writes for `checks`, which only `bypass` may merge past. A new one covers the
/// default branch and isn't strict; rewriting `held` keeps its branches and strictness, so it never covers less.
fn require_ci_body(checks: &[RequiredCheck], bypass: &[BypassActor], held: Option<&RequireCi>) -> serde_json::Value {
    let default_conditions = json!({ "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } });
    let conditions = held.map_or(&default_conditions, |h| &h.conditions);
    let strict = held.is_some_and(|h| h.strict);
    let bypass: Vec<_> = bypass
        .iter()
        .map(|a| match a.actor_id {
            Some(id) => json!({ "actor_id": id, "actor_type": a.actor_type, "bypass_mode": a.mode }),
            None => json!({ "actor_type": a.actor_type, "bypass_mode": a.mode }),
        })
        .collect();
    let checks: Vec<_> = checks
        .iter()
        .map(|c| match c.app_id {
            Some(id) => json!({ "context": c.context, "integration_id": id }),
            None => json!({ "context": c.context }),
        })
        .collect();
    json!({
        "name": REQUIRE_CI,
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": bypass,
        "conditions": conditions,
        "rules": [{
            "type": REQUIRED_STATUS_CHECKS,
            "parameters": {
                "required_status_checks": checks,
                "strict_required_status_checks_policy": strict,
                "do_not_enforce_on_create": false,
            },
        }],
    })
}

/// Reads a `Require CI` ruleset. A rule other than required status checks is refused: `sync` would drop it.
fn parse_require_ci(repo: &str, ruleset: &serde_json::Value) -> AppResult<RequireCi> {
    let id = ruleset["id"].as_u64().ok_or_else(|| AppError::GitHubApi(format!("Repo {repo}: the `{REQUIRE_CI}` ruleset has no id")))?;
    let malformed = || AppError::GitHubApi(format!("Repo {repo}: malformed required status checks in {REQUIRE_CI}"));
    let rules = ruleset["rules"].as_array().ok_or_else(malformed)?;
    if let Some(other) = rules.iter().map(|r| r["type"].as_str().unwrap_or("?")).find(|t| *t != REQUIRED_STATUS_CHECKS) {
        return Err(AppError::GitHubApi(format!(
            "Repo {repo}: its `{REQUIRE_CI}` ruleset also holds a `{other}` rule. gh-config owns that ruleset and would drop the rule: move the rule to another ruleset first."
        )));
    }
    let params = rules.first().map(|r| &r["parameters"]);
    if rules.len() > 1 { return Err(malformed()); }
    let mut checks = Vec::new();
    if let Some(params) = params {
        for row in params["required_status_checks"].as_array().ok_or_else(malformed)? {
            let context = row["context"].as_str().filter(|name| !name.trim().is_empty() && !name.chars().any(char::is_control)).ok_or_else(malformed)?;
            let app_id = match row.get("integration_id") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => Some(value.as_u64().filter(|id| *id > 0).ok_or_else(malformed)?),
            };
            checks.push(RequiredCheck { context: context.into(), app_id });
        }
    }
    if let Some(dup) = checks.iter().enumerate().find_map(|(j, c)| checks.iter().take(j).any(|x| x.context == c.context).then_some(&c.context)) {
        return Err(AppError::GitHubApi(format!(
            "Repo {repo}: its `{REQUIRE_CI}` ruleset requires `{dup}` twice (from different apps). A config names a check once, so gh-config would drop one: change the ruleset first."
        )));
    }
    if ruleset["target"] != "branch" || !ruleset["conditions"].is_object() {
        return Err(AppError::GitHubApi(format!(
            "Repo {repo}: its `{REQUIRE_CI}` ruleset targets `{}` with conditions {}, which gh-config can't keep: change the ruleset first.",
            ruleset["target"], ruleset["conditions"]
        )));
    }
    let conditions = ruleset["conditions"].clone();
    let strict = params.is_some_and(|p| p["strict_required_status_checks_policy"] == true);
    let standard = rules.len() == 1 && ruleset["enforcement"] == "active" && params.is_some_and(|p| p["do_not_enforce_on_create"] == false);
    let bypass = ruleset["bypass_actors"].as_array().map(|actors| {
        let mut actors: Vec<_> = actors
            .iter()
            .map(|a| BypassActor {
                actor_type: a["actor_type"].as_str().unwrap_or("?").to_string(),
                actor_id: a["actor_id"].as_u64(),
                mode: a["bypass_mode"].as_str().unwrap_or("?").to_string(),
            })
            .collect();
        actors.sort();
        actors
    });
    Ok(RequireCi { id, checks, bypass, conditions, strict, standard })
}

/// Whether two check lists hold the same checks, each pinned to the same app, in any order.
fn same_checks(a: &[RequiredCheck], b: &[RequiredCheck]) -> bool {
    let mut a = a.to_vec();
    let mut b = b.to_vec();
    a.sort();
    b.sort();
    a == b
}

#[derive(Debug, Deserialize)]
struct RulesetSummary {
    id: u64,
    name: String,
}

/// Whether `sync` makes a repo public (`Some(true)`) or private, from the only fields it writes for that: the
/// settings' `visibility` and `private`, PATCHed onto the repo. `None` when neither is given. Settings that
/// contradict each other, or aren't the type GitHub takes, are refused.
fn written_public(repo: &Repo) -> AppResult<Option<bool>> {
    let refuse = |problem: String| AppError::Config(format!("Repo {}: {problem}", repo.name));
    let by_visibility = match repo.settings.get("visibility") {
        None => None,
        Some(v) => Some(v.as_str().ok_or_else(|| refuse("`settings.visibility` must be a visibility string (public, private, or internal)".into()))? == "public"),
    };
    let by_private = match repo.settings.get("private") {
        None => None,
        Some(v) => Some(!v.as_bool().ok_or_else(|| refuse("`settings.private` must be true or false".into()))?),
    };
    match (by_visibility, by_private) {
        (Some(a), Some(b)) if a != b => Err(refuse("`settings.visibility` and `settings.private` contradict each other.".into())),
        (a, b) => Ok(a.or(b)),
    }
}

/// Whether a repo is public once `sync` is done with it: what its settings write, else what it is now. That is
/// GitHub's visibility (`current`) for a repo that exists, and the top-level `visibility` it is created with for
/// one that doesn't (top-level `visibility` is used only to create). `None` when neither the configuration nor
/// live metadata establishes visibility; that cannot authorize nonpublic workflow sharing.
fn ends_public(repo: &Repo, current: Option<&RepoSettings>) -> AppResult<Option<bool>> {
    let live = match current {
        Some(current) => {
            let (private, visibility) = actions::detail_visibility(&repo.name, current)?;
            visibility.map(|value| value == "public").or_else(|| private.map(|value| !value))
        }
        None => repo.visibility.as_deref().map(|v| v == "public"),
    };
    Ok(written_public(repo)?.or(live))
}

/// Whether an `access_level` asks for more than `none`, the only level a public repo can have.
fn grants_access(repo: &Repo) -> bool {
    repo.settings.get(ACCESS_LEVEL).is_some_and(|v| v.as_str() != Some("none"))
}

/// Refuses an `access_level` other than `none` on a repo that ends up public (`ends_public`): GitHub has no access
/// level for public repos. Unresolved final visibility cannot authorize sharing either.
fn check_access_level(repo: &Repo, current: Option<&RepoSettings>) -> AppResult<()> {
    if grants_access(repo) && ends_public(repo, current)? != Some(false) {
        return Err(AppError::Config(format!(
            "Repo {}: `{ACCESS_LEVEL}` other than `none` applies only to verified nonpublic repos; it ends up public or its visibility is unknown.",
            repo.name
        )));
    }
    Ok(())
}

/// What the config alone decides, for every repo before anything reads or writes GitHub (dry runs included):
/// visibility settings that contradict each other, Boolean Actions enablement, and an access level on a repo its settings make public.
/// Cases that turn on GitHub's current visibility are refused when `sync` reaches the repo, before its first write.
fn check_access_levels(config: &Config) -> AppResult<()> {
    config.repos.iter().try_for_each(|repo| {
        actions_disabled(repo)?;
        actions::validate_actions_settings(repo)?;
        match written_public(repo)? {
            Some(true) if grants_access(repo) => check_access_level(repo, None),
            _ => Ok(()),
        }
    })
}

/// Explicit Actions disablement can be a prerequisite for broader workflow defaults.
fn actions_disabled(repo: &Repo) -> AppResult<bool> {
    repo.settings
        .get("enabled")
        .map(|value| {
            value.as_bool().map(|enabled| !enabled).ok_or_else(|| {
                AppError::Config(format!("Repo {}: `settings.enabled` must be true or false", repo.name))
            })
        })
        .transpose()
        .map(|disabled| disabled.unwrap_or(false))
}

/// Rejects a config whose `archived` values aren't booleans, before anything reads or writes GitHub.
fn check_archived(config: &Config) -> AppResult<()> {
    config.repos.iter().try_for_each(|r| archived(&r.settings, &r.name).map(|_| ()))
}

/// The `archived` setting as a bool, or `None` when the settings don't name it.
fn archived(settings: &RepoSettings, repo: &str) -> AppResult<Option<bool>> {
    settings
        .get(ARCHIVED)
        .map(|v| {
            v.as_bool().ok_or_else(|| {
                AppError::GitHubApi(format!("Repo {repo}: `settings.{ARCHIVED}` must be true or false"))
            })
        })
        .transpose()
}

#[derive(Debug, Deserialize)]
struct TeamResponse {
    name: String,
}

#[derive(Debug, Deserialize)]
struct MembershipResponse {
    role: String,
}

#[derive(Debug, Deserialize)]
struct TeamRepoResponse {
    name: String,
    role_name: Option<String>,
    permissions: PermissionDetails,
}

#[derive(Debug, Deserialize)]
struct PermissionDetails {
    pull: bool,
    push: bool,
    admin: bool,
    // Finer levels GitHub reports alongside the three above.
    #[serde(default)]
    triage: bool,
    #[serde(default)]
    maintain: bool,
}

impl PermissionDetails {
    /// The highest level granted, in the config's names (`pull`, `triage`, `push`, `maintain`, `admin`).
    /// `None` when no level is granted.
    fn level(&self) -> Option<&'static str> {
        [(self.admin, "admin"), (self.maintain, "maintain"), (self.push, "push"), (self.triage, "triage"), (self.pull, "pull")]
            .into_iter()
            .find_map(|(granted, name)| granted.then_some(name))
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct WebhookResponse {
    id: i64,
    url: String,
    config: WebhookConfigResponse,
    events: Vec<String>,
}

/// A repo's label, as GitHub lists it.
#[derive(Debug, Deserialize)]
struct LabelResponse {
    name: String,
    color: String,
    description: Option<String>,
}

/// A write that makes a repo's labels hold a `default_labels` entry: create it, or correct the label of that name
/// (`current`, as GitHub spells it) whose color or description differs.
struct LabelChange<'a> {
    label: &'a Label,
    current: Option<String>,
}

impl LabelChange<'_> {
    /// For people to read.
    fn describe(&self, org: &str, repo: &str) -> String {
        let label = self.label;
        match &self.current {
            None => format!("create label `{}` on {org}/{repo} (color {}, description {:?})", label.name, label.color, label.description),
            Some(current) => format!("update label `{current}` on {org}/{repo} to color {}, description {:?}", label.color, label.description),
        }
    }
}

/// The writes that give a repo holding `existing` every label of `wanted`. Other labels are left alone.
fn label_changes<'a>(existing: &[LabelResponse], wanted: &'a [Label]) -> Vec<LabelChange<'a>> {
    wanted
        .iter()
        .filter_map(|label| match existing.iter().find(|l| l.name.eq_ignore_ascii_case(&label.name)) {
            None => Some(LabelChange { label, current: None }),
            Some(l) if !l.color.eq_ignore_ascii_case(&label.color) || l.description.as_deref().unwrap_or("") != label.description => {
                Some(LabelChange { label, current: Some(l.name.clone()) })
            }
            Some(_) => None,
        })
        .collect()
}

#[derive(Debug, Deserialize, Serialize)]
pub struct WebhookConfigResponse {
    url: String,
    content_type: String,
}

///
/// Client for interacting with the GitHub API for organization management.
///
/// The `GitHubClient` provides methods to manage repositories, teams, users, webhooks,
/// and configuration synchronization for a GitHub organization. It handles authentication,
/// API requests, and high-level orchestration of organization state.
///
pub struct GitHubClient {
    /// HTTP transport that paces writes and handles rate limits.
    client: GitHubHttp,
    /// Name of the GitHub organization to operate on.
    pub org: String,
    /// Base URL of the GitHub REST API (tests point it at a mock server).
    api_url: String,
}

impl GitHubClient {
    /// Create a new GitHubClient for the given organization and token.
    ///
    /// # Arguments
    /// * `token` - GitHub personal access token.
    /// * `org` - Name of the GitHub organization.
    pub fn new(token: &str, org: &str) -> Self {
        GitHubClient {
            client: GitHubHttp::new(token),
            org: org.to_string(),
            api_url: GITHUB_API_BASE_URL.to_string(),
        }
    }

    async fn send_patch(&self, url: &str, body: serde_json::Value) -> AppResult<()> {
        self.client.request(Method::PATCH, url, "application/vnd.github+json", Some(body)).await?;
        Ok(())
    }

    async fn send_post(&self, url: &str, body: serde_json::Value) -> AppResult<()> {
        self.client.request(Method::POST, url, "application/vnd.github+json", Some(body)).await?;
        Ok(())
    }

    async fn send_put(&self, url: &str, body: Option<serde_json::Value>) -> AppResult<()> {
        self.client.request(Method::PUT, url, "application/vnd.github+json", body).await?;
        Ok(())
    }

    async fn get(&self, url: &str) -> AppResult<reqwest::Response> {
        self.get_as(url, "application/vnd.github+json").await
    }

    /// A GET that asks for the `accept` media type.
    async fn get_as(&self, url: &str, accept: &str) -> AppResult<reqwest::Response> {
        self.client.request(Method::GET, url, accept, None).await
    }

    /// Every item of a GitHub list, following `Link: rel="next"` from page to page.
    async fn get_all<T: DeserializeOwned>(&self, url: &str) -> AppResult<Vec<T>> {
        self.get_all_with_auth(url, true).await
    }

    async fn get_all_public<T: DeserializeOwned>(&self, url: &str) -> AppResult<Vec<T>> {
        self.get_all_with_auth(url, false).await
    }

    async fn get_all_with_auth<T: DeserializeOwned>(&self, url: &str, authenticated: bool) -> AppResult<Vec<T>> {
        let mut items = Vec::new();
        let mut next = Some(url.to_string());
        let mut visited = HashSet::new();
        while let Some(url) = next {
            if !visited.insert(url.clone()) {
                return Err(AppError::GitHubApi(format!("Repeated GitHub inventory page URL {url}")));
            }
            if !authenticated && visited.len() > 10_000 {
                return Err(AppError::GitHubApi("Public inventory exceeds the bounded page limit".into()));
            }
            let response = if authenticated { self.get(&url).await? } else { self.client.public_get(&url).await? };
            next = match next_page(response.headers())? {
                None => None,
                Some(target) => {
                    // A relative target (RFC 8288) resolves against this page's URL.
                    let next = reqwest::Url::parse(&url)
                        .and_then(|base| base.join(&target))
                        .map_err(|e| AppError::GitHubApi(format!("Bad next page {target} of {url}: {e}")))?
                        .to_string();
                    // The token goes only to the API itself, never to another host a `Link` header names.
                    if !next.starts_with(&format!("{}/", self.api_url)) {
                        return Err(AppError::GitHubApi(format!("Refusing next page {next} of {url}: it is outside {}", self.api_url)));
                    }
                    Some(next)
                }
            };
            let text = response.text().await?;
            let page: Vec<T> = serde_json::from_str(&text)
                .map_err(|_| AppError::GitHubApi(format!("Failed to parse response from {}", url)))?;
            if !authenticated && page.is_empty() && next.is_some() {
                return Err(AppError::GitHubApi("Public inventory has an empty page with a next link".into()));
            }
            items.extend(page);
        }
        Ok(items)
    }

    /// Fetch all settings for a repo as a HashMap<String, serde_yaml::Value>
    async fn get_repo_settings(&self, repo_name: &str) -> AppResult<RepoSettings> {
        let full_url = format!("{}/repos/{}/{}", self.api_url, self.org, repo_name);
        let response = self.get(&full_url).await?;
        let text = response.text().await?;
        if text.is_empty() {
            error!("Empty response body from GET {}", full_url);
            return Err(AppError::GitHubApi("Empty response body".to_string()));
        }
        let repo_json: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| AppError::GitHubApi(format!("Failed to parse response from {}", full_url)))?;
        if !repo_json.is_object() {
            return Err(AppError::GitHubApi(format!("Expected repository details from {full_url}")));
        }
        // Convert to serde_yaml::Value for consistency with config
        let repo_yaml: serde_yaml::Value = serde_yaml::to_value(repo_json)
            .map_err(|e| AppError::GitHubApi(format!("Failed to convert repo JSON to YAML: {}", e)))?;
        // Flatten to a HashMap<String, Value>
        let mut settings = RepoSettings::new();
        if let serde_yaml::Value::Mapping(map) = repo_yaml {
            for (k, v) in map {
                if let serde_yaml::Value::String(key) = k {
                    settings.insert(key, v);
                }
            }
        }
        Ok(settings)
    }

    /// A private repo's Actions `access_level`. Every failure, a 404 included, is a `GitHubApi` error, so a
    /// caller can't take it for the repo itself missing.
    async fn get_access_level(&self, repo_name: &str) -> AppResult<String> {
        let url = format!("{}/repos/{}/{}/actions/permissions/access", self.api_url, self.org, repo_name);
        let read = async {
            let text = self.get(&url).await?.text().await?;
            let access: serde_json::Value = serde_json::from_str(&text)?;
            actions::checked_actions_setting(repo_name, ACCESS_LEVEL, &serde_yaml::to_value(&access[ACCESS_LEVEL])?)
                .map_err(|_| AppError::GitHubApi(format!("Invalid live Actions {ACCESS_LEVEL} response")))?;
            access[ACCESS_LEVEL]
                .as_str()
                .map(String::from)
                .ok_or_else(|| AppError::GitHubApi(format!("Missing `{ACCESS_LEVEL}` in Actions response")))
        };
        read.await.map_err(|e| AppError::GitHubApi(format!("Reading the Actions access level of {}/{} from {url}: {e}", self.org, repo_name)))
    }

    /// Creates a repo the config lists and GitHub doesn't have. Its `visibility` must be given: a guess could
    /// publish a private repo.
    async fn create_repo(&self, repo: &Repo, dry_run: bool) -> AppResult<Option<actions::VerifiedPatternSupport>> {
        let visibility = repo.visibility.as_deref().ok_or_else(|| {
            AppError::Config(format!("Repo {} is missing or inaccessible on GitHub. Give an explicit `visibility` (public, private, or internal) before considering creation.", repo.name))
        })?;
        if !matches!(visibility, "public" | "private" | "internal") {
            return Err(AppError::Config(format!("Repo {} has an unsupported creation visibility", repo.name)));
        }
        let target = actions::requested_visibility(repo)?.unwrap_or(visibility);
        let pattern_support = self.verify_action_pattern_support(repo, target == "public").await?;
        if dry_run {
            println!("[Dry Run] Would create {} repo {}/{}, then apply its settings", visibility, self.org, repo.name);
            return Ok(pattern_support);
        }
        let url = format!("{}/orgs/{}/repos", self.api_url, self.org);
        self.send_post(&url, json!({ "name": repo.name, "visibility": visibility })).await?;
        info!("Created {} repo {}/{}", visibility, self.org, repo.name);
        Ok(pattern_support)
    }

    /// The repo's own `Require CI` ruleset, if it has one: one list request, plus one for its rules when it exists.
    async fn read_require_ci(&self, repo: &str) -> AppResult<Option<RequireCi>> {
        let list = format!("{}/repos/{}/{}/rulesets?includes_parents=false&per_page=100", self.api_url, self.org, repo);
        let rulesets: Vec<RulesetSummary> = self.get_all(&list).await?;
        let mut matching = rulesets.into_iter().filter(|r| r.name == REQUIRE_CI);
        let Some(found) = matching.next() else { return Ok(None) };
        if matching.next().is_some() {
            return Err(AppError::GitHubApi(format!("Repo {repo}: ambiguous {REQUIRE_CI} rulesets")));
        }
        let url = format!("{}/repos/{}/{}/rulesets/{}", self.api_url, self.org, repo, found.id);
        let ruleset: serde_json::Value = serde_json::from_str(&self.get(&url).await?.text().await?)
            .map_err(|_| AppError::GitHubApi(format!("Failed to parse response from {}", url)))?;
        if ruleset["id"].as_u64() != Some(found.id) || ruleset["name"] != REQUIRE_CI {
            return Err(AppError::GitHubApi(format!("Repo {repo}: conflicting {REQUIRE_CI} identity")));
        }
        parse_require_ci(repo, &ruleset).map(Some)
    }

    /// The org's teams as `(slug, id)`.
    async fn team_ids(&self, verified: bool) -> AppResult<Vec<(String, u64)>> {
        let teams: Vec<serde_json::Value> = self.get_all(&format!("{}/orgs/{}/teams?per_page=100", self.api_url, self.org)).await?;
        // GitHub includes child members in the parent roster. Our flat model
        // cannot distinguish those inherited memberships from direct grants.
        if verified && teams.iter().any(|team| team.get("parent") != Some(&serde_json::Value::Null)) {
            return Err(AppError::Config("Nested or unknown team hierarchy blocks verified import".into()));
        }
        teams
            .iter()
            .map(|t| match (t["slug"].as_str(), t["id"].as_u64()) {
                (Some(slug), Some(id)) => Ok((slug.to_string(), id)),
                _ => Err(AppError::GitHubApi("Missing team slug or id".to_string())),
            })
            .collect()
    }

    /// The org's Actions workflow settings.
    async fn read_org_actions(&self) -> AppResult<OrgActions> {
        let url = format!("{}/orgs/{}/actions/permissions/workflow", self.api_url, self.org);
        let held: serde_json::Value = serde_json::from_str(&self.get(&url).await?.text().await?)
            .map_err(|_| AppError::GitHubApi(format!("Failed to parse response from {}", url)))?;
        // Only the fields a config holds: GitHub may add others.
        let fields = json!({
            "default_workflow_permissions": held["default_workflow_permissions"],
            "can_approve_pull_request_reviews": held["can_approve_pull_request_reviews"],
        });
        serde_json::from_value(fields).map_err(|_| AppError::GitHubApi(format!("Unexpected response from {}", url)))
    }

    /// Makes the repo's `Require CI` ruleset require exactly `repo.required_checks`, with exactly
    /// `repo.required_checks_bypass` allowed past them. A repo with no checks is left alone.
    async fn sync_required_checks(&self, repo: &Repo, teams: &TeamIds, dry_run: bool) -> AppResult<()> {
        let checks = &repo.required_checks;
        if checks.is_empty() {
            return Ok(());
        }
        let bypass = bypass_actors(&self.org, repo, teams)?;
        let current = self.read_require_ci(&repo.name).await?;
        let held = current.as_ref().map(|c| c.checks.clone()).unwrap_or_default();
        // Only a config's `app_id` sets or changes a pin: a plain name keeps the one the ruleset has.
        let desired: Vec<RequiredCheck> = checks
            .iter()
            .map(|c| match c.app_id {
                Some(_) => c.clone(),
                None => held.iter().find(|h| h.context == c.context).cloned().unwrap_or_else(|| c.clone()),
            })
            .collect();
        let held_bypass = current.as_ref().and_then(|c| c.bypass.clone());
        let (method, url) = match &current {
            Some(current) if current.standard && same_checks(&current.checks, &desired) && current.bypass.as_ref() == Some(&bypass) => return Ok(()),
            Some(current) => (Method::PUT, format!("{}/repos/{}/{}/rulesets/{}", self.api_url, self.org, repo.name, current.id)),
            None => (Method::POST, format!("{}/repos/{}/{}/rulesets", self.api_url, self.org, repo.name)),
        };
        let verb = if method == Method::POST { "create" } else { "update" };
        let named = |checks: &[&RequiredCheck]| checks.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(", ");
        let requiring = named(&desired.iter().collect::<Vec<_>>());
        if dry_run {
            let removed: Vec<_> = held.iter().filter(|c| !desired.contains(c)).collect();
            let removed = if removed.is_empty() { String::new() } else { format!("; no longer requiring: {}", named(&removed)) };
            let bypass = bypass_change(&bypass, held_bypass.as_deref(), method == Method::PUT, teams);
            println!("[Dry Run] Would {verb} ruleset `{REQUIRE_CI}` on {}/{} requiring: {requiring}{removed}; {bypass}", self.org, repo.name);
            return Ok(());
        }
        self.client.request(method, &url, "application/vnd.github+json", Some(require_ci_body(&desired, &bypass, current.as_ref()))).await?;
        info!("Ruleset `{REQUIRE_CI}` on {}/{} now requires: {requiring}; bypass: {}", self.org, repo.name, bypass.len());
        Ok(())
    }

    async fn get_team(&self, team_name: &str) -> AppResult<Option<TeamResponse>> {
        let full_url = format!("{}/orgs/{}/teams/{}", self.api_url, self.org, team_name);
        match self.get(&full_url).await {
            Ok(response) => {
                let text = response.text().await?;
                if text.is_empty() {
                    error!("Empty response body from GET {}", full_url);
                    return Err(AppError::GitHubApi("Empty response body".to_string()));
                }
                let team: TeamResponse = serde_json::from_str(&text)
                    .map_err(|_| AppError::GitHubApi(format!("Failed to parse response from {}", full_url)))?;
                if team.name == team_name {
                    Ok(Some(team))
                } else {
                    Ok(None)
                }
            }
            Err(AppError::GitHubResponse { status: reqwest::StatusCode::NOT_FOUND, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn get_user_membership(&self, login: &str) -> AppResult<Option<String>> {
        let full_url = format!("{}/orgs/{}/memberships/{}", self.api_url, self.org, login);
        match self.get(&full_url).await {
            Ok(response) => {
                let text = response.text().await?;
                if text.is_empty() {
                    error!("Empty response body from GET {}", full_url);
                    return Err(AppError::GitHubApi("Empty response body".to_string()));
                }
                let membership: MembershipResponse = serde_json::from_str(&text)
                    .map_err(|_| AppError::GitHubApi(format!("Failed to parse response from {}", full_url)))?;
                Ok(Some(membership.role))
            }
            Err(AppError::GitHubResponse { status: reqwest::StatusCode::NOT_FOUND, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn get_team_repos(&self, team_name: &str) -> AppResult<Vec<TeamRepoResponse>> {
        self.get_all(&format!("{}/orgs/{}/teams/{}/repos?per_page=100", self.api_url, self.org, team_name)).await
    }

    ///
    /// Retrieve all webhooks configured for a given repository.
    ///
    /// # Arguments
    /// * `repo_name` - The name of the repository.
    ///
    /// # Returns
    /// * `Ok(Vec<WebhookResponse>)` containing the list of webhooks if successful.
    /// * `Err(AppError)` if the API call or parsing fails.
    ///
    pub async fn get_webhooks(&self, repo_name: &str) -> AppResult<Vec<WebhookResponse>> {
        self.get_all(&format!("{}/repos/{}/{}/hooks?per_page=100", self.api_url, self.org, repo_name)).await
    }

    async fn create_webhook(&self, repo_name: &str, webhook: &WebhookConfig) -> AppResult<()> {
        let url = format!("{}/repos/{}/{}/hooks", self.api_url, self.org, repo_name);
    
        let body = json!({
            "name": "web", // Standard name for webhooks
            "active": true,
            "events": webhook.events, // Use the events from the parameter
            "config": {
                "url": webhook.url, // Use the URL from the parameter
                "content_type": webhook.content_type, // Use the content_type from the parameter
                "insecure_ssl": "0" // Standard setting
            }
        });
    
        info!("Creating webhook for {}/{}", self.org, repo_name);
        self.send_post(&url, body).await?;
        Ok(())
    }

    async fn update_webhook(&self, repo_name: &str, hook_id: i64, webhook: &WebhookConfig) -> AppResult<()> {
        let url = format!("{}/repos/{}/{}/hooks/{}", self.api_url, self.org, repo_name, hook_id);
    
        let body = json!({
            // Note: Do not include "name" or "active" when updating
            // according to some GitHub API docs, only config/events/add_events/remove_events
            // Let's stick to config and events for simplicity here. Re-add 'active' if needed.
            // "active": true, // Usually controlled separately if needed
            "events": webhook.events, // Use the events from the parameter
            "config": {
                "url": webhook.url, // Use the URL from the parameter
                "content_type": webhook.content_type, // Use the content_type from the parameter
                "insecure_ssl": "0" // Standard setting
            }
            // "add_events": [], // Optional: Specific events to add without replacing all
            // "remove_events": [] // Optional: Specific events to remove
        });
    
        info!("Updating webhook {} for {}/{}", hook_id, self.org, repo_name); // Log hook_id
        self.send_patch(&url, body).await?;
        Ok(())
    }

    async fn get_labels(&self, repo: &str) -> AppResult<Vec<LabelResponse>> {
        self.get_all(&format!("{}/repos/{}/{}/labels?per_page=100", self.api_url, self.org, repo)).await
    }

    /// Creates each of `labels` the repo lacks and corrects those whose color or description differs.
    async fn sync_labels(&self, repo: &str, labels: &[Label], dry_run: bool) -> AppResult<()> {
        if labels.is_empty() {
            return Ok(());
        }
        let existing = self.get_labels(repo).await?;
        for change in label_changes(&existing, labels) {
            let text = change.describe(&self.org, repo);
            // Printed, not logged: a dry run must show this whatever RUST_LOG says.
            if dry_run {
                writeln!(std::io::stdout(), "[Dry Run] Would {text}")?;
                continue;
            }
            info!("Applying: {text}");
            let label = change.label;
            let mut url = reqwest::Url::parse(&format!("{}/repos/{}/{}/labels", self.api_url, self.org, repo))
                .map_err(|e| AppError::GitHubApi(format!("Bad labels URL for {}/{repo}: {e}", self.org)))?;
            match &change.current {
                None => self.send_post(url.as_str(), json!({"name": label.name, "color": label.color, "description": label.description})).await?,
                Some(current) => {
                    // A label name may hold spaces, `:` or `/`: it goes in the path as one encoded segment.
                    url.path_segments_mut().map_err(|()| AppError::GitHubApi(format!("Bad labels URL for {}/{repo}", self.org)))?.push(current);
                    self.send_patch(url.as_str(), json!({"color": label.color, "description": label.description})).await?
                }
            }
        }
        Ok(())
    }

    async fn manage_webhooks(&self, repo_name: &str, webhook: &WebhookConfig, dry_run: bool) -> AppResult<()> {
        let current_hooks = self.get_webhooks(repo_name).await?;
        let existing = current_hooks.iter().find(|h| h.config.url == webhook.url);
        let Some(change) = webhook_change(&self.org, repo_name, existing, webhook) else {
            debug!("Webhook for {}/{} already up to date", self.org, repo_name);
            return Ok(());
        };
        // Printed, not logged: a dry run must show this whatever RUST_LOG says.
        if dry_run {
            writeln!(std::io::stdout(), "[Dry Run] Would {change}")?;
            return Ok(());
        }
        info!("Applying: {change}");
        match existing {
            Some(hook) => self.update_webhook(repo_name, hook.id, webhook).await,
            None => self.create_webhook(repo_name, webhook).await,
        }
    }

    ///
    /// Update repository settings on GitHub to match the desired configuration.
    ///
    /// This method compares the current repository settings with the desired settings and applies only the
    /// necessary changes using the appropriate GitHub API endpoints. The mapping table determines which
    /// settings correspond to which API endpoints and JSON fields.
    ///
    /// # Arguments
    /// * `repo` - The repository whose settings should be updated.
    /// * `dry_run` - If true, no changes are made; actions are logged for preview.
    ///
    /// # Returns
    /// * `Ok(())` if all updates succeed or are skipped in dry-run mode.
    /// * `Err(AppError)` if any API call fails.
    ///
    /// # Behavior
    /// - Only settings that differ from the current state are updated.
    /// - Supports PATCH, PUT, and POST methods as defined in the mapping.
    /// - Logs actions in dry-run mode instead of performing them.
    /// - Also manages webhooks if defined in the repo configuration.
    ///
    /// `archived` is skipped here: `sync` unarchives before and archives after everything else.
    /// Writes the settings `only` accepts that differ from `current`. Writes go out in URL order, so the repo's own
    /// PATCH (visibility included) comes before anything under it, such as the Actions access level.
    pub async fn update_repo_settings(&self, repo: &Repo, current: &RepoSettings, only: impl Fn(&str) -> bool, dry_run: bool) -> AppResult<()> {
        actions::validate_actions_settings(repo)?;
        let observed = self.observe_actions_before_update(repo, current, &only, None).await?;
        self.update_repo_settings_observed(repo, current, only, &observed, dry_run).await
    }

    /// Read before activation, then reuse this operation-local observation during the settings write.
    async fn observe_actions_before_update(&self, repo: &Repo, current: &RepoSettings, only: impl Fn(&str) -> bool, support: Option<&actions::VerifiedPatternSupport>) -> AppResult<RepoSettings> {
        let mut managed = repo.clone();
        managed.settings.retain(|key, _| only(key));
        if managed.settings.contains_key("allowed_actions") {
            // GitHub requires enabled in this endpoint's PUT even if only the mode changes.
            managed.settings.entry("enabled".into()).or_insert(serde_yaml::Value::Bool(false));
        }
        if !actions::has_actions_settings(&managed) { return Ok(RepoSettings::new()); }
        let privacy = actions::detail_visibility(&repo.name, current)?;
        self.read_declared_actions_settings_with_support(&managed,
            privacy.1 == Some("public") || privacy.0 == Some(false), actions::ActionsSettingsRead::BeforeApply, support).await
    }

    async fn update_repo_settings_observed(&self, repo: &Repo, current: &RepoSettings, only: impl Fn(&str) -> bool, observed: &RepoSettings, dry_run: bool) -> AppResult<()> {
        actions::validate_actions_settings(repo)?;
        let mut normalized_desired = repo.settings.clone();
        if let Some(patterns) = normalized_desired.get_mut("patterns_allowed") {
            *patterns = actions::checked_actions_setting(&repo.name, "patterns_allowed", patterns)?;
        }
        let desired = &normalized_desired;
        let mapping = crate::api_mapping::repo_settings();
        let mut authoritative = current.clone();
        for (key, _) in ACTIONS_SETTING_FIELDS {authoritative.remove(key);}
        authoritative.extend(observed.clone());
        let current = &authoritative;

        // --- Optimization suggestion (Apply after fixing URL): ---
        // Instead of sending one PATCH per setting, collect all PATCHes for the same endpoint.
        // Create a HashMap<String, serde_json::Map<String, serde_json::Value>> where the key is the endpoint URL.
        let mut pending_updates: std::collections::BTreeMap<String, (String, serde_json::Map<String, serde_json::Value>)> = Default::default();
        // The tuple stores (HTTP Method, Body Map)

        for (k, v_desired) in desired.iter().filter(|(k, _)| k.as_str() != ARCHIVED && only(k)) {
            let normalized_private;
            let (k, v_desired) = if k == "private" && v_desired.as_bool() == Some(true)
                && current.get("private").and_then(|v| v.as_bool()) == Some(true)
                && current.get("visibility").and_then(|v| v.as_str()) != Some("private")
                && !desired.contains_key("visibility") {
                normalized_private = serde_yaml::Value::String("private".into());
                ("visibility", &normalized_private)
            } else { (k.as_str(), v_desired) };
            if let Some(field_map) = mapping.get(k) {
                let v_current = current.get(k);
                if v_current != Some(v_desired) {
                    // Construct the *full* URL for this *specific* setting's mapped endpoint
                     let relative_path = field_map
                        .endpoint
                        .replace("{org}", &self.org)
                        .replace("{owner}", &self.org)
                        .replace("{repo}", &repo.name); // Add other replacements if needed (e.g., {team_slug})

                    // ****** THIS IS THE KEY FIX ******
                    let full_url = format!("{}{}", self.api_url, relative_path);
                    // ****** END KEY FIX ******

                    // Optimization: Group updates by full_url and method
                    let (_, body_map) = pending_updates
                         .entry(full_url.clone()) // Group by the calculated full URL
                         .or_insert_with(|| (field_map.method.to_string(), serde_json::Map::new())); // Store method and init body map

                    // Add the current setting change to the body map for this URL
                     body_map.insert(
                        field_map.json_path.to_string(), // Use the key expected by the API
                        serde_json::to_value(v_desired).unwrap_or(serde_json::Value::Null),
                    );
                }
            } else {
                debug!("No API mapping for repo setting '{}', skipping.", k);
            }
        }


        // A changed endpoint retains every explicitly managed sibling field,
        // even when that sibling already matched its observed value.
        for (key, endpoint) in ACTIONS_SETTING_FIELDS {
            if let Some(value) = desired.get(key).filter(|_| only(key)) {
                let url = format!("{}/repos/{}/{}/actions/permissions{endpoint}", self.api_url, self.org, repo.name);
                if let Some((_, body)) = pending_updates.get_mut(&url) {
                    body.entry(key.to_string()).or_insert(serde_json::to_value(value)?);
                }
            }
        }
        let permissions_url = format!("{}/repos/{}/{}/actions/permissions", self.api_url, self.org, repo.name);
        if let Some((_, body)) = pending_updates.get_mut(&permissions_url) {
            if !body.contains_key("enabled") {
                let enabled = current.get("enabled").and_then(|v| v.as_bool()).ok_or_else(|| AppError::GitHubApi(format!("Repo {}: cannot preserve current Actions enablement", repo.name)))?;
                body.insert("enabled".into(), json!(enabled));
            }
        }
        // --- Apply Grouped Updates ---
        for (full_url, (method, body_map)) in pending_updates {
             if body_map.is_empty() { continue; } // Skip if no changes ended up for this group

             // Request values stay intact; only diagnostic copies use display redaction.
             let display_body = body_map.iter().map(|(key, value)| {
                 Ok((key.clone(), setting_for_display(key, &serde_yaml::to_value(value)?)))
             }).collect::<AppResult<std::collections::BTreeMap<_, _>>>()?;
             let body = serde_json::Value::Object(body_map);

             if dry_run {
                 info!(
                     "[Dry Run] Would {} {} with body: {:?}",
                     method, full_url, display_body // Values are display-only.
                 );
             } else {
                 debug!("{} {} with body: {:?}", method, full_url, display_body); // Log the full URL
                 match method.as_str() { // Use the stored method string
                     "PATCH" => self.send_patch(&full_url, body).await?, // Pass the FULL URL
                     "PUT" => self.send_put(&full_url, Some(body)).await?, // Pass the FULL URL
                     "POST" => self.send_post(&full_url, body).await?, // Pass the FULL URL
                     _ => error!("Unsupported HTTP method: {}", method),
                 }
                 info!("Applied relevant settings changes for repo {} via {}", repo.name, full_url); // Add success log
             }
        }


        Ok(())
    }

    async fn set_archived(&self, repo: &str, archived: bool, dry_run: bool) -> AppResult<()> {
        let (verb, done) = if archived { ("archive", "Archived") } else { ("unarchive", "Unarchived") };
        if dry_run {
            info!("[Dry Run] Would {} {}/{}", verb, self.org, repo);
            return Ok(());
        }
        let url = format!("{}/repos/{}/{}", self.api_url, self.org, repo);
        self.send_patch(&url, json!({ ARCHIVED: archived })).await?;
        info!("{} {}/{}", done, self.org, repo);
        Ok(())
    }

    async fn send_delete(&self, url: &str) -> AppResult<()> {
        self.client.request(Method::DELETE, url, "application/vnd.github+json", None).await?;
        Ok(())
    }

    // Add a helper to get team members
    async fn get_team_members(&self, team_slug: &str) -> AppResult<HashSet<String>> {
        let url = format!("{}/orgs/{}/teams/{}/members?per_page=100", self.api_url, self.org, team_slug);
        let members: Vec<serde_json::Value> = self.get_all(&url).await?;
        members.iter().map(|m| m["login"].as_str().filter(|s| !s.is_empty()).map(String::from)
            .ok_or_else(|| AppError::GitHubApi("Invalid team member login".into()))).collect()
    }

    ///
    /// Create a team in the GitHub organization and add members.
    ///
    /// If the team already exists, ensures all specified members are present.
    ///
    /// # Arguments
    /// * `team` - The team to create or update.
    /// * `dry_run` - If true, no changes are made; actions are logged for preview.
    ///
    /// # Returns
    /// * `Ok(())` if the team is created/updated successfully or in dry-run mode.
    /// * `Err(AppError)` if any API call fails.
    ///
    pub async fn create_team(&self, team: &Team, dry_run: bool) -> AppResult<()> {
        let url_create = format!("{}/orgs/{}/teams", self.api_url, self.org); // For POST
        let team_slug = &team.name; // Assuming name is slug for now
    
        let existing_team = self.get_team(team_slug).await?;
    
        if existing_team.is_none() {
            // --- Create Team ---
            if dry_run {
                info!("[Dry Run] Would create team: {}", team_slug);
                for member in &team.members {
                   info!("[Dry Run] Would add {} to team {}", member, team_slug);
                }
            } else {
                info!("Creating team: {}", team_slug);
                let body = json!({"name": team.name, "privacy": "closed"}); // Use team.name for creation
                self.send_post(&url_create, body).await?;
                for member in &team.members {
                    let member_url = format!("{}/orgs/{}/teams/{}/memberships/{}", self.api_url, self.org, team_slug, member);
                    // Use PUT for initial add too, it works as add/update
                    match self.send_put(&member_url, Some(json!({"role": "member"}))).await { // Specify role maybe? GitHub default is member
                        Ok(()) => info!("Added {} to new team {}", member, team_slug),
                        Err(e) => error!("Failed to add {} to new team {}: {}", member, team_slug, e),
                    }
                }
            }
        } else {
             // --- Update Existing Team Members ---
             info!("Team {} already exists, syncing members", team_slug);
    
             let config_members: HashSet<String> = team.members.iter().cloned().collect();
             let github_members = self.get_team_members(team_slug).await?;
    
             let members_to_add = config_members.difference(&github_members);
             let members_to_remove = github_members.difference(&config_members);
    
             for member in members_to_add {
                 let member_url = format!("{}/orgs/{}/teams/{}/memberships/{}", self.api_url, self.org, team_slug, member);
                if dry_run {
                    info!("[Dry Run] Would add {} to team {}", member, team_slug);
                } else {
                    match self.send_put(&member_url, Some(json!({"role": "member"}))).await {
                         Ok(()) => info!("Added {} to team {}", member, team_slug),
                         Err(e) => error!("Failed to add {} to team {}: {}", member, team_slug, e),
                     }
                }
             }
    
             for member in members_to_remove {
                  let member_url = format!("{}/orgs/{}/teams/{}/memberships/{}", self.api_url, self.org, team_slug, member);
                 if dry_run {
                     info!("[Dry Run] Would remove {} from team {}", member, team_slug);
                 } else {
                     match self.send_delete(&member_url).await {
                         Ok(()) => info!("Removed {} from team {}", member, team_slug),
                         Err(e) => error!("Failed to remove {} from team {}: {}", member, team_slug, e),
                     }
                 }
             }
    
              if config_members == github_members {
                   debug!("Team {} members already match config.", team_slug);
              }
        }
        Ok(())
    }

    ///
    /// Add a user to the GitHub organization or update their role.
    ///
    /// If the user is already a member, updates their role if necessary.
    ///
    /// # Arguments
    /// * `user` - The user to add or update.
    /// * `dry_run` - If true, no changes are made; actions are logged for preview.
    ///
    /// # Returns
    /// * `Ok(())` if the user is added/updated successfully or in dry-run mode.
    /// * `Err(AppError)` if any API call fails.
    ///
    pub async fn add_user_to_org(&self, user: &User, dry_run: bool) -> AppResult<()> {
        let current_role = self.get_user_membership(&user.login).await?;
        if current_role.as_deref() == Some(user.role.as_str()) {
            debug!("No changes needed for user {}", user.login);
            return Ok(());
        }
        if dry_run {
            match current_role {
                Some(role) if role != user.role => {
                    info!(
                        "[Dry Run] Would update {} role: {} -> {}",
                        user.login, role, user.role
                    );
                }
                None => {
                    info!("[Dry Run] Would add {} with role {}", user.login, user.role);
                }
                _ => debug!("[Dry Run] No changes needed for user {}", user.login),
            }
            Ok(())
        } else {
            let full_url = format!(
                "{}/orgs/{}/memberships/{}",
                self.api_url, self.org, user.login
            );
            let body = json!({
                "role": user.role
            });
            info!("Adding {} to org with role {}", user.login, user.role);
            self.send_put(&full_url, Some(body)).await?;
            Ok(())
        }
    }

    ///
    /// Assign a team to a repository with a specific permission level.
    ///
    /// If the team already has a different permission, updates it.
    ///
    /// # Arguments
    /// * `assignment` - The assignment specifying team, repo, and permission.
    /// * `dry_run` - If true, no changes are made; actions are logged for preview.
    ///
    /// # Returns
    /// * `Ok(())` if the assignment is applied successfully or in dry-run mode.
    /// * `Err(AppError)` if any API call fails.
    ///
    pub async fn assign_team_to_repo(&self, assignment: &Assignment, dry_run: bool) -> AppResult<()> {
        let current_perm = self.get_team_repo_permission(&assignment.team, &assignment.repo).await?;
        if current_perm.as_deref() == Some(assignment.permission.as_str()) {
            debug!("No changes needed for team {} on {}/{}", assignment.team, self.org, assignment.repo);
            return Ok(());
        }
        if dry_run {
            match current_perm {
                Some(perm) if perm != assignment.permission => {
                    info!(
                        "[Dry Run] Would update {}/{} permission for team {}: {} -> {}",
                        self.org, assignment.repo, assignment.team, perm, assignment.permission
                    );
                }
                None => {
                    info!(
                        "[Dry Run] Would assign team {} to {}/{} with permission {}",
                        assignment.team, self.org, assignment.repo, assignment.permission
                    );
                }
                _ => debug!(
                    "[Dry Run] No changes needed for team {} on {}/{}",
                    assignment.team, self.org, assignment.repo
                ),
            }
            Ok(())
        } else {
            let full_url = format!(
                "{}/orgs/{}/teams/{}/repos/{}/{}",
                self.api_url, self.org, assignment.team, self.org, assignment.repo
            );
            let body = json!({
                "permission": assignment.permission
            });
            info!(
                "Assigning team {} to repo {} with permission {}",
                assignment.team, assignment.repo, assignment.permission
            );
            self.send_put(&full_url, Some(body)).await?;
            Ok(())
        }
    }

    async fn get_team_repo_permission(&self, team: &str, repo: &str) -> AppResult<Option<String>> {
        let full_url = format!(
            "{}/orgs/{}/teams/{}/repos/{}/{}",
            self.api_url, self.org, team, self.org, repo
        );
        // Without this media type GitHub answers a bare 204, which says nothing about the level.
        match self.get_as(&full_url, "application/vnd.github.v3.repository+json").await {
            Ok(response) => {
                let text = response.text().await?;
                if text.is_empty() {
                    return Err(AppError::GitHubApi(format!("GET {} returned an empty body instead of the team's permissions", full_url)));
                }
                let perms: TeamRepoResponse = serde_json::from_str(&text)
                    .map_err(|_| AppError::GitHubApi(format!("Failed to parse response from {}", full_url)))?;
                Ok(perms.permissions.level().map(String::from))
            }
            Err(AppError::GitHubResponse { status: reqwest::StatusCode::NOT_FOUND, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn generate_config_and_write(&self, config_path: &str, dry_run: bool) -> AppResult<()> {
        self.export_config(config_path, dry_run, ImportMode::Ordinary).await
    }

    /// Recheck the exact inventory being exported, independently of an earlier diff.
    pub async fn export_config(&self, config_path: &str, dry_run: bool, mode: ImportMode) -> AppResult<()> {
        let verified = mode != ImportMode::Ordinary;
        info!("Generating config from GitHub org: {}", self.org);
        // What the file records for this org stays, so regenerating never changes who is on the default webhook.
        let (file, lock) = match Config::load_with_lock(config_path, None) {
            Ok((file, lock)) => {
                if lock.is_some() && file.org != self.org {
                    return Err(AppError::Config("Cannot import another organization over a locked config".into()));
                }
                (Some(file).filter(|file| file.org.eq_ignore_ascii_case(&self.org)), lock)
            },
            Err(AppError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => (None, identity::IdentityLock::load(config_path)?),
            Err(e) => return Err(e),
        };
        if let Some(file) = file.as_ref() {
            check_archived(file)?;
            check_access_levels(file)?;
        }
        let snapshot = if verified {
            let source = file.as_ref().ok_or_else(|| AppError::Config("Verified import requires an existing config for this organization".into()))?;
            self.verified_import_snapshot(source, mode).await?
        } else {
            self.generate_unfiltered_config_from_org(file.as_ref()).await?
        };
        let UnfilteredConfig { mut config, mut unread, unrecorded, repository_observations, workflow_observations, .. } = snapshot;
        let canonical_file = self.canonicalize_export_policy(&config, file.as_ref(), &mut unread, &repository_observations).await?;
        self.verify_export_transfer_scope(canonical_file.as_ref(), &repository_observations, &workflow_observations).await?;
        if verified && !unread.is_empty() {
            return Err(AppError::Config("Unresolved policy during verified export".into()));
        }
        actions::preserve_declared_policy(&mut config, canonical_file.as_ref());
        if !unread.is_empty() {
            println!("Declarations preserved for unresolved live state: {}", unread.join(", "));
        }
        if !unrecorded.is_empty() {
            println!("Not read, so the config doesn't record them: {}", unrecorded.join(", "));
        }

        // ... rest of the YAML writing logic ...
        // (Ensure this part uses the full, unfiltered config)

         let mut yaml_content = String::new();
         yaml_content.push_str(&serde_yaml::to_string(&std::collections::BTreeMap::from([("org", &config.org)]))?);
         yaml_content.push('\n');
         if let Some(actions) = &config.actions {
             yaml_content.push_str(&serde_yaml::to_string(&std::collections::BTreeMap::from([("actions", actions)]))?);
             yaml_content.push('\n');
         }

         if let Some(groups) = &config.runner_groups {
             yaml_content.push_str(&serde_yaml::to_string(&std::collections::BTreeMap::from([("runner_groups", groups)]))?);
             yaml_content.push('\n');
         }
         // Add assignments (sorted)
         let mut assignments = config.assignments;
         assignments.sort_by(|a, b| a.team.cmp(&b.team).then(a.repo.cmp(&b.repo)));
         yaml_content.push_str(&serde_yaml::to_string(&std::collections::BTreeMap::from([("assignments", &assignments)]))?);
         yaml_content.push('\n');

         // Add default webhook if present
         if let Some(default_webhook) = &config.default_webhook {
             yaml_content.push_str(&serde_yaml::to_string(&std::collections::BTreeMap::from([("default_webhook", default_webhook)]))?);
             yaml_content.push_str("\n");
         }

         if !config.default_labels.is_empty() {
             // Serialized whole, so a value YAML must quote or write as a block (a multi-line description) is indented
             // where it ends up.
             let labels = std::collections::BTreeMap::from([("default_labels", &config.default_labels)]);
             yaml_content.push_str(&serde_yaml::to_string(&labels)?);
             yaml_content.push('\n');
         }

         // Add repos (sorted)
         let mut repos = config.repos;
         repos.sort_by(|a, b| a.name.cmp(&b.name));
         if !repos.is_empty() {
             yaml_content.push_str("repos:\n");
             for repo in &repos {
                 yaml_content.push_str(&format!("- name: {}\n", serde_yaml::to_string(&repo.name)?.trim()));

                 if let Some(policy) = &repo.release_protection {
                     let mut value = serde_yaml::to_value(policy)?;
                     if lock.is_some() {
                         identity::omit_pins(&mut value)?;
                     }
                     let block = serde_yaml::to_string(&std::collections::BTreeMap::from([("release_protection", value)]))?;
                     for line in block.lines() { yaml_content.push_str(&format!("  {line}\n")); }
                 }
                 if let Some(settings) = &repo.actions {
                     let block = serde_yaml::to_string(&std::collections::BTreeMap::from([("actions", settings)]))?;
                     for line in block.lines() { yaml_content.push_str(&format!("  {line}\n")); }
                 }
                 // Generated live settings are already filtered by the reader. A retained
                 // declaration may hold other supported settings: serialize the complete map,
                 // including nested and multiline values, without silently dropping intent.
                 let block = serde_yaml::to_string(&std::collections::BTreeMap::from([("settings", &repo.settings)]))?;
                 for line in block.lines() { yaml_content.push_str(&format!("  {line}\n")); }

                 if let Some(visibility) = &repo.visibility {
                     yaml_content.push_str(&format!("  visibility: {}\n", visibility));
                 }
                 if repo.use_default_webhook {
                     yaml_content.push_str("  use_default_webhook: true\n");
                 }
                 if let Some(webhook) = &repo.webhook {
                     let block = serde_yaml::to_string(&std::collections::BTreeMap::from([("webhook", webhook)]))?;
                     for line in block.lines() { yaml_content.push_str(&format!("  {line}\n")); }
                 }
                if !repo.required_checks.is_empty() {
                    yaml_content.push_str("  required_checks:\n");
                    for check in &repo.required_checks {
                        let context = serde_yaml::to_string(&check.context)?;
                        match check.app_id {
                            None => yaml_content.push_str(&format!("  - {}\n", context.trim())),
                            Some(app_id) => yaml_content.push_str(&format!("  - context: {}\n    app_id: {app_id}\n", context.trim())),
                        }
                    }
                }
                if !repo.required_checks_bypass.is_empty() {
                    yaml_content.push_str("  required_checks_bypass:\n");
                    for bypass in &repo.required_checks_bypass {
                        yaml_content.push_str(&format!("  - team: {}\n", serde_yaml::to_string(&bypass.team)?.trim()));
                        yaml_content.push_str(&format!("    mode: {}\n", bypass.mode.as_str()));
                    }
                }
                if !repo.branch_protections.is_empty() {
                    let block = serde_yaml::to_string(&std::collections::BTreeMap::from([("branch_protections", &repo.branch_protections)]))?;
                    for line in block.lines() { yaml_content.push_str(&format!("  {line}\n")); }
                }
             }
             yaml_content.push_str("\n");
         }

         // Add teams (sorted), preserving scalar-looking names and member logins.
         let mut teams = config.teams;
         teams.sort_by(|a, b| a.name.cmp(&b.name));
         for team in &mut teams { team.members.sort(); }
         if !teams.is_empty() {
             yaml_content.push_str(&serde_yaml::to_string(&std::collections::BTreeMap::from([("teams", &teams)]))?);
             yaml_content.push_str("\n");
         }

         // Add users (sorted)
         let mut users = config.users;
         users.sort_by(|a, b| a.login.cmp(&b.login));
         if !users.is_empty() {
             yaml_content.push_str(&serde_yaml::to_string(&std::collections::BTreeMap::from([("users", &users)]))?);
             yaml_content.push('\n');
         }

         // Never replace a config with one that wouldn't load: every later command, this one included, would refuse it.
        let validated = identity::validate_export(&yaml_content, config_path, lock.as_ref())
            .and_then(|validated| {
                check_archived(&validated)?;
                check_access_levels(&validated)?;
                Ok(validated)
            })
            .map_err(|e| {
                AppError::Config(format!(
                    "The config generated from the org doesn't load, so {config_path} is left as it is: {e}"
                ))
            })?;
         if dry_run {
             let mut display = serde_yaml::to_value(config_for_display(&validated))?;
             if lock.is_some() {
                 identity::omit_preview_pins(&mut display)?;
             }
             let preview = serde_yaml::to_string(&display)?;
             println!("Dry run: Would write the following config to {} (webhook URLs and unclassified setting values redacted):\n{}", config_path, preview);
         } else {
             println!("Writing generated config to {}", config_path);
             let mut file = File::create(config_path).map_err(AppError::Io)?;
             file.write_all(yaml_content.as_bytes()).map_err(AppError::Io)?;
             if unrecorded.is_empty() {
                 println!("Config generation completed successfully.");
             } else {
                 println!("Config generation completed without: {}", unrecorded.join(", "));
             }
         }
        Ok(())
    }

    /// The org as a config, reading `file` for what GitHub can't say: which default to keep and, as a config holds
    /// one webhook per repo, which of a repo's webhooks to record. Without a default, the first webhook found is it.
    /// Also returns what couldn't be read and so is the file's, not GitHub's (a repo's webhook, ...), and what
    /// couldn't be read and isn't in the file, so the config doesn't record it.
    async fn generate_unfiltered_config_from_org(&self, file: Option<&Config>) -> AppResult<UnfilteredConfig> {
        self.read_import_inventory(file, ImportMode::Ordinary).await
    }

    async fn read_import_inventory(&self, file: Option<&Config>, mode: ImportMode) -> AppResult<UnfilteredConfig> {
        let mut default_webhook = file
            .and_then(|file| file.default_webhook.clone())
            .map(|wh| WebhookConfig { events: sorted(&wh.events), ..wh });
        // This is essentially the original logic of generate_config_from_org
         let mut repos = Vec::new();
        let mut unread = Vec::new();
        let mut unrecorded = Vec::new();
        let mut access_observations = std::collections::BTreeMap::new();
        let mut repository_observations = std::collections::BTreeMap::new();
        let actions = match self.read_org_actions().await {
            Ok(actions) => Some(actions),
            Err(e) => {
                // Only a file that manages them loses anything: the others leave them alone.
                let kept = file.and_then(|file| file.actions.clone());
                if kept.is_some() {
                    error!("Failed to read the Actions workflow settings of {}: {}. They stay as the file has them.", self.org, e);
                    unread.push(format!("{} (Actions workflow settings)", self.org));
                } else {
                    // Shown at the default log level, and named again when the file is written.
                    error!("Failed to read the Actions workflow settings of {}: {}. The config won't record them.", self.org, e);
                    unrecorded.push(format!("{} (Actions workflow settings)", self.org));
                }
                kept
            }
        };
        let team_ids = self.team_ids(mode != ImportMode::Ordinary).await?;
        let repo_url = format!("{}/orgs/{}/repos?per_page=100", self.api_url, self.org);
        let repo_json: Vec<serde_json::Value> = self.get_all(&repo_url).await?;
        let mut admission_inventory = if file.and_then(|file| file.actions.as_ref()).is_some_and(|actions| actions.self_hosted_runners.is_some() || actions.approval_policy.is_some()) {
            Some(repo_json.iter().cloned().map(serde_json::from_value).collect::<Result<Vec<actions::AdmissionRepo>, _>>()
                .map_err(|_| AppError::GitHubApi(format!("Invalid admission inventory from {repo_url}")))?)
        } else {None};

        // Imports run with their own inventory. Never copy a release pin onto
        // a replacement ID, canonical spelling or conflicting visibility.
        if let Some(source) = file {
            release::check_release_inventory(source, &repo_json)?;
        }
        for repo in repo_json {
            let name = repo["name"].as_str().ok_or_else(|| AppError::GitHubApi("Missing repo name".to_string()))?.to_string();
            if repo.get("private").is_some_and(|v| v.as_bool().is_none())
                || repo.get("visibility").is_some_and(|v| v.as_str().is_none())
                || repo.get("id").is_some_and(|v| !v.as_u64().is_some_and(|id| id > 0))
                || repo.get("full_name").is_some_and(|v| !v.as_str().is_some_and(|full| full.eq_ignore_ascii_case(&format!("{}/{name}", self.org)))) {
                return Err(AppError::GitHubApi(format!("Repo {name}: malformed inventory visibility or identity")));
            }
            actions::consistent_visibility(&name, repo.get("private").and_then(|v| v.as_bool()), repo.get("visibility").and_then(|v| v.as_str()))?;
            // Fetch *limited* settings relevant for generating a *manageable* config
            let inventory_archive = repo.get("archived").map(|value| value.as_bool().ok_or_else(|| AppError::GitHubApi(format!("Repo {name}: malformed inventory archive state")))).transpose()?;
            let in_file = file.and_then(|file| file.repos.iter().find(|r| r.name.eq_ignore_ascii_case(&name)));
            let release = in_file.and_then(|r| r.release_protection.as_ref());
            let full_settings = self.get_repo_settings(&name).await.map_err(|e|
                AppError::GitHubApi(format!("Cannot read repository settings for {name}: {e}")))?;
            self.verify_repository_detail_identity(&name, repo.get("id").and_then(|v| v.as_u64()), &full_settings)?;
            if let Some(policy) = release {
                release::verify_detail(self, &name, policy, &full_settings)?;
            }
            let detail_archive = archived(&full_settings, &name)?;
            let detail_id = full_settings.get("id").map(|value| value.as_u64().filter(|id| *id > 0).ok_or_else(|| AppError::GitHubApi(format!("Repo {name}: malformed detail repository identity")))).transpose()?;
            let evidence = actions::detail_visibility(&name, &full_settings)?;
            if mode != ImportMode::Ordinary {
                import::verify_merge_settings(&name, in_file, &full_settings, mode)?;
            }
            let mut settings = RepoSettings::new();
            // Only include settings we typically manage
            let managed_keys = ["allow_merge_commit", "allow_squash_merge", "allow_rebase_merge"];
            for key in managed_keys {
                if let Some(value) = full_settings.get(key) {
                    settings.insert(key.to_string(), value.clone());
                }
            }
            // Like `archived: false`, a default isn't written.
            for (key, default) in omitted_defaults() {
                let managed = mode != ImportMode::Ordinary && in_file.is_some_and(|repo| repo.settings.contains_key(key));
                if let Some(value) = full_settings.get(key).filter(|v| managed || **v != default) {
                    settings.insert(key.to_string(), value.clone());
                }
            }

            if mode == ImportMode::PreserveMergeSettings {
                import::retain_merge_settings(&mut settings, in_file);
            }
            let archive = actions::reconcile_archive(&name, inventory_archive, detail_archive)?;
            if archive.is_none() {unread.push(format!("{name} (archive state)"));}
            if archive == Some(true) {settings.insert(ARCHIVED.into(), serde_yaml::Value::Bool(true));}
            if let Some(inventory) = admission_inventory.as_mut() {
                actions::update_import_archive(inventory, &name, archive)?;
            }
            let visibility = actions::reconcile_visibility(&name,
                (repo.get("private").and_then(|v| v.as_bool()), repo.get("visibility").and_then(|v| v.as_str())),
                evidence)?;
            if !matches!(visibility.as_deref(), Some("public" | "private" | "internal")) {
                return Err(AppError::GitHubApi(format!("Repo {name}: cannot verify live repository visibility for export/diff")));
            }
            let imported_id = repo.get("id").and_then(|value| value.as_u64()).or(detail_id);
            if let Some(inventory) = admission_inventory.as_mut() {
                actions::update_import_visibility(
                    inventory,
                    &name,
                    imported_id,
                    (
                        visibility.as_deref().map(|v| v != "public"),
                        visibility.as_deref(),
                    ),
                )?;
            }
            repository_observations.insert(name.to_ascii_lowercase(), actions::ImportedRepositoryObservation { id: imported_id, archived: archive, private: visibility.as_deref().map(|v| v != "public"), visibility: visibility.clone() });
            if let Some(policy) = release {
                if imported_id != Some(policy.repository_id) || detail_id != imported_id
                    || archive != Some(false) || visibility.as_deref() != Some("private") {
                    return Err(AppError::GitHubApi("Cannot confirm release repository identity during import".into()));
                }
            }
            // Public repos have no access level: their workflows are open to everyone.
            if repo["private"].as_bool() == Some(true) {
                let observation = self.get_access_level(&name).await;
                access_observations.insert(name.to_ascii_lowercase(), observation.as_ref().ok().cloned());
                match observation {
                    Ok(level) if level != "none" => {
                        settings.insert(ACCESS_LEVEL.to_string(), serde_yaml::Value::String(level));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        error!("{e}. Its access level stays as the file has it.");
                        unread.push(format!("{name} (access level)"));
                        if let Some(level) = in_file.and_then(|r| r.settings.get(ACCESS_LEVEL)) {
                            settings.insert(ACCESS_LEVEL.to_string(), level.clone());
                        }
                    }
                }
            }
            // Like settings above: report the repo and carry on, so one unreadable repo doesn't hide the rest.
            let (use_default_webhook, webhook) = match self.get_webhooks(&name).await {
                Ok(hooks) => {
                    let with_url = |webhook: Option<&WebhookConfig>| hooks.iter().find(|wh| webhook.is_some_and(|w| w.url == wh.config.url));
                    let hook = with_url(in_file.and_then(|r| r.webhook.as_ref())).or(with_url(default_webhook.as_ref())).or(hooks.first());
                    let webhook = hook.map(|wh| WebhookConfig {
                        url: wh.config.url.clone(),
                        content_type: wh.config.content_type.clone(),
                        events: sorted(&wh.events),
                    });
                    if default_webhook.is_none() {
                        default_webhook.clone_from(&webhook);
                    }
                    let is_default = webhook.is_some() && webhook == default_webhook;
                    (is_default, webhook.filter(|_| !is_default))
                }
                Err(e) => {
                    error!("Failed to fetch webhooks for repo {}: {}. Its webhook stays as the file has it.", name, e);
                    unread.push(format!("{name} (webhooks)"));
                    in_file.map_or((false, None), |r| (r.use_default_webhook, r.webhook.clone()))
                }
            };
            let file_checks = in_file.map(|r| r.required_checks.clone()).unwrap_or_default();
            let file_bypass = in_file.map(|r| r.required_checks_bypass.clone()).unwrap_or_default();
            let (required_checks, required_checks_bypass) = match self.read_require_ci(&name).await {
                Ok(found) => {
                    if mode != ImportMode::Ordinary
                        && (!file_checks.is_empty() || found.as_ref().is_some_and(|rule| !rule.checks.is_empty()))
                    {
                        let rule = found.as_ref().filter(|rule| rule.standard).ok_or_else(||
                            AppError::Config(format!("Repo {name}: missing, inactive or nonstandard {REQUIRE_CI} ruleset blocks import")))?;
                        import::verify_default_branch(&name, &repo, &full_settings, rule)?;
                    }
                    // The file's order when it names the same checks, so regenerating doesn't reorder them.
                    let checks = match found.as_ref().map(|r| r.checks.clone()).unwrap_or_default() {
                        checks if same_checks(&checks, &file_checks) => file_checks,
                        checks => checks,
                    };
                    let bypass = match found.as_ref().map(|r| r.bypass.as_deref()) {
                        None => Ok(Vec::new()),
                        Some(None) => Err("GitHub didn't show its bypass list (it does only to tokens that can administer the repo)".to_string()),
                        Some(Some(actors)) => actors
                            .iter()
                            .map(|a| a.as_config(&team_ids).ok_or_else(|| format!("its bypass list holds {}, which a config can't name", a.describe(&team_ids))))
                            .collect::<Result<Vec<_>, _>>(),
                    };
                    let bypass = match bypass {
                        Ok(mut bypass) => {
                            bypass.sort();
                            bypass
                        }
                        Err(why) => {
                            error!("The `{REQUIRE_CI}` ruleset of repo {name}: {why}. Its bypass list stays as the file has it.");
                            unread.push(format!("{name} (required-check bypass)"));
                            file_bypass
                        }
                    };
                    // A config without checks leaves the ruleset alone, so a bypass list there would mean nothing:
                    // the loader refuses one.
                    let bypass = if checks.is_empty() { Vec::new() } else { bypass };
                    (checks, bypass)
                }
                Err(e) => {
                    error!("Failed to read the `{}` ruleset of repo {}: {}. Its required checks stay as the file has them.", REQUIRE_CI, name, e);
                    unread.push(format!("{name} (required checks)"));
                    (file_checks, file_bypass)
                }
            };

            repos.push(Repo {
                release_protection: in_file.and_then(|r| r.release_protection.clone()),
                actions: None,
                name,
                settings,
                visibility,
                use_default_webhook,
                webhook,
                branch_protections: vec![], // Add logic to fetch these if needed
                required_checks,
                required_checks_bypass,
            });
        }

        // Fetch teams, users, assignments as before (full state needed for generation)
        let mut teams = Vec::new();
        for (name, _) in team_ids {
            // Fetch full team data including members
            let mut members: Vec<String> = self.get_team_members(&name).await?.into_iter().collect();
            members.sort();

            teams.push(Team { name, members });
        }

        let mut users = Vec::new();
        let members_url = format!("{}/orgs/{}/members?per_page=100", self.api_url, self.org);
        let members_json: Vec<serde_json::Value> = self.get_all(&members_url).await?;

        for member in members_json {
            let login = member["login"].as_str().ok_or_else(|| AppError::GitHubApi("Missing member login".to_string()))?.to_string();
            let role_response = self.get_user_membership(&login).await?;
            let role = role_response.ok_or_else(|| AppError::GitHubApi(format!("Missing membership for listed user {login}")))?;
            users.push(User { login, role });
        }

        let mut assignments = Vec::new();
        for team in &teams {
            let team_repos = self.get_team_repos(&team.name).await?;
            for repo in team_repos {
                if mode != ImportMode::Ordinary {
                    import::verify_team_role(repo.role_name.as_deref(),repo.permissions.level())?;
                }
                if let Some(permission) = repo.permissions.level() {
                    assignments.push(Assignment {
                        repo: repo.name.clone(),
                        team: team.name.clone(),
                        permission: permission.to_string(),
                    });
                }
            }
        }

        let mut config = Config {
            runner_groups: None,
            org: self.org.clone(),
            actions,
            repos,
            teams,
            users,
            assignments,
            default_webhook,
            default_branch_protections: vec![], // Add logic if needed
            // GitHub can't say which labels are the defaults: the file does. `diff` compares them repo by repo.
            default_labels: file.map(|file| file.default_labels.clone()).unwrap_or_default(),
        };
        let policy_observations = self.populate_actions_policy(&mut config, file, &mut unread, admission_inventory.as_deref()).await?;
        actions::merge_imported_repository_observations(&mut repository_observations, policy_observations.repositories)?;
        for repo in &mut config.repos {
            if let Some(archive) = repository_observations.get(&repo.name.to_ascii_lowercase()).and_then(|known| known.archived) {
                let managed = mode != ImportMode::Ordinary && file.is_some_and(|source| source.repos.iter()
                    .any(|r| r.name.eq_ignore_ascii_case(&repo.name) && r.settings.contains_key(ARCHIVED)));
                if archive || managed { repo.settings.insert(ARCHIVED.into(), serde_yaml::Value::Bool(archive)); }
                else { repo.settings.remove(ARCHIVED); }
                let resolved = format!("{} (archive state)", repo.name);
                unread.retain(|entry| entry != &resolved);
            }
        }
        Ok(UnfilteredConfig { config, unread, unrecorded, access_observations, repository_observations, workflow_observations: policy_observations.workflows })
    }

    pub async fn sync(&mut self, config_path: &str, dry_run: bool) -> AppResult<()> {
        self.sync_with_release_token(config_path, dry_run, None).await
    }

    /// Optionally use a narrower installation token for release controls.
    pub async fn sync_with_release_token(&mut self, config_path: &str, dry_run: bool, token: Option<&std::ffi::OsStr>) -> AppResult<()> {
        let config = crate::config::Config::from_file_with_defaults(config_path, None)?;
        self.org = config.org.clone(); // Set org from config
        check_archived(&config)?;
        check_access_levels(&config)?;

        if dry_run {
            info!("Running in dry-run mode; validating changes without applying.");
        } else {
            info!("Running in apply mode; changes will be applied.");
        }

        let mut config = config;
        config.resolve_webhooks();

        // An archived repo is read-only: unarchive before its other changes, archive after all of them,
        // and leave the settings and webhook of a repo that stays archived alone.
        let mut to_archive = Vec::new();
        // Teams come before repos, so a repo's bypass list may name a team this config adds. Every bypass list is
        // checked before the first write; a team still to be created stands in with id 0 until it exists.
        let gated = config.repos.iter().any(|r| !r.required_checks.is_empty());
        let mut teams = if gated { self.team_ids(false).await? } else { Vec::new() };
        let adds: Vec<(String, u64)> = config.teams.iter().filter(|t| !teams.iter().any(|(slug, _)| *slug == t.name)).map(|t| (t.name.clone(), 0)).collect();
        teams.extend(adds.iter().cloned());
        for repo in &config.repos {
            bypass_actors(&self.org, repo, &teams)?;
        }
        let actions_plan = self.plan_actions_policy(&config).await?;
        let release_client = if config.repos.iter().any(|r| r.release_protection.is_some()) {
            release::release_token(token)?.map(|t| GitHubClient {
                client: self.client.with_token(t), org: self.org.clone(), api_url: self.api_url.clone(),
            })
        } else { None };
        release_client.as_ref().unwrap_or(self).sync_release(&config, dry_run).await?;
        let creation_admission = actions_plan.2.clone();
        let repository_observations = actions_plan.3.clone();
        let pending_actions = self.apply_actions_policy(actions_plan, dry_run).await?;
        for team in &config.teams {
            info!("Processing team: {}", team.name);
            self.create_team(team, dry_run).await?;
        }
        if gated && !adds.is_empty() && !dry_run {
            teams = self.team_ids(false).await?;
        }
        for repo in &config.repos {
            // --- Add logging just before the failing call ---
            info!("Processing repo: {}/{}", self.org, repo.name);
            if repo.name.trim().is_empty() {
                 error!("Found repo with empty name in config file '{}'.", config_path);
                 return Err(AppError::GitHubApi("Invalid empty repo name found in config.".to_string()));
            }
            // You might add more validation for repo.name characters here if needed
            // --- End logging ---

            let found = match self.get_repo_settings(&repo.name).await {
                Ok(current) => Some(current),
                Err(AppError::GitHubResponse { status: reqwest::StatusCode::NOT_FOUND, .. }) => None,
                Err(e) => return Err(e),
            };
            // Before this repo's first write, created or not.
            check_access_level(repo, found.as_ref())?;
            let (mut current, pattern_support) = match found {
                Some(current) => (current, None),
                None => {
                    if actions::requires_existing_security_scope(&config, repo, &repository_observations)? {
                        return Err(actions::missing_security_scope(repo));
                    }
                    if !dry_run {
                        self.verify_creation_admission(repo, creation_admission.as_ref()).await?;
                    }
                    let pattern_support = self.create_repo(repo, dry_run).await?;
                    if dry_run {
                        // Nothing to read until it exists; preview deferred security policy too.
                        self.apply_repo_actions(&pending_actions, &repo.name, actions::RepoPolicyStage::Ready, true).await?;
                        self.apply_repo_actions(&pending_actions, &repo.name, actions::RepoPolicyStage::SettingsApplied, true).await?;
                        continue;
                    }
                    (self.get_repo_settings(&repo.name).await?, pattern_support)
                }
            };
            self.verify_repository_observation_before_apply(repo, &mut current, &repository_observations)?;
            actions::detail_visibility(&repo.name, &current)?;
            let skip_access = ends_public(repo, Some(&current))? == Some(true);
            let is_archived = archived(&current, &repo.name)? == Some(true);
            let archive_target = archived(&repo.settings, &repo.name)?;
            if is_archived && archive_target != Some(false) {
                let hint = if archive_target.is_none() { format!(" Set `{ARCHIVED}: false` to unarchive it.") } else { String::new() };
                info!("Skipping {}/{}: it is archived, so its settings and webhook are left as they are.{}", self.org, repo.name, hint);
                continue;
            }
            let settings_filter = |k: &str| k != ALLOW_AUTO_MERGE && !(skip_access && k == ACCESS_LEVEL);
            let observed = self.observe_actions_before_update(repo, &current, settings_filter, pattern_support.as_ref()).await?;
            if is_archived {
                self.set_archived(&repo.name, false, dry_run).await?;
            } else if archive_target == Some(true) {
                to_archive.push(repo.name.as_str());
            }
            self.apply_repo_actions(&pending_actions, &repo.name, actions::RepoPolicyStage::Ready, dry_run).await?;
            // Auto-merge goes on only after the ruleset that gates it, so a failed ruleset write never leaves PRs
            // merging with no checks. A public repo's `access_level: none` has nothing to write.
            self.update_repo_settings_observed(repo, &current, settings_filter, &observed, dry_run).await?;
            self.apply_repo_actions(&pending_actions, &repo.name, actions::RepoPolicyStage::SettingsApplied, dry_run).await?;
            if let Some(webhook) = repo.webhook.as_ref() {
                self.manage_webhooks(&repo.name, webhook, dry_run).await?;
            }
            self.sync_labels(&repo.name, &config.default_labels, dry_run).await?;
            self.sync_required_checks(repo, &teams, dry_run).await?;
            self.update_repo_settings(repo, &current, |k| k == ALLOW_AUTO_MERGE, dry_run).await?;
        }

        // Users
        for user in &config.users {
            info!("Processing user: {}", user.login); // Add similar logging
            self.add_user_to_org(user, dry_run).await?;
        }

        // Assignments, archived repos included: GitHub decides whether their team access can change,
        // so sync never skips a change that diff reports.
        for assignment in &config.assignments {
            info!("Processing assignment: Team '{}' on Repo '{}'", assignment.team, assignment.repo); // Add similar logging
            self.assign_team_to_repo(assignment, dry_run).await?;
        }

        for repo in to_archive {
            self.set_archived(repo, true, dry_run).await?;
        }

        if dry_run {
            println!("Dry run completed successfully. No changes were applied.");
        } else {
            println!("Sync completed successfully. All changes applied.");
        }
        Ok(())
    }

    /// Diffs the local configuration against the full GitHub org state (as written by sync-from-github).
    pub async fn diff(&self, config_path: &str) -> AppResult<bool> {
        info!("Generating diff between full GitHub org state and local config: {} (this matches what sync-from-github would write)", config_path);

        let local_config = crate::config::Config::from_file_with_defaults(config_path, None)?;
        self.diff_config(&local_config).await
    }

    /// Diff the same parsed snapshot that selected the client's organization.
    pub async fn diff_config(&self, local_config: &Config) -> AppResult<bool> {
        self.diff_with_mode(local_config, ImportMode::Ordinary).await
    }

    /// Only a verified ordinary difference may trigger automated import.
    pub async fn diff_for_import(&self, local_config: &Config) -> AppResult<bool> {
        self.diff_with_mode(local_config, ImportMode::Verified).await
    }

    pub async fn diff_with_mode(&self, local_config: &Config, mode: ImportMode) -> AppResult<bool> {
        let for_import = mode != ImportMode::Ordinary;
        let validated = Config::from_yaml_str(
            &serde_yaml::to_string(local_config)?,
            "parsed diff configuration",
        )?;
        let local_config = &validated;
        if !local_config.org.eq_ignore_ascii_case(&self.org) {
            return Err(AppError::Config(format!("Config organization {} does not match client organization {}", local_config.org, self.org)));
        }
        check_archived(local_config)?;
        check_access_levels(local_config)?;
        let (snapshot, release_drift) = if for_import {
            (self.verified_import_snapshot(local_config, mode).await?, Vec::new())
        } else {
            let preflight = if local_config.repos.iter().any(|r| r.release_protection.is_some()) {
                self.plan_actions_policy(local_config).await?.3
            } else { std::collections::BTreeMap::new() };
            let release_drift = self.release_plan(local_config).await?;
            let mut snapshot = self.generate_unfiltered_config_from_org(Some(local_config)).await?;
            actions::merge_imported_repository_observations(&mut snapshot.repository_observations, preflight)?;
            (snapshot, release_drift)
        };
        let UnfilteredConfig { config: github_config, mut unread, access_observations, .. } = snapshot;

        // GitHub's side holds the file's `default_labels`, so the YAML below never differs on them: what sync would
        // write to each repo's labels is listed on its own. A repo GitHub lacks gets none.
        let mut label_drift = Vec::new();
        if !local_config.default_labels.is_empty() {
            for local in &local_config.repos {
                let Some(remote) = github_config.repos.iter().find(|r| r.name == local.name) else { continue };
                // Like sync: a repo that stays archived is skipped, and one the file unarchives gets its labels.
                if archived(&remote.settings, &remote.name)? == Some(true) && archived(&local.settings, &local.name)? != Some(false) {
                    continue;
                }
                match self.get_labels(&local.name).await {
                    Ok(existing) => {
                        label_drift.extend(label_changes(&existing, &local_config.default_labels).iter().map(|c| c.describe(&self.org, &local.name)));
                    }
                    Err(e) => {
                        error!("Failed to fetch labels for repo {}: {}", local.name, e);
                        unread.push(format!("{} (labels)", local.name));
                    }
                }
            }
        }

        // --- Step 3: Prepare final versions for diffing ---
        let mut diff_local_config = local_config.clone(); // Clone original local config
        let mut diff_github_config = github_config;      // Use the fetched FULL GitHub org state

        // GitHub's side leaves out defaults such as `archived: false`; where the local config names one, show the
        // real value. A repo archived on GitHub whose config leaves `archived` out still shows `- archived: true`:
        // like any setting, that's what sync-from-org would add.
        for local in &mut diff_local_config.repos {
            if let Some(remote) = diff_github_config.repos.iter_mut().find(|r| r.name == local.name) {
                for (key, default) in omitted_defaults().into_iter().filter(|(k, _)| local.settings.contains_key(*k)) {
                    remote.settings.entry(key.to_string()).or_insert(default);
                }
                // Compare runtime visibility aliases using exact reconciled visibility:
                // GitHub's private:true also describes internal repositories.
                if let Some(target) = actions::requested_visibility(local)?.map(str::to_string) {
                    let live = remote.visibility.clone().ok_or_else(|| AppError::GitHubApi(format!("Repo {}: unable to compare runtime visibility", local.name)))?;
                    local.settings.remove("private");
                    local.settings.insert("visibility".into(), serde_yaml::Value::String(target));
                    remote.settings.remove("private");
                    remote.settings.insert("visibility".into(), serde_yaml::Value::String(live));
                }
                if !for_import && actions::has_actions_settings(local) {
                    let mut request = local.clone();
                    if request.settings.contains_key(ACCESS_LEVEL) {
                        if let Some(observed) = access_observations.get(&remote.name.to_ascii_lowercase()) {
                            // Keep a failed observation unresolved; do not retry or mistake retained intent for live state.
                            request.settings.remove(ACCESS_LEVEL);
                            if let Some(level) = observed {
                                remote.settings.insert(ACCESS_LEVEL.into(), serde_yaml::Value::String(level.clone()));
                            }
                        }
                    }
                    match self.read_declared_actions_settings(&request, remote.visibility.as_deref() == Some("public"), actions::ActionsSettingsRead::Verify).await {
                        Ok(settings) => remote.settings.extend(settings),
                        Err(error) => {
                            error!("Repo {}: cannot compare Actions settings: {}", local.name, error);
                            unread.push(format!("{} (Actions settings)", local.name));
                        }
                    }
                }
                if let Some(value) = local.settings.get_mut("patterns_allowed") {
                    *value = actions::checked_actions_setting(&local.name, "patterns_allowed", value)?;
                }
            }
        }
        // A config without `actions` leaves them alone, so there is nothing to compare.
        if diff_local_config.actions.is_none() {
            diff_github_config.actions = None;
        }
        import::normalize_policy(&mut diff_local_config);
        import::normalize_policy(&mut diff_github_config);
        // Required checks and their bypass list are sets: their order means nothing.
        for repo in diff_local_config.repos.iter_mut().chain(diff_github_config.repos.iter_mut()) {
            repo.required_checks.sort();
            repo.required_checks_bypass.sort();
        }

        // --- Step 4: Compare the webhook each repo ends up with ---
        diff_local_config.resolve_webhooks();
        diff_github_config.resolve_webhooks();

        // --- Step 5: Sort both configs... (ensure BTreeMap logic is kept) ---
        // Repos
        diff_local_config.repos.sort_by(|a, b| a.name.cmp(&b.name));
        diff_github_config.repos.sort_by(|a, b| a.name.cmp(&b.name));

        // Teams (and members within teams)
        diff_local_config.teams.sort_by(|a, b| a.name.cmp(&b.name));
        diff_github_config.teams.sort_by(|a, b| a.name.cmp(&b.name));
        for team in &mut diff_local_config.teams { team.members.sort(); }
        for team in &mut diff_github_config.teams { team.members.sort(); }

        // Users
        diff_local_config.users.sort_by(|a, b| a.login.cmp(&b.login));
        diff_github_config.users.sort_by(|a, b| a.login.cmp(&b.login));

        // Assignments
        diff_local_config.assignments.sort_by(|a, b| a.team.cmp(&b.team).then(a.repo.cmp(&b.repo)));
        diff_github_config.assignments.sort_by(|a, b| a.team.cmp(&b.team).then(a.repo.cmp(&b.repo)));

        // --- Step 6: Serialize and Diff ---
        let github_yaml = serde_yaml::to_string(&diff_github_config)?;
        let local_yaml = serde_yaml::to_string(&diff_local_config)?;

        // Compare complete intent; display-only redaction must never hide drift.
        let has_diffs = github_yaml != local_yaml;
        let webhook_url_changes = webhook_url_change_descriptions(&diff_github_config, &diff_local_config);
        let setting_changes = redacted_setting_change_descriptions(&diff_github_config, &diff_local_config);
        let github_display = serde_yaml::to_string(&config_for_display(&diff_github_config))?;
        let local_display = serde_yaml::to_string(&config_for_display(&diff_local_config))?;
        let diff = TextDiff::from_lines(&github_display, &local_display);

        // Corrected: Bind the configured builder to ensure it lives long enough
        let mut unified_diff = diff.unified_diff();
        let unified_diff_builder = unified_diff // Create the builder
            .context_radius(3)                           // Configure it
            .header("GitHub (Normalized)", "Local Config (Normalized)"); // Configure it further

        let mut output_buffer = String::new();

        // Iterate using the named builder instance
        for hunk in unified_diff_builder.iter_hunks() { // Now using the variable that lives long enough
            output_buffer.push_str(&format!(
                "@@ {} @@\n",
                hunk.header()
            ));
            for change in hunk.iter_changes() {
                match change.tag() {
                    ChangeTag::Delete => output_buffer.push_str(&format!("{}\n", format!("- {}", change.value().trim_end()).red())),
                    ChangeTag::Insert => output_buffer.push_str(&format!("{}\n", format!("+ {}", change.value().trim_end()).green())),
                    ChangeTag::Equal => output_buffer.push_str(&format!("  {}\n", change.value().trim_end())),
                }
            }
        }

        for change in &release_drift { println!("Release drift: would {}", change.describe()); }
        if !has_diffs && unread.is_empty() && label_drift.is_empty() && release_drift.is_empty() {
            println!("No differences found between full GitHub org state and local config.");
        } else if has_diffs {
            println!("Differences found between full GitHub org state and local config:");
            println!("--- GitHub Org (Normalized)"); // Adjusted header
            println!("+++ Local Config (Normalized)"); // Adjusted header
            print!("{}", output_buffer);
        }
        for change in webhook_url_changes { println!("{change}"); }
        for change in setting_changes { println!("{change}"); }
        if !label_drift.is_empty() {
            println!("Labels sync would write:");
            for change in &label_drift {
                println!("{}", format!("+ {change}").green());
            }
        }
        // Those repos match above only because their webhook came from the file: that says nothing about GitHub.
        if !unread.is_empty() {
            println!("Unresolved live state (unread settings or effective policy drift): {}", unread.join(", "));
            if for_import {
                return Err(AppError::Config("Unresolved live state blocks import.".into()));
            }
        }
        if for_import && !has_diffs && !label_drift.is_empty() {
            return Err(AppError::Config("Only default labels differ. Run sync to reconcile them. Export retains declared labels.".into()));
        }
        Ok(has_diffs || !unread.is_empty() || !label_drift.is_empty() || !release_drift.is_empty())
    }
}


/// A human-readable marker never contains webhook capability paths or URL credentials.
fn redacted_webhook_url(value: &str) -> String {
    match reqwest::Url::parse(value)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
    {
        Some(host) => format!("<redacted webhook URL; host: {host}>"),
        None => "<redacted webhook URL>".into(),
    }
}

/// Clone display data without changing full export intent or resolving default membership.
fn config_for_display(config: &Config) -> Config {
    let mut display = config.clone();
    if let Some(webhook) = display.default_webhook.as_mut() {
        webhook.url = redacted_webhook_url(&webhook.url);
    }
    for repo in &mut display.repos {
        for (key, value) in &mut repo.settings {
            *value = setting_for_display(key, value);
        }
        if let Some(webhook) = repo.webhook.as_mut() {
            webhook.url = redacted_webhook_url(&webhook.url);
        }
    }
    display
}

/// The extensible API mapping has no sensitivity metadata. Only audited policy
/// shapes are printable; new mappings and arbitrary nested values default to redaction.
fn setting_is_displayable(key: &str, value: &serde_yaml::Value) -> bool {
    use serde_yaml::Value;
    match (key, value) {
        (
            "allow_auto_merge"
            | "allow_forking"
            | "allow_merge_commit"
            | "allow_rebase_merge"
            | "allow_squash_merge"
            | "allow_update_branch"
            | "archived"
            | "delete_branch_on_merge"
            | "has_issues"
            | "has_projects"
            | "has_wiki"
            | "is_template"
            | "private"
            | "use_squash_pr_title_as_default"
            | "web_commit_signoff_required"
            | "enabled"
            | "github_owned_allowed"
            | "verified_allowed"
            | "can_approve_pull_request_reviews",
            Value::Bool(_),
        ) => true,
        ("visibility", Value::String(value)) => {
            matches!(value.as_str(), "public" | "private" | "internal")
        }
        ("allowed_actions", Value::String(value)) => {
            matches!(value.as_str(), "all" | "local_only" | "selected")
        }
        ("access_level", Value::String(value)) => matches!(
            value.as_str(),
            "none" | "user" | "organization" | "enterprise"
        ),
        ("default_workflow_permissions", Value::String(value)) => {
            matches!(value.as_str(), "read" | "write")
        }
        _ => false,
    }
}

fn setting_for_display(key: &str, value: &serde_yaml::Value) -> serde_yaml::Value {
    if setting_is_displayable(key, value) {
        value.clone()
    } else {
        serde_yaml::Value::String("<redacted setting value>".into())
    }
}

/// Retain explicit drift for hidden values without printing opaque nested keys.
fn redacted_setting_change_descriptions(live: &Config, desired: &Config) -> Vec<String> {
    let mut changes = Vec::new();
    let names: std::collections::BTreeSet<_> = live
        .repos
        .iter()
        .chain(&desired.repos)
        .map(|repo| repo.name.as_str())
        .collect();
    for name in names {
        let old = live
            .repos
            .iter()
            .find(|repo| repo.name == name)
            .map(|repo| &repo.settings);
        let new = desired
            .repos
            .iter()
            .find(|repo| repo.name == name)
            .map(|repo| &repo.settings);
        let keys: std::collections::BTreeSet<_> = old
            .into_iter()
            .chain(new)
            .flat_map(|settings| settings.keys())
            .collect();
        for key in keys {
            let old = old.and_then(|settings| settings.get(key));
            let new = new.and_then(|settings| settings.get(key));
            if old != new
                && old
                    .into_iter()
                    .chain(new)
                    .any(|value| !setting_is_displayable(key, value))
            {
                changes.push(format!(
                    "Redacted setting differs for repository {name}: {key}"
                ));
            }
        }
    }
    changes
}

/// Name URL changes even when their display markers are identical on the same host.
fn webhook_url_change_descriptions(live: &Config, desired: &Config) -> Vec<String> {
    let describe = |label: &str, old: Option<&WebhookConfig>, new: Option<&WebhookConfig>| {
        if old.map(|hook| hook.url.as_str()) == new.map(|hook| hook.url.as_str()) {
            return None;
        }
        let endpoint = |hook: Option<&WebhookConfig>| {
            hook.map(|hook| redacted_webhook_url(&hook.url))
                .unwrap_or_else(|| "<none>".into())
        };
        Some(format!(
            "Webhook URL differs for {label}: {} -> {} (credential details redacted)",
            endpoint(old),
            endpoint(new)
        ))
    };
    let mut changes = Vec::new();
    changes.extend(describe(
        "default webhook",
        live.default_webhook.as_ref(),
        desired.default_webhook.as_ref(),
    ));
    let names: std::collections::BTreeSet<_> = live
        .repos
        .iter()
        .chain(&desired.repos)
        .map(|repo| repo.name.as_str())
        .collect();
    for name in names {
        let old = live
            .repos
            .iter()
            .find(|repo| repo.name == name)
            .and_then(|repo| repo.webhook.as_ref());
        let new = desired
            .repos
            .iter()
            .find(|repo| repo.name == name)
            .and_then(|repo| repo.webhook.as_ref());
        changes.extend(describe(&format!("repository {name}"), old, new));
    }
    changes
}

/// `events` in the order configs and comparisons use: GitHub's own order means nothing.
fn sorted(events: &[String]) -> Vec<String> {
    let mut events = events.to_vec();
    events.sort();
    events
}

/// What sync would do to a repo's webhook, for people to read; `None` if it already matches.
/// It names the URL's host only: the rest of a webhook URL is often a credential, and this reaches CI logs.
fn webhook_change(org: &str, repo: &str, existing: Option<&WebhookResponse>, webhook: &WebhookConfig) -> Option<String> {
    let parsed = reqwest::Url::parse(&webhook.url).ok();
    let host = parsed.as_ref().and_then(|url| url.host_str()).unwrap_or("an unparsable URL");
    let events = sorted(&webhook.events);
    let Some(hook) = existing else {
        return Some(format!("create webhook on {org}/{repo}: {host}, content_type {}, events {events:?}", webhook.content_type));
    };
    let current = sorted(&hook.events);
    (current != events || hook.config.content_type != webhook.content_type).then(|| {
        format!("update webhook on {org}/{repo}: {host}, events {current:?} -> {events:?}, content_type {} -> {}", hook.config.content_type, webhook.content_type)
    })
}

/// Split Link list/parameter syntax without splitting quoted text or URI references.
fn link_parts(value: &str, separator: char) -> AppResult<Vec<&str>> {
    let mut parts = Vec::new();
    let (mut start, mut quoted, mut angle, mut escaped) = (0, false, false, false);
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' if !angle => quoted = !quoted,
            '<' if !quoted => {
                if angle {
                    return Err(AppError::GitHubApi(
                        "Invalid Link pagination metadata".into(),
                    ));
                }
                angle = true;
            }
            '>' if !quoted => {
                if !angle {
                    return Err(AppError::GitHubApi(
                        "Invalid Link pagination metadata".into(),
                    ));
                }
                angle = false;
            }
            '\r' | '\n' => {
                return Err(AppError::GitHubApi(
                    "Invalid Link pagination metadata".into(),
                ))
            }
            character if character == separator && !quoted && !angle => {
                parts.push(&value[start..index]);
                start = index + character.len_utf8();
            }
            _ => {}
        }
    }
    if quoted || angle || escaped {
        return Err(AppError::GitHubApi(
            "Invalid Link pagination metadata".into(),
        ));
    }
    parts.push(&value[start..]);
    Ok(parts)
}

fn link_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn link_parameter_value(value: &str) -> AppResult<String> {
    let invalid = || AppError::GitHubApi("Invalid Link pagination metadata".into());
    if let Some(inner) = value.strip_prefix('"') {
        let inner = inner.strip_suffix('"').ok_or_else(invalid)?;
        let mut decoded = String::new();
        let mut characters = inner.chars();
        while let Some(character) = characters.next() {
            match character {
                '\\' => decoded.push(characters.next().ok_or_else(invalid)?),
                '"' | '\r' | '\n' => return Err(invalid()),
                character => decoded.push(character),
            }
        }
        Ok(decoded)
    } else if link_token(value) {
        Ok(value.to_string())
    } else {
        Err(invalid())
    }
}

/// Read every Link field; an unverifiable continuation must never mean completion.
fn next_page(headers: &reqwest::header::HeaderMap) -> AppResult<Option<String>> {
    let invalid = || AppError::GitHubApi("Invalid Link pagination metadata".into());
    let mut next: Option<String> = None;
    for field in headers.get_all(reqwest::header::LINK).iter() {
        for entry in link_parts(field.to_str().map_err(|_| invalid())?, ',')? {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (target, parameters) = entry
                .strip_prefix('<')
                .and_then(|s| s.split_once('>'))
                .ok_or_else(invalid)?;
            if target.is_empty() || target.contains(['<', '"']) {
                return Err(invalid());
            }
            let parameters = parameters.trim();
            if !parameters.is_empty() && !parameters.starts_with(';') {
                return Err(invalid());
            }
            let mut relation = None;
            let mut anchored = false;
            for parameter in link_parts(parameters.strip_prefix(';').unwrap_or(""), ';')? {
                let parameter = parameter.trim();
                if parameter.is_empty() {
                    if parameters.is_empty() {
                        continue;
                    }
                    return Err(invalid());
                }
                let (name, value) = parameter
                    .split_once('=')
                    .map_or((parameter, None), |(name, value)| {
                        (name.trim(), Some(value.trim()))
                    });
                if !link_token(name) {
                    return Err(invalid());
                }
                let value = value.map(link_parameter_value).transpose()?;
                if name.eq_ignore_ascii_case("rel") {
                    if relation.is_some() {
                        return Err(invalid());
                    }
                    let value = value.ok_or_else(invalid)?;
                    if value.trim().is_empty() || value.split_ascii_whitespace().any(|relation| {
                        let registered = relation.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                            && relation.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'));
                        !registered && reqwest::Url::parse(relation).is_err()
                    }) {
                        return Err(invalid());
                    }
                    relation = Some(value);
                }
                if name.eq_ignore_ascii_case("anchor") {
                    anchored = true;
                }
            }
            // RFC 8288 requires rel on each link-value. Missing metadata cannot
            // establish that a GitHub inventory is complete.
            let relation = relation.ok_or_else(invalid)?;
            if relation.split_ascii_whitespace().any(|rel| rel.eq_ignore_ascii_case("next")) {
                if anchored {
                    return Err(AppError::GitHubApi(
                        "Cannot verify an anchored Link pagination context".into(),
                    ));
                }
                if next.as_deref().is_some_and(|existing| existing != target) {
                    return Err(AppError::GitHubApi(
                        "Conflicting Link pagination continuations".into(),
                    ));
                }
                next = Some(target.to_string());
            }
        }
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mockito;
    use tokio;

    #[test]
    fn link_pagination_reads_all_fields_and_valid_relation_syntax() {
        use reqwest::header::{HeaderMap, HeaderValue, LINK};
        let mut headers = HeaderMap::new();
        assert_eq!(next_page(&headers).expect("no Link"), None);
        headers.append(LINK, HeaderValue::from_static(r#"</extension>; rel="https://example.test/relation,a""#));
        assert_eq!(next_page(&headers).expect("extension URI relation"), None);
        headers.append(LINK, HeaderValue::from_static(r#"</previous>; rel="prev"; title="a,b;c", </last>; rel=last"#));
        headers.append(LINK, HeaderValue::from_static(r#"</next?items=a,b>; ReL="prev NEXT"; title="escaped \"comma,semicolon;""#));
        assert_eq!(next_page(&headers).expect("all fields and quoted delimiters"), Some("/next?items=a,b".into()));
        headers.append(LINK, HeaderValue::from_static("</next?items=a,b>; rel=NEXT"));
        assert_eq!(next_page(&headers).expect("identical next links agree"), Some("/next?items=a,b".into()));
        headers.append(LINK, HeaderValue::from_static("</other>; rel=next"));
        assert!(next_page(&headers).expect_err("conflicting continuations").to_string().contains("Conflicting"));
    }

    #[test]
    fn malformed_link_pagination_is_an_error_instead_of_completion() {
        use reqwest::header::{HeaderMap, HeaderValue, LINK};
        for value in [
            "</next>; rel=\"next", "</next>; rel=", "</next>; rel=\"\"",
            "</next>; rel=\"next,next\"", "</next>; rel=\"next;prev\"",
            "</next>; rel=\"   \"", "</next>; rel=\"next_next\"",
            "</next>", "</next>; title=\"next page\"", "</next>; anchor=\"/next\"",
            "next; rel=next", "</next> rel=next", "</next>; rel=next; rel=prev",
            "</next>; rel=next;", "</next>; rel=next; anchor=\"/other\"",
            "<broken", "></next>; rel=next", "</next>; rel=next; title=bad value",
        ] {
            let mut headers = HeaderMap::new();
            headers.append(LINK, HeaderValue::from_static("</previous>; rel=prev"));
            headers.append(LINK, HeaderValue::from_str(value).expect("header"));
            assert!(next_page(&headers).is_err(), "must refuse malformed/unsupported metadata: {value}");
        }
        let mut headers = HeaderMap::new();
        headers.append(LINK, HeaderValue::from_bytes(b"</next>; rel=\"\xff\"").expect("opaque header"));
        assert!(next_page(&headers).is_err());
    }

    #[tokio::test]
    async fn test_github_client_new() {
        let client = GitHubClient::new("dummy_token", "dummy_org");
        assert_eq!(client.org, "dummy_org");
    }

    #[test]
    fn test_get_webhooks_parses_response() {
        let mut server = mockito::Server::new();

        let _m = server
            .mock("GET", "/repos/dummy_org/dummy_repo/hooks")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"
[
  {
    "id": 123,
    "url": "http://api.github.com/hook/123",
    "config": {
      "url": "http://example.com",
      "content_type": "json"
    },
    "events": ["push", "pull_request"]
  }
]
"#,
            )
            .create();

        let rt = tokio::runtime::Runtime::new().expect("create runtime");
        rt.block_on(async {
            let mut client = GitHubClient::new("dummy_token", "dummy_org");
            client.org = "dummy_org".to_string();

            let url = format!("{}/repos/dummy_org/dummy_repo/hooks", server.url());
            let response = client.get(&url).await.expect("HTTP GET failed");
            let text = response.text().await.expect("read response text");
            let hooks: Vec<WebhookResponse> = serde_json::from_str(&text).expect("parse JSON");

            assert_eq!(hooks.len(), 1);
            let hook = &hooks[0];
            assert_eq!(hook.id, 123);
            assert_eq!(hook.url, "http://api.github.com/hook/123");
            assert_eq!(hook.config.url, "http://example.com");
            assert_eq!(hook.config.content_type, "json");
            assert_eq!(hook.events, vec!["push", "pull_request"]);
        });
    }

    /// Mocks the GET side of org `o`: each `(name, archived)` repo with one shared webhook, no teams, no members.
    /// Like GitHub, the repo list comes in pages linked by `Link: rel="next"`, here one repo per page.
    async fn mock_org(server: &mut mockito::ServerGuard, repos: &[(&str, bool)]) -> Vec<mockito::Mock> {
        let hooks = json!([{"id": 1, "url": "u", "config": {"url": "https://hooks.example/h", "content_type": "json"}, "events": ["push"]}]);
        mock_org_with_hooks(server, repos, |_| hooks.clone()).await
    }

    /// `mock_org` where `hooks` gives each repo's webhooks.
    async fn mock_org_with_hooks(server: &mut mockito::ServerGuard, repos: &[(&str, bool)], hooks: impl Fn(&str) -> serde_json::Value) -> Vec<mockito::Mock> {
        let repos: Vec<_> = repos.iter().map(|(name, archived)| (*name, json!({"archived": archived}))).collect();
        mock_org_full(server, &repos, hooks, |_| Some(vec![])).await
    }

    /// The general `mock_org`: each repo's fields as GitHub reports them on top of the defaults below (its
    /// `access_level`, if given, is served by the Actions access endpoint), its webhooks, and its own rulesets
    /// (`None`: not mocked, so reading them fails).
    async fn mock_org_full(
        server: &mut mockito::ServerGuard,
        repos: &[(&str, serde_json::Value)],
        hooks: impl Fn(&str) -> serde_json::Value,
        rulesets: impl Fn(&str) -> Option<Vec<serde_json::Value>>,
    ) -> Vec<mockito::Mock> {
        mock_org_with_teams(server, &[], repos, hooks, rulesets).await
    }

    /// `mock_org_full` with teams `(slug, id)`, each with no members and no repos.
    async fn mock_org_with_teams(
        server: &mut mockito::ServerGuard,
        teams: &[(&str, u64)],
        repos: &[(&str, serde_json::Value)],
        hooks: impl Fn(&str) -> serde_json::Value,
        rulesets: impl Fn(&str) -> Option<Vec<serde_json::Value>>,
    ) -> Vec<mockito::Mock> {
        let team_list: Vec<_> = teams.iter().map(|(slug, id)| json!({"slug": slug, "name": slug, "id": id, "parent": null})).collect();
        let mut mocks = vec![
            server.mock("GET", "/orgs/o/teams?per_page=100").with_body(json!(team_list).to_string()).create_async().await,
            // GitHub's defaults for a new org, plus a field a config doesn't hold. Second: a test removes it by index.
            server
                .mock("GET", "/orgs/o/actions/permissions/workflow")
                .with_body(r#"{"default_workflow_permissions": "write", "can_approve_pull_request_reviews": true, "other": 1}"#)
                .create_async()
                .await,
            server.mock("GET", "/orgs/o/members?per_page=100").with_body("[]").create_async().await,
        ];
        for (slug, _) in teams {
            let url = format!("/orgs/o/teams/{slug}");
            mocks.push(server.mock("GET", url.as_str()).with_body(json!({"name": slug}).to_string()).create_async().await);
            for what in ["members", "repos"] {
                let url = format!("/orgs/o/teams/{slug}/{what}?per_page=100");
                mocks.push(server.mock("GET", url.as_str()).with_body("[]").create_async().await);
            }
        }
        let page = |n: usize| if n == 1 { "/orgs/o/repos?per_page=100".to_string() } else { format!("/orgs/o/repos?per_page=100&page={n}") };
        let mut inventory = Vec::new();
        for (i, (name, fields)) in repos.iter().enumerate() {
            let mut repo = json!({"id": i + 1, "name": name, "full_name": format!("o/{name}"), "private": false, "visibility": "public", "archived": false,
                "allow_merge_commit": false, "allow_squash_merge": true, "allow_rebase_merge": true});
            for (key, value) in fields.as_object().expect("repo fields") {
                repo[key] = value.clone();
            }
            if let Some(level) = repo.as_object_mut().expect("repo").remove(ACCESS_LEVEL) {
                let url = format!("/repos/o/{name}/actions/permissions/access");
                mocks.push(server.mock("GET", url.as_str()).with_body(json!({ ACCESS_LEVEL: level }).to_string()).create_async().await);
            }
            inventory.push(repo.clone());
            let mut list = server.mock("GET", page(i + 1).as_str()).with_body(json!([{"name": name, "private": repo["private"]}]).to_string());
            if i + 1 < repos.len() {
                list = list.with_header("link", &format!(r#"<{0}{1}>; rel="next", <{0}{2}>; rel="last""#, server.url(), page(i + 2), page(repos.len())));
            }
            mocks.push(list.create_async().await);
            mocks.push(server.mock("GET", format!("/repos/o/{name}").as_str()).with_body(repo.to_string()).create_async().await);
            mocks.push(server.mock("GET", format!("/repos/o/{name}/hooks?per_page=100").as_str()).with_body(hooks(name).to_string()).create_async().await);
            if let Some(rulesets) = rulesets(name) {
                mocks.extend(mock_rulesets(server, name, rulesets).await);
            }
        }
        mocks.push(server.mock("GET", "/orgs/o/repos?type=all&per_page=100").with_body(json!(inventory).to_string()).create_async().await);
        mocks
    }

    /// A repo's rulesets: the list `read_require_ci` reads, and each one by id.
    async fn mock_rulesets(server: &mut mockito::ServerGuard, repo: &str, rulesets: Vec<serde_json::Value>) -> Vec<mockito::Mock> {
        let list: Vec<_> = rulesets.iter().map(|r| json!({"id": r["id"], "name": r["name"]})).collect();
        let url = format!("/repos/o/{repo}/rulesets?includes_parents=false&per_page=100");
        let mut mocks = vec![server.mock("GET", url.as_str()).with_body(json!(list).to_string()).create_async().await];
        for ruleset in rulesets {
            let url = format!("/repos/o/{repo}/rulesets/{}", ruleset["id"]);
            mocks.push(server.mock("GET", url.as_str()).with_body(ruleset.to_string()).create_async().await);
        }
        mocks
    }

    /// `checks` pinned to no app.
    fn unpinned(checks: &[&str]) -> Vec<RequiredCheck> {
        checks.iter().map(|c| RequiredCheck { context: c.to_string(), app_id: None }).collect()
    }

    /// A `Require CI` ruleset with id `id` requiring `checks`, as `sync` writes it.
    fn require_ci(id: u64, checks: &[&str]) -> serde_json::Value {
        let mut ruleset = require_ci_body(&unpinned(checks), &[], None);
        ruleset["id"] = json!(id);
        ruleset
    }

    /// Mocks `method path`, recording each request as `"METHOD path body"` in the returned list.
    async fn record(server: &mut mockito::ServerGuard, writes: &std::sync::Arc<std::sync::Mutex<Vec<String>>>, method: &str, path: &str) -> mockito::Mock {
        let writes = writes.clone();
        let label = format!("{method} {path}");
        server
            .mock(method, path)
            .with_body_from_request(move |req| {
                let body = req.utf8_lossy_body().expect("request body").to_string();
                writes.lock().expect("lock").push(format!("{label} {body}"));
                b"{}".to_vec()
            })
            .create_async()
            .await
    }

    fn client(server: &mockito::ServerGuard) -> GitHubClient {
        let mut client = GitHubClient::new("t", "o");
        client.api_url = server.url();
        client
    }

    fn write_file(text: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().expect("create temp file");
        file.write_all(text.as_bytes()).expect("write temp file");
        file
    }

    /// The `- name: <repo>` block of a generated config.
    fn repo_block<'a>(yaml: &'a str, name: &str) -> &'a str {
        let start = yaml.find(&format!("- name: {name}\n")).expect("repo in output");
        let rest = &yaml[start + 1..];
        &yaml[start..start + 1 + rest.find("\n- ").unwrap_or(rest.len())]
    }

    #[tokio::test]
    async fn release_import_refuses_case_rename_or_replacement_and_keeps_original() {
        for (name,id) in [("APP",42),("app",43)] {
            let mut server = mockito::Server::new_async().await;
            let repos = [(name, json!({"private":true,"visibility":"private","id":id,"owner":{"id":12}}))];
            let _mocks = mock_org_full(&mut server, &repos, |_| json!([]), |_| Some(vec![])).await;
            let original = super::release::tests::CONFIG;
            let file = write_file(original);
            let path = file.path().to_str().unwrap();
            let err = client(&server).generate_config_and_write(path, false).await.unwrap_err();
            assert!(err.to_string().contains("release repository") || err.to_string().contains("Release repository") || err.to_string().contains("repository identity"),"{err}");
            assert_eq!(std::fs::read_to_string(path).unwrap(),original);
        }
    }

    #[test]
    fn verified_roles_refuse_custom_and_contradictory_evidence() {
        assert!(import::verify_team_role(None,Some("pull")).is_err());
        assert!(import::verify_team_role(Some("auditor"),Some("pull")).is_err());
        assert!(import::verify_team_role(Some("write"),Some("pull")).is_err());
        assert!(import::verify_team_role(Some("read"),Some("pull")).is_ok());
        assert!(import::verify_team_role(Some("write"),Some("push")).is_ok());
    }

    #[tokio::test]
    async fn verified_import_refuses_nested_teams_and_roundtrips_scalar_names() {
        for nested in [true, false] {
            let mut server = mockito::Server::new_async().await;
            let mut mocks = mock_org_with_teams(&mut server, &[("true",7)], &[("null", json!({}))],
                |_|json!([]), |_|Some(vec![])).await;
            if nested {
                mocks.remove(0).remove_async().await;
                mocks.push(server.mock("GET","/orgs/o/teams?per_page=100")
                    .with_body(r#"[{"slug":"true","id":7,"parent":null},{"slug":"child","id":8,"parent":{"id":7}}]"#)
                    .create_async().await);
            } else {
                mocks.remove(5).remove_async().await;
                mocks.remove(2).remove_async().await;
                mocks.push(server.mock("GET","/orgs/o/teams/true/repos?per_page=100")
                    .with_body(r#"[{"name":"null","role_name":"read","permissions":{"pull":true,"push":false,"admin":false}}]"#)
                    .create_async().await);
                mocks.push(server.mock("GET","/orgs/o/members?per_page=100")
                    .with_body(r#"[{"login":"null"}]"#).create_async().await);
                mocks.push(server.mock("GET","/orgs/o/memberships/null")
                    .with_body(r#"{"role":"member"}"#).create_async().await);
            }
            let client = client(&server);
            for mode in [ImportMode::Verified, ImportMode::PreserveMergeSettings] {
                let yaml = "org: o\nrepos: []\n";
                let file = write_file(yaml);
                let path = file.path().to_str().unwrap();
                let input = Config::from_file_with_defaults(path,None).unwrap();
                let diff = client.diff_with_mode(&input,mode).await;
                let export = client.export_config(path,false,mode).await;
                if nested {
                    for result in [diff.unwrap_err(), export.unwrap_err()] {
                        assert!(result.to_string().contains("team hierarchy"));
                    }
                    assert_eq!(std::fs::read_to_string(path).unwrap(),yaml);
                } else {
                    assert!(diff.unwrap());
                    export.unwrap();
                    let saved = Config::from_file_with_defaults(path,None).unwrap();
                    assert_eq!(saved.users[0].login, "null");
                    assert_eq!(saved.assignments[0].team, "true");
                    assert_eq!(saved.assignments[0].repo, "null");
                    assert!(!client.diff_with_mode(&saved,mode).await.unwrap());
                }
            }
        }
    }

    #[tokio::test]
    async fn verified_import_rejects_lost_checks_pins_and_wider_bypass() {
        for case in ["missing","unpinned","repinned","always","new-team","evaluate","disabled","nonstandard","roster","external","adopt-evaluate","write","new-write","approved-write","wrong-ref","excluded","unknown-exclusion","no-default","adopt-wrong","literal","match"] {
            let mut server = mockito::Server::new_async().await;
            let mode = if case == "always" { "always" } else { "pull_request" };
            let team = if case == "new-team" { 8 } else { 7 };
            let mut held = require_a_with(5,Some(json!([{"actor_type":"Team","actor_id":team,"bypass_mode":mode}])));
            if case != "unpinned" {
                held["rules"][0]["parameters"]["required_status_checks"][0]["integration_id"] =
                    json!(if case == "repinned" { 10 } else { 9 });
            }
            if matches!(case,"evaluate" | "disabled") {
                held["enforcement"] = json!(case);
            }
            if case == "adopt-evaluate" { held["enforcement"] = json!("evaluate"); }
            if case == "nonstandard" {
                held["rules"][0]["parameters"]["do_not_enforce_on_create"] = json!(true);
            }
            match case {
                "wrong-ref" | "adopt-wrong" => held["conditions"]["ref_name"]["include"] = json!(["refs/heads/staging"]),
                "excluded" => held["conditions"]["ref_name"]["exclude"] = json!(["refs/heads/main"]),
                "unknown-exclusion" => held["conditions"]["ref_name"]["exclude"] = json!(["refs/heads/m*"]),
                "literal" => held["conditions"]["ref_name"] = json!({"include":["refs/heads/main"],"exclude":["refs/heads/staging"]}),
                _ => {}
            }
            let rules = if case == "missing" { vec![] } else { vec![held] };
            let detail = if case == "no-default" { json!({}) } else { json!({"default_branch":"main"}) };
            let mut mocks = mock_org_with_teams(&mut server,&[("core",7),("other",8)], &[("app",detail)],
                |_|json!([]), |_|Some(rules.clone())).await;
            if matches!(case, "write" | "new-write" | "approved-write") {
                mocks.remove(5).remove_async().await;
                mocks.push(server.mock("GET","/orgs/o/teams/core/repos?per_page=100")
                    .with_body(json!([{"name":"app","role_name":"write","permissions":{"pull":true,"push":true,"admin":false}}]).to_string())
                    .create_async().await);
            }
            if case == "roster" {
                mocks.remove(4).remove_async().await;
                mocks.push(server.mock("GET","/orgs/o/teams/core/members?per_page=100")
                    .with_body(r#"[{"login":"added"}]"#).create_async().await);
            }
            let yaml = "org: o\nteams: [{name: core, members: []}]\nrepos:\n- name: app\n  required_checks: [{context: A, app_id: 9}]\n  required_checks_bypass: [{team: core, mode: pull_request}]\n";
            let yaml = match case {
                "write" => format!("{yaml}assignments: [{{repo: app, team: core, permission: pull}}]\n"),
                "approved-write" => format!("{yaml}assignments: [{{repo: app, team: core, permission: push}}]\n"),
                "external" => yaml.replace("teams: [{name: core, members: []}]\n",""),
                "adopt-evaluate" | "adopt-wrong" => "org: o\nteams: [{name: core, members: []}]\nrepos: [{name: app}]\n".to_owned(),
                _ => yaml.to_owned(),
            };
            let file = write_file(&yaml);
            let path = file.path().to_str().unwrap();
            let source = Config::from_file_with_defaults(path,None).unwrap();
            let client = client(&server);
            for mode in [ImportMode::Verified, ImportMode::PreserveMergeSettings] {
                let diff = client.diff_with_mode(&source,mode).await;
                let export = client.export_config(path,false,mode).await;
                if matches!(case, "match" | "literal" | "approved-write") {
                    diff.unwrap();
                    export.unwrap();
                    let output = Config::from_file_with_defaults(path,None).unwrap();
                    assert!(output.actions.is_none());
                    assert_eq!(output.repos[0].required_checks,source.repos[0].required_checks);
                } else {
                    assert!(diff.is_err() && export.is_err(), "{case}");
                    assert_eq!(std::fs::read_to_string(path).unwrap(),yaml);
                }
            }
        }
    }

    #[test]
    fn malformed_checks_cannot_be_dropped_or_silently_unpinned() {
        let mut held = require_ci(7, &["Unit"]);
        for invalid in [json!({}), json!(null), json!([{}]), json!([{"context":false}]),
            json!([{"context":" "}]), json!([{"context":"Unit","integration_id":"42"}]),
            json!([{"context":"Unit","integration_id":0}]), json!([{"context":"Unit","integration_id":-9}])] {
            held["rules"][0]["parameters"]["required_status_checks"] = invalid;
            assert!(parse_require_ci("repo", &held).is_err());
        }
        held["rules"][0]["parameters"]["required_status_checks"] =
            json!([{"context":"A"},{"context":"B","integration_id":null},{"context":"C","integration_id":42}]);
        let parsed = parse_require_ci("repo", &held).unwrap();
        assert_eq!(parsed.checks.iter().map(|c| c.app_id).collect::<Vec<_>>(), vec![None,None,Some(42)]);
    }

    #[tokio::test]
    async fn restricted_token_preserves_only_reviewed_merge_switches() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org_full(&mut server, &[("app",json!({}))], |_| json!([]), |_| Some(vec![])).await;
        let file = write_file("org: o\nrepos:\n- name: app\n  settings: {allow_auto_merge: false, allow_merge_commit: true}\n");
        let path = file.path().to_str().unwrap();
        let mode = ImportMode::PreserveMergeSettings;
        let client = client(&server);
        client.export_config(path, false, mode).await.unwrap();
        let config = Config::from_file_with_defaults(path,None).unwrap();
        assert!(config.actions.is_none());
        assert_eq!(config.repos[0].settings.len(),2);
        assert_eq!(config.repos[0].settings["allow_auto_merge"].as_bool(),Some(false));
        assert_eq!(config.repos[0].settings["allow_merge_commit"].as_bool(),Some(true));
        assert!(!client.diff_with_mode(&config,mode).await.unwrap());
    }

    #[tokio::test]
    async fn verified_import_requires_observed_boolean_and_preserves_managed_defaults() {
        for fields in [json!({}),json!({"allow_auto_merge":"false"}),json!({"allow_auto_merge":false})] {
            let observed = fields["allow_auto_merge"].is_boolean();
            let mut server = mockito::Server::new_async().await;
            let _mocks = mock_org_full(&mut server, &[("app", fields)], |_| json!([]), |_| Some(vec![])).await;
            let yaml = "org: o\nrepos:\n- name: app\n  settings: {allow_auto_merge: true}\n";
            let file = write_file(yaml);
            let path = file.path().to_str().unwrap();
            let source = Config::from_file_with_defaults(path,None).unwrap();
            let client = client(&server);
            let diff = client.diff_for_import(&source).await;
            let export = client.export_config(path,false,ImportMode::Verified).await;
            let saved = std::fs::read_to_string(path).unwrap();
            if observed {
                assert!(diff.unwrap());
                export.unwrap();
                assert!(saved.contains("allow_auto_merge: false"));
                std::fs::write(path, yaml.replace("allow_auto_merge: true","allow_auto_merge: false, archived: false")).unwrap();
                client.export_config(path,false,ImportMode::Verified).await.unwrap();
                let managed = Config::from_file_with_defaults(path,None).unwrap();
                for key in [ALLOW_AUTO_MERGE, ARCHIVED] {
                    assert_eq!(managed.repos[0].settings[key].as_bool(),Some(false));
                }
            } else {
                assert!(diff.unwrap_err().to_string().contains("allow_auto_merge"));
                assert!(export.unwrap_err().to_string().contains("allow_auto_merge"));
                assert_eq!(saved,yaml);
            }
        }
    }

    #[tokio::test]
    async fn verified_import_refuses_scoped_inventory_failed_detail_and_actions_drift() {
        for (scenario, reason) in [
            ("missing", "missing or renamed"),
            ("team", "Missing team"),
            ("user", "Missing user"),
            ("defaults", "Default branch protections"),
            ("assignment", "Missing assignment target"),
            ("role", "Custom team repository role"),
            ("unsupported", "without a verified export representation"),
            ("detail", "Cannot read repository settings"),
            ("sharing", "Actions drift in settings.access_level"),
            ("enabled", "Actions drift in settings.enabled"),
        ] {
            let mut server = mockito::Server::new_async().await;
            let (name, extra) = match scenario {
                "missing" => ("other", json!({})),
                "unsupported" => ("app", json!({"allow_forking":false})),
                "sharing" => ("app", json!({"private":true,"visibility":"private","access_level":"organization"})),
                _ => ("app",json!({})),
            };
            let teams: &[(&str, u64)] = if matches!(scenario, "assignment" | "role") { &[("core",1)] } else { &[] };
            let mut mocks = mock_org_with_teams(&mut server, teams, &[(name,extra)], |_| json!([]), |_| Some(vec![])).await;
            let setting = match scenario {
                "sharing" => "access_level: none",
                "unsupported" => "allow_forking: false",
                "enabled" => {
                    mocks.push(server.mock("GET","/repos/o/app/actions/permissions")
                        .with_body(r#"{"enabled":true}"#).create_async().await);
                    "enabled: false"
                }
                "detail" => {
                    mocks.remove(4).remove_async().await;
                    mocks.push(server.mock("GET","/repos/o/app").with_status(403).create_async().await);
                    "allow_merge_commit: false"
                }
                _ => "allow_merge_commit: false",
            };
            let mut yaml = format!("org: o\nrepos:\n- name: app\n  settings: {{{setting}}}\n");
            match scenario {
                "role" => yaml.push_str("assignments: [{repo: app, team: core, permission: auditor}]\n"),
                "team" => yaml.push_str("teams: [{name: hidden, members: []}]\n"),
                "user" => yaml.push_str("users: [{login: invited, role: member}]\n"),
                "defaults" => yaml.push_str("default_branch_protections: [{pattern: main, enforce_admins: true, allow_deletions: false, allow_force_pushes: false}]\n"),
                _ => {}
            }
            if scenario == "assignment" {
                yaml.push_str("assignments: [{repo: hidden, team: core, permission: push}]\n");
            }
            let file = write_file(&yaml);
            let path = file.path().to_str().unwrap();
            let source = Config::from_file_with_defaults(path,None).unwrap();
            let client = client(&server);
            let diff = client.diff_for_import(&source).await.unwrap_err();
            let export = client.export_config(path,false,ImportMode::Verified).await.unwrap_err();
            for error in [diff,export] {
                assert!(error.to_string().contains(reason),"{scenario}: {error}");
            }
            if scenario == "detail" {
                assert!(client.generate_config_and_write(path,false).await.is_err());
            }
            assert_eq!(std::fs::read_to_string(path).unwrap(),yaml);
        }
    }

    #[tokio::test]
    async fn sync_from_org_keeps_locked_ids_out_of_config() {
        let mut server = mockito::Server::new_async().await;
        let repos = [("app", json!({"private":true,"visibility":"private","id":42,"owner":{"id":12}}))];
        let _mocks = mock_org_full(&mut server, &repos, |_| json!([]), |_| Some(vec![])).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let lock = dir.path().join("config.lock.yaml");
        let original = "org: o\nowner_id: 12\nrepositories: {app: 42}\n";
        std::fs::write(&lock,original).unwrap();
        std::fs::write(&path, super::release::tests::CONFIG.replace("    repository_id: 42\n    owner_id: 12\n","")).unwrap();
        let path = path.to_str().unwrap();
        client(&server).generate_config_and_write(path, false).await.unwrap();
        let yaml = std::fs::read_to_string(path).unwrap();
        assert!(!yaml.contains("repository_id:") && !yaml.contains("owner_id:"));
        assert_eq!(std::fs::read_to_string(lock).unwrap(),original);
        let imported = Config::from_file_with_defaults(path,None).unwrap();
        assert_eq!(imported.repos[0].release_protection.as_ref().unwrap().repository_id,42);
    }

    #[tokio::test]
    async fn sync_from_org_preserves_declared_release_protection() {
        let mut server = mockito::Server::new_async().await;
        let repos = [("app", json!({"private":true,"visibility":"private","id":42,"owner":{"id":12}}))];
        let _mocks = mock_org_full(&mut server, &repos, |_| json!([]), |_| Some(vec![])).await;
        let file = write_file(super::release::tests::CONFIG);
        let path = file.path().to_str().unwrap();
        client(&server).generate_config_and_write(path, false).await.unwrap();
        let imported = Config::from_file_with_defaults(path, None).unwrap();
        let policy = imported.repos[0].release_protection.as_ref().unwrap();
        assert_eq!(policy.repository_id,42);
        assert_eq!(policy.environments,["test","signing"]);
    }

    #[tokio::test]
    async fn sync_from_org_records_archived_repos_only() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org(&mut server, &[("live", false), ("old", true)]).await;
        let out = write_file("org: o\n");
        let path = out.path().to_str().expect("utf-8 path");
        client(&server).generate_config_and_write(path, false).await.expect("sync-from-org");
        let yaml = std::fs::read_to_string(path).expect("read output");
        assert!(repo_block(&yaml, "old").contains("    archived: true\n"), "{yaml}");
        assert!(!repo_block(&yaml, "live").contains("archived"), "{yaml}");
    }

    #[tokio::test]
    async fn sync_from_org_reads_every_page_of_repos() {
        let mut server = mockito::Server::new_async().await;
        let names = ["a", "b", "c"];
        let _mocks = mock_org(&mut server, &names.map(|n| (n, false))).await;
        let out = write_file("org: o\n");
        let path = out.path().to_str().expect("utf-8 path");
        client(&server).generate_config_and_write(path, false).await.expect("sync-from-org");
        let yaml = std::fs::read_to_string(path).expect("read output");
        for name in names {
            assert!(yaml.contains(&format!("- name: {name}\n")), "repo {name} on a later page is missing:\n{yaml}");
        }
    }

    #[tokio::test]
    async fn sync_finds_its_webhook_on_a_later_page_instead_of_adding_a_duplicate() {
        let mut server = mockito::Server::new_async().await;
        let hook = |id: i64, url: &str| json!([{"id": id, "url": "u", "config": {"url": url, "content_type": "json"}, "events": ["push"]}]).to_string();
        let page2 = "/repos/o/r/hooks?per_page=100&page=2";
        let _mocks = [
            server.mock("GET", "/repos/o/r").with_body(r#"{"name":"r","archived":false}"#).create_async().await,
            server
                .mock("GET", mockito::Matcher::Regex(r"^/repos/o/r/hooks(\?per_page=100)?$".into()))
                // A relative target (RFC 8288) resolves against the request URL; mock_org covers absolute ones.
                .with_header("link", &format!(r#"<{page2}>; rel="next""#))
                .with_body(hook(1, "https://other.example/x"))
                .create_async()
                .await,
            server.mock("GET", page2).with_body(hook(31, "https://hooks.example/h")).create_async().await,
        ];
        let create = server.mock("POST", "/repos/o/r/hooks").expect(0).create_async().await;
        let config = write_file("org: o\nrepos:\n- name: r\n  webhook: {url: https://hooks.example/h, content_type: json, events: [push]}\n");
        client(&server).sync(config.path().to_str().expect("utf-8 path"), false).await.expect("sync");
        create.assert_async().await;
    }

    #[tokio::test]
    async fn settings_that_write_outside_the_repo_are_refused_before_any_request() {
        let mut server = mockito::Server::new_async().await;
        let mut any = Vec::new();
        for method in ["GET", "POST", "PATCH", "PUT", "DELETE"] {
            any.push(server.mock(method, mockito::Matcher::Any).expect(0).create_async().await);
        }
        for (key, writes) in [
            ("armored_public_key", "POST /user/gpg_keys"),
            ("default_repository_permission", "PATCH /orgs/{org}"),
            ("actions", "PATCH /repos/{owner}/{repo}/check-runs/{check_run_id}"),
        ] {
            let config = write_file(&format!(
                "org: o\ndefault_webhook: {{url: https://h.example/x, content_type: json, events: [push]}}\nrepos:\n- name: r\n  settings:\n    {key}: x\n"
            ));
            let path = config.path().to_str().expect("utf-8 path");
            for dry_run in [true, false] {
                let err = client(&server).sync(path, dry_run).await.expect_err(&format!("accepted `{key}` under a repo's settings"));
                let err = err.to_string();
                for part in [path, "repos[0].settings", key, writes] {
                    assert!(err.contains(part), "error for {key} doesn't name {part}: {err}");
                }
            }
        }
        for mock in any {
            mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn a_next_page_on_another_host_is_refused() {
        let mut server = mockito::Server::new_async().await;
        let _page = server
            .mock("GET", "/repos/o/r/hooks?per_page=100")
            .with_header("link", r#"<https://elsewhere.example/repos/o/r/hooks?page=2>; rel="next""#)
            .with_body("[]")
            .create_async()
            .await;
        let err = client(&server).get_webhooks("r").await.expect_err("followed a Link to another host");
        assert!(err.to_string().contains("Refusing next page https://elsewhere.example/"), "{err}");
    }

    #[tokio::test]
    async fn team_permission_is_read_from_the_repository_media_type_never_guessed() {
        let mut server = mockito::Server::new_async().await;
        let check = |repo: &str| format!("/orgs/o/teams/devs/repos/o/{repo}");
        let repository = "application/vnd.github.v3.repository+json";
        let perms = |p: &str| format!(r#"{{"name":"x","role_name":"x","permissions":{p}}}"#);
        let mut mocks = Vec::new();
        for (repo, body) in [
            ("read", Some(perms(r#"{"admin":false,"maintain":false,"push":false,"triage":false,"pull":true}"#))),
            ("maintained", Some(perms(r#"{"admin":false,"maintain":true,"push":true,"triage":true,"pull":true}"#))),
            ("triaged", Some(perms(r#"{"admin":false,"maintain":false,"push":false,"triage":true,"pull":true}"#))),
            ("empty", None),
        ] {
            // Like GitHub: without the repository media type the check is a bare 204.
            mocks.push(server.mock("GET", check(repo).as_str()).match_header("accept", "application/vnd.github+json").with_status(204).create_async().await);
            let with_type = server.mock("GET", check(repo).as_str()).match_header("accept", repository);
            mocks.push(match body {
                Some(body) => with_type.with_body(body),
                None => with_type.with_status(204),
            }.create_async().await);
        }
        let client = client(&server);
        for (repo, want) in [("read", "pull"), ("maintained", "maintain"), ("triaged", "triage")] {
            let got = client.get_team_repo_permission("devs", repo).await.expect("permission");
            assert_eq!(got.as_deref(), Some(want), "team permission on {repo}");
        }
        let err = client.get_team_repo_permission("devs", "empty").await.expect_err("guessed a permission from an empty body");
        assert!(err.to_string().contains("empty"), "{err}");
    }

    #[tokio::test]
    async fn diff_round_trips_archived() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org(&mut server, &[("live", false), ("old", true)]).await;
        let out = write_file("org: o\n");
        let path = out.path().to_str().expect("utf-8 path");
        let client = client(&server);
        client.generate_config_and_write(path, false).await.expect("sync-from-org");
        let generated = std::fs::read_to_string(path).expect("read output");
        assert!(!client.diff(path).await.expect("diff"), "sync-from-org output differs from the org it came from");

        let live = repo_block(&generated, "live");
        let explicit = generated.replace(live, &live.replace("    allow_squash_merge: true\n", "    allow_squash_merge: true\n    archived: false\n"));
        std::fs::write(path, &explicit).expect("write config");
        assert!(!client.diff(path).await.expect("diff"), "`archived: false` on an unarchived repo is a difference:\n{explicit}");

        std::fs::write(path, generated.replace("    archived: true\n", "")).expect("write config");
        assert!(client.diff(path).await.expect("diff"), "an archived repo whose config leaves out `archived` is not shown, though sync-from-org would add it");

        std::fs::write(path, generated.replace("    archived: true\n", "    archived: false\n")).expect("write config");
        assert!(client.diff(path).await.expect("diff"), "an unarchive is not shown as a difference");

        std::fs::write(path, explicit.replace("    archived: false\n", "    archived: true\n")).expect("write config");
        assert!(client.diff(path).await.expect("diff"), "an archive is not shown as a difference");
    }

    const LABELS: &str = "default_labels:\n- name: ok-to-test\n  color: 0e8a16\n  description: Run CI\n- name: needs review\n  color: fbca04\n";

    /// Mocks `repo`'s label list.
    async fn mock_labels(server: &mut mockito::ServerGuard, repo: &str, labels: serde_json::Value) -> mockito::Mock {
        server.mock("GET", format!("/repos/o/{repo}/labels?per_page=100").as_str()).with_body(labels.to_string()).create_async().await
    }

    #[tokio::test]
    async fn sync_creates_and_corrects_default_labels_and_leaves_other_labels_and_archived_repos_alone() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org(&mut server, &[("fresh", false), ("drift", false), ("same", false), ("old", true)]).await;
        let _labels = [
            mock_labels(&mut server, "fresh", json!([{"name": "bug", "color": "d73a4a", "description": null}])).await,
            // Names match ignoring case; the color ignoring case too.
            mock_labels(&mut server, "drift", json!([{"name": "OK-To-Test", "color": "0E8A16", "description": "old"},
                {"name": "needs review", "color": "000000", "description": null}])).await,
            mock_labels(&mut server, "same", json!([{"name": "ok-to-test", "color": "0E8A16", "description": "Run CI"},
                {"name": "needs review", "color": "fbca04", "description": null}])).await,
        ];
        let old = server.mock("GET", "/repos/o/old/labels?per_page=100").expect(0).create_async().await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let _record = [
            record(&mut server, &writes, "POST", "/repos/o/fresh/labels").await,
            record(&mut server, &writes, "PATCH", "/repos/o/drift/labels/OK-To-Test").await,
            record(&mut server, &writes, "PATCH", "/repos/o/drift/labels/needs%20review").await,
        ];
        let config = write_file(&format!("org: o\n{LABELS}repos:\n- name: fresh\n- name: drift\n- name: same\n- name: old\n"));
        let path = config.path().to_str().expect("utf-8 path");

        client(&server).sync(path, true).await.expect("dry run");
        assert!(writes.lock().expect("lock").is_empty(), "a dry run wrote labels");

        client(&server).sync(path, false).await.expect("sync");
        let mut writes = writes.lock().expect("lock").clone();
        writes.sort();
        assert_eq!(
            writes,
            [
                r#"PATCH /repos/o/drift/labels/OK-To-Test {"color":"0e8a16","description":"Run CI"}"#,
                r#"PATCH /repos/o/drift/labels/needs%20review {"color":"fbca04","description":""}"#,
                r#"POST /repos/o/fresh/labels {"color":"0e8a16","description":"Run CI","name":"ok-to-test"}"#,
                r#"POST /repos/o/fresh/labels {"color":"fbca04","description":"","name":"needs review"}"#,
            ]
        );
        old.assert_async().await;
    }

    #[tokio::test]
    async fn diff_shows_label_drift_and_sync_from_org_keeps_default_labels() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org(&mut server, &[("r", false), ("old", true)]).await;
        let out = write_file(&format!("org: o\n{LABELS}"));
        let path = out.path().to_str().expect("utf-8 path");
        let client = client(&server);
        client.generate_config_and_write(path, false).await.expect("sync-from-org");
        let generated = std::fs::read_to_string(path).expect("read output");
        assert!(generated.contains(LABELS), "sync-from-org dropped default_labels:\n{generated}");

        // A multi-line description, which YAML writes as a block, is exported where it loads back.
        let multi = write_file("org: o\ndefault_labels:\n- name: a\n  color: '000000'\n  description: \"Run CI\\nonly when ready\"\n");
        let multi_path = multi.path().to_str().expect("utf-8 path");
        client.generate_config_and_write(multi_path, false).await.expect("sync-from-org with a multi-line description");
        let reloaded = Config::from_file_with_defaults(multi_path, None).expect("exported config loads");
        assert_eq!(reloaded.default_labels[0].description, "Run CI\nonly when ready");
        assert_eq!(reloaded.default_labels[0].color, "000000");

        // The archived repo's labels are read only when the file unarchives it, as sync would.
        let old = mock_labels(&mut server, "old", json!([{"name": "ok-to-test", "color": "0e8a16", "description": "Run CI"},
            {"name": "needs review", "color": "fbca04", "description": null}])).await.expect(1);
        let unarchive = generated.replace("    archived: true\n", "    archived: false\n");
        let unarchive_file = write_file(&unarchive);
        let r_labels = mock_labels(&mut server, "r", json!([{"name": "ok-to-test", "color": "0e8a16", "description": "Run CI"},
            {"name": "needs review", "color": "fbca04", "description": null}])).await;
        client.diff(unarchive_file.path().to_str().expect("utf-8 path")).await.expect("diff");
        old.assert_async().await;
        r_labels.remove_async().await;

        let missing = mock_labels(&mut server, "r", json!([])).await;
        assert!(client.diff(path).await.expect("diff"), "a missing default label is no difference");
        let input = Config::from_file_with_defaults(path, None).unwrap();
        for mode in [ImportMode::Verified, ImportMode::PreserveMergeSettings] {
            assert!(client.diff_with_mode(&input, mode).await.unwrap_err().to_string().contains("Run sync"));
        }
        missing.remove_async().await;
        let _present = mock_labels(&mut server, "r", json!([{"name": "ok-to-test", "color": "0e8a16", "description": "Run CI"},
            {"name": "needs review", "color": "fbca04", "description": null}, {"name": "bug", "color": "d73a4a", "description": null}])).await;
        assert!(!client.diff(path).await.expect("diff"), "labels that match, plus one of the repo's own, are a difference");
        assert!(!client.diff_for_import(&input).await.expect("verified match"));
    }

    #[tokio::test]
    async fn only_repos_that_opt_in_get_the_default_webhook() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org(&mut server, &[("listed", false), ("joined", false)]).await;
        let listed = server.mock("POST", "/repos/o/listed/hooks").expect(0).create_async().await;
        let joined = server.mock("POST", "/repos/o/joined/hooks").with_status(201).with_body("{}").expect(1).create_async().await;
        let default = "org: o\ndefault_webhook: {url: https://hooks.example/new, content_type: json, events: [push]}\nrepos:\n- name: listed\n";

        // Listing a repo connects nothing, and having no default isn't an error.
        let config = write_file(default);
        client(&server).sync(config.path().to_str().expect("utf-8 path"), false).await.expect("sync");
        listed.assert_async().await;
        let config = write_file("org: o\nrepos:\n- name: listed\n");
        client(&server).sync(config.path().to_str().expect("utf-8 path"), false).await.expect("sync without a default");

        let config = write_file(&format!("{default}- name: joined\n  use_default_webhook: true\n"));
        let path = config.path().to_str().expect("utf-8 path");
        client(&server).sync(path, true).await.expect("dry run");
        client(&server).sync(path, false).await.expect("sync");
        listed.assert_async().await;
        joined.assert_async().await;
    }

    #[tokio::test]
    async fn opting_in_to_a_missing_default_or_alongside_a_webhook_is_refused() {
        let server = mockito::Server::new_async().await;
        let hook = "{url: https://hooks.example/h, content_type: json, events: [push]}";
        for yaml in [
            "org: o\nrepos:\n- name: r\n  use_default_webhook: true\n".to_string(),
            format!("org: o\ndefault_webhook: {hook}\nrepos:\n- name: r\n  use_default_webhook: true\n  webhook: {hook}\n"),
        ] {
            let config = write_file(&yaml);
            let err = client(&server).sync(config.path().to_str().expect("utf-8 path"), true).await.expect_err("accepted a contradictory opt-in");
            assert!(err.to_string().contains("repos[0]"), "error doesn't say where: {err}");
        }
    }

    #[tokio::test]
    async fn sync_from_org_round_trips_who_is_on_the_default_webhook() {
        let mut server = mockito::Server::new_async().await;
        let hook = |url: &str| json!({"id": 1, "url": "u", "config": {"url": url, "content_type": "json"}, "events": ["push", "issues"]});
        // `first` makes another hook the first one found in the org.
        let hooks = |repo: &str| match repo {
            "first" => json!([hook("https://hooks.example/other")]),
            "off" => json!([]),
            "both" => json!([hook("https://hooks.example/other"), hook("https://hooks.example/h")]),
            _ => json!([hook("https://hooks.example/h")]),
        };
        let _mocks = mock_org_with_hooks(&mut server, &[("first", false), ("off", false), ("both", false), ("on", false)], hooks).await;
        let config = write_file("org: o\ndefault_webhook:\n  url: https://hooks.example/h\n  content_type: json\n  events: [push, issues]\n");
        let path = config.path().to_str().expect("utf-8 path");

        client(&server).generate_config_and_write(path, false).await.expect("generate");
        let yaml = std::fs::read_to_string(path).expect("read generated config");
        let generated = crate::config::Config::from_file_with_defaults(path, None).expect("generated config parses");
        assert_eq!(generated.default_webhook.expect("default kept").url, "https://hooks.example/h");
        for repo in ["on", "both"] {
            assert!(repo_block(&yaml, repo).contains("use_default_webhook: true"), "{yaml}");
        }
        for repo in ["first", "off"] {
            assert!(!repo_block(&yaml, repo).contains("use_default_webhook"), "regenerating put {repo} on the default webhook:\n{yaml}");
        }
        assert!(repo_block(&yaml, "first").contains("https://hooks.example/other"), "{yaml}");
        assert!(!repo_block(&yaml, "off").contains("webhook"), "{yaml}");
        assert!(!client(&server).diff(path).await.expect("diff"), "the regenerated config differs from GitHub");
    }

    #[tokio::test]
    async fn the_webhook_recorded_for_a_repo_is_the_same_whatever_the_file_holds_and_github_returns() {
        let hook = |url: &str| json!({"id": 1, "url": "u", "config": {"url": url, "content_type": "json"}, "events": ["push"]});
        let (c, d) = (hook("https://hooks.example/c"), hook("https://hooks.example/d"));
        let default = "default_webhook:\n  url: https://hooks.example/d\n  content_type: json\n  events: [push]\n";
        let own = "repos:\n- name: b\n  webhook:\n    url: https://hooks.example/c\n    content_type: json\n    events: [push]\n";
        for file in [None, Some("org: o\n".to_string()), Some(format!("org: o\n{default}")), Some(format!("org: o\n{default}{own}"))] {
            for b_hooks in [json!([c, d]), json!([d, c])] {
                for repos in [[("a", false), ("b", false)], [("b", false), ("a", false)]] {
                    let mut server = mockito::Server::new_async().await;
                    let _mocks = mock_org_with_hooks(&mut server, &repos, |repo| if repo == "a" { json!([d]) } else { b_hooks.clone() }).await;
                    let dir = tempfile::tempdir().expect("create temp dir");
                    let path = dir.path().join("config.yaml");
                    if let Some(file) = &file {
                        std::fs::write(&path, file).expect("write config");
                    }
                    let path = path.to_str().expect("utf-8 path");

                    client(&server).generate_config_and_write(path, false).await.expect("export");
                    let first = std::fs::read_to_string(path).expect("read export");
                    assert!(!client(&server).diff(path).await.expect("diff"), "false difference from {file:?} with {b_hooks} and {repos:?}:\n{first}");
                    client(&server).generate_config_and_write(path, false).await.expect("second export");
                    assert_eq!(first, std::fs::read_to_string(path).expect("read export"), "a second export changed the file");
                    if file.as_deref().is_some_and(|f| f.contains("- name: b")) {
                        assert!(repo_block(&first, "b").contains("https://hooks.example/c"), "b lost its own webhook:\n{first}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn webhooks_that_cant_be_read_stay_in_the_export_and_are_never_a_clean_diff() {
        let mut server = mockito::Server::new_async().await;
        // Not a list, so reading the hooks fails.
        let _mocks = mock_org_with_hooks(&mut server, &[("r", false)], |_| json!(null)).await;
        let file = write_file("org: o\ndefault_webhook:\n  url: https://hooks.example/h\n  content_type: json\n  events: [push]\nrepos:\n- name: r\n  use_default_webhook: true\n");
        let path = file.path().to_str().expect("utf-8 path");
        client(&server).generate_config_and_write(path, false).await.expect("export");
        let yaml = std::fs::read_to_string(path).expect("read export");
        assert!(repo_block(&yaml, "r").contains("use_default_webhook: true"), "{yaml}");
        assert!(client(&server).diff(path).await.expect("diff"), "diff called webhooks it never read a match");
    }

    #[tokio::test]
    async fn sync_from_org_keeps_nothing_from_another_orgs_file() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org(&mut server, &[("r", false)]).await;
        let file = write_file("org: other\ndefault_webhook:\n  url: https://other.example/h\n  content_type: json\n  events: [push]\n");
        let path = file.path().to_str().expect("utf-8 path");
        client(&server).generate_config_and_write(path, false).await.expect("export");
        assert!(!std::fs::read_to_string(path).expect("read export").contains("other.example"));
    }

    #[test]
    fn a_dry_run_line_names_the_repo_and_keeps_the_webhook_url_out() {
        let webhook = WebhookConfig { url: "https://hooks.example/api/webhooks/1/token".into(), content_type: "json".into(), events: vec!["push".into(), "issues".into()] };
        let line = webhook_change("o", "r", None, &webhook).expect("a missing webhook is a change");
        for part in ["create", "o/r", "hooks.example", "push"] {
            assert!(line.contains(part), "{line} doesn't name {part}");
        }
        assert!(!line.contains("token"), "the URL's path reached the output: {line}");

        let same = WebhookResponse {
            id: 1,
            url: "u".into(),
            config: WebhookConfigResponse { url: webhook.url.clone(), content_type: "json".into() },
            events: vec!["issues".into(), "push".into()],
        };
        assert_eq!(webhook_change("o", "r", Some(&same), &webhook), None, "the order of events isn't a change");
        let changed = WebhookResponse { events: vec!["push".into()], ..same };
        let line = webhook_change("o", "r", Some(&changed), &webhook).expect("other events are a change");
        assert!(line.contains("hooks.example") && !line.contains("token"), "{line}");
    }

    #[tokio::test]
    async fn sync_unarchives_first_archives_last_and_leaves_archived_repo_settings_alone() {
        let mut server = mockito::Server::new_async().await;
        // kept stays archived, going gets archived, back gets unarchived; hidden is archived and only has team access.
        let _mocks = mock_org(&mut server, &[("kept", true), ("going", false), ("back", true), ("hidden", true)]).await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let mut write_mocks = Vec::new();
        for (method, path) in [
            ("PATCH", "/repos/o/going"),
            ("PATCH", "/repos/o/back"),
            ("PUT", "/orgs/o/teams/devs/repos/o/going"),
            ("PUT", "/orgs/o/teams/devs/repos/o/kept"),
            ("PUT", "/orgs/o/teams/devs/repos/o/hidden"),
        ] {
            let writes = writes.clone();
            let label = format!("{method} {path}");
            write_mocks.push(
                server
                    .mock(method, path)
                    .with_body_from_request(move |req| {
                        let body = req.utf8_lossy_body().expect("request body").to_string();
                        writes.lock().expect("lock").push(format!("{label} {body}"));
                        b"{}".to_vec()
                    })
                    .create_async()
                    .await,
            );
        }
        // Nothing else is mocked: any settings or webhook write to `kept` gets mockito's 501 and fails the sync.
        let mut no_access = Vec::new();
        for repo in ["going", "kept", "hidden"] {
            no_access.push(
                server
                    .mock("GET", format!("/orgs/o/teams/devs/repos/o/{repo}").as_str())
                    .with_status(404)
                    .with_body(r#"{"message":"Not Found","status":"404"}"#)
                    .create_async()
                    .await,
            );
        }
        let config = write_file(
            "org: o
default_webhook:
  url: https://hooks.example/h
  content_type: json
  events: [push]
repos:
- name: kept
  settings: {allow_merge_commit: true}
  webhook: {url: https://hooks.example/other, content_type: json, events: [push]}
- name: going
  settings: {allow_merge_commit: true, archived: true}
- name: back
  settings: {allow_merge_commit: true, archived: false}
assignments:
- {repo: going, team: devs, permission: push}
- {repo: kept, team: devs, permission: push}
- {repo: hidden, team: devs, permission: push}
",
        );
        let path = config.path().to_str().expect("utf-8 path");
        let text = std::fs::read_to_string(path).expect("read config");
        let bad = write_file(&text.replace("archived: false}", "archived: yes}"));
        let bad = bad.path().to_str().expect("utf-8 path");
        assert!(client(&server).sync(bad, false).await.is_err(), "a non-boolean `archived` was accepted");
        assert!(client(&server).diff(bad).await.is_err(), "diff accepted a non-boolean `archived`");
        assert!(writes.lock().expect("lock").is_empty(), "sync wrote to GitHub before rejecting the config");
        client(&server).sync(path, true).await.expect("dry run");
        assert!(writes.lock().expect("lock").is_empty(), "a dry run wrote to GitHub");
        client(&server).sync(path, false).await.expect("sync");
        assert_eq!(
            *writes.lock().expect("lock"),
            [
                r#"PATCH /repos/o/going {"allow_merge_commit":true}"#,
                r#"PATCH /repos/o/back {"archived":false}"#,
                r#"PATCH /repos/o/back {"allow_merge_commit":true}"#,
                r#"PUT /orgs/o/teams/devs/repos/o/going {"permission":"push"}"#,
                // Team access isn't skipped on archived repos: GitHub decides, so sync and diff agree.
                r#"PUT /orgs/o/teams/devs/repos/o/kept {"permission":"push"}"#,
                r#"PUT /orgs/o/teams/devs/repos/o/hidden {"permission":"push"}"#,
                r#"PATCH /repos/o/going {"archived":true}"#,
            ]
        );
    }


    #[tokio::test]
    async fn sync_creates_a_missing_repo_and_a_dry_run_only_says_so() {
        let mut server = mockito::Server::new_async().await;
        // Organization defaults alone do not make a repository policy-managed.
        let _defaults = server.mock("GET", "/orgs/o/actions/permissions/workflow")
            .with_body(r#"{"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}"#).create_async().await;
        // Missing for the dry run and for the real run's first read; there once created.
        let _missing = server.mock("GET", "/repos/o/new").with_status(404).with_body(r#"{"message":"Not Found"}"#).expect(2).create_async().await;
        let _created = server.mock("GET", "/repos/o/new")
            .with_body(json!({"name": "new", "private": true, "visibility": "private", "allow_auto_merge": false}).to_string())
            .create_async().await;
        let _nameless = server.mock("GET", "/repos/o/nameless").with_status(404).with_body(r#"{"message":"Not Found"}"#).create_async().await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _post = record(&mut server, &writes, "POST", "/orgs/o/repos").await;
        let _patch = record(&mut server, &writes, "PATCH", "/repos/o/new").await;
        let config = write_file("org: o\nactions: {default_workflow_permissions: write, can_approve_pull_request_reviews: true}\nrepos:\n- name: new\n  visibility: private\n  settings: {allow_auto_merge: true}\n");
        let path = config.path().to_str().expect("utf-8 path");

        client(&server).sync(path, true).await.expect("dry run");
        assert!(writes.lock().expect("lock").is_empty(), "a dry run wrote to GitHub");
        client(&server).sync(path, false).await.expect("sync");
        assert_eq!(
            *writes.lock().expect("lock"),
            [r#"POST /orgs/o/repos {"name":"new","visibility":"private"}"#, r#"PATCH /repos/o/new {"allow_auto_merge":true}"#]
        );

        // Without a visibility nothing is created: guessing could publish a private repo.
        let config = write_file("org: o\nrepos:\n- name: nameless\n");
        let err = client(&server).sync(config.path().to_str().expect("utf-8 path"), false).await.expect_err("created a repo with no visibility");
        assert!(err.to_string().contains("nameless") && err.to_string().contains("visibility"), "{err}");
        assert_eq!(writes.lock().expect("lock").len(), 2, "a repo with no visibility was created");
    }

    #[tokio::test]
    async fn diff_round_trips_auto_merge_and_access_level() {
        let mut server = mockito::Server::new_async().await;
        let private = |auto: bool, level: &str| json!({"private": true, "visibility": "private", "allow_auto_merge": auto, ACCESS_LEVEL: level});
        let repos = [("auto", private(true, "organization")), ("plain", private(false, "none")), ("pub", json!({"allow_auto_merge": false}))];
        let _mocks = mock_org_full(&mut server, &repos, |_| json!([]), |_| Some(vec![])).await;
        // A public repo has no access level to read.
        let _pub_access = server.mock("GET", "/repos/o/pub/actions/permissions/access").expect(0).create_async().await;
        let file = write_file("org: o\n");
        let path = file.path().to_str().expect("utf-8 path");
        let client = client(&server);
        client.generate_config_and_write(path, false).await.expect("sync-from-org");
        let generated = std::fs::read_to_string(path).expect("read output");
        let auto = repo_block(&generated, "auto");
        assert!(auto.contains("    allow_auto_merge: true\n") && auto.contains("    access_level: organization\n"), "{generated}");
        for repo in ["plain", "pub"] {
            let block = repo_block(&generated, repo);
            assert!(!block.contains(ALLOW_AUTO_MERGE) && !block.contains(ACCESS_LEVEL), "a default was written:\n{generated}");
        }
        assert!(!client.diff(path).await.expect("diff"), "sync-from-org output differs from the org it came from:\n{generated}");

        let plain = repo_block(&generated, "plain");
        let explicit = generated.replace(plain, &plain.replace("    allow_squash_merge: true\n", "    allow_squash_merge: true\n    allow_auto_merge: false\n    access_level: none\n"));
        std::fs::write(path, &explicit).expect("write config");
        assert!(!client.diff(path).await.expect("diff"), "naming the defaults is a difference:\n{explicit}");

        for changed in [generated.replace("    allow_auto_merge: true\n", ""), generated.replace("access_level: organization", "access_level: none")] {
            std::fs::write(path, &changed).expect("write config");
            assert!(client.diff(path).await.expect("diff"), "a change is not shown:\n{changed}");
        }
        _pub_access.assert_async().await;
    }

    #[tokio::test]
    async fn sync_reads_the_access_level_and_writes_it_only_when_it_differs() {
        let mut server = mockito::Server::new_async().await;
        let private = |level: &str| json!({"private": true, "visibility": "private", ACCESS_LEVEL: level});
        let repos = [
            ("closed", private("none")),
            ("open", private("organization")),
            ("unnamed", private("none")),
            ("broken", json!({"private": true, "visibility": "private"})),
            ("pub", json!({})),
        ];
        let _mocks = mock_org_full(&mut server, &repos, |_| json!([]), |_| Some(vec![])).await;
        // An existing repo whose access level can't be read, e.g. with Actions off.
        let _broken = server.mock("GET", "/repos/o/broken/actions/permissions/access").with_status(404).with_body(r#"{"message":"Not Found"}"#).create_async().await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let mut puts = Vec::new();
        for repo in ["closed", "open"] {
            puts.push(record(&mut server, &writes, "PUT", &format!("/repos/o/{repo}/actions/permissions/access")).await);
        }
        let config = write_file(
            "org: o\nrepos:\n- name: closed\n  settings: {access_level: organization}\n- name: open\n  settings: {access_level: organization}\n- name: unnamed\n  settings: {allow_squash_merge: true}\n",
        );
        client(&server).sync(config.path().to_str().expect("utf-8 path"), false).await.expect("sync");
        assert_eq!(*writes.lock().expect("lock"), [r#"PUT /repos/o/closed/actions/permissions/access {"access_level":"organization"}"#]);

        // Neither is taken for a missing repo (no create is mocked), and nothing is written, dry run or not. `pub`
        // stays public: top-level `visibility` is used only to create a repo, so with or without it nothing makes
        // `pub` private.
        let cases = [("broken", "\n  visibility: private", "access level"), ("pub", "\n  visibility: private", "public"), ("pub", "", "public")];
        for ((repo, visibility, says), dry_run) in cases.into_iter().flat_map(|case| [(case, true), (case, false)]) {
            let config = write_file(&format!("org: o\nrepos:\n- name: {repo}{visibility}\n  settings: {{access_level: organization}}\n"));
            let err = client(&server).sync(config.path().to_str().expect("utf-8 path"), dry_run).await.expect_err("accepted");
            assert!(err.to_string().contains(repo) && err.to_string().contains(says), "{err}");
        }
        assert_eq!(writes.lock().expect("lock").len(), 1);
    }

    #[tokio::test]
    async fn an_access_level_that_cant_be_read_keeps_the_files_and_the_other_settings() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org_full(&mut server, &[("r", json!({"private": true, "visibility": "private"}))], |_| json!([]), |_| Some(vec![])).await;
        let _denied = server.mock("GET", "/repos/o/r/actions/permissions/access").with_status(403).with_body(r#"{"message":"Forbidden"}"#).create_async().await;
        let file = write_file("org: o\nrepos:\n- name: r\n  settings: {access_level: organization}\n");
        let path = file.path().to_str().expect("utf-8 path");
        client(&server).generate_config_and_write(path, false).await.expect("export");
        let yaml = std::fs::read_to_string(path).expect("read export");
        let block = repo_block(&yaml, "r");
        assert!(block.contains("    access_level: organization\n") && block.contains("    allow_squash_merge: true\n"), "{yaml}");
        assert!(client(&server).diff(path).await.expect("diff"), "diff called an access level it never read a match");
    }

    #[tokio::test]
    async fn sync_keeps_require_ci_to_the_configured_checks() {
        let mut server = mockito::Server::new_async().await;
        let mut adopted = require_ci(7, &["A", "B"]);
        adopted["enforcement"] = json!("evaluate");
        adopted["conditions"]["ref_name"]["include"] = json!(["refs/heads/main"]);
        let mut mixed = require_ci(9, &["A"]);
        mixed["rules"].as_array_mut().expect("rules").push(json!({"type": "pull_request", "parameters": {}}));
        let repos = ["fresh", "adopt", "same", "mixed", "untouched"].map(|n| (n, json!({})));
        // `untouched` names no checks, so its rulesets are never read: they aren't mocked.
        let _mocks = mock_org_full(&mut server, &repos, |_| json!([]), |name| match name {
            "adopt" => Some(vec![adopted.clone()]),
            "same" => Some(vec![json!({"id": 1, "name": "Other"}), require_ci(8, &["B", "A"])]),
            "mixed" => Some(vec![mixed.clone()]),
            "untouched" => None,
            _ => Some(vec![]),
        }).await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _post = record(&mut server, &writes, "POST", "/repos/o/fresh/rulesets").await;
        let _put = record(&mut server, &writes, "PUT", "/repos/o/adopt/rulesets/7").await;
        let config = write_file(
            "org: o\nrepos:\n- name: fresh\n  required_checks: [A, Clippy & Docs]\n- name: adopt\n  required_checks: [A, B]\n- name: same\n  required_checks: [A, B]\n- name: untouched\n",
        );
        let path = config.path().to_str().expect("utf-8 path");
        client(&server).sync(path, true).await.expect("dry run");
        assert!(writes.lock().expect("lock").is_empty(), "a dry run wrote to GitHub");
        client(&server).sync(path, false).await.expect("sync");
        let body = |checks: &[&str]| require_ci_body(&unpinned(checks), &[], None).to_string();
        assert_eq!(
            *writes.lock().expect("lock"),
            [format!("POST /repos/o/fresh/rulesets {}", body(&["A", "Clippy & Docs"])), format!("PUT /repos/o/adopt/rulesets/7 {}", body(&["A", "B"]).replace("~DEFAULT_BRANCH", "refs/heads/main"))]
        );

        let config = write_file("org: o\nrepos:\n- name: mixed\n  required_checks: [A]\n");
        let err = client(&server).sync(config.path().to_str().expect("utf-8 path"), false).await.expect_err("dropped a rule");
        assert!(err.to_string().contains("mixed") && err.to_string().contains("pull_request"), "{err}");
        assert_eq!(writes.lock().expect("lock").len(), 2, "a ruleset with another rule was rewritten");
    }

    #[tokio::test]
    async fn sync_from_org_records_required_checks_in_the_files_order() {
        let mut server = mockito::Server::new_async().await;
        let repos = ["gated", "open"].map(|n| (n, json!({})));
        let _mocks = mock_org_full(&mut server, &repos, |_| json!([]), |name| {
            Some(if name == "gated" { vec![require_ci(3, &["A", "Clippy & Docs"])] } else { vec![] })
        }).await;
        let file = write_file("org: o\nrepos:\n- name: gated\n  required_checks: [Clippy & Docs, A]\n");
        let path = file.path().to_str().expect("utf-8 path");
        let client = client(&server);
        client.generate_config_and_write(path, false).await.expect("sync-from-org");
        let generated = std::fs::read_to_string(path).expect("read output");
        assert!(repo_block(&generated, "gated").contains("  required_checks:\n  - Clippy & Docs\n  - A"), "{generated}");
        assert!(!repo_block(&generated, "open").contains("required_checks"), "{generated}");
        assert!(!client.diff(path).await.expect("diff"), "sync-from-org output differs from the org it came from:\n{generated}");
        std::fs::write(path, generated.replace("  - A\n", "")).expect("write config");
        assert!(client.diff(path).await.expect("diff"), "a removed check is not shown");
    }


    #[tokio::test]
    async fn visibility_changes_are_checked_up_front_and_ordered_before_the_access_level() {
        let mut server = mockito::Server::new_async().await;
        // Publishing a private repo now verifies repository-runner admission first.
        let _runner_policy = server.mock("GET", "/orgs/o/actions/permissions/self-hosted-runners")
            .with_body(r#"{"enabled_repositories":"none"}"#).create_async().await;
        let private = |level: &str| json!({"private": true, "visibility": "private", ACCESS_LEVEL: level});
        // `by_private` and `by_visibility` are public, so they have no access level to read: none is mocked.
        let repos = [("by_private", json!({})), ("by_visibility", json!({})), ("closing", private("organization")), ("quiet", private("none"))];
        let _mocks = mock_org_full(&mut server, &repos, |_| json!([]), |_| Some(vec![])).await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let mut write_mocks = Vec::new();
        for (method, path) in [
            ("PATCH", "/repos/o/by_private"),
            ("PUT", "/repos/o/by_private/actions/permissions/access"),
            ("PATCH", "/repos/o/by_visibility"),
            ("PUT", "/repos/o/by_visibility/actions/permissions/access"),
            ("PATCH", "/repos/o/closing"),
            ("PATCH", "/repos/o/quiet"),
        ] {
            write_mocks.push(record(&mut server, &writes, method, path).await);
        }
        let opening = "- name: by_private\n  settings: {private: true, access_level: organization}\n";

        // `closing` is private with an access level. Settings that make it public while granting access, or that
        // contradict each other, are refused before any repo is touched, the one listed before it included.
        for bad in ["{private: false, access_level: organization}", "{visibility: public, access_level: organization}", "{visibility: public, private: true}"] {
            let config = write_file(&format!("org: o\nrepos:\n{opening}- name: closing\n  settings: {bad}\n"));
            for dry_run in [true, false] {
                let err = client(&server).sync(config.path().to_str().expect("utf-8 path"), dry_run).await.expect_err(bad);
                assert!(err.to_string().contains("closing"), "{err}");
            }
        }
        assert!(writes.lock().expect("lock").is_empty(), "wrote before refusing the config");

        // Going private by either setting: the visibility PATCH, then the access level the private repo can now have.
        // Going public with access `none` writes nothing for the access level.
        let good = write_file(&format!(
            "org: o\nrepos:\n{opening}- name: by_visibility\n  settings: {{visibility: private, access_level: user}}\n- name: quiet\n  settings: {{private: false, access_level: none}}\n"
        ));
        client(&server).sync(good.path().to_str().expect("utf-8 path"), false).await.expect("sync");
        assert_eq!(
            *writes.lock().expect("lock"),
            [
                r#"PATCH /repos/o/by_private {"private":true}"#,
                r#"PUT /repos/o/by_private/actions/permissions/access {"access_level":"organization"}"#,
                r#"PATCH /repos/o/by_visibility {"visibility":"private"}"#,
                r#"PUT /repos/o/by_visibility/actions/permissions/access {"access_level":"user"}"#,
                r#"PATCH /repos/o/quiet {"private":false}"#,
            ]
        );
    }

    #[tokio::test]
    async fn a_ruleset_requiring_one_check_from_two_apps_is_refused_and_never_exported() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org_full(&mut server, &[("r", json!({}))], |_| json!([]), |_| None).await;
        let _list = server.mock("GET", "/repos/o/r/rulesets?includes_parents=false&per_page=100")
            .with_body(r#"[{"id": 6, "name": "Require CI"}]"#).create_async().await;
        let _detail = server.mock("GET", "/repos/o/r/rulesets/6").with_body(r#"{
            "id": 6, "name": "Require CI", "target": "branch", "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
            "rules": [{"type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": false, "do_not_enforce_on_create": false,
                "required_status_checks": [{"context": "Unit Tests", "integration_id": 1}, {"context": "Unit Tests", "integration_id": 2}]}}]
        }"#).create_async().await;
        let file = write_file("org: o\nrepos:\n- name: r\n  required_checks: [Unit Tests]\n");
        let path = file.path().to_str().expect("utf-8 path");
        let err = client(&server).sync(path, true).await.expect_err("accepted");
        assert!(err.to_string().contains("`Unit Tests` twice"), "{err}");
        client(&server).generate_config_and_write(path, false).await.expect("export");
        let yaml = std::fs::read_to_string(path).expect("read export");
        assert!(repo_block(&yaml, "r").contains("  required_checks:\n  - Unit Tests") && !yaml.contains("Unit Tests\n  - Unit Tests"), "{yaml}");
        assert!(client(&server).diff(path).await.expect("diff"), "a ruleset that can't be represented was called a match");
    }

    #[tokio::test]
    async fn auto_merge_goes_on_only_after_its_ruleset_is_written() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org_full(&mut server, &[("r", json!({}))], |_| json!([]), |_| Some(vec![])).await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _patch = record(&mut server, &writes, "PATCH", "/repos/o/r").await;
        let refused = {
            let writes = writes.clone();
            server.mock("POST", "/repos/o/r/rulesets").with_status(422)
                .with_body_from_request(move |_| { writes.lock().expect("lock").push("POST refused".into()); b"{}".to_vec() })
                .expect(1).create_async().await
        };
        let config = write_file("org: o\nrepos:\n- name: r\n  settings: {allow_auto_merge: true, allow_merge_commit: true}\n  required_checks: [A]\n");
        let path = config.path().to_str().expect("utf-8 path");
        assert!(client(&server).sync(path, false).await.is_err(), "a refused ruleset write passed");
        assert_eq!(*writes.lock().expect("lock"), [r#"PATCH /repos/o/r {"allow_merge_commit":true}"#, "POST refused"]);
        refused.assert_async().await;

        let _post = record(&mut server, &writes, "POST", "/repos/o/r/rulesets").await;
        writes.lock().expect("lock").clear();
        client(&server).sync(path, false).await.expect("sync");
        let writes = writes.lock().expect("lock");
        assert_eq!(writes.len(), 3, "{writes:?}");
        assert!(writes[1].starts_with("POST /repos/o/r/rulesets ") && writes[2] == r#"PATCH /repos/o/r {"allow_auto_merge":true}"#, "{writes:?}");
    }

    #[tokio::test]
    async fn rewriting_require_ci_keeps_live_pins_branches_and_strictness_and_sets_the_configs_pins() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org_full(&mut server, &[("r", json!({}))], |_| json!([]), |_| None).await;
        // As GitHub returns it, written out by hand.
        let held = r#"{
            "id": 42, "name": "Require CI", "target": "branch", "source_type": "Repository", "source": "o/r",
            "enforcement": "active", "bypass_actors": [],
            "conditions": {"ref_name": {"include": ["refs/heads/main", "refs/heads/release/*"], "exclude": []}},
            "rules": [{"type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": true, "do_not_enforce_on_create": false,
                "required_status_checks": [{"context": "Unit Tests", "integration_id": 15368}, {"context": "Old"}]}}],
            "node_id": "RRS_x", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"
        }"#;
        let _list = server.mock("GET", "/repos/o/r/rulesets?includes_parents=false&per_page=100")
            .with_body(r#"[{"id": 42, "name": "Require CI"}]"#).create_async().await;
        let _detail = server.mock("GET", "/repos/o/r/rulesets/42").with_body(held).create_async().await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _put = record(&mut server, &writes, "PUT", "/repos/o/r/rulesets/42").await;
        // `Unit Tests` keeps its pin though the config names no app; `Lint` gets the config's.
        let config = write_file("org: o\nrepos:\n- name: r\n  required_checks: [Unit Tests, {context: Lint, app_id: 15368}]\n");
        client(&server).sync(config.path().to_str().expect("utf-8 path"), false).await.expect("sync");
        let writes = writes.lock().expect("lock");
        let [put] = writes.as_slice() else { panic!("{writes:?}") };
        let sent: serde_json::Value = serde_json::from_str(put.trim_start_matches("PUT /repos/o/r/rulesets/42 ")).expect("json body");
        let expected: serde_json::Value = serde_json::from_str(r#"{
            "name": "Require CI", "target": "branch", "enforcement": "active", "bypass_actors": [],
            "conditions": {"ref_name": {"include": ["refs/heads/main", "refs/heads/release/*"], "exclude": []}},
            "rules": [{"type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": true, "do_not_enforce_on_create": false,
                "required_status_checks": [{"context": "Unit Tests", "integration_id": 15368}, {"context": "Lint", "integration_id": 15368}]}}]
        }"#).expect("expected json");
        assert_eq!(sent, expected);
    }

    #[tokio::test]
    async fn a_missing_or_wrong_pin_is_drift_that_sync_rewrites_and_sync_from_org_writes_back() {
        let mut server = mockito::Server::new_async().await;
        let gate = |app_id| RequiredCheck { context: "gate / CI gate".into(), app_id };
        let ruleset = |id: u64, app_id| {
            let mut ruleset = require_ci_body(&[gate(app_id)], &[], None);
            ruleset["id"] = json!(id);
            ruleset
        };
        let repos = ["unpinned", "wrong", "right", "kept"].map(|n| (n, json!({})));
        let _mocks = mock_org_full(&mut server, &repos, |_| json!([]), |name| match name {
            "unpinned" => Some(vec![ruleset(1, None)]),
            "wrong" => Some(vec![ruleset(2, Some(1))]),
            "kept" => Some(vec![ruleset(4, Some(15368))]),
            _ => Some(vec![ruleset(3, Some(15368))]),
        }).await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _puts = [
            record(&mut server, &writes, "PUT", "/repos/o/unpinned/rulesets/1").await,
            record(&mut server, &writes, "PUT", "/repos/o/wrong/rulesets/2").await,
        ];
        let pinned = "  required_checks: [{context: gate / CI gate, app_id: 15368}]\n";
        // `kept` names the check without an app: its live pin stays, so no PUT is mocked for it.
        let config = write_file(&format!("org: o\nrepos:\n- name: unpinned\n{pinned}- name: wrong\n{pinned}- name: right\n{pinned}- name: kept\n  required_checks: [gate / CI gate]\n"));
        let path = config.path().to_str().expect("utf-8 path");
        assert!(client(&server).diff(path).await.expect("diff"), "a missing or wrong pin was called a match");
        client(&server).sync(path, false).await.expect("sync");
        let body = require_ci_body(&[gate(Some(15368))], &[], None);
        assert_eq!(*writes.lock().expect("lock"), [format!("PUT /repos/o/unpinned/rulesets/1 {body}"), format!("PUT /repos/o/wrong/rulesets/2 {body}")]);

        let export = write_file("org: o\n");
        let path = export.path().to_str().expect("utf-8 path");
        client(&server).generate_config_and_write(path, false).await.expect("sync-from-org");
        let yaml = std::fs::read_to_string(path).expect("read export");
        assert!(repo_block(&yaml, "unpinned").contains("  required_checks:\n  - gate / CI gate"), "{yaml}");
        assert!(repo_block(&yaml, "wrong").contains("  required_checks:\n  - context: gate / CI gate\n    app_id: 1\n"), "{yaml}");
        for repo in ["right", "kept"] {
            assert!(repo_block(&yaml, repo).contains("  required_checks:\n  - context: gate / CI gate\n    app_id: 15368"), "{yaml}");
        }
        assert!(!client(&server).diff(path).await.expect("diff"), "sync-from-org output differs from the org it came from:\n{yaml}");
    }

    #[tokio::test]
    async fn org_actions_are_written_only_when_they_differ_and_round_trip() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org_full(&mut server, &[("r", json!({}))], |_| json!([]), |_| Some(vec![])).await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _put = record(&mut server, &writes, "PUT", "/orgs/o/actions/permissions/workflow").await;
        let config = |actions: &str| write_file(&format!("org: o\nactions: {actions}\nrepos:\n- name: r\n"));
        let locked = config("{default_workflow_permissions: read, can_approve_pull_request_reviews: false}");
        let locked = locked.path().to_str().expect("utf-8 path");
        client(&server).sync(locked, true).await.expect("dry run");
        assert!(writes.lock().expect("lock").is_empty(), "a dry run wrote to GitHub");
        client(&server).sync(locked, false).await.expect("sync");
        let sent: Vec<serde_json::Value> = writes.lock().expect("lock").iter()
            .map(|w| serde_json::from_str(w.trim_start_matches("PUT /orgs/o/actions/permissions/workflow ")).expect("json body"))
            .collect();
        assert_eq!(sent, [json!({"default_workflow_permissions": "read", "can_approve_pull_request_reviews": false})]);
        assert!(client(&server).diff(locked).await.expect("diff"), "changed Actions settings were called a match");

        writes.lock().expect("lock").clear();
        let same = config("{default_workflow_permissions: write, can_approve_pull_request_reviews: true}");
        client(&server).sync(same.path().to_str().expect("utf-8 path"), false).await.expect("sync");
        assert!(writes.lock().expect("lock").is_empty(), "matching Actions settings were rewritten");

        let export = write_file("org: o\n");
        let path = export.path().to_str().expect("utf-8 path");
        client(&server).generate_config_and_write(path, false).await.expect("sync-from-org");
        let yaml = std::fs::read_to_string(path).expect("read export");
        assert!(yaml.contains("actions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n"), "{yaml}");
        assert!(!client(&server).diff(path).await.expect("diff"), "sync-from-org output differs from the org it came from:\n{yaml}");
        // Without the block they are unmanaged: nothing to compare.
        let start = yaml.find("actions:").expect("actions block");
        let end = start + yaml[start..].find("\n\n").expect("block end");
        std::fs::write(path, format!("{}{}", &yaml[..start], &yaml[end + 2..])).expect("write config");
        assert!(!client(&server).diff(path).await.expect("diff"), "a config without `actions` differs");
    }

    #[tokio::test]
    async fn org_actions_that_cant_be_read_are_named_and_kept_from_a_file_that_has_them() {
        let mut server = mockito::Server::new_async().await;
        let mocks = mock_org_full(&mut server, &[("r", json!({}))], |_| json!([]), |_| Some(vec![])).await;
        // The Actions settings, mocked second by `mock_org_with_teams`, give way to the 403 below.
        mocks[1].remove_async().await;
        let _refused = server.mock("GET", "/orgs/o/actions/permissions/workflow").with_status(403).with_body(r#"{"message": "Resource not accessible by integration"}"#).create_async().await;
        let file = write_file("org: o\nrepos:\n- name: r\n");
        let path = file.path().to_str().expect("utf-8 path");
        client(&server).generate_config_and_write(path, false).await.expect("sync-from-org");
        let yaml = std::fs::read_to_string(path).expect("read export");
        assert!(!yaml.contains("actions:"), "{yaml}");
        assert!(!client(&server).diff(path).await.expect("diff"), "unmanaged Actions settings were compared");

        let managed = "actions:\n  default_workflow_permissions: read\n  can_approve_pull_request_reviews: false\n";
        std::fs::write(path, format!("{managed}{yaml}")).expect("write config");
        client(&server).generate_config_and_write(path, false).await.expect("sync-from-org");
        assert!(std::fs::read_to_string(path).expect("read export").contains(managed), "the file's Actions settings were dropped");
        assert!(client(&server).diff(path).await.expect("diff"), "Actions settings that couldn't be read were called a match");
    }

    /// A `Require CI` ruleset requiring `A`, with `bypass_actors` as given (`None`: GitHub didn't show it).
    fn require_a_with(id: u64, bypass: Option<serde_json::Value>) -> serde_json::Value {
        let mut ruleset = require_ci(id, &["A"]);
        match bypass {
            Some(bypass) => ruleset["bypass_actors"] = bypass,
            None => drop(ruleset.as_object_mut().expect("object").remove("bypass_actors")),
        }
        ruleset
    }

    #[tokio::test]
    async fn an_adopted_ruleset_bypass_list_becomes_exactly_the_configs() {
        let mut server = mockito::Server::new_async().await;
        // Held: the core team always, the org's admins, an app. Wanted: the core team by PR only, nobody else.
        let held = json!([
            {"actor_id": 9, "actor_type": "Team", "bypass_mode": "always"},
            {"actor_id": 1, "actor_type": "OrganizationAdmin", "bypass_mode": "always"},
            {"actor_id": 77, "actor_type": "Integration", "bypass_mode": "pull_request"},
        ]);
        let ruleset = require_a_with(42, Some(held.clone()));
        let _mocks = mock_org_with_teams(&mut server, &[("core", 9), ("other", 10)], &[("r", json!({}))], |_| json!([]), |_| Some(vec![ruleset.clone()])).await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _put = record(&mut server, &writes, "PUT", "/repos/o/r/rulesets/42").await;
        let file = write_file("org: o\nrepos:\n- name: r\n  required_checks: [A]\n  required_checks_bypass:\n  - team: core\n    mode: pull_request\n");
        let path = file.path().to_str().expect("utf-8 path");

        // What GitHub holds can't all be written in a config: diff says so instead of calling it a match.
        assert!(client(&server).diff(path).await.expect("diff"), "a bypass list a config can't name was called a match");
        client(&server).sync(path, true).await.expect("dry run");
        assert!(writes.lock().expect("lock").is_empty(), "a dry run wrote to GitHub");
        client(&server).sync(path, false).await.expect("sync");
        let writes = writes.lock().expect("lock");
        let [put] = writes.as_slice() else { panic!("{writes:?}") };
        let sent: serde_json::Value = serde_json::from_str(put.trim_start_matches("PUT /repos/o/r/rulesets/42 ")).expect("json body");
        assert_eq!(sent["bypass_actors"], json!([{"actor_id": 9, "actor_type": "Team", "bypass_mode": "pull_request"}]));
        assert_eq!(sent["rules"], ruleset["rules"], "the checks changed");
    }

    #[test]
    fn a_dry_run_names_who_may_bypass_and_who_no_longer_may() {
        let teams = [("core".to_string(), 9)];
        let core_pr = [BypassActor::team(9, BypassMode::PullRequest)];
        let held = [
            BypassActor::team(9, BypassMode::Always),
            BypassActor { actor_type: "OrganizationAdmin".into(), actor_id: Some(1), mode: "always".into() },
        ];
        assert_eq!(
            bypass_change(&core_pr, Some(&held), true, &teams),
            "bypass: core (pull_request); no longer bypassing: core (always), OrganizationAdmin #1 (always)"
        );
        assert_eq!(bypass_change(&[], None, false, &teams), "bypass: nobody");
        assert_eq!(bypass_change(&core_pr, None, true, &teams), "bypass: core (pull_request); its current bypass list can't be read with this token");
    }

    #[tokio::test]
    async fn a_teams_bypass_round_trips_and_a_matching_ruleset_is_not_rewritten() {
        let mut server = mockito::Server::new_async().await;
        let ruleset = require_a_with(5, Some(json!([
            {"actor_id": 10, "actor_type": "Team", "bypass_mode": "always"},
            {"actor_id": 9, "actor_type": "Team", "bypass_mode": "pull_request"},
        ])));
        let _mocks = mock_org_with_teams(&mut server, &[("core", 9), ("other", 10)], &[("r", json!({}))], |_| json!([]), |_| Some(vec![ruleset.clone()])).await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _put = record(&mut server, &writes, "PUT", "/repos/o/r/rulesets/5").await;
        let file = write_file("org: o\nrepos:\n- name: r\n  required_checks: [A]\n");
        let path = file.path().to_str().expect("utf-8 path");
        client(&server).generate_config_and_write(path, false).await.expect("export");
        let yaml = std::fs::read_to_string(path).expect("read export");
        assert!(
            repo_block(&yaml, "r").contains("  required_checks_bypass:\n  - team: core\n    mode: pull_request\n  - team: other\n    mode: always\n"),
            "{yaml}"
        );
        assert!(!client(&server).diff(path).await.expect("diff"), "the exported config doesn't match what it was read from");
        client(&server).sync(path, false).await.expect("sync");
        assert!(writes.lock().expect("lock").is_empty(), "a matching ruleset was rewritten");
    }

    #[tokio::test]
    async fn a_bypass_list_the_token_cant_see_is_kept_from_the_file_rewritten_by_sync_and_never_a_clean_diff() {
        let mut server = mockito::Server::new_async().await;
        let ruleset = require_a_with(5, None);
        let _mocks = mock_org_with_teams(&mut server, &[("core", 9)], &[("r", json!({}))], |_| json!([]), |_| Some(vec![ruleset.clone()])).await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _put = record(&mut server, &writes, "PUT", "/repos/o/r/rulesets/5").await;
        let file = write_file("org: o\nrepos:\n- name: r\n  required_checks: [A]\n  required_checks_bypass: [{team: core, mode: pull_request}]\n");
        let path = file.path().to_str().expect("utf-8 path");
        assert!(client(&server).diff(path).await.expect("diff"), "diff called a bypass list it never read a match");
        client(&server).generate_config_and_write(path, false).await.expect("export");
        let yaml = std::fs::read_to_string(path).expect("read export");
        assert!(repo_block(&yaml, "r").contains("  required_checks_bypass:\n  - team: core\n    mode: pull_request\n"), "{yaml}");
        client(&server).sync(path, false).await.expect("sync");
        assert_eq!(writes.lock().expect("lock").len(), 1, "an unseen bypass list was assumed to match");
    }

    #[tokio::test]
    async fn a_bypass_team_the_org_doesnt_have_is_refused_before_any_ruleset_write() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org_with_teams(&mut server, &[("core", 9)], &[("r", json!({}))], |_| json!([]), |_| Some(vec![])).await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _post = record(&mut server, &writes, "POST", "/repos/o/r/rulesets").await;
        let file = write_file("org: o\nrepos:\n- name: r\n  required_checks: [A]\n  required_checks_bypass: [{team: ghosts, mode: always}]\n");
        let err = client(&server).sync(file.path().to_str().expect("utf-8 path"), false).await.expect_err("accepted");
        assert!(err.to_string().contains("team `ghosts`"), "{err}");
        assert!(writes.lock().expect("lock").is_empty(), "wrote a ruleset for an unknown team");
    }

    /// Org `o` with repo `r` and no rulesets, where team `release` exists only once `POST /orgs/o/teams` was sent.
    /// Records every write.
    async fn mock_org_creating_release(server: &mut mockito::ServerGuard, writes: &std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> Vec<mockito::Mock> {
        let created = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let is_created = created.clone();
        let repo = json!({"name": "r", "private": false, "visibility": "public", "archived": false,
            "allow_merge_commit": false, "allow_squash_merge": true, "allow_rebase_merge": true});
        let teams = server.mock("GET", "/orgs/o/teams?per_page=100").with_body_from_request(move |_| {
            let list = if is_created.load(std::sync::atomic::Ordering::SeqCst) { r#"[{"slug": "release", "name": "release", "id": 31}]"# } else { "[]" };
            list.as_bytes().to_vec()
        });
        let create = {
            let writes = writes.clone();
            server.mock("POST", "/orgs/o/teams").with_body_from_request(move |req| {
                created.store(true, std::sync::atomic::Ordering::SeqCst);
                writes.lock().expect("lock").push(format!("POST /orgs/o/teams {}", req.utf8_lossy_body().expect("body")));
                b"{}".to_vec()
            })
        };
        vec![
            teams.create_async().await,
            create.create_async().await,
            server.mock("GET", "/orgs/o/teams/release").with_status(404).create_async().await,
            server.mock("GET", "/repos/o/r").with_body(repo.to_string()).create_async().await,
            server.mock("GET", "/repos/o/r/rulesets?includes_parents=false&per_page=100").with_body("[]").create_async().await,
            record(server, writes, "POST", "/repos/o/r/rulesets").await,
        ]
    }

    #[tokio::test]
    async fn a_bypass_team_the_same_config_adds_is_created_first_and_then_used() {
        let mut server = mockito::Server::new_async().await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _mocks = mock_org_creating_release(&mut server, &writes).await;
        let file = write_file("org: o\nteams:\n- name: release\n  members: []\nrepos:\n- name: r\n  required_checks: [A]\n  required_checks_bypass: [{team: release, mode: pull_request}]\n");
        let path = file.path().to_str().expect("utf-8 path");
        client(&server).sync(path, true).await.expect("dry run");
        assert!(writes.lock().expect("lock").is_empty(), "a dry run wrote to GitHub");
        client(&server).sync(path, false).await.expect("sync");
        let writes = writes.lock().expect("lock");
        let [team, ruleset] = writes.as_slice() else { panic!("{writes:?}") };
        assert!(team.starts_with("POST /orgs/o/teams "), "{writes:?}");
        let sent: serde_json::Value = serde_json::from_str(ruleset.trim_start_matches("POST /repos/o/r/rulesets ")).expect("json body");
        assert_eq!(sent["bypass_actors"], json!([{"actor_id": 31, "actor_type": "Team", "bypass_mode": "pull_request"}]));
    }

    #[tokio::test]
    async fn a_bypass_team_nobody_creates_is_refused_before_any_write() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_org_with_teams(&mut server, &[("core", 9)], &[("a", json!({})), ("r", json!({}))], |_| json!([]), |_| Some(vec![])).await;
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let _patch = record(&mut server, &writes, "PATCH", "/repos/o/a").await;
        let _post = record(&mut server, &writes, "POST", "/repos/o/a/rulesets").await;
        // `a` comes first and is fine; `r` names a team neither the org nor the config has.
        let file = write_file("org: o\nrepos:\n- name: a\n  settings: {allow_merge_commit: true}\n  required_checks: [A]\n- name: r\n  required_checks: [A]\n  required_checks_bypass: [{team: ghosts, mode: always}]\n");
        let err = client(&server).sync(file.path().to_str().expect("utf-8 path"), false).await.expect_err("accepted");
        assert!(err.to_string().contains("team `ghosts`") && err.to_string().contains("Repo r"), "{err}");
        assert!(writes.lock().expect("lock").is_empty(), "wrote before refusing: {:?}", writes.lock().expect("lock"));
    }

    #[tokio::test]
    async fn a_ruleset_requiring_no_checks_exports_a_config_that_loads() {
        let mut server = mockito::Server::new_async().await;
        // Someone removed the checks rule but the bypass list stayed: a config can't hold a bypass without checks.
        let mut ruleset = require_a_with(5, Some(json!([{"actor_id": 9, "actor_type": "Team", "bypass_mode": "pull_request"}])));
        ruleset["rules"] = json!([]);
        let _mocks = mock_org_with_teams(&mut server, &[("core", 9)], &[("r", json!({}))], |_| json!([]), |_| Some(vec![ruleset.clone()])).await;
        let file = write_file("org: o\nrepos:\n- name: r\n  required_checks: [A]\n  required_checks_bypass: [{team: core, mode: pull_request}]\n");
        let path = file.path().to_str().expect("utf-8 path");
        client(&server).generate_config_and_write(path, false).await.expect("export");
        let config = Config::from_file_with_defaults(path, None).expect("the exported config doesn't load");
        let repo = config.repos.iter().find(|r| r.name == "r").expect("repo r");
        assert!(repo.required_checks.is_empty() && repo.required_checks_bypass.is_empty(), "{repo:?}");
    }

    #[tokio::test]
    async fn required_checks_that_cant_be_read_keep_the_files_and_are_never_a_clean_diff() {
        let mut server = mockito::Server::new_async().await;
        // `list` fails at the rulesets list; `detail` lists `Require CI` but its rules can't be read.
        let _mocks = mock_org_full(&mut server, &[("list", json!({})), ("detail", json!({}))], |_| json!([]), |_| None).await;
        let _detail = server.mock("GET", "/repos/o/detail/rulesets?includes_parents=false&per_page=100")
            .with_body(r#"[{"id": 5, "name": "Require CI"}]"#).create_async().await;
        let file = write_file("org: o\nrepos:\n- name: list\n  required_checks: [A]\n- name: detail\n  required_checks: [B]\n");
        let path = file.path().to_str().expect("utf-8 path");
        client(&server).generate_config_and_write(path, false).await.expect("export");
        let yaml = std::fs::read_to_string(path).expect("read export");
        assert!(repo_block(&yaml, "list").contains("  required_checks:\n  - A"), "{yaml}");
        assert!(repo_block(&yaml, "detail").contains("  required_checks:\n  - B"), "{yaml}");
        assert!(client(&server).diff(path).await.expect("diff"), "diff called checks it never read a match");
    }

    #[tokio::test]
    async fn matching_memberships_and_assignments_do_not_write() {
        let mut server = mockito::Server::new_async().await;
        let membership = server.mock("GET", "/orgs/o/memberships/alice")
            .with_body(r#"{"role":"admin"}"#).expect(2).create_async().await;
        let permission = server.mock("GET", "/orgs/o/teams/devs/repos/o/r")
            .match_header("accept", "application/vnd.github.v3.repository+json")
            .with_body(r#"{"name":"r","permissions":{"pull":true,"push":true,"admin":false}}"#)
            .expect(2).create_async().await;
        let writes = server.mock("PUT", mockito::Matcher::Any).expect(0).create_async().await;
        let client = client(&server);
        let user = User { login: "alice".into(), role: "admin".into() };
        let assignment = Assignment { repo: "r".into(), team: "devs".into(), permission: "push".into() };
        for dry_run in [true, false] {
            client.add_user_to_org(&user, dry_run).await.expect("membership");
            client.assign_team_to_repo(&assignment, dry_run).await.expect("assignment");
        }
        membership.assert_async().await;
        permission.assert_async().await;
        writes.assert_async().await;
    }

    #[tokio::test]
    async fn missing_or_changed_roles_and_permissions_are_applied_but_not_by_dry_runs() {
        for missing in [false, true] {
            let mut server = mockito::Server::new_async().await;
            let status = if missing { 404 } else { 200 };
            // GitHub's Not Found response need not repeat the numeric status in its body.
            let membership = server.mock("GET", "/orgs/o/memberships/alice").with_status(status)
                .with_body(if missing { r#"{"message":"Not Found"}"# } else { r#"{"role":"member"}"# })
                .expect(2).create_async().await;
            let permission = server.mock("GET", "/orgs/o/teams/devs/repos/o/r").with_status(status)
                .with_body(if missing { r#"{"message":"Not Found"}"# } else { r#"{"name":"r","permissions":{"pull":true,"push":false,"admin":false}}"# })
                .expect(2).create_async().await;
            let role_write = server.mock("PUT", "/orgs/o/memberships/alice")
                .match_body(mockito::Matcher::Json(json!({"role":"admin"})))
                .with_status(200).expect(1).create_async().await;
            let permission_write = server.mock("PUT", "/orgs/o/teams/devs/repos/o/r")
                .match_body(mockito::Matcher::Json(json!({"permission":"push"})))
                .with_status(204).expect(1).create_async().await;
            let client = client(&server);
            let user = User { login: "alice".into(), role: "admin".into() };
            let assignment = Assignment { repo: "r".into(), team: "devs".into(), permission: "push".into() };
            client.add_user_to_org(&user, true).await.expect("dry membership");
            client.assign_team_to_repo(&assignment, true).await.expect("dry assignment");
            assert!(!role_write.matched_async().await && !permission_write.matched_async().await, "dry run wrote");
            client.add_user_to_org(&user, false).await.expect("membership");
            client.assign_team_to_repo(&assignment, false).await.expect("assignment");
            for mock in [membership, permission, role_write, permission_write] {
                mock.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn permission_reads_that_fail_do_not_trigger_writes() {
        let mut server = mockito::Server::new_async().await;
        let _membership = server.mock("GET", "/orgs/o/memberships/alice404").with_status(403)
            .with_body(r#"{"message":"Resource not accessible by integration"}"#).create_async().await;
        let _permission = server.mock("GET", "/orgs/o/teams/devs/repos/o/r404").with_status(403)
            .with_body(r#"{"message":"Resource not accessible by integration"}"#).create_async().await;
        let writes = server.mock("PUT", mockito::Matcher::Any).expect(0).create_async().await;
        let client = client(&server);
        assert!(client.add_user_to_org(&User { login: "alice404".into(), role: "admin".into() }, false).await.is_err());
        assert!(client.assign_team_to_repo(&Assignment { repo: "r404".into(), team: "devs".into(), permission: "push".into() }, false).await.is_err());
        writes.assert_async().await;
    }

    #[test]
    fn webhook_without_id_is_rejected() {
        let body = r#"[{"url": "u", "config": {"url": "http://example.com", "content_type": "json"}, "events": []}]"#;
        let err = serde_json::from_str::<Vec<WebhookResponse>>(body).expect_err("a hook without an id must not parse");
        assert!(err.to_string().contains("missing field `id`"), "{err}");
    }
}

#[cfg(test)]
mod webhook_preview_tests {
    use super::*;

    const CHILD_API: &str = "GH_CONFIG_PREVIEW_TEST_API";
    const CHILD_CASE: &str = "GH_CONFIG_PREVIEW_TEST_CASE";
    const TEST: &str = "github::webhook_preview_tests::previews_redact_webhook_capabilities_without_changing_export_or_drift";
    const TOKEN: &str = "SYNTHETIC_PREVIEW_PATH_CREDENTIAL";
    const PASSWORD: &str = "SYNTHETIC_PREVIEW_PASSWORD";
    const QUERY: &str = "SYNTHETIC_PREVIEW_QUERY_CREDENTIAL";
    const FRAGMENT: &str = "SYNTHETIC_PREVIEW_FRAGMENT_CREDENTIAL";

    fn hook_url() -> String {
        format!("https://synthetic-user:{PASSWORD}@discord.com/api/webhooks/7/{TOKEN}?signature={QUERY}#{FRAGMENT}")
    }

    fn credential_settings() -> RepoSettings {
        serde_yaml::from_value(
            serde_yaml::to_value(json!({
                "vcs_password": PASSWORD,
                "oidc_token": TOKEN,
                "artifact_url": hook_url(),
                "client_payload": {(TOKEN): [{"credential": QUERY}, [FRAGMENT]]},
                "allow_merge_commit": true
            }))
            .expect("settings value"),
        )
        .expect("settings")
    }

    async fn child(api: String, scenario: &str) {
        env_logger::try_init().expect("isolated logger");
        let client = GitHubClient {
            client: GitHubHttp::new("synthetic-preview-auth"),
            org: "o".into(),
            api_url: api,
        };
        if scenario.starts_with("export_") {
            let url = match scenario {
                "export_invalid" => format!("relative/{TOKEN}?signature={QUERY}"),
                "export_multiline" => format!("relative\n{TOKEN}: {QUERY}\n{FRAGMENT}"),
                _ => hook_url(),
            };
            let scalar = serde_json::to_string(&url).expect("quoted URL");
            let name = if scenario == "export_existing" {
                "r"
            } else {
                "retained-r"
            };
            let webhook = format!("{{url: {scalar}, content_type: json, events: [push]}}");
            let yaml = if scenario == "export_default" {
                format!("org: o\ndefault_webhook: {webhook}\nrepos:\n- name: {name}\n  actions: {{default_workflow_permissions: read}}\n  use_default_webhook: true\n")
            } else {
                format!("org: o\nrepos:\n- name: {name}\n  actions: {{default_workflow_permissions: read}}\n  webhook: {webhook}\n")
            };
            let yaml = if scenario == "export_credentials" {
                {
                    let mut settings = credential_settings();
                    settings.insert(
                        "patterns_allowed".into(),
                        serde_yaml::to_value(vec![hook_url()]).expect("opaque patterns"),
                    );
                    format!(
                        "{yaml}  settings: {}\n",
                        serde_json::to_string(&settings).expect("settings JSON")
                    )
                }
            } else {
                yaml
            };
            let file = tempfile::NamedTempFile::new().expect("config file");
            std::fs::write(file.path(), &yaml).expect("write config");
            let path = file.path().to_str().expect("path");
            let declared = Config::from_file_with_defaults(path, None).expect("input config");
            client
                .generate_config_and_write(path, true)
                .await
                .expect("dry-run export");
            assert_eq!(
                std::fs::read_to_string(path).expect("unchanged source"),
                yaml
            );
            println!("END_SYNTHETIC_PREVIEW");
            client
                .generate_config_and_write(path, false)
                .await
                .expect("full export");
            let exported =
                Config::from_file_with_defaults(path, None).expect("validated full export reload");
            let repo = exported
                .repos
                .iter()
                .find(|repo| repo.name == name)
                .expect("retained repository");
            assert_eq!(
                repo.actions, declared.repos[0].actions,
                "policy remains intact"
            );
            if scenario == "export_credentials" {
                for (key, value) in credential_settings() {
                    assert_eq!(
                        repo.settings.get(&key),
                        Some(&value),
                        "file keeps original setting {key}"
                    );
                }
            }
            if scenario == "export_credentials" {
                assert_eq!(
                    repo.settings["patterns_allowed"],
                    serde_yaml::to_value(vec![hook_url()]).expect("full pattern values")
                );
            }
            if scenario == "export_default" {
                assert_eq!(exported.default_webhook.as_ref().expect("default").url, url);
                assert!(repo.use_default_webhook);
            } else if scenario == "export_existing" {
                assert!(
                    exported
                        .default_webhook
                        .as_ref()
                        .is_some_and(|hook| hook.url == url)
                        || repo.webhook.as_ref().is_some_and(|hook| hook.url == url)
                );
            } else {
                assert_eq!(
                    repo.webhook.as_ref().expect("retained webhook").url,
                    url,
                    "file keeps exact capability URL bytes"
                );
            }
        } else if scenario.starts_with("settings_") {
            let repo = Repo {
                name: "r".into(),
                settings: credential_settings(),
                ..serde_yaml::from_str("name: r").expect("repo")
            };
            client
                .update_repo_settings(
                    &repo,
                    &RepoSettings::new(),
                    |_| true,
                    scenario == "settings_preview",
                )
                .await
                .expect("settings update");
        } else {
            let snapshot = client
                .generate_unfiltered_config_from_org(None)
                .await
                .expect("live snapshot");
            assert!(
                snapshot.unread.is_empty(),
                "fixture must describe verified live state"
            );
            let mut desired = snapshot.config;
            assert!(
                desired.default_webhook.is_some(),
                "live hook must be imported"
            );
            if scenario == "diff_credentials" {
                desired.repos[0].settings.extend(credential_settings());
            }
            let mut url = hook_url();
            if scenario == "diff_url" {
                url.push_str("_changed");
            }
            if scenario == "diff_userinfo" {
                url = url.replace(PASSWORD, &format!("{PASSWORD}_changed"));
            }
            if scenario == "diff_path" {
                url = url.replace(TOKEN, &format!("{TOKEN}_changed"));
            }
            if scenario == "diff_query" {
                url = url.replace(QUERY, &format!("{QUERY}_changed"));
            }
            if scenario == "diff_host" {
                url = url.replace("discord.com", "other.example.invalid");
            }
            if let Some(hook) = desired.default_webhook.as_mut() {
                hook.url.clone_from(&url);
                if scenario == "diff_events" {
                    hook.events.push("issues".into());
                }
            }
            for repo in &mut desired.repos {
                if let Some(hook) = repo.webhook.as_mut() {
                    hook.url.clone_from(&url);
                    if scenario == "diff_events" {
                        hook.events.push("issues".into());
                    }
                }
            }
            assert_eq!(
                client.diff_config(&desired).await.expect("ordinary diff"),
                scenario != "diff_same",
                "rendering must preserve full-value drift semantics"
            );
        }
    }

    async fn get(
        server: &mut mockito::ServerGuard,
        path: &str,
        body: serde_json::Value,
        count: usize,
    ) -> mockito::Mock {
        server
            .mock("GET", path)
            .match_header("authorization", "Bearer synthetic-preview-auth")
            .with_body(body.to_string())
            .expect(count)
            .create_async()
            .await
    }

    #[test]
    fn extensible_settings_hide_opaque_values_and_preserve_hidden_drift() {
        let marker = serde_yaml::Value::String("<redacted setting value>".into());
        let opaque =
            serde_yaml::to_value(json!({TOKEN: [{"credential": PASSWORD}, [QUERY, FRAGMENT]]}))
                .expect("opaque");
        for key in crate::api_mapping::repo_settings()
            .keys()
            .chain(std::iter::once(&"future_mapping"))
        {
            assert_eq!(
                setting_for_display(key, &opaque),
                marker,
                "opaque values under {key}"
            );
            for value in [
                serde_yaml::Value::String(TOKEN.into()),
                serde_yaml::Value::Sequence(vec![opaque.clone()]),
            ] {
                assert_eq!(
                    setting_for_display(key, &value),
                    marker,
                    "unexpected shapes under {key}"
                );
            }
        }
        for (key, text) in [
            ("allow_merge_commit", "true"),
            ("archived", "false"),
            ("enabled", "true"),
            ("allowed_actions", "selected"),
            ("access_level", "enterprise"),
            ("visibility", "private"),
        ] {
            let value = serde_yaml::from_str(text).expect("safe policy value");
            assert_eq!(setting_for_display(key, &value), value, "safe policy {key}");
        }
        for text in [
            format!("[{TOKEN}]"),
            format!("[{}]", hook_url()),
            format!("[!{TOKEN} true]"),
            "[actions/checkout@v4]".into(),
        ] {
            let value = serde_yaml::from_str(&text).expect("opaque pattern values");
            assert_eq!(setting_for_display("patterns_allowed", &value), marker);
        }
        let tagged = serde_yaml::from_str(&format!("!{TOKEN} true")).expect("tagged scalar");
        assert_eq!(
            setting_for_display("allow_merge_commit", &tagged),
            marker,
            "tags are opaque too"
        );
        let base =
            Config::from_yaml_str("org: o\nrepos: [{name: r}]\n", "display test").expect("base");
        for operation in ["change", "add", "remove", "same"] {
            let mut live = base.clone();
            let mut desired = base.clone();
            if operation != "add" {
                live.repos[0]
                    .settings
                    .insert("client_payload".into(), opaque.clone());
            }
            if operation != "remove" {
                desired.repos[0].settings.insert(
                    "client_payload".into(),
                    if operation == "change" {
                        serde_yaml::to_value(json!({TOKEN: [PASSWORD, FRAGMENT]})).expect("changed")
                    } else {
                        opaque.clone()
                    },
                );
            }
            let full_diff = serde_yaml::to_string(&live).expect("live")
                != serde_yaml::to_string(&desired).expect("desired");
            assert_eq!(full_diff, operation != "same");
            let notices = redacted_setting_change_descriptions(&live, &desired);
            assert_eq!(notices.is_empty(), operation == "same");
            if operation != "same" {
                assert_eq!(
                    notices,
                    ["Redacted setting differs for repository r: client_payload"]
                );
            }
            let display = format!(
                "{}{}{}",
                serde_yaml::to_string(&config_for_display(&live)).expect("display live"),
                serde_yaml::to_string(&config_for_display(&desired)).expect("display desired"),
                notices.join("\n")
            );
            for canary in [TOKEN, PASSWORD, QUERY, FRAGMENT] {
                assert!(!display.contains(canary));
            }
            if operation == "change" {
                assert_eq!(
                    serde_yaml::to_string(&config_for_display(&live)).expect("display"),
                    serde_yaml::to_string(&config_for_display(&desired)).expect("display"),
                    "same marker must not hide original drift"
                );
            }
        }
    }

    #[tokio::test]
    async fn previews_redact_webhook_capabilities_without_changing_export_or_drift() {
        if let Ok(api) = std::env::var(CHILD_API) {
            child(api, &std::env::var(CHILD_CASE).expect("case")).await;
            return;
        }
        for level in [None, Some("debug"), Some("trace")] {
            for scenario in [
                "export_credentials",
                "diff_credentials",
                "settings_preview",
                "settings_apply",
                "export_retained",
                "export_default",
                "export_existing",
                "export_invalid",
                "export_multiline",
                "diff_url",
                "diff_userinfo",
                "diff_path",
                "diff_query",
                "diff_events",
                "diff_same",
                "diff_host",
            ] {
                let mut server = mockito::Server::new_async().await;
                let mut mocks = Vec::new();
                let reads = if scenario.starts_with("settings_") {
                    0
                } else {
                    2
                };
                let existing = scenario == "export_existing" || scenario.starts_with("diff_");
                mocks.push(get(&mut server, "/orgs/o/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}), reads).await);
                mocks.push(get(&mut server, "/orgs/o/teams?per_page=100", json!([]), reads).await);
                mocks.push(
                    get(
                        &mut server,
                        "/orgs/o/members?per_page=100",
                        json!([]),
                        reads,
                    )
                    .await,
                );
                let repo = json!({"id":7,"name":"r","full_name":"o/r","private":false,"visibility":"public","archived":false});
                mocks.push(
                    get(
                        &mut server,
                        "/orgs/o/repos?per_page=100",
                        if existing {
                            json!([repo.clone()])
                        } else {
                            json!([])
                        },
                        reads,
                    )
                    .await,
                );
                if existing {
                    mocks.push(get(&mut server, "/repos/o/r", repo, reads).await);
                    mocks.push(get(&mut server, "/repos/o/r/hooks?per_page=100", json!([{"id":9,"url":"https://api.github.com/repos/o/r/hooks/9","name":"web","active":true,"events":["push"],"config":{"url":hook_url(),"content_type":"json"}}]), reads).await);
                    mocks.push(
                        get(
                            &mut server,
                            "/repos/o/r/rulesets?includes_parents=false&per_page=100",
                            json!([]),
                            reads,
                        )
                        .await,
                    );
                    if scenario == "export_existing" {
                        mocks.push(get(&mut server, "/repos/o/r/actions/permissions/workflow", json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}), reads).await);
                    }
                } else {
                    mocks.push(
                        server
                            .mock("GET", "/repos/o/retained-r")
                            .with_status(404)
                            .expect(reads)
                            .create_async()
                            .await,
                    );
                }
                if scenario.starts_with("settings_") {
                    let settings = credential_settings();
                    let count = usize::from(scenario == "settings_apply");
                    for (method, path, body) in [
                        ("PATCH", "/repos/o/r", json!({"allow_merge_commit":true})),
                        (
                            "POST",
                            "/repos/o/r/dispatches",
                            json!({"client_payload":serde_json::to_value(&settings["client_payload"]).expect("payload")}),
                        ),
                        (
                            "POST",
                            "/repos/o/r/pages/deployments",
                            json!({"artifact_url":hook_url(),"oidc_token":TOKEN}),
                        ),
                        (
                            "PATCH",
                            "/repos/o/r/import",
                            json!({"vcs_password":PASSWORD}),
                        ),
                    ] {
                        mocks.push(
                            server
                                .mock(method, path)
                                .match_body(mockito::Matcher::Json(body))
                                .with_status(204)
                                .expect(count)
                                .create_async()
                                .await,
                        );
                    }
                }
                for method in ["GET", "POST", "PATCH", "PUT"] {
                    mocks.push(
                        server
                            .mock(method, mockito::Matcher::Any)
                            .expect(0)
                            .create_async()
                            .await,
                    );
                }
                let mut command =
                    tokio::process::Command::new(std::env::current_exe().expect("test executable"));
                command
                    .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                    .env(CHILD_API, server.url())
                    .env(CHILD_CASE, scenario)
                    .env_remove("GH_TOKEN")
                    .env_remove("GITHUB_TOKEN");
                if let Some(level) = level {
                    command.env("RUST_LOG", level);
                } else {
                    command.env_remove("RUST_LOG");
                }
                let output = command.output().await.expect("isolated preview subprocess");
                assert!(
                    output.status.success(),
                    "{scenario}/{level:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let stdout = String::from_utf8_lossy(&output.stdout);
                let combined = format!("{stdout}{}", String::from_utf8_lossy(&output.stderr));
                for canary in [TOKEN, PASSWORD, QUERY, FRAGMENT] {
                    assert!(
                        !combined.contains(canary),
                        "webhook capability escaped in {scenario}/{level:?}"
                    );
                }
                if scenario.starts_with("export_") {
                    let start = stdout.find("Dry run:").expect("preview caption");
                    let (_, yaml) = stdout[start..].split_once('\n').expect("preview YAML");
                    let yaml = yaml
                        .split("END_SYNTHETIC_PREVIEW")
                        .next()
                        .expect("preview boundary");
                    let preview: serde_yaml::Value =
                        serde_yaml::from_str(yaml).expect("readable preview");
                    let name = if scenario == "export_existing" {
                        "r"
                    } else {
                        "retained-r"
                    };
                    let repo = preview["repos"]
                        .as_sequence()
                        .expect("repositories")
                        .iter()
                        .find(|repo| repo["name"].as_str() == Some(name))
                        .expect("retained repository is visible");
                    assert_eq!(
                        repo["actions"]["default_workflow_permissions"].as_str(),
                        Some("read")
                    );
                    if scenario == "export_credentials" {
                        assert_eq!(repo["settings"]["allow_merge_commit"].as_bool(), Some(true));
                        for key in [
                            "vcs_password",
                            "oidc_token",
                            "artifact_url",
                            "client_payload",
                        ] {
                            assert_eq!(
                                repo["settings"][key].as_str(),
                                Some("<redacted setting value>")
                            );
                        }
                    }
                    assert!(yaml.contains("redacted"));
                    if !matches!(scenario, "export_invalid" | "export_multiline") {
                        assert!(yaml.contains("discord.com"));
                    }
                    if scenario == "export_default" {
                        assert_eq!(repo["use_default_webhook"].as_bool(), Some(true));
                    }
                }
                if matches!(
                    scenario,
                    "diff_url" | "diff_userinfo" | "diff_path" | "diff_query" | "diff_host"
                ) {
                    assert!(
                        stdout.contains("Webhook URL differs for repository r"),
                        "hidden URL changes must be explicit"
                    );
                    assert!(stdout.contains("redacted"));
                }
                if scenario == "diff_credentials" {
                    assert!(
                        stdout.contains("Redacted setting differs for repository r: vcs_password")
                    );
                }
                for mock in mocks {
                    mock.assert_async().await;
                }
            }
        }
    }
}

#[cfg(test)]
mod malformed_setting_output_tests {
    use super::*;
    const CHILD_API: &str = "GH_CONFIG_MALFORMED_TEST_API";
    const TEST: &str = "github::malformed_setting_output_tests::malformed_settings_refuse_without_credential_output_or_io";
    const CANARIES: [&str; 5] = [
        "SYNTHETIC_VALIDATION_PATH",
        "SYNTHETIC_VALIDATION_PASSWORD",
        "SYNTHETIC_VALIDATION_QUERY",
        "SYNTHETIC_VALIDATION_FRAGMENT",
        "SYNTHETIC_VALIDATION_TAG",
    ];
    const OPERATIONS: [&str; 8] = [
        "export-preview",
        "export-file",
        "diff-file",
        "sync-preview",
        "sync-apply",
        "security-file",
        "diff-snapshot",
        "security-snapshot",
    ];

    struct Case {
        key: &'static str,
        yaml: String,
        snapshot: bool,
    }
    fn cases() -> Vec<Case> {
        let url = format!(
            "https://user:{}@example.invalid/hooks/{}?signature={}#{}",
            CANARIES[1], CANARIES[0], CANARIES[2], CANARIES[3]
        );
        let scalar = serde_json::to_string(&url).expect("quoted URL");
        let object = json!({(CANARIES[0]):url});
        let values = [
            scalar.clone(),
            object.to_string(),
            json!([object, url]).to_string(),
            format!("!{} {scalar}", CANARIES[4]),
        ];
        let mut rows = Vec::new();
        for key in [
            "patterns_allowed",
            "enabled",
            "github_owned_allowed",
            "verified_allowed",
            "allowed_actions",
            "access_level",
            "private",
            "archived",
            "visibility",
        ] {
            for value in &values {
                rows.push(Case {
                    key,
                    yaml: format!("org: o\nrepos:\n- name: r\n  settings: {{{key}: {value}}}\n"),
                    snapshot: true,
                });
            }
        }
        for key in [
            "default_workflow_permissions",
            "can_approve_pull_request_reviews",
        ] {
            for value in &values {
                rows.push(Case {
                    key,
                    yaml: format!("org: o\nrepos:\n- name: r\n  settings: {{{key}: {value}}}\n"),
                    snapshot: true,
                });
                rows.push(Case {
                    key,
                    yaml: format!("org: o\nrepos:\n- name: r\n  actions: {{{key}: {value}}}\n"),
                    snapshot: false,
                });
                let sibling = if key == "default_workflow_permissions" {
                    "can_approve_pull_request_reviews: false"
                } else {
                    "default_workflow_permissions: read"
                };
                rows.push(Case {
                    key,
                    yaml: format!("org: o\nactions: {{{key}: {value}, {sibling}}}\n"),
                    snapshot: false,
                });
            }
        }
        for value in [&values[0], &values[2], &values[3]] {
            rows.push(Case {
                key: "settings",
                yaml: format!("org: o\nrepos:\n- name: r\n  settings: {value}\n"),
                snapshot: false,
            });
            rows.push(Case {
                key: "actions",
                yaml: format!("org: o\nrepos:\n- name: r\n  actions: {value}\n"),
                snapshot: false,
            });
            rows.push(Case {
                key: "actions",
                yaml: format!("org: o\nactions: {value}\n"),
                snapshot: false,
            });
        }
        rows.push(Case {
            key: "settings",
            yaml: format!("org: o\nrepos:\n- name: r\n  settings: {}\n", values[1]),
            snapshot: true,
        });
        rows.push(Case {
            key: "actions",
            yaml: format!("org: o\nrepos:\n- name: r\n  actions: {}\n", values[1]),
            snapshot: false,
        });
        rows.push(Case {
            key: "actions",
            yaml: format!("org: o\nactions: {}\n", values[1]),
            snapshot: false,
        });
        rows.push(Case {key:"default_workflow_permissions",yaml:format!("org: o\nrepos:\n- name: {scalar}\n  settings: {{default_workflow_permissions: {scalar}}}\n"),snapshot:true});
        for key in [
            "allows_public_repositories",
            "restricted_to_workflows",
            "selected_workflows",
            "name",
        ] {
            let defaults = [
                ("name", "Default"),
                ("allows_public_repositories", "false"),
                ("restricted_to_workflows", "false"),
                ("selected_workflows", "[]"),
            ]
            .into_iter()
            .filter(|(field, _)| *field != key)
            .map(|(field, value)| format!("{field}: {value}"))
            .collect::<Vec<_>>()
            .join(", ");
            for (index, value) in values.iter().enumerate() {
                if key == "name" && (index == 0 || index == 3) {
                    continue;
                }
                rows.push(Case {
                    key,
                    yaml: format!("org: o\nrunner_groups: [{{{defaults}, {key}: {value}}}]\n"),
                    snapshot: false,
                });
            }
        }
        for value in &values {
            rows.push(Case {
                key: "runner_groups",
                yaml: format!("org: o\nrunner_groups: {value}\n"),
                snapshot: false,
            });
            rows.push(Case {
                key: "runner_groups",
                yaml: format!("org: o\nrunner_groups: [{value}]\n"),
                snapshot: false,
            });
            for key in ["approval_policy", "self_hosted_runners"] {
                rows.push(Case { key: "actions", yaml: format!("org: o\nactions: {{default_workflow_permissions: read, can_approve_pull_request_reviews: false, {key}: {value}}}\n"), snapshot: false });
            }
        }
        let duplicate = serde_json::to_string(CANARIES[0]).expect("quoted duplicate key");
        for yaml in [
            format!(
                "org: o\nrepos: [{{name: r, settings: {{{duplicate}: true, {duplicate}: false}}}}]\n"
            ),
            format!("org: o\nrunner_groups: [{{{duplicate}: true, {duplicate}: false}}]\n"),
            format!("org: o\nactions: {{{duplicate}: true, {duplicate}: false}}\n"),
        ] {
            rows.push(Case {
                key: "invalid YAML",
                yaml,
                snapshot: false,
            });
        }
        rows
    }

    async fn child(api: String) {
        env_logger::try_init().expect("isolated logger");
        let mut client = GitHubClient {
            client: GitHubHttp::new("synthetic-validation-auth"),
            org: "o".into(),
            api_url: api,
        };
        let mut count = 0;
        for (index, case) in cases().into_iter().enumerate() {
            for operation in OPERATIONS {
                if operation.ends_with("snapshot") && !case.snapshot {
                    continue;
                }
                let file = tempfile::NamedTempFile::new().expect("file");
                std::fs::write(file.path(), &case.yaml).expect("write");
                let path = file.path().to_str().expect("path");
                let result = match operation {
                    "export-preview" => client.generate_config_and_write(path, true).await,
                    "export-file" => client.generate_config_and_write(path, false).await,
                    "diff-file" => client.diff(path).await.map(|_| ()),
                    "sync-preview" => client.sync(path, true).await,
                    "sync-apply" => client.sync(path, false).await,
                    "security-file" => client.diff_security(path).await.map(|_| ()),
                    _ => {
                        let raw: Config = serde_yaml::from_str(&case.yaml)
                            .expect("raw settings snapshot is representable");
                        if operation == "diff-snapshot" {
                            client.diff_config(&raw).await.map(|_| ())
                        } else {
                            client.diff_security_config(&raw).await.map(|_| ())
                        }
                    }
                };
                let error = result
                    .expect_err("malformed declaration must be refused")
                    .to_string();
                log::error!("case {index}/{operation}: {error}");
                assert!(
                    error.contains(case.key),
                    "useful setting context missing: {index}/{operation}: {error}"
                );
                assert_eq!(
                    std::fs::read_to_string(path).expect("source after refusal"),
                    case.yaml
                );
                count += 1;
            }
        }
        println!("CHECKED_VALIDATION_REFUSALS={count}");
    }

    #[test]
    fn valid_settings_and_unrelated_diagnostics_keep_their_behavior() {
        for (key, value) in [
            ("enabled", "true"),
            ("github_owned_allowed", "false"),
            ("verified_allowed", "true"),
            ("allowed_actions", "selected"),
            ("access_level", "enterprise"),
            ("patterns_allowed", "[z/*, a/*, z/*]"),
            ("private", "true"),
            ("archived", "false"),
            ("visibility", "private"),
        ] {
            let config = Config::from_yaml_str(
                &format!("org: o\nrepos: [{{name: r, settings: {{{key}: {value}}}}}]\n"),
                "valid controls",
            )
            .expect("supported setting");
            check_archived(&config).expect("archive shape");
            check_access_levels(&config).expect("settings shape");
            if key == "patterns_allowed" {
                assert_eq!(
                    actions::checked_actions_setting("r", key, &config.repos[0].settings[key])
                        .expect("normalization"),
                    serde_yaml::to_value(vec!["a/*", "z/*"]).expect("sorted unique")
                );
            }
        }
        for permissions in ["read", "write"] {
            for approval in [false, true] {
                let fields=format!("default_workflow_permissions: {permissions}, can_approve_pull_request_reviews: {approval}");
                let canonical = Config::from_yaml_str(
                    &format!("org: o\nrepos: [{{name: r, actions: {{{fields}}}}}]\n"),
                    "canonical",
                )
                .expect("canonical policy");
                let legacy = Config::from_yaml_str(
                    &format!("org: o\nrepos: [{{name: r, settings: {{{fields}}}}}]\n"),
                    "legacy",
                )
                .expect("legacy policy");
                assert_eq!(canonical.repos[0].actions, legacy.repos[0].actions);
                assert!(!legacy.repos[0]
                    .settings
                    .contains_key("default_workflow_permissions"));
            }
        }
        let error = Config::from_yaml_str("org: o\nteam: []\n", "unknown field control")
            .expect_err("unrelated unknown field refused")
            .to_string();
        assert!(error.contains("unknown field `team`") && error.contains("teams"));
        let error = Config::from_yaml_str(
            "org: o\nrepos: [{name: r, settings: {archive: true}}]\n",
            "settings typo",
        )
        .expect_err("unknown setting refused")
        .to_string();
        assert!(
            error.contains("repos[0].settings")
                && error.contains("unknown setting")
                && error.contains("archived")
        );
    }

    #[tokio::test]
    async fn malformed_settings_refuse_without_credential_output_or_io() {
        if let Ok(api) = std::env::var(CHILD_API) {
            child(api).await;
            return;
        }
        let expected: usize = cases()
            .iter()
            .map(|case| if case.snapshot { 8 } else { 6 })
            .sum();
        for level in [None, Some("debug"), Some("trace")] {
            let mut server = mockito::Server::new_async().await;
            let mut forbidden = Vec::new();
            for method in ["GET", "HEAD", "POST", "PATCH", "PUT", "DELETE"] {
                forbidden.push(
                    server
                        .mock(method, mockito::Matcher::Any)
                        .expect(0)
                        .create_async()
                        .await,
                );
            }
            let mut command =
                tokio::process::Command::new(std::env::current_exe().expect("test executable"));
            command
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(CHILD_API, server.url())
                .env_remove("GH_TOKEN")
                .env_remove("GITHUB_TOKEN");
            if let Some(level) = level {
                command.env("RUST_LOG", level);
            } else {
                command.env_remove("RUST_LOG");
            }
            let output = command
                .output()
                .await
                .expect("isolated validation subprocess");
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            for canary in CANARIES {
                assert!(
                    !combined.contains(canary),
                    "credential escaped in malformed refusal at {level:?}"
                );
            }
            assert!(
                output.status.success(),
                "validation cases failed at {level:?}: {combined}"
            );
            assert!(combined.contains(&format!("CHECKED_VALIDATION_REFUSALS={expected}")));
            for mock in forbidden {
                mock.assert_async().await;
            }
        }
    }
}
