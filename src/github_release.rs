//! Reconcile additive controls. Never delete a rule or replace custom trust on ambiguity.
use super::*;
use crate::release::ReleaseProtection;
use serde_json::Value;

pub(super) fn release_token(raw: Option<&std::ffi::OsStr>) -> AppResult<Option<&str>> {
    raw.map(|v| {
        v.to_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_graphic()))
            .ok_or_else(|| AppError::Config("Invalid GH_CONFIG_RELEASE_TOKEN".into()))
    })
    .transpose()
}

#[derive(PartialEq)]
pub(super) struct Change {
    method: Method,
    path: String,
    body: Value,
}

impl Change {
    fn subject(&self) -> bool {
        self.path.ends_with("/actions/oidc/customization/sub")
    }

    pub(super) fn describe(&self) -> String {
        format!("{} {} {}", self.method, self.path, self.body)
    }
}

fn ruleset(p: &ReleaseProtection) -> Value {
    json!({"name":p.tag_ruleset,"target":"tag","enforcement":"active",
        "conditions":{"ref_name":{"include":[format!("refs/tags/{}*",p.tag_prefix)],"exclude":[]}},
        "rules":[{"type":"creation"},{"type":"update"},{"type":"deletion"}],
        "bypass_actors":[{"actor_type":"OrganizationAdmin","actor_id":null,"bypass_mode":"always"}]})
}

fn checked_list<'a>(data: &'a Value, key: &str) -> AppResult<&'a Vec<Value>> {
    data[key]
        .as_array()
        .filter(|items| data["total_count"].as_u64() == Some(items.len() as u64))
        .ok_or_else(|| {
            AppError::GitHubApi(format!(
                "Incomplete or malformed {key} inventory. Review pagination before syncing."
            ))
        })
}

pub(super) fn check_release_inventory(source: &Config, inventory: &[Value]) -> AppResult<()> {
    for repo in &source.repos {
        let Some(pin) = &repo.release_protection else {
            continue;
        };
        let mut matches = inventory.iter().filter(|v| {
            v["id"] == pin.repository_id
                || v["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(&repo.name))
        });
        let Some(row) = matches.next() else {
            return Err(AppError::GitHubApi(
                "Missing release repository in inventory. Review the declaration.".into(),
            ));
        };
        if matches.next().is_some()
            || row["name"] != repo.name
            || row.get("id").is_some_and(|id| id != pin.repository_id)
            || row
                .get("full_name")
                .is_some_and(|v| v != &format!("{}/{}", source.org, repo.name))
            || row
                .get("owner")
                .is_some_and(|owner| owner["id"] != pin.owner_id)
        {
            return Err(AppError::GitHubApi(
                "Release repository renamed or replaced. Review the migration before continuing."
                    .into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_detail(
    client: &GitHubClient,
    name: &str,
    policy: &ReleaseProtection,
    detail: &RepoSettings,
) -> AppResult<()> {
    client.verify_repository_detail_identity(name, Some(policy.repository_id), detail)?;
    if detail.get("name").and_then(|v| v.as_str()) != Some(name)
        || detail.get("full_name").and_then(|v| v.as_str())
            != Some(format!("{}/{name}", client.org).as_str())
        || detail
            .get("owner")
            .and_then(|v| v.get("id"))
            .and_then(|v| v.as_u64())
            != Some(policy.owner_id)
        || detail.get("visibility").and_then(|v| v.as_str()) != Some("private")
        || detail.get("private").and_then(|v| v.as_bool()) != Some(true)
        || detail.get("archived").and_then(|v| v.as_bool()) != Some(false)
    {
        return Err(AppError::GitHubApi(
            "Conflicting release repository identity, visibility or archive state".into(),
        ));
    }
    Ok(())
}

fn partial<T>(result: AppResult<T>, phase: &str) -> AppResult<T> {
    result.inspect_err(|_| eprintln!("Release {phase} failed. Changes may be partial. Inspect live controls and the OIDC subject before retrying sync."))
}

impl GitHubClient {
    async fn release_read(&self, path: &str) -> AppResult<Value> {
        let response = self.get(&format!("{}{path}", self.api_url)).await?;
        if next_page(response.headers())?.is_some() {
            return Err(AppError::GitHubApi(
                "Incomplete release inventory. Review pagination before syncing.".into(),
            ));
        }
        Ok(response.json().await?)
    }

    pub(super) async fn release_plan(&self, config: &Config) -> AppResult<Vec<Change>> {
        let mut plan = Vec::new();
        for (index, repo) in config.repos.iter().enumerate() {
            let Some(policy) = &repo.release_protection else {
                continue;
            };
            policy.validate(&config.org, repo, index)?;
            if self.org != config.org {
                return Err(AppError::Config("Release organization mismatch".into()));
            }
            let full = format!("{}/{}", self.org, repo.name);
            let base = format!("/repos/{full}");
            let conflict = |what: &str| {
                AppError::GitHubApi(format!("Repo {full}: review conflicting or unreadable {what} before syncing release protections"))
            };
            let detail = self.get_repo_settings(&repo.name).await?;
            verify_detail(self, &repo.name, policy, &detail)?;
            let path = format!("{base}/rulesets");
            let all: Vec<Value> = self
                .get_all(&format!("{}{path}?per_page=100", self.api_url))
                .await?;
            let mut matched = None;
            for item in all {
                let name = item["name"]
                    .as_str()
                    .ok_or_else(|| conflict("tag ruleset name"))?;
                if name.eq_ignore_ascii_case(&policy.tag_ruleset) {
                    if matched.is_some() {
                        return Err(conflict("duplicate ruleset names"));
                    }
                    matched = Some(item["id"].as_u64().ok_or_else(|| conflict("ruleset id"))?);
                }
            }
            let expected = ruleset(policy);
            if let Some(id) = matched {
                let mut actual = self.release_read(&format!("{path}/{id}")).await?;
                let rules = actual
                    .get_mut("rules")
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| conflict("tag rules"))?;
                rules.sort_by_key(|r| r["type"].to_string());
                // GitHub represents the sole organization administrator actor
                // with either null or 1. Its type and mode still have to match.
                if let Some([actor]) = actual
                    .get_mut("bypass_actors")
                    .and_then(Value::as_array_mut)
                    .map(Vec::as_mut_slice)
                {
                    if actor["actor_type"] == "OrganizationAdmin"
                        && actor["bypass_mode"] == "always"
                        && actor["actor_id"] == 1
                    {
                        actor["actor_id"] = Value::Null;
                    }
                }
                let mut desired = expected;
                desired["rules"]
                    .as_array_mut()
                    .ok_or_else(|| conflict("tag rules"))?
                    .sort_by_key(|r| r["type"].to_string());
                if actual["source_type"] != "Repository"
                    || actual["source"] != full
                    || actual["id"] != id
                    || [
                        "name",
                        "target",
                        "enforcement",
                        "conditions",
                        "rules",
                        "bypass_actors",
                    ]
                    .iter()
                    .any(|k| actual[*k] != desired[*k])
                {
                    return Err(conflict("version tag ruleset"));
                }
            } else {
                plan.push(Change {
                    method: Method::POST,
                    path,
                    body: expected,
                });
            }
            let list = self
                .release_read(&format!("{base}/environments?per_page=100"))
                .await?;
            let mut names = HashSet::new();
            for entry in checked_list(&list, "environments")? {
                let name = entry["name"]
                    .as_str()
                    .ok_or_else(|| conflict("environment name"))?;
                if !names.insert(name.to_ascii_lowercase()) {
                    return Err(conflict("duplicate environments"));
                }
            }
            for name in &policy.environments {
                let path = format!("{base}/environments/{name}");
                let refs = format!("{path}/deployment-branch-policies");
                let mut missing = vec![
                    json!({"type":"branch","name":policy.branch}),
                    json!({"type":"tag","name":policy.tag_pattern}),
                ];
                let desired = json!({"protected_branches":false,"custom_branch_policies":true});
                if names.contains(&name.to_ascii_lowercase()) {
                    let env = self.release_read(&path).await?;
                    if env["name"] != *name || env["deployment_branch_policy"] != desired {
                        return Err(conflict(&format!("{name} deployment protections")));
                    }
                    let live = self.release_read(&format!("{refs}?per_page=100")).await?;
                    for r in checked_list(&live, "branch_policies")? {
                        let i = missing
                            .iter()
                            .position(|v| v["name"] == r["name"] && v["type"] == r["type"])
                            .ok_or_else(|| conflict(&format!("{name} deployment refs")))?;
                        missing.remove(i);
                    }
                } else {
                    plan.push(Change {
                        method: Method::PUT,
                        path,
                        body: json!({"deployment_branch_policy":desired}),
                    });
                }
                for body in missing {
                    plan.push(Change {
                        method: Method::POST,
                        path: refs.clone(),
                        body,
                    });
                }
            }
            let path = format!("{base}/actions/oidc/customization/sub");
            let live = self.release_read(&path).await?;
            if live
                .get("use_immutable_subject")
                .is_some_and(|v| v != false)
                || live
                    .get("sub_claim_prefix")
                    .is_some_and(|v| v != &format!("repo:{full}"))
            {
                return Err(conflict("OIDC subject prefix"));
            }
            let subject = json!({"use_default":false,"include_claim_keys":policy.oidc_subject});
            match live["use_default"].as_bool() {
                Some(true) => plan.push(Change {
                    method: Method::PUT,
                    path,
                    body: subject,
                }),
                Some(false) if live["include_claim_keys"] == subject["include_claim_keys"] => {}
                _ => return Err(conflict("OIDC subject")),
            }
        }
        Ok(plan)
    }

    async fn write_release(&self, change: Change) -> AppResult<()> {
        info!("Applying {}", change.describe());
        let url = format!("{}{}", self.api_url, change.path);
        if change.method == Method::PUT {
            self.send_put(&url, Some(change.body)).await
        } else {
            self.send_post(&url, change.body).await
        }
    }

    pub(super) async fn sync_release(&self, config: &Config, dry_run: bool) -> AppResult<()> {
        let plan = self.release_plan(config).await?;
        if plan.is_empty() {
            return Ok(());
        }
        let (subjects, controls): (Vec<_>, Vec<_>) = plan.into_iter().partition(Change::subject);
        if dry_run {
            for change in controls.iter().chain(&subjects) {
                println!("[Dry Run] Would {}", change.describe());
            }
            return Ok(());
        }
        for change in controls {
            partial(
                self.write_release(change).await,
                "control write before subject activation",
            )?;
        }
        if !subjects.is_empty() {
            // A successful response alone cannot establish effective enforcement.
            // Do not activate any subject if prerequisites are missing or new
            // changes appeared after the initial plan.
            let fresh = partial(
                self.release_plan(config).await,
                "prerequisite verification before subject activation",
            )?;
            if fresh.iter().any(|change| !subjects.contains(change)) {
                return Err(AppError::GitHubApi("Release prerequisites did not converge. Inspect partial changes before retrying. OIDC updates withheld.".into()));
            }
            for change in fresh {
                partial(self.write_release(change).await, "OIDC subject write")?;
            }
        }
        if !partial(
            self.release_plan(config).await,
            "final verification after apply",
        )?
        .is_empty()
        {
            return Err(AppError::GitHubApi(
                "Release protections did not converge. Inspect the partial changes and rerun sync."
                    .into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use mockito::{Matcher, Server, ServerGuard};

    pub(in crate::github) const CONFIG: &str = r#"org: o
repos:
- name: app
  visibility: private
  release_protection:
    repository_id: 42
    owner_id: 12
    tag_ruleset: Release tags
    tag_prefix: v
    branch: main
    tag_pattern: v*.*.*
    environments: [test, signing]
    oidc_subject: [repo, context, event_name, workflow_ref]
"#;
    fn config() -> Config {
        Config::from_yaml_str(CONFIG, "test").unwrap()
    }

    async fn get(s: &mut ServerGuard, path: &str, body: Value) {
        s.mock("GET", path)
            .with_body(body.to_string())
            .create_async()
            .await;
    }

    async fn fixture(empty: bool, conflict: &str) -> (ServerGuard, GitHubClient) {
        let mut s = Server::new_async().await;
        let mut c = GitHubClient::new("test", "o");
        c.api_url = s.url();
        let detail = json!({"name":"app","full_name":"o/app","id":42,"owner":{"id":12},"private":true,"visibility":"private","archived":false});
        let mut inventory = vec![detail.clone()];
        match conflict {
            "inventory" => {
                inventory[0]["private"] = json!(false);
                inventory[0]["visibility"] = json!("public");
            }
            "owner" => inventory[0]["owner"]["id"] = json!(99),
            "full_name" => inventory[0]["full_name"] = json!("other/app"),
            "mixed" => inventory.push(json!({"id":7,"name":"second","private":true,"visibility":"private","archived":false})),
            _=>{}
        }
        get(
            &mut s,
            "/orgs/o/repos?type=all&per_page=100",
            json!(inventory),
        )
        .await;
        let mut detail = detail;
        if conflict == "detail" {
            detail["name"] = json!("other");
        }
        get(&mut s, "/repos/o/app", detail).await;
        let mut rules = json!([{"name":"Require CI","id":1}]);
        if !empty {
            rules
                .as_array_mut()
                .unwrap()
                .push(json!({"name":"Release tags","id":2}));
            let mut rule = ruleset(config().repos[0].release_protection.as_ref().unwrap());
            rule["id"] = json!(2);
            rule["source"] = json!("o/app");
            rule["source_type"] = json!("Repository");
            rule["rules"].as_array_mut().unwrap().reverse();
            if conflict == "actors" {
                rule["bypass_actors"] = json!([])
            }
            if conflict == "malformed" {
                rule = json!([])
            }
            if conflict == "numeric" {
                rule["bypass_actors"][0]["actor_id"] = json!(1)
            }
            get(&mut s, "/repos/o/app/rulesets/2", rule).await;
        }
        if conflict == "verify-error" {
            s.mock("GET", "/repos/o/app/rulesets?per_page=100")
                .expect(1)
                .with_body("[]")
                .create_async()
                .await;
            s.mock("GET", "/repos/o/app/rulesets?per_page=100")
                .with_status(403)
                .with_body("{}")
                .create_async()
                .await;
        } else {
            get(&mut s, "/repos/o/app/rulesets?per_page=100", rules).await;
        }
        let envs = if empty {
            json!({"total_count":0,"environments":[]})
        } else {
            json!({"total_count":2,"environments":[{"name":"signing"},{"name":"test"}]})
        };
        let path = "/repos/o/app/environments?per_page=100";
        if conflict == "continuation" {
            s.mock("GET", path)
                .with_header("link", "</more>; rel=\"next\"")
                .with_body(envs.to_string())
                .create_async()
                .await;
        } else {
            get(&mut s, path, envs).await;
        }
        for name in ["test", "signing"] {
            let path = format!("/repos/o/app/environments/{name}");
            let mut env = json!({"name":name,"deployment_branch_policy":{"custom_branch_policies":true,"protected_branches":false}});
            if conflict == "policy" {
                env["deployment_branch_policy"] = Value::Null
            }
            get(&mut s, &path, env).await;
            let mut refs = json!({"total_count":2,"branch_policies":[{"name":"v*.*.*","type":"tag"},{"name":"main","type":"branch"}]});
            if conflict == "extra" {
                refs["branch_policies"][0]["name"] = json!("*")
            }
            if conflict == "page" {
                refs["total_count"] = json!(3)
            }
            let endpoint = format!("{path}/deployment-branch-policies?per_page=100");
            if conflict == "link" {
                s.mock("GET", endpoint.as_str())
                    .with_header("link", "</more>")
                    .with_body(refs.to_string())
                    .create_async()
                    .await;
            } else {
                get(&mut s, &endpoint, refs).await;
            }
        }
        let mut subject = json!({"use_default":false,"include_claim_keys":["repo","context","event_name","workflow_ref"]});
        if empty {
            subject = json!({"use_default":true})
        }
        if conflict == "subject" {
            subject = json!({"use_default":false,"include_claim_keys":["repo"]})
        }
        if conflict == "verify-error" {
            subject = json!({"use_default":true})
        }
        if conflict == "activate" {
            s.mock("GET", "/repos/o/app/actions/oidc/customization/sub")
                .expect(2)
                .with_body(json!({"use_default":true}).to_string())
                .create_async()
                .await;
        }
        get(
            &mut s,
            "/repos/o/app/actions/oidc/customization/sub",
            subject,
        )
        .await;
        (s, c)
    }

    #[tokio::test]
    async fn adopts_matching_state_and_checks_security_in_a_single_repo() {
        let (_server, client) = fixture(false, "").await;
        assert!(!client.diff_security_config(&config()).await.unwrap());
        client.sync_release(&config(), false).await.unwrap();
    }

    #[tokio::test]
    async fn failed_read_after_acknowledged_rule_preserves_error_and_withholds_subject() {
        let (mut server, client) = fixture(false, "verify-error").await;
        let rule = server
            .mock("POST", "/repos/o/app/rulesets")
            .expect(1)
            .with_status(201)
            .with_body("{}")
            .create_async()
            .await;
        let never = server
            .mock("PUT", "/repos/o/app/actions/oidc/customization/sub")
            .expect(0)
            .create_async()
            .await;
        let error = client.sync_release(&config(), false).await.unwrap_err();
        assert!(
            matches!(
                error,
                AppError::GitHubResponse {
                    status: reqwest::StatusCode::FORBIDDEN,
                    ..
                }
            ),
            "{error}"
        );
        rule.assert_async().await;
        never.assert_async().await;
    }

    #[tokio::test]
    async fn activates_subject_once_with_verified_controls_and_reads_back() {
        let (mut server, client) = fixture(false, "activate").await;
        let write = server.mock("PUT","/repos/o/app/actions/oidc/customization/sub")
            .match_body(Matcher::Json(json!({"use_default":false,"include_claim_keys":["repo","context","event_name","workflow_ref"]})))
            .expect(1).with_status(200).with_body("{}").create_async().await;
        client.sync_release(&config(), false).await.unwrap();
        client.sync_release(&config(), false).await.unwrap();
        write.assert_async().await;
    }

    #[tokio::test]
    async fn automated_import_stops_on_release_drift_and_verification_errors() {
        let (_s, client) = fixture(true, "").await;
        let err = client.diff_for_import(&config()).await.unwrap_err();
        assert!(err.to_string().contains("Release drift blocks import"), "{err}");
        let (_s, client) = fixture(false, "detail").await;
        assert!(client.diff_for_import(&config()).await.is_err());
    }

    #[tokio::test]
    async fn missing_controls_are_planned_before_subject_and_partial_apply_fails() {
        let (mut server, client) = fixture(true, "").await;
        let plan = client.release_plan(&config()).await.unwrap();
        assert_eq!(plan.len(), 8);
        assert!(plan[0].path.ends_with("/rulesets"));
        assert!(plan[7].path.ends_with("/actions/oidc/customization/sub"));
        assert!(client.diff_security_config(&config()).await.unwrap());
        client.sync_release(&config(), true).await.unwrap();
        let mut writes = Vec::new();
        for change in plan {
            let expected = usize::from(!change.subject());
            writes.push(
                server
                    .mock(change.method.as_str(), change.path.as_str())
                    .match_body(Matcher::Json(change.body))
                    .expect(expected)
                    .with_status(200)
                    .with_body("{}")
                    .create_async()
                    .await,
            );
        }
        // The server acknowledged writes but kept returning the original state.
        let err = client.sync_release(&config(), false).await.unwrap_err();
        assert!(err.to_string().contains("did not converge"), "{err}");
        for write in writes {
            write.assert_async().await
        }
    }

    #[tokio::test]
    async fn conflicting_live_state_never_writes() {
        for key in [
            "actors",
            "policy",
            "extra",
            "page",
            "subject",
            "malformed",
            "detail",
            "link",
            "continuation",
        ] {
            let (mut server, client) = fixture(key == "subject", key).await;
            let never = server
                .mock("POST", "/repos/o/app/rulesets")
                .expect(0)
                .create_async()
                .await;
            assert!(
                client.sync_release(&config(), false).await.is_err(),
                "{key}"
            );
            never.assert_async().await;
        }
        let (_server, client) = fixture(false, "").await;
        let replaced = Config::from_yaml_str(&CONFIG.replace("42", "43"), "test").unwrap();
        assert!(client.release_plan(&replaced).await.is_err());
    }

    #[tokio::test]
    async fn mixed_diff_reconciles_other_managed_repository_identity() {
        let (mut s, client) = fixture(false, "mixed").await;
        let workflow =
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false});
        get(
            &mut s,
            "/orgs/o/actions/permissions/workflow",
            workflow.clone(),
        )
        .await;
        get(&mut s, "/orgs/o/teams?per_page=100", json!([])).await;
        get(&mut s, "/orgs/o/members?per_page=100", json!([])).await;
        let other = json!({"name":"second","full_name":"o/second","id":8,"private":true,"visibility":"private","archived":false});
        get(&mut s,"/orgs/o/repos?per_page=100",json!([{"id":42,"name":"app","private":true,"visibility":"private","archived":false},other])).await;
        get(
            &mut s,
            "/repos/o/second/actions/permissions/workflow",
            workflow,
        )
        .await;
        get(&mut s, "/repos/o/second", other).await;
        for name in ["app", "second"] {
            get(
                &mut s,
                &format!("/repos/o/{name}/hooks?per_page=100"),
                json!([]),
            )
            .await;
            get(
                &mut s,
                &format!("/repos/o/{name}/actions/permissions/access"),
                json!({"access_level":"none"}),
            )
            .await;
            get(
                &mut s,
                &format!("/repos/o/{name}/rulesets?includes_parents=false&per_page=100"),
                json!([]),
            )
            .await;
        }
        let text=format!("{CONFIG}- name: second\n  visibility: private\n  actions: {{default_workflow_permissions: read}}\n");
        let parsed = Config::from_yaml_str(&text, "mixed").unwrap();
        let err = client.diff_config(&parsed).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("second: policy observation differs"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn ordinary_diff_refuses_a_second_inventory_with_a_replacement_id() {
        let (mut s, client) = fixture(false, "").await;
        get(
            &mut s,
            "/orgs/o/actions/permissions/workflow",
            json!({"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}),
        )
        .await;
        get(&mut s, "/orgs/o/teams?per_page=100", json!([])).await;
        get(
            &mut s,
            "/orgs/o/repos?per_page=100",
            json!([{"name":"app","id":43,"private":true,"visibility":"private"}]),
        )
        .await;
        let err = client.diff_config(&config()).await.unwrap_err();
        assert!(err.to_string().contains("renamed or replaced"), "{err}");
    }

    #[tokio::test]
    async fn numeric_admin_matches_and_inconsistent_inventory_blocks_sync_and_diff() {
        let (_server, client) = fixture(false, "numeric").await;
        assert!(!client.diff_security_config(&config()).await.unwrap());
        for conflict in ["inventory", "owner", "full_name"] {
            let (mut server, mut client) = fixture(true, conflict).await;
            let never = server
                .mock("POST", "/repos/o/app/rulesets")
                .expect(0)
                .create_async()
                .await;
            let file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(file.path(), CONFIG).unwrap();
            assert!(client
                .sync(file.path().to_str().unwrap(), false)
                .await
                .is_err());
            assert!(client.diff_security_config(&config()).await.is_err());
            assert!(client.diff_config(&config()).await.is_err());
            never.assert_async().await;
        }
    }

    #[tokio::test]
    async fn settings_alias_cannot_target_release_identity() {
        for settings in [
            "archived: true",
            "name: moved",
            "use_default: true",
            "include_claim_keys: [repo]",
        ] {
            let (mut server, client) = fixture(false, "").await;
            get(&mut server,"/repos/o/old",json!({"name":"app","full_name":"o/app","id":42,"private":true,"visibility":"private","archived":false})).await;
            let text =
                format!("{CONFIG}- name: old\n  visibility: private\n  settings: {{{settings}}}\n");
            let parsed = Config::from_yaml_str(&text, "test").unwrap();
            let err = client.diff_security_config(&parsed).await.unwrap_err();
            assert!(
                err.to_string().contains("same canonical repository"),
                "{err}"
            );
        }
    }

    #[test]
    fn safe_validation_and_credential_errors() {
        for text in [
            CONFIG.replace("42", "private-canary"),
            CONFIG.replace("name: app", "name: private-canary/invalid"),
            CONFIG.replace("owner_id", "private-canary"),
        ] {
            let error = Config::from_yaml_str(&text, "test")
                .unwrap_err()
                .to_string();
            assert!(
                !error.contains("private-canary") && error.contains("repos[0].release_protection"),
                "{error}"
            );
        }
        assert_eq!(release_token(None).unwrap(), None);
        assert_eq!(
            release_token(Some("scoped".as_ref())).unwrap(),
            Some("scoped")
        );
        for token in ["", "private-canary\n"] {
            let err = release_token(Some(token.as_ref())).unwrap_err();
            assert!(!err.to_string().contains("private-canary"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert!(release_token(Some(std::ffi::OsStr::from_bytes(&[255]))).is_err());
        }
    }

    #[test]
    fn refuses_invalid_or_ambiguous_declarations() {
        for (from, to) in [
            ("signing", "TEST"),
            ("signing", "../x"),
            ("event_name, workflow_ref", "workflow_ref, event_name"),
            ("private", "public"),
            ("Release tags", "Require CI"),
            ("v*.*.*", "'*'"),
            ("42", "0"),
            (
                "  visibility:",
                "  settings: {use_default: true}\n  visibility:",
            ),
        ] {
            assert!(
                Config::from_yaml_str(&CONFIG.replace(from, to), "test").is_err(),
                "{from}"
            );
        }
    }
}
