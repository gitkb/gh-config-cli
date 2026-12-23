//! Reconcile additive controls. Never delete a rule or replace custom trust on ambiguity.
use super::*;
use crate::release::ReleaseProtection;
use serde_json::Value;

pub(super) struct Change {
    method: Method,
    path: String,
    body: Value,
}

impl Change {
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

impl GitHubClient {
    async fn release_read(&self, path: &str) -> AppResult<Value> {
        Ok(self
            .get(&format!("{}{path}", self.api_url))
            .await?
            .json()
            .await?)
    }

    pub(super) async fn release_plan(&self, config: &Config) -> AppResult<Vec<Change>> {
        let mut plan = Vec::new();
        for repo in &config.repos {
            let Some(policy) = &repo.release_protection else {
                continue;
            };
            policy.validate(&config.org, repo)?;
            if self.org != config.org {
                return Err(AppError::Config("Release organization mismatch".into()));
            }
            let full = format!("{}/{}", self.org, repo.name);
            let base = format!("/repos/{full}");
            let conflict = |what: &str| {
                AppError::GitHubApi(format!("Repo {full}: review conflicting or unreadable {what} before syncing release protections"))
            };
            let detail = self.release_read(&base).await?;
            if detail["full_name"] != full
                || detail["id"] != policy.repository_id
                || detail["owner"]["id"] != policy.owner_id
                || detail["visibility"] != "private"
                || detail["private"] != true
                || detail["archived"] != false
            {
                return Err(conflict("repository identity, visibility or archive state"));
            }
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
                let rules = actual["rules"]
                    .as_array_mut()
                    .ok_or_else(|| conflict("tag rules"))?;
                rules.sort_by_key(|r| r["type"].to_string());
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

    pub(super) async fn sync_release(&self, config: &Config, dry_run: bool) -> AppResult<()> {
        let plan = self.release_plan(config).await?;
        if plan.is_empty() {
            return Ok(());
        }
        for change in plan {
            if dry_run {
                println!("[Dry Run] Would {}", change.describe());
                continue;
            }
            info!("Applying {}", change.describe());
            let url = format!("{}{}", self.api_url, change.path);
            if change.method == Method::PUT {
                self.send_put(&url, Some(change.body)).await?
            } else {
                self.send_post(&url, change.body).await?
            }
        }
        if !dry_run && !self.release_plan(config).await?.is_empty() {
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
        get(
            &mut s,
            "/orgs/o/repos?type=all&per_page=100",
            json!([detail]),
        )
        .await;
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
            get(&mut s, "/repos/o/app/rulesets/2", rule).await;
        }
        get(&mut s, "/repos/o/app/rulesets?per_page=100", rules).await;
        let envs = if empty {
            json!({"total_count":0,"environments":[]})
        } else {
            json!({"total_count":2,"environments":[{"name":"signing"},{"name":"test"}]})
        };
        get(&mut s, "/repos/o/app/environments?per_page=100", envs).await;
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
            get(
                &mut s,
                &format!("{path}/deployment-branch-policies?per_page=100"),
                refs,
            )
            .await;
        }
        let mut subject = json!({"use_default":false,"include_claim_keys":["repo","context","event_name","workflow_ref"]});
        if empty {
            subject = json!({"use_default":true})
        }
        if conflict == "subject" {
            subject = json!({"use_default":false,"include_claim_keys":["repo"]})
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
            writes.push(
                server
                    .mock(change.method.as_str(), change.path.as_str())
                    .match_body(Matcher::Json(change.body))
                    .expect(1)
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
        for key in ["actors", "policy", "extra", "page", "subject"] {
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
