//! Only explicit adoption discovers identities. All other commands consume a reviewed snapshot.
use super::{release, GitHubClient};
use crate::config::{read_config_yaml, Config};
use crate::error::{AppError, AppResult};
use crate::release::component;
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentityLock {
    org: String,
    owner_id: u64,
    repositories: BTreeMap<String, u64>,
}

fn invalid() -> AppError {
    AppError::Config("Release identity lock must match the organization and every protected repository exactly. Omit both inline IDs when using a lock. Review identity changes separately.".into())
}

fn lock_path(path: &str) -> PathBuf {
    Path::new(path).with_extension("lock.yaml")
}

impl IdentityLock {
    pub(crate) fn load(path: &str) -> AppResult<Option<Self>> {
        let path = lock_path(path);
        if !path.try_exists().map_err(|_| invalid())? {
            return Ok(None);
        }
        // Decode via Value first so duplicate repository keys cannot silently replace a pin.
        let value: Value = serde_yaml::from_reader(File::open(path).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        serde_yaml::from_value(value)
            .map(Some)
            .map_err(|_| invalid())
    }

    pub(crate) fn bind(&self, config: &mut Value) -> AppResult<()> {
        if config["org"].as_str() != Some(&self.org)
            || self.owner_id == 0
            || self.repositories.is_empty()
        {
            return Err(invalid());
        }
        let mut used = HashSet::new();
        for repo in config
            .get_mut("repos")
            .and_then(Value::as_sequence_mut)
            .ok_or_else(invalid)?
        {
            if repo["release_protection"].is_null() {
                continue;
            }
            let name = repo["name"].as_str().ok_or_else(invalid)?;
            let id = *self.repositories.get(name).ok_or_else(invalid)?;
            let fields = repo["release_protection"]
                .as_mapping_mut()
                .ok_or_else(invalid)?;
            if id == 0
                || !used.insert(id)
                || fields.contains_key("repository_id")
                || fields.contains_key("owner_id")
            {
                return Err(invalid());
            }
            fields.insert("repository_id".into(), id.into());
            fields.insert("owner_id".into(), self.owner_id.into());
        }
        if used.len() != self.repositories.len() {
            return Err(invalid());
        }
        Ok(())
    }
}

pub(super) fn omit_pins(value: &mut Value) -> AppResult<()> {
    let fields = value.as_mapping_mut().ok_or_else(invalid)?;
    fields.remove("repository_id").ok_or_else(invalid)?;
    fields.remove("owner_id").ok_or_else(invalid)?;
    Ok(())
}

pub(super) fn omit_preview_pins(display: &mut Value) -> AppResult<()> {
    for repo in display
        .get_mut("repos")
        .and_then(Value::as_sequence_mut)
        .ok_or_else(invalid)?
    {
        if !repo["release_protection"].is_null() {
            omit_pins(&mut repo["release_protection"])?;
        }
    }
    Ok(())
}

pub(super) fn validate_export(
    text: &str,
    path: &str,
    lock: Option<&IdentityLock>,
) -> AppResult<Config> {
    let Some(lock) = lock else {
        return Config::from_yaml_str(text, path);
    };
    let mut value = read_config_yaml(text.as_bytes(), path)?;
    lock.bind(&mut value)?;
    Config::from_value(value, path)
}

impl GitHubClient {
    /// Read the declared repositories and create a new local lock without modifying GitHub.
    pub async fn lock_release_identities(token: &str, path: &str) -> AppResult<PathBuf> {
        let raw = read_config_yaml(File::open(path)?, path)?;
        let org = raw["org"]
            .as_str()
            .filter(|org| component(org))
            .ok_or_else(invalid)?;
        Self::new(token, org).create_identity_lock(raw, path).await
    }

    async fn create_identity_lock(&self, mut raw: Value, path: &str) -> AppResult<PathBuf> {
        let target = lock_path(path);
        if target.try_exists()? {
            return Err(AppError::Config(
                "Identity lock already exists. Review a new candidate in a separate directory."
                    .into(),
            ));
        }
        let mut repositories = BTreeMap::new();
        let mut details = BTreeMap::new();
        let mut owner = None;
        for repo in raw["repos"].as_sequence().ok_or_else(invalid)? {
            if repo["release_protection"].is_null() {
                continue;
            }
            let name = repo["name"]
                .as_str()
                .filter(|s| component(s))
                .ok_or_else(invalid)?;
            let detail = self.get_repo_settings(name).await?;
            let id = detail
                .get("id")
                .and_then(Value::as_u64)
                .ok_or_else(invalid)?;
            let account = detail.get("owner").ok_or_else(invalid)?;
            let owner_id = account["id"].as_u64().ok_or_else(invalid)?;
            if account["login"].as_str() != Some(&self.org)
                || account["type"].as_str() != Some("Organization")
                || owner.replace(owner_id).is_some_and(|old| old != owner_id)
            {
                return Err(invalid());
            }
            repositories.insert(name.to_owned(), id);
            details.insert(name.to_owned(), detail);
        }
        let lock = IdentityLock {
            org: self.org.clone(),
            owner_id: owner.ok_or_else(invalid)?,
            repositories,
        };
        lock.bind(&mut raw)?;
        let config = Config::from_value(raw, path)?;
        for repo in &config.repos {
            if let Some(policy) = &repo.release_protection {
                release::verify_detail(
                    self,
                    &repo.name,
                    policy,
                    details.get(&repo.name).ok_or_else(invalid)?,
                )?;
            }
        }
        let yaml = serde_yaml::to_string(&lock)?;
        File::create_new(&target)?.write_all(yaml.as_bytes())?;
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::release::tests::CONFIG;
    use serde_json::json;
    use std::fs;

    fn input() -> String {
        CONFIG.replace("    repository_id: 42\n    owner_id: 12\n", "")
    }

    const LOCK: &str = "org: o\nowner_id: 12\nrepositories:\n  app: 42\n";

    #[test]
    fn lock_required_exact_and_unambiguous() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.yml");
        let path = path.to_str().unwrap();
        let load = || Config::from_file_with_defaults(path, None);
        fs::write(path, input()).unwrap();
        assert!(load().is_err());
        let lock = dir.path().join("settings.lock.yaml");
        for invalid in [
            LOCK.replace("o\n", "O\n"),
            LOCK.replace("app", "APP"),
            LOCK.replace("42", "0"),
            LOCK.replace("12", "0"),
            format!("{LOCK}  other: 99\n"),
            format!("{LOCK}  app: 43\n"),
            format!("{LOCK}private-canary: true\n"),
            "invalid: [".into(),
        ] {
            fs::write(&lock, invalid).unwrap();
            assert!(!load().unwrap_err().to_string().contains("private-canary"));
        }
        fs::write(&lock, LOCK).unwrap();
        assert_eq!(
            load().unwrap().repos[0]
                .release_protection
                .as_ref()
                .unwrap()
                .repository_id,
            42
        );
        for mixed in [
            CONFIG.to_owned(),
            CONFIG.replace("    owner_id: 12\n", ""),
            "org: o\nrepos: []".into(),
        ] {
            fs::write(path, mixed).unwrap();
            assert!(load().is_err());
        }
    }

    #[test]
    fn multiple_protected_repos_share_an_owner_and_require_distinct_ids() {
        let other = input().replace("name: app", "name: other");
        let yaml = format!(
            "{}- name: other{}",
            input(),
            other.split_once("- name: other").unwrap().1
        );
        let lock: IdentityLock = serde_yaml::from_str(&format!("{LOCK}  other: 43\n")).unwrap();
        let config = validate_export(&yaml, "test", Some(&lock)).unwrap();
        let mut preview = serde_yaml::to_value(config).unwrap();
        omit_preview_pins(&mut preview).unwrap();
        for repo in preview["repos"].as_sequence().unwrap() {
            assert!(repo["release_protection"].get("repository_id").is_none());
            assert!(repo["release_protection"].get("owner_id").is_none());
        }
        let duplicate: IdentityLock =
            serde_yaml::from_str(&format!("{LOCK}  other: 42\n")).unwrap();
        assert!(validate_export(&yaml, "test", Some(&duplicate)).is_err());
    }

    #[tokio::test]
    async fn discovery_is_explicit_and_does_not_repin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let path = path.to_str().unwrap();
        let mut server = mockito::Server::new_async().await;
        let mut client = GitHubClient::new("test", "o");
        client.api_url = server.url();
        let detail = json!({"id":42, "name":"app", "full_name":"o/app", "private":true, "archived":false, "visibility":"private", "owner":{"id":12,"login":"o","type":"Organization"}});
        let get = server
            .mock("GET", "/repos/o/app")
            .with_body(detail.to_string())
            .expect(1)
            .create_async()
            .await;
        let raw = || serde_yaml::from_str(&input()).unwrap();
        fs::write(path, input()).unwrap();
        let target = client.create_identity_lock(raw(), path).await.unwrap();
        assert!(client.create_identity_lock(raw(), path).await.is_err());
        assert_eq!(fs::read_to_string(target).unwrap(), LOCK);
        assert_eq!(fs::read_to_string(path).unwrap(), input());
        get.assert_async().await;
        let config = Config::from_file_with_defaults(path, None).unwrap();
        for drift in [
            json!({"id":43,"name":"app"}),
            json!({"id":42,"name":"app","owner":{"id":13}}),
        ] {
            assert!(release::check_release_inventory(&config, &[drift]).is_err());
        }
    }

    #[tokio::test]
    async fn discovery_refuses_conflicting_live_identity_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let path = path.to_str().unwrap();
        let mut server = mockito::Server::new_async().await;
        let mut client = GitHubClient::new("test", "o");
        client.api_url = server.url();
        let detail = json!({"id":42, "name":"app", "full_name":"other/app", "private":true, "archived":false, "visibility":"private", "owner":{"id":12,"login":"o","type":"Organization"}});
        let _get = server
            .mock("GET", "/repos/o/app")
            .with_body(detail.to_string())
            .create_async()
            .await;
        assert!(client
            .create_identity_lock(serde_yaml::from_str(&input()).unwrap(), path)
            .await
            .is_err());
        assert!(!lock_path(path).exists());
    }
}
