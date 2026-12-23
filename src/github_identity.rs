//! Only explicit adoption discovers identities. All other commands consume a reviewed snapshot.
use super::{release, GitHubClient};
use crate::config::{read_config_yaml, Config};
use crate::error::{AppError, AppResult};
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

fn checked_lock_path(path: &str) -> AppResult<PathBuf> {
    // Win32 strips trailing periods and spaces from ordinary path components.
    #[cfg(windows)]
    if path.ends_with(['.', ' ']) {
        return Err(AppError::Config(
            "Use a config path without trailing periods or spaces".into(),
        ));
    }
    // Resolve Unix symlinks and Windows DOS names alike. A first export
    // may not have a file yet, but a broken symlink is not a new config.
    match std::fs::canonicalize(path) {
        Ok(full) => return Ok(lock_path(full)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if Path::new(path).is_symlink() {
                return Err(invalid());
            }
        }
        Err(e) => {
            return Err(AppError::Config(format!(
                "Cannot resolve config {path}: {e}"
            )))
        }
    }
    Ok(lock_path(path))
}

fn lock_path(path: impl AsRef<Path>) -> PathBuf {
    let path = path.as_ref();
    // Path::extension treats a lone leading dot as part of the stem.
    if let Some(name) = path
        .file_name()
        .filter(|name| name.eq_ignore_ascii_case(".yaml"))
    {
        let mut sibling = std::ffi::OsString::from(".lock");
        sibling.push(name);
        return path.with_file_name(sibling);
    }
    if let Some(ext) = path
        .extension()
        .filter(|ext| ext.eq_ignore_ascii_case("yaml"))
    {
        let mut suffix = std::ffi::OsString::from("lock.");
        suffix.push(ext);
        return path.with_extension(suffix);
    }
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    name.into()
}

fn plain_keys(value: &Value) -> AppResult<()> {
    let Value::Mapping(fields) = value else {
        return Err(invalid());
    };
    if fields.keys().any(|key| !matches!(key, Value::String(_))) {
        return Err(invalid());
    }
    Ok(())
}

// A tagged YAML key can decode as a field identifier without matching a raw string lookup.
fn check_config_keys(config: &Value) -> AppResult<()> {
    plain_keys(config)?;
    for repo in config["repos"].as_sequence().ok_or_else(invalid)? {
        plain_keys(repo)?;
        if !repo["release_protection"].is_null() {
            plain_keys(&repo["release_protection"])?;
        }
    }
    Ok(())
}

pub(crate) fn prepare_discovery(config: &mut Value) -> AppResult<()> {
    check_config_keys(config)?;
    for repo in config
        .get_mut("repos")
        .and_then(Value::as_sequence_mut)
        .ok_or_else(invalid)?
    {
        if repo["release_protection"].is_null() {
            continue;
        }
        let fields = repo["release_protection"]
            .as_mapping_mut()
            .ok_or_else(invalid)?;
        // Zero is reserved for unresolved IDs. Ordinary validation and planning reject it.
        for key in ["repository_id", "owner_id"] {
            if fields.insert(key.into(), 0u64.into()).is_some() {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn publish(target: &Path, yaml: &str) -> AppResult<()> {
    let mut temp = tempfile::NamedTempFile::new_in(target.parent().unwrap_or(Path::new(".")))?;
    temp.write_all(yaml.as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(target)
        .map_err(|e| AppError::Io(e.error))?;
    Ok(())
}

impl IdentityLock {
    pub(crate) fn load(path: &str) -> AppResult<Option<Self>> {
        let path = checked_lock_path(path)?;
        let label = path.to_string_lossy();
        let io_error = |e: std::io::Error| AppError::Config(format!("Cannot read {label}: {e}"));
        let file = match File::open(&path) {
            Ok(file) => file,
            // A valid config name may already be at the filesystem component limit.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidFilename
                ) =>
            {
                return Ok(None)
            }
            Err(e) => return Err(io_error(e)),
        };
        let value = read_config_yaml(file, &label).map_err(|err| match err {
            AppError::Io(e) => io_error(e),
            other => other,
        })?;
        plain_keys(&value)?;
        plain_keys(&value["repositories"])?;
        serde_yaml::from_value(value)
            .map(Some)
            .map_err(|_| AppError::Config(format!("{label}: invalid release identity lock schema")))
    }

    pub(crate) fn bind(&self, config: &mut Value) -> AppResult<()> {
        check_config_keys(config)?;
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
        let config = Config::for_discovery(raw, path)?;
        super::check_archived(&config)?;
        super::check_access_levels(&config)?;
        Self::new(token, &config.org)
            .create_identity_lock(config, path)
            .await
    }

    async fn create_identity_lock(&self, mut config: Config, path: &str) -> AppResult<PathBuf> {
        let target = checked_lock_path(path)?;
        if target.try_exists()? {
            return Err(AppError::Config(
                "Identity lock already exists. Review a new candidate in a separate directory."
                    .into(),
            ));
        }
        let mut repositories = BTreeMap::new();
        let mut ids = HashSet::new();
        let mut owner = None;
        for repo in &mut config.repos {
            let Some(policy) = &mut repo.release_protection else {
                continue;
            };
            let name = &repo.name;
            let detail = self.get_repo_settings(name).await?;
            let id = detail
                .get("id")
                .and_then(Value::as_u64)
                .ok_or_else(invalid)?;
            let account = detail.get("owner").ok_or_else(invalid)?;
            let owner_id = account["id"].as_u64().ok_or_else(invalid)?;
            if id == 0
                || owner_id == 0
                || !ids.insert(id)
                || account["login"].as_str() != Some(&self.org)
                || account["type"].as_str() != Some("Organization")
                || owner.replace(owner_id).is_some_and(|old| old != owner_id)
            {
                return Err(invalid());
            }
            policy.repository_id = id;
            policy.owner_id = owner_id;
            release::verify_detail(self, name, policy, &detail)?;
            repositories.insert(name.to_owned(), id);
        }
        let lock = IdentityLock {
            org: self.org.clone(),
            owner_id: owner.ok_or_else(invalid)?,
            repositories,
        };
        publish(&target, &serde_yaml::to_string(&lock)?)?;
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

    #[cfg(windows)]
    #[test]
    fn win32_aliases_cannot_select_a_second_lock() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("settings-configuration.yaml");
        fs::write(&file, input()).unwrap();
        let expected = dir
            .path()
            .canonicalize()
            .unwrap()
            .join("settings-configuration.lock.yaml");
        assert_eq!(checked_lock_path(file.to_str().unwrap()).unwrap(), expected);
        for alias in ["settings.yaml.", "settings.yaml ", "settings.yaml. "] {
            assert!(checked_lock_path(alias).is_err());
            assert!(IdentityLock::load(alias).is_err());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_uses_the_target_lock_and_never_republishes() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.yaml");
        let alias = dir.path().join("current.yml");
        std::os::unix::fs::symlink("config.yaml", &alias).unwrap();
        let path = alias.to_str().unwrap();
        assert!(checked_lock_path(path).is_err());
        fs::write(&target, input()).unwrap();
        let lock = dir.path().join("config.lock.yaml");
        fs::write(&lock, LOCK).unwrap();
        let config = Config::from_file_with_defaults(path, None).unwrap();
        assert_eq!(
            config.repos[0]
                .release_protection
                .as_ref()
                .unwrap()
                .repository_id,
            42
        );
        let error = GitHubClient::lock_release_identities("unused", path)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("already exists"));
        assert!(!dir.path().join("current.yml.lock").exists());
        assert_eq!(fs::read_to_string(lock).unwrap(), LOCK);
    }

    #[cfg(unix)]
    #[test]
    fn resolved_parent_preserves_native_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let native = dir.path().join(std::ffi::OsStr::from_bytes(&[0xff]));
        let target = native.join("config.YaMl");
        assert_eq!(lock_path(&target), native.join("config.lock.YaMl"));
        // APFS rejects non-UTF-8 directory entries. Exercise real path resolution on Linux.
        #[cfg(target_os = "linux")]
        {
            fs::create_dir(&native).unwrap();
            fs::write(&target, "org: o").unwrap();
            let alias = dir.path().join("config.yaml");
            std::os::unix::fs::symlink(target, &alias).unwrap();
            assert_eq!(
                checked_lock_path(alias.to_str().unwrap()).unwrap(),
                native.canonicalize().unwrap().join("config.lock.YaMl")
            );
        }
    }

    #[test]
    fn lock_preserves_yaml_extension_case() {
        for ext in ["YAML", "yaml", "Yaml"] {
            assert_eq!(
                lock_path(format!(".{ext}")),
                PathBuf::from(format!(".lock.{ext}"))
            );
            assert_eq!(
                lock_path(format!("a.{ext}")),
                PathBuf::from(format!("a.lock.{ext}"))
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ordinary_input_near_filename_limit_does_not_require_a_companion() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(format!("{}.yaml", "a".repeat(246)));
        let path = file.to_str().unwrap();
        fs::write(path, CONFIG).unwrap();
        Config::from_file_with_defaults(path, None).unwrap();
        fs::write(path, input()).unwrap();
        assert!(Config::from_file_with_defaults(path, None).is_err());
    }

    #[test]
    fn companion_paths_are_distinct_and_publication_never_clobbers() {
        let dir = tempfile::tempdir().unwrap();
        let names = [
            "settings.yaml",
            "settings.yml",
            "settings",
            "settings.lock.yaml",
        ];
        for name in names {
            let config = dir.path().join(name);
            let target = lock_path(config.to_str().unwrap());
            publish(&target, LOCK).unwrap();
            assert!(publish(&target, "other").is_err());
            assert_eq!(fs::read_to_string(target).unwrap(), LOCK);
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), names.len());
    }

    #[test]
    fn lock_read_failures_identify_the_file_without_yaml_values() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        let path = config.to_str().unwrap();
        let lock = lock_path(path);
        fs::create_dir(&lock).unwrap();
        let error = IdentityLock::load(path).err().unwrap().to_string();
        assert!(error.contains("Cannot read") && error.contains("config.lock.yaml"));
        fs::remove_dir(&lock).unwrap();
        fs::write(&lock, "private-canary: [").unwrap();
        let error = IdentityLock::load(path).err().unwrap().to_string();
        assert!(
            error.contains("config.lock.yaml: invalid YAML") && !error.contains("private-canary")
        );
    }

    #[test]
    fn reject_tagged_identifier_keys_before_binding_or_discovery() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        let path = config.to_str().unwrap();
        fs::write(lock_path(path), format!("{LOCK}  !tag app: 99\n")).unwrap();
        assert!(IdentityLock::load(path).is_err());
        fs::write(lock_path(path), LOCK).unwrap();
        for bad in [
            input().replace("repos:", "!tag repos:"),
            input().replace("release_protection:", "!tag release_protection:"),
            input().replace("tag_ruleset:", "!tag tag_ruleset:"),
        ] {
            fs::write(path, &bad).unwrap();
            assert!(Config::from_file_with_defaults(path, None).is_err());
            assert!(Config::for_discovery(serde_yaml::from_str(&bad).unwrap(), path).is_err());
        }
    }

    #[tokio::test]
    async fn malformed_discovery_fails_locally_before_network_access() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        let path = config.to_str().unwrap();
        fs::write(path, format!("{}unknown_top_level: true\n", input())).unwrap();
        let error = GitHubClient::lock_release_identities("unused", path)
            .await
            .unwrap_err();
        assert!(matches!(error, AppError::Config(_)));
        assert!(error.to_string().contains("unknown_top_level"));
        for (settings, expected) in [
            ("enabled: 'true'", "settings.enabled"),
            ("archived: 'true'", "release_protection"),
        ] {
            fs::write(
                path,
                input().replace(
                    "  visibility:",
                    &format!("  settings: {{{settings}}}\n  visibility:"),
                ),
            )
            .unwrap();
            let error = GitHubClient::lock_release_identities("unused", path)
                .await
                .unwrap_err();
            assert!(matches!(error, AppError::Config(_)));
            assert!(error.to_string().contains(expected), "{error}");
        }
        assert!(!lock_path(path).exists());
    }

    #[test]
    fn lock_required_exact_and_unambiguous() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.yml");
        let path = path.to_str().unwrap();
        let load = || Config::from_file_with_defaults(path, None);
        fs::write(path, input()).unwrap();
        assert!(load().is_err());
        let lock = dir.path().join("settings.yml.lock");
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
        let raw = || Config::for_discovery(serde_yaml::from_str(&input()).unwrap(), path).unwrap();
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
            .create_identity_lock(
                Config::for_discovery(serde_yaml::from_str(&input()).unwrap(), path).unwrap(),
                path
            )
            .await
            .is_err());
        assert!(!lock_path(path).exists());
    }
}
