//! Shared checks for automated diff and the subsequent export. An earlier clean
//! diff is never evidence for the new observations used to write the file.
use super::*;
use serde_yaml::Value;

pub(super) fn normalize_policy(cfg: &mut Config) {
    if let Some(policy) = cfg
        .actions
        .as_mut()
        .and_then(|a| a.self_hosted_runners.as_mut())
    {
        for name in &mut policy.selected_repositories {
            name.make_ascii_lowercase();
        }
        policy.selected_repositories.sort();
    }
    if let Some(groups) = cfg.runner_groups.as_mut() {
        groups.sort_by(|a, b| a.name.cmp(&b.name));
        for group in groups {
            group.selected_workflows.sort();
        }
    }
}

const MERGE_FIELDS: [&str; 4] = [
    "allow_merge_commit",
    "allow_squash_merge",
    "allow_rebase_merge",
    ALLOW_AUTO_MERGE,
];

pub(super) fn retain_merge_settings(settings: &mut RepoSettings, declared: Option<&Repo>) {
    for key in MERGE_FIELDS {
        settings.remove(key);
        if let Some(value) = declared.and_then(|r| r.settings.get(key)) {
            settings.insert(key.to_owned(), value.clone());
        }
    }
}

// Check detail values before the reader compacts observed defaults.
pub(super) fn verify_merge_settings(
    name: &str,
    declared: Option<&Repo>,
    details: &RepoSettings,
    mode: ImportMode,
) -> AppResult<()> {
    if let Some(local) = declared {
        // Extensible settings are writable, but only a subset have an
        // authoritative reader and a corresponding export representation.
        for key in local.settings.keys() {
            if MERGE_FIELDS.contains(&key.as_str()) && !local.settings[key].is_bool() {
                return Err(AppError::Config(format!(
                    "Repo {name}: invalid merge setting"
                )));
            }
            if !MERGE_FIELDS.contains(&key.as_str())
                && key != ARCHIVED
                && !ACTIONS_SETTING_FIELDS.iter().any(|(field, _)| key == field)
            {
                return Err(AppError::Config(format!(
                    "Repo {name}: setting without a verified export representation blocks import"
                )));
            }
        }
        if !local.branch_protections.is_empty() {
            return Err(AppError::Config(format!(
                "Repo {name}: branch protections cannot be verified for import"
            )));
        }
    }
    if mode == ImportMode::PreserveMergeSettings {
        return Ok(());
    }
    for key in MERGE_FIELDS {
        match details.get(key) {
            Some(value) if value.is_bool() => {}
            None if !declared.is_some_and(|repo| repo.settings.contains_key(key)) => {}
            _ => {
                return Err(AppError::GitHubApi(format!(
                    "Repo {name}: incomplete or invalid {key} observation"
                )))
            }
        }
    }
    Ok(())
}

fn verify_required_checks(local: &Repo, live: &Repo) -> AppResult<()> {
    if local.required_checks.is_empty() {
        return Ok(());
    }
    for required in &local.required_checks {
        let matches = live.required_checks.iter().any(|check| {
            check.context == required.context
                && (required.app_id.is_none() || required.app_id == check.app_id)
        });
        if !matches {
            return Err(AppError::Config(format!(
                "Repo {}: required check missing or application pin changed",
                local.name
            )));
        }
    }
    for bypass in &live.required_checks_bypass {
        if !local.required_checks_bypass.iter().any(|allowed| {
            allowed.team == bypass.team
                && (allowed.mode == BypassMode::Always || allowed.mode == bypass.mode)
        }) {
            return Err(AppError::Config(format!(
                "Repo {}: broader required-check bypass blocks import",
                local.name
            )));
        }
    }
    Ok(())
}

fn verify_bypass_grants(source: &Config, live: &Config) -> AppResult<()> {
    let mut unreviewed = std::collections::BTreeSet::new();
    let writes = |a: &Assignment| matches!(a.permission.as_str(), "push" | "maintain" | "admin");
    for grant in live.assignments.iter().filter(|a| writes(a)) {
        let matches = |a: &Assignment| {
            grant.team.eq_ignore_ascii_case(&a.team) && grant.repo.eq_ignore_ascii_case(&a.repo)
        };
        let bypass = source.repos.iter().chain(&live.repos).any(|repo| {
            repo.name.eq_ignore_ascii_case(&grant.repo)
                && repo
                    .required_checks_bypass
                    .iter()
                    .any(|b| b.team.eq_ignore_ascii_case(&grant.team))
        });
        if bypass && !source.assignments.iter().any(|a| matches(a) && writes(a)) {
            unreviewed.insert(format!("{}/{}", grant.team, grant.repo));
        }
    }
    if !unreviewed.is_empty() {
        return Err(AppError::Config(format!(
            "Unreviewed write access for bypass teams blocks import: {}",
            unreviewed.into_iter().collect::<Vec<_>>().join(", ")
        )));
    }
    Ok(())
}

fn built_in(permission: &str) -> bool {
    matches!(
        permission,
        "admin" | "maintain" | "push" | "triage" | "pull"
    )
}

pub(super) fn verify_team_role(role: Option<&str>, level: Option<&str>) -> AppResult<()> {
    let Some(level) = level else {
        return Err(AppError::GitHubApi(
            "Missing team repository permission".into(),
        ));
    };
    let reported = match role {
        Some("read") => "pull",
        Some("write") => "push",
        Some(role) => role,
        None => {
            return Err(AppError::GitHubApi(
                "Missing exact team repository role".into(),
            ))
        }
    };
    if !built_in(reported) || reported != level {
        return Err(AppError::GitHubApi(
            "Custom or conflicting team repository role blocks import".into(),
        ));
    }
    Ok(())
}

impl GitHubClient {
    pub(super) async fn verified_import_snapshot(
        &self,
        source: &Config,
        mode: ImportMode,
    ) -> AppResult<UnfilteredConfig> {
        if !source.default_branch_protections.is_empty() {
            return Err(AppError::Config(
                "Default branch protections cannot be verified for import".into(),
            ));
        }
        let (plan, unmanaged, _, observations) = self.plan_actions_policy(source).await?;
        if !plan.is_empty() || !unmanaged.is_empty() {
            return Err(AppError::Config(
                "Actions security drift blocks import. Run diff --security-only for details."
                    .into(),
            ));
        }
        if !self.release_plan(source).await?.is_empty() {
            return Err(AppError::Config(
                "Release drift blocks import. Run diff --security-only for details.".into(),
            ));
        }

        let mut snapshot = self.read_import_inventory(Some(source), mode).await?;
        actions::merge_imported_repository_observations(
            &mut snapshot.repository_observations,
            observations,
        )?;
        if !snapshot.unread.is_empty() {
            return Err(AppError::GitHubApi(format!(
                "Unresolved live state blocks import: {}",
                snapshot.unread.join(", ")
            )));
        }
        // The full read can differ from preflight. Compare this snapshot as well.
        let mut intended = source.clone();
        normalize_policy(&mut intended);
        normalize_policy(&mut snapshot.config);
        if (intended.actions.is_some() && intended.actions != snapshot.config.actions)
            || intended.runner_groups != snapshot.config.runner_groups
        {
            return Err(AppError::Config(
                "Observed organization security drift blocks import".into(),
            ));
        }
        // An unmanaged default must stay unmanaged even if another field triggers export.
        if source.actions.is_none() {
            snapshot.config.actions = None;
        }
        let mut names = HashSet::new();
        for repo in &snapshot.config.repos {
            if !names.insert(repo.name.to_ascii_lowercase()) {
                return Err(AppError::GitHubApi(
                    "Duplicate repository in import inventory".into(),
                ));
            }
        }
        let bypass_teams: HashSet<_> = source
            .repos
            .iter()
            .chain(&snapshot.config.repos)
            .flat_map(|repo| &repo.required_checks_bypass)
            .map(|entry| entry.team.to_ascii_lowercase())
            .collect();
        if bypass_teams.iter().any(|name| {
            !source
                .teams
                .iter()
                .any(|team| team.name.eq_ignore_ascii_case(name))
        }) {
            return Err(AppError::Config(
                "External bypass team roster requires explicit owner review before import".into(),
            ));
        }
        for team in &source.teams {
            let live = snapshot
                .config
                .teams
                .iter()
                .find(|r| r.name.eq_ignore_ascii_case(&team.name))
                .ok_or_else(|| AppError::GitHubApi("Missing team in import inventory".into()))?;
            if bypass_teams.contains(&team.name.to_ascii_lowercase())
                && live.members.iter().any(|login| {
                    !team
                        .members
                        .iter()
                        .any(|member| member.eq_ignore_ascii_case(login))
                })
            {
                return Err(AppError::Config(
                    "Expanded bypass team roster blocks import".into(),
                ));
            }
        }
        for user in &source.users {
            if !snapshot
                .config
                .users
                .iter()
                .any(|r| r.login.eq_ignore_ascii_case(&user.login))
            {
                return Err(AppError::GitHubApi(
                    "Missing user in import inventory".into(),
                ));
            }
        }
        // Assignment targets need not have a repos[] entry. A scoped token
        // can hide one from both inventories without returning an error.
        for assignment in &source.assignments {
            if !built_in(&assignment.permission) {
                return Err(AppError::Config(
                    "Custom team repository role blocks import".into(),
                ));
            }
            if !names.contains(&assignment.repo.to_ascii_lowercase())
                || !snapshot
                    .config
                    .teams
                    .iter()
                    .any(|team| team.name.eq_ignore_ascii_case(&assignment.team))
            {
                return Err(AppError::GitHubApi(
                    "Missing assignment target in import inventory".into(),
                ));
            }
        }
        verify_bypass_grants(source, &snapshot.config)?;
        for local in &source.repos {
            let live = snapshot
                .config
                .repos
                .iter_mut()
                .find(|r| r.name == local.name)
                .ok_or_else(|| {
                    AppError::GitHubApi(format!(
                        "Repo {}: missing or renamed in import inventory",
                        local.name
                    ))
                })?;
            let observed = snapshot
                .access_observations
                .get(&local.name.to_ascii_lowercase());
            verify_required_checks(local, live)?;
            self.verify_import_actions(local, live, observed).await?;
        }
        Ok(snapshot)
    }

    async fn verify_import_actions(
        &self,
        local: &Repo,
        live: &mut Repo,
        access: Option<&Option<String>>,
    ) -> AppResult<()> {
        if live.actions != local.actions {
            return Err(AppError::Config(format!(
                "Repo {}: workflow permission drift blocks import",
                local.name
            )));
        }
        if !actions::has_actions_settings(local) {
            return Ok(());
        }
        let mut request = local.clone();
        let public = live.visibility.as_deref() == Some("public");
        // Reuse the authoritative access observation, including an explicit "none"
        // normally omitted from an export. Never substitute a retained declaration.
        if request.settings.contains_key(ACCESS_LEVEL) {
            if let Some(observed) = access {
                let level = observed.as_ref().ok_or_else(|| {
                    AppError::GitHubApi(format!("Repo {}: unread Actions access level", local.name))
                })?;
                request.settings.remove(ACCESS_LEVEL);
                live.settings
                    .insert(ACCESS_LEVEL.into(), Value::String(level.clone()));
            }
        }
        live.settings.extend(
            self.read_declared_actions_settings(
                &request,
                public,
                actions::ActionsSettingsRead::Verify,
            )
            .await?,
        );
        for (key, _) in ACTIONS_SETTING_FIELDS {
            if let Some(desired) = local.settings.get(key) {
                let normalized = actions::checked_actions_setting(&local.name, key, desired)?;
                if live.settings.get(key) != Some(&normalized) {
                    return Err(AppError::Config(format!(
                        "Repo {}: Actions drift in settings.{key} blocks import",
                        local.name
                    )));
                }
            }
        }
        Ok(())
    }
}
