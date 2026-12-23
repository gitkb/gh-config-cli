//! Opt-in release protection for existing private repositories.
use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseProtection {
    pub repository_id: u64,
    pub owner_id: u64,
    pub tag_ruleset: String,
    pub tag_prefix: String,
    pub environments: Vec<String>,
    pub branch: String,
    pub tag_pattern: String,
    pub oidc_subject: Vec<String>,
}

pub(crate) fn component(value: &str) -> bool {
    !value.is_empty()
        && !value.contains("..")
        && value != "."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl ReleaseProtection {
    pub(crate) fn validate(
        &self,
        org: &str,
        repo: &crate::config::Repo,
        index: usize,
    ) -> AppResult<()> {
        if self.repository_id == 0 || self.owner_id == 0 {
            return Err(AppError::Config(format!(
                "repos[{index}].release_protection requires positive IDs"
            )));
        }
        self.validate_declaration(org, repo, index)
    }

    pub(crate) fn validate_declaration(
        &self,
        org: &str,
        repo: &crate::config::Repo,
        index: usize,
    ) -> AppResult<()> {
        let mut names = HashSet::new();
        if !component(org)
            || !component(&repo.name)
            || repo.visibility.as_deref() != Some("private")
            || [
                "name",
                "new_owner",
                "visibility",
                "private",
                "use_default",
                "include_claim_keys",
                "archived",
            ]
            .iter()
            .any(|k| repo.settings.contains_key(*k))
            || self.tag_ruleset.trim().is_empty()
            || self.tag_ruleset.trim() != self.tag_ruleset
            || self.tag_ruleset.eq_ignore_ascii_case("Require CI")
            || self.tag_ruleset.chars().any(char::is_control)
            || !component(&self.tag_prefix)
            || !component(&self.branch)
            || self.tag_pattern != format!("{}*.*.*", self.tag_prefix)
            || self.environments.is_empty()
            || self.environments.len() > 100
            || self
                .environments
                .iter()
                .any(|n| !component(n) || !names.insert(n.to_ascii_lowercase()))
            || self.oidc_subject != ["repo", "context", "event_name", "workflow_ref"]
        {
            return Err(AppError::Config(format!("repos[{index}].release_protection requires an existing private repository, pinned IDs, separate version tag ruleset, distinct named environments, matching version pattern and ordered workflow subject. See README.")));
        }
        Ok(())
    }
}
