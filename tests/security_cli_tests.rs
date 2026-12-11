//! The scheduled security guard must distinguish drift from inability to verify.
use std::io::Write;
use std::process::Command;

fn guard(
    config: &str,
    token: Option<&str>,
    security_only: bool,
) -> std::io::Result<std::process::Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gh-config"));
    command.env_remove("GITHUB_TOKEN").args(["diff", config]);
    if let Some(token) = token {
        command.env("GITHUB_TOKEN", token);
    }
    if security_only {
        command.arg("--security-only");
    }
    command.output()
}

#[test]
fn security_guard_has_documented_exit_codes_and_no_api_dependency_when_unmanaged() {
    let mut config = tempfile::NamedTempFile::new().expect("config");
    writeln!(config, "org: example").expect("write");
    let path = config.path().to_str().expect("path").to_string();
    let matching = guard(&path, Some("test-token"), true).expect("run matching guard");
    assert_eq!(
        matching.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&matching.stderr)
    );
    assert!(String::from_utf8_lossy(&matching.stdout).contains("security policies match"));
    assert_eq!(
        guard(&path, None, true)
            .expect("run missing-token guard")
            .status
            .code(),
        Some(2)
    );
    // Use an invalid file with no API calls to check error-code compatibility.
    writeln!(config, "unknown_setting: true").expect("write invalid config");
    assert_eq!(
        guard(&path, Some("test-token"), true)
            .expect("run invalid-config guard")
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        guard(&path, Some("test-token"), false)
            .expect("run ordinary diff")
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn rename_publication_chain_fails_both_sync_and_security_guard_before_api_access() {
    let mut config = tempfile::NamedTempFile::new().expect("config");
    writeln!(config, "org: example\nactions:\n  default_workflow_permissions: write\n  can_approve_pull_request_reviews: true\n  self_hosted_runners: {{enabled_repositories: selected, selected_repositories: [source]}}\nrepos:\n- name: source\n  settings: {{name: SYNTHETIC_RENAME_SECRET}}\n- name: SYNTHETIC_RENAME_SECRET\n  settings: {{visibility: public}}\n").expect("write");
    let path = config.path().to_str().expect("path");
    let guard = guard(path, Some("test-token"), true).expect("run security guard");
    assert_eq!(guard.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&guard.stderr)
        .contains("repos[0].settings.name: rename target is also configured at repos[1]"));
    let sync = Command::new(env!("CARGO_BIN_EXE_gh-config"))
        .env("GITHUB_TOKEN", "test-token")
        .args(["sync", path, "--dry-run"])
        .output()
        .expect("run sync");
    assert_eq!(sync.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&guard.stderr).contains("SYNTHETIC_RENAME_SECRET"));
    assert!(!String::from_utf8_lossy(&sync.stderr).contains("SYNTHETIC_RENAME_SECRET"));
    assert!(String::from_utf8_lossy(&sync.stderr)
        .contains("repos[0].settings.name: rename target is also configured at repos[1]"));
}

#[test]
fn security_guard_validates_archive_values_before_api_access() {
    for (value, expected) in [("'false'", 2), ("false", 0), ("true", 0)] {
        let mut config = tempfile::NamedTempFile::new().expect("config");
        writeln!(
            config,
            "org: example\nrepos:\n- name: r\n  settings: {{archived: {value}}}"
        )
        .expect("write");
        let result = guard(
            config.path().to_str().expect("path"),
            Some("test-token"),
            true,
        )
        .expect("run guard");
        assert_eq!(
            result.status.code(),
            Some(expected),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[test]
fn security_guard_rejects_unknown_visibility_without_api_access() {
    for fragment in [
        "visibility: unknown",
        "visibility: false",
        "settings: {visibility: unknown}",
        "settings: {visibility: false}",
        "settings: {visibility: null}",
    ] {
        let mut config = tempfile::NamedTempFile::new().expect("config");
        writeln!(config, "org: example\nrepos:\n- name: r\n  {fragment}").expect("write");
        let result = guard(
            config.path().to_str().expect("path"),
            Some("test-token"),
            true,
        )
        .expect("run guard");
        assert_eq!(
            result.status.code(),
            Some(2),
            "{fragment}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[test]
fn duplicate_yaml_keys_never_echo_credentials_in_actual_cli_output() {
    const CANARY: &str = "SYNTHETIC_CLI_YAML_DUPLICATE_CREDENTIAL";
    for text in [
        format!("org: o\nrunner_groups: [{{{CANARY}: true, {CANARY}: false}}]\n"),
        format!("org: o\nrepos: [{{name: r, settings: {{{CANARY}: true, {CANARY}: false}}}}]\n"),
    ] {
        for level in [None, Some("debug"), Some("trace")] {
            for security_only in [false, true] {
                let config = tempfile::NamedTempFile::new().expect("config");
                std::fs::write(config.path(), &text).expect("malformed file");
                let path = config.path().to_str().expect("path");
                let mut command = Command::new(env!("CARGO_BIN_EXE_gh-config"));
                command
                    .env_remove("GH_TOKEN")
                    .env_remove("RUST_LOG")
                    .env("GITHUB_TOKEN", "synthetic-yaml-auth")
                    .args(["diff", path]);
                if security_only {
                    command.arg("--security-only");
                }
                if let Some(level) = level {
                    command.env("RUST_LOG", level);
                }
                let output = command.output().expect("actual CLI");
                assert_eq!(
                    output.status.code(),
                    Some(if security_only { 2 } else { 1 })
                );
                let combined = format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(!combined.contains(CANARY));
                assert!(
                    combined.contains(path)
                        && combined.contains("invalid YAML")
                        && combined.contains("line ")
                        && combined.contains("column ")
                );
                assert_eq!(
                    std::fs::read_to_string(config.path()).expect("unchanged"),
                    text
                );
            }
        }
    }
}
