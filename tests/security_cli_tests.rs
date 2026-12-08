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
