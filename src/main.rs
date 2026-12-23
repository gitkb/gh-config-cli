use clap::{Parser, Subcommand};
use gh_config::config::Config;
use gh_config::error::{self, AppResult};
use gh_config::github::{GitHubClient, ImportMode};
use gh_config::github_app;
use log::{error, info};
use std::process;

#[derive(Parser, Debug)]
#[command(version, about = "Manage GitHub org settings declaratively")]
struct Args {
    /// GitHub Personal Access Token
    #[arg(short, long, env = "GITHUB_TOKEN")]
    token: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Register a GitHub App using a versioned manifest and browser approval
    App {
        #[command(subcommand)]
        command: AppCommand,
    },
    #[command(flatten)]
    Org(OrgCommand),
}

/// Commands that read or change an organization and need a token.
#[derive(Subcommand, Debug)]
enum OrgCommand {
    /// Discover release identities and create a sibling .lock.yaml file for review
    Lock { config: String },
    /// Show a line-numbered diff between GitHub state and local config file
    Diff {
        /// Path to the config file
        config: String,
        /// Check only declared Actions security policies (exit 0 match, 1 drift, 2 error)
        #[arg(long)]
        security_only: bool,
        /// Full diff for automated import. Exit 2 on security drift or verification failure.
        #[arg(long, conflicts_with = "security_only")]
        for_import: bool,
        /// Leave all merge switches under owner review when Contents write is unavailable
        #[arg(long, requires = "for_import")]
        preserve_merge_settings: bool,
    },
    /// Sync local config to GitHub
    Sync {
        /// Path to the config file
        config: String,
        /// Dry run mode (no changes applied, only validation)
        #[arg(long)]
        dry_run: bool,
    },
    /// Generate config from a GitHub org and write to file
    SyncFromOrg {
        /// Require complete inventory and matching security controls on this export
        #[arg(long)]
        verified: bool,
        /// Leave all merge switches under owner review when Contents write is unavailable
        #[arg(long, requires = "verified")]
        preserve_merge_settings: bool,
        /// Path to the config file
        config: String,
        /// Dry run mode (no changes applied, only validation)
        #[arg(long)]
        dry_run: bool,
        /// GitHub organization name to sync from
        #[arg(long)]
        org: String,
    },
}

#[derive(Subcommand, Debug)]
enum AppCommand {
    /// Check a manifest without authenticating or creating an App
    Validate {
        #[arg(long)]
        manifest: std::path::PathBuf,
    },
    /// Start the official manifest flow; approve the org-owned App in your browser
    Create {
        #[arg(long)]
        org: String,
        #[arg(long)]
        manifest: std::path::PathBuf,
        /// New private directory outside Git for the generated credentials (Unix only)
        #[arg(long)]
        credentials_dir: std::path::PathBuf,
    },
}

#[tokio::main]
async fn main() {
    env_logger::init();
    let args = Args::parse();
    let separate_errors = matches!(&args.command, Command::Org(
        OrgCommand::Diff { security_only: true, .. } | OrgCommand::Diff { for_import: true, .. }
    ));
    match run(args).await {
        Ok(false) => process::exit(0), // No diffs or successful sync/sync-from-org
        Ok(true) => {
            info!("Exiting with code 1 due to differences found.");
            process::exit(1); // Diffs found
        }
        Err(e) => {
            error!("Application error: {}", e);
            process::exit(if separate_errors { 2 } else { 1 }); // Error occurred
        }
    }
}

async fn run(args: Args) -> AppResult<bool> {
    match args.command {
        Command::App { command } => run_app(command)
            .await
            .map(|()| false)
            .map_err(|e| error::AppError::GitHubApi(e.to_string())),
        Command::Org(command) => {
            let token = args
                .token
                .as_deref()
                .filter(|token| !token.trim().is_empty())
                .ok_or_else(|| {
                    error::AppError::GitHubApi(
                        "Set GITHUB_TOKEN or --token for organization sync commands".into(),
                    )
                })?;
            run_org(token, command).await
        }
    }
}

async fn run_app(command: AppCommand) -> anyhow::Result<()> {
    match command {
        AppCommand::Validate { manifest } => {
            github_app::load_manifest(&manifest)?;
            println!("App manifest is valid");
        }
        AppCommand::Create {
            org,
            manifest,
            credentials_dir,
        } => {
            let app = github_app::create(&org, &manifest, &credentials_dir).await?;
            println!("Created {} (App ID {})", app.slug, app.id);
            println!(
                "Install: https://github.com/apps/{}/installations/new",
                app.slug
            );
            println!(
                "Credentials saved privately in {}",
                credentials_dir.display()
            );
        }
    }
    Ok(())
}

/// Returns whether differences were found (only `diff` reports any).
async fn run_org(token: &str, command: OrgCommand) -> AppResult<bool> {
    match command {
        OrgCommand::Lock { config } => {
            let path = GitHubClient::lock_release_identities(token, &config).await?;
            report_lock(std::io::stdout().lock(), &path)?;
            Ok(false)
        }
        OrgCommand::Diff { config, security_only, for_import, preserve_merge_settings } => {
            info!("Starting gh-config-cli with command: diff, config: {}", config);
            let snapshot = Config::from_file_with_defaults(&config, None)?;
            if snapshot.org.trim().is_empty() {
                return Err(error::AppError::Config("Missing or empty org in configuration".into()));
            }
            let client = GitHubClient::new(token, &snapshot.org);
            if security_only {
                client.diff_security_config(&snapshot).await
            } else if preserve_merge_settings {
                client.diff_with_mode(&snapshot, ImportMode::PreserveMergeSettings).await
            } else if for_import {
                client.diff_for_import(&snapshot).await
            } else {
                client.diff_config(&snapshot).await
            }
        }
        OrgCommand::Sync { config, dry_run } => {
            info!("Starting gh-config-cli with command: sync, config: {}", config);
            client_for_config(token, &config)?
                .sync_with_release_token(&config, dry_run, std::env::var_os("GH_CONFIG_RELEASE_TOKEN").as_deref())
                .await?;
            Ok(false)
        }
        OrgCommand::SyncFromOrg {
            verified,
            preserve_merge_settings,
            config,
            dry_run,
            org,
        } => {
            info!(
                "Starting gh-config-cli with command: sync-from-org, config: {}",
                config
            );
            let mode = if preserve_merge_settings { ImportMode::PreserveMergeSettings }
                else if verified { ImportMode::Verified } else { ImportMode::Ordinary };
            GitHubClient::new(token, &org)
                .export_config(&config, dry_run, mode)
                .await?;
            Ok(false)
        }
    }
}

/// A client for the org named in the config file, which must name one.
fn client_for_config(token: &str, config_path: &str) -> AppResult<GitHubClient> {
    let config = Config::from_file_with_defaults(config_path, None)?;
    if config.org.trim().is_empty() {
        error!(
            "Configuration file '{}' is missing the required 'org' key or its value is empty.",
            config_path
        );
        return Err(error::AppError::GitHubApi(
            "Missing or empty 'org' key in configuration file.".to_string(),
        ));
    }
    Ok(GitHubClient::new(token, &config.org))
}

fn report_lock(mut out: impl std::io::Write, path: &std::path::Path) -> AppResult<()> {
    writeln!(out, "Review and commit {} alongside the configuration.", path.display())
        .and_then(|()| out.flush())
        .map_err(|e| error::AppError::Io(std::io::Error::new(e.kind(),
            format!("Lock already published at {} but status output failed: {e}", path.display()))))
}

#[test]
fn failed_status_identifies_published_lock() {
    let error = report_lock(&mut [][..], std::path::Path::new("config.lock.yaml")).unwrap_err();
    assert!(error.to_string().contains("already published at config.lock.yaml"));
}
