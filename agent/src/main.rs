//! Runs periodic outbound mTLS heartbeat, telemetry, diagnostics, gated execution, and self-update.

use std::process::ExitCode;

use honjo_agent::collector::{build_heartbeat_payload, collect_telemetry_snapshot};
use honjo_agent::config::AgentConfig;
use honjo_agent::contracts::PolledJob;
use honjo_agent::diagnostics::execute_diagnostic_task;
use honjo_agent::execution::execute_execution_bundle;
use honjo_agent::self_update::{
    apply_signed_update, reconcile_pending_update, run_health_check, UpdateOutcome,
};
use honjo_agent::time::now_unix_seconds;
use honjo_agent::transport::MtlsHubClient;
use tokio::time::{interval, MissedTickBehavior};

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let config = match AgentConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("[honjo-agent] invalid configuration: {err}");
            return ExitCode::FAILURE;
        }
    };

    // `--health-check` is the post-restart probe invoked by the self-updater.
    let health_check_mode = std::env::args().any(|arg| arg == "--health-check");
    let client = match MtlsHubClient::from_config(&config) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("[honjo-agent] mTLS initialization error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if health_check_mode {
        eprintln!("[honjo-agent] health-check ok (version {AGENT_VERSION})");
        return ExitCode::SUCCESS;
    }

    // If a previous self-update left a pending marker, verify the new binary or roll back.
    if config.install_dir.join(".update-pending.json").exists() {
        match reconcile_pending_update(&config.install_dir, run_health_check) {
            Ok(UpdateOutcome::Applied { version }) => {
                eprintln!("[honjo-agent] pending update {version} confirmed healthy");
            }
            Ok(UpdateOutcome::RolledBack { reason }) => {
                eprintln!("[honjo-agent] update rolled back: {reason}; restarting previous binary");
                return ExitCode::FAILURE;
            }
            Err(err) => {
                eprintln!("[honjo-agent] pending update reconciliation error: {err}");
            }
        }
    }

    if config.run_once {
        return run_single_cycle(&config, &client).await;
    }

    let mut heartbeat_ticker = interval(config.heartbeat_interval);
    heartbeat_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut telemetry_ticker = interval(config.telemetry_interval);
    telemetry_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut poll_ticker = interval(config.poll_interval);
    poll_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("[honjo-agent] received shutdown signal");
                break;
            }
            _ = heartbeat_ticker.tick() => {
                match heartbeat_and_maybe_update(&config, &client).await {
                    Ok(true) => return ExitCode::SUCCESS,
                    Ok(false) => {}
                    Err(err) => eprintln!("[honjo-agent] heartbeat error: {err}"),
                }
            }
            _ = telemetry_ticker.tick() => {
                let snapshot = collect_telemetry_snapshot(&config.fs_root, AGENT_VERSION);
                if let Err(err) = client.send_telemetry(&snapshot).await {
                    eprintln!("[honjo-agent] telemetry error: {err}");
                }
            }
            _ = poll_ticker.tick() => {
                if let Err(err) = poll_and_process_job(&config, &client).await {
                    eprintln!("[honjo-agent] job poll error: {err}");
                }
            }
        }
    }

    ExitCode::SUCCESS
}

async fn run_single_cycle(config: &AgentConfig, client: &MtlsHubClient) -> ExitCode {
    match heartbeat_and_maybe_update(config, client).await {
        Ok(true) => return ExitCode::SUCCESS,
        Ok(false) => {}
        Err(err) => {
            eprintln!("[honjo-agent] heartbeat failed: {err}");
            return ExitCode::FAILURE;
        }
    }

    let snapshot = collect_telemetry_snapshot(&config.fs_root, AGENT_VERSION);
    if let Err(err) = client.send_telemetry(&snapshot).await {
        eprintln!("[honjo-agent] telemetry failed: {err}");
        return ExitCode::FAILURE;
    }

    if let Err(err) = poll_and_process_job(config, client).await {
        eprintln!("[honjo-agent] job poll failed: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

/// Returns Ok(true) when a self-update was applied and the process should exit for restart.
async fn heartbeat_and_maybe_update(
    config: &AgentConfig,
    client: &MtlsHubClient,
) -> Result<bool, String> {
    let hb = build_heartbeat_payload(&config.fs_root, AGENT_VERSION);
    let Some(manifest) = client.send_heartbeat(&hb).await? else {
        return Ok(false);
    };
    let artifact = client.download_update(&manifest).await?;
    match apply_signed_update(
        &manifest,
        &artifact,
        AGENT_VERSION,
        config.node_id.as_deref(),
        now_unix_seconds(),
        &config.install_dir,
        run_health_check,
    )? {
        UpdateOutcome::Applied { version } => {
            eprintln!(
                "[honjo-agent] applied self-update {version}; exiting for supervisor restart"
            );
            Ok(true)
        }
        UpdateOutcome::RolledBack { reason } => {
            eprintln!("[honjo-agent] self-update rolled back: {reason}");
            Ok(false)
        }
    }
}

async fn poll_and_process_job(config: &AgentConfig, client: &MtlsHubClient) -> Result<(), String> {
    let Some(job) = client.poll_next_job().await? else {
        return Ok(());
    };
    match job {
        PolledJob::Diagnostic(task) => {
            let result = execute_diagnostic_task(&config.fs_root, &task).await;
            client.submit_diagnostic_result(&task.job_id, &result).await
        }
        PolledJob::Execution(bundle) => {
            let result = execute_execution_bundle(
                &config.fs_root,
                &bundle,
                now_unix_seconds(),
                config.node_id.as_deref(),
            )
            .await;
            client
                .submit_execution_result(&bundle.job_id, &result)
                .await
        }
    }
}
