//! Runs periodic outbound mTLS heartbeat, telemetry, diagnostics, gated execution, and self-update.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use honjo_agent::collector::health::HealthCollector;
use honjo_agent::collector::{collect_telemetry_snapshot, inventory_fingerprint};
use honjo_agent::config::AgentConfig;
use honjo_agent::contracts::{HealthHeartbeatPayload, PolledJob};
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
    if std::env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!("honjo-agent {AGENT_VERSION}");
        return ExitCode::SUCCESS;
    }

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

    let heartbeat_node_id = config.node_id.clone();
    let mut health_collector = HealthCollector::new(
        config.monitored_services.clone(),
        config.alert_cooldown_secs,
    );
    let mut last_inventory_fingerprint: Option<String> = None;
    let mut last_inventory_sent: Option<Instant> = None;
    let inventory_check_interval =
        std::cmp::min(config.telemetry_interval, Duration::from_secs(60));

    let mut heartbeat_ticker = interval(config.heartbeat_interval);
    heartbeat_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut health_watch_ticker = interval(config.health_watch_interval);
    health_watch_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut inventory_check_ticker = interval(inventory_check_interval);
    inventory_check_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut poll_ticker = interval(config.poll_interval);
    poll_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("[honjo-agent] received shutdown signal");
                break;
            }
            _ = heartbeat_ticker.tick() => {
                let hb = health_collector.collect(
                    &config.fs_root,
                    &heartbeat_node_id,
                    AGENT_VERSION,
                    now_unix_seconds(),
                );
                match send_heartbeat_and_maybe_update(&config, &client, &hb).await {
                    Ok(true) => return ExitCode::SUCCESS,
                    Ok(false) => {}
                    Err(err) => eprintln!("[honjo-agent] heartbeat error: {err}"),
                }
            }
            _ = health_watch_ticker.tick() => {
                let hb = health_collector.collect(
                    &config.fs_root,
                    &heartbeat_node_id,
                    AGENT_VERSION,
                    now_unix_seconds(),
                );
                if !hb.triggers.is_empty() {
                    match send_heartbeat_and_maybe_update(&config, &client, &hb).await {
                        Ok(true) => return ExitCode::SUCCESS,
                        Ok(false) => {}
                        Err(err) => eprintln!("[honjo-agent] alert heartbeat error: {err}"),
                    }
                }
            }
            _ = inventory_check_ticker.tick() => {
                let snapshot = collect_telemetry_snapshot(&config.fs_root, AGENT_VERSION);
                let fingerprint = inventory_fingerprint(&snapshot);
                let due = last_inventory_sent
                    .is_none_or(|sent| sent.elapsed() >= config.telemetry_interval);
                let changed = last_inventory_fingerprint.as_deref() != Some(fingerprint.as_str());
                if due || changed {
                    if let Err(err) = client.send_telemetry(&snapshot).await {
                        eprintln!("[honjo-agent] telemetry error: {err}");
                    } else {
                        last_inventory_fingerprint = Some(fingerprint);
                        last_inventory_sent = Some(Instant::now());
                    }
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
    let node_id = config.node_id.clone();
    let mut collector = HealthCollector::new(
        config.monitored_services.clone(),
        config.alert_cooldown_secs,
    );
    let hb = collector.collect(&config.fs_root, &node_id, AGENT_VERSION, now_unix_seconds());
    match send_heartbeat_and_maybe_update(config, client, &hb).await {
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
async fn send_heartbeat_and_maybe_update(
    config: &AgentConfig,
    client: &MtlsHubClient,
    hb: &HealthHeartbeatPayload,
) -> Result<bool, String> {
    let response = client.send_health_heartbeat(hb).await?;
    let Some(manifest) = response.self_update else {
        if response.has_pending_jobs {
            if let Err(err) = poll_and_process_job(config, client).await {
                eprintln!("[honjo-agent] fast job poll error: {err}");
            }
        }
        return Ok(false);
    };
    let artifact = client.download_update(&manifest).await?;
    match apply_signed_update(
        &manifest,
        &artifact,
        AGENT_VERSION,
        &config.node_id,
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
                &config.node_id,
            )
            .await;
            client
                .submit_execution_result(&bundle.job_id, &result)
                .await
        }
    }
}
