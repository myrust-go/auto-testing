use anyhow::{Context, Result, anyhow};
use clap::Parser;
use rustfs_stress::cli::{Cli, Commands, RunArgs};
use rustfs_stress::client::ZeroRetryS3Client;
use rustfs_stress::cluster::{OrbstackIsolatedCluster, SpawnedLocalCluster};
use rustfs_stress::config::{ClusterMode, StressProfileConfig};
use rustfs_stress::report::{
    StressRunReport, build_run_report, render_ab_comparison, write_artifacts,
};
use rustfs_stress::signer::SigV4Signer;
use rustfs_stress::telemetry::{AdminDiagnosticsCorrelator, EmbeddedOtlpServer};
use rustfs_stress::workloads::execute_scenario;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

#[tokio::main]
async fn main() -> ExitCode {
    match try_main().await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("[rustfs-stress] ERROR: {err:#}");
            ExitCode::from(1)
        }
    }
}

async fn try_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run(args) => execute_suite(args, false).await,
        Commands::Gate(args) => execute_suite(args, true).await,
        Commands::Compare(args) => {
            let base_raw = std::fs::read_to_string(&args.baseline)
                .with_context(|| format!("failed to read baseline {}", args.baseline.display()))?;
            let cand_raw = std::fs::read_to_string(&args.candidate).with_context(|| {
                format!("failed to read candidate {}", args.candidate.display())
            })?;
            let base: StressRunReport = serde_json::from_str(&base_raw)?;
            let cand: StressRunReport = serde_json::from_str(&cand_raw)?;
            let md = render_ab_comparison(&base, &cand);
            if let Some(out) = args.output {
                if let Some(parent) = out.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out, &md)?;
                eprintln!(
                    "[rustfs-stress] Wrote comparison report to {}",
                    out.display()
                );
            } else {
                println!("{md}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn execute_suite(args: RunArgs, enforce_gate_exit: bool) -> Result<ExitCode> {
    let mut profile = if let Some(cfg_path) = &args.config {
        StressProfileConfig::from_toml_file(cfg_path)?
    } else if args.profile == "release-gate" {
        StressProfileConfig::builtin_release_gate()
    } else {
        StressProfileConfig::builtin_pr_smoke()
    };

    if args.require_subcause_header {
        profile.gate_policy.require_subcause_header = true;
    }

    if !args.scenarios.is_empty() {
        for requested in &args.scenarios {
            if !profile.scenarios.iter().any(|sc| sc.kind == *requested) {
                return Err(anyhow!(
                    "scenario `{}` is not defined in profile `{}`",
                    requested.as_str(),
                    profile.profile_name
                ));
            }
        }
        for sc in &mut profile.scenarios {
            sc.enabled = args.scenarios.contains(&sc.kind);
        }
    }
    if !args.concurrency_steps.is_empty() {
        for sc in &mut profile.scenarios {
            sc.concurrency_steps = args.concurrency_steps.clone();
        }
    }
    if let Some(dur) = args.step_duration_secs {
        for sc in &mut profile.scenarios {
            sc.step_duration_secs = dur;
        }
    }

    std::fs::create_dir_all(&args.out_dir)?;

    let otlp_bind: SocketAddr = match args.cluster_mode {
        ClusterMode::SpawnLocal => format!("127.0.0.1:{}", args.otlp_bind_port).parse()?,
        ClusterMode::Orbstack4x4 | ClusterMode::External => {
            format!("0.0.0.0:{}", args.otlp_bind_port).parse()?
        }
    };
    let otlp_server = EmbeddedOtlpServer::start(otlp_bind).await?;
    eprintln!(
        "[rustfs-stress] Embedded OTLP receiver listening on {}",
        otlp_server.endpoint_url()
    );

    let extra_env = parse_env_pairs(&args.server_env)?;
    let mut local_cluster: Option<SpawnedLocalCluster> = None;
    let mut _orb_cluster: Option<OrbstackIsolatedCluster> = None;

    let endpoints = match args.cluster_mode {
        ClusterMode::SpawnLocal => {
            let bin = args.rustfs_bin.as_ref().ok_or_else(|| {
                anyhow!(
                    "--rustfs-bin (or RUSTFS_BINARY) is required for --cluster-mode=spawn-local"
                )
            })?;
            let log_dir = args.out_dir.join("cluster-logs");
            eprintln!(
                "[rustfs-stress] Spawning local {}x{} cluster from {} ...",
                args.local_nodes,
                args.local_drives,
                bin.display()
            );
            let spawned = SpawnedLocalCluster::start(
                bin,
                args.local_nodes,
                args.local_drives,
                &args.access_key,
                &args.secret_key,
                Some(otlp_server.endpoint_url()),
                extra_env,
                &log_dir,
            )
            .await?;
            let eps = spawned.endpoints();
            local_cluster = Some(spawned);
            eps
        }
        ClusterMode::Orbstack4x4 => {
            let bin = args.rustfs_bin.as_ref().ok_or_else(|| {
                anyhow!("--rustfs-bin (Linux binary) is required for --cluster-mode=orbstack-4x4")
            })?;
            let orb = OrbstackIsolatedCluster::start_isolated(
                bin,
                &args.orbstack_prefix,
                &args.access_key,
                &args.secret_key,
                Some(otlp_server.listen_addr.port()),
                true,
            )?;
            let eps = orb.endpoints().to_vec();
            _orb_cluster = Some(orb);
            eps
        }
        ClusterMode::External => {
            if args.endpoints.is_empty() {
                return Err(anyhow!(
                    "--endpoints is required when --cluster-mode=external"
                ));
            }
            args.endpoints.clone()
        }
    };

    eprintln!("[rustfs-stress] Target endpoints: {}", endpoints.join(", "));
    let signer = SigV4Signer::new(&args.access_key, &args.secret_key, &args.region);
    let client = ZeroRetryS3Client::new(
        &endpoints,
        signer,
        args.protocol,
        args.unsigned_payload,
        Duration::from_secs(args.request_timeout_secs),
    )?;

    let correlator = AdminDiagnosticsCorrelator::start(client.clone());
    let mut scenario_results = Vec::new();
    let mut all_503_events = Vec::new();

    for sc_cfg in profile.scenarios.iter().filter(|s| s.enabled) {
        eprintln!(
            "\n[rustfs-stress] === Running Scenario `{}` (steps={:?}, step_dur={}s) ===",
            sc_cfg.kind.as_str(),
            sc_cfg.concurrency_steps,
            sc_cfg.step_duration_secs
        );
        let res = execute_scenario(
            sc_cfg,
            &client,
            Some(&otlp_server.store),
            &correlator,
            local_cluster.as_mut(),
            args.sdk_retry_shadow,
            &mut all_503_events,
        )
        .await?;
        scenario_results.push(res);
    }

    let admin_snapshots = correlator.stop_and_take_evidence();
    let cluster_mode_label = match args.cluster_mode {
        ClusterMode::SpawnLocal => {
            format!("spawn-local-{}x{}", args.local_nodes, args.local_drives)
        }
        ClusterMode::Orbstack4x4 => "orbstack-4x4".to_string(),
        ClusterMode::External => "external".to_string(),
    };

    let report = build_run_report(
        &profile.profile_name,
        &cluster_mode_label,
        endpoints,
        otlp_server.store.batches_received(),
        &profile.gate_policy,
        scenario_results,
        &all_503_events,
        &admin_snapshots,
    );

    write_artifacts(&args.out_dir, &report, &all_503_events, &admin_snapshots)?;
    eprintln!(
        "\n[rustfs-stress] Completed `{}`: total_reqs={} total_503={} ({:.3}%) gate={} -> artifacts in {}",
        report.profile_name,
        report.total_requests,
        report.total_503,
        report.overall_503_rate * 100.0,
        if report.gate_evaluation.passed {
            "PASS"
        } else {
            "FAIL"
        },
        args.out_dir.display()
    );

    if enforce_gate_exit && !report.gate_evaluation.passed {
        for v in &report.gate_evaluation.violations {
            eprintln!("  [GATE VIOLATION] {v}");
        }
        return Ok(ExitCode::from(2));
    }

    Ok(ExitCode::SUCCESS)
}

fn parse_env_pairs(raw: &[String]) -> Result<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let (k, v) = item
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid --server-env `{item}`, expected KEY=VALUE"))?;
        out.push((k.trim().to_string(), v.to_string()));
    }
    Ok(out)
}
