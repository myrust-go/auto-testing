use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

fn gate(out_dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustfs-stress"))
        .args(["gate", "--out-dir"])
        .arg(out_dir)
        .args(args)
        .output()
        .expect("run the stress gate")
}

fn summary(out_dir: &Path) -> Value {
    let bytes =
        std::fs::read(out_dir.join("stress-summary.json")).expect("gate report was written");
    serde_json::from_slice(&bytes).expect("parse gate report")
}

#[test]
fn external_readiness_requirement_is_reported_as_not_executed() {
    let out = tempfile::tempdir().unwrap();
    let endpoint = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint_url = format!("http://{}", endpoint.local_addr().unwrap());
    let result = gate(
        out.path(),
        &[
            "--profile",
            "release-gate",
            "--scenarios",
            "readiness-recovery",
            "--cluster-mode",
            "external",
            "--endpoints",
            &endpoint_url,
        ],
    );
    assert_eq!(result.status.code(), Some(2), "{:?}", result);
    let report = summary(out.path());
    assert_eq!(report["gate_evaluation"]["passed"], false);
    let scenario = &report["scenarios"][0];
    assert_eq!(scenario["scenario"], "readiness-recovery");
    assert_eq!(scenario["total_requests"], 0);
    assert_eq!(scenario["steps"], serde_json::json!([]));
    assert!(
        scenario["skipped_reason"]
            .as_str()
            .unwrap()
            .contains("managed restart adapter"),
        "{report}"
    );
}

#[test]
fn explicitly_requested_readiness_missing_from_profile_fails() {
    let out = tempfile::tempdir().unwrap();
    let result = gate(
        out.path(),
        &[
            "--profile",
            "pr-smoke",
            "--scenarios",
            "readiness-recovery",
            "--cluster-mode",
            "external",
            "--endpoints",
            "http://127.0.0.1:1",
        ],
    );
    assert_eq!(result.status.code(), Some(1), "{:?}", result);
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(
        stderr.contains("scenario `readiness-recovery` is not defined in profile `pr-smoke`"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn managed_fixture_requires_both_process_restart_and_post_ready_write() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("readiness-fixture");
    std::fs::write(
        &binary,
        r#"#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

started = Path("fixture-started")
restarted = started.exists()
started.touch()
fault = os.environ.get("FIXTURE_RECOVERY_FAULT") if restarted else None

class Handler(BaseHTTPRequestHandler):
    def handle_request(self):
        self.rfile.read(int(self.headers.get("content-length", "0")))
        if fault == "no-ready" and self.path == "/minio/health/cluster":
            self.send_response(503)
        elif fault == "no-ack" and self.command == "PUT" and "/readiness-probe/" in self.path:
            self.send_response(409)
        else:
            self.send_response(200)
        self.end_headers()

    do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = handle_request

    def log_message(self, *args):
        pass

class Server(ThreadingHTTPServer):
    request_queue_size = 128

host, port = os.environ["RUSTFS_ADDRESS"].rsplit(":", 1)
with Server((host, int(port)), Handler) as server:
    server.serve_forever()
"#,
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();

    for (fault, exit_code) in [("none", 0), ("no-ready", 2), ("no-ack", 2)] {
        let out_dir = temp.path().join(fault);
        let result = gate(
            &out_dir,
            &[
                "--profile",
                "release-gate",
                "--scenarios",
                "readiness-recovery",
                "--rustfs-bin",
                binary.to_str().unwrap(),
                "--local-drives",
                "1",
                "--concurrency-steps",
                "1",
                "--step-duration-secs",
                "1",
                "--request-timeout-secs",
                "2",
                "--server-env",
                &format!("FIXTURE_RECOVERY_FAULT={fault}"),
            ],
        );
        assert_eq!(result.status.code(), Some(exit_code), "{:?}", result);
        let report = summary(&out_dir);
        let evidence = &report["scenarios"][0]["steps"][0]["readiness_recovery"];
        let restart = &evidence["restart"];
        assert!(
            restart["endpoint"]
                .as_str()
                .unwrap()
                .starts_with("http://127.0.0.1:")
        );
        assert_ne!(restart["previous_pid"], restart["restarted_pid"]);
        assert_eq!(evidence["all_nodes_ready"], true);
        let ready_probes = evidence["health_200_probes"].as_u64().unwrap();
        assert_eq!(ready_probes > 0, fault != "no-ready", "{report}");
        let acknowledged = evidence["acknowledged_write_probes"].as_u64().unwrap();
        assert_eq!(acknowledged > 0, exit_code == 0, "{report}");
        assert_eq!(report["gate_evaluation"]["passed"], exit_code == 0);
    }
}
