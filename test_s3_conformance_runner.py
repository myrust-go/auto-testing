"""Unit tests for semantic-filtered S3 conformance runner (`scripts/s3_conformance_runner.py`)."""

from __future__ import annotations

from configparser import ConfigParser
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts.s3_conformance_runner import (
    CATEGORY_EXCLUDED,
    CATEGORY_FAIL,
    CATEGORY_KNOWN_UNSUPPORTED,
    CATEGORY_PASS,
    CATEGORY_REGRESSION,
    DEFAULT_PROFILE_PATH,
    SUITE_CEPH,
    SUITE_MINT,
    ConformanceConfigError,
    RawCaseResult,
    classify_case,
    load_profile,
    main as runner_main,
    parse_junit_xml,
    parse_mint_jsonl,
    redact_secrets,
    run_conformance,
    temporary_s3tests_conf,
)


class S3ConformanceRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.profile = load_profile(DEFAULT_PROFILE_PATH)

    def fixture_profile(self, root: Path) -> Path:
        profile = json.loads(DEFAULT_PROFILE_PATH.read_text())
        for suite in (SUITE_CEPH, SUITE_MINT):
            del profile[suite]["reference_revision"]
        path = root / "fixture-profile.json"
        path.write_text(json.dumps(profile))
        return path

    def test_profile_excludes_ceph_rgw_proprietary_markers_and_patterns(self) -> None:
        vendor_cases = [
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests.functional.test_s3::test_rgw_multisite_sync",
                raw_status="fail",
                markers=("ceph",),
            ),
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests.functional.test_s3::test_keystone_swift_auth",
                raw_status="error",
                markers=("keystone", "swift"),
            ),
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests.functional.test_s3::test_tenant$bucket_acl",
                raw_status="fail",
            ),
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests.functional.test_s3::test_rgw_admin_quota",
                raw_status="fail",
            ),
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests.functional.test_s3::test_sse_kms_barbican_key",
                raw_status="fail",
            ),
        ]
        for raw in vendor_cases:
            classified = classify_case(raw, self.profile)
            self.assertEqual(
                classified.category,
                CATEGORY_EXCLUDED,
                msg=f"expected {raw.case_id} to be excluded, got {classified.category}",
            )

    def test_profile_excludes_minio_kes_and_proprietary_mint_targets(self) -> None:
        mint_vendor_cases = [
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="mc::admin_info",
                raw_status="fail",
                target="mc",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="kes::create_key",
                raw_status="fail",
                target="kes",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="minio-go-kes::PutObjectEncrypted",
                raw_status="fail",
                target="minio-go-kes",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="minio-js-admin::listUsers",
                raw_status="fail",
                target="minio-js-admin",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="iam-minio::policyAttach",
                raw_status="fail",
                target="iam-minio",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="sts-ldap::AssumeRoleWithLDAPIdentity",
                raw_status="fail",
                target="sts-ldap",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="aws-sdk-go-v2::PutObjectWithHeader_x-minio-extract",
                raw_status="fail",
                target="aws-sdk-go-v2",
                message="server rejected x-minio-deployment-id extension",
            ),
        ]
        for raw in mint_vendor_cases:
            classified = classify_case(raw, self.profile)
            self.assertEqual(
                classified.category,
                CATEGORY_EXCLUDED,
                msg=f"expected {raw.case_id} to be excluded, got {classified.category}",
            )

    def test_standard_s3_cases_and_known_unsupported_classify_accurately(self) -> None:
        passing = classify_case(
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests.functional.test_s3::test_multipart_upload_multiple_sizes",
                raw_status="pass",
            ),
            self.profile,
        )
        self.assertEqual(passing.category, CATEGORY_PASS)

        known = classify_case(
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests.functional.test_s3::test_object_acl_xml_grant_email",
                raw_status="fail",
            ),
            self.profile,
        )
        self.assertEqual(known.category, CATEGORY_KNOWN_UNSUPPORTED)
        self.assertIn("BucketOwnerEnforced", known.reason)

        unexpected_fail = classify_case(
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="aws-sdk-java-v2::PutObjectConditionalIfNoneMatch",
                raw_status="fail",
                target="aws-sdk-java-v2",
            ),
            self.profile,
        )
        self.assertEqual(unexpected_fail.category, CATEGORY_FAIL)

    def test_baseline_regression_overrides_known_unsupported_and_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline_file = root / "baseline.json"
            baseline_file.write_text(
                json.dumps(
                    {
                        "passing_baseline_cases": [
                            "s3tests.functional.test_s3::test_range_regression_guard"
                        ],
                        "known_unsupported": [
                            {
                                "id": "s3tests.functional.test_s3::test_range_regression_guard",
                                "suite": SUITE_CEPH,
                                "reason": "Attempted override should never mask a passing baseline regression.",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            junit_file = root / "junit.xml"
            junit_file.write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="pytest" tests="2">
    <testcase classname="s3tests.functional.test_s3" name="test_bucket_list_empty" time="0.12" />
    <testcase classname="s3tests.functional.test_s3" name="test_range_regression_guard" time="0.25">
      <failure message="AssertionError: expected 206 Partial Content">Traceback</failure>
    </testcase>
  </testsuite>
</testsuites>
""",
                encoding="utf-8",
            )
            out_dir = root / "out"
            exit_code, summary = run_conformance(
                mode=SUITE_CEPH,
                profile_path=DEFAULT_PROFILE_PATH,
                junit_xml=junit_file,
                baseline_path=baseline_file,
                output_dir=out_dir,
            )
            self.assertEqual(exit_code, 1)
            self.assertFalse(summary["gate_passed"])
            self.assertEqual(summary["counts"][CATEGORY_REGRESSION], 1)
            self.assertEqual(summary["counts"][CATEGORY_PASS], 1)

    def test_junit_parser_rejects_doctype_xml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_xml = Path(tmp) / "xxe-junit.xml"
            bad_xml.write_text(
                '<?xml version="1.0"?><!DOCTYPE testsuite [<!ENTITY e "x">]><testsuite/>',
                encoding="utf-8",
            )
            with self.assertRaises(ConformanceConfigError):
                parse_junit_xml(bad_xml)

    def test_mint_jsonl_parsing_and_green_gate_with_excluded_and_known_unsupported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jsonl = root / "mint.jsonl"
            entries = [
                {
                    "name": "aws-sdk-go-v2: testBasicObjectOperations",
                    "function": "testBasicObjectOperations",
                    "status": "PASS",
                    "duration": 18,
                },
                {
                    "name": "kes: CreateKey",
                    "function": "CreateKey",
                    "status": "FAIL",
                    "error": "kes endpoint unsupported",
                },
                {
                    "name": "aws-sdk-ruby: PutBucketAclGrantEmail",
                    "function": "PutBucketAclGrantEmail",
                    "status": "FAIL",
                    "error": "NotImplemented",
                },
                {"target": "aws-sdk-java-v2", "function": "S3Client.createBucket", "status": "PASS"},
                {"target": "awscli", "function": "make_bucket", "status": "PASS"},
                {"target": "s3cmd", "function": "test_sync_list_objects", "status": "PASS"},
            ]
            jsonl.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")

            parsed = parse_mint_jsonl(jsonl)
            self.assertEqual(len(parsed), 6)

            out_dir = root / "out"
            exit_code, summary = run_conformance(
                mode=SUITE_MINT,
                profile_path=DEFAULT_PROFILE_PATH,
                mint_jsonl=jsonl,
                output_dir=out_dir,
            )
            self.assertEqual(exit_code, 0)
            self.assertTrue(summary["gate_passed"])
            self.assertEqual(summary["counts"][CATEGORY_PASS], 4)
            self.assertEqual(summary["counts"][CATEGORY_EXCLUDED], 1)
            self.assertEqual(summary["counts"][CATEGORY_KNOWN_UNSUPPORTED], 1)
            self.assertTrue((out_dir / "conformance-summary.json").is_file())
            self.assertTrue((out_dir / "conformance-report.md").is_file())

    def test_empty_and_partial_input_cannot_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            junit = root / "empty.xml"
            junit.write_text('<testsuite name="pytest" tests="0"/>', encoding="utf-8")
            mint = root / "mint.jsonl"
            mint.touch()
            out = root / "out"
            exit_code, summary = run_conformance(mode="all", profile_path=DEFAULT_PROFILE_PATH,
                                                 junit_xml=junit, mint_jsonl=mint, output_dir=out)
            self.assertEqual(exit_code, 1)
            self.assertFalse(summary["gate_passed"])
            self.assertEqual(summary["total_cases"], 0)
            self.assertEqual(summary["suites_without_passes"], [SUITE_CEPH, SUITE_MINT])
            self.assertEqual(set(summary["missing_baseline_cases"]), self.profile.passing_baseline_cases)
            self.assertIn("Incomplete Conformance Evidence", (out / "conformance-report.md").read_text())

            mint.write_text('{"target":"aws-sdk-go-v2","function":"testBasicObjectOperations","status":"PASS"}\n')
            exit_code, summary = run_conformance(mode=SUITE_MINT, profile_path=DEFAULT_PROFILE_PATH,
                                                 mint_jsonl=mint, output_dir=out)
            self.assertEqual(exit_code, 1)
            self.assertEqual(summary["suites_without_passes"], [])
            self.assertEqual(summary["missing_baseline_cases"],
                             ["aws-sdk-java-v2::S3Client.createBucket", "awscli::make_bucket", "s3cmd::test_sync_list_objects"])

    def test_failed_pytest_cannot_pass_with_passing_or_stale_xml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            junit = root / "ceph-s3-tests-junit.xml"
            profile = self.fixture_profile(root)
            for module in self.profile.selected_modules:
                path = root / module
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            case_xml = ('<testsuite tests="1"><testcase name="test_bucket_list_empty" '
                        'classname="s3tests.functional.test_s3"/></testsuite>')
            for return_code, writes_xml in ((5, True), (1, True), (0, False)):
                with self.subTest(return_code=return_code, writes_xml=writes_xml):
                    junit.write_text(case_xml, encoding="utf-8")

                    def run(cmd, **_):
                        if writes_xml:
                            junit.write_text(case_xml, encoding="utf-8")
                        return subprocess.CompletedProcess(cmd, return_code, stdout="", stderr="")

                    with patch("scripts.s3_conformance_runner.subprocess.run", side_effect=run):
                        exit_code, summary = run_conformance(mode=SUITE_CEPH, profile_path=profile,
                                                             s3_tests_dir=root, output_dir=root)
                    self.assertEqual(exit_code, 1)
                    self.assertTrue(summary["execution_errors"])
                    self.assertEqual(summary["counts"][CATEGORY_PASS], 0)

    def test_plan_writes_no_passing_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            exit_code, summary = run_conformance(mode="plan", profile_path=DEFAULT_PROFILE_PATH, output_dir=out)
            self.assertEqual(exit_code, 0)
            self.assertIsNone(summary["gate_passed"])
            self.assertIn("NOT RUN", (out / "conformance-report.md").read_text())
            for suite in (SUITE_CEPH, SUITE_MINT):
                self.assertRegex(summary["plan"][suite]["reference_revision"], r"^[0-9a-f]{40}$")

    def test_default_live_profile_requires_pinned_source_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exit_code, summary = run_conformance(mode="all", profile_path=DEFAULT_PROFILE_PATH,
                                                 s3_tests_dir=root, mint_dir=root, output_dir=root)
            self.assertEqual(exit_code, 1)
            self.assertEqual(len(summary["execution_errors"]), 2)
            self.assertIn(self.profile.ceph_reference_revision, summary["execution_errors"][0])
            self.assertIn(self.profile.mint_reference_revision, summary["execution_errors"][1])

    def test_secret_redaction_and_temporary_conf_permissions(self) -> None:
        ak = "AKIAIOSFODNN7EXAMPLE"
        sk = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

        with temporary_s3tests_conf(
            endpoint="https://127.0.0.1:9443",
            access_key=ak,
            secret_key=sk,
            region="us-east-1",
        ) as conf_path:
            self.assertTrue(conf_path.is_file())
            mode = stat.S_IMODE(os.stat(conf_path).st_mode)
            self.assertEqual(mode, 0o600)
            live_content = conf_path.read_text(encoding="utf-8")
            self.assertIn(sk, live_content)
            config = ConfigParser()
            config.read_string(live_content)
            self.assertEqual(config.get("s3 main", "user_id"), "rustfs-main")
            self.assertEqual(config.get("s3 tenant", "tenant"), "")
            for section in ("iam", "iam root", "iam alt root"):
                self.assertNotEqual(config.get(section, "access_key"), ak)
        self.assertFalse(conf_path.exists())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            junit_file = root / "leaking.xml"
            junit_file.write_text(
                f"""<?xml version="1.0" encoding="utf-8"?>
<testsuite name="pytest" tests="1">
  <testcase classname="s3tests.functional.test_s3" name="test_cors_presigned_put_object" time="0.1">
    <failure message="failed with secret_key={sk} and Authorization: AWS4-HMAC-SHA256 Credential={ak}/20261129/us-east-1/s3/aws4_request, Signature=deadbeef">
      https://{ak}:{sk}@127.0.0.1:9443/bucket
    </failure>
  </testcase>
</testsuite>
""",
                encoding="utf-8",
            )
            out_dir = root / "out"
            exit_code = runner_main(
                [
                    "--mode",
                    SUITE_CEPH,
                    "--endpoint",
                    f"https://{ak}:UrlInlineSecret99@127.0.0.1:9443",
                    "--access-key",
                    ak,
                    "--secret-key",
                    sk,
                    "--profile",
                    str(DEFAULT_PROFILE_PATH),
                    "--junit-xml",
                    str(junit_file),
                    "--output-dir",
                    str(out_dir),
                ]
            )
            self.assertEqual(exit_code, 1)
            for artifact in (
                out_dir / "conformance-summary.json",
                out_dir / "conformance-report.md",
                out_dir / "s3tests.redacted.conf",
            ):
                content = artifact.read_text(encoding="utf-8")
                self.assertNotIn(ak, content, f"access key leaked in {artifact.name}")
                self.assertNotIn(sk, content, f"secret key leaked in {artifact.name}")
                self.assertNotIn("UrlInlineSecret99", content, f"URL secret leaked in {artifact.name}")
                self.assertNotIn("deadbeef", content, f"signature leaked in {artifact.name}")

        scrubbed = redact_secrets(f"aws_secret_access_key = {sk}", [ak, sk])
        self.assertNotIn(sk, scrubbed)

    def test_execute_minio_mint_runs_only_allowed_targets_and_records_excluded_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mint_dir = root / "mint"
            invoked_marker = root / "invoked-targets.txt"
            profile = self.fixture_profile(root)

            for target in (*self.profile.mint_allowed_targets, *self.profile.mint_excluded_targets):
                t_dir = mint_dir / "run" / "core" / target
                t_dir.mkdir(parents=True, exist_ok=True)
                run_sh = t_dir / "run.sh"
                function = {
                    "aws-sdk-java-v2": "S3Client.createBucket",
                    "awscli": "make_bucket",
                    "s3cmd": "test_sync_list_objects",
                }.get(target, "testBasicObjectOperations")
                run_sh.write_text(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    'test "$#" -eq 2 && test -f run.sh && test "${SERVER_REGION}" = us-east-1\n'
                    f"echo '{target}' >> '{invoked_marker}'\n"
                    "cat > \"$1\" <<'JSON'\n"
                    f'{{"name":"{target}:{function}","function":"{function}","status":"PASS","duration":5}}\n'
                    "JSON\n",
                    encoding="utf-8",
                )
                run_sh.chmod(0o755)

            out_dir = root / "mint-out"
            exit_code, summary = run_conformance(
                mode=SUITE_MINT,
                profile_path=profile,
                endpoint="https://127.0.0.1:9000",
                access_key="mintak123",
                secret_key="mintsecret456",
                mint_dir=mint_dir,
                output_dir=out_dir,
            )
            self.assertEqual(exit_code, 0)
            invoked = invoked_marker.read_text(encoding="utf-8").splitlines()
            self.assertEqual(invoked, self.profile.mint_allowed_targets)
            for forbidden in ("mc", "kes", "minio-go-kes", "minio-js-admin", "iam-minio", "sts-ldap"):
                self.assertNotIn(forbidden, invoked)
            self.assertEqual(
                summary["counts"][CATEGORY_EXCLUDED],
                len(self.profile.mint_excluded_targets),
            )

            runner = mint_dir / "run" / "core" / self.profile.mint_allowed_targets[-1] / "run.sh"
            for script, failure in (('exit 2\n', 'exited 2'), ('exit 0\n', 'produced no test results')):
                with self.subTest(failure=failure):
                    runner.write_text(script, encoding="utf-8")
                    exit_code, summary = run_conformance(mode=SUITE_MINT, profile_path=profile,
                                                         mint_dir=mint_dir, output_dir=out_dir)
                    self.assertEqual(exit_code, 1)
                    self.assertIn(failure, summary["execution_errors"][0])


    def test_mint_preserves_cases_from_failed_targets_and_continues(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mint_dir = root / "mint"
            out = root / "out"
            out.mkdir()
            artifact = out / "mint-results.jsonl"
            artifact.write_text('{"name": "stale"}\n', encoding="utf-8")
            access = "mint-example-access"
            secret = 'mint-example-secret"quote'

            def target(name: str, script: str) -> None:
                runner = mint_dir / "run" / "core" / name / "run.sh"
                runner.parent.mkdir(parents=True)
                runner.write_text(script, encoding="utf-8")

            passing = {"name": "aws-sdk-go-v2", "function": "testBasicObjectOperations", "status": "PASS"}
            failing = {
                "name": "aws-sdk-go-v2", "function": "PresignedPut", "status": "FAIL",
                "error": f"rejected request with {secret}",
            }
            target(
                "aws-sdk-go-v2",
                f'cat > "$1" <<JSON\n{json.dumps(passing)}\n{json.dumps(failing)}\nJSON\n'
                'printf "connection closed for %s\\n" "$ACCESS_KEY" > "$2"\nexit 7\n',
            )
            target("aws-sdk-java-v2", 'printf "startup exited for %s\\n" "$ACCESS_KEY" > "$2"\nexit 0\n')
            target(
                "aws-sdk-ruby",
                'cat <<JSON\n{"name":"aws-sdk-ruby","function":"GetObject","status":"PASS"}\nJSON\n',
            )
            target(
                "awscli",
                'cat > "$1" <<JSON\n[1,2]\n{"name":"awscli","function":"make_bucket","status":"PASS"}\nJSON\n',
            )
            target(
                "s3cmd",
                'cat > "$1" <<JSON\n{"name":"s3cmd","function":"test_sync_list_objects","status":"PASS"}\nJSON\n',
            )

            exit_code, summary = run_conformance(
                mode=SUITE_MINT,
                profile_path=self.fixture_profile(root),
                access_key=access,
                secret_key=secret,
                mint_dir=mint_dir,
                output_dir=out,
            )

            self.assertEqual(exit_code, 1)
            self.assertFalse(summary["gate_passed"])
            errors = "\n".join(summary["execution_errors"])
            self.assertIn("'aws-sdk-go-v2' exited 7: connection closed for <REDACTED>", errors)
            self.assertIn("'aws-sdk-java-v2' produced no test results: startup exited for <REDACTED>", errors)
            self.assertIn("runner not found for 'aws-sdk-php'", errors)
            self.assertIn("'awscli' produced an invalid JSON result on line 1", errors)

            cases = {case["case_id"]: case for case in summary["cases"]}
            self.assertEqual(cases["aws-sdk-go-v2::testBasicObjectOperations"]["category"], CATEGORY_PASS)
            self.assertEqual(cases["aws-sdk-go-v2::PresignedPut"]["category"], CATEGORY_FAIL)
            self.assertIn("aws-sdk-ruby::GetObject", cases)
            self.assertIn("awscli::make_bucket", cases)
            self.assertIn("s3cmd::test_sync_list_objects", cases)
            self.assertEqual(len(parse_mint_jsonl(artifact)), 5)
            for path in (artifact, out / "conformance-summary.json", out / "conformance-report.md"):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn(access, text)
                self.assertNotIn(secret, text)
                self.assertNotIn(json.dumps(secret)[1:-1], text)
                self.assertNotIn("stale", text)

    def test_mint_nonzero_with_only_passing_cases_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile_path = self.fixture_profile(root)
            profile = json.loads(profile_path.read_text())
            profile[SUITE_MINT]["allowed_targets"] = ["s3cmd"]
            profile["baseline"]["passing_baseline_cases"] = ["s3cmd::test_sync_list_objects"]
            profile_path.write_text(json.dumps(profile), encoding="utf-8")
            runner = root / "mint" / "run" / "core" / "s3cmd" / "run.sh"
            runner.parent.mkdir(parents=True)
            runner.write_text(
                'cat > "$1" <<JSON\n{"name":"s3cmd","function":"test_sync_list_objects","status":"PASS"}\nJSON\n'
                "exit 2\n",
                encoding="utf-8",
            )
            exit_code, summary = run_conformance(
                mode=SUITE_MINT,
                profile_path=profile_path,
                mint_dir=root / "mint",
                output_dir=root / "out",
            )
            self.assertEqual(exit_code, 1)
            self.assertEqual(summary["counts"][CATEGORY_PASS], 1)
            self.assertEqual(summary["missing_baseline_cases"], [])
            self.assertIn("'s3cmd' exited 2", summary["execution_errors"][0])


if __name__ == "__main__":
    unittest.main()
