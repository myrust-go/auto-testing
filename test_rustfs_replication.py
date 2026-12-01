#!/usr/bin/env python3
"""Run the real replicated-delete case without a cluster."""

import json
import os
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent


class ReplicatedDeleteTests(unittest.TestCase):
    def run_case(self, mode):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        case = source[source.index("test_rep110() {"):source.index("\ntest_rep111() {")]
        harness = r'''
set -u
SITE2_ENDPOINT=http://target:19000
TEST_TMP=/unused
new_versioned_bucket() { :; }
register_replication_target() { echo arn:test; }
put_replication_rule() { :; }
make_test_file() { :; }
rm_bucket_force() { :; }
aws_wait_ep() { [ "$1" = "$SITE2_ENDPOINT" ]; }
wait_for_delete_marker() { [ "$1" = "$SITE2_ENDPOINT" ]; }
assert_aws_ok() { [ "$AWS_CODE" -eq 0 ]; }
aws_run() {
  case "$2" in
    put-object|delete-object) AWS_CODE=0; AWS_OUT='{}' ;;
    *) AWS_CODE=254; AWS_OUT='NoSuchBucket (source endpoint)' ;;
  esac
}
aws_run_site2() {
  case "$2" in
    head-object)
      AWS_CODE=254
      AWS_OUT='Not Found'
      [ "$CASE_MODE" != head_error ] || AWS_OUT='ServiceUnavailable'
      ;;
    list-objects-v2)
      AWS_CODE=0
      AWS_OUT='{}'
      [ "$CASE_MODE" != listed ] || AWS_OUT='{"Contents":[{"Key":"gone.txt"}]}'
      [ "$CASE_MODE" != list_error ] || AWS_CODE=254
      ;;
    *) return 99 ;;
  esac
  return 0
}
'''
        return subprocess.run(["bash", "-c", harness + case + "\ntest_rep110\n"],
                              env={**os.environ, "CASE_MODE": mode}, capture_output=True,
                              text=True, timeout=5)

    def test_checks_the_target_endpoint(self):
        result = self.run_case("deleted")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_rejects_remaining_object(self):
        self.assertNotEqual(self.run_case("listed").returncode, 0)

    def test_rejects_head_failure_other_than_not_found(self):
        self.assertNotEqual(self.run_case("head_error").returncode, 0)

    def test_rejects_failed_listing_even_with_empty_json(self):
        self.assertNotEqual(self.run_case("list_error").returncode, 0)


class SiteReplicationTests(unittest.TestCase):
    def test_both_sites_report_exactly_two_distinct_deployments(self):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        case = source[source.index("test_site101() {"):source.index("\n# admin_wait_user")]
        harness = r"""
API_ENDPOINT=http://first
SITE2_ENDPOINT=http://second
endpoint_host_prefix() { echo site; }
site_add_payload() { echo '{}'; }
signed_request() { echo '{"success":true}'; }
signed_code() { echo 200; }
admin_api() { echo "$FIRST"; }
site2_admin_api() { echo "$SECOND"; }
"""
        def info(ids):
            return json.dumps({"enabled": True, "sites": [{"deploymentID": value} for value in ids]})

        valid = ["a", "b"]
        for first, second in ((valid, valid), (valid + [""], valid), (valid, valid + [""]), (valid, ["a", "a"])):
            with self.subTest(first=first, second=second):
                result = subprocess.run(
                    ["bash", "-c", harness + case + "\ntest_site101"],
                    env={**os.environ, "FIRST": info(first), "SECOND": info(second)},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode == 0, first == second == valid, result.stdout + result.stderr)


class ReplicationPollingTests(unittest.TestCase):
    def test_exit_zero_with_false_response_cannot_satisfy_a_predicate(self):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        wait = source[source.index("aws_wait_ep() {"):source.index("\nwait_for_delete_marker() {")]
        harness = r"""
CONVERGE_TIMEOUT=2
CONVERGE_INTERVAL=1
REGION=us-east-1
timeout() { shift; "$@"; }
aws() { printf '%s\n' "$RESPONSE"; }
"""
        for response, expected in (("False", 1), ("false", 1), ("", 1), ("True", 0), ("true", 0)):
            with self.subTest(response=response):
                result = subprocess.run(
                    ["bash", "-c", harness + wait +
                     '\naws_wait_ep http://target:19000 "predicate" --expect-true s3api fake'],
                    env={**os.environ, "RESPONSE": response}, capture_output=True, text=True, timeout=6,
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)


class JqBatchCompatibilityTests(unittest.TestCase):
    def test_nwise_batches_without_jq_private_builtin(self):
        helper = ROOT / "scripts/lib/jq_nwise.jq"
        result = subprocess.run(
            ["jq", "-nc", "-L", str(helper.parent),
             'include "jq_nwise"; [1,2,3,4,5] | nwise(2)'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "[[1,2],[3,4],[5]]")

    def test_nwise_callers_stream_each_delete_batch(self):
        helper = ROOT / "scripts/lib/jq_nwise.jq"
        result = subprocess.run(
            ["jq", "-nc", "-L", str(helper.parent),
             'include "jq_nwise"; [1,2,3,4,5] | nwise(2)[] | {Objects: .}'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            ['{"Objects":[1,2]}', '{"Objects":[3,4]}', '{"Objects":[5]}'],
        )


if __name__ == "__main__":
    unittest.main()
