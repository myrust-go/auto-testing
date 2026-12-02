"""Check the real boto3 wire paths and assertions against an isolated HTTP fixture."""

from contextlib import contextmanager, redirect_stdout
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

from scripts import s3_sdk_regressions as cases


CREDS = {"RUSTFS_ACCESS_KEY": "fixture-access", "RUSTFS_SECRET_KEY": "fixture-secret"}
SESSION_ACCESS = "ASIAFIXTURE123456789"
SESSION_TOKEN = "fixture-session-token"
STS_REPLY = f"""<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
<AssumeRoleResult><Credentials><AccessKeyId>{SESSION_ACCESS}</AccessKeyId>
<SecretAccessKey>fixture-temporary-secret</SecretAccessKey><SessionToken>{SESSION_TOKEN}</SessionToken>
<Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult>
</AssumeRoleResponse>""".encode()


class SDKFixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body=b"", content_type="application/xml"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def reply_json(self, status, payload):
        self.reply(status, json.dumps(payload).encode(), "application/json")

    def dispatch(self):
        path = urlsplit(self.path).path
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        authorization = self.headers.get("Authorization", "")
        for service in ("s3", "sts", "s3tables", "s3vectors"):
            if f"/{service}/aws4_request" in authorization:
                break
        else:
            service = "form"
        self.server.calls.append((self.command, path, service))
        if service == "s3tables":
            self.tables(path, body)
        elif service == "s3vectors":
            self.vectors(path, body)
        elif service == "sts" and self.command == "POST" and path == "/":
            self.reply(200 if parse_qs(body.decode()).get("Action") == ["AssumeRole"] else 400, STS_REPLY)
        elif service == "form" and self.command == "POST" and path.startswith("/sdk-form-"):
            self.form(body)
        elif service == "s3" and path == "/" and self.command == "GET":
            self.reply(200, b"<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>")
        elif service == "s3" and path.startswith("/sdk-form-"):
            self.object_path(path)
        else:
            self.reply(400)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = dispatch

    def object_path(self, path):
        if self.command == "PUT" and path.count("/") == 1:
            self.reply(200)
        elif self.command in {"GET", "HEAD"}:
            content = self.server.objects.get(path.rsplit("/", 1)[-1])
            self.reply(200 if content is not None else 404, content or b"")
        else:
            if path.count("/") == 1:
                self.server.removed_form_bucket = True
            else:
                self.server.objects.pop(path.rsplit("/", 1)[-1], None)
            self.reply(204)

    def form(self, body):
        content_type = self.headers["Content-Type"]
        message = BytesParser(policy=default).parsebytes(f"Content-Type: {content_type}\r\n\r\n".encode() + body)
        fields = {part.get_param("name", header="content-disposition"): part.get_payload(decode=True)
                  for part in message.iter_parts()}
        self.server.forms.append((dict(self.headers), fields))
        if fields.get("x-amz-security-token") != SESSION_TOKEN.encode():
            self.reply(403)
        else:
            self.server.objects[fields["key"].decode()] = self.server.stored_payload or fields["file"]
            self.reply(204)

    def tables(self, path, body):
        if self.command == "PUT" and path == "/buckets":
            name = json.loads(body)["name"]
            arn = f"arn:aws:s3tables:us-east-1:000000000000:bucket/{name}"
            self.server.tables[arn] = {"arn": arn, "name": name}
            self.reply_json(200, {"arn": arn})
        elif self.command == "GET" and path == "/buckets":
            self.reply_json(200, {"tableBuckets": list(self.server.tables.values())})
        elif path.startswith("/buckets/"):
            arn = unquote(path.removeprefix("/buckets/"))
            if self.command == "DELETE":
                self.server.tables.pop(arn, None)
                self.reply(204)
            else:
                table = self.server.tables.get(arn)
                self.reply_json(200 if table else 404, table or {"message": "Not found"})
        else:
            self.reply_json(400, {"message": "Wrong table operation"})

    def vectors(self, path, body):
        operations = json.loads(body)
        self.server.vector_requests.append((path, operations))
        if path == "/CreateVectorBucket":
            name = operations["vectorBucketName"]
            arn = f"arn:aws:s3vectors:us-east-1:{self.server.vector_account}:bucket/{name}"
            self.server.vectors[arn] = {"vectorBucketName": name, "vectorBucketArn": arn, "creationTime": 123}
            self.reply_json(200, {} if self.server.omit_vector_arn else {"vectorBucketArn": arn})
        elif path == "/GetVectorBucket":
            bucket = self.server.vectors.get(operations["vectorBucketArn"])
            self.reply_json(200 if bucket else 404, {"vectorBucket": bucket} if bucket else {"message": "Not found"})
        elif path == "/ListVectorBuckets":
            self.reply_json(200, {"vectorBuckets": list(self.server.vectors.values())})
        elif path == "/DeleteVectorBucket":
            if "vectorBucketArn" in operations:
                self.server.vectors.pop(operations["vectorBucketArn"], None)
            else:
                name = operations["vectorBucketName"]
                self.server.vectors = {
                    arn: item for arn, item in self.server.vectors.items() if item["vectorBucketName"] != name
                }
            self.reply_json(200, {})
        else:
            self.reply_json(400, {"message": "Wrong vector operation"})


@contextmanager
def fixture(stored_payload=None, vector_account="000000000000", omit_vector_arn=False):
    with ThreadingHTTPServer(("127.0.0.1", 0), SDKFixture) as server:
        server.calls = []
        server.forms = []
        server.objects = {}
        server.tables = {}
        server.vectors = {}
        server.vector_requests = []
        server.vector_account = vector_account
        server.omit_vector_arn = omit_vector_arn
        server.removed_form_bucket = False
        server.stored_payload = stored_payload
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


class SDKContractTest(unittest.TestCase):
    def run_case(self, server, case):
        with patch.dict(os.environ, CREDS), redirect_stdout(io.StringIO()) as output:
            result = cases.main(["--endpoint", f"http://127.0.0.1:{server.server_port}", "--case", case])
        return result, [json.loads(line) for line in output.getvalue().splitlines()]

    def test_sts_token_is_only_in_the_form_and_payload_round_trips(self):
        with fixture() as server:
            code, results = self.run_case(server, cases.STS_CASE)
            self.assertEqual(code, 0, results)
            self.assertEqual([fields.get("x-amz-security-token") for _, fields in server.forms],
                             [SESSION_TOKEN.encode(), None, b"wrong-session-token"])
            for headers, fields in server.forms:
                self.assertFalse({'x-amz-security-token', 'authorization'} & {key.lower() for key in headers})
                self.assertTrue(fields["x-amz-credential"].startswith(SESSION_ACCESS.encode() + b"/"))
                self.assertEqual(fields["file"], cases.PAYLOAD)
            self.assertEqual(server.objects, {})
            self.assertTrue(server.removed_form_bucket)

    def test_sts_wrong_payload_cannot_pass_and_still_cleans_up(self):
        with fixture(stored_payload=b"different") as server:
            code, results = self.run_case(server, cases.STS_CASE)
            self.assertEqual(code, 1)
            self.assertIn("contents differ", results[0]["error"])
            self.assertEqual(server.objects, {})
            self.assertTrue(server.removed_form_bucket)

    def test_native_table_and_vector_routes_and_signing_scopes(self):
        with fixture() as server:
            for case in (cases.TABLES_CASE, cases.VECTORS_CASE):
                code, results = self.run_case(server, case)
                self.assertEqual(code, 0, results)
            self.assertEqual(server.tables, {})
            self.assertEqual(server.vectors, {})
            self.assertIn(("PUT", "/buckets", "s3tables"), server.calls)
            self.assertEqual(server.calls.count(("GET", "/buckets", "s3tables")), 2)
            self.assertIn(("POST", "/CreateVectorBucket", "s3vectors"), server.calls)
            self.assertEqual(server.calls.count(("POST", "/ListVectorBuckets", "s3vectors")), 2)
            self.assertIn(("POST", "/DeleteVectorBucket", "s3vectors"), server.calls)

    def test_vector_empty_account_still_exercises_returned_arn_and_fails_aws_format(self):
        with fixture(vector_account="") as server:
            code, results = self.run_case(server, cases.VECTORS_CASE)
            self.assertEqual(code, 1, results)
            self.assertIn("does not match the AWS canonical format", results[0]["error"])
            self.assertEqual(server.vectors, {})
            paths = [path for path, _ in server.vector_requests]
            self.assertEqual(paths, [
                "/CreateVectorBucket", "/GetVectorBucket", "/ListVectorBuckets",
                "/DeleteVectorBucket", "/GetVectorBucket", "/ListVectorBuckets",
            ])
            name = server.vector_requests[0][1]["vectorBucketName"]
            resource = {"vectorBucketArn": f"arn:aws:s3vectors:us-east-1::bucket/{name}"}
            for index in (1, 3, 4):
                self.assertEqual(server.vector_requests[index][1], resource)

    def test_vector_create_without_arn_reports_missing_value_and_cleans_up_by_name(self):
        with fixture(omit_vector_arn=True) as server:
            code, results = self.run_case(server, cases.VECTORS_CASE)
            self.assertEqual(code, 1, results)
            self.assertIn("create did not return the bucket ARN", results[0]["error"])
            self.assertEqual(server.vectors, {})
            paths = [path for path, _ in server.vector_requests]
            self.assertEqual(paths, ["/CreateVectorBucket", "/DeleteVectorBucket"])
            self.assertEqual(server.vector_requests[0][1], server.vector_requests[1][1])


if __name__ == "__main__":
    unittest.main()
