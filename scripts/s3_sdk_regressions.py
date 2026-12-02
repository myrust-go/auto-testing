#!/usr/bin/env python3
"""Exercise RustFS #9730 and #9806 with unmodified AWS SDK operations."""

import argparse
from contextlib import ExitStack, closing
import json
import os
import re
from urllib.parse import urlsplit
from uuid import uuid4

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from urllib3 import PoolManager
from urllib3.exceptions import HTTPError
from urllib3.filepost import encode_multipart_formdata


STS_CASE = "sts-presigned-post"
TABLES_CASE = "tables-bucket"
VECTORS_CASE = "vectors-bucket"
CASES = (STS_CASE, TABLES_CASE, VECTORS_CASE)
PAYLOAD = b"RustFS SDK form upload regression fixture\n"


class ContractError(ValueError):
    """A protocol assertion failed, with a diagnostic free of response bodies."""


def require(condition, message):
    if not condition:
        raise ContractError(message)


def require_status(response, expected, operation):
    status = response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    require(status == expected, f"{operation}: expected HTTP {expected}, got {status}")


def require_absent(operation, **kwargs):
    try:
        operation(**kwargs)
    except ClientError as exc:
        if exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 404:
            return
        raise
    raise ContractError(f"{operation.__name__}: deleted or rejected resource still exists")


def upload_form(http, presigned, fields):
    body, content_type = encode_multipart_formdata([*fields.items(), ("file", ("fixture.txt", PAYLOAD))])
    response = http.request("POST", presigned["url"], body=body, headers={"Content-Type": content_type},
                            redirect=False, retries=False, timeout=10, preload_content=False)
    try:
        return response.status
    finally:
        response.close()


def exercise_sts_post(session, endpoint, region, verify, config, s3, suffix):
    with closing(session.client("sts", endpoint_url=endpoint, region_name=region, config=config, verify=verify)) as sts:
        assumed = sts.assume_role(RoleArn="arn:aws:iam::000000000000:role/probe", RoleSessionName="sdk-form-probe")
    require_status(assumed, 200, "AssumeRole")
    credentials = assumed.get("Credentials", {})
    require(all(credentials.get(k) for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")),
            "AssumeRole did not return temporary credentials")
    bucket = f"sdk-form-{suffix}"
    http = PoolManager(ca_certs=verify if isinstance(verify, str) else None)
    origin = urlsplit(endpoint)
    bucket_options = {}
    if region != "us-east-1":
        bucket_options["CreateBucketConfiguration"] = {"LocationConstraint": region}
    with ExitStack() as cleanup:
        cleanup.callback(http.clear)
        with closing(session.client("s3", endpoint_url=endpoint, region_name=region, config=s3.meta.config, verify=verify,
                                    aws_access_key_id=credentials["AccessKeyId"],
                                    aws_secret_access_key=credentials["SecretAccessKey"],
                                    aws_session_token=credentials["SessionToken"])) as temporary_s3:
            created = s3.create_bucket(Bucket=bucket, **bucket_options)
            cleanup.callback(s3.delete_bucket, Bucket=bucket)
            require_status(created, 200, "CreateBucket")
            for case in ("valid", "missing-token", "wrong-token"):
                key = f"{case}.txt"
                cleanup.callback(s3.delete_object, Bucket=bucket, Key=key)
                form = temporary_s3.generate_presigned_post(bucket, key, Conditions=[["content-length-range", 1, 1024]])
                destination = urlsplit(form["url"])
                require((destination.scheme, destination.netloc) == (origin.scheme, origin.netloc),
                        "presigned form points to a different server")
                fields = dict(form["fields"])
                token = fields.get("x-amz-security-token")
                require(token == credentials["SessionToken"], "SDK form did not include the temporary session token")
                if case == "missing-token":
                    del fields["x-amz-security-token"]
                elif case == "wrong-token":
                    fields["x-amz-security-token"] = "wrong-session-token"
                status = upload_form(http, form, fields)
                if case == "valid":
                    require(status == 204, f"valid STS form POST: expected HTTP 204, got {status}")
                    fetched = s3.get_object(Bucket=bucket, Key=key)
                    require_status(fetched, 200, "GetObject")
                    with closing(fetched["Body"]) as reader:
                        require(reader.read(len(PAYLOAD) + 1) == PAYLOAD, "uploaded object contents differ")
                else:
                    require(status == 403, f"{case} form POST: expected HTTP 403, got {status}")
                    require_absent(s3.head_object, Bucket=bucket, Key=key)


def require_returned_arn(arn, service):
    require(isinstance(arn, str) and bool(arn.strip()), f"{service} create did not return the bucket ARN")


def validate_arn(arn, service, region, name):
    pattern = rf"arn:aws[-a-z0-9]*:{service}:{re.escape(region)}:[0-9]{{12}}:bucket/{re.escape(name)}"
    require(re.fullmatch(pattern, arn), f"{service} returned a bucket ARN that does not match the AWS canonical format")


def require_listed(client, operation, result_key, name_key, arn_key, name, expected_arns):
    matches = []
    for page in client.get_paginator(operation).paginate(prefix=name, PaginationConfig={"PageSize": 1}):
        require_status(page, 200, operation)
        matches.extend(item.get(arn_key) for item in page.get(result_key, []) if item.get(name_key) == name)
    require(matches == expected_arns, f"{operation}: expected {len(expected_arns)} matching ARN(s), got {len(matches)}")


def exercise_tables(client, region, suffix):
    name = f"sdk-tables-{suffix}"
    result = client.create_table_bucket(name=name)
    arn = result.get("arn")
    # Tables has no name-based delete operation. Verify the fixture's identity
    # before passing its ARN to cleanup.
    require_returned_arn(arn, "s3tables")
    validate_arn(arn, "s3tables", region, name)
    resource = {"tableBucketARN": arn}
    try:
        require_status(result, 200, "CreateTableBucket")
        bucket = client.get_table_bucket(**resource)
        require_status(bucket, 200, "GetTableBucket")
        require((bucket.get("name"), bucket.get("arn")) == (name, arn), "GetTableBucket returned a different bucket")
        require_listed(client, "list_table_buckets", "tableBuckets", "name", "arn", name, [arn])
    finally:
        require_status(client.delete_table_bucket(**resource), 204, "DeleteTableBucket")
    require_absent(client.get_table_bucket, **resource)
    require_listed(client, "list_table_buckets", "tableBuckets", "name", "arn", name, [])


def exercise_vectors(client, region, suffix):
    name = f"sdk-vectors-{suffix}"
    result = client.create_vector_bucket(vectorBucketName=name)
    arn = result.get("vectorBucketArn")
    cleanup_resource = {"vectorBucketName": name}
    try:
        require_status(result, 200, "CreateVectorBucket")
        require_returned_arn(arn, "s3vectors")
        resource = {"vectorBucketArn": arn}
        reply = client.get_vector_bucket(**resource)
        require_status(reply, 200, "GetVectorBucket")
        bucket = reply.get("vectorBucket", {})
        require((bucket.get("vectorBucketName"), bucket.get("vectorBucketArn")) == (name, arn),
                "GetVectorBucket returned a different bucket")
        cleanup_resource = resource
        require_listed(client, "list_vector_buckets", "vectorBuckets", "vectorBucketName", "vectorBucketArn",
                       name, [arn])
    finally:
        require_status(client.delete_vector_bucket(**cleanup_resource), 200, "DeleteVectorBucket")
    require_absent(client.get_vector_bucket, **resource)
    require_listed(client, "list_vector_buckets", "vectorBuckets", "vectorBucketName", "vectorBucketArn",
                   name, [])
    validate_arn(arn, "s3vectors", region, name)


def run_case(case, endpoint, region, access_key, secret_key, verify):
    session = boto3.Session(aws_access_key_id=access_key, aws_secret_access_key=secret_key)
    config = Config(proxies={}, connect_timeout=5, read_timeout=10, retries={"total_max_attempts": 1})
    s3_config = config.merge(Config(signature_version="s3v4", s3={"addressing_style": "path"}))
    suffix = uuid4().hex[:12]
    with closing(session.client("s3", endpoint_url=endpoint, region_name=region, config=s3_config, verify=verify)) as s3:
        require_status(s3.list_buckets(), 200, "ordinary S3 ListBuckets control")
        if case == STS_CASE:
            exercise_sts_post(session, endpoint, region, verify, config, s3, suffix)
            return
    service, exercise = {TABLES_CASE: ("s3tables", exercise_tables), VECTORS_CASE: ("s3vectors", exercise_vectors)}[case]
    with closing(session.client(service, endpoint_url=endpoint, region_name=region, config=config, verify=verify)) as client:
        exercise(client, region, suffix)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--case", choices=(*CASES, "all"), default="all")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--ca-bundle", default=os.environ.get("AWS_CA_BUNDLE"))
    args = parser.parse_args(argv)
    endpoint = urlsplit(args.endpoint)
    if endpoint.scheme not in {"http", "https"} or not endpoint.hostname or endpoint.username is not None:
        parser.error("--endpoint must be an HTTP(S) URL without credentials")
    access_key = os.environ.get("RUSTFS_ACCESS_KEY")
    secret_key = os.environ.get("RUSTFS_SECRET_KEY")
    if not access_key or not secret_key:
        parser.error("set RUSTFS_ACCESS_KEY and RUSTFS_SECRET_KEY for the disposable target")
    failed = False
    for case in CASES if args.case == "all" else (args.case,):
        error = None
        try:
            run_case(case, args.endpoint, args.region, access_key, secret_key, args.ca_bundle or True)
        except ContractError as exc:
            error = str(exc)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if not isinstance(code, str) or not re.fullmatch(r"[\w-]{1,64}", code):
                code = "unknown"
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            error = f"{exc.operation_name}: HTTP {status} ({code})"
        except (BotoCoreError, HTTPError, OSError) as exc:
            error = type(exc).__name__
        print(json.dumps({"case": case, "status": "FAIL" if error else "PASS", "error": error}))
        failed |= error is not None
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
