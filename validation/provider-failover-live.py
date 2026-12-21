"""Test IntentLock failover against private, disposable S3, Azure and B2 replicas."""
# Copyright 2026 Protocol-X. See LICENSE.
import argparse
from datetime import datetime, timedelta, timezone
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import time

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError


def load_module(name, filename):
    spec = spec_from_file_location(name, Path(__file__).with_name(filename))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cloud_fixtures = load_module("cloud_fixtures", "cloud-intake-live.py")
codex_fixture = load_module("codex_fixture", "failover-intake-live.py")
fixture = cloud_fixtures.fixture


class S3:
    name = "s3"
    region = "eu-west-2"
    location = region

    def __init__(self):
        # AWS CLI login is the operator credential broker; storage calls use the SDK.
        creds = json.loads(subprocess.check_output(
            ["aws", "configure", "export-credentials", "--format", "process"], timeout=30))
        self.env = {f"INTENTLOCK_HANDOFF_{name}": creds[field] for name, field in (
            ("ACCESS_KEY_ID", "AccessKeyId"), ("SECRET_ACCESS_KEY", "SecretAccessKey"),
            ("SESSION_TOKEN", "SessionToken"),
        )}
        session = boto3.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                                aws_session_token=creds["SessionToken"], region_name=self.region)
        self.owner = session.client("sts").get_caller_identity()["Account"]
        self.client = session.client("s3", config=Config(
            connect_timeout=8, read_timeout=15, retries={"total_max_attempts": 1}))
        self.bucket = "intentlock-handoff-" + secrets.token_hex(9)
        self.scope = {"Bucket": self.bucket, "ExpectedBucketOwner": self.owner}

    def create(self):
        self.client.create_bucket(Bucket=self.bucket, CreateBucketConfiguration={"LocationConstraint": self.region},
                                  ObjectLockEnabledForBucket=True, ObjectOwnership="BucketOwnerEnforced")
        self.client.put_public_access_block(**self.scope, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        })

    def put(self, key, archive, mode, deadline):
        return self.client.put_object(**self.scope, Key=key, Body=archive.read_bytes(), ServerSideEncryption="AES256",
                                      ChecksumAlgorithm="SHA256", ObjectLockMode=mode,
                                      ObjectLockRetainUntilDate=deadline)["VersionId"]

    def latest(self, key):
        return self.client.head_object(**self.scope, Key=key)["VersionId"]

    def delete(self, key, version):
        self.client.delete_object(**self.scope, Key=key, VersionId=version)

    def early_delete(self, key, version):
        try:
            self.delete(key, version)
        except ClientError as error:
            if error.response["Error"]["Code"] == "AccessDenied":
                return
            raise
        raise RuntimeError("S3 accepted early Compliance version deletion")

    def cleanup(self, key):
        listing = self.client.list_object_versions(**self.scope)
        versions = listing.get("Versions", []) + listing.get("DeleteMarkers", [])
        assert not listing["IsTruncated"] and all(item["Key"] == key for item in versions)
        for item in versions:
            self.delete(key, item["VersionId"])
        listing = self.client.list_object_versions(**self.scope)
        assert not listing.get("Versions") and not listing.get("DeleteMarkers")
        self.client.delete_bucket(**self.scope)
        try:
            self.client.head_bucket(**self.scope)
        except ClientError as error:
            if error.response["ResponseMetadata"]["HTTPStatusCode"] == 404:
                return
            raise
        raise RuntimeError("temporary S3 bucket remains visible")


def b2_credentials(path):
    allowed = {"INTENTLOCK_B2_KEY_ID", "INTENTLOCK_B2_APPLICATION_KEY", "INTENTLOCK_B2_REGION"}
    values = {}
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077 or meta.st_size > 4096:
            raise RuntimeError("B2 credential file must be private and owned by the operator")
        for line in stream:
            match = re.fullmatch(r"\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*(.*?)\s*", line)
            if match and match[1] in allowed:
                value = match[2]
                if value[:1] in {"'", '"'} and value[-1:] == value[:1]:
                    value = value[1:-1]
                if match[1] in values or not re.fullmatch(r"[A-Za-z0-9_+/=-]+", value):
                    raise RuntimeError("invalid B2 credential file")
                values[match[1]] = value
    if not allowed.difference({"INTENTLOCK_B2_REGION"}).issubset(values):
        raise RuntimeError("B2 credential file is missing required names")
    return values


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, timeout=15)


def approved_cases(directory, prepared, providers, versions, wrong, lock, transport_env, driver):
    _, reader, _, _, digest, archive, _ = prepared
    retain = fixture.utc(lock - timedelta(seconds=5))
    by_name = {cloud.name: cloud for cloud in providers}

    def replica(provider, version):
        cloud = by_name[provider]
        scope = dict(provider=provider, location=cloud.location, bucket=cloud.bucket)
        if provider == "s3":
            scope["owner"] = cloud.owner
        return dict(scope, version=version)

    # A separate production reader invocation verifies the bytes and provider
    # retention before the fixture verifier signs any positive plan.
    for provider, version in versions.items():
        cloud = by_name[provider]
        if provider == "s3":
            coords = (cloud.region, cloud.bucket, cloud.owner)
        else:
            coords = (provider, cloud.location, cloud.bucket)
        fetched = subprocess.run([reader, *coords, version, digest, retain],
                                 env={"LANG": "C", **cloud.env}, capture_output=True, timeout=30)
        assert fetched.returncode == 0 and fetched.stdout == archive.read_bytes(), provider
        print(f"{provider}: independent exact-version read verified", flush=True)

    cases = [
        ("s3-outage", ("s3", "azure", "b2"), ("s3",), "azure", "", ["azure"]),
        ("azure-outage", ("azure", "b2", "s3"), ("azure",), "b2", "", ["b2", "b2:retention"]),
        ("b2-outage", ("b2", "s3", "azure"), ("b2",), "s3", "", ["s3"]),
        ("all-outage", ("s3", "azure", "b2"), ("s3", "azure", "b2"), "", "unavailable", []),
        ("changed-live-copy", ("s3", "azure", "b2"), ("s3",), "", "copy", ["azure"]),
        ("invalid-verifier", ("s3", "azure", "b2"), (), "", "approval", []),
    ]
    signers = ("publisher", "verifier")
    try:
        for signer in signers:
            private = directory / f"{signer}.key"
            openssl("genpkey", "-algorithm", "ED25519", "-out", private)
            openssl("pkey", "-in", private, "-pubout", "-out", directory / f"{signer}.pem")
        for name, order, faults, selected, want_error, live_calls in cases:
            case = directory / name
            case.mkdir()
            plan = case / "plan.json"
            plan.write_text(json.dumps(dict(
                schema="intentlock.handoff.failover.v1", sha256=digest, retain_through=retain, expires_at=retain,
                replicas=[replica(provider, wrong["azure"] if name == "changed-live-copy" and provider == "azure"
                                  else versions[provider]) for provider in order],
            )))
            for signer in signers:
                openssl("pkeyutl", "-sign", "-rawin", "-inkey", directory / f"{signer}.key",
                        "-in", plan, "-out", case / f"{signer}.sig")
            if name == "invalid-verifier":
                (case / "verifier.sig").write_bytes((case / "publisher.sig").read_bytes())
            (case / "case.json").write_text(json.dumps(dict(
                args=[digest, retain, str(plan), *(str(directory / f"{role}.pem") for role in signers),
                      *(str(case / f"{role}.sig") for role in signers)], outages=faults, selected=selected,
                want_error=want_error, remote_calls=live_calls,
            )))
    finally:
        for signer in signers:
            (directory / f"{signer}.key").unlink(missing_ok=True)

    for name, _, _, selected, _, _ in cases:
        case = directory / name
        result = subprocess.run([driver, "-test.run", "^TestLiveProviderFailover$", "-test.v", "-test.timeout=35s"],
                                env={**transport_env, "INTENTLOCK_LIVE_PROVIDER_CASE": str(case)},
                                capture_output=True, timeout=40)
        print(name, result.stdout.decode(), flush=True)
        result.check_returncode()
        if selected:
            assert (case / "fallback.ils").is_file()
    (directory / "provider-checks-passed").touch()


def run_codex_cases(directory, digest, variables):
    # All retrievals finish before starting Codex, which consumes only local imports.
    for name in ("s3-outage", "azure-outage", "b2-outage"):
        case = directory / name
        workflow = case / "codex-workflow"
        workflow.mkdir()
        for filename in ("intentlock", "intentlock-eval", "intentlock-mcp", "producer", "denied-producer"):
            shutil.copy2(directory / filename, workflow / filename)
        shutil.copy2(case / "fallback.ils", workflow / "fallback.ils")
        consume_env = {k: os.environ[k] for k in ("PATH", "HOME")}
        consume_env.update(variables)
        subprocess.run(["python3", Path(codex_fixture.__file__).resolve(), workflow, "--consume", digest],
                       env=consume_env, check=True, timeout=150)
        print(f"{name}: live Codex accepted the verified fallback", flush=True)
    (directory / "codex-checks-passed").touch()


def exercise(directory, providers, prepared, driver):
    _, _, _, _, digest, archive, _ = prepared
    key = f"intentlock/snapshots/{digest}.ils"
    newer = directory / "different.ils"
    original = archive.read_bytes()
    newer.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    credential_env = {"LANG": "C", **{name: value for cloud in providers for name, value in cloud.env.items()}}
    created = []
    lock = None
    (directory / "cleanup-scope.json").write_text(json.dumps(
        {cloud.name: {"region": cloud.region, "location": cloud.location, "bucket": cloud.bucket, "key": key}
         for cloud in providers}, indent=2))
    try:
        for cloud in providers:
            cloud.create()
            created.append(cloud)
        lock = (datetime.now(timezone.utc) + timedelta(minutes=5)).replace(microsecond=0)
        (directory / "retain-until").write_text(fixture.utc(lock) + "\n")
        versions, wrong = {}, {}
        for cloud in providers:
            mode = "Locked" if cloud.name == "azure" else "COMPLIANCE"
            versions[cloud.name] = cloud.put(key, archive, mode, lock)
            wrong[cloud.name] = cloud.put(key, newer, mode, lock)
            assert versions[cloud.name] != wrong[cloud.name] and cloud.latest(key) == wrong[cloud.name]
            cloud.early_delete(key, versions[cloud.name])
        print(f"All three services refused early deletion. Fixtures are retained through {fixture.utc(lock)}.", flush=True)
        approved_cases(directory, prepared, providers, versions, wrong, lock, credential_env, driver)
        run_codex_cases(directory, digest, prepared[-1])
        (directory / "checks-passed").touch()
    finally:
        if lock:
            while (remaining := (lock - datetime.now(timezone.utc)).total_seconds()) >= -1:
                time.sleep(min(remaining + 2, 15))
        failures = []
        for cloud in reversed(created):
            try:
                cloud.cleanup(key)
                (directory / f"{cloud.name}-removed").touch()
                print(f"{cloud.name}: fixture versions and storage container removed", flush=True)
            except Exception as error:
                failures.append(f"{cloud.name}: {error}")
        if failures:
            raise RuntimeError("cleanup incomplete: " + ", ".join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--azure-scope", type=Path, required=True)
    parser.add_argument("--b2-env-file", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error("acceptance requires Python assertions")
    os.umask(0o077)
    directory = args.output.resolve()
    if directory.is_relative_to(fixture.ROOT):
        parser.error("choose a private directory outside the checkout")
    directory.mkdir()
    # Prepare the binaries and fixture before opening the retention window.
    prepared = fixture.prepare(directory)
    driver = directory / "live-provider-test"
    subprocess.run(["go", "test", "-c", "-o", driver, "./cmd/intentlock-handoff"], check=True,
                   cwd=fixture.ROOT, timeout=90)
    b2_env = b2_credentials(args.b2_env_file)
    try:
        os.environ.update(b2_env)
        b2 = cloud_fixtures.B2(directory)
    finally:
        for name in b2_env:
            os.environ.pop(name, None)
    azure = cloud_fixtures.Azure(json.loads(args.azure_scope.read_text()))
    exercise(directory, [azure, S3(), b2], prepared, driver)


if __name__ == "__main__":
    main()
