"""Live, disposable S3 Object Lock acceptance for the IntentLock intake path."""
# Copyright 2026 Protocol-X. See LICENSE.
import argparse
from datetime import datetime, timedelta, timezone
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import secrets
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
REGION = "eu-west-2"
spec = spec_from_file_location("intake_check", ROOT / "provenance" / "intake-check.py")
intake = module_from_spec(spec)
spec.loader.exec_module(intake)


def utc(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def call_aws(*args, check=True):
    return subprocess.run(["aws", "--region", REGION, "--no-cli-pager", "--output", "json", *map(str, args)],
                          capture_output=True, check=check, timeout=40)


def s3(*args):
    raw = call_aws("s3api", *args).stdout
    return json.loads(raw) if raw.strip() else {}


def stop_if(condition, text):
    if condition:
        raise RuntimeError(text)


def assert_denied(result, error):
    stop_if(result.returncode == 0 or error.encode() not in result.stderr, f"Expected {error}")


def cleanup(bucket, owner, retain_until):
    options = ("--bucket", bucket, "--expected-bucket-owner", owner)
    while (remaining := (retain_until - datetime.now(timezone.utc)).total_seconds()) > 0:
        time.sleep(min(remaining + 1, 20))
    versions = s3("list-object-versions", *options)
    for entry in versions.get("Versions", []) + versions.get("DeleteMarkers", []):
        stop_if(not entry["Key"].startswith("intentlock/snapshots/"), "Unexpected bucket object. Cleanup stopped.")
        s3("delete-object", *options, "--key", entry["Key"], "--version-id", entry["VersionId"])
    empty = s3("list-object-versions", *options)
    stop_if(empty.get("Versions") or empty.get("DeleteMarkers"), "Bucket still contains object versions")
    s3("delete-bucket", *options)
    after = call_aws("s3api", "head-bucket", *options, check=False)
    assert_denied(after, "404")
    print("AWS confirmed the disposable bucket and all its versions were removed.", flush=True)


def exercise_cloud(directory, bucket, owner, archive, digest, bins, retained):
    reader, runner = bins
    opts = ("--bucket", bucket, "--expected-bucket-owner", owner)
    settings = s3("get-object-lock-configuration", *opts)
    assert settings["ObjectLockConfiguration"]["ObjectLockEnabled"] == "Enabled"
    assert s3("get-bucket-versioning", *opts)["Status"] == "Enabled"
    assert all(s3("get-public-access-block", *opts)["PublicAccessBlockConfiguration"].values())
    assert s3("get-bucket-ownership-controls", *opts)["OwnershipControls"]["Rules"] == [
        {"ObjectOwnership": "BucketOwnerEnforced"}
    ]

    key = f"intentlock/snapshots/{digest}.ils"
    deadline = utc(retained)
    body = ("--key", key, "--body", archive, "--server-side-encryption", "AES256", "--checksum-algorithm", "SHA256")
    assert retained > datetime.now(timezone.utc) + timedelta(minutes=2)
    valid = s3("put-object", *opts, *body, "--object-lock-mode", "COMPLIANCE",
               "--object-lock-retain-until-date", deadline)["VersionId"]
    gov = s3("put-object", *opts, *body, "--object-lock-mode", "GOVERNANCE",
             "--object-lock-retain-until-date", deadline)["VersionId"]
    wrong = directory / "wrong.ils"
    wrong.write_bytes(archive.read_bytes()[:-1] + b"!")
    assert wrong.read_bytes() != archive.read_bytes()
    corrupt = s3("put-object", *opts, "--key", key, "--body", wrong, "--server-side-encryption", "AES256",
                 "--checksum-algorithm", "SHA256",
                 "--object-lock-mode", "COMPLIANCE", "--object-lock-retain-until-date", deadline)["VersionId"]
    assert len({valid, gov, corrupt}) == 3
    latest = s3("head-object", *opts, "--key", key)
    assert latest["VersionId"] == corrupt
    pinned = s3("head-object", *opts, "--key", key, "--version-id", valid)
    assert pinned["VersionId"] == valid and pinned["ObjectLockMode"] == "COMPLIANCE"
    assert pinned["ServerSideEncryption"] == "AES256"
    assert datetime.fromisoformat(pinned["ObjectLockRetainUntilDate"]) == retained
    assert_denied(call_aws("s3api", "delete-object", *opts, "--key", key, "--version-id", valid,
                           check=False), "AccessDenied")
    print("S3 confirmed Compliance retention and refused early version deletion.", flush=True)

    session = json.loads(call_aws("configure", "export-credentials", "--format", "process").stdout)
    env = {"LANG": "C", **{f"INTENTLOCK_HANDOFF_{name}": session[key] for name, key in (
        ("ACCESS_KEY_ID", "AccessKeyId"), ("SECRET_ACCESS_KEY", "SecretAccessKey"),
        ("SESSION_TOKEN", "SessionToken"),
    )}}
    horizon = utc(retained - timedelta(seconds=30))

    def fetch(version, limit=horizon, account=owner):
        return subprocess.run([reader, REGION, bucket, account, version, digest, limit],
                              capture_output=True, env=env, timeout=35)

    good = fetch(valid)
    assert good.returncode == 0 and good.stdout == archive.read_bytes()
    for case, result in (
        ("wrong version bytes", fetch(corrupt)), ("governance version", fetch(gov)),
        ("too-short retention", fetch(valid, utc(retained + timedelta(minutes=1)))),
        ("incorrect expected owner", fetch(valid, account=("0" * 12 if owner != "0" * 12 else "1" * 12))),
        ("null version", fetch("null")),
    ):
        assert result.returncode != 0 and result.stdout == b"", case
    print("Handoff reader selected the approved older version and rejected five negative cases.", flush=True)

    store = directory / "store"
    store.mkdir(mode=0o700)
    imported = intake.check.run([runner, "snapshot-import", store, digest], input=good.stdout, capture_output=True)
    assert json.loads(imported.stdout)["sha256"] == digest
    assert intake.sha(store / f"{digest}.ils") == digest
    (directory / "s3-checks.json").write_text(json.dumps({
        "region": REGION, "versioned": True, "public_access_blocked": True,
        "sse_s3": True, "compliance": True, "retained_until": deadline,
        "older_version_selected": True, "early_delete_denied": True,
        "negative_cases": 5, "pinned_archive_imported": True,
    }, indent=2) + "\n")
    return store


def prepare(directory):
    runner, reader, worker, gateway = (directory / name for name in (
        "intentlock", "intentlock-handoff", "intentlock-eval", "intentlock-mcp"))
    env = dict(os.environ, CGO_ENABLED="0")
    for binary, cwd, target in ((runner, ROOT, "."), (reader, ROOT, "./cmd/intentlock-handoff"),
                                (worker, ROOT, "./cmd/intentlock-eval"), (gateway, ROOT / "provenance", ".")):
        intake.check.run(["go", "build", "-trimpath", "-buildvcs=false", "-o", binary, target], cwd=cwd, env=env)
    variables = {"XDG_RUNTIME_DIR": os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")}
    variables["DBUS_SESSION_BUS_ADDRESS"] = os.environ.get(
        "DBUS_SESSION_BUS_ADDRESS", f"unix:path={variables['XDG_RUNTIME_DIR']}/bus")
    os.environ.update(variables)
    source, staged = directory / "source", directory / "staged"
    source.mkdir()
    staged.mkdir()
    for name, data in {"good.md": intake.GOOD_MD, "good.xml": intake.GOOD_XML,
                       "denied.md": intake.DENIED_MD, "denied.xml": intake.DENIED_XML}.items():
        (source / name).write_text(data)
    digest = json.loads(intake.check.run([runner, "snapshot", source, staged], capture_output=True).stdout)["sha256"]
    archive = staged / f"{digest}.ils"
    stop_if(archive.stat().st_size > 64 << 10, "Test archive exceeds the approved fixture size")
    # Prepare the local Codex fixtures before starting the brief Compliance window.
    for name, fixture in (("producer", intake.GOOD_XML), ("denied-producer", intake.DENIED_XML)):
        program = directory / f"{name}.go"
        program.write_text("package main\nimport \"fmt\"\nfunc main() { fmt.Print(" + json.dumps(fixture) + ") }\n")
        intake.check.run(["go", "build", "-buildvcs=false", "-o", directory / name, program], env=env)
    return runner, reader, worker, gateway, digest, archive, variables


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--live-codex", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        parser.error("acceptance requires Python assertions to be enabled")
    os.umask(0o077)
    directory = args.output.resolve()
    if directory.is_relative_to(ROOT):
        parser.error("choose a new disposable directory outside the checkout")
    directory.mkdir(mode=0o700)
    runner, reader, worker, gateway, digest, archive, variables = prepare(directory)

    account = json.loads(call_aws("sts", "get-caller-identity").stdout)["Account"]
    bucket = "intentlock-accept-" + secrets.token_hex(9)
    retain_until = (datetime.now(timezone.utc) + timedelta(minutes=5)).replace(microsecond=0)
    # Record the exact cleanup scope before creating anything.
    (directory / "cleanup-scope.json").write_text(json.dumps({
        "bucket": bucket, "owner": account, "region": REGION, "retain_until": utc(retain_until)
    }) + "\n")
    s3("create-bucket", "--bucket", bucket,
       "--create-bucket-configuration", f"LocationConstraint={REGION}", "--object-lock-enabled-for-bucket",
       "--object-ownership", "BucketOwnerEnforced")
    try:
        imported = exercise_cloud(directory, bucket, account, archive, digest, (reader, runner), retain_until)
        if args.live_codex:
            def server(p, name):
                return [str(gateway), "serve-intake", str(runner), intake.sha(runner), str(imported),
                        digest, str(worker), intake.sha(worker), str(p), intake.sha(p), name]
            intake.check_live(directory, server(directory / "producer", "status.xml"),
                              server(directory / "denied-producer", "denied.xml"), variables)
    finally:
        cleanup(bucket, account, retain_until)
        (directory / "cleanup-confirmed").write_text("bucket absent (404)\n")


if __name__ == "__main__":
    main()
