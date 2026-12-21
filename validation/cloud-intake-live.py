"""Exercise disposable Azure Blob and Backblaze B2 handoffs with live Codex."""
# Copyright 2026 Protocol-X. See LICENSE.
import argparse
from base64 import b64encode
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from hashlib import sha1
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from xml.etree import ElementTree

spec = spec_from_file_location("s3_fixture", Path(__file__).with_name("s3-intake-live.py"))
fixture = module_from_spec(spec)
spec.loader.exec_module(fixture)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Azure:
    name = "azure"

    def __init__(self, scope):
        self.location = scope["account"]
        self.group = scope["group"]
        self.region = scope["region"]
        self.bucket = "handoff-test-" + secrets.token_hex(7)
        assert re.fullmatch(r"ilhandoff[a-f0-9]{14}", self.location)
        assert self.group == "intentlock-handoff-" + self.location.removeprefix("ilhandoff")
        token = subprocess.check_output(["az", "account", "get-access-token", "--resource",
                                        "https://storage.azure.com/", "--query", "accessToken", "-o", "tsv"],
                                       timeout=40, text=True).strip()
        assert token
        self.env = {"INTENTLOCK_AZURE_STORAGE_TOKEN": token}
        self.base = f"https://{self.location}.blob.core.windows.net/{self.bucket}"
        self.http = build_opener(ProxyHandler({}), NoRedirect())

    def request(self, method, expected, key="", query=None, body=None, **headers):
        url = self.base + ("/" + key if key else "")
        if query:
            url += "?" + urlencode(query)
        request = Request(url, data=body, method=method, headers={
            "Authorization": "Bearer " + self.env["INTENTLOCK_AZURE_STORAGE_TOKEN"],
            "x-ms-version": "2023-11-03", **headers,
        })
        try:
            with self.http.open(request, timeout=25) as result:
                status, meta, raw = result.status, result.headers, result.read()
        except HTTPError as result:
            with result:
                status, meta, raw = result.code, result.headers, result.read()
        code = meta.get("x-ms-error-code")
        if status != expected:
            raise RuntimeError(f"Azure {method} returned HTTP {status}, {code}")
        return meta, raw

    def create(self):
        self.request("PUT", 201, query={"restype": "container"}, body=b"")

    def put(self, key, archive, mode, deadline):
        meta, _ = self.request("PUT", 201, key, body=archive.read_bytes(), **{"x-ms-blob-type": "BlockBlob"})
        version = meta["x-ms-version-id"]
        self.request("PUT", 200, key, {"versionid": version, "comp": "immutabilityPolicies"}, body=b"", **{
            "x-ms-immutability-policy-mode": mode,
            "x-ms-immutability-policy-until-date": format_datetime(deadline, usegmt=True),
        })
        return version

    def latest(self, key):
        return self.request("HEAD", 200, key)[0]["x-ms-version-id"]

    def early_delete(self, key, version):
        header, _ = self.request("DELETE", 409, key, {"versionid": version})
        assert header.get("x-ms-error-code") == "BlobImmutableDueToPolicy"

    def cleanup(self, key):
        root = ElementTree.fromstring(self.request("GET", 200, query={
            "restype": "container", "comp": "list", "include": "versions",
        })[1])
        assert not root.findtext("NextMarker")
        blobs = root.findall("./Blobs/Blob")
        assert all(blob.findtext("Name") == key for blob in blobs)
        if any(blob.findtext("IsCurrentVersion") == "true" for blob in blobs):
            self.request("DELETE", 202, key)
        for blob in blobs:
            self.request("DELETE", 202, key, {"versionid": blob.findtext("VersionId")})
        root = ElementTree.fromstring(self.request("GET", 200, query={
            "restype": "container", "comp": "list", "include": "versions",
        })[1])
        assert not root.findall("./Blobs/Blob")
        subprocess.run(["az", "storage", "container-rm", "delete", "--resource-group", self.group,
                        "--storage-account", self.location, "--name", self.bucket, "--yes", "-o", "none"],
                       check=True, timeout=45)
        self.request("GET", 404, query={"restype": "container", "comp": "list"})


class B2:
    name = "b2"

    def __init__(self, directory):
        self.bucket = "intentlock-handoff-" + secrets.token_hex(9)
        self.env = {name: os.environ[name] for name in ("INTENTLOCK_B2_KEY_ID", "INTENTLOCK_B2_APPLICATION_KEY")}
        self.http = build_opener(ProxyHandler({}), NoRedirect())
        self.location = self.region = self.check_key(os.environ.get("INTENTLOCK_B2_REGION"))
        self.endpoint = f"https://s3.{self.region}.backblazeb2.com"
        config = directory / "b2-aws-config"
        config.write_text("[default]\ns3 =\n  addressing_style = path\n")
        self.cli_env = {
            "PATH": os.environ["PATH"], "HOME": str(directory), "LANG": "C",
            "AWS_CONFIG_FILE": str(config), "AWS_EC2_METADATA_DISABLED": "true",
            "AWS_ACCESS_KEY_ID": self.env["INTENTLOCK_B2_KEY_ID"],
            "AWS_SECRET_ACCESS_KEY": self.env["INTENTLOCK_B2_APPLICATION_KEY"],
            "AWS_REQUEST_CHECKSUM_CALCULATION": "WHEN_REQUIRED",
            "AWS_RESPONSE_CHECKSUM_VALIDATION": "WHEN_REQUIRED",
            "AWS_MAX_ATTEMPTS": "1",
        }

    def check_key(self, expected_region):
        credentials = f"{self.env['INTENTLOCK_B2_KEY_ID']}:{self.env['INTENTLOCK_B2_APPLICATION_KEY']}"
        authorization = "Basic " + b64encode(credentials.encode()).decode("ascii")
        request = Request("https://api.backblazeb2.com/b2api/v4/b2_authorize_account",
                          headers={"Authorization": authorization})
        try:
            with self.http.open(request, timeout=20) as response:
                account = json.load(response)
        except HTTPError as error:
            raise RuntimeError(f"B2 application key verification returned HTTP {error.code}") from None
        storage = account["apiInfo"]["storageApi"]
        access = storage["allowed"]
        if self.env["INTENTLOCK_B2_KEY_ID"] == account["accountId"] or access.get("buckets"):
            raise RuntimeError("B2 acceptance requires a standard key authorized to create a new bucket")
        endpoint = re.fullmatch(r"https://s3\.([a-z]{2}-[a-z0-9]{2,16}-[0-9]{3})\.backblazeb2\.com", storage["s3ApiUrl"])
        if not endpoint or expected_region and endpoint[1] != expected_region:
            raise RuntimeError("configured B2 region differs from the authorized storage endpoint")
        if access.get("namePrefix") and not "intentlock/snapshots/".startswith(access["namePrefix"]):
            raise RuntimeError("B2 application key excludes the fixture prefix")
        required = {"readBuckets", "writeBuckets", "deleteBuckets", "readBucketRetentions", "writeBucketRetentions",
                    "listFiles", "readFiles", "writeFiles", "deleteFiles", "readFileRetentions", "writeFileRetentions"}
        missing = required.difference(access["capabilities"])
        if missing:
            raise RuntimeError("B2 application key lacks " + ", ".join(sorted(missing)))
        self.api_url = storage["apiUrl"]
        if not re.fullmatch(r"https://api[0-9]+\.backblazeb2\.com", self.api_url):
            raise RuntimeError("invalid B2 native API endpoint")
        self.account_id = account["accountId"]
        self.native_token = account["authorizationToken"]
        return endpoint[1]

    def native(self, operation, fields):
        return self.post(f"{self.api_url}/b2api/v4/{operation}", operation, json.dumps(fields).encode(),
                         {"Authorization": self.native_token, "Content-Type": "application/json"})

    def post(self, url, operation, body, headers):
        try:
            with self.http.open(Request(url, data=body, headers=headers), timeout=25) as response:
                return json.load(response)
        except HTTPError as error:
            with error:
                code = json.load(error).get("code", "")
            if not isinstance(code, str) or not re.fullmatch(r"[a-z_]{1,80}", code):
                code = "unknown"
            raise RuntimeError(f"B2 {operation} returned HTTP {error.code}, {code}") from None

    def s3(self, op, *args, denied=None):
        result = subprocess.run(["aws", "--no-cli-pager", "--output", "json", "--region", self.region,
                                 "--endpoint-url", self.endpoint,
                                 "s3api", op, "--bucket", self.bucket, *map(str, args)],
                                env=self.cli_env, capture_output=True, timeout=40)
        if denied:
            assert result.returncode and any(code.encode() in result.stderr for code in denied), op
            return
        if result.returncode:
            code = re.search(rb"An error occurred \(([a-zA-Z0-9]+)\)", result.stderr)
            raise RuntimeError(f"B2 {op} failed ({code[1].decode() if code else result.returncode})")
        return json.loads(result.stdout) if result.stdout.strip() else {}

    def create(self):
        bucket = self.native("b2_create_bucket", {
            "accountId": self.account_id, "bucketName": self.bucket, "bucketType": "allPrivate",
            "fileLockEnabled": True,
        })
        self.bucket_id = bucket["bucketId"]

    def put(self, key, archive, mode, deadline):
        upload = self.native("b2_get_upload_url", {"bucketId": self.bucket_id})
        endpoint = urlsplit(upload["uploadUrl"])
        if (endpoint.scheme != "https" or not re.fullmatch(
                r"[a-z0-9-]+\.(?:backblaze\.com|backblazeb2\.com)", endpoint.netloc)):
            raise RuntimeError("invalid B2 fixture upload endpoint")
        body = archive.read_bytes()
        file = self.post(upload["uploadUrl"], "b2_upload_file", body, {
            "Authorization": upload["authorizationToken"], "Content-Type": "application/octet-stream",
            "X-Bz-File-Name": quote(key), "X-Bz-Content-Sha1": sha1(body).hexdigest(),
            "X-Bz-File-Retention-Mode": mode.lower(),
            "X-Bz-File-Retention-Retain-Until-Timestamp": str(int(deadline.timestamp()) * 1000),
        })
        return file["fileId"]

    def latest(self, key):
        return self.s3("head-object", "--key", key)["VersionId"]

    def early_delete(self, key, version):
        self.s3("delete-object", "--key", key, "--version-id", version, denied=("AccessDenied",))

    def cleanup(self, key):
        listing = self.s3("list-object-versions", "--no-paginate")
        versions = listing.get("Versions", []) + listing.get("DeleteMarkers", [])
        assert not listing.get("IsTruncated") and all(entry["Key"] == key for entry in versions)
        for entry in versions:
            self.s3("delete-object", "--key", key, "--version-id", entry["VersionId"])
        listing = self.s3("list-object-versions", "--no-paginate")
        assert not listing.get("Versions") and not listing.get("DeleteMarkers")
        self.s3("delete-bucket")
        self.s3("head-bucket", denied=("404", "NoSuchBucket"))


def exercise(directory, cloud, prepared):
    runner, reader, worker, gateway, digest, archive, variables = prepared
    key = f"intentlock/snapshots/{digest}.ils"
    deadline = (datetime.now(timezone.utc) + timedelta(minutes=5)).replace(microsecond=0)
    (directory / "cleanup-scope.json").write_text(json.dumps({
        "bucket": cloud.bucket, "location": cloud.location, "region": cloud.region,
        "key": key, "retain_until": fixture.utc(deadline),
    }) + "\n")
    cloud.create()
    retention_attempted = False
    try:
        if cloud.name == "b2":
            settings = cloud.s3("get-object-lock-configuration")["ObjectLockConfiguration"]
            assert settings["ObjectLockEnabled"] == "Enabled"
        strong, weak = ("Locked", "Unlocked") if cloud.name == "azure" else ("COMPLIANCE", "GOVERNANCE")
        retention_attempted = True
        approved = cloud.put(key, archive, strong, deadline)
        weaker = cloud.put(key, archive, weak, deadline)
        wrong = directory / "wrong.ils"
        original = archive.read_bytes()
        wrong.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        newer = cloud.put(key, wrong, strong, deadline)
        assert len({approved, weaker, newer}) == 3 and cloud.latest(key) == newer
        cloud.early_delete(key, approved)

        def read(version, horizon=deadline - timedelta(seconds=30)):
            return subprocess.run([reader, cloud.name, cloud.location, cloud.bucket, version, digest,
                                   fixture.utc(horizon)], env={"LANG": "C", **cloud.env},
                                  capture_output=True, timeout=30)

        valid = read(approved)
        assert valid.returncode == 0 and valid.stdout == original
        for result in (read(weaker), read(newer), read("null"), read(approved, deadline + timedelta(minutes=1))):
            assert result.returncode != 0 and not result.stdout
        store = directory / "store"
        store.mkdir()
        ingest = fixture.intake.check.run([runner, "snapshot-import", store, digest], input=valid.stdout,
                                          capture_output=True)
        assert json.loads(ingest.stdout)["sha256"] == digest
        assert fixture.intake.sha(store / f"{digest}.ils") == digest
        print(f"{cloud.name}: exact older version imported, four negative reads refused, early deletion denied",
              flush=True)

        def server(producer, name):
            producer = directory / producer
            sha = fixture.intake.sha
            return [str(gateway), "serve-intake", str(runner), sha(runner), str(store),
                    digest, str(worker), sha(worker), str(producer), sha(producer), name]

        fixture.intake.check_live(directory, server("producer", "status.xml"),
                                  server("denied-producer", "denied.xml"), variables)
        (directory / "checks-passed").touch()
    except Exception as error:
        print(f"{cloud.name}: acceptance stopped at {error!s}; starting cleanup", flush=True)
        raise
    finally:
        while retention_attempted and (remaining := (deadline - datetime.now(timezone.utc)).total_seconds()) >= -1:
            time.sleep(min(remaining + 2, 20))
        cloud.cleanup(key)
        (directory / "cleanup-confirmed").touch()
        print(f"{cloud.name}: empty storage and deletion verified", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("provider", choices=("azure", "b2"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--azure-scope", type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("acceptance requires Python assertions")
    os.umask(0o077)
    directory = args.output.resolve()
    if directory.is_relative_to(fixture.ROOT):
        parser.error("choose a new private directory outside the checkout")
    directory.mkdir()
    if args.provider == "azure":
        if not args.azure_scope:
            parser.error("a disposable Azure account scope is required")
        cloud = Azure(json.loads(args.azure_scope.read_text()))
    else:
        cloud = B2(directory)
    # The operator and reader receive keys explicitly. Keep them out of all fixture subprocesses.
    for name in ("INTENTLOCK_AZURE_STORAGE_TOKEN", "INTENTLOCK_B2_KEY_ID", "INTENTLOCK_B2_APPLICATION_KEY",
                 "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AZURE_CLIENT_SECRET"):
        os.environ.pop(name, None)
    exercise(directory, cloud, fixture.prepare(directory))


if __name__ == "__main__":
    main()
