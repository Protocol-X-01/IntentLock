"""Run the approved and altered Azure appliance hardware acceptance cases."""
# Copyright 2026 Protocol-X. See LICENSE.
import argparse
import hashlib
import json
from pathlib import Path
import string
import subprocess
import sys
import tempfile


def read_json(path):
    with Path(path).open("rb") as stream:
        raw = stream.read((64 << 10) + 1)
    if len(raw) > 64 << 10:
        raise ValueError("acceptance JSON exceeds 64 KiB")
    return json.loads(raw, object_pairs_hook=unique_fields)


def unique_fields(pairs):
    value = {}
    for key, member in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON field {key}")
        value[key] = member
    return value


def fields(value, required):
    if not isinstance(value, dict) or value.keys() != set(required):
        raise ValueError("unexpected acceptance plan fields")
    return value


def token(value):
    return (isinstance(value, str) and len(value) == 64 and
            all(c in string.hexdigits.lower() for c in value) and value != "0" * 64)


def absolute(value):
    if not isinstance(value, str) or not value.startswith("/") or Path(value).as_posix() != value or ".." in Path(value).parts:
        raise ValueError("expected an absolute canonical path")
    return value


def profile(path):
    doc = read_json(absolute(path))
    for name in ("ApplianceManifestSHA256", "UKISHA256", "VHDSHA256", "PCR11SHA256"):
        if not token(doc[name]):
            raise ValueError(f"invalid image reference {name}")
    return doc


COMMON = {
    "Listen": "--listen", "Enrollment": "--enrollment", "Approval": "--approval",
    "Reviewer": "--reviewer", "Certificate": "--tls-cert", "Key": "--tls-key",
    "VCEK": "--vcek", "CRL": "--crl",
}


def configure(value, reference, audit):
    extra = {} if audit else {"Bundle": "--bundle", "Receipts": "--receipts"}
    args = fields(value, COMMON.keys() | extra.keys())
    options = []
    for key, flag in (COMMON | extra).items():
        options.extend((flag, args[key] if key == "Listen" else absolute(args[key])))
    enrollment_path = Path(args["Enrollment"])
    with enrollment_path.open("rb") as stream:
        enrollment = stream.read(8193)
    if len(enrollment) > 8192:
        raise ValueError("enrollment exceeds the provisioner size limit")
    policy = json.loads(enrollment, object_pairs_hook=unique_fields)
    plan = read_json(args["Approval"])["Plan"]
    if (plan["ManifestSHA256"] != reference["ApplianceManifestSHA256"] or
            plan["EnrollmentSHA256"] != hashlib.sha256(enrollment).hexdigest() or
            policy["PCR11"] != reference["PCR11SHA256"] or
            ("LedgerHead" in plan if audit else plan.get("LedgerHead") != "empty") or
            (plan["BundleSHA256"] == hashlib.sha256(b"").hexdigest()) != audit):
        raise ValueError("approval or enrollment does not match the image and case")
    return options, policy, plan


def invoke(stage, args, timeout, code=0):
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                                timeout=timeout, check=False)
        if result.returncode != code:
            raise ValueError(f"{stage} returned status {result.returncode}, expected {code}")
        output.seek(0)
        raw = output.read((1 << 20) + 1)
        if len(raw) > 1 << 20:
            raise ValueError(f"{stage} exceeded the output limit")
        return raw


def accept(plan, run=invoke):
    required = {"ReleaseTool", "ApprovedReference", "AlteredReference", "PolicySHA256",
                "Audit", "Release", "MatchingInit", "MatchingInspect", "AlteredInspect"}
    if "StartApproved" in plan:
        required.add("StartApproved")
    fields(plan, required)
    start = absolute(plan["StartApproved"]) if "StartApproved" in plan else None
    tool = absolute(plan["ReleaseTool"])
    init = absolute(plan["MatchingInit"])
    good_inspect = absolute(plan["MatchingInspect"])
    bad_inspect = absolute(plan["AlteredInspect"])
    expected_policy = plan["PolicySHA256"]
    if not token(expected_policy):
        raise ValueError("invalid witness council digest")
    approved = profile(plan["ApprovedReference"])
    altered = profile(plan["AlteredReference"])
    if any(approved[k] == altered[k] for k in (
            "ApplianceManifestSHA256", "UKISHA256", "VHDSHA256", "PCR11SHA256")):
        raise ValueError("the altered artifact must have distinct content and PCR 11")
    audit_args, negative_policy, negative_plan = configure(plan["Audit"], altered, True)
    if negative_plan["AuditBaselinePCR11"] != approved["PCR11SHA256"] or negative_plan.get("Witness"):
        raise ValueError("altered audit does not match the approved baseline and audit-only role")
    if plan["Audit"]["Listen"] == plan["Release"]["Listen"]:
        raise ValueError("the two disposable guests must use distinct listeners")
    if start is None:
        release_args = matching_options(plan["Release"], approved, negative_policy)

    expected = {
        "ManifestSHA256": altered["ApplianceManifestSHA256"],
        "EnrollmentSHA256": negative_plan["EnrollmentSHA256"],
        "ExpectedPCR11": approved["PCR11SHA256"],
        "ObservedPCR11": altered["PCR11SHA256"],
        "ReleaseWithheld": True,
    }
    checked = run("altered boot audit", [tool, "audit-boot", *audit_args], 150)
    finding = json.loads(checked, object_pairs_hook=unique_fields)
    if finding != expected or finding["ReleaseWithheld"] is not True:
        raise ValueError("altered boot audit did not authenticate the expected alternate PCR")
    if run("altered witness refusal", [bad_inspect], 30, 1):
        raise ValueError("altered witness returned unexpected data")
    if start is not None:
        run("switch to the approved fixture", [start], 1200)
        release_args = matching_options(plan["Release"], approved, negative_policy)
    staged = run("approved bundle release", [tool, "serve", *release_args], 150)
    if staged.strip() != b"Guest confirmed approved bundle staging":
        raise ValueError("missing approved guest staging acknowledgement")
    run("approved witness initialization", [init], 30)
    result = json.loads(run("approved witness inspection", [good_inspect], 30),
                        object_pairs_hook=unique_fields)
    if not isinstance(result, dict) or result.get("/il18/meta/policy") != expected_policy:
        raise ValueError("the approved witness did not return the independently pinned policy")
    return {
        "ApprovedImageSHA256": approved["VHDSHA256"],
        "AlteredImageSHA256": altered["VHDSHA256"],
        "BootAudit": expected,
        "StagingAcknowledged": True,
        "WitnessPolicySHA256": expected_policy,
    }


def matching_options(value, approved, negative_policy):
    options, policy, _ = configure(value, approved, False)
    if any(negative_policy[key] == policy[key] for key in ("ReportID", "VMUniqueID", "AKSHA256")):
        raise ValueError("the two disposable guests must use distinct identities")
    return options


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", help="private acceptance plan JSON")
    args = parser.parse_args()
    try:
        print(json.dumps(accept(read_json(args.plan)), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as err:
        print(f"Azure appliance acceptance failed: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
