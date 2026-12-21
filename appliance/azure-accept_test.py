"""Check that only complete, ordered Azure acceptance evidence passes."""
# Copyright 2026 Protocol-X. See LICENSE.
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest


accept = runpy.run_path(str(Path(__file__).with_name("azure-accept.py")))["accept"]


class AcceptanceTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.approved = self.profile("a")
        self.altered = self.profile("b")
        self.policy = "cf" * 32
        self.plan = {
            "ApprovedReference": self.write("approved.json", self.approved),
            "AlteredReference": self.write("altered.json", self.altered),
            "ReleaseTool": str(self.root / "azure-release"),
            "PolicySHA256": self.policy,
            "Audit": self.case(True),
            "Release": self.case(False),
            "MatchingInit": str(self.root / "init"),
            "MatchingInspect": str(self.root / "inspect-good"),
            "AlteredInspect": str(self.root / "inspect-bad"),
        }
        self.audit = {
            "ManifestSHA256": self.altered["ApplianceManifestSHA256"],
            "EnrollmentSHA256": hashlib.sha256(Path(self.plan["Audit"]["Enrollment"]).read_bytes()).hexdigest(),
            "ExpectedPCR11": self.approved["PCR11SHA256"],
            "ObservedPCR11": self.altered["PCR11SHA256"],
            "ReleaseWithheld": True,
        }
        self.calls = []

    @staticmethod
    def profile(prefix):
        return {name: prefix + hex(i)[2:] * 63 for i, name in enumerate(
            ("ApplianceManifestSHA256", "UKISHA256", "VHDSHA256", "PCR11SHA256"), 1)}

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value))
        return str(path)

    def case(self, audit):
        tag, peer = ("audit", "8") if audit else ("release", "9")
        reference = self.altered if audit else self.approved
        policy = {"PCR7": "28" * 32, "PCR10": ("cd" if audit else "ab") * 32,
                  "PCR11": reference["PCR11SHA256"], "ReportID": peer * 64,
                  "VMUniqueID": f"vm-{peer}", "AKSHA256": peer * 64}
        enrollment = self.write(tag + ".json", policy)
        plan = {
            "ManifestSHA256": reference["ApplianceManifestSHA256"],
            "EnrollmentSHA256": hashlib.sha256(Path(enrollment).read_bytes()).hexdigest(),
            "BundleSHA256": hashlib.sha256(b"" if audit else b"test").hexdigest(),
            "Witness": "" if audit else peer * 66,
        }
        if audit:
            plan["AuditBaselinePCR11"] = self.approved["PCR11SHA256"]
        else:
            plan["LedgerHead"] = "empty"
        approval = self.write(tag + "-approval.json", {"Plan": plan})
        cfg = {name: str(self.root / name) for name in ("Reviewer", "Certificate", "Key", "VCEK", "CRL")}
        cfg.update({"Listen": "10.71.0.5:744" + peer, "Enrollment": enrollment, "Approval": approval})
        if not audit:
            cfg.update({name: str(self.root / name) for name in ("Bundle", "Receipts")})
        return cfg

    def run_case(self, stage, args, timeout, code=0):
        self.calls.append(stage)
        if stage == "altered boot audit":
            self.assertNotIn("--altered-pcr11", args)
            self.assertNotIn("--bundle", args)
            self.assertNotIn("--receipts", args)
            return json.dumps(self.audit).encode()
        if stage == "altered witness refusal":
            self.assertEqual(code, 1)
            return b""
        if stage == "approved bundle release":
            self.assertIn("--bundle", args)
            return b"Guest confirmed approved bundle staging"
        if stage == "approved witness initialization":
            return b""
        if stage == "approved witness inspection":
            return json.dumps({"/il18/meta/policy": self.policy}).encode()
        self.fail(stage)

    def test_all_checks(self):
        result = accept(self.plan, self.run_case)
        self.assertEqual(result["WitnessPolicySHA256"], self.policy)
        self.assertEqual(self.calls, ["altered boot audit", "altered witness refusal", "approved bundle release",
                                      "approved witness initialization", "approved witness inspection"])

    def test_wrong_pcr_stops_before_bundle(self):
        self.audit["ObservedPCR11"] = self.approved["PCR11SHA256"]
        with self.assertRaisesRegex(ValueError, "did not authenticate"):
            accept(self.plan, self.run_case)
        self.assertEqual(self.calls, ["altered boot audit"])

    def test_initial_acceptance_requires_empty_ledger_approval(self):
        path = Path(self.plan["Release"]["Approval"])
        approval = json.loads(path.read_text())
        approval["Plan"]["LedgerHead"] = "35" * 32
        path.write_text(json.dumps(approval))
        with self.assertRaisesRegex(ValueError, "does not match the image and case"):
            accept(self.plan, self.run_case)
        self.assertEqual(self.calls, [])

    def test_audit_approval_must_pin_the_approved_baseline(self):
        path = Path(self.plan["Audit"]["Approval"])
        approval = json.loads(path.read_text())
        approval["Plan"]["AuditBaselinePCR11"] = self.altered["PCR11SHA256"]
        path.write_text(json.dumps(approval))
        with self.assertRaisesRegex(ValueError, "does not match the approved baseline"):
            accept(self.plan, self.run_case)
        self.assertEqual(self.calls, [])

    def test_cases_must_use_distinct_protected_tpm_keys(self):
        audit_enrollment = Path(self.plan["Audit"]["Enrollment"])
        release_enrollment = Path(self.plan["Release"]["Enrollment"])
        release = json.loads(release_enrollment.read_text())
        release["AKSHA256"] = json.loads(audit_enrollment.read_text())["AKSHA256"]
        release_enrollment.write_text(json.dumps(release))
        path = Path(self.plan["Release"]["Approval"])
        approval = json.loads(path.read_text())
        approval["Plan"]["EnrollmentSHA256"] = hashlib.sha256(release_enrollment.read_bytes()).hexdigest()
        path.write_text(json.dumps(approval))
        with self.assertRaisesRegex(ValueError, "must use distinct identities"):
            accept(self.plan, self.run_case)
        self.assertEqual(self.calls, [])

    def test_sequential_fixture_prepares_approved_only_after_altered_checks(self):
        self.plan["StartApproved"] = str(self.root / "start-approved")
        approval = Path(self.plan["Release"]["Approval"])
        document = approval.read_bytes()
        approval.unlink()

        def sequential(stage, args, timeout, code=0):
            if stage == "switch to the approved fixture":
                self.assertEqual(self.calls, ["altered boot audit", "altered witness refusal"])
                self.calls.append(stage)
                approval.write_bytes(document)
                return b""
            return self.run_case(stage, args, timeout, code)

        result = accept(self.plan, sequential)
        self.assertEqual(result["WitnessPolicySHA256"], self.policy)
        self.assertIn("switch to the approved fixture", self.calls)

    def test_timeout_cannot_count_as_audit(self):
        def no_connection(stage, args, timeout, code=0):
            self.calls.append(stage)
            raise subprocess.TimeoutExpired(args[0], timeout)
        with self.assertRaises(subprocess.TimeoutExpired):
            accept(self.plan, no_connection)
        self.assertEqual(self.calls, ["altered boot audit"])

    def test_council_policy_is_independently_pinned(self):
        self.plan["PolicySHA256"] = "ef" * 32
        with self.assertRaisesRegex(ValueError, "independently pinned policy"):
            accept(self.plan, self.run_case)

    def test_same_fixture_is_ineligible(self):
        self.plan["AlteredReference"] = self.plan["ApprovedReference"]
        with self.assertRaisesRegex(ValueError, "distinct content"):
            accept(self.plan, self.run_case)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
