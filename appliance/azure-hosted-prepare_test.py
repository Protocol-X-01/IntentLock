"""Check the Azure template pins without changing cloud resources."""
# Copyright 2026 Protocol-X. See LICENSE.
import copy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
checks = runpy.run_path(str(ROOT / "azure-hosted-prepare.py"))
archive = runpy.run_path(str(ROOT / "build.py"))["archive"]


class HostedPreparationTest(unittest.TestCase):
    def setUp(self):
        self.base = json.loads((ROOT / "azure-lab-base.json").read_bytes())
        self.compute = json.loads((ROOT / "azure-lab-compute.json").read_bytes())
        self.boots = {
            "approved": {"Address": "10.71.0.11/24", "Provisioner": "10.71.0.5:7443",
                         "Operator": "10.71.0.5", "OperationPort": "7444"},
            "altered": {"Address": "10.71.0.12/24", "Provisioner": "10.71.0.5:7453",
                        "Operator": "10.71.0.5", "OperationPort": "7444"},
        }

    def test_measured_network(self):
        checks["check_network"](self.base, self.boots)
        for field, wrong in (
            ("Address", "10.71.0.20/24"),
            ("Provisioner", "10.71.0.5:7555"),
            ("Operator", "10.71.0.12"),
            ("OperationPort", "7445"),
        ):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.boots)
                changed["approved"][field] = wrong
                with self.assertRaises(ValueError):
                    checks["check_network"](self.base, changed)

    def test_witness_must_not_have_public_ip(self):
        for resource in self.base["resources"]:
            if resource["name"] == "il-approved-nic":
                resource["properties"]["ipConfigurations"][0]["properties"]["publicIPAddress"] = {"id": "unexpected"}
        with self.assertRaisesRegex(ValueError, "only NIC"):
            checks["check_network"](self.base, self.boots)

    def test_protected_tpm_profile(self):
        checks["check_compute"](self.compute)
        self.compute["resources"][1]["properties"]["securityProfile"]["uefiSettings"]["vTpmEnabled"] = False
        with self.assertRaisesRegex(ValueError, "SNP SKU"):
            checks["check_compute"](self.compute)

    def test_guest_state_must_persist(self):
        disk = self.compute["resources"][1]["properties"]["storageProfile"]["osDisk"]
        disk["managedDisk"]["securityProfile"]["securityEncryptionType"] = "NonPersistedTPM"
        with self.assertRaisesRegex(ValueError, "guest state"):
            checks["check_compute"](self.compute)

    def test_ledger_is_attached_separately_from_confidential_image(self):
        disk = self.compute["resources"][1]["properties"]["storageProfile"]["dataDisks"][0]
        disk["createOption"] = "FromImage"
        with self.assertRaisesRegex(ValueError, "attach its enrolled ledger"):
            checks["check_compute"](self.compute)

    def test_network_policy_reads_pinned_initramfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            build = Path(tmp)
            policy = self.boots["approved"]
            initrd = archive([("azure-boot.json", 0o100444, json.dumps(policy).encode())])
            (build / "guest.initrd").write_bytes(initrd)
            manifest = json.dumps({"guest.initrd": hashlib.sha256(initrd).hexdigest()}).encode()
            (build / "manifest.json").write_bytes(manifest)
            reference = {"ApplianceManifestSHA256": hashlib.sha256(manifest).hexdigest()}
            self.assertEqual(checks["embedded_boot"](build, reference), policy)
            (build / "guest.initrd").write_bytes(initrd + b"mismatch")
            with self.assertRaisesRegex(ValueError, "referenced initramfs"):
                checks["embedded_boot"](build, reference)

    def test_pinned_archive_requires_one_regular_policy_entry(self):
        policy = ("azure-boot.json", 0o100444, b"{}")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "guest.initrd"
            for content, message in (
                (archive([policy, policy]), "invalid measured initramfs entry"),
                (archive([(policy[0], 0o120777, b"other")]), "invalid measured initramfs entry"),
                (archive([policy])[:-4], "malformed measured initramfs compression"),
            ):
                with self.subTest(message=message):
                    path.write_bytes(content)
                    with self.assertRaisesRegex(ValueError, message):
                        checks["read_entry"](path, hashlib.sha256(content).hexdigest(), policy[0], 8192)


if __name__ == "__main__":
    unittest.main()
