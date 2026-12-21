"""Offline validation of measured QEMU launch inputs."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from identity import prepare_identity
from launch import BOOT_ARGS, SNP_POLICY, launch_args

class LaunchPlanTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        d = self.directory
        names = ("kernel", "guest.initrd", "intentlock-appliance")
        for name in names:
            (d / name).write_bytes(name.encode())
        m = {name: hashlib.sha256((d/name).read_bytes()).hexdigest() for name in names}
        raw = json.dumps(m).encode()
        (d/"manifest.json").write_bytes(raw)
        for name in ("qemu", "firmware"):
            (d/name).write_bytes(name.encode())
        self.reference = dict(Manifest=hashlib.sha256(raw).hexdigest(), Launch="ab"*48,
                              FirmwareMode="single-rom", Firmware=hashlib.sha256(b"firmware").hexdigest(),
                              CPU="EPYC-Milan", VCPUs=2, GuestFeatures="0x1", CommandLine=BOOT_ARGS)
        block, auth, id_pin, author_pin = prepare_identity(
            bytes.fromhex(self.reference["Launch"]), 1, bytes(16), bytes(16),
            ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1()),
        )
        (d/"id-block").write_bytes(block)
        (d/"id-auth").write_bytes(auth)
        with (d/"ledger").open("wb") as f:
            f.truncate(16 << 20)
        self.args = SimpleNamespace(image=d, firmware=d/"firmware", qemu=d/"qemu",
                                    qemu_sha256=hashlib.sha256(b"qemu").hexdigest(),
                                    id_block=d/"id-block", id_auth=d/"id-auth",
                                    ledger=d/"ledger", tpm_socket=d/"tpm",
                                    provision=d/"provision", operations=d/"operations",
                                    machine="pc-q35-11.1", id_key_sha384=id_pin, author_key_sha384=author_pin)

    def test_args_pin_boot_material(self):
        cmd = launch_args(self.args,self.reference)
        snp = json.loads(next(arg for arg in cmd if arg.startswith('{"qom-type"')))
        self.assertTrue(snp["kernel-hashes"])
        self.assertEqual(snp["policy"],SNP_POLICY)
        self.assertEqual(cmd[cmd.index("-append")+1],self.reference["CommandLine"])
        self.assertEqual(cmd[cmd.index("-cpu")+1],self.reference["CPU"])
        self.assertIn("threads=1",cmd[cmd.index("-smp")+1])
        self.assertIn("accel=kvm",cmd[cmd.index("-machine")+1])
        self.assertNotIn("-net",cmd)

    def test_measurement_drift(self):
        updates = [dict(Vars="00"*32),dict(Firmware="00"*32),dict(CommandLine="init=/bin/sh"),
                   dict(Launch="ff"*48),dict(GuestFeatures="0x2"),dict(VCPUs=True)]
        for update in updates:
            with self.subTest(update=update), self.assertRaises(ValueError):
                launch_args(self.args,dict(self.reference,**update))
        with (self.directory/"guest.initrd").open("ab") as f:
            f.write(b"modified")
        with self.assertRaisesRegex(ValueError,"guest.initrd"):
            launch_args(self.args,self.reference)

    def test_untrusted_or_mutated_launch_identity(self):
        author_pin = self.args.author_key_sha384
        self.args.author_key_sha384 = "00"*48
        with self.assertRaisesRegex(ValueError,"identity key digest"):
            launch_args(self.args,self.reference)
        self.args.author_key_sha384 = author_pin
        for path, offset in ((self.args.id_block, 49),(self.args.id_auth, 1664)):
            original=path.read_bytes()
            tampered=bytearray(original)
            tampered[offset]^=1
            path.write_bytes(tampered)
            with self.assertRaises(InvalidSignature):
                launch_args(self.args,self.reference)
            path.write_bytes(original)

    def test_hardware_gate_never_execs_without_devices(self):
        from launch import main
        argv=["launch.py"]
        for arg,value in vars(self.args).items():
            argv.extend(["--"+arg.replace("_","-"),str(value)])
        path=self.directory/"reference"
        path.write_text(json.dumps(self.reference))
        argv.extend(["--reference",str(path)])
        real_stat=Path.stat
        def missing(path,*args,**kwargs):
            if str(path)=="/dev/sev":
                raise FileNotFoundError("/dev/sev")
            return real_stat(path,*args,**kwargs)
        with mock.patch("sys.argv",argv),mock.patch.object(Path,"stat",missing),mock.patch("os.execv") as launch:
            with self.assertRaises(SystemExit) as raised:
                main()
            self.assertEqual(raised.exception.code,1)
            launch.assert_not_called()

if __name__=="__main__":
    unittest.main()
