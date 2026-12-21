"""Build a deterministic Linux amd64 initramfs from pinned IL-G18 inputs."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess

ROOT = Path(__file__).resolve().parent.parent
os.chdir(ROOT)

def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()

def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode()

def archive(entries):
    raw = bytearray()
    for index, (name, mode, data) in enumerate(entries + [("TRAILER!!!", 0, b"")], 1):
        filename = name.encode() + b"\0"
        fields = (index, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(filename), 0)
        raw.extend(b"070701" + "".join(f"{n:08x}" for n in fields).encode())
        raw.extend(filename)
        raw.extend(bytes((-len(raw)) % 4))
        raw.extend(data)
        raw.extend(bytes((-len(raw)) % 4))
    return gzip.compress(raw, compresslevel=9, mtime=0)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--kernel-sha256", required=True)
    parser.add_argument("--hardware", action="store_true",
                        help="require appliance drivers in the embedded kernel config")
    parser.add_argument("--kernel-profile", choices=("qemu", "azure"), default="qemu")
    parser.add_argument("--azure-boot", type=Path, help="measured private-network boot policy")
    parser.add_argument("--ikconfig-tool", type=Path)
    parser.add_argument("--ikconfig-tool-sha256")
    parser.add_argument("--policy", type=Path, help="native virtio boot policy")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    azure_boot = None
    if args.azure_boot is not None:
        if args.kernel_profile != "azure":
            parser.error("Azure boot policy requires the Azure kernel profile")
        if args.policy is not None:
            parser.error("connected Azure images take the witness key from the signed release plan")
        boot = json.loads(args.azure_boot.read_bytes())
        keys = ("Address", "Provisioner", "ServerName", "Ledger", "Reviewer", "Operator", "OperationPort", "Certificate")
        if (set(boot) - {"LabDiagnostics"} != set(keys) or
                any(not isinstance(boot[key], str) or not boot[key] for key in keys) or
                "LabDiagnostics" in boot and boot["LabDiagnostics"] is not True):
            parser.error("invalid Azure boot policy fields")
        if "LabDiagnostics" in boot:
            keys += ("LabDiagnostics",)
        azure_boot = compact({key: boot[key] for key in keys})
        if len(azure_boot) > 8192:
            parser.error("Azure boot policy exceeds its length limit")
    if sha(args.kernel) != args.kernel_sha256:
        parser.error("kernel digest mismatch")
    if args.hardware or args.kernel_profile == "azure":
        if (args.ikconfig_tool is None or
                sha(args.ikconfig_tool) != args.ikconfig_tool_sha256):
            parser.error("independently pinned extract-ikconfig required")
        config = subprocess.check_output(
            [args.ikconfig_tool.resolve(), args.kernel.resolve()], timeout=60
        )
        subprocess.run(
            ["python3", "appliance/kernel-check.py", "--profile", args.kernel_profile, "-"],
            input=config, check=True
        )
    policy = None
    if azure_boot is None:
        if args.policy is None:
            parser.error("native virtio boot requires --policy")
        policy = json.loads(args.policy.read_bytes())
        if list(policy) != ["Provisioner", "Witness"] or any(
            not isinstance(policy[k], str) or len(policy[k]) != n or
            any(c not in "0123456789abcdef" for c in policy[k])
            for k, n in [("Provisioner", 64), ("Witness", 66)]
        ):
            parser.error("invalid public boot policy")
    subprocess.run(["sha256sum", "--status", "-c", "confidential/freeze.sha256"], check=True)
    args.output.mkdir(parents=True, exist_ok=False)
    work = args.output / "go"
    work.mkdir()
    for source in sorted(Path("bin/g18/go").iterdir()):
        if source.suffix == ".go" or source.name in ("go.mod", "go.sum"):
            shutil.copyfile(source, work / source.name)
    for source in sorted(Path("appliance/testdata").glob("*.go")):
        shutil.copyfile(source, work / source.name)
    def replace(filename, before, after):
        path = work / filename
        text = path.read_text()
        if text.count(before) != 1:
            raise ValueError(f"unexpected pinned source in {filename}: {before}")
        path.write_text(text.replace(before, after))

    # Append the new pin to preserve the order of the existing canonical fields.
    path = work / "snp.go"
    text = path.read_text()
    offset = text.index("\n}", text.index("type Guest struct {"))
    path.write_text(text[:offset] + "\n AuthorKey string" + text[offset:])
    replace("snp.go", "exactBytes(g.IDKey, 48)", "exactBytes(g.IDKey, 48) && exactBytes(g.AuthorKey, 48) && g.IDKey != g.AuthorKey")
    replace("snp.go", "r.SignerInfo != 0", "!authorizedLaunchKeys(g, r)")
    replace("fixture_test.go", "r.IdKeyDigest = unhex(g.IDKey)",
            "r.IdKeyDigest = unhex(g.IDKey);r.AuthorKeyDigest=unhex(g.AuthorKey);r.SignerInfo=1")
    replace("snp_test.go", "1, 256}", '1, 256, strings.Repeat("05",48)}')
    if azure_boot is not None:
        for source in sorted(Path("appliance/testdata/azure").glob("*.go")):
            shutil.copyfile(source, work / source.name)
        replace("snp.go", "AuthorKey string", 'AuthorKey string\n AzureEnrollment string `json:",omitempty"`\n AzureContinuity string `json:",omitempty"`')
        replace("snp.go", "func (g Guest) valid() bool {",
                "func (g Guest) valid() bool {\n if g.azureBound() { return azureIdentity(g) }")
        replace("snp.go", "|| !g.valid() {\n\t\treturn false",
                '|| g.azureBound() || !g.valid() {\n\t\treturn false')
        replace("snp_test.go", '1, 256, strings.Repeat("05",48)}', '1, 256, strings.Repeat("05",48), "", ""}')
        replace("channel.go", "report, e := readFrame(c, 4096)", "report, e := readFrame(c, operationEvidenceLimit(g))")
        replace("channel.go", "context.WithTimeout(ctx, 10*time.Second)", "context.WithTimeout(ctx, operationTimeout(g))")
        replace("channel.go", "root, k, b, verifyHardware)", "root, k, b, verifyOperationHardware)")
        replace("service.go", "return emitWitness(application(s.Data))", "return inspectAzureWitness(&d, root, head, s, os.Stdin)")
        replace("init.go", """policy, e := decodeBootPolicy()
	if e != nil {
		return e
	}
	return bootVirtio(console, policy)""", "return bootAzure(console)")
    replace("platform.go", "IMATail                 []string", 'IMATail                 []string\n SecurePrefix string `json:",omitempty"`')
    replace("platform.go", "func secureStart() []byte {", "func secureStart(prefix []byte) []byte {")
    replace("platform.go", "extend(make([]byte, 32), []string{hash(append(b, 1))})",
            "extend(prefix, []string{hash(append(b, 1))})")
    replace("platform.go", "secure := extend(secureStart(), p.SecureTail)", """prefix:=make([]byte,32)
    if p.SecurePrefix!=""{
        if !validHex(p.SecurePrefix,32){return nil}
        prefix=unhex(p.SecurePrefix)
    }
    secure:=extend(secureStart(prefix),p.SecureTail)""")
    journal = work / "journal.go"
    source = journal.read_text()
    hook = """func main() {
        if os.Getpid() == 1 {
            if boot() != nil { for { time.Sleep(time.Hour) } }
            return
        }
        if len(os.Args) == 2 && os.Args[1] == "measure-self" { return }
        if len(os.Args) == 7 && (os.Args[1] == "release" || os.Args[1] == "audit-launch" || os.Args[1] == "inventory") {
            if err := release(os.Args[2:], os.Args[1]); err != nil {
                if err == errLaunchMismatch {
                    fmt.Fprintln(os.Stderr, err)
                    os.Exit(42)
                }
                os.Exit(1)
            }
            return
        }
    """
    assert source.count("func main() {") == 1
    if azure_boot is not None:
        hook += """if len(os.Args) == 4 && os.Args[1] == "checkpoint" {
            if err := requestAzureCheckpoint(os.Args[2], os.Args[3]); err != nil {
                fmt.Fprintln(os.Stderr, err)
                os.Exit(1)
            }
            return
        }
    """
    journal.write_text(source.replace("func main() {", hook))
    executable = args.output.absolute() / "intentlock-appliance"
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", CGO_ENABLED="0", GOOS="linux", GOARCH="amd64")
    if azure_boot is not None:
        offline = dict(env, GOPROXY="off")
        module = ROOT / "appliance/azure-evidence"
        shutil.copytree(module, work / "azure-evidence")
        subprocess.run(["go", "mod", "edit", "-go=1.27.4", "-require=intentlock/azure-evidence@v0.0.0",
                        "-replace=intentlock/azure-evidence=./azure-evidence"], cwd=work, env=offline, check=True)
        sums = work / "go.sum"
        sums.write_text("\n".join(sorted(set(sums.read_text().splitlines()) |
                                         set((module / "go.sum").read_text().splitlines()))) + "\n")
        subprocess.run(["go", "mod", "tidy"], cwd=work, env=offline, check=True)
    pins = {"runner":"intentlock", "worker":"intentlock-trial", "vault":"intentlock-vault"}
    flags = " ".join(f"-X main.{role}Pin={sha(Path('bin/g18') / name)}" for role, name in pins.items())
    subprocess.run(["go","build","-mod=readonly","-trimpath","-buildvcs=false","-ldflags",flags,
                    "-o",executable,"."],cwd=work,env=env,check=True)
    for name in (*pins.values(), "etcdctl"):
        shutil.copyfile(Path("bin/g18") / name, args.output/name)
        (args.output/name).chmod(0o755)
    dependencies = {name:sha(args.output/name) for name in (*pins.values(),"etcdctl")}
    (args.output/"broker-dependencies.json").write_bytes(compact(dependencies))
    binary = executable.read_bytes()
    entries = [(d, stat.S_IFDIR | 0o755, b"") for d in ("dev", "proc", "sys", "keys", "state", "security")]
    if policy is not None:
        entries.append(("boot-policy.json", stat.S_IFREG | 0o444, compact(policy)))
    entries += [(name, stat.S_IFREG | 0o555, binary) for name in ("init", "signer")]
    if azure_boot is not None:
        entries.append(("azure-boot.json", stat.S_IFREG | 0o444, azure_boot))
    if args.kernel_profile == "azure":
        collector = args.output.absolute() / "azure-collect"
        subprocess.run(
            ["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
             "-o", collector, "./cmd/azure-collect"],
            cwd=ROOT / "appliance/azure-evidence", env=env, check=True,
        )
        entries.append(("azure-collect", stat.S_IFREG | 0o555, collector.read_bytes()))
    (args.output/"guest.initrd").write_bytes(archive(entries))
    shutil.copyfile(args.kernel, args.output/"kernel")
    manifest = {name:sha(args.output/name) for name in ("kernel","guest.initrd","intentlock-appliance")}
    (args.output/"manifest.json").write_bytes(compact(manifest))

if __name__ == "__main__":
    main()
