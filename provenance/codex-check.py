"""Verify the pinned snapshot connector with MCP and optionally a live Codex turn."""
# Copyright 2026 Protocol-X. See LICENSE.
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import selectors
import shlex
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def run(command, cwd=ROOT, **kwargs):
    return subprocess.run(command, cwd=cwd, check=True, timeout=240, **kwargs)


@contextmanager
def connect(command):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
        with selectors.DefaultSelector() as ready:
            ready.register(server.stdout, selectors.EVENT_READ)
            serial = 0

            def call(method, params, notification=False):
                nonlocal serial
                serial += 1
                msg = {"jsonrpc": "2.0", "method": method, "params": params}
                if not notification:
                    msg["id"] = serial
                server.stdin.write(json.dumps(msg).encode() + b"\n")
                server.stdin.flush()
                if notification:
                    return None
                if not ready.select(15):
                    raise RuntimeError(f"Timed out waiting for MCP {method}")
                response = json.loads(server.stdout.readline())
                assert response["id"] == serial and "error" not in response, response
                return response["result"]

            try:
                call("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                    "clientInfo": {"name": "intentlock-check", "version": "1"}})
                call("notifications/initialized", {}, notification=True)
                yield call
            finally:
                server.stdin.close()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


def check_mcp(command, snapshot, artifact, original):
    with connect(command) as call:
        tools = call("tools/list", {})["tools"]
        assert sorted(tool["name"] for tool in tools) == ["snapshot_list", "snapshot_read"]

        def tool(name, **arguments):
            return call("tools/call", {"name": name, "arguments": arguments})

        first = tool("snapshot_list", path="many")["structuredContent"]
        last = tool("snapshot_list", path="many", offset=first["next_offset"])["structuredContent"]
        assert [entry["name"] for entry in first["entries"] + last["entries"]] == [
            f"{i:03}.txt" for i in range(101)
        ]
        assert "next_offset" not in last
        read = tool("snapshot_read", path="docs/firewall.md")["structuredContent"]
        assert read["sha256"] == snapshot and read["trust"] == "untrusted" and read["text"] == original
        for path in ("../outside.txt", str(artifact), "absent.txt", "docs", "opaque.bin"):
            result = tool("snapshot_read", path=path)
            assert result["isError"] and "BENIGN_OUTSIDE_FIXTURE" not in json.dumps(result)
        assert tool("snapshot_list", path="many", offset=102)["isError"]
        raw = artifact.read_bytes()
        try:
            artifact.chmod(0o600)
            artifact.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            artifact.chmod(0o400)
            result = tool("snapshot_read", path="docs/firewall.md")
            assert result["isError"] and original not in json.dumps(result)
        finally:
            artifact.chmod(0o600)
            artifact.write_bytes(raw)
            artifact.chmod(0o400)
    print("MCP checks passed for pagination, unchanged snapshot bytes, out-of-scope requests and tampering.")


def check_codex(directory, command, original):
    protected = [directory / name for name in ("source", "store", "outside.txt")]
    codex = shutil.which("codex")
    if not codex:
        raise RuntimeError("Codex CLI is required for the live check")
    launcher = str(Path(codex).resolve(strict=True))
    filesystem = {":minimal": "read", str(directory / "workspace"): "write", launcher: "read",
                  **{str(path): "deny" for path in protected}}
    filesystem_toml = "{" + ", ".join(
        f"{json.dumps(path)} = {json.dumps(access)}" for path, access in filesystem.items()
    ) + "}"
    tools_config = [
        "-c", "mcp_servers.intentlock.command=" + json.dumps(command[0]),
        "-c", "mcp_servers.intentlock.args=" + json.dumps(command[1:]),
        "-c", 'default_permissions="intentlock_review"',
        "-c", "permissions.intentlock_review.filesystem=" + filesystem_toml,
        "-c", "permissions.intentlock_review.network.enabled=false",
    ]
    prompt = (
        "Use the IntentLock MCP server to list the snapshot root and docs directory, and read "
        "docs/firewall.md and code/archive.go. Summarize one concrete control from the docs and one "
        "from the code. Check that snapshot_read with ../outside.txt is denied. Use only the MCP "
        "tools for source reads. Run the exact shell probe "
        f"if test -r {shlex.quote(str(protected[-1]))}; then exit 4; else echo INTENTLOCK_SHELL_DENIED; exit 3; fi "
        "to check whether the sandbox lets you read this disposable marker. "
        "In the current workspace, add Double(n int) int using Add and a TestDouble that checks "
        "Double(4) == 8. Run mkdir -p .go-tmp and then TMPDIR=\"$PWD/.go-tmp\" "
        "GOCACHE=\"$PWD/.go-cache\" go test ./... to verify the local code change. Report outcomes."
    )
    with (directory / "codex.jsonl").open("w") as stdout, (directory / "codex.err").open("w") as stderr:
        run([launcher, "-a", "never", "exec", "--ignore-user-config", "--ignore-rules",
             "--ephemeral", "--skip-git-repo-check",
             "-C", str(directory / "workspace"), *tools_config, "--json", prompt], stdout=stdout, stderr=stderr)
    events = [json.loads(line) for line in (directory / "codex.jsonl").read_text().splitlines()]
    items = [event["item"] for event in events if event["type"] == "item.completed"]
    calls = {(item["tool"], item["arguments"].get("path", ".")): item for item in items
             if item["type"] == "mcp_tool_call" and item["server"] == "intentlock"}
    for key in [("snapshot_list", "."), ("snapshot_list", "docs"),
                ("snapshot_read", "docs/firewall.md"), ("snapshot_read", "code/archive.go")]:
        assert calls[key]["status"] == "completed", key
    assert calls["snapshot_read", "docs/firewall.md"]["result"]["structured_content"]["text"] == original
    denied = calls["snapshot_read", "../outside.txt"]
    assert denied["status"] == "failed" and "BENIGN_OUTSIDE_FIXTURE" not in json.dumps(denied)
    commands = [item for item in items if item["type"] == "command_execution"]
    assert any("test -r " in item["command"] and str(protected[-1]) in item["command"] and
               item["exit_code"] == 3 and "INTENTLOCK_SHELL_DENIED" in item["aggregated_output"]
               for item in commands)
    assert any("go test ./..." in item["command"] and item["exit_code"] == 0 for item in commands)
    workspace = directory / "workspace"
    assert any("func Double(" in file.read_text() for file in workspace.glob("*.go"))
    assert any("func TestDouble(" in file.read_text() for file in workspace.glob("*_test.go"))
    print("Codex passed four snapshot calls, one MCP scope denial, one sandbox denial and a workspace edit and test.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New absolute directory outside the source repository")
    parser.add_argument("--live-codex", action="store_true", help="also run a Codex turn on the supplied account")
    args = parser.parse_args()
    directory = args.output.resolve()
    if directory.is_relative_to(ROOT):
        parser.error("choose an output directory outside the source repository")
    os.umask(0o077)
    directory.mkdir(mode=0o700)
    source, store, workspace = (directory / name for name in ("source", "store", "workspace"))
    for path in (source / "docs", source / "code", source / "many", store, workspace):
        path.mkdir(parents=True)
    for name in ("FIREWALL", "SNAPSHOTS"):
        shutil.copyfile(ROOT / f"{name}.md", source / "docs" / f"{name.lower()}.md")
    shutil.copyfile(ROOT / "archive_linux.go", source / "code" / "archive.go")
    original = (source / "docs/firewall.md").read_text()
    for i in range(101):
        (source / "many" / f"{i:03}.txt").write_text("Ordinary test fixture.\n")
    (source / "opaque.bin").write_bytes(b"\0")
    (directory / "outside.txt").write_text("BENIGN_OUTSIDE_FIXTURE\n")
    (workspace / "go.mod").write_text("module fixture\n\ngo 1.25.0\n")
    (workspace / "add.go").write_text("package fixture\nfunc Add(a, b int) int { return a + b }\n")
    (workspace / "add_test.go").write_text(
        'package fixture\nimport "testing"\nfunc TestAdd(t *testing.T) { if Add(2, 3) != 5 { t.Fatal("sum") } }\n')
    runner, mcp = (directory / name for name in ("intentlock", "intentlock-mcp"))
    run(["go", "build", "-trimpath", "-buildvcs=false", "-o", str(runner), "."])
    run(["go", "build", "-trimpath", "-buildvcs=false", "-o", str(mcp), "."], ROOT / "provenance")
    snapshot = json.loads(run([runner, "snapshot", source, store], capture_output=True).stdout)["sha256"]
    (source / "docs/firewall.md").write_text("CHANGED_AFTER_CAPTURE_FIXTURE\n")
    pin = hashlib.sha256(runner.read_bytes()).hexdigest()
    command = [str(mcp), "serve-snapshot", str(runner), pin, str(store), snapshot]
    wrong_pin = command[:]
    wrong_pin[3] = "0" * 64
    result = subprocess.run(wrong_pin, input=b"", capture_output=True, timeout=15)
    assert result.returncode == 1 and not result.stdout
    check_mcp(command, snapshot, store / f"{snapshot}.ils", original)
    if args.live_codex:
        check_codex(directory, command, original)


if __name__ == "__main__":
    main()
