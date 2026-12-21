"""Run a real Codex intake workflow against a verified loopback failover fixture."""
# Copyright 2026 Protocol-X. See LICENSE.
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import subprocess

spec = spec_from_file_location("s3_fixture", Path(__file__).with_name("s3-intake-live.py"))
fixture = module_from_spec(spec)
spec.loader.exec_module(fixture)


def consume(directory, digest, variables):
    assert re.fullmatch(r"[a-f0-9]{64}", digest)
    runner, worker, gateway = (directory / name for name in ("intentlock", "intentlock-eval", "intentlock-mcp"))
    sha = fixture.intake.sha
    archive = directory / "fallback.ils"
    assert sha(archive) == digest
    store = directory / "store"
    store.mkdir()
    imported = fixture.intake.check.run([runner, "snapshot-import", store, digest],
                                        input=archive.read_bytes(), capture_output=True)
    assert json.loads(imported.stdout)["sha256"] == digest
    assert sha(store / f"{digest}.ils") == digest

    def server(producer, name):
        producer = directory / producer
        return [str(gateway), "serve-intake", str(runner), sha(runner), str(store), digest,
                str(worker), sha(worker), str(producer), sha(producer), name]

    fixture.intake.check_live(directory, server("producer", "status.xml"),
                              server("denied-producer", "denied.xml"), variables)
    (directory / "checks-passed").touch()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--consume", metavar="SHA256", help=argparse.SUPPRESS)
    parser.add_argument("--monitor", action="store_true", help="keep the replica monitor running during live Codex intake")
    args = parser.parse_args()
    if not __debug__:
        parser.error("acceptance requires Python assertions")
    os.umask(0o077)
    directory = args.output.resolve()
    if directory.is_relative_to(fixture.ROOT):
        parser.error("choose a private directory outside the checkout")
    if args.consume:
        variables = {name: os.environ[name] for name in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")}
        consume(directory, args.consume, variables)
        return

    directory.mkdir()
    _, _, _, _, digest, _, variables = fixture.prepare(directory)
    env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], **variables,
           "INTENTLOCK_FAILOVER_FIXTURE_SHA": digest}
    if args.monitor:
        env["INTENTLOCK_MONITOR_FIXTURE_DIR"] = str(directory)
        case = "TestMonitorCodexFixture"
    else:
        env["INTENTLOCK_FAILOVER_FIXTURE_DIR"] = str(directory)
        case = "TestFailoverCodexFixture"
    subprocess.run(["go", "test", "-count=1", "-timeout=4m", "-v", "./cmd/intentlock-handoff",
                    "-run", f"^{case}$"], cwd=fixture.ROOT, env=env,
                   check=True, timeout=250)


if __name__ == "__main__":
    main()
