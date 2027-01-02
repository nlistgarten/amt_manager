"""Scan all lockfiles. Only tolerate specific, inactive Cargo options until review."""
import datetime
import json
from pathlib import Path
import subprocess
import sys

LOCKS = ["pubspec.lock", "rust-core/Cargo.lock", "relay-server/Cargo.lock"]
# Cargo locks jiff's defmt support even when the compiled graph uses it not.
# The zbus 4.x/zvariant 4.x entries were retired with the keyring-core wiring
# replacement: no lockfile selects those versions any more. Never waive a
# reachable package.
INACTIVE = {
    ("proc-macro-error2", "2.0.1", "RUSTSEC-2026-0173"),
}
REVIEW = datetime.date(2027, 3, 29)


def inactive(finding, tree, today):
    return finding in INACTIVE and finding[:2] not in tree and today < REVIEW


def main():
    before = REVIEW - datetime.timedelta(days=1)
    for example in INACTIVE:
        if (not inactive(example, set(), before)
                or inactive(example, {example[:2]}, before)
                or inactive(example, set(), REVIEW)
                or inactive((*example[:2], "NEW"), set(), before)):
            sys.exit("Invalid advisory policy")

    args = ["osv-scanner", "scan", "source", "--format", "json", "--all-packages"]
    for lock in LOCKS:
        args.extend(["--lockfile", lock])
    scan = subprocess.run(args, stdout=subprocess.PIPE, check=False)
    if scan.returncode not in (0, 1):
        sys.exit(f"OSV scan failed ({scan.returncode})")
    results = json.loads(scan.stdout)["results"]
    sources = {Path(r["source"]["path"]).resolve() for r in results if r["packages"]}
    if sources != {Path(lock).resolve() for lock in LOCKS}:
        sys.exit("OSV did not scan all expected lockfiles")

    active = set()
    for lock in LOCKS[1:]:
        output = subprocess.check_output([
            "cargo", "tree", "--locked", "--target", "all", "--prefix", "none",
            "--format", "{p}", "--manifest-path", str(Path(lock).with_name("Cargo.toml")),
        ], text=True)
        for line in output.splitlines():
            name, version, *_ = line.split()
            active.add((name, version.removeprefix("v")))
    findings = {(p["package"]["name"], p["package"]["version"], v["id"])
                for r in results for p in r["packages"] for v in p.get("vulnerabilities", [])}
    if scan.returncode and not findings:
        sys.exit("OSV reported an unexplained failure")
    failed = False
    for finding in sorted(findings):
        waived = inactive(finding, active, datetime.date.today())
        print(f"Inactive until {REVIEW}" if waived else "Review required", *finding)
        failed |= not waived
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
