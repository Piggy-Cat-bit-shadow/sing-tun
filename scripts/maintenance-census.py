#!/usr/bin/env python3
"""Every periodic wake-up and every read-pool in this package must be registered with an owner.

Why this exists
---------------
The read-buffer pool shipped for two years with a reclamation condition that could never be met on a busy interface: the
release was gated on the device going completely quiet. Nothing caught it because nothing asked the question "which
periodic mechanisms exist, who owns each, and how does each end". The kernel has that ledger for its own maintenance
loops (`scripts/ci/maintenance-loop-census.py`); this package had none, so the same class of defect had no gate here.

What it checks
--------------
Every non-test `time.NewTicker` / `time.AfterFunc` / `time.NewTimer` and every read-pool release entry point in the
package must appear in `docs/maintenance-census.md` as `path:line - what it is - how it stops`. Coordinates, not shapes:
a moved timer is a stale row, which is exactly the drift this is meant to catch.

It is deliberately small. It does not try to understand the code; it asks whether a human has written down what the
mechanism is and how it ends.

Usage
-----
    python scripts/maintenance-census.py [--root .] [--check]
    python scripts/maintenance-census.py --selftest

Exit status: 0 pass, 1 unregistered or drifted entry, 2 input error.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile

DOC_PATH = os.path.join("docs", "maintenance-census.md")

PATTERNS = [
    ("ticker", re.compile(r"time\.NewTicker\(")),
    ("afterfunc", re.compile(r"time\.AfterFunc\(")),
    ("timer", re.compile(r"time\.NewTimer\(")),
    ("pool-release", re.compile(r"func \(s \*goReadSlots\) (sleep|release)\(\)")),
]

ROW = re.compile(r"^\|\s*`([^`:]+):(\d+)`\s*\|")


def tracked_go_files(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "*.go"], capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit("error: %s is not a git checkout" % root)
    return [line for line in out.stdout.splitlines() if line and not line.endswith("_test.go")]


def scan(root):
    """Return the coordinates of every mechanism this gate wants registered."""
    found = {}
    for name in tracked_go_files(root):
        path = os.path.join(root, name)
        with open(path, encoding="utf-8") as handle:
            for number, line in enumerate(handle, 1):
                for kind, pattern in PATTERNS:
                    if pattern.search(line):
                        found[(name.replace(os.sep, "/"), number)] = (kind, line.strip())
    return found


def registered(root):
    """Coordinates the census document claims, with the row text for reporting."""
    path = os.path.join(root, DOC_PATH)
    if not os.path.isfile(path):
        raise SystemExit("error: %s is missing; the census is the artifact, not this script" % DOC_PATH)
    rows = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            match = ROW.match(line)
            if match:
                rows[(match.group(1), int(match.group(2)))] = line.strip()
    return rows


def check(root):
    found = scan(root)
    rows = registered(root)
    problems = []
    for coordinate in sorted(found):
        if coordinate not in rows:
            kind, text = found[coordinate]
            problems.append("unregistered %s at %s:%d - %s" % (kind, coordinate[0], coordinate[1], text))
    for coordinate in sorted(rows):
        if coordinate not in found:
            problems.append("drifted row %s:%d - the census names a mechanism that is no longer there"
                            % coordinate)
    if problems:
        print("maintenance census does not describe this tree:", file=sys.stderr)
        for problem in problems:
            print("  " + problem, file=sys.stderr)
        return 1
    print("maintenance census: all %d mechanism(s) are registered" % len(found))
    return 0


def selftest():
    """A fixture with one registered mechanism, one unregistered and one drifted row."""
    with tempfile.TemporaryDirectory() as work:
        root = work
        os.makedirs(os.path.join(root, "docs"))
        source = os.path.join(root, "stack.go")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write("package tun\n\nfunc a() { _ = time.NewTicker(0) }\nfunc b() { _ = time.AfterFunc(0, nil) }\n")
        with open(os.path.join(root, DOC_PATH), "w", encoding="utf-8") as handle:
            handle.write("| coordinate | what | how it stops |\n|---|---|---|\n")
            handle.write("| `stack.go:3` | keepalive | close |\n")
            handle.write("| `stack.go:99` | gone | close |\n")
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        result = check(root)
        if result != 1:
            print("selftest: expected exit 1 (one unregistered, one drifted), got %d" % result, file=sys.stderr)
            return 1
        print("selftest: the gate rejects an unregistered mechanism and a drifted row")
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=".")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest:
        sys.exit(selftest())
    sys.exit(check(args.root))


if __name__ == "__main__":
    main()
