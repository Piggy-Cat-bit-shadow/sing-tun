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
Every non-test `time.NewTicker` / `time.AfterFunc` / `time.NewTimer`, every read-pool release entry point, and every
expiry callback the package's own timer wheel arms (`X.expire = ...`) must appear in `docs/maintenance-census.md` as
`path:line - what it is - how it stops`. Coordinates, not shapes: a moved timer is a stale row, which is exactly the
drift this is meant to catch.

The wheel callbacks are included because the wheel is this package's own scheduler: a node whose callback loses its
owner, or whose cancellation is dropped, is a periodic wake-up with no one accountable - and it never appears as a
`time.*` constructor at all.

The same question is asked by `go test` (TestEveryPeriodicMechanismIsRegistered), so the normal test entry
(`make test` in .github/workflows/test.yml) enforces it without anyone remembering to run this script. This script is
the local half and the one place both directions (unregistered and drifted) are diagnosed separately.

Usage
-----
    python scripts/maintenance-census.py [--root .] [--check]
    python scripts/maintenance-census.py --selftest

Exit status: 0 pass, 1 unregistered or drifted entry, 2 input error.
"""

import argparse
import contextlib
import io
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
    ("wheel-expiry", re.compile(r"\.expire\s*=")),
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
    """Return the problems, each tagged unregistered or drifted."""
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
    return problems


def check_and_report(root):
    problems = check(root)
    if problems:
        print("maintenance census does not describe this tree:", file=sys.stderr)
        for problem in problems:
            print("  " + problem, file=sys.stderr)
        return 1
    print("maintenance census: all %d mechanism(s) are registered" % len(scan(root)))
    return 0


def write_fixture(root, source, rows):
    os.makedirs(os.path.join(root, "docs"), exist_ok=True)
    with open(os.path.join(root, "stack.go"), "w", encoding="utf-8") as handle:
        handle.write("package tun\n\nfunc time_now() time.Time { return time.Now() }\n" + source)
    with open(os.path.join(root, DOC_PATH), "w", encoding="utf-8") as handle:
        handle.write("| coordinate | what | how it stops |\n|---|---|---|\n")
        for row in rows:
            handle.write(row + "\n")
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)


def diagnostic(root):
    """Run the check and return (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = check_and_report(root)
    return code, out.getvalue(), err.getvalue()


def selftest():
    """Unregistered, drifted and clean are three separate cases with their own diagnostics."""
    cases = [
        # name, source, rows, expected diagnostic fragment, expected code
        ("unregistered", "func a() { _ = time.NewTicker(0) }\n", [], "unregistered ticker at stack.go:4", 1),
        ("drift", "func a() {}\n", ["| `stack.go:99` | gone | close |"], "drifted row stack.go:99", 1),
        ("clean", "func a() { _ = time.NewTicker(0) }\n", ["| `stack.go:4` | keepalive | close |"], None, 0),
    ]
    with tempfile.TemporaryDirectory() as work:
        for name, source, rows, fragment, want_code in cases:
            root = os.path.join(work, name)
            os.makedirs(root)
            write_fixture(root, source, rows)
            code, _, err = diagnostic(root)
            if code != want_code:
                print("selftest %s: expected exit %d, got %d\n%s" % (name, want_code, code, err), file=sys.stderr)
                return 1
            if fragment is None:
                if err:
                    print("selftest %s: expected no diagnostics, got:\n%s" % (name, err), file=sys.stderr)
                    return 1
                continue
            if fragment not in err:
                print("selftest %s: expected diagnostic %r, got:\n%s" % (name, fragment, err), file=sys.stderr)
                return 1
            # Each case must report only its own class: an unregistered fixture has no stale row,
            # and a drifted fixture has no unregistered construct.
            other = "drifted" if name == "unregistered" else "unregistered"
            if other in err:
                print("selftest %s: diagnostic mixed %r into:\n%s" % (name, other, err), file=sys.stderr)
                return 1
            print("selftest %s: exit %d, diagnostic %r" % (name, code, fragment))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=".")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest:
        sys.exit(selftest())
    sys.exit(check_and_report(args.root))


if __name__ == "__main__":
    main()
