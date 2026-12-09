#!/usr/bin/env bash
# scripts/check-bindgen-syn.sh — in every lockfile, bindgen and the
# prettyplease it formats with are built on the same syn.
#
# bindgen 0.73.1 and later (0.73.2 is the newest) accept syn ">=2, <4" and
# prettyplease ">=0.2.7, <0.4" as two independent ranges, but hand
# prettyplease a syn::File they parse themselves: it compiles only when both
# resolve to one syn major (prettyplease 0.2 is built on syn 2, 0.3 on
# syn 3). A whole-graph `cargo update` resolves them together. A targeted
# one (`cargo update -p <crate>`, as Dependabot runs it) can split them:
# when the updated crate reaches syn 3, Cargo unlocks syn 3 and re-locks
# bindgen's edge to the syn 2 that other crates keep in the lockfile, while
# prettyplease 0.3 stays on syn 3. The FIPS build (aws-lc-fips-sys builds
# bindgen) then fails with E0277 in bindgen's lib.rs, after the module's
# CMake build; this check names the split in seconds.
#
# The fix, in the directory the message names: `cargo update -p bindgen`,
# which moves bindgen's syn edge back and nothing else.
#
# Remove this check once a bindgen release ties the two ranges together
# (rust-lang/rust-bindgen#3506) and the lockfiles lock it.
#
# Needs python3 (3.11 or later: tomllib). Runs from anywhere.
#
# Usage: scripts/check-bindgen-syn.sh [LOCKFILE…]   (default: every tracked Cargo.lock)
#        scripts/check-bindgen-syn.sh --self-test
set -euo pipefail

if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 not found — the bindgen/syn lockfile check cannot run" >&2
    exit 1
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export SEAWORTHY_LOCK_ROOT="$root"
exec python3 - "$@" <<'PY'
import os
import subprocess
import sys
import tomllib

ROOT = os.environ["SEAWORTHY_LOCK_ROOT"]


def edge(packages, entry):
    """The (name, version) a lockfile dependency entry names: `name`,
    `name version` or `name version (source)`."""
    fields = entry.split(" ")
    name = fields[0]
    if len(fields) > 1:
        return name, fields[1]
    versions = packages.get(name, [])
    return (name, versions[0]) if len(versions) == 1 else (name, None)


def syn_of(packages, deps, package):
    """The syn version `package` (name, version) depends on, or None."""
    for entry in deps.get(package, []):
        name, version = edge(packages, entry)
        if name == "syn":
            return version
    return None


def findings(label, text):
    lock = tomllib.loads(text)
    packages, deps = {}, {}
    for package in lock.get("package", []):
        key = (package["name"], package["version"])
        packages.setdefault(package["name"], []).append(package["version"])
        deps[key] = package.get("dependencies", [])
    found, checked = [], []
    for version in packages.get("bindgen", []):
        bindgen = ("bindgen", version)
        pretty = None
        for entry in deps[bindgen]:
            name, pv = edge(packages, entry)
            if name == "prettyplease":
                pretty = (name, pv)
        if pretty is None:
            checked.append(f"bindgen {version} (no prettyplease)")
            continue
        ours, theirs = syn_of(packages, deps, bindgen), syn_of(packages, deps, pretty)
        if ours is None or theirs is None or ours.split(".")[0] != theirs.split(".")[0]:
            found.append(
                f"{label}: bindgen {version} is on syn {ours or '?'} but prettyplease "
                f"{pretty[1]} is on syn {theirs or '?'}: the FIPS build fails (E0277 in "
                f"bindgen's lib.rs). Fix: `cargo update -p bindgen` in "
                f"{os.path.dirname(label) or '.'}"
            )
        else:
            checked.append(f"bindgen {version} and prettyplease {pretty[1]} on syn {ours}")
    return found, checked


def lockfiles():
    out = subprocess.run(
        ["git", "-C", ROOT, "ls-files", "--", "*Cargo.lock", "Cargo.lock"],
        check=True, capture_output=True, text=True,
    ).stdout
    return [os.path.join(ROOT, line) for line in out.splitlines() if line]


def run(args):
    if any(arg.startswith("-") for arg in args):
        sys.exit(f"unknown option {next(a for a in args if a.startswith('-'))}")
    problems = []
    for path in [os.path.abspath(a) for a in args] or lockfiles():
        label = os.path.relpath(path, ROOT) if path.startswith(ROOT) else path
        with open(path) as f:
            found, checked = findings(label, f.read())
        problems += found
        if not found:
            print(f"check-bindgen-syn: {label}: {'; '.join(checked) or 'no bindgen'}")
    for problem in problems:
        print(f"check-bindgen-syn: {problem}", file=sys.stderr)
    return 1 if problems else 0


def lock(*packages):
    text = "version = 4\n"
    for name, version, dependencies in packages:
        text += f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
        if dependencies:
            text += "dependencies = [\n" + "".join(f' "{d}",\n' for d in dependencies) + "]\n"
    return text


def self_test():
    syn2, syn3 = ("syn", "2.0.119", []), ("syn", "3.0.10", [])
    pp3 = ("prettyplease", "0.3.0", ["syn 3.0.10"])
    pp2 = ("prettyplease", "0.2.37", ["syn 2.0.119"])
    cases = [
        ("both on syn 3", lock(("bindgen", "0.73.2", ["prettyplease", "syn 3.0.10"]), pp3, syn2, syn3), 0),
        ("both on syn 2", lock(("bindgen", "0.73.2", ["prettyplease", "syn 2.0.119"]), pp2, syn2, syn3), 0),
        ("one syn in the lockfile", lock(("bindgen", "0.73.2", ["prettyplease", "syn"]), ("prettyplease", "0.3.0", ["syn"]), syn3), 0),
        ("bindgen on syn 2, prettyplease on syn 3", lock(("bindgen", "0.73.2", ["prettyplease", "syn 2.0.119"]), pp3, syn2, syn3), 1),
        ("bindgen on syn 3, prettyplease on syn 2", lock(("bindgen", "0.73.2", ["prettyplease", "syn 3.0.10"]), pp2, syn2, syn3), 1),
        ("two bindgens, one split", lock(
            ("bindgen", "0.72.1", ["prettyplease 0.2.37", "syn 2.0.119"]),
            ("bindgen", "0.73.2", ["prettyplease 0.3.0", "syn 2.0.119"]),
            pp2, pp3, syn2, syn3), 1),
        ("bindgen without prettyplease", lock(("bindgen", "0.73.2", ["syn 2.0.119"]), syn2, syn3), 0),
        ("no bindgen", lock(syn2, syn3), 0),
    ]
    rc = 0
    for name, text, expected in cases:
        got = len(findings("fixture/Cargo.lock", text)[0])
        if got == expected:
            print(f"ok:   self-test {name} ({got} finding(s))")
        else:
            print(f"FAIL: self-test {name}: expected {expected} finding(s), got {got}")
            rc = 1
    return rc


if __name__ == "__main__":
    args = sys.argv[1:]
    sys.exit(self_test() if args == ["--self-test"] else run(args))
PY
