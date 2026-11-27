#!/usr/bin/env python3
"""
WalletGuard — one-command verification (PASS / FAIL).

Runs, in order:
  1. the offline test suite (pytest), which must pass;
  2. the end-to-end demos on a local Anvil chain (Prague hardfork), if
     Foundry (anvil, cast >= 1.5.0) is available:
       - demo_7702.py: wallet hooks before signing and before sending;
       - demo_casello.py: a real client (cast) sending through the RPC
         guard, which blocks unapproved EIP-7702 delegations before they
         reach the node.

Prints one final line, PASS or FAIL, and exits 0 only on PASS.

Usage:
    python verify.py                 # e2e runs if Foundry is found, else reported as SKIPPED
    python verify.py --require-e2e   # FAIL if the e2e demo cannot run (used in CI)

Optional environment variables: WG_ANVIL, WG_CAST (paths to the binaries).
Nothing here touches a public network: the demo starts its own Anvil on
127.0.0.1 with test-only keys and no funds.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MIN_FOUNDRY = (1, 5, 0)


def _binary(name: str, env: str) -> str | None:
    return os.environ.get(env) or shutil.which(name)


def _version(binary: str) -> tuple[int, int, int] | None:
    try:
        out = subprocess.run([binary, "--version"], capture_output=True,
                             text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
    return tuple(int(x) for x in m.groups()) if m else None


def run_tests() -> tuple[bool, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
         "--deselect", "tests/test_e2e_anvil.py"],
        cwd=ROOT, capture_output=True, text=True)
    tail = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else proc.stderr.strip()
    return proc.returncode == 0, tail


DEMOS = [
    ("end-to-end demo (Anvil, Prague)", "demo_7702.py", "risultato_demo.json"),
    ("RPC guard demo (wallet -> guard -> Anvil)", "demo_casello.py",
     "risultato_casello.json"),
]


def _foundry() -> tuple[dict | None, str]:
    anvil, cast = _binary("anvil", "WG_ANVIL"), _binary("cast", "WG_CAST")
    if not anvil or not cast:
        return None, "Foundry (anvil, cast) not found"
    va, vc = _version(anvil), _version(cast)
    if not va or not vc or min(va, vc) < MIN_FOUNDRY:
        return None, f"Foundry >= {'.'.join(map(str, MIN_FOUNDRY))} required"
    return {**os.environ, "WG_ANVIL": anvil, "WG_CAST": cast}, ""


def run_e2e(script: str, result_name: str) -> tuple[str, str]:
    """Return (status, detail) with status in PASS / FAIL / SKIPPED."""
    env, why = _foundry()
    if env is None:
        return "SKIPPED", why
    result_file = ROOT / "demo_e2e" / result_name
    before = result_file.stat().st_mtime_ns if result_file.exists() else None
    proc = subprocess.run([sys.executable, str(ROOT / "demo_e2e" / script)],
                          cwd=ROOT, env=env, capture_output=True, text=True)
    lines = proc.stdout.strip().splitlines()
    last = lines[-1] if lines else proc.stderr.strip()[-300:]
    if not result_file.exists() or result_file.stat().st_mtime_ns == before:
        err = proc.stderr.strip().splitlines()
        return "FAIL", "demo did not complete: " + (err[-1] if err else last)
    try:
        result = json.loads(result_file.read_text())
        checks = result.get("verifiche", [])
        ok = (proc.returncode == 0 and result.get("esito") == "TUTTE LE VERIFICHE OK"
              and checks and all(c.get("ok") for c in checks))
        detail = f"{sum(bool(c.get('ok')) for c in checks)}/{len(checks)} checks — {last}"
    except (OSError, ValueError):
        ok, detail = False, last
    return ("PASS" if ok else "FAIL"), detail


def main() -> int:
    require_e2e = "--require-e2e" in sys.argv[1:]
    print("WalletGuard verification")
    t_ok, t_detail = run_tests()
    print(f"  [{'PASS' if t_ok else 'FAIL'}] offline tests: {t_detail}")
    ok = t_ok
    skipped = False
    for label, script, result_name in DEMOS:
        e_status, e_detail = run_e2e(script, result_name)
        print(f"  [{e_status}] {label}: {e_detail}")
        if e_status == "SKIPPED":
            skipped = True
            ok = ok and not require_e2e
        else:
            ok = ok and e_status == "PASS"
    if skipped and not require_e2e:
        print("  note: the end-to-end part was not run; install Foundry to run it")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
