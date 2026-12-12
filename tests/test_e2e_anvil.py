"""
Test end-to-end su Anvil locale (hardfork Prague): esegue demo_e2e/demo_7702.py.

Si SALTA (non fallisce) se anvil/cast non sono disponibili o sono piu'
vecchi di 1.5.0: in quel caso la parte EVM NON e' verificata e i test
Python coprono solo la parte crittografica e le regole.
Binari: PATH, oppure le variabili WG_ANVIL e WG_CAST.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo_e2e" / "demo_7702.py"


def _bin(name: str, env: str):
    return os.environ.get(env) or shutil.which(name)


def _ok_version(path: str) -> bool:
    out = subprocess.run([path, "--version"], capture_output=True, text=True)
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", out.stdout)
    return bool(m) and tuple(map(int, m.groups())) >= (1, 5, 0)


ANVIL, CAST = _bin("anvil", "WG_ANVIL"), _bin("cast", "WG_CAST")
DISPONIBILE = bool(ANVIL and CAST and _ok_version(ANVIL) and _ok_version(CAST))


@pytest.mark.skipif(not DISPONIBILE,
                    reason="Foundry >= 1.5.0 (anvil, cast) non disponibile: "
                           "parte EVM non verificata")
def test_demo_e2e_anvil_prague():
    proc = subprocess.run([sys.executable, str(DEMO)], capture_output=True,
                          text=True, timeout=300, cwd=ROOT)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    esito = json.loads((ROOT / "demo_e2e" / "risultato_demo.json").read_text())
    assert esito["esito"] == "TUTTE LE VERIFICHE OK"
    assert esito["chain"] == {"id": 31337, "hardfork": "prague",
                              "host": "127.0.0.1", "fork": None}
    assert all(v["ok"] for v in esito["verifiche"])


CASELLO = ROOT / "demo_e2e" / "demo_casello.py"


@pytest.mark.skipif(not DISPONIBILE,
                    reason="Foundry >= 1.5.0 (anvil, cast) non disponibile: "
                           "parte EVM non verificata")
def test_demo_casello_rpc_anvil_prague():
    """v1.5: un client reale (cast) passa dal casello RPC; la delega verso un
    contratto non approvato non arriva al nodo, quella verificata si'."""
    proc = subprocess.run([sys.executable, str(CASELLO)], capture_output=True,
                          text=True, timeout=300, cwd=ROOT)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    esito = json.loads((ROOT / "demo_e2e" / "risultato_casello.json").read_text())
    assert esito["esito"] == "TUTTE LE VERIFICHE OK"
    assert esito["chain"] == {"id": 31337, "hardfork": "prague",
                              "host": "127.0.0.1", "fork": None}
    assert all(v["ok"] for v in esito["verifiche"])


RESIDUO = ROOT / "demo_e2e" / "demo_residuo.py"


@pytest.mark.skipif(not DISPONIBILE,
                    reason="Foundry >= 1.5.0 (anvil, cast) non disponibile: "
                           "parte EVM non verificata")
def test_demo_residuo_s13_anvil_prague():
    """v1.7 (S1.3): delegato pulito ma storage residuo / initialize rubato.
    Senza S1.3 il saldo va a zero, con S1.3 resta intatto (4/4)."""
    proc = subprocess.run([sys.executable, str(RESIDUO)], capture_output=True,
                          text=True, timeout=300, cwd=ROOT)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "TUTTO OK (4/4)" in proc.stdout
