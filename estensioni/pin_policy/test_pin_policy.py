"""Test dell'estensione separata pin_policy (non fa parte della suite del
nucleo). Esecuzione dalla radice del repository:
    python -m pytest -q estensioni/pin_policy
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rlp
from eth_keys import keys
from eth_utils import keccak, to_checksum_address
from walletguard import DataStore
from walletguard.detectors.eip7702 import analyze
from tests.allowlist_fixture import FIXTURE_CODE, FIXTURE_CODEHASH
from pin_policy import valuta_con_pin, controlla_delega

PK = keys.PrivateKey(b"\x11" * 32)
EOA = PK.public_key.to_checksum_address()
A = to_checksum_address("0x" + "aa" * 20)   # delegato post-migrazione
B = to_checksum_address("0x" + "bb" * 20)   # altro delegato in allowlist
ZERO = "0x" + "00" * 20

def _store():
    s = DataStore()
    s.add_delegate(1, A, FIXTURE_CODEHASH, "A")
    s.add_delegate(1, B, FIXTURE_CODEHASH, "B")
    return s

def _req(chain, deleg, corrente, code=FIXTURE_CODE):
    d = keccak(b"\x05" + rlp.encode([chain, bytes.fromhex(deleg[2:]), 5]))
    sig = PK.sign_msg_hash(d)
    return {"type": "eip7702_authorization", "intended_eoa": EOA,
            "authorization": {"chain_id": chain, "delegate": deleg, "nonce": 5,
                              "y_parity": sig.v, "r": hex(sig.r), "s": hex(sig.s)},
            "context": {"active_chain_id": 1, "authority_current_nonce": 5,
                        "authority_current_code": corrente, "delegate_code": code}}

PIN = {EOA: A}
DELEGA_A = {"delegation": A}

def test_baseline_nucleo_ridelega_e_solo_warn():
    assert analyze(_req(1, B, DELEGA_A), _store()).verdict.name == "WARN"

def test_p1_ridelega_su_conto_migrato_block():
    r = valuta_con_pin(_req(1, B, DELEGA_A), _store(), PIN)
    assert r.verdict.name == "BLOCK"
    assert any(s["code"] == "P1" for s in r.to_dict()["signals"])

def test_p1_azzeramento_block():
    assert valuta_con_pin(_req(1, ZERO, DELEGA_A, code="0x"), _store(), PIN).verdict.name == "BLOCK"

def test_p2_chain_id_zero_block():
    assert valuta_con_pin(_req(0, A, DELEGA_A), _store(), PIN).verdict.name == "BLOCK"

def test_p3_stessa_delega_resta_allow():
    assert valuta_con_pin(_req(1, A, DELEGA_A), _store(), PIN).verdict.name == "ALLOW"

def test_conto_non_migrato_comportamento_invariato():
    for args in [(1, B, DELEGA_A), (1, A, "empty"), (0, A, DELEGA_A)]:
        assert (valuta_con_pin(_req(*args), _store(), {}).verdict
                == analyze(_req(*args), _store()).verdict)

def test_w1_monitor():
    ok = "0xef0100" + A[2:].lower()
    assert controlla_delega(ok, A)["stato"] == "OK"
    assert controlla_delega("0xef0100" + B[2:].lower(), A)["motivo"].startswith("ri-delegato")
    assert controlla_delega("0x", A)["motivo"] == "delega azzerata"
