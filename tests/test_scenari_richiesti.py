"""
Scenari richiesti per la demo difensiva EIP-7702 (S1.1, S1.1b).

Ogni scenario e' coperto in due modi:
  - con firme prodotte qui da una chiave FITTIZIA (helper _firma);
  - dove possibile, con firme prodotte da Foundry `cast` 1.7.1
    (fixture cast_signed_auths.json): riscontro indipendente del digest
    keccak256(0x05 || rlp([chain_id, delegate, nonce])).

Regola trasversale verificata: il contesto insufficiente produce WARN,
mai ALLOW.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import rlp
from eth_keys import keys
from eth_utils import keccak, to_checksum_address

from walletguard import DataStore, analyze
from walletguard.detectors.eip7702 import _auth_digest, _recover_authority
from walletguard.verdict import Verdict
from tests.allowlist_fixture import FIXTURE_CODE, FIXTURE_CODEHASH, fixture_store

FIXTURES = Path(__file__).parent / "fixtures"

# Chiavi fittizie, solo test locale.
CHIAVE_EOA = keys.PrivateKey(
    keccak(text="walletguard-demo: EOA fittizio, solo test locale"))
CHIAVE_ALTRA = keys.PrivateKey(
    keccak(text="walletguard-demo: altra chiave fittizia"))
EOA = CHIAVE_EOA.public_key.to_checksum_address()

APPROVATO = "0x1111111111111111111111111111111111111111"   # in data/
SCONOSCIUTO = "0x9999999999999999999999999999999999999999"
APPROVATO_2 = "0x8888888888888888888888888888888888888888"  # solo in store di test


def _firma(chiave, chain_id: int, delegate: str, nonce: int) -> dict:
    sig = chiave.sign_msg_hash(_auth_digest(chain_id, delegate, nonce))
    return {"chain_id": chain_id, "delegate": delegate, "nonce": nonce,
            "y_parity": sig.v, "r": hex(sig.r), "s": hex(sig.s)}


def _richiesta(auth: dict, code="empty", active=1, nonce=7) -> dict:
    return {
        "type": "eip7702_authorization",
        "intended_eoa": EOA,
        "authorization": auth,
        "context": {"active_chain_id": active,
                    "authority_current_nonce": nonce,
                    "authority_current_code": code,
                    "delegate_code": FIXTURE_CODE},
    }


def _store_con_secondo_approvato() -> DataStore:
    store = fixture_store()
    store.add_delegate(1, APPROVATO_2, FIXTURE_CODEHASH, label="secondo delegato (test)")
    return store


def _decodifica_cast(hex_rlp: str) -> dict:
    chain_id, addr, nonce, y, r, s = rlp.decode(bytes.fromhex(hex_rlp[2:]))
    n = lambda b: int.from_bytes(b, "big")  # noqa: E731
    return {"chain_id": n(chain_id), "delegate": to_checksum_address(addr),
            "nonce": n(nonce), "y_parity": n(y), "r": hex(n(r)), "s": hex(n(s))}


@pytest.fixture(scope="module")
def cast_auths() -> dict:
    return json.loads((FIXTURES / "cast_signed_auths.json").read_text())


# --- 1. delegato approvato e uguale a quello richiesto -> ALLOW ------------

def test_delegato_approvato_uguale_al_corrente_allow():
    req = _richiesta(_firma(CHIAVE_EOA, 1, APPROVATO, 7),
                     code={"delegation": APPROVATO})
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.ALLOW, res.signals
    assert res.signals == []


def test_delegato_approvato_firma_cast_allow(cast_auths):
    req = _richiesta(_decodifica_cast(cast_auths["approved_chain1_nonce7"]),
                     code={"delegation": APPROVATO})
    req["intended_eoa"] = cast_auths["authority"]
    assert analyze(req, fixture_store()).verdict == Verdict.ALLOW


# --- 2. delegato sconosciuto -> BLOCK --------------------------------------

def test_delegato_sconosciuto_block():
    res = analyze(_richiesta(_firma(CHIAVE_EOA, 1, SCONOSCIUTO, 7)), fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert any("non in allowlist" in s.reason for s in res.signals)


def test_delegato_sconosciuto_block_prima_della_firma():
    # Richiesta non ancora firmata: l'autorita' non e' verificabile (WARN),
    # ma il delegato sconosciuto basta per BLOCK: la chiave non va usata.
    auth = {"chain_id": 1, "delegate": SCONOSCIUTO, "nonce": 7}
    res = analyze(_richiesta(auth), fixture_store())
    assert res.verdict == Verdict.BLOCK


# --- 3. delegato corrente diverso ma approvato -> WARN ---------------------

def test_delegato_corrente_diverso_ma_approvato_warn():
    req = _richiesta(_firma(CHIAVE_EOA, 1, APPROVATO, 7),
                     code={"delegation": APPROVATO_2})
    res = analyze(req, _store_con_secondo_approvato())
    assert res.verdict == Verdict.WARN
    assert any("cambio di delegato" in s.reason for s in res.signals)


def test_regressione_cambio_verso_delegato_sconosciuto_block():
    # Bug trovato dalla demo e2e: con delega corrente approvata, il delegato
    # RICHIESTO non veniva controllato e uno sconosciuto passava come WARN.
    req = _richiesta(_firma(CHIAVE_EOA, 1, SCONOSCIUTO, 7),
                     code={"delegation": APPROVATO})
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert any("non in allowlist" in s.reason for s in res.signals)


# --- 4. autorita' firmataria diversa dall'EOA atteso -> BLOCK --------------

def test_autorita_diversa_block():
    res = analyze(_richiesta(_firma(CHIAVE_ALTRA, 1, APPROVATO, 7)), fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert any("diversa dall'EOA" in s.reason for s in res.signals)


def test_autorita_cast_diversa_dall_eoa_atteso_block(cast_auths):
    # Firma valida di cast, ma l'utente intende aggiornare un altro EOA.
    req = _richiesta(_decodifica_cast(cast_auths["approved_chain1_nonce7"]))
    req["intended_eoa"] = CHIAVE_ALTRA.public_key.to_checksum_address()
    assert analyze(req, fixture_store()).verdict == Verdict.BLOCK


# --- 5. chain ID 0 con delegato sconosciuto -> BLOCK -----------------------

def test_chain_id_zero_delegato_sconosciuto_block():
    res = analyze(_richiesta(_firma(CHIAVE_EOA, 0, SCONOSCIUTO, 7)), fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert any(s.code == "S1.1b" and s.verdict == Verdict.BLOCK
               for s in res.signals)


def test_chain_id_zero_firma_cast_block(cast_auths):
    req = _richiesta(_decodifica_cast(cast_auths["unknown_chain0_nonce7"]))
    req["intended_eoa"] = cast_auths["authority"]
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert "S1.1b" in {s.code for s in res.signals}


def test_chain_id_zero_delegato_approvato_resta_warn():
    # Confine della regola: chain_id 0 non e' mai ALLOW, nemmeno se approvato.
    res = analyze(_richiesta(_firma(CHIAVE_EOA, 0, APPROVATO, 7)), fixture_store())
    assert res.verdict == Verdict.WARN


# --- 6. contesto insufficiente -> WARN, mai ALLOW --------------------------

def _benigna() -> dict:
    return _richiesta(_firma(CHIAVE_EOA, 1, APPROVATO, 7))


def test_benigna_di_partenza_e_allow():
    # Controllo del punto di partenza: senza tagli al contesto e' ALLOW,
    # cosi' i WARN qui sotto dipendono solo dal dato rimosso.
    assert analyze(_benigna(), fixture_store()).verdict == Verdict.ALLOW


@pytest.mark.parametrize("taglio", [
    "context.active_chain_id",
    "context.authority_current_nonce",
    "context.authority_current_code",
    "context",
    "intended_eoa",
    # v1.2: i tagli "authorization.r/s/y_parity" sono stati spostati in
    # test_validazione_7702.py: una firma PARZIALE e' malformata -> BLOCK.
    # Resta qui (WARN) il caso legittimo della richiesta non ancora firmata.
    "firma_intera",
])
def test_contesto_insufficiente_warn_mai_allow(taglio):
    if taglio == "firma_intera":
        req = copy.deepcopy(_benigna())
        for f in ("y_parity", "r", "s"):
            del req["authorization"][f]
        res = analyze(req, fixture_store())
        assert res.verdict == Verdict.WARN, res.signals
        return
    req = copy.deepcopy(_benigna())
    *percorso, ultimo = taglio.split(".")
    nodo = req
    for p in percorso:
        nodo = nodo[p]
    del nodo[ultimo]
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.WARN, (taglio, res.signals)
    assert res.verdict != Verdict.ALLOW


def test_codice_corrente_in_formato_ignoto_warn():
    req = _benigna()
    req["context"]["authority_current_code"] = {"qualcosa": "di ignoto"}
    assert analyze(req, fixture_store()).verdict == Verdict.WARN


# --- riscontro indipendente del digest -------------------------------------

def test_digest_coerente_con_cast(cast_auths):
    for chiave in ("approved_chain1_nonce7", "unknown_chain0_nonce7"):
        auth = _decodifica_cast(cast_auths[chiave])
        assert _recover_authority(auth) == cast_auths["authority"] == EOA
