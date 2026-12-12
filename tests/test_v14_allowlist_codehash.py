"""Test v1.4 - P0-3 (allowlist legata a chain, indirizzo e codehash del
bytecode runtime) e controllo esplicito della firma low-s.

Il delegato reale e' MarkerDelegate della demo (demo_e2e/MarkerDelegate.json).
Il suo bytecode runtime viene estratto qui dal creation bytecode versionato;
la verifica contro eth_getCode su Anvil la fa la demo (Fase 0), non questi
test, che restano offline.
"""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path

import pytest
from eth_keys import keys
from eth_utils import keccak

import walletguard.data_store as data_store_mod
from walletguard import DataStore, analyze
from walletguard.detectors.eip7702 import _auth_digest, _recover_authority
from walletguard.detectors.eip7702_validazione import SECP256K1_HALF_N, SECP256K1_N
from walletguard.verdict import Verdict
from tests.allowlist_fixture import FIXTURE_CODE, FIXTURE_CODEHASH, fixture_store

ROOT = Path(__file__).resolve().parent.parent
ARTIFACT = json.loads((ROOT / "demo_e2e" / "MarkerDelegate.json").read_text())
DEMO_FILE = data_store_mod.DATA_DIR / data_store_mod.DEMO_VERIFIED_FILE_NAME

MARKER = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
MARKER_CHAIN = 31337
MARKER_CODEHASH = "0x0b68413b34c39cfc1e57fea2ad9fe5581e07a013d1bb08c4156632a4a16ed8b9"
ESEMPIO = "0x1111111111111111111111111111111111111111"

CHIAVE = keys.PrivateKey(keccak(text="walletguard-demo: EOA fittizio, solo test locale"))
EOA = CHIAVE.public_key.to_checksum_address()


def _runtime_da_creation(creation_hex: str) -> str:
    """Estrae il runtime dal creation bytecode di solc:
    ... PUSH1 len DUP1 PUSH1 off PUSH0 CODECOPY PUSH0 RETURN INVALID <runtime>."""
    c = bytes.fromhex(creation_hex[2:])
    i = c.index(bytes.fromhex("5f395ff3fe"))
    assert c[i - 5] == 0x60 and c[i - 3] == 0x80 and c[i - 2] == 0x60
    length, offset = c[i - 4], c[i - 1]
    assert offset + length == len(c)
    return "0x" + c[offset:offset + length].hex()


MARKER_RUNTIME = _runtime_da_creation(ARTIFACT["bytecode"])


def _firma(chain_id: int, delegate: str, nonce: int = 7) -> dict:
    sig = CHIAVE.sign_msg_hash(_auth_digest(chain_id, delegate, nonce))
    return {"chain_id": chain_id, "delegate": delegate, "nonce": nonce,
            "y_parity": sig.v, "r": hex(sig.r), "s": hex(sig.s)}


def _req(auth: dict, active: int | None = MARKER_CHAIN,
         code: str | None = MARKER_RUNTIME) -> dict:
    ctx = {"authority_current_nonce": 7, "authority_current_code": "empty",
           # v1.7 (S1.3): MarkerDelegate legge lo storage dell'account (slot 0),
           # quindi serve lo storage root dell'autorita'; qui: account vergine.
           "account_storage_root": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"}
    if active is not None:
        ctx["active_chain_id"] = active
    if code is not None:
        ctx["delegate_code"] = code
    return {"type": "eip7702_authorization", "intended_eoa": EOA,
            "authorization": auth, "context": ctx}


def _marker_req(**kw) -> dict:
    return _req(_firma(MARKER_CHAIN, MARKER), **kw)


def _motivi(res) -> str:
    return " | ".join(f"{s.verdict.name}: {s.reason}" for s in res.signals)


# --- provenienza del codehash di MarkerDelegate ------------------------------

def test_codehash_demo_e_keccak_del_runtime_estratto():
    voci = DataStore.demo_verificati().delegate_entries()
    assert len(voci) == 1
    v = voci[0]
    assert (v["chain_id"], v["address"].lower()) == (MARKER_CHAIN, MARKER.lower())
    assert v["codehash"] == MARKER_CODEHASH
    assert "0x" + keccak(bytes.fromhex(MARKER_RUNTIME[2:])).hex() == MARKER_CODEHASH
    # non e' l'hash del creation bytecode
    assert "0x" + keccak(bytes.fromhex(ARTIFACT["bytecode"][2:])).hex() != MARKER_CODEHASH
    assert len(bytes.fromhex(MARKER_RUNTIME[2:])) == 150


# --- 1. MarkerDelegate esatto: verdetto delle altre regole -------------------

def test_marker_esatto_allow_con_allowlist_demo():
    res = analyze(_marker_req(), DataStore.demo_verificati())
    assert res.verdict == Verdict.ALLOW, _motivi(res)
    assert res.signals == []


def test_marker_esatto_ma_altre_regole_decidono():
    # Il codehash corrisponde, ma il nonce corrente e' diverso: BLOCK per
    # la regola del nonce (invariata da v1.3).
    req = _marker_req()
    req["context"]["authority_current_nonce"] = 8
    res = analyze(req, DataStore.demo_verificati())
    assert res.verdict == Verdict.BLOCK, _motivi(res)
    assert any("Nonce firmato" in s.reason for s in res.signals)
    assert not any("codehash" in s.reason for s in res.signals)


def test_marker_non_e_nell_allowlist_operativa():
    res = analyze(_marker_req(), DataStore())
    assert res.verdict == Verdict.BLOCK, _motivi(res)
    assert any("non in allowlist" in s.reason for s in res.signals)


# --- 2. stesso indirizzo, bytecode diverso -> BLOCK -------------------------

def _bytecode_alterato() -> str:
    b = bytearray(bytes.fromhex(MARKER_RUNTIME[2:]))
    b[-1] ^= 0x01
    return "0x" + b.hex()


@pytest.mark.parametrize("codice", [
    _bytecode_alterato(),                                   # un byte diverso
    MARKER_RUNTIME + "00",                                  # un byte in piu'
    "0x",                                                   # nessun codice
    "0xef0100" + "22" * 20,                                 # indicatore di delega
    FIXTURE_CODE,                                           # altro contratto
], ids=["un_byte", "byte_in_piu", "vuoto", "indicatore_7702", "altro_codice"])
def test_stesso_indirizzo_bytecode_diverso_block(codice):
    res = analyze(_marker_req(code=codice), DataStore.demo_verificati())
    assert res.verdict == Verdict.BLOCK, _motivi(res)
    assert any("diverso da quello verificato" in s.reason for s in res.signals)


# --- 3. chain o indirizzo non corrispondenti -> mai ALLOW -------------------

def test_chain_diversa_da_quella_della_voce_block():
    # Firma valida per la chain 1, rete attiva 1, codice identico: la voce
    # vale solo per la chain 31337.
    res = analyze(_req(_firma(1, MARKER), active=1), DataStore.demo_verificati())
    assert res.verdict == Verdict.BLOCK, _motivi(res)
    assert any("non per la chain 1" in s.reason for s in res.signals)


def test_indirizzo_diverso_stesso_codice_block():
    altro = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512"   # secondo deploy della demo
    res = analyze(_req(_firma(MARKER_CHAIN, altro)), DataStore.demo_verificati())
    assert res.verdict == Verdict.BLOCK, _motivi(res)
    assert any("non in allowlist" in s.reason for s in res.signals)


def test_chain_id_zero_mai_allow():
    res = analyze(_req(_firma(0, MARKER)), DataStore.demo_verificati())
    assert res.verdict == Verdict.WARN, _motivi(res)


def test_chain_id_zero_senza_rete_attiva_mai_allow():
    res = analyze(_req(_firma(0, MARKER), active=None), DataStore.demo_verificati())
    assert res.verdict != Verdict.ALLOW, _motivi(res)
    assert any("Chain di applicazione non determinabile" in s.reason
               for s in res.signals)


# --- 4. dati mancanti o non interpretabili -> mai ALLOW, nessun crash -------

def test_bytecode_mancante_warn():
    res = analyze(_marker_req(code=None), DataStore.demo_verificati())
    assert res.verdict == Verdict.WARN, _motivi(res)
    assert any("Bytecode runtime del delegato non disponibile" in s.reason
               for s in res.signals)


@pytest.mark.parametrize("codice", ["0xZZ", "0x123", "5f5ff3", 123, [], {"code": "0x"}])
def test_bytecode_malformato_mai_allow(codice):
    res = analyze(_marker_req(code=codice), DataStore.demo_verificati())
    assert res.verdict == Verdict.WARN, _motivi(res)


ALLOWLIST_ROTTE = {
    "formato_v1_solo_indirizzi": {ESEMPIO: {"label": "vecchio formato"}},
    "schema_assente": {"entries": []},
    "codehash_mancante": {"schema": "walletguard.delegates.v2", "entries": [
        {"chain_id": MARKER_CHAIN, "address": MARKER}]},
    "codehash_malformato": {"schema": "walletguard.delegates.v2", "entries": [
        {"chain_id": MARKER_CHAIN, "address": MARKER, "codehash": "0x1234"}]},
    "chain_id_zero": {"schema": "walletguard.delegates.v2", "entries": [
        {"chain_id": 0, "address": MARKER, "codehash": MARKER_CODEHASH}]},
    "indirizzo_malformato": {"schema": "walletguard.delegates.v2", "entries": [
        {"chain_id": MARKER_CHAIN, "address": "0x5FbD", "codehash": MARKER_CODEHASH}]},
    "voce_duplicata": {"schema": "walletguard.delegates.v2", "entries": [
        {"chain_id": MARKER_CHAIN, "address": MARKER, "codehash": MARKER_CODEHASH},
        {"chain_id": MARKER_CHAIN, "address": MARKER.lower(), "codehash": MARKER_CODEHASH}]},
    "campo_estraneo": {"schema": "walletguard.delegates.v2", "entries": [
        {"chain_id": MARKER_CHAIN, "address": MARKER, "codehash": MARKER_CODEHASH,
         "approvato": True}]},
}


@pytest.mark.parametrize("nome", sorted(ALLOWLIST_ROTTE))
def test_allowlist_non_valida_rifiutata(nome, tmp_path):
    f = tmp_path / "allowlist.json"
    f.write_text(json.dumps(ALLOWLIST_ROTTE[nome]))
    with pytest.raises(ValueError):
        DataStore(delegates_file=f)


@pytest.mark.parametrize("nome", sorted(ALLOWLIST_ROTTE) + ["json_illeggibile", "file_assente"])
def test_allowlist_non_caricabile_block_fail_closed(nome, tmp_path, monkeypatch):
    # data/ copiata in una cartella temporanea con l'allowlist operativa rotta.
    d = tmp_path / "data"
    shutil.copytree(data_store_mod.DATA_DIR, d)
    f = d / data_store_mod.DELEGATES_FILE_NAME
    if nome == "json_illeggibile":
        f.write_text("{non e' json")
    elif nome == "file_assente":
        f.unlink()
    else:
        f.write_text(json.dumps(ALLOWLIST_ROTTE[nome]))
    monkeypatch.setattr(data_store_mod, "DATA_DIR", d)
    res = analyze(_marker_req())          # store caricato dall'analizzatore
    assert res.verdict == Verdict.BLOCK, _motivi(res)
    assert any("fail-closed" in s.reason for s in res.signals)


def test_errore_nel_controllo_del_codehash_block(monkeypatch):
    store = DataStore.demo_verificati()

    def guasto(*a, **k):
        raise RuntimeError("errore simulato")

    monkeypatch.setattr(store, "expected_codehash", guasto)
    res = analyze(_marker_req(), store)
    assert res.verdict == Verdict.BLOCK, _motivi(res)


def test_add_delegate_valida_la_voce():
    store = DataStore()
    with pytest.raises(ValueError):
        store.add_delegate(MARKER_CHAIN, MARKER, None)
    with pytest.raises(ValueError):
        store.add_delegate(MARKER_CHAIN, MARKER, "0xabc")
    store.add_delegate(MARKER_CHAIN, MARKER, MARKER_CODEHASH)
    with pytest.raises(ValueError):
        store.add_delegate(MARKER_CHAIN, MARKER, MARKER_CODEHASH)   # duplicata


# --- 5. delegati d'esempio senza bytecode reale: mai ALLOW ------------------

def test_allowlist_operativa_senza_delegati():
    assert DataStore().delegate_entries() == []


@pytest.mark.parametrize("store_fn", [DataStore, DataStore.demo_verificati],
                         ids=["operativa", "demo"])
@pytest.mark.parametrize("codice", [FIXTURE_CODE, None, "0x"],
                         ids=["codice_fixture", "senza_codice", "vuoto"])
def test_delegato_esempio_mai_allow(store_fn, codice):
    res = analyze(_req(_firma(1, ESEMPIO), active=1, code=codice), store_fn())
    assert res.verdict == Verdict.BLOCK, _motivi(res)
    assert any("non in allowlist" in s.reason for s in res.signals)


def test_fixture_dichiarata_come_tale():
    voce = fixture_store().delegate_entries()[0]
    assert voce["codehash"] == FIXTURE_CODEHASH
    assert voce["label"].startswith("FIXTURE")


# --- 6. firma low-s valida vs high-s equivalente ----------------------------

def test_low_s_segue_le_regole_high_s_block():
    a = _firma(MARKER_CHAIN, MARKER)
    s = int(a["s"], 16)
    assert 1 <= s <= SECP256K1_HALF_N           # eth_keys produce firme low-s
    alta = {**a, "s": hex(SECP256K1_N - s), "y_parity": a["y_parity"] ^ 1}

    # La variante high-s e' matematicamente equivalente: ecrecover "grezzo"
    # (senza le regole di WalletGuard) restituisce la STESSA autorita'.
    digest = _auth_digest(MARKER_CHAIN, MARKER, 7)
    grezzo = keys.Signature(vrs=(alta["y_parity"], int(alta["r"], 16),
                                 int(alta["s"], 16)))
    assert grezzo.recover_public_key_from_msg_hash(digest).to_checksum_address() == EOA

    store = DataStore.demo_verificati()
    res_bassa = analyze(_req(a), store)
    assert res_bassa.verdict == Verdict.ALLOW, _motivi(res_bassa)

    res_alta = analyze(_req(alta), store)
    assert res_alta.verdict == Verdict.BLOCK, _motivi(res_alta)
    assert any("secp256k1n/2" in s.reason for s in res_alta.signals)

    # Difesa in profondita': anche il recupero interno rifiuta s alto.
    assert _recover_authority(a) == EOA
    assert _recover_authority(alta) is None


def test_high_s_block_anche_con_delegato_e_contesto_perfetti():
    a = _firma(MARKER_CHAIN, MARKER)
    alta = {**a, "s": hex(SECP256K1_N - int(a["s"], 16)),
            "y_parity": a["y_parity"] ^ 1}
    for store in (DataStore.demo_verificati(), DataStore()):
        assert analyze(_req(copy.deepcopy(alta)), store).verdict == Verdict.BLOCK
