"""Test v1.6 - S1.1c (F4): mutabilita' del puntatore di un delegato proxy.

Bytecode runtime reali compilati da OpenZeppelin Contracts 5.1.0
(tests/fixtures/proxy_runtime.json, sorgente proxy_fixtures.sol). Le
variabili immutable sono riempite con indirizzi segnaposto dichiarati.

Regola centrale verificata qui: un puntatore modificabile non ottiene mai
ALLOW; upgrade rinunciato + implementazione verificata -> al massimo WARN.
"""

from __future__ import annotations

import copy
import itertools
import json
from pathlib import Path

import pytest
from eth_keys import keys
from eth_utils import keccak, to_checksum_address

from walletguard import DataStore, analyze
from walletguard.detectors.eip7702 import _auth_digest
from walletguard.detectors.proxy_7702 import classifica
from walletguard.verdict import Verdict

RT = json.loads((Path(__file__).parent / "fixtures" / "proxy_runtime.json")
                .read_text(encoding="utf-8"))
CHAIN = 1
CHIAVE = keys.PrivateKey(keccak(text="walletguard-s11c: EOA fittizio, solo test"))
EOA = CHIAVE.public_key.to_checksum_address()
ZERO = "0x" + "00" * 20
OWNER = to_checksum_address("0x" + "0e" * 20)

DELEGATO = to_checksum_address("0x" + "d1" * 20)      # indirizzo del delegato
IMPL_FISSA = to_checksum_address("0x" + "f1" * 20)    # implementazione approvata
IMPL_UUPS = to_checksum_address("0x" + "c1" * 20)     # implementazione UUPS
IMPL_IGNOTA = to_checksum_address("0x" + "99" * 20)   # non in allowlist


def _h(code: str) -> str:
    return "0x" + keccak(bytes.fromhex(code[2:])).hex()


def _store(delegate_code: str, *, uups_approvata: bool = True) -> DataStore:
    s = DataStore()   # allowlist operativa vuota (v1.4)
    s.add_delegate(CHAIN, DELEGATO, _h(delegate_code), "delegato in prova")
    s.add_delegate(CHAIN, IMPL_FISSA, _h(RT["ImplFissa"]), "impl fissa")
    if uups_approvata:
        s.add_delegate(CHAIN, IMPL_UUPS, _h(RT["ImplUUPS"]), "impl UUPS")
    return s


def _req(delegate_code: str, meta=None) -> dict:
    d = _auth_digest(CHAIN, DELEGATO, 3)
    sig = CHIAVE.sign_msg_hash(d)
    ctx = {"active_chain_id": CHAIN, "authority_current_nonce": 3,
           "authority_current_code": "empty", "delegate_code": delegate_code,
           # v1.7 (S1.3): le implementazioni leggono lo storage dell'account;
           # qui l'account e' vergine (storage root del trie vuoto).
           "account_storage_root": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"}
    if meta is not None:
        ctx["delegate_proxy"] = meta
    return {"type": "eip7702_authorization", "intended_eoa": EOA,
            "authorization": {"chain_id": CHAIN, "delegate": DELEGATO,
                              "nonce": 3, "y_parity": sig.v,
                              "r": hex(sig.r), "s": hex(sig.s)},
            "context": ctx}


def _meta(impl=IMPL_FISSA, code=None, **autorita):
    return {"implementation": impl,
            "implementation_code": RT["ImplFissa"] if code is None else code,
            "upgrade_authorities": autorita}


def _esito(code, meta=None, **kw):
    r = analyze(_req(code, meta), _store(code, **kw))
    s11c = [s for s in r.to_dict()["signals"] if s["code"] == "S1.1c"]
    return r.verdict, s11c


# --- classificazione statica -------------------------------------------

@pytest.mark.parametrize("nome,classe", [
    ("ERC1967Proxy", "proxy_aggiornabile"),
    ("BeaconProxy", "proxy_aggiornabile"),
    ("TransparentUpgradeableProxy", "proxy_aggiornabile"),
    ("DelegatoDiretto", "diretto"),
    ("ImplFissa", "diretto"),
    ("EIP1167_verso_ImplFissa", "minimal_proxy"),
])
def test_classificazione_bytecode_reali(nome, classe):
    assert classifica(RT[nome])[0] == classe


# --- delegato diretto: comportamento gia' supportato invariato ----------

def test_delegato_diretto_resta_allow_senza_segnali_s11c():
    verdetto, s11c = _esito(RT["DelegatoDiretto"])
    assert verdetto == Verdict.ALLOW and s11c == []


# --- proxy aggiornabile: mai ALLOW --------------------------------------

def test_beacon_aggiornabile_senza_metadati_block():
    verdetto, s11c = _esito(RT["BeaconProxy"])
    assert verdetto == Verdict.BLOCK and s11c


def test_beacon_con_owner_attivo_block_anche_con_impl_approvata():
    verdetto, s11c = _esito(RT["BeaconProxy"], _meta(beacon_owner=OWNER))
    assert verdetto == Verdict.BLOCK
    assert any("modificabile" in s["reason"] for s in s11c)


def test_finding_f4_stesso_codehash_impl_benigna_o_malevola():
    """FINDING.md: stesso stub, due implementazioni. In v1.5 entrambi
    ALLOW (codehash identico). Ora entrambi BLOCK: il puntatore e' mobile."""
    benigna = _esito(RT["BeaconProxy"], _meta(beacon_owner=OWNER))
    malevola = _esito(RT["BeaconProxy"],
                      _meta(impl=IMPL_IGNOTA, code=RT["DelegatoDiretto"],
                            beacon_owner=OWNER))
    assert benigna[0] == malevola[0] == Verdict.BLOCK


def test_transparent_admin_attivo_block():
    verdetto, _ = _esito(RT["TransparentUpgradeableProxy"], _meta(admin=OWNER))
    assert verdetto == Verdict.BLOCK


def test_autorita_non_indicate_block():
    verdetto, s11c = _esito(RT["ERC1967Proxy"], _meta())
    assert verdetto == Verdict.BLOCK
    assert any("non indicate" in s["reason"] for s in s11c)


def test_uups_admin_zero_non_basta_block():
    """ERC1967Proxy + implementazione UUPS: l'upgrade vive
    nell'implementazione, admin a zero non lo disattiva."""
    verdetto, s11c = _esito(RT["ERC1967Proxy"],
                            _meta(impl=IMPL_UUPS, code=RT["ImplUUPS"],
                                  admin=ZERO))
    assert verdetto == Verdict.BLOCK
    assert any("UUPS" in s["reason"] for s in s11c)


# --- upgrade rinunciato --------------------------------------------------

@pytest.mark.parametrize("nome,autorita", [
    ("TransparentUpgradeableProxy", {"admin": ZERO}),
    ("BeaconProxy", {"beacon_owner": ZERO}),
    ("ERC1967Proxy", {"admin": ZERO}),
])
def test_upgrade_rinunciato_e_impl_verificata_al_massimo_warn(nome, autorita):
    verdetto, s11c = _esito(RT[nome], _meta(**autorita))
    assert verdetto == Verdict.WARN
    assert [s["verdict"] for s in s11c] == ["WARN"]


# --- implementazione non approvata ---------------------------------------

def test_upgrade_rinunciato_ma_impl_non_approvata_block():
    verdetto, s11c = _esito(RT["TransparentUpgradeableProxy"],
                            _meta(impl=IMPL_IGNOTA, admin=ZERO))
    assert verdetto == Verdict.BLOCK
    assert any("non in allowlist" in s["reason"] for s in s11c)


def test_impl_approvata_ma_bytecode_diverso_block():
    verdetto, _ = _esito(RT["TransparentUpgradeableProxy"],
                         _meta(code=RT["DelegatoDiretto"], admin=ZERO))
    assert verdetto == Verdict.BLOCK


def test_impl_senza_bytecode_block():
    m = _meta(admin=ZERO)
    m["implementation_code"] = None
    assert _esito(RT["TransparentUpgradeableProxy"], m)[0] == Verdict.BLOCK


@pytest.mark.parametrize("meta", [
    "non un oggetto",
    {"implementation": "0x123"},
    {"implementation": IMPL_FISSA, "implementation_code": "zz"},
    {"implementation": IMPL_FISSA, "upgrade_authorities": {"admin": 7}},
])
def test_metadati_malformati_block(meta):
    assert _esito(RT["BeaconProxy"], meta)[0] == Verdict.BLOCK


# --- proprieta': puntatore modificabile => mai ALLOW ----------------------

def test_nessuna_combinazione_di_proxy_aggiornabile_produce_allow():
    impls = [(IMPL_FISSA, RT["ImplFissa"]), (IMPL_UUPS, RT["ImplUUPS"]),
             (IMPL_IGNOTA, RT["DelegatoDiretto"]), (IMPL_FISSA, None)]
    autorita = [{}, {"admin": ZERO}, {"admin": OWNER},
                {"beacon_owner": ZERO, "admin": OWNER}]
    for nome, (impl, code), aut in itertools.product(
            ["ERC1967Proxy", "BeaconProxy", "TransparentUpgradeableProxy"],
            impls, autorita):
        m = _meta(impl=impl, code=code, **aut)
        if code is None:
            m["implementation_code"] = None
        for meta in (m, None):
            verdetto, _ = _esito(RT[nome], copy.deepcopy(meta))
            assert verdetto != Verdict.ALLOW, (nome, impl, aut, meta is None)


# --- DELEGATECALL con schema non riconosciuto ----------------------------

def test_delegatecall_generico_warn():
    # PUSH0 x5, PUSH0 CALLDATALOAD (bersaglio dalla calldata), GAS,
    # DELEGATECALL, STOP (sintetico). v1.7: con un bersaglio COSTANTE il
    # giudizio passa a S1.2 (vedi test_v17_s12_s13.py), quindi qui il
    # bersaglio e' dinamico per conservare lo scopo del test.
    codice = "0x5f5f5f5f5f5f355af400"
    assert classifica(codice)[0] == "delegatecall"
    verdetto, s11c = _esito(codice)
    assert verdetto == Verdict.WARN and s11c[0]["verdict"] == "WARN"


def test_byte_f4_dentro_dati_push_non_e_delegatecall():
    assert classifica("0x60f400")[0] == "diretto"   # PUSH1 0xf4, STOP


# --- EIP-1167: puntatore scritto nel bytecode ----------------------------

def test_eip1167_impl_approvata_allow():
    codice = RT["EIP1167_verso_ImplFissa"]
    verdetto, s11c = _esito(codice, _meta())
    assert verdetto == Verdict.ALLOW and s11c == []


def test_eip1167_senza_metadati_block():
    assert _esito(RT["EIP1167_verso_ImplFissa"])[0] == Verdict.BLOCK


def test_eip1167_impl_dichiarata_diversa_block():
    verdetto, _ = _esito(RT["EIP1167_verso_ImplFissa"],
                         _meta(impl=IMPL_IGNOTA))
    assert verdetto == Verdict.BLOCK
