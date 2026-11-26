"""
Validazione rigorosa delle autorizzazioni EIP-7702 (v1.2).

Copre: casi validi, limiti numerici, tipi errati, campi mancanti,
lunghezze errate, firme non valide, contesto malformato, fail-closed.

Regola di fondo verificata ovunque: un'autorizzazione malformata o non
valida produce BLOCK (mai ALLOW, mai WARN), quindi non puo' essere
firmata, rilasciata o inviata nemmeno con la conferma dell'utente.
"""

from __future__ import annotations

import copy

import pytest
from eth_keys import keys
from eth_utils import keccak

from walletguard import DataStore, analyze
from walletguard.detectors.eip7702 import _auth_digest
from walletguard.detectors.eip7702_validazione import (
    SECP256K1_HALF_N,
    SECP256K1_N,
    contesto_pulito,
    valida_autorizzazione,
)
from walletguard.verdict import Verdict
from tests.allowlist_fixture import FIXTURE_CODE, FIXTURE_CODEHASH, fixture_store

CHIAVE = keys.PrivateKey(keccak(text="walletguard-demo: EOA fittizio, solo test locale"))
EOA = CHIAVE.public_key.to_checksum_address()
APPROVATO = "0x1111111111111111111111111111111111111111"
SCONOSCIUTO = "0x9999999999999999999999999999999999999999"


def _firma(chain_id: int, delegate: str, nonce: int) -> dict:
    sig = CHIAVE.sign_msg_hash(_auth_digest(chain_id, delegate, nonce))
    return {"chain_id": chain_id, "delegate": delegate, "nonce": nonce,
            "y_parity": sig.v, "r": hex(sig.r), "s": hex(sig.s)}


def _req(auth: dict, nonce_corrente: int | None = None) -> dict:
    return {
        "type": "eip7702_authorization",
        "intended_eoa": EOA,
        "authorization": auth,
        "context": {
            "active_chain_id": auth.get("chain_id") or 1,
            "authority_current_nonce": auth.get("nonce", 7)
            if nonce_corrente is None else nonce_corrente,
            "authority_current_code": "empty",
            "delegate_code": FIXTURE_CODE,
        },
    }


def _valida() -> dict:
    return _firma(1, APPROVATO, 7)


def _bloccata(req: dict) -> None:
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK, res.signals
    assert any("Autorizzazione non valida" in s.reason for s in res.signals), \
        res.signals


# ---------------------------------------------------------------------------
# Casi validi
# ---------------------------------------------------------------------------

def test_firma_valida_di_riferimento_allow():
    assert analyze(_req(_valida()), fixture_store()).verdict == Verdict.ALLOW


def test_firme_generate_sono_canoniche():
    # Il helper deve produrre firme con s <= n/2, altrimenti i test sui casi
    # validi sarebbero falsati dalla nuova regola EIP-2.
    for nonce in range(25):
        a = _firma(1, APPROVATO, nonce)
        assert int(a["s"], 16) <= SECP256K1_HALF_N
        assert valida_autorizzazione(a) == []


def test_r_s_come_interi_ammessi():
    a = _valida()
    a["r"], a["s"] = int(a["r"], 16), int(a["s"], 16)
    assert analyze(_req(a), fixture_store()).verdict == Verdict.ALLOW


def test_indirizzo_minuscolo_maiuscolo_e_checksum_ammessi():
    for d in (APPROVATO.lower(), "0x" + APPROVATO[2:].upper(),
              "0x5FbDB2315678afecb367f032d93F642f64180aa3"):
        a = {"chain_id": 1, "delegate": d, "nonce": 0}
        assert valida_autorizzazione(a) == [], d


def test_richiesta_non_firmata_e_ben_formata():
    # Controllo pre-firma: nessun campo di firma -> ben formata.
    assert valida_autorizzazione(
        {"chain_id": 1, "delegate": APPROVATO, "nonce": 7}) == []


@pytest.mark.parametrize("valori", [
    {"chain_id": 0},                    # chain_id 0 valido per lo standard
    {"chain_id": 2**256 - 1},           # massimo
    {"nonce": 0},
    {"nonce": 2**64 - 2},               # massimo applicabile
    {"y_parity": 0}, {"y_parity": 1},
    {"r": 1}, {"r": SECP256K1_N - 1},
    {"s": 1}, {"s": SECP256K1_HALF_N},  # limite EIP-2 incluso
])
def test_limiti_validi_in_formato(valori):
    a = _valida()
    a.update(valori)
    assert valida_autorizzazione(a) == [], valori


# ---------------------------------------------------------------------------
# Limiti numerici non validi
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("campo,valore", [
    ("chain_id", -1),
    ("chain_id", 2**256),
    ("nonce", -1),
    ("nonce", 2**64 - 1),       # la tupla verrebbe scartata (passo 2)
    ("nonce", 2**64),           # transazione invalida
    ("y_parity", -1),
    ("y_parity", 2),            # < 2^8 ma ecrecover fallisce
    ("y_parity", 27),           # stile "v" legacy, non ammesso qui
    ("y_parity", 2**8),
    ("r", 0),
    ("r", SECP256K1_N),
    ("r", 2**256),
    ("s", 0),
    ("s", SECP256K1_HALF_N + 1),  # firma non canonica (EIP-2)
    ("s", SECP256K1_N - 1),
    ("s", 2**256),
])
def test_limiti_numerici_non_validi_block(campo, valore):
    a = _valida()
    a[campo] = valore
    assert valida_autorizzazione(a), (campo, valore)
    _bloccata(_req(a))


def test_s_alto_stessa_autorita_block():
    # Variante non canonica della STESSA firma: (y ^ 1, r, n - s) recupera
    # la stessa autorita', ma l'EVM la scarta. Prima della v1.2 era ALLOW.
    a = _valida()
    a["s"] = hex(SECP256K1_N - int(a["s"], 16))
    a["y_parity"] ^= 1
    _bloccata(_req(a))


def test_nonce_massimo_firmato_correttamente_block():
    # Firma valida su nonce 2^64 - 1, con contesto coerente: prima era ALLOW.
    _bloccata(_req(_firma(1, APPROVATO, 2**64 - 1)))


# ---------------------------------------------------------------------------
# Tipi errati
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("campo,valore", [
    ("chain_id", "1"), ("chain_id", 1.0), ("chain_id", True), ("chain_id", [1]),
    ("nonce", "7"), ("nonce", 7.0), ("nonce", False),
    ("y_parity", True), ("y_parity", "0"), ("y_parity", 0.0),
    ("r", 1.5), ("r", ["0x1"]), ("r", True),
    ("s", {"v": 1}), ("s", 1e3),
    ("delegate", 123), ("delegate", None.__class__), ("delegate", b"\x11" * 20),
])
def test_tipi_errati_block(campo, valore):
    a = _valida()
    a[campo] = valore
    _bloccata(_req(a))


@pytest.mark.parametrize("valore", [
    "0xZZ", "1234", "0x", "0x" + "1" * 65, " 0x1", "0x_1", "-0x1",
])
def test_r_stringhe_non_valide_block(valore):
    a = _valida()
    a["r"] = valore
    _bloccata(_req(a))


def test_authorization_non_oggetto_block():
    for v in (None, "0xf85c...", [1, 2, 3], 42):
        req = _req(_valida())
        req["authorization"] = v
        _bloccata(req)


def test_richiesta_non_oggetto_block():
    from walletguard.detectors import eip7702
    for v in (None, [], "x"):
        assert eip7702.analyze(v, fixture_store()).verdict == Verdict.BLOCK


def test_campi_estranei_block():
    a = _valida()
    a["address"] = SCONOSCIUTO   # nome dello standard, ambiguo con "delegate"
    _bloccata(_req(a))


# ---------------------------------------------------------------------------
# Campi mancanti
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("campo", ["chain_id", "delegate", "nonce"])
def test_campo_base_mancante_block(campo):
    a = _valida()
    del a[campo]
    _bloccata(_req(a))


@pytest.mark.parametrize("campo", ["chain_id", "delegate", "nonce"])
def test_campo_base_none_block(campo):
    a = _valida()
    a[campo] = None
    _bloccata(_req(a))


@pytest.mark.parametrize("mancanti", [
    ("r",), ("s",), ("y_parity",), ("r", "s"), ("y_parity", "s"),
])
def test_firma_parziale_block(mancanti):
    a = _valida()
    for f in mancanti:
        del a[f]
    _bloccata(_req(a))


def test_authorization_assente_block():
    req = _req(_valida())
    del req["authorization"]
    _bloccata(req)


def test_firma_assente_resta_warn_mai_allow():
    a = {"chain_id": 1, "delegate": APPROVATO, "nonce": 7}
    res = analyze(_req(a), fixture_store())
    assert res.verdict == Verdict.WARN


# ---------------------------------------------------------------------------
# Lunghezze errate
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("indirizzo", [
    "0x" + "11" * 19,           # 19 byte
    "0x" + "11" * 21,           # 21 byte
    "0x" + "1" * 39,            # cifra mancante
    "11" * 20,                  # senza 0x
    "0x" + "g" * 40,            # non esadecimale
    "0X" + "11" * 20,           # prefisso maiuscolo
    "",
])
def test_lunghezza_o_formato_indirizzo_errato_block(indirizzo):
    a = _valida()
    a["delegate"] = indirizzo
    _bloccata(_req(a))


def test_checksum_eip55_errato_block():
    giusto = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
    sbagliato = giusto[:-1] + "A"   # una lettera in maiuscolo di troppo
    a = {"chain_id": 1, "delegate": sbagliato, "nonce": 0}
    assert valida_autorizzazione(a)


def test_intended_eoa_malformato_block():
    req = _req(_valida())
    req["intended_eoa"] = "0x1234"
    _bloccata(req)


def test_r_con_65_cifre_block():
    a = _valida()
    a["r"] = "0x1" + "0" * 64
    _bloccata(_req(a))


# ---------------------------------------------------------------------------
# Firme non valide (ben formate ma non recuperabili / sbagliate)
# ---------------------------------------------------------------------------

def test_firma_non_recuperabile_block():
    # r ben formato ma non coordinata x di un punto della curva:
    # ecrecover fallisce. Prima della v1.2 era WARN, ora BLOCK.
    a = _valida()
    a["r"] = hex(5)
    res = analyze(_req(a), fixture_store())
    assert res.verdict == Verdict.BLOCK, res.signals
    assert any("Firma presente ma non valida" in s.reason
               or "Autorita' firmataria" in s.reason for s in res.signals)


def test_firma_su_altro_messaggio_block():
    # Firma valida ma per un altro nonce: autorita' recuperata != EOA.
    a = _valida()
    altra = _firma(1, APPROVATO, 8)
    a["y_parity"], a["r"], a["s"] = altra["y_parity"], altra["r"], altra["s"]
    _ = analyze(_req(a), fixture_store())
    assert _.verdict == Verdict.BLOCK


def test_y_parity_invertita_block():
    a = _valida()
    a["y_parity"] ^= 1
    assert analyze(_req(a), fixture_store()).verdict == Verdict.BLOCK


# ---------------------------------------------------------------------------
# Contesto malformato: mai eccezioni, mai ALLOW (WARN = contesto insufficiente)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("ctx", [
    {"authority_current_code": {"delegation": 123}},
    {"authority_current_code": {"delegation": "0x1234"}},
    {"authority_current_code": {"delegation": APPROVATO, "extra": 1}},
    {"authority_current_code": "boh"},
    {"authority_current_code": 0},
    {"authority_current_nonce": "7"},
    {"authority_current_nonce": -1},
    {"authority_current_nonce": True},
    {"active_chain_id": "1"},
    {"active_chain_id": 0},
    "non un oggetto",
    [],
])
def test_contesto_malformato_warn_mai_allow(ctx):
    req = _req(_valida())
    if isinstance(ctx, dict):
        req["context"].update(ctx)
    else:
        req["context"] = ctx
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.WARN, (ctx, res.signals)


def test_contesto_pulito_conserva_i_campi_validi():
    ctx = {"active_chain_id": 1, "authority_current_nonce": 7,
           "authority_current_code": {"delegation": APPROVATO}}
    assert contesto_pulito(ctx) == (ctx, [])


# ---------------------------------------------------------------------------
# Fail-closed e regole gia' corrette
# ---------------------------------------------------------------------------

def test_eccezione_interna_diventa_block(monkeypatch):
    from walletguard.detectors import eip7702

    def esplode(*_a, **_k):
        raise RuntimeError("guasto simulato")

    monkeypatch.setattr(eip7702, "contesto_pulito", esplode)
    res = eip7702.analyze(_req(_valida()), fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert any("Errore interno" in s.reason for s in res.signals)


def test_regressione_approvato_verso_sconosciuto_resta_block():
    a = _firma(1, SCONOSCIUTO, 7)
    req = _req(a)
    req["context"]["authority_current_code"] = {"delegation": APPROVATO}
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert any("non in allowlist" in s.reason for s in res.signals)


def test_nessun_input_malformato_ottiene_allow_o_warn():
    # Riepilogo trasversale su un campione di autorizzazioni malformate.
    campioni = []
    for campo, val in [("chain_id", -1), ("nonce", 2**64 - 1), ("y_parity", 2),
                       ("r", 0), ("s", SECP256K1_HALF_N + 1),
                       ("delegate", "0x12"), ("nonce", "7")]:
        a = _valida()
        a[campo] = val
        campioni.append(a)
    for a in campioni:
        v = analyze(_req(copy.deepcopy(a)), fixture_store()).verdict
        assert v == Verdict.BLOCK, a
