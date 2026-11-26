"""Test di regressione per le anomalie P0-1 e P0-2 (WalletGuard v1.3).

P0-1: un delegato richiesto NON in allowlist deve dare BLOCK in ogni ramo,
      anche quando manca o non e' riconoscibile il codice corrente
      dell'autorita', o quando la delega corrente e' un'altra approvata.
P0-2: fail-closed su tutto l'analizzatore: input malformati, errori nel
      caricamento dei dati o eccezioni dentro un detector devono produrre
      BLOCK con motivo esplicito, mai un'eccezione e mai ALLOW.
"""

import pytest

import walletguard.analyzer as analyzer_mod
import walletguard.data_store as data_store_mod
from walletguard import DataStore, analyze
from walletguard.verdict import Verdict
from tests.allowlist_fixture import FIXTURE_CODE, FIXTURE_CODEHASH, fixture_store

APPROVED_OTHER = "0x8888888888888888888888888888888888888888"


def _reasons(res):
    return " | ".join(s.reason for s in res.signals)


# ---------------------------------------------------------------- P0-1 ---

def test_p0_1_unknown_delegate_missing_code_is_blocked(load_fixture):
    req = load_fixture("s1_1_unknown_delegate.json")
    del req["context"]["authority_current_code"]
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK, _reasons(res)
    assert any("non in allowlist" in s.reason for s in res.signals)


def test_p0_1_unknown_delegate_missing_whole_context_is_blocked(load_fixture):
    req = load_fixture("s1_1_unknown_delegate.json")
    del req["context"]
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK, _reasons(res)
    assert any("non in allowlist" in s.reason for s in res.signals)


def test_p0_1_unknown_delegate_unrecognized_code_format_is_blocked(load_fixture):
    req = load_fixture("s1_1_unknown_delegate.json")
    req["context"]["authority_current_code"] = {"formato": "ignoto"}
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK, _reasons(res)
    assert any("non in allowlist" in s.reason for s in res.signals)


def test_p0_1_unknown_delegate_replacing_approved_delegation_is_blocked(load_fixture):
    req = load_fixture("s1_1_unknown_delegate.json")
    store = fixture_store()
    store.add_delegate(1, APPROVED_OTHER, FIXTURE_CODEHASH,
                       label="delega corrente approvata")
    req["context"]["authority_current_code"] = {"delegation": APPROVED_OTHER}
    res = analyze(req, store)
    assert res.verdict == Verdict.BLOCK, _reasons(res)
    assert any("non in allowlist" in s.reason for s in res.signals)


def test_p0_1_approved_delegate_missing_code_stays_warn(load_fixture):
    # Delegato approvato ma codice corrente ignoto: contesto insufficiente,
    # WARN (non ALLOW, e nessun BLOCK inventato).
    req = load_fixture("s1_1_benign.json")
    del req["context"]["authority_current_code"]
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.WARN, _reasons(res)


# ---------------------------------------------------------------- P0-2 ---

def _eip(**over):
    base = {
        "type": "eip7702_authorization",
        "intended_eoa": "0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A",
        "authorization": {
            "chain_id": 1,
            "delegate": "0x1111111111111111111111111111111111111111",
            "nonce": 7,
            "y_parity": 0,
            "r": "0x1ab2c1aba07d9a394947c83cea5818d5cb26df4c994c496ce8347581554b85fb",
            "s": "0x2e6f4fc24fe300cffcaf16fc46791ae3932002196e0ee7c1d5f9abd234b25fbc",
        },
        "context": {
            "active_chain_id": 1,
            "authority_current_nonce": 7,
            "authority_current_code": "empty",
            "delegate_code": FIXTURE_CODE,
        },
    }
    for k, v in over.items():
        if k.startswith("auth_"):
            base["authorization"][k[5:]] = v
        elif k.startswith("ctx_"):
            base["context"][k[4:]] = v
        else:
            base[k] = v
    return base


MALFORMED = {
    "request_none": None,
    "request_list": [],
    "request_string": "eip7702_authorization",
    "type_unhashable": {"type": ["eip7702_authorization"]},
    "authorization_string": _eip(authorization="abc"),
    "delegate_int": _eip(auth_delegate=12345),
    "delegate_bad_hex": _eip(auth_delegate="0xZZ"),
    "intended_eoa_int": _eip(intended_eoa=123),
    "signature_r_garbage": _eip(auth_r="zz"),
    "nonce_string": _eip(auth_nonce="sette"),
}


# Nota: in 0.1.2 un CONTESTO malformato e' una scelta di progetto -> WARN
# (contesto insufficiente), non BLOCK; resta invariato. Qui si verifica che
# la richiesta o l'autorizzazione malformate diano BLOCK senza eccezioni.
CONTEXT_MALFORMED = {
    "context_list": _eip(context=[]),
    "current_delegation_int": _eip(ctx_authority_current_code={"delegation": 42}),
    "current_delegation_none": _eip(ctx_authority_current_code={"delegation": None}),
}


@pytest.mark.parametrize("name", sorted(CONTEXT_MALFORMED))
def test_p0_2_malformed_context_never_allow(name):
    res = analyze(CONTEXT_MALFORMED[name], fixture_store())
    assert res.verdict != Verdict.ALLOW, f"{name}: {_reasons(res)}"


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_p0_2_malformed_input_is_blocked_without_exception(name):
    res = analyze(MALFORMED[name], fixture_store())
    assert res.verdict == Verdict.BLOCK, f"{name}: {_reasons(res)}"


def test_p0_2_broken_data_store_is_blocked(monkeypatch, tmp_path, load_fixture):
    # Allowlist mancanti/illeggibili: nessuna eccezione, BLOCK.
    monkeypatch.setattr(data_store_mod, "DATA_DIR", tmp_path)
    res = analyze(load_fixture("s1_1_benign.json"))
    assert res.verdict == Verdict.BLOCK, _reasons(res)
    assert any("fail-closed" in s.reason for s in res.signals)


def test_p0_2_detector_exception_is_blocked(monkeypatch, load_fixture):
    def boom(request, store):
        raise RuntimeError("errore simulato nel detector")

    routes = dict(analyzer_mod._ROUTES)
    routes["eip7702_authorization"] = boom
    monkeypatch.setattr(analyzer_mod, "_ROUTES", routes)
    res = analyze(load_fixture("s1_1_benign.json"), fixture_store())
    assert res.verdict == Verdict.BLOCK, _reasons(res)
    assert any("fail-closed" in s.reason for s in res.signals)
