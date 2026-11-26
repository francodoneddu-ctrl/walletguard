"""Test del detector EIP-7702 (S1.1, S1.1b) su fixture con firme reali."""

from walletguard import DataStore, analyze
from walletguard.verdict import Verdict
from tests.allowlist_fixture import FIXTURE_CODE, FIXTURE_CODEHASH, fixture_store


def _codes(result):
    return {s.code for s in result.signals}


def test_benign_authorization_is_allowed(load_fixture):
    req = load_fixture("s1_1_benign.json")
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.ALLOW
    assert res.signals == []


def test_authority_mismatch_is_blocked(load_fixture):
    # La firma e' di un'altra chiave: l'autorita' recuperata != EOA atteso.
    req = load_fixture("s1_1_authority_mismatch.json")
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert "S1.1" in _codes(res)
    assert any("diversa dall'EOA" in s.reason for s in res.signals)


def test_unknown_delegate_is_blocked(load_fixture):
    # Firma valida dell'utente, ma delegato non in allowlist -> blocco predefinito.
    req = load_fixture("s1_1_unknown_delegate.json")
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert any("non in allowlist" in s.reason for s in res.signals)


def test_chainid_zero_unknown_delegate_is_blocked(load_fixture):
    req = load_fixture("s1_1b_chainid0.json")
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert "S1.1b" in _codes(res)


def test_missing_authority_nonce_degrades_to_warn(load_fixture):
    # Rimuovendo il nonce corrente dell'autorita', il controllo di validita'
    # scende a WARN (contesto insufficiente), non ad ALLOW.
    req = load_fixture("s1_1_benign.json")
    del req["context"]["authority_current_nonce"]
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.WARN
    assert any("Nonce corrente" in s.reason for s in res.signals)


def test_authority_code_other_is_blocked(load_fixture):
    # L'autorita' ha gia' codice non-delega -> autorizzazione non applicabile.
    req = load_fixture("s1_1_benign.json")
    req["context"]["authority_current_code"] = "other"
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert any("codice non-delega" in s.reason for s in res.signals)


def test_current_delegation_equal_requested_is_allowed(load_fixture):
    # Delega corrente conosciuta e uguale a quella richiesta -> ALLOW
    # se gli altri controlli passano.
    req = load_fixture("s1_1_benign.json")
    req["context"]["authority_current_code"] = {
        "delegation": "0x1111111111111111111111111111111111111111"
    }
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.ALLOW


def test_current_delegation_different_but_approved_is_warn(load_fixture):
    req = load_fixture("s1_1_benign.json")
    # Aggiungo un secondo delegato approvato come delega corrente diversa.
    store = fixture_store()
    other = "0x8888888888888888888888888888888888888888"
    store.add_delegate(1, other, FIXTURE_CODEHASH, label="altra delega approvata")
    req["context"]["authority_current_code"] = {"delegation": other}
    res = analyze(req, store)
    assert res.verdict == Verdict.WARN
    assert any("cambio di delegato" in s.reason for s in res.signals)


def test_current_delegation_unknown_is_blocked(load_fixture):
    req = load_fixture("s1_1_benign.json")
    req["context"]["authority_current_code"] = {
        "delegation": "0x7777777777777777777777777777777777777777"
    }
    res = analyze(req, fixture_store())
    assert res.verdict == Verdict.BLOCK
    assert any("sconosciuta o non approvata" in s.reason for s in res.signals)
