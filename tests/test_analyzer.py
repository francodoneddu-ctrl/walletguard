"""Test dell'instradamento e dei detector-stub (nessun ALLOW non implementato)."""

from walletguard import DataStore, analyze
from walletguard.verdict import Verdict


def test_unknown_request_type_is_warn():
    res = analyze({"type": "qualcosa_di_ignoto"}, DataStore())
    assert res.verdict == Verdict.WARN


def test_stub_detectors_never_allow():
    # Ogni detector non ancora implementato deve restituire al massimo WARN,
    # mai ALLOW: il perimetro v1 resta cauto.
    for kind in (
        "erc20_approve",
        "set_approval_for_all",
        "native_transfer",
        "permit2612",
        "permit2_allowance",
        "permit2_signature",
        "eth_sign",
        "eip712",
        "dapp_origin",
    ):
        res = analyze({"type": kind}, DataStore())
        assert res.verdict == Verdict.WARN, kind
        assert res.verdict != Verdict.ALLOW
