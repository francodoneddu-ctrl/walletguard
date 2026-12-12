"""Test v1.7 - S1.2 (gate statico dell'ALLOW sul bytecode) e S1.3 (storage
residuo dell'account e inizializzazione non atomica).

Bytecode SINTETICI, scritti a mano e commentati: non sono contratti reali.
Ogni regola ha un test che fallirebbe senza la regola.
"""

from __future__ import annotations

import json

from eth_keys import keys
from eth_utils import keccak

from walletguard import analyze
from walletguard.detectors import evm_static
from walletguard.detectors.eip7702 import _auth_digest
from walletguard.detectors.storage_7702 import requisiti
from walletguard.verdict import Verdict
from tests.allowlist_fixture import fixture_store

CHAIN = 1
CHIAVE = keys.PrivateKey(keccak(text="walletguard-v17: EOA fittizio, solo test"))
EOA = CHIAVE.public_key.to_checksum_address()
ROOT_VUOTO = "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
ROOT_PIENO = "0x" + "ab" * 32

D = "0x2222222222222222222222222222222222222222"   # delegato
T = "0x3333333333333333333333333333333333333333"   # bersaglio costante
ESTRANEO = "0x4444444444444444444444444444444444444444"
SLOT_IMPL = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"

# --- bytecode sintetici ---------------------------------------------------
INNOCUO = "0x5f5ff3"                         # PUSH0 PUSH0 RETURN
# 4x PUSH0 (ret/args) | PUSH0 CALLDATALOAD (bersaglio da calldata) | GAS | DELEGATECALL | STOP
DC_CALLDATA = "0x5f5f5f5f5f355af400"
# 5x PUSH0 (ret/args/value) | PUSH0 CALLDATALOAD | GAS | CALLCODE | STOP
CC_CALLDATA = "0x5f5f5f5f5f5f355af200"
# 4x PUSH0 | PUSH20 T | GAS | DELEGATECALL | STOP
DC_COSTANTE = "0x5f5f5f5f73" + T[2:] + "5af400"
# bersaglio "immutable": PUSH32 T (con zeri) | PUSH20 maschera | AND
DC_IMMUTABLE = ("0x5f5f5f5f7f" + T[2:].rjust(64, "0") + "73" + "ff" * 20
                + "165af400")
DC_PRECOMPILATO = "0x5f5f5f5f6004" + "5af400"   # PUSH1 0x04 (identity)
LEGGE_SLOT0 = "0x5f545f5260205ff3"   # PUSH0 SLOAD PUSH0 MSTORE PUSH1 32 PUSH0 RETURN
LEGGE_IMPL = "0x7f" + SLOT_IMPL + "545f5260205ff3"
SEL_INIT_ADDR = "c4d66de8"            # initialize(address)
CON_INIT = "0x63" + SEL_INIT_ADDR + "505f5ff3"  # PUSH4 sel POP PUSH0 PUSH0 RETURN


def _hash(code: str) -> str:
    return "0x" + keccak(bytes.fromhex(code[2:])).hex()


def _store(**voci):
    st = fixture_store()
    for indirizzo, code in voci.items():
        st.add_delegate(CHAIN, indirizzo, _hash(code), label="test v1.7")
    return st


def _req(delegate: str, code: str, **ctx_extra) -> dict:
    sig = CHIAVE.sign_msg_hash(_auth_digest(CHAIN, delegate, 7))
    ctx = {"active_chain_id": CHAIN, "authority_current_nonce": 7,
           "authority_current_code": "empty", "delegate_code": code}
    ctx.update(ctx_extra)
    return {"type": "eip7702_authorization", "intended_eoa": EOA,
            "authorization": {"chain_id": CHAIN, "delegate": delegate,
                              "nonce": 7, "y_parity": sig.v,
                              "r": hex(sig.r), "s": hex(sig.s)},
            "context": ctx}


def _codici(res, codice):
    return [(s.verdict, s.reason) for s in res.signals if s.code == codice]


def _esito(delegate_code, voci=None, **ctx):
    voci = dict(voci or {})
    voci.setdefault(D, delegate_code)
    st = fixture_store()
    for a, c in voci.items():
        st.add_delegate(CHAIN, a, _hash(c), label="test v1.7")
    return analyze(_req(D, delegate_code, **ctx), st)


# =========================================================================
# Analisi statica
# =========================================================================

def test_statico_bersaglio_da_calldata_ignoto():
    a = evm_static.analizza(DC_CALLDATA)
    assert len(a.siti) == 1 and a.siti[0].bersaglio is None


def test_statico_bersaglio_costante_e_immutable_mascherato():
    for code in (DC_COSTANTE, DC_IMMUTABLE):
        a = evm_static.analizza(code)
        assert [s.bersaglio for s in a.siti] == [int(T, 16)]


def test_statico_jumpdest_azzera_la_conoscenza():
    # 4x PUSH0 | PUSH20 T | JUMPDEST | GAS | DELEGATECALL: il bersaglio messo
    # prima del JUMPDEST non e' piu' considerato noto (si puo' arrivare li'
    # da un salto con uno stack diverso).
    code = "0x5f5f5f5f73" + T[2:] + "5b5af400"
    a = evm_static.analizza(code)
    assert a.siti[0].bersaglio is None


def test_statico_slot_costanti_e_selettori():
    legge, slot, init = requisiti(LEGGE_SLOT0)
    assert legge and slot == {0} and not init
    _, slot, _ = requisiti(LEGGE_IMPL)
    assert int(SLOT_IMPL, 16) in slot
    _, _, init = requisiti(CON_INIT)
    assert init == {int(SEL_INIT_ADDR, 16)}


# =========================================================================
# S1.2 - gate statico dell'ALLOW
# =========================================================================

def test_s12_senza_delegatecall_allow():
    assert _esito(INNOCUO).verdict == Verdict.ALLOW


def test_s12_delegatecall_da_calldata_mai_allow():
    res = _esito(DC_CALLDATA)
    assert res.verdict == Verdict.WARN
    assert any("NON costante" in r for _, r in _codici(res, "S1.2"))


def test_s12_callcode_dinamico_mai_allow():
    # S1.1c guarda solo DELEGATECALL: senza S1.2 questo caso era ALLOW.
    res = _esito(CC_CALLDATA)
    assert res.verdict == Verdict.WARN
    assert any("CALLCODE" in r for _, r in _codici(res, "S1.2"))


def test_s12_bersaglio_costante_verificato_allow():
    res = _esito(DC_COSTANTE, {T: INNOCUO}, delegate_targets={T: INNOCUO})
    assert res.verdict == Verdict.ALLOW, res.signals


def test_s12_bersaglio_immutable_verificato_allow():
    res = _esito(DC_IMMUTABLE, {T: INNOCUO}, delegate_targets={T: INNOCUO})
    assert res.verdict == Verdict.ALLOW, res.signals


def test_s12_bersaglio_costante_non_in_allowlist_block():
    res = _esito(DC_COSTANTE, delegate_targets={T: INNOCUO})
    assert res.verdict == Verdict.BLOCK
    assert any("non in allowlist" in r for _, r in _codici(res, "S1.2"))


def test_s12_bersaglio_senza_bytecode_warn():
    res = _esito(DC_COSTANTE, {T: INNOCUO})
    assert res.verdict == Verdict.WARN


def test_s12_bersaglio_con_codehash_diverso_block():
    res = _esito(DC_COSTANTE, {T: INNOCUO}, delegate_targets={T: "0x6001"})
    assert res.verdict == Verdict.BLOCK


def test_s12_ricorsione_bersaglio_dinamico_warn():
    # Il delegato punta a T (costante), ma T inoltra a un bersaglio da calldata.
    res = _esito(DC_COSTANTE, {T: DC_CALLDATA},
                 delegate_targets={T: DC_CALLDATA})
    assert res.verdict == Verdict.WARN
    assert any(T.lower() in r and "NON costante" in r
               for _, r in _codici(res, "S1.2"))


def test_s12_bersaglio_costante_zero_non_verificato_block():
    # Prima della v1.7 (S1.1c) questo era WARN "schema non riconosciuto";
    # ora il bersaglio e' una costante (0x0) e deve superare l'allowlist.
    res = _esito("0x5f5f5f5f5f5f5af400")
    assert res.verdict == Verdict.BLOCK
    assert any("non in allowlist" in r for _, r in _codici(res, "S1.2"))


def test_s12_precompilato_ammesso():
    assert _esito(DC_PRECOMPILATO).verdict == Verdict.ALLOW


def test_s12_delegate_targets_malformato_warn():
    res = _esito(INNOCUO, delegate_targets=["non", "un", "oggetto"])
    assert res.verdict == Verdict.WARN


# =========================================================================
# S1.3 - storage residuo dell'account
# =========================================================================

def test_s13_legge_storage_senza_root_warn():
    res = _esito(LEGGE_SLOT0)
    assert res.verdict == Verdict.WARN
    assert _codici(res, "S1.3")


def test_s13_account_vergine_allow():
    assert _esito(LEGGE_SLOT0, account_storage_root=ROOT_VUOTO).verdict \
        == Verdict.ALLOW


def test_s13_residuo_indirizzo_estraneo_block():
    res = _esito(LEGGE_SLOT0, account_storage_root=ROOT_PIENO,
                 account_storage={"0x0": ESTRANEO})
    assert res.verdict == Verdict.BLOCK
    assert any("residuo" in r for v, r in _codici(res, "S1.3")
               if v == Verdict.BLOCK)


def test_s13_residuo_uguale_all_account_solo_warn():
    res = _esito(LEGGE_SLOT0, account_storage_root=ROOT_PIENO,
                 account_storage={"0x0": EOA})
    assert res.verdict == Verdict.WARN


def test_s13_residuo_numerico_warn():
    res = _esito(LEGGE_SLOT0, account_storage_root=ROOT_PIENO,
                 account_storage={"0x0": "0x5"})
    assert res.verdict == Verdict.WARN


def test_s13_storage_pieno_senza_valori_warn():
    res = _esito(LEGGE_SLOT0, account_storage_root=ROOT_PIENO)
    assert res.verdict == Verdict.WARN


def test_s13_slot_1967_residuo_block():
    res = _esito(LEGGE_IMPL, account_storage_root=ROOT_PIENO,
                 account_storage={"0x" + SLOT_IMPL: "0x1"})
    assert res.verdict == Verdict.BLOCK
    assert any("EIP-1967" in r for _, r in _codici(res, "S1.3"))


def test_s13_residuo_letto_dal_bersaglio_costante_block():
    # Il codice del bersaglio gira anch'esso sullo storage dell'account.
    res = _esito(DC_COSTANTE, {T: LEGGE_SLOT0},
                 delegate_targets={T: LEGGE_SLOT0},
                 account_storage_root=ROOT_PIENO,
                 account_storage={"0x0": ESTRANEO})
    assert res.verdict == Verdict.BLOCK


def test_s13_rinnovo_della_stessa_delega_nessun_segnale():
    res = _esito(LEGGE_SLOT0, authority_current_code={"delegation": D})
    assert not _codici(res, "S1.3")
    assert res.verdict == Verdict.ALLOW


def test_s13_root_malformato_warn():
    res = _esito(LEGGE_SLOT0, account_storage_root="ciao")
    assert res.verdict == Verdict.WARN


# =========================================================================
# S1.3 - inizializzazione non atomica
# =========================================================================

def test_s13_init_non_atomico_block():
    res = _esito(CON_INIT, account_storage_root=ROOT_VUOTO)
    assert res.verdict == Verdict.BLOCK
    assert any("diventare owner" in r for _, r in _codici(res, "S1.3"))


def test_s13_init_in_altra_transazione_block():
    res = _esito(CON_INIT, account_storage_root=ROOT_VUOTO,
                 init_call={"data": "0x" + SEL_INIT_ADDR + "00" * 32,
                            "same_tx": False})
    assert res.verdict == Verdict.BLOCK


def test_s13_init_con_selettore_sbagliato_block():
    res = _esito(CON_INIT, account_storage_root=ROOT_VUOTO,
                 init_call={"data": "0xdeadbeef", "same_tx": True})
    assert res.verdict == Verdict.BLOCK


def test_s13_init_atomico_resta_warn_autorizzazione_al_portatore():
    res = _esito(CON_INIT, account_storage_root=ROOT_VUOTO,
                 init_call={"data": "0x" + SEL_INIT_ADDR + "00" * 32,
                            "same_tx": True})
    assert res.verdict == Verdict.WARN
    assert any("al portatore" in r for _, r in _codici(res, "S1.3"))


def test_s13_init_call_malformato_warn_e_block():
    res = _esito(CON_INIT, account_storage_root=ROOT_VUOTO,
                 init_call={"data": 123})
    assert res.verdict == Verdict.BLOCK


# =========================================================================
# Casello RPC (v1.5) con S1.3: lo storage viene letto dal nodo
# =========================================================================

from tests.test_v15_rpc_guard import (  # noqa: E402
    AUT, AUT_KEY, NodoFinto, firma_auth, rpc, tx_0x04,
)
from walletguard.rpc_guard import RpcGuard  # noqa: E402


class NodoConStorage(NodoFinto):
    def __init__(self, root, valori):
        super().__init__()
        self.codice[D.lower()] = LEGGE_SLOT0
        self.root, self.valori = root, valori

    def __call__(self, method, params):
        if method == "eth_getProof":
            self.chiamate.append(method)
            return {"storageHash": self.root,
                    "storageProof": [{"key": k, "value": self.valori.get(k, "0x0")}
                                     for k in params[1]]}
        return super().__call__(method, params)


def _casello(nodo):
    st = fixture_store()
    st.add_delegate(CHAIN, D, _hash(LEGGE_SLOT0), label="test v1.7")
    return RpcGuard(nodo, st, lambda e: None)


def test_casello_account_vergine_inoltrata():
    nodo = NodoConStorage(ROOT_VUOTO, {})
    raw = tx_0x04([firma_auth(AUT_KEY, D, 0)])
    out = _casello(nodo).gestisci(rpc("eth_sendRawTransaction", raw))
    assert "result" in out, out
    assert "eth_getProof" in nodo.chiamate


def test_casello_residuo_estraneo_respinta():
    nodo = NodoConStorage(ROOT_PIENO, {"0x" + "00" * 32: ESTRANEO})
    raw = tx_0x04([firma_auth(AUT_KEY, D, 0)])
    out = _casello(nodo).gestisci(rpc("eth_sendRawTransaction", raw))
    assert "error" in out and nodo.inviate == []
    assert "residuo" in json.dumps(out)


def test_casello_non_legge_lo_storage_se_non_serve():
    nodo = NodoConStorage(ROOT_PIENO, {})
    nodo.codice[D.lower()] = INNOCUO
    st = fixture_store()
    st.add_delegate(CHAIN, D, _hash(INNOCUO), label="test v1.7")
    raw = tx_0x04([firma_auth(AUT_KEY, D, 0)])
    out = RpcGuard(nodo, st, lambda e: None).gestisci(
        rpc("eth_sendRawTransaction", raw))
    assert "result" in out and "eth_getProof" not in nodo.chiamate
