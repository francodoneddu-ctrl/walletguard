"""
Test del casello RPC (v1.5), offline: il nodo e' simulato da un dizionario.

Le transazioni di tipo 0x04 sono costruite e firmate qui con chiavi di
TEST derivate da stringhe fisse. Si verifica che:
  - nessuna transazione con una tupla non ALLOW arrivi al nodo;
  - le transazioni lecite vengano inoltrate invariate;
  - ogni errore (decodifica, firma, nodo, metodo) sia fail-closed.
"""

from __future__ import annotations

import json

import pytest
import rlp
from eth_keys import keys
from eth_utils import keccak, to_canonical_address

from walletguard.detectors.eip7702 import _auth_digest
from walletguard.detectors.eip7702_validazione import SECP256K1_N
from walletguard.rpc_guard import (
    ERR_METODO,
    ERR_RESPINTA,
    RpcGuard,
    _ErroreNodo,
    crea_server,
    decodifica_set_code_tx,
    upstream_locale,
)
from tests.allowlist_fixture import FIXTURE_CODE, fixture_store

CHAIN = 1
APPROVATO = "0x1111111111111111111111111111111111111111"   # in fixture
IGNOTO = "0x2222222222222222222222222222222222222222"
AUT_KEY = keys.PrivateKey(keccak(text="wg-test v1.5: autorita'"))
SPONSOR_KEY = keys.PrivateKey(keccak(text="wg-test v1.5: sponsor"))
AUT = AUT_KEY.public_key.to_checksum_address()
SPONSOR = SPONSOR_KEY.public_key.to_checksum_address()


def firma_auth(key, delegate, nonce, chain=CHAIN):
    sig = key.sign_msg_hash(_auth_digest(chain, delegate, nonce))
    return [chain, to_canonical_address(delegate), nonce, sig.v, sig.r, sig.s]


def tx_0x04(auth_list, key=SPONSOR_KEY, chain=CHAIN, nonce=0,
            to=SPONSOR) -> str:
    corpo = [chain, nonce, 1, 2_000_000_000, 100_000,
             to_canonical_address(to), 0, b"", [], auth_list]
    h = keccak(b"\x04" + rlp.encode(corpo))
    sig = key.sign_msg_hash(h)
    return "0x04" + rlp.encode(corpo + [sig.v, sig.r, sig.s]).hex()


class NodoFinto:
    """Nodo simulato: stato per indirizzo, registro delle chiamate."""

    def __init__(self, chain=CHAIN):
        self.chain = chain
        self.codice = {APPROVATO.lower(): FIXTURE_CODE,
                       IGNOTO.lower(): "0x6001"}
        self.nonce = {}
        self.inviate = []
        self.chiamate = []
        self.guasto = False

    def __call__(self, method, params):
        self.chiamate.append(method)
        if self.guasto:
            raise OSError("nodo spento")
        if method == "eth_chainId":
            return hex(self.chain)
        if method == "eth_getCode":
            return self.codice.get(params[0].lower(), "0x")
        if method == "eth_getTransactionCount":
            return hex(self.nonce.get(params[0].lower(), 0))
        if method.startswith("eth_sendRawTransaction"):
            self.inviate.append(params[0])
            return "0x" + keccak(bytes.fromhex(params[0][2:])).hex()
        if method == "eth_blockNumber":
            return "0x10"
        raise _ErroreNodo({"code": -32601, "message": f"{method} sconosciuto"})


def rpc(method, *params, rid=1):
    return {"jsonrpc": "2.0", "id": rid, "method": method,
            "params": list(params)}


@pytest.fixture
def nodo():
    return NodoFinto()


@pytest.fixture
def guard(nodo):
    eventi = []
    g = RpcGuard(nodo, fixture_store(), eventi.append)
    g.eventi = eventi
    return g


# --------------------------------------------------------------------------
# Decodifica
# --------------------------------------------------------------------------

def test_decodifica_recupera_mittente_e_tuple():
    raw = tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0)])
    tx = decodifica_set_code_tx(bytes.fromhex(raw[2:]))
    assert tx["sender"] == SPONSOR
    assert tx["chain_id"] == CHAIN
    assert tx["authorizations"][0]["delegate"] == \
        "0x1111111111111111111111111111111111111111"


@pytest.mark.parametrize("raw", [
    "0x04", "0x04c0", "0x04" + rlp.encode([1, 2, 3]).hex(),
    "0x02" + rlp.encode([]).hex(),
])
def test_decodifica_malformata_solleva(raw):
    with pytest.raises(Exception):
        decodifica_set_code_tx(bytes.fromhex(raw[2:]))


# --------------------------------------------------------------------------
# Decisioni sulle transazioni 0x04
# --------------------------------------------------------------------------

def test_delegato_approvato_inoltrata(guard, nodo):
    raw = tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0)])
    out = guard.gestisci(rpc("eth_sendRawTransaction", raw))
    assert "result" in out, out
    assert nodo.inviate == [raw]
    assert guard.eventi[-1]["evento"] == "INOLTRATA"


def test_delegato_ignoto_respinta_e_non_inoltrata(guard, nodo):
    raw = tx_0x04([firma_auth(AUT_KEY, IGNOTO, 0)])
    out = guard.gestisci(rpc("eth_sendRawTransaction", raw))
    assert out["error"]["code"] == ERR_RESPINTA
    assert "BLOCK" in out["error"]["message"]
    assert "non in allowlist" in out["error"]["message"]
    assert nodo.inviate == []


def test_una_tupla_cattiva_respinge_tutta_la_tx(guard, nodo):
    altra = keys.PrivateKey(keccak(text="wg-test v1.5: altra"))
    raw = tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0),
                   firma_auth(altra, IGNOTO, 0)])
    out = guard.gestisci(rpc("eth_sendRawTransaction", raw))
    assert out["error"]["code"] == ERR_RESPINTA
    assert [e["verdict"] for e in out["error"]["data"]["walletguard"]] == \
        ["ALLOW", "BLOCK"]
    assert nodo.inviate == []


def test_bytecode_del_delegato_cambiato_respinta(guard, nodo):
    nodo.codice[APPROVATO.lower()] = "0x5f5ff300"     # stesso indirizzo, codice diverso
    out = guard.gestisci(rpc("eth_sendRawTransaction",
                             tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0)])))
    assert out["error"]["code"] == ERR_RESPINTA
    assert "codehash" in out["error"]["message"]
    assert nodo.inviate == []


def test_nonce_stantio_respinta(guard, nodo):
    nodo.nonce[AUT.lower()] = 5
    out = guard.gestisci(rpc("eth_sendRawTransaction",
                             tx_0x04([firma_auth(AUT_KEY, APPROVATO, 4)])))
    assert out["error"]["code"] == ERR_RESPINTA
    assert nodo.inviate == []


def test_chain_diversa_respinta(guard, nodo):
    nodo.chain = 31337
    out = guard.gestisci(rpc("eth_sendRawTransaction",
                             tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0)])))
    assert out["error"]["code"] == ERR_RESPINTA
    assert nodo.inviate == []


def test_autorita_con_codice_non_delega_respinta(guard, nodo):
    nodo.codice[AUT.lower()] = "0x6080"
    out = guard.gestisci(rpc("eth_sendRawTransaction",
                             tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0)])))
    assert out["error"]["code"] == ERR_RESPINTA
    assert nodo.inviate == []


def test_autosponsorizzata_nonce_piu_uno(guard, nodo):
    """EIP-7702: se l'autorita' e' anche il mittente, il nonce firmato nella
    tupla deve essere quello del conto + 1."""
    nodo.nonce[AUT.lower()] = 3
    giusta = tx_0x04([firma_auth(AUT_KEY, APPROVATO, 4)], key=AUT_KEY,
                     nonce=3, to=AUT)
    out = guard.gestisci(rpc("eth_sendRawTransaction", giusta))
    assert "result" in out, out
    sbagliata = tx_0x04([firma_auth(AUT_KEY, APPROVATO, 3)], key=AUT_KEY,
                        nonce=3, to=AUT)
    out = guard.gestisci(rpc("eth_sendRawTransaction", sbagliata))
    assert out["error"]["code"] == ERR_RESPINTA
    assert nodo.inviate == [giusta]


def test_stessa_autorita_due_tuple(guard, nodo):
    """Seconda tupla della stessa autorita': nonce + 1 e delega gia' impostata."""
    raw = tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0),
                   firma_auth(AUT_KEY, APPROVATO, 1)])
    out = guard.gestisci(rpc("eth_sendRawTransaction", raw))
    assert "result" in out, out
    raw_bad = tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0),
                       firma_auth(AUT_KEY, APPROVATO, 0)])
    out = guard.gestisci(rpc("eth_sendRawTransaction", raw_bad))
    assert out["error"]["code"] == ERR_RESPINTA


def test_firma_tupla_s_alto_respinta(guard, nodo):
    t = firma_auth(AUT_KEY, APPROVATO, 0)
    t[3], t[5] = t[3] ^ 1, SECP256K1_N - t[5]
    out = guard.gestisci(rpc("eth_sendRawTransaction", tx_0x04([t])))
    assert out["error"]["code"] == ERR_RESPINTA
    assert nodo.inviate == []


def test_lista_vuota_respinta(guard, nodo):
    out = guard.gestisci(rpc("eth_sendRawTransaction", tx_0x04([])))
    assert out["error"]["code"] == ERR_RESPINTA
    assert "vuota" in out["error"]["message"]
    assert nodo.inviate == []


@pytest.mark.parametrize("raw", ["0x04deadbeef", "0x04", "nonhex", "0x", 7])
def test_raw_illeggibile_respinta(guard, nodo, raw):
    out = guard.gestisci(rpc("eth_sendRawTransaction", raw))
    assert out["error"]["code"] == ERR_RESPINTA
    assert nodo.inviate == []


def test_firma_mittente_corrotta_respinta(guard, nodo):
    raw = tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0)])
    campi = rlp.decode(bytes.fromhex(raw[4:]))
    campi[12] = (SECP256K1_N - 1).to_bytes(32, "big")       # s alto
    out = guard.gestisci(rpc("eth_sendRawTransaction",
                             "0x04" + rlp.encode(campi).hex()))
    assert out["error"]["code"] == ERR_RESPINTA
    assert nodo.inviate == []


def test_nodo_spento_fail_closed(guard, nodo):
    nodo.guasto = True
    out = guard.gestisci(rpc("eth_sendRawTransaction",
                             tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0)])))
    assert out["error"]["code"] == ERR_RESPINTA
    assert "fail-closed" in out["error"]["message"]


def test_errore_interno_fail_closed(nodo):
    g = RpcGuard(nodo, object())     # store rotto: l'analisi deve fallire chiusa
    out = g.gestisci(rpc("eth_sendRawTransaction",
                         tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0)])))
    assert out["error"]["code"] == ERR_RESPINTA
    assert "Errore interno" in out["error"]["message"]
    assert nodo.inviate == []


def test_allowlist_operativa_vuota_blocca_tutto(nodo):
    from walletguard import DataStore
    g = RpcGuard(nodo, DataStore())
    out = g.gestisci(rpc("eth_sendRawTransaction",
                         tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0)])))
    assert out["error"]["code"] == ERR_RESPINTA
    assert nodo.inviate == []


def test_conti_protetti(nodo):
    """Con l'elenco dei conti, una tupla firmata da un'altra chiave e' BLOCK
    anche se il delegato e' approvato (es. firma alterata in transito)."""
    g = RpcGuard(nodo, fixture_store(), conti=[AUT])
    out = g.gestisci(rpc("eth_sendRawTransaction",
                         tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0)])))
    assert "result" in out, out
    altra = keys.PrivateKey(keccak(text="wg-test v1.5: estranea"))
    out = g.gestisci(rpc("eth_sendRawTransaction",
                         tx_0x04([firma_auth(altra, APPROVATO, 0)])))
    assert out["error"]["code"] == ERR_RESPINTA
    assert "conti protetti" in out["error"]["message"]
    assert len(nodo.inviate) == 1


def test_firma_tupla_alterata_con_conti(nodo):
    """Un s alterato fa recuperare un'autorita' casuale: senza elenco dei
    conti la tupla resta valida per quell'account (delegato approvato), con
    l'elenco viene bloccata."""
    t = firma_auth(AUT_KEY, APPROVATO, 0)
    t[5] = t[5] ^ (1 << 100)
    g = RpcGuard(nodo, fixture_store(), conti=[AUT])
    out = g.gestisci(rpc("eth_sendRawTransaction", tx_0x04([t])))
    assert out["error"]["code"] == ERR_RESPINTA
    assert nodo.inviate == []


# --------------------------------------------------------------------------
# Altri metodi
# --------------------------------------------------------------------------

def test_tx_non_7702_inoltrata(guard, nodo):
    raw = "0x02" + rlp.encode([1, 0, 1, 2, 21000, b"\x11" * 20, 0, b"", [],
                               0, 1, 1]).hex()
    out = guard.gestisci(rpc("eth_sendRawTransaction", raw))
    assert "result" in out
    assert nodo.inviate == [raw]


def test_letture_inoltrate(guard, nodo):
    assert guard.gestisci(rpc("eth_blockNumber"))["result"] == "0x10"
    assert guard.gestisci(rpc("eth_chainId"))["result"] == hex(CHAIN)


def test_errore_del_nodo_restituito_al_wallet(guard):
    out = guard.gestisci(rpc("eth_metodoInesistente"))
    assert out["error"]["code"] == -32601


@pytest.mark.parametrize("metodo", ["anvil_setCode", "evm_snapshot",
                                    "debug_traceTransaction", "personal_sign",
                                    "admin_peers", "hardhat_setCode"])
def test_metodi_amministrativi_rifiutati(guard, nodo, metodo):
    out = guard.gestisci(rpc(metodo, AUT, "0x00"))
    assert out["error"]["code"] == ERR_METODO
    assert metodo not in nodo.chiamate


@pytest.mark.parametrize("tx", [
    {"from": AUT, "authorizationList": []},
    {"from": AUT, "type": "0x4"},
])
def test_send_transaction_con_auth_respinta(guard, nodo, tx):
    out = guard.gestisci(rpc("eth_sendTransaction", tx))
    assert out["error"]["code"] == ERR_RESPINTA
    assert "eth_sendTransaction" not in nodo.chiamate


def test_richiesta_jsonrpc_non_valida(guard):
    assert guard.gestisci({"method": "eth_chainId"})["error"]["code"] == -32600
    assert guard.gestisci([1, 2])["error"]["code"] == -32600


def test_notifica_senza_risposta(guard):
    assert guard.gestisci({"jsonrpc": "2.0", "method": "eth_blockNumber"}) is None


# --------------------------------------------------------------------------
# Perimetro: solo locale
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url", ["https://mainnet.infura.io/v3/x",
                                 "http://10.0.0.5:8545",
                                 "http://192.168.1.1:8545"])
def test_nodo_non_locale_rifiutato(url):
    with pytest.raises(ValueError):
        upstream_locale(url)


def test_server_solo_locale(guard):
    with pytest.raises(ValueError):
        crea_server(guard, "0.0.0.0", 0)


# --------------------------------------------------------------------------
# Server HTTP reale su 127.0.0.1 (nessuna rete esterna)
# --------------------------------------------------------------------------

def test_server_http_batch(guard, nodo):
    import urllib.request
    from walletguard.rpc_guard import avvia_in_thread
    srv, url = avvia_in_thread(guard)
    try:
        body = json.dumps([
            rpc("eth_chainId", rid=1),
            rpc("eth_sendRawTransaction",
                tx_0x04([firma_auth(AUT_KEY, IGNOTO, 0)]), rid=2),
        ]).encode()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, data=body,
                                     headers={"Content-Type": "application/json"})
        with opener.open(req, timeout=10) as resp:
            out = json.load(resp)
    finally:
        srv.shutdown()
        srv.server_close()
    assert out[0]["result"] == hex(CHAIN)
    assert out[1]["error"]["code"] == ERR_RESPINTA
    assert nodo.inviate == []
