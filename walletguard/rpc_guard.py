"""
WalletGuard RPC guard (v1.5) - il "casello" tra un wallet e il nodo.

Un wallet qualunque (MetaMask, Rabby, cast, ...) viene configurato per
usare questo indirizzo come RPC al posto del nodo. Ogni richiesta JSON-RPC
passa di qui:

  - eth_sendRawTransaction (e varianti eth_sendRawTransaction*) con una
    transazione di tipo 0x04 (EIP-7702): la authorization list viene
    decodificata, ogni tupla e' analizzata da WalletGuard con il contesto
    letto dal nodo in quel momento (chain, nonce e codice dell'autorita',
    bytecode del delegato). Solo se TUTTE le tuple sono ALLOW la
    transazione viene inoltrata al nodo; altrimenti viene respinta con un
    errore JSON-RPC e non arriva mai in rete.
  - eth_sendRawTransaction con altri tipi di transazione: inoltrata (fuori
    dal perimetro EIP-7702).
  - eth_sendTransaction con "authorizationList" (il nodo firmerebbe per
    conto del wallet): respinta, perche' la guardia non puo' verificarne
    la firma prima dell'invio.
  - altri metodi eth_*, net_*, web3_*: inoltrati senza modifiche.
  - qualunque altro metodo (anvil_*, evm_*, debug_*, personal_*, admin_*,
    ...): respinto. Un wallet non ne ha bisogno e alcuni cambiano lo stato
    del nodo aggirando la guardia (es. anvil_setCode).

Regole di decisione (fail-closed):
  - ALLOW su ogni tupla           -> inoltro al nodo
  - WARN su almeno una tupla      -> RESPINTA (non c'e' un utente a cui
                                     chiedere conferma dentro il casello)
  - BLOCK su almeno una tupla     -> RESPINTA
  - transazione non decodificabile, firma del mittente non recuperabile,
    authorization list vuota, nodo che non risponde, errore interno
                                  -> RESPINTA

Limite dichiarato: il casello blocca PRIMA DELL'INVIO, non prima della
firma. La firma avviene dentro il wallet; per bloccare prima della firma
serve un'integrazione dentro il wallet stesso (vedi demo_e2e/demo_7702.py,
hook pre-firma).

Perimetro v1.5: il casello ascolta solo su 127.0.0.1 e inoltra solo a un
nodo su 127.0.0.1 / localhost (chain locale di test). Nessuna rete reale.

Uso:
    python -m walletguard.rpc_guard --upstream http://127.0.0.1:8545 \\
        --port 8546 [--demo-allowlist | --allowlist FILE] [--log FILE]
"""

from __future__ import annotations

import argparse
import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import rlp
from eth_keys import keys
from eth_utils import keccak, to_checksum_address

from .analyzer import analyze
from .data_store import DataStore
from .detectors.eip7702 import _recover_authority
from .detectors.eip7702_validazione import _RE_BYTECODE, SECP256K1_HALF_N
from .detectors.storage_7702 import requisiti as requisiti_storage
from .verdict import Result, Verdict

SET_CODE_TX_TYPE = 0x04
DELEGATION_PREFIX = "0xef0100"
ERR_RESPINTA = -32003          # "transaction rejected" (convenzione diffusa)
ERR_METODO = -32601            # metodo non disponibile
ERR_RICHIESTA = -32600         # richiesta JSON-RPC non valida
METODI_INOLTRABILI = ("eth_", "net_", "web3_")
HOST_LOCALI = ("127.0.0.1", "localhost")

Upstream = Callable[[str, list], Any]


class Respinta(Exception):
    """La transazione non deve arrivare al nodo. `result` e' il Result
    di WalletGuard (se c'e'), `motivo` il testo per il wallet."""

    def __init__(self, motivo: str, result: Optional[Result] = None,
                 dettagli: Optional[list] = None) -> None:
        super().__init__(motivo)
        self.motivo = motivo
        self.result = result
        self.dettagli = dettagli or []


# --------------------------------------------------------------------------
# Decodifica della transazione di tipo 0x04 (EIP-7702)
# --------------------------------------------------------------------------

def _int(b: bytes) -> int:
    if not isinstance(b, bytes):
        raise ValueError("atteso un intero RLP, trovata una lista")
    return int.from_bytes(b, "big")


def decodifica_set_code_tx(raw: bytes) -> dict:
    """Decodifica 0x04 || rlp([chain_id, nonce, max_priority_fee_per_gas,
    max_fee_per_gas, gas_limit, destination, value, data, access_list,
    authorization_list, y_parity, r, s]) e recupera il mittente.
    Solleva ValueError se la transazione non e' ben formata."""
    if not raw or raw[0] != SET_CODE_TX_TYPE:
        raise ValueError("non e' una transazione di tipo 0x04")
    campi = rlp.decode(raw[1:], strict=True)
    if not isinstance(campi, list) or len(campi) != 13:
        raise ValueError("transazione 0x04: attesi 13 campi RLP")
    corpo, firma = campi[:10], campi[10:]
    chain_id = _int(corpo[0])
    dest = corpo[5]
    if not isinstance(dest, bytes) or len(dest) != 20:
        raise ValueError("transazione 0x04: destinatario obbligatorio di 20 byte")
    lista = corpo[9]
    if not isinstance(lista, list):
        raise ValueError("transazione 0x04: authorization list non e' una lista")

    tuple_ = []
    for i, t in enumerate(lista):
        if not isinstance(t, list) or len(t) != 6:
            raise ValueError(f"tupla {i}: attesi 6 campi [chain_id, address, "
                             "nonce, y_parity, r, s]")
        c, addr, n, y, r, s = t
        if not isinstance(addr, bytes) or len(addr) != 20:
            raise ValueError(f"tupla {i}: address deve essere di 20 byte")
        tuple_.append({
            "chain_id": _int(c),
            "delegate": to_checksum_address(addr),
            "nonce": _int(n),
            "y_parity": _int(y),
            "r": hex(_int(r)),
            "s": hex(_int(s)),
        })

    # Mittente: firma su keccak(0x04 || rlp(primi 10 campi)).
    y, r, s = (_int(x) for x in firma)
    if y not in (0, 1) or not 1 <= s <= SECP256K1_HALF_N or r == 0:
        raise ValueError("firma del mittente non valida (y_parity/r/s)")
    h = keccak(bytes([SET_CODE_TX_TYPE]) + rlp.encode(corpo))
    sender = keys.Signature(vrs=(y, r, s)).recover_public_key_from_msg_hash(h)
    return {"chain_id": chain_id, "nonce": _int(corpo[1]),
            "to": to_checksum_address(dest),
            "data": "0x" + (corpo[7].hex() if isinstance(corpo[7], bytes) else ""),
            "sender": sender.to_checksum_address(),
            "authorizations": tuple_}


# --------------------------------------------------------------------------
# Decisione
# --------------------------------------------------------------------------

def _codice_corrente(code: str) -> Any:
    code = (code or "0x").lower()
    if code in ("0x", "0x0"):
        return "empty"
    if code.startswith(DELEGATION_PREFIX) and len(code) == 2 + 2 * 23:
        return {"delegation": to_checksum_address("0x" + code[8:])}
    return "other"


class RpcGuard:
    """Logica del casello, separata dal server HTTP per poterla testare
    senza rete. `upstream(method, params)` restituisce il `result` del
    nodo o solleva un'eccezione."""

    def __init__(self, upstream: Upstream, store: DataStore,
                 log: Optional[Callable[[dict], None]] = None,
                 conti: Optional[List[str]] = None) -> None:
        """conti: elenco facoltativo degli account protetti. Se indicato,
        una tupla firmata da un'autorita' fuori elenco e' BLOCK (il casello
        sa quali conti l'utente intende delegare). Se assente, l'autorita'
        recuperata dalla firma e' presa come EOA atteso."""
        self.upstream = upstream
        self.store = store
        self.log = log or (lambda _evt: None)
        self.conti = ({c.lower() for c in conti} if conti is not None
                      else None)

    # -- singola transazione 0x04 ----------------------------------------
    def valuta_set_code_tx(self, raw_hex: str) -> Tuple[dict, List[dict]]:
        """Restituisce (tx decodificata, esiti per tupla) se TUTTE le tuple
        sono ALLOW; altrimenti solleva Respinta."""
        try:
            raw = bytes.fromhex(raw_hex[2:])
            tx = decodifica_set_code_tx(raw)
        except Exception as exc:  # noqa: BLE001 - fail-closed
            raise Respinta("Transazione EIP-7702 non decodificabile "
                           f"(fail-closed): {exc}") from None
        if not tx["authorizations"]:
            raise Respinta("Authorization list vuota: transazione 0x04 non "
                           "valida (EIP-7702).")

        try:
            active = int(self.upstream("eth_chainId", []), 16)
        except Exception as exc:  # noqa: BLE001
            raise Respinta("Nodo non raggiungibile per leggere il contesto "
                           f"(fail-closed): {exc}") from None

        esiti: List[dict] = []
        peggiore = Verdict.ALLOW
        # Effetto delle tuple precedenti della stessa autorita' (EIP-7702:
        # ogni tupla valida incrementa il nonce e cambia il codice).
        visti: Dict[str, dict] = {}
        for i, auth in enumerate(tx["authorizations"]):
            authority = _recover_authority(auth)
            try:
                ctx = self._contesto(authority, auth["delegate"], tx, visti,
                                     active)
            except Exception as exc:  # noqa: BLE001
                raise Respinta("Nodo non raggiungibile per leggere il contesto "
                               f"(fail-closed): {exc}") from None
            req = {"type": "eip7702_authorization",
                   "authorization": auth, "context": ctx}
            if authority is not None:
                # Nel casello l'EOA "atteso" e' l'autorita' che ha firmato:
                # il controllo utile qui e' su delegato, chain, nonce, codice.
                req["intended_eoa"] = authority
            res = analyze(req, self.store)
            if (self.conti is not None and authority is not None
                    and authority.lower() not in self.conti):
                res.add("S1.1", Verdict.BLOCK,
                        f"Autorita' firmataria ({authority}) non e' tra i "
                        "conti protetti dal casello.")
            esiti.append({"tupla": i, "autorita": authority,
                          "delegato": auth["delegate"], **res.to_dict()})
            peggiore = max(peggiore, res.verdict)
            if authority is not None:
                k = authority.lower()
                visti[k] = {"count": visti.get(k, {}).get("count", 0) + 1,
                            "delegate": auth["delegate"]}

        if peggiore != Verdict.ALLOW:
            motivi = [s["reason"] for e in esiti for s in e["signals"]
                      if s["verdict"] != "ALLOW"]
            raise Respinta(
                f"WalletGuard {peggiore.name}: autorizzazione EIP-7702 respinta "
                "prima dell'invio. " + " | ".join(motivi), dettagli=esiti)
        return tx, esiti

    def _contesto(self, authority: Optional[str], delegate: str, tx: dict,
                  visti: Dict[str, dict], active: int) -> dict:
        ctx: Dict[str, Any] = {
            "active_chain_id": active,
            "delegate_code": str(self.upstream(
                "eth_getCode", [delegate, "latest"])).lower(),
        }
        if authority is None:
            return ctx
        nonce = int(self.upstream("eth_getTransactionCount",
                                  [authority, "latest"]), 16)
        code = _codice_corrente(self.upstream("eth_getCode",
                                              [authority, "latest"]))
        # EIP-7702: il nonce del mittente viene incrementato PRIMA di
        # applicare la authorization list.
        if authority.lower() == tx["sender"].lower():
            nonce += 1
        prec = visti.get(authority.lower())
        if prec is not None:
            # Tuple precedenti della stessa autorita' in questa lista: se
            # valide, ognuna ha incrementato il nonce e impostato la delega.
            nonce += prec["count"]
            code = {"delegation": to_checksum_address(prec["delegate"])}
        ctx["authority_current_nonce"] = nonce
        ctx["authority_current_code"] = code
        # v1.7 (S1.3): se il codice del delegato legge lo storage o ha un
        # inizializzatore, servono lo storage root dell'AUTORITA' e i valori
        # degli slot costanti che il nuovo codice leggera' (eth_getProof).
        dc = ctx["delegate_code"]
        if _RE_BYTECODE.match(dc):
            legge, slot, init = requisiti_storage(dc)
            if legge or init:
                prova = self.upstream("eth_getProof", [
                    authority, ["0x%064x" % x for x in sorted(slot)], "latest"])
                ctx["account_storage_root"] = prova["storageHash"]
                ctx["account_storage"] = {
                    p["key"]: p["value"] for p in prova.get("storageProof", [])}
        # Chiamata all'account stesso nella stessa transazione (es. initialize).
        if tx.get("to", "").lower() == authority.lower() and \
                len(tx.get("data", "0x")) > 2:
            ctx["init_call"] = {"data": tx["data"], "same_tx": True}
        return ctx

    # -- singola richiesta JSON-RPC ---------------------------------------
    def gestisci(self, req: Any) -> Optional[dict]:
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" \
                or not isinstance(req.get("method"), str):
            return _errore(None, ERR_RICHIESTA, "Richiesta JSON-RPC non valida.")
        rid = req.get("id")
        notifica = "id" not in req
        method = req["method"]
        params = req.get("params", [])
        if not isinstance(params, list):
            params = [params]
        try:
            risposta = self._instrada(method, params)
            out = {"jsonrpc": "2.0", "id": rid, "result": risposta}
        except Respinta as exc:
            self.log({"evento": "RESPINTA", "metodo": method,
                      "motivo": exc.motivo, "esiti": exc.dettagli})
            out = _errore(rid, ERR_RESPINTA, exc.motivo,
                          {"walletguard": exc.dettagli})
        except _MetodoNonAmmesso as exc:
            self.log({"evento": "METODO_RIFIUTATO", "metodo": method})
            out = _errore(rid, ERR_METODO, str(exc))
        except _ErroreNodo as exc:
            out = {"jsonrpc": "2.0", "id": rid, "error": exc.errore}
        except Exception as exc:  # noqa: BLE001 - fail-closed
            self.log({"evento": "ERRORE", "metodo": method, "motivo": repr(exc)})
            out = _errore(rid, ERR_RESPINTA,
                          f"Errore interno del casello (fail-closed): {exc}")
        return None if notifica else out

    def _instrada(self, method: str, params: list) -> Any:
        if not method.startswith(METODI_INOLTRABILI):
            raise _MetodoNonAmmesso(
                f"Metodo '{method}' non ammesso dal casello WalletGuard.")
        if method.startswith("eth_sendRawTransaction"):
            if not params or not isinstance(params[0], str) \
                    or not params[0].startswith("0x") or len(params[0]) < 4:
                raise Respinta("eth_sendRawTransaction: transazione mancante "
                               "o non esadecimale.")
            raw_hex = params[0]
            if int(raw_hex[2:4], 16) == SET_CODE_TX_TYPE:
                tx, esiti = self.valuta_set_code_tx(raw_hex)
                risultato = self.upstream(method, params)
                self.log({"evento": "INOLTRATA", "metodo": method,
                          "mittente": tx["sender"], "tx": risultato,
                          "esiti": esiti})
                return risultato
            return self.upstream(method, params)
        if method in ("eth_sendTransaction", "eth_signTransaction"):
            tx = params[0] if params and isinstance(params[0], dict) else {}
            if "authorizationList" in tx or str(tx.get("type", "")).lower() \
                    in ("0x4", "0x04", "4"):
                raise Respinta(
                    f"{method} con authorizationList: il nodo firmerebbe al "
                    "posto del wallet e la guardia non potrebbe verificare la "
                    "firma prima dell'invio. Firma nel wallet e usa "
                    "eth_sendRawTransaction.")
        return self.upstream(method, params)


class _MetodoNonAmmesso(Exception):
    pass


class _ErroreNodo(Exception):
    def __init__(self, errore: dict) -> None:
        super().__init__(str(errore))
        self.errore = errore


def _errore(rid, code: int, message: str, data: Any = None) -> dict:
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": rid, "error": err}


# --------------------------------------------------------------------------
# Collegamento al nodo locale e server HTTP
# --------------------------------------------------------------------------

def upstream_locale(url: str) -> Upstream:
    """Client JSON-RPC verso un nodo LOCALE (127.0.0.1 / localhost), senza
    proxy. Gli errori del nodo vengono restituiti al wallet cosi' come sono."""
    if urlparse(url).hostname not in HOST_LOCALI:
        raise ValueError(f"Nodo non locale rifiutato ({url}): il casello v1.5 "
                         "lavora solo con una chain locale di test.")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def chiama(method: str, params: list) -> Any:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                           "params": params}).encode()
        r = urllib.request.Request(url, data=body,
                                   headers={"Content-Type": "application/json"})
        with opener.open(r, timeout=15) as resp:
            data = json.load(resp)
        if "error" in data:
            raise _ErroreNodo(data["error"])
        return data["result"]

    return chiama


def crea_server(guard: RpcGuard, host: str = "127.0.0.1",
                port: int = 8546) -> ThreadingHTTPServer:
    if host not in HOST_LOCALI:
        raise ValueError("Il casello v1.5 ascolta solo su 127.0.0.1.")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a) -> None:  # silenzia il log HTTP standard
            pass

        def _invia(self, payload: Any, status: int = 200) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            # Wallet nel browser (es. MetaMask) chiamano l'RPC via fetch.
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            try:
                n = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(n) or b"null")
            except Exception:  # noqa: BLE001
                self._invia(_errore(None, -32700, "JSON non valido."))
                return
            if isinstance(req, list):
                if not req:
                    self._invia(_errore(None, ERR_RICHIESTA, "Batch vuoto."))
                    return
                out = [r for r in (guard.gestisci(x) for x in req) if r is not None]
                self._invia(out)
            else:
                out = guard.gestisci(req)
                if out is None:
                    self.send_response(204)
                    self.end_headers()
                else:
                    self._invia(out)

    return ThreadingHTTPServer((host, port), Handler)


def avvia_in_thread(guard: RpcGuard, port: int = 0) -> Tuple[ThreadingHTTPServer, str]:
    """Avvia il casello in un thread (demo e test). Restituisce (server, url)."""
    srv = crea_server(guard, "127.0.0.1", port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _logger(path: Optional[str]) -> Callable[[dict], None]:
    lock = threading.Lock()

    def log(evt: dict) -> None:
        evt = {"ora": time.strftime("%Y-%m-%d %H:%M:%S"), **evt}
        riga = f"[{evt['ora']}] {evt['evento']} {evt.get('metodo', '')}"
        if "motivo" in evt:
            riga += f" - {evt['motivo']}"
        with lock:
            print(riga, flush=True)
            if path:
                with open(path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(evt, ensure_ascii=False) + "\n")

    return log


def main(argv: Optional[list] = None) -> int:
    p = argparse.ArgumentParser(description="Casello RPC WalletGuard (v1.5)")
    p.add_argument("--upstream", required=True,
                   help="URL del nodo locale, es. http://127.0.0.1:8545")
    p.add_argument("--port", type=int, default=8546)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--demo-allowlist", action="store_true",
                   help="usa l'allowlist della demo locale (chain 31337)")
    g.add_argument("--allowlist", help="file allowlist delegati (schema v2)")
    p.add_argument("--log", help="file JSONL delle decisioni")
    p.add_argument("--conto", action="append", dest="conti",
                   help="account protetto (ripetibile); se indicato, solo "
                        "queste autorita' possono delegare")
    a = p.parse_args(argv)

    store = (DataStore.demo_verificati() if a.demo_allowlist
             else DataStore(delegates_file=Path(a.allowlist)) if a.allowlist
             else DataStore())
    guard = RpcGuard(upstream_locale(a.upstream), store, _logger(a.log),
                     conti=a.conti)
    srv = crea_server(guard, "127.0.0.1", a.port)
    print(f"Casello WalletGuard in ascolto su http://127.0.0.1:{a.port} -> "
          f"{a.upstream} (allowlist: {store.delegates_source})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
