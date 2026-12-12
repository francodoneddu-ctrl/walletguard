#!/usr/bin/env python3
"""
Demo difensiva end-to-end di WalletGuard su EIP-7702 (chain locale Prague).

Cosa dimostra
-------------
Un account FITTIZIO riceve la richiesta di delegare il proprio codice
(EIP-7702) a un contratto NON approvato. Un "wallet simulato" chiede a
WalletGuard il verdetto PRIMA di firmare: il verdetto e' BLOCK e la
firma non viene prodotta. La stessa autorizzazione, firmata comunque
(caso "autorizzazione gia' firmata ricevuta da una dApp"), viene
bloccata prima dell'invio. Un ramo di CONTROLLO, senza guardia e
su snapshot poi annullato, prova che sulla chain locale
l'autorizzazione si sarebbe applicata davvero: senza questo controllo
il "blocco" non dimostrerebbe nulla.

Il delegato e' MarkerDelegate (vedi MarkerDelegate.sol): registra solo
un contatore e un evento. Nessun trasferimento, nessuna chiamata
esterna, nessuna funzione payable.

Perimetro di sicurezza (verificato dal codice, non solo dichiarato)
------------------------------------------------------------------
- Anvil viene avviato da questo script su 127.0.0.1, con --hardfork
  prague, senza --fork-url: nessun RPC esterno, nessun fork.
- Ogni chiamata RPC passa da _rpc(), che rifiuta host diversi da
  127.0.0.1 e non usa proxy; cast riceve sempre --no-proxy e l'URL
  locale.
- Chiavi: quella dello "sponsor" e' la chiave di test pubblica n. 0
  di Anvil; quella dell'EOA fittizio e' derivata da una stringa fissa
  (keccak) e il conto NON ha fondi. Nessuna chiave reale.
- Gli invii di transazioni vanno solo all'Anvil locale, che viene
  chiuso a fine demo.

Uso
---
    .venv/bin/python demo_e2e/demo_7702.py

Variabili d'ambiente opzionali: WG_ANVIL, WG_CAST (percorso dei
binari se non sono nel PATH). Uscita 0 solo se TUTTE le verifiche
passano; il riepilogo viene scritto in demo_e2e/risultato_demo.json.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

import rlp
from eth_keys import keys
from eth_utils import keccak, to_checksum_address

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from walletguard import DataStore, analyze  # noqa: E402
from walletguard.detectors.eip7702 import _recover_authority  # noqa: E402
from walletguard.verdict import Verdict  # noqa: E402

HERE = Path(__file__).resolve().parent
MIN_FOUNDRY = (1, 5, 0)          # supporto Anvil e2e alla authorization list 7702
CHAIN_ID = 31337

# Chiave di test PUBBLICA n. 0 di Anvil (paga solo il gas sulla chain locale).
SPONSOR_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
# EOA fittizio: chiave derivata da una stringa fissa, conto senza fondi.
EOA_KEY = "0x" + keccak(text="walletguard-demo: EOA fittizio, solo test locale").hex()
# Destinatario della tx che trasporta l'autorizzazione: lo sponsor stesso
# (valore 0, nessun dato). La authorization list viene processata a
# prescindere dal destinatario; inviarla all'EOA delegato con calldata
# vuota fallirebbe perche' MarkerDelegate non ha fallback.
def _sponsor_addr() -> str:
    return keys.PrivateKey(bytes.fromhex(SPONSOR_KEY[2:])).public_key.to_checksum_address()


# Seconda chiave fittizia, per il caso "autorita' firmataria diversa".
ALTRA_KEY = "0x" + keccak(text="walletguard-demo: altra chiave fittizia").hex()

MARK_SELECTOR = "0x" + keccak(text="mark()")[:4].hex()
DELEGATION_PREFIX = "0xef0100"


# --------------------------------------------------------------------------
# Strumenti locali
# --------------------------------------------------------------------------

def _tool(name: str, env: str) -> str:
    path = os.environ.get(env) or shutil.which(name)
    if not path:
        raise SystemExit(
            f"{name} non trovato. Installa Foundry >= "
            f"{'.'.join(map(str, MIN_FOUNDRY))} o imposta {env}.")
    return path


def _version(binary: str) -> tuple[int, int, int]:
    out = subprocess.run([binary, "--version"], capture_output=True,
                         text=True, check=True).stdout
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
    if not m:
        raise SystemExit(f"Versione non leggibile da {binary}: {out!r}")
    return tuple(int(x) for x in m.groups())  # type: ignore[return-value]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class AnvilLocale:
    """Anvil su 127.0.0.1, hardfork Prague, nessun fork."""

    def __init__(self, anvil: str) -> None:
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.proc = subprocess.Popen(
            [anvil, "--hardfork", "prague", "--chain-id", str(CHAIN_ID),
             "--host", "127.0.0.1", "--port", str(self.port), "--silent"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                _rpc(self.url, "eth_chainId")
                return
            except OSError:
                time.sleep(0.2)
        self.close()
        raise SystemExit("Anvil non risponde su 127.0.0.1.")

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _rpc(url: str, method: str, *params):
    host = urlparse(url).hostname
    if host != "127.0.0.1":
        raise RuntimeError(f"RPC rifiutato: host non locale ({host}).")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": list(params)}).encode()
    req = urllib.request.Request(url, data=body,
                                 headers={"Content-Type": "application/json"})
    with _NO_PROXY_OPENER.open(req, timeout=10) as resp:
        data = json.load(resp)
    if "error" in data:
        raise RuntimeError(f"{method}: {data['error']}")
    return data["result"]


def _cast(cast: str, url: str, *args: str) -> str:
    if urlparse(url).hostname != "127.0.0.1":
        raise RuntimeError("cast: URL non locale rifiutato.")
    # Le opzioni di rete vanno subito dopo il sottocomando: con "send
    # --create" tutto cio' che segue viene preso come argomento.
    n = 2 if args[0] == "wallet" else 1
    cmd = [cast, *args[:n], "--rpc-url", url, "--no-proxy", *args[n:]]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"cast {' '.join(args[:2])}: {out.stderr.strip()}")
    return out.stdout.strip()


def _address(priv: str) -> str:
    return keys.PrivateKey(bytes.fromhex(priv[2:])).public_key.to_checksum_address()


# --------------------------------------------------------------------------
# Contesto dalla chain locale e richieste WalletGuard
# --------------------------------------------------------------------------

def contesto(url: str, eoa: str, delegate: str | None = None) -> dict:
    """Costruisce il campo 'context' di WalletGuard dallo stato locale.
    v1.4: con `delegate`, aggiunge il bytecode runtime del delegato letto
    in quel momento con eth_getCode (WalletGuard ne calcola il codehash)."""
    code = _rpc(url, "eth_getCode", eoa, "latest").lower()
    if code in ("0x", "0x0"):
        cur = "empty"
    elif code.startswith(DELEGATION_PREFIX) and len(code) == 2 + 2 * 23:
        cur = {"delegation": to_checksum_address("0x" + code[8:])}
    else:
        cur = "other"
    ctx = {
        "active_chain_id": int(_rpc(url, "eth_chainId"), 16),
        "authority_current_nonce": int(
            _rpc(url, "eth_getTransactionCount", eoa, "latest"), 16),
        "authority_current_code": cur,
        **({"delegate_code": _rpc(url, "eth_getCode", delegate, "latest").lower()}
           if delegate else {}),
    }
    # v1.7 (S1.3): storage root dell'EOA e valori degli slot che il delegato
    # leggera' (eth_getProof), se il suo codice legge lo storage.
    if delegate:
        from walletguard.detectors.storage_7702 import requisiti
        legge, slot, init = requisiti(ctx["delegate_code"])
        if legge or init:
            prova = _rpc(url, "eth_getProof", eoa,
                         ["0x%064x" % x for x in sorted(slot)], "latest")
            ctx["account_storage_root"] = prova["storageHash"]
            ctx["account_storage"] = {p["key"]: p["value"]
                                      for p in prova.get("storageProof", [])}
    return ctx


def richiesta_non_firmata(eoa: str, delegate: str, nonce: int,
                          ctx: dict) -> dict:
    return {
        "type": "eip7702_authorization",
        "intended_eoa": eoa,
        "authorization": {"chain_id": CHAIN_ID, "delegate": delegate,
                          "nonce": nonce},
        "context": ctx,
    }


def decodifica_auth(signed_hex: str) -> dict:
    """RLP firmato prodotto da cast: [chain_id, address, nonce, y, r, s]."""
    chain_id, addr, nonce, y, r, s = rlp.decode(bytes.fromhex(signed_hex[2:]))
    as_int = lambda b: int.from_bytes(b, "big")  # noqa: E731
    return {
        "chain_id": as_int(chain_id),
        "delegate": to_checksum_address(addr),
        "nonce": as_int(nonce),
        "y_parity": as_int(y),
        "r": hex(as_int(r)),
        "s": hex(as_int(s)),
    }


SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def tupla_hex(a: dict) -> str:
    """RLP firmato [chain_id, address, nonce, y, r, s] da campi interi."""
    return "0x" + rlp.encode([
        a["chain_id"], bytes.fromhex(a["delegate"][2:]), a["nonce"],
        a["y_parity"], int(a["r"], 16), int(a["s"], 16)]).hex()


def stato_eoa(url: str, eoa: str) -> dict:
    return {
        "code": _rpc(url, "eth_getCode", eoa, "latest"),
        "nonce": int(_rpc(url, "eth_getTransactionCount", eoa, "latest"), 16),
        "marker_slot0": int(_rpc(url, "eth_getStorageAt", eoa, "0x0",
                                 "latest"), 16),
        "balance_wei": int(_rpc(url, "eth_getBalance", eoa, "latest"), 16),
    }


# --------------------------------------------------------------------------
# Wallet simulato: il punto in cui WalletGuard si inserisce
# --------------------------------------------------------------------------

class FirmaRifiutata(Exception):
    pass


def wallet_firma_autorizzazione(cast: str, url: str, req: dict, store,
                                chiave: str) -> str:
    """Hook PRE-FIRMA: WalletGuard decide prima che la chiave venga usata.

    BLOCK -> la chiave non viene usata, nessuna firma esiste.
    ALLOW/WARN -> firma, ma la firma resta DENTRO il wallet: il verdetto
    decisivo (ALLOW, o WARN con conferma) arriva al controllo pre-invio,
    quando l'autorita' e' ricostruibile dalla firma. Prima della firma
    la v1 non puo' verificare l'autorita' (S1.1 resta WARN), quindi
    qui non si puo' pretendere ALLOW."""
    res = analyze(req, store)
    if res.verdict == Verdict.BLOCK:
        raise FirmaRifiutata(res)
    a = req["authorization"]
    return _cast(cast, url, "wallet", "sign-auth", a["delegate"],
                 "--private-key", chiave, "--nonce", str(a["nonce"]),
                 "--chain", str(a["chain_id"]))


def wallet_invia_autorizzazione(cast: str, url: str, req_firmata: dict,
                                signed_hex: str, store,
                                conferma_utente: bool = False) -> dict:
    """Hook PRE-INVIO: sull'autorizzazione firmata (dal wallet o fornita
    da una dApp) WalletGuard verifica digest, autorita', chain, nonce,
    codice corrente e delegato. ALLOW -> invio; WARN -> invio solo con
    conferma esplicita; BLOCK -> la firma viene scartata, nessun invio."""
    res = analyze(req_firmata, store)
    if res.verdict == Verdict.BLOCK or (
            res.verdict == Verdict.WARN and not conferma_utente):
        raise FirmaRifiutata(res)
    return json.loads(_cast(cast, url, "send", "--json",
                            "--private-key", SPONSOR_KEY,
                            "--auth", signed_hex, _sponsor_addr()))


# --------------------------------------------------------------------------
# Demo
# --------------------------------------------------------------------------

class Verifiche:
    def __init__(self) -> None:
        self.voci: list[dict] = []

    def check(self, nome: str, ok: bool, dettaglio="") -> None:
        self.voci.append({"verifica": nome, "ok": bool(ok),
                          "dettaglio": dettaglio})
        print(f"  [{'OK' if ok else 'FALLITA'}] {nome}"
              + (f" - {dettaglio}" if dettaglio else ""))

    @property
    def tutte_ok(self) -> bool:
        return all(v["ok"] for v in self.voci)


def _segnali(res) -> list[str]:
    return [f"{s.code} {s.verdict.name}: {s.reason}" for s in res.signals]


def _deploy(cast: str, url: str, bytecode: str) -> str:
    rec = json.loads(_cast(cast, url, "send", "--json", "--private-key",
                           SPONSOR_KEY, "--create", bytecode))
    return to_checksum_address(rec["contractAddress"])


def main() -> int:
    anvil, cast = _tool("anvil", "WG_ANVIL"), _tool("cast", "WG_CAST")
    va, vc = _version(anvil), _version(cast)
    print(f"Foundry: anvil {'.'.join(map(str, va))}, cast {'.'.join(map(str, vc))}")
    fissata = (HERE / "FOUNDRY_VERSION").read_text().strip()
    if ".".join(map(str, va)) != fissata or ".".join(map(str, vc)) != fissata:
        print(f"Nota: la demo e' stata verificata con Foundry {fissata}; "
              "con un'altra versione il risultato va riconfermato.")
    if min(va, vc) < MIN_FOUNDRY:
        print("Foundry troppo vecchio per la authorization list 7702: "
              "parte EVM NON verificata.")
        return 2

    artifact = json.loads((HERE / "MarkerDelegate.json").read_text())
    v = Verifiche()
    eoa = _address(EOA_KEY)
    print(f"EOA fittizio: {eoa} (nessun fondo)")

    node = AnvilLocale(anvil)
    try:
        url = node.url
        blk = _rpc(url, "eth_getBlockByNumber", "latest", False)
        v.check("Chain locale in modalita' Prague", "requestsHash" in blk,
                f"chain_id {CHAIN_ID}, {url}")

        delegato = _deploy(cast, url, artifact["bytecode"])
        delegato_b = _deploy(cast, url, artifact["bytecode"])
        print(f"MarkerDelegate (NON approvato): {delegato}")
        print(f"MarkerDelegate B (per il caso WARN): {delegato_b}")
        store = DataStore()
        v.check("Delegato assente dall'allowlist versionata",
                not store.delegate_approved(delegato))

        # --- Fase 0 (v1.4): codehash versionato vs bytecode su Anvil -------
        # Evidenza: eth_getCode letto ORA sulla chain locale della demo,
        # confrontato con il codehash salvato in data/delegates_verificati_demo.json.
        voce = DataStore.demo_verificati().expected_codehash(delegato, CHAIN_ID)
        codice_live = _rpc(url, "eth_getCode", delegato, "latest").lower()
        codehash_live = "0x" + keccak(bytes.fromhex(codice_live[2:])).hex()
        proof = _rpc(url, "eth_getProof", delegato, [], "latest")
        v.check("Fase 0: indirizzo del deploy = voce dell'allowlist demo "
                "(chain 31337)", voce is not None, delegato)
        v.check("Fase 0: keccak256(eth_getCode) = codehash versionato = "
                "eth_getProof.codeHash",
                voce is not None and codehash_live == voce
                and proof["codeHash"].lower() == voce, codehash_live)
        codehash_verificato = voce

        stato0 = stato_eoa(url, eoa)

        # --- Fase A: prima della firma -----------------------------------
        print("\nFase A - richiesta di delega a un delegato non approvato, "
              "PRIMA della firma")
        req_a = richiesta_non_firmata(eoa, delegato,
                                      contesto(url, eoa)["authority_current_nonce"],
                                      contesto(url, eoa, delegato))
        firma = None
        try:
            firma = wallet_firma_autorizzazione(cast, url, req_a, store, EOA_KEY)
        except FirmaRifiutata as exc:
            res_a = exc.args[0]
            for s in _segnali(res_a):
                print("   ", s)
        v.check("Fase A: verdetto BLOCK prima della firma",
                firma is None and res_a.verdict == Verdict.BLOCK)
        v.check("Fase A: nessuna firma prodotta", firma is None)
        v.check("Fase A: stato dell'EOA invariato", stato_eoa(url, eoa) == stato0)

        # --- Fase B: autorizzazione gia' firmata, prima dell'invio ---------
        print("\nFase B - stessa autorizzazione gia' firmata (es. fornita da "
              "una dApp), PRIMA dell'invio")
        signed = _cast(cast, url, "wallet", "sign-auth", delegato,
                       "--private-key", EOA_KEY, "--nonce",
                       str(stato0["nonce"]), "--chain", str(CHAIN_ID))
        auth_b = decodifica_auth(signed)
        recuperata = _recover_authority(auth_b)
        v.check("Fase B: digest/recupero WalletGuard coerente con cast",
                recuperata == eoa, f"autorita' recuperata {recuperata}")
        req_b = {"type": "eip7702_authorization", "intended_eoa": eoa,
                 "authorization": auth_b, "context": contesto(url, eoa, delegato)}
        inviata = None
        try:
            inviata = wallet_invia_autorizzazione(cast, url, req_b, signed, store)
        except FirmaRifiutata as exc:
            res_b = exc.args[0]
            for s in _segnali(res_b):
                print("   ", s)
        v.check("Fase B: verdetto BLOCK prima dell'invio",
                inviata is None and res_b.verdict == Verdict.BLOCK)
        v.check("Fase B: nessuna transazione inviata, stato invariato",
                stato_eoa(url, eoa) == stato0)

        # Autorita' firmataria diversa: stessa richiesta firmata da altra chiave.
        signed_x = _cast(cast, url, "wallet", "sign-auth", delegato,
                         "--private-key", ALTRA_KEY, "--nonce",
                         str(stato0["nonce"]), "--chain", str(CHAIN_ID))
        res_x = analyze({**req_b, "authorization": decodifica_auth(signed_x)},
                        store)
        v.check("Fase B: autorita' firmataria diversa dall'EOA -> BLOCK",
                res_x.verdict == Verdict.BLOCK
                and any("diversa dall'EOA" in s.reason for s in res_x.signals))

        # --- Fase C: controllo SENZA guardia, su snapshot annullato ---------
        print("\nFase C - CONTROLLO senza WalletGuard (snapshot poi annullato): "
              "cosa sarebbe successo")
        snap = _rpc(url, "evm_snapshot")
        _cast(cast, url, "send", "--json", "--private-key", SPONSOR_KEY,
              "--auth", signed, _sponsor_addr())
        dopo = stato_eoa(url, eoa)
        atteso = (DELEGATION_PREFIX + delegato[2:]).lower()
        v.check("Fase C: EVM Prague applica davvero la delega 7702",
                dopo["code"].lower() == atteso, f"code {dopo['code']}")
        _cast(cast, url, "send", "--json", "--private-key", SPONSOR_KEY,
              eoa, "mark()")
        dopo = stato_eoa(url, eoa)
        v.check("Fase C: il delegato scrive il marcatore nello storage "
                "dell'EOA", dopo["marker_slot0"] == 1)
        v.check("Fase C: nessun movimento di fondi",
                dopo["balance_wei"] == stato0["balance_wei"] == 0)
        _rpc(url, "evm_revert", snap)
        v.check("Fase C: snapshot annullato, EOA tornato allo stato iniziale",
                stato_eoa(url, eoa) == stato0)

        # --- Fase F: autorizzazioni malformate, WalletGuard vs EVM ----------
        print("\nFase F - autorizzazioni MALFORMATE con delegato approvato: "
              "WalletGuard le blocca, l'EVM Prague le scarta")
        store_f = DataStore.demo_verificati()
        base = decodifica_auth(_cast(cast, url, "wallet", "sign-auth", delegato,
                                     "--private-key", EOA_KEY, "--nonce",
                                     str(stato0["nonce"]), "--chain",
                                     str(CHAIN_ID)))
        nmax = 2**64 - 1
        base_nmax = decodifica_auth(_cast(cast, url, "wallet", "sign-auth",
                                          delegato, "--private-key", EOA_KEY,
                                          "--nonce", str(nmax), "--chain",
                                          str(CHAIN_ID)))
        s_int = int(base["s"], 16)
        varianti = {
            "s alto (n - s, y invertito)": {**base, "s": hex(SECP256K1_N - s_int),
                                            "y_parity": base["y_parity"] ^ 1},
            "y_parity = 2": {**base, "y_parity": 2},
            "r = 0": {**base, "r": "0x0"},
            "s = 0": {**base, "s": "0x0"},
            "r >= n": {**base, "r": hex(SECP256K1_N)},
            "nonce = 2^64 - 1": base_nmax,
        }
        v.check("Fase F: la variante canonica e' ALLOW (controllo)",
                analyze({"type": "eip7702_authorization", "intended_eoa": eoa,
                         "authorization": base, "context": contesto(url, eoa, delegato)},
                        store_f).verdict == Verdict.ALLOW)
        for nome, a in varianti.items():
            ctx = contesto(url, eoa, delegato)
            if nome.startswith("nonce"):
                ctx = {**ctx, "authority_current_nonce": nmax}
            res_f = analyze({"type": "eip7702_authorization",
                             "intended_eoa": eoa, "authorization": a,
                             "context": ctx}, store_f)
            snap = _rpc(url, "evm_snapshot")
            _cast(cast, url, "send", "--json", "--private-key", SPONSOR_KEY,
                  "--auth", tupla_hex(a), _sponsor_addr())
            applicata = _rpc(url, "eth_getCode", eoa, "latest") != "0x"
            _rpc(url, "evm_revert", snap)
            v.check(f"Fase F: {nome} -> WalletGuard BLOCK, EVM la scarta",
                    res_f.verdict == Verdict.BLOCK and not applicata,
                    f"WalletGuard {res_f.verdict.name}, delega applicata "
                    f"dall'EVM: {applicata}")
        v.check("Fase F: EOA invariato dopo le prove",
                stato_eoa(url, eoa) == stato0)

        # --- Fase D: delegato approvato -> ALLOW --------------------------
        print("\nFase D - stesso flusso con l'allowlist DEMO verificata "
              "(data/delegates_verificati_demo.json: chain, indirizzo, codehash)")
        store_demo = DataStore.demo_verificati()
        ctx = contesto(url, eoa, delegato)
        req_d = richiesta_non_firmata(eoa, delegato,
                                      ctx["authority_current_nonce"], ctx)
        signed_d = wallet_firma_autorizzazione(cast, url, req_d, store_demo,
                                               EOA_KEY)
        req_d_f = {**req_d, "authorization": decodifica_auth(signed_d)}
        v.check("Fase D: verdetto ALLOW", analyze(req_d_f, store_demo).verdict
                == Verdict.ALLOW)
        wallet_invia_autorizzazione(cast, url, req_d_f, signed_d, store_demo)
        _cast(cast, url, "send", "--json", "--private-key", SPONSOR_KEY,
              eoa, "mark()")
        st = stato_eoa(url, eoa)
        v.check("Fase D: delega applicata e marcatore = 1",
                st["code"].lower() == atteso and st["marker_slot0"] == 1)

        # --- Fase E: delega corrente diversa ------------------------------
        print("\nFase E - l'EOA e' ora delegato; richiesta di passare a un "
              "altro delegato")
        ctx = contesto(url, eoa, delegato_b)
        req_e = richiesta_non_firmata(eoa, delegato_b,
                                      ctx["authority_current_nonce"], ctx)
        store_e = DataStore.demo_verificati()
        # B ha lo stesso bytecode di MarkerDelegate (secondo deploy): voce
        # temporanea, solo in memoria, con il codehash verificato in Fase 0.
        store_e.add_delegate(CHAIN_ID, delegato_b, codehash_verificato,
                             label="MarkerDelegate B (demo, in memoria)")
        stato_e = stato_eoa(url, eoa)
        signed_e = wallet_firma_autorizzazione(cast, url, req_e, store_e,
                                               EOA_KEY)
        req_e_f = {**req_e, "authorization": decodifica_auth(signed_e)}
        try:
            wallet_invia_autorizzazione(cast, url, req_e_f, signed_e, store_e)
            esito_e = "inviata"
        except FirmaRifiutata as exc:
            esito_e = exc.args[0].verdict.name
            for s in _segnali(exc.args[0]):
                print("   ", s)
        v.check("Fase E: delega corrente approvata, nuovo delegato approvato "
                "-> WARN, senza conferma non parte nulla",
                esito_e == "WARN" and stato_eoa(url, eoa) == stato_e)
        store_e2 = DataStore.demo_verificati()
        res_e2 = analyze(req_e, store_e2)
        for s in _segnali(res_e2):
            print("   ", s)
        v.check("Fase E: delega corrente approvata, nuovo delegato NON "
                "approvato -> BLOCK prima della firma",
                res_e2.verdict == Verdict.BLOCK)
    finally:
        node.close()

    ok = v.tutte_ok
    out = {
        "esito": "TUTTE LE VERIFICHE OK" if ok else "VERIFICHE FALLITE",
        "foundry": {"anvil": ".".join(map(str, va)),
                    "cast": ".".join(map(str, vc))},
        "chain": {"id": CHAIN_ID, "hardfork": "prague", "host": "127.0.0.1",
                  "fork": None},
        "eoa_fittizio": eoa,
        "verifiche": v.voci,
    }
    (HERE / "risultato_demo.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\n{out['esito']} ({sum(x['ok'] for x in v.voci)}/{len(v.voci)})")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
