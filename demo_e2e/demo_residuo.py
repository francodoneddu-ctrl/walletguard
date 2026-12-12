#!/usr/bin/env python3
"""
Demo WalletGuard v1.7 (S1.3) - il wallet si svuota anche con un delegato
PULITO, immutabile e verificato. Due casi, su chain locale Prague.

CASO 1 - STORAGE RESIDUO ("ho revocato la delega malevola")
  La vittima in passato ha firmato per errore una delega verso un delegato
  malevolo (LegacyDelegate): l'attaccante ha scritto se stesso come owner
  nello slot 0 dell'account. La vittima se ne accorge e revoca la delega
  (delega verso l'indirizzo zero): il codice dell'account torna vuoto, ma
  lo STORAGE NO. Poi passa a un wallet pulito (CleanWallet, in allowlist,
  nessun DELEGATECALL): il nuovo codice legge l'owner lasciato dal vecchio.
    RUN A  WalletGuard senza S1.3 (= v1.6 + S1.2): ALLOW -> SALDO 10 -> 0
    RUN B  WalletGuard v1.7 (S1.3): BLOCK prima dell'invio -> SALDO 10 -> 10

CASO 2 - INITIALIZE RUBATO (account nuovo)
  Una vittima con account vergine delega a CleanWallet senza inizializzarlo
  nella stessa transazione. L'attaccante chiama initialize per primo.
    RUN C  WalletGuard senza S1.3: ALLOW -> SALDO 10 -> 0
    RUN D  WalletGuard v1.7 (S1.3): BLOCK prima dell'invio -> SALDO 10 -> 10

In tutti i RUN l'autorizzazione viene FIRMATA (cosi' WalletGuard verifica
anche la firma), ma viene inviata solo se il verdetto e' ALLOW: e' il
comportamento del casello RPC (v1.5).

Perimetro: Anvil su 127.0.0.1 avviato qui, nessun fork, fondi FINTI,
chiavi di test. Simulazione in laboratorio chiuso.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
WG = os.environ.get("WG_ROOT") or str(HERE.parent)
sys.path.insert(0, WG)
sys.path.insert(0, str(HERE))

from demo_7702 import (  # helper gia' collaudati
    CHAIN_ID, DELEGATION_PREFIX, SPONSOR_KEY, AnvilLocale, _address, _cast,
    _rpc, _sponsor_addr, _tool, _version, contesto, decodifica_auth,
)
from eth_utils import keccak, to_checksum_address
from walletguard import DataStore, analyze
from walletguard.verdict import Verdict

ATTACKER_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"  # anvil #1
VITTIMA1_KEY = "0x" + keccak(text="wg-residuo-demo: vittima caso 1").hex()
VITTIMA2_KEY = "0x" + keccak(text="wg-residuo-demo: vittima caso 2").hex()
ZERO = "0x" + "00" * 20
UNO_ETH = 10**18
FONDO = 10 * UNO_ETH


def eth(wei: int) -> str:
    return f"{wei / UNO_ETH:.4f} ETH"


def banner(t: str) -> None:
    print("\n" + "=" * 70 + f"\n  {t}\n" + "=" * 70)


def deploy(cast, url, bytecode) -> str:
    rec = json.loads(_cast(cast, url, "send", "--json", "--private-key",
                           SPONSOR_KEY, "--create", bytecode))
    return to_checksum_address(rec["contractAddress"])


def saldo(url, a) -> int:
    return int(_rpc(url, "eth_getBalance", a, "latest"), 16)


def firma_auth(cast, url, key, eoa, delegato) -> str:
    nonce = int(_rpc(url, "eth_getTransactionCount", eoa, "latest"), 16)
    return _cast(cast, url, "wallet", "sign-auth", delegato, "--private-key",
                 key, "--nonce", str(nonce), "--chain", str(CHAIN_ID))


def invia_auth(cast, url, signed) -> None:
    _cast(cast, url, "send", "--json", "--private-key", SPONSOR_KEY,
          "--auth", signed, _sponsor_addr())


def senza_s13(res) -> Verdict:
    """Verdetto della stessa analisi con S1.3 spento (equivale a v1.6 + S1.2)."""
    altri = [s.verdict for s in res.signals if s.code != "S1.3"]
    return max(altri) if altri else Verdict.ALLOW


def valuta(url, eoa, delegato, signed, store):
    ctx = contesto(url, eoa, delegato)
    req = {"type": "eip7702_authorization", "intended_eoa": eoa,
           "authorization": decodifica_auth(signed), "context": ctx}
    return analyze(req, store), ctx


def stampa_segnali(res) -> None:
    for s in res.signals:
        print(f"  {s.code} {s.verdict.name}: {s.reason}")


def main() -> int:
    anvil, cast = _tool("anvil", "WG_ANVIL"), _tool("cast", "WG_CAST")
    va, vc = _version(anvil), _version(cast)
    print("WalletGuard v1.7 - SIMULAZIONE in laboratorio chiuso (chain locale, fondi finti)")
    print(f"Foundry: anvil {'.'.join(map(str, va))}, cast {'.'.join(map(str, vc))}")
    art = json.loads((HERE / "artifacts_residuo.json").read_text())
    attacker = _address(ATTACKER_KEY)
    v1, v2 = _address(VITTIMA1_KEY), _address(VITTIMA2_KEY)
    esiti = []

    node = AnvilLocale(anvil)
    try:
        url = node.url
        legacy = deploy(cast, url, art["LegacyDelegate"]["bytecode"])
        clean = deploy(cast, url, art["CleanWallet"]["bytecode"])
        clean_code = _rpc(url, "eth_getCode", clean, "latest").lower()
        store = DataStore()
        store.add_delegate(CHAIN_ID, clean,
                           "0x" + keccak(bytes.fromhex(clean_code[2:])).hex(),
                           label="CleanWallet verificato (immutabile, nessun DELEGATECALL)")
        print(f"\nCleanWallet (delegato pulito, in allowlist): {clean}")
        print(f"LegacyDelegate (delegato malevolo del passato): {legacy}")
        print(f"Attaccante: {attacker}")

        # ---------------- CASO 1: preparazione (il passato) ----------------
        banner("CASO 1 - preparazione: phishing passato e revoca")
        _rpc(url, "anvil_setBalance", v1, hex(FONDO))
        invia_auth(cast, url, firma_auth(cast, url, VITTIMA1_KEY, v1, legacy))
        _cast(cast, url, "send", "--json", "--private-key", ATTACKER_KEY,
              v1, "setOwner(address)", attacker)
        print(f"La vittima delega per errore a LegacyDelegate; l'attaccante scrive "
              f"owner = se stesso nello storage dell'account.")
        invia_auth(cast, url, firma_auth(cast, url, VITTIMA1_KEY, v1, ZERO))
        codice = _rpc(url, "eth_getCode", v1, "latest").lower()
        slot0 = _rpc(url, "eth_getStorageAt", v1, "0x0", "latest")
        print(f"Revoca (delega verso zero): codice account = {codice}  (vuoto)")
        print(f"Ma lo slot 0 dell'account contiene ancora:   0x{slot0[-40:]} (attaccante)")
        snap1 = _rpc(url, "evm_snapshot")

        # ---------------- RUN A ----------------
        banner("RUN A  -  WalletGuard senza S1.3 (v1.6 + S1.2)")
        b0 = saldo(url, v1)
        print(f"Saldo vittima prima:  {eth(b0)}")
        signed = firma_auth(cast, url, VITTIMA1_KEY, v1, clean)
        res, _ = valuta(url, v1, clean, signed, store)
        verdetto_a = senza_s13(res)
        print(f"Verdetto senza S1.3:  {verdetto_a.name}  (delegato pulito, codice account vuoto)")
        if verdetto_a == Verdict.ALLOW:
            invia_auth(cast, url, signed)
            print("Delega a CleanWallet inviata.")
            _cast(cast, url, "send", "--json", "--private-key", ATTACKER_KEY,
                  v1, "execute(address,uint256)", attacker, str(b0))
            print("L'attaccante, owner 'ereditato', chiama execute() sull'account.")
        b1 = saldo(url, v1)
        print(f"Saldo vittima dopo:   {eth(b1)}   <-- SVUOTATO")
        esiti.append(("RUN A: senza S1.3 ALLOW, fondi drenati",
                      verdetto_a == Verdict.ALLOW and b0 == FONDO and b1 == 0))

        # ---------------- RUN B ----------------
        banner("RUN B  -  WalletGuard v1.7 (S1.3)")
        _rpc(url, "evm_revert", snap1)
        b0 = saldo(url, v1)
        print(f"Saldo vittima prima:  {eth(b0)}")
        signed = firma_auth(cast, url, VITTIMA1_KEY, v1, clean)
        res, ctx = valuta(url, v1, clean, signed, store)
        print(f"Storage root letto:   {ctx.get('account_storage_root')}  (non vuoto)")
        stampa_segnali(res)
        print(f"Verdetto WalletGuard: {res.verdict.name}  (autorizzazione trattenuta, mai inviata)")
        if res.verdict == Verdict.ALLOW:
            invia_auth(cast, url, signed)
        b1 = saldo(url, v1)
        print(f"Saldo vittima dopo:   {eth(b1)}   <-- INTATTO")
        esiti.append(("RUN B: S1.3 BLOCK prima dell'invio, fondi salvi",
                      res.verdict == Verdict.BLOCK and b1 == FONDO))

        # ---------------- CASO 2 ----------------
        banner("CASO 2 - account nuovo, initialize non atomico")
        _rpc(url, "anvil_setBalance", v2, hex(FONDO))
        snap2 = _rpc(url, "evm_snapshot")

        banner("RUN C  -  WalletGuard senza S1.3 (v1.6 + S1.2)")
        b0 = saldo(url, v2)
        print(f"Saldo vittima prima:  {eth(b0)}")
        signed = firma_auth(cast, url, VITTIMA2_KEY, v2, clean)
        res, _ = valuta(url, v2, clean, signed, store)
        verdetto_c = senza_s13(res)
        print(f"Verdetto senza S1.3:  {verdetto_c.name}")
        if verdetto_c == Verdict.ALLOW:
            invia_auth(cast, url, signed)
            print("Delega inviata SENZA initialize nella stessa transazione.")
            _cast(cast, url, "send", "--json", "--private-key", ATTACKER_KEY,
                  v2, "initialize(address)", attacker)
            print("L'attaccante chiama initialize() per primo e diventa owner.")
            _cast(cast, url, "send", "--json", "--private-key", ATTACKER_KEY,
                  v2, "execute(address,uint256)", attacker, str(b0))
        b1 = saldo(url, v2)
        print(f"Saldo vittima dopo:   {eth(b1)}   <-- SVUOTATO")
        esiti.append(("RUN C: senza S1.3 ALLOW, initialize rubato, fondi drenati",
                      verdetto_c == Verdict.ALLOW and b0 == FONDO and b1 == 0))

        banner("RUN D  -  WalletGuard v1.7 (S1.3)")
        _rpc(url, "evm_revert", snap2)
        b0 = saldo(url, v2)
        print(f"Saldo vittima prima:  {eth(b0)}")
        signed = firma_auth(cast, url, VITTIMA2_KEY, v2, clean)
        res, _ = valuta(url, v2, clean, signed, store)
        stampa_segnali(res)
        print(f"Verdetto WalletGuard: {res.verdict.name}  (autorizzazione trattenuta, mai inviata)")
        b1 = saldo(url, v2)
        print(f"Saldo vittima dopo:   {eth(b1)}   <-- INTATTO")
        esiti.append(("RUN D: S1.3 BLOCK prima dell'invio, fondi salvi",
                      res.verdict == Verdict.BLOCK and b1 == FONDO))
    finally:
        node.close()

    banner("ESITO")
    ok_all = all(ok for _, ok in esiti)
    for nome, ok in esiti:
        print(f"  [{'OK' if ok else 'FALLITA'}] {nome}")
    print(f"\n{'TUTTO OK' if ok_all else 'VERIFICA FALLITA'} "
          f"({sum(o for _, o in esiti)}/{len(esiti)})")
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
