#!/usr/bin/env python3
"""
Demo end-to-end del casello RPC WalletGuard (v1.5) su chain locale Prague.

Cosa dimostra
-------------
Un client wallet reale (cast di Foundry) e' configurato per usare il
casello come RPC al posto del nodo. Firma e invia transazioni EIP-7702
in modo normale; il casello le decodifica e decide:

  G1  delega verso un contratto NON approvato -> il wallet riceve un
      errore, la transazione non arriva al nodo (nessun blocco nuovo,
      nonce dello sponsor invariato, codice dell'EOA invariato);
  G2  CONTROLLO: la stessa transazione firmata, inviata direttamente al
      nodo su snapshot poi annullato, viene applicata davvero. Senza
      questo controllo il "blocco" non dimostrerebbe nulla;
  G3  delega verso il contratto verificato (chain + indirizzo + codehash)
      -> inoltrata, delega applicata on-chain;
  G3b stessa delega firmata da un account non protetto (--conto) -> BLOCK;
  G4  transazione normale (non 7702) -> inoltrata;
  G5  metodi amministrativi del nodo (anvil_setCode, evm_snapshot) e
      eth_sendTransaction con authorizationList -> rifiutati dal casello;
  G6  registro delle decisioni scritto su file.

Perimetro: Anvil su 127.0.0.1 avviato da questo script, nessun fork, chiavi
di test (account pubblico n. 0 di Anvil e un EOA fittizio senza fondi),
casello su 127.0.0.1. Nessuna rete reale.

Uso:
    .venv/bin/python demo_e2e/demo_casello.py
Uscita 0 solo se tutte le verifiche passano; riepilogo in
demo_e2e/risultato_casello.json.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from demo_7702 import (  # noqa: E402
    CHAIN_ID, DELEGATION_PREFIX, EOA_KEY, MIN_FOUNDRY, SPONSOR_KEY,
    AnvilLocale, Verifiche, _address, _cast, _deploy, _rpc, _sponsor_addr,
    _tool, _version, stato_eoa,
)
from eth_utils import keccak  # noqa: E402

from walletguard import DataStore  # noqa: E402
from walletguard.rpc_guard import (  # noqa: E402
    RpcGuard, _logger, avvia_in_thread, upstream_locale,
)


def _invio_via(cast: str, url: str, signed_auth: str) -> tuple[bool, str]:
    """Il wallet (cast) firma e invia una tx 0x04 all'URL dato.
    Restituisce (inviata, messaggio)."""
    try:
        out = _cast(cast, url, "send", "--json", "--private-key", SPONSOR_KEY,
                    "--auth", signed_auth, _sponsor_addr())
        return True, out
    except RuntimeError as exc:
        return False, str(exc)


def _rpc_grezzo(url: str, method: str, *params) -> dict:
    """Chiamata JSON-RPC che restituisce la risposta intera (anche l'errore)."""
    try:
        return {"result": _rpc(url, method, *params)}
    except RuntimeError as exc:
        return {"error": str(exc)}


def main() -> int:
    anvil, cast = _tool("anvil", "WG_ANVIL"), _tool("cast", "WG_CAST")
    va, vc = _version(anvil), _version(cast)
    if min(va, vc) < MIN_FOUNDRY:
        print("Foundry troppo vecchio per EIP-7702.")
        return 2
    print(f"Foundry: anvil {'.'.join(map(str, va))}, cast {'.'.join(map(str, vc))}")
    artifact = json.loads((HERE / "MarkerDelegate.json").read_text())
    v = Verifiche()
    eoa = _address(EOA_KEY)
    sponsor = _sponsor_addr()
    log_path = Path(tempfile.mkdtemp()) / "casello.jsonl"

    node = AnvilLocale(anvil)
    srv = None
    try:
        nodo = node.url
        verificato = _deploy(cast, nodo, artifact["bytecode"])
        ignoto = _deploy(cast, nodo, artifact["bytecode"])
        store = DataStore.demo_verificati()
        atteso = store.expected_codehash(verificato, CHAIN_ID)
        codice = _rpc(nodo, "eth_getCode", verificato, "latest").lower()
        v.check("Fase 0: delegato verificato = voce dell'allowlist demo, "
                "codehash on-chain coincidente",
                atteso is not None
                and "0x" + keccak(bytes.fromhex(codice[2:])).hex() == atteso,
                verificato)
        v.check("Fase 0: secondo deploy fuori allowlist",
                store.expected_codehash(ignoto, CHAIN_ID) is None, ignoto)

        guard = RpcGuard(upstream_locale(nodo), store, _logger(str(log_path)),
                         conti=[eoa])
        srv, casello = avvia_in_thread(guard)
        print(f"Casello WalletGuard: {casello} -> nodo {nodo}")
        v.check("Il wallet vede la stessa chain attraverso il casello",
                int(_rpc(casello, "eth_chainId"), 16) == CHAIN_ID)

        stato0 = stato_eoa(nodo, eoa)
        nonce_sponsor0 = int(_rpc(nodo, "eth_getTransactionCount", sponsor,
                                  "latest"), 16)
        blocco0 = int(_rpc(nodo, "eth_blockNumber"), 16)

        # --- G1: delegato non approvato attraverso il casello --------------
        print("\nG1 - il wallet invia una delega verso un contratto NON "
              "approvato, attraverso il casello")
        firma_ignoto = _cast(cast, nodo, "wallet", "sign-auth", ignoto,
                             "--private-key", EOA_KEY, "--nonce",
                             str(stato0["nonce"]), "--chain", str(CHAIN_ID))
        inviata, msg = _invio_via(cast, casello, firma_ignoto)
        print("   ", msg.splitlines()[-1][:220] if msg else "")
        v.check("G1: il wallet riceve un errore dal casello (BLOCK)",
                not inviata and "WalletGuard BLOCK" in msg)
        v.check("G1: nessun blocco nuovo sul nodo",
                int(_rpc(nodo, "eth_blockNumber"), 16) == blocco0)
        v.check("G1: nonce dello sponsor invariato (la tx non e' mai arrivata)",
                int(_rpc(nodo, "eth_getTransactionCount", sponsor, "latest"),
                    16) == nonce_sponsor0)
        v.check("G1: EOA invariato", stato_eoa(nodo, eoa) == stato0)

        # --- G2: controllo senza casello -----------------------------------
        print("\nG2 - CONTROLLO: stessa delega inviata direttamente al nodo "
              "(snapshot poi annullato)")
        snap = _rpc(nodo, "evm_snapshot")
        diretta, _ = _invio_via(cast, nodo, firma_ignoto)
        applicata = _rpc(nodo, "eth_getCode", eoa, "latest").lower() == \
            (DELEGATION_PREFIX + ignoto[2:]).lower()
        _rpc(nodo, "evm_revert", snap)
        v.check("G2: senza casello la delega verso il contratto non approvato "
                "viene applicata davvero", diretta and applicata)
        v.check("G2: snapshot annullato, EOA tornato allo stato iniziale",
                stato_eoa(nodo, eoa) == stato0)

        # --- G3: delegato verificato -> inoltrata ---------------------------
        print("\nG3 - il wallet invia una delega verso il contratto verificato")
        firma_ok = _cast(cast, nodo, "wallet", "sign-auth", verificato,
                         "--private-key", EOA_KEY, "--nonce",
                         str(stato0["nonce"]), "--chain", str(CHAIN_ID))
        inviata, msg = _invio_via(cast, casello, firma_ok)
        v.check("G3: transazione inoltrata dal casello e minata",
                inviata and json.loads(msg).get("status") in ("0x1", 1, "1"))
        v.check("G3: delega applicata on-chain al contratto verificato",
                _rpc(nodo, "eth_getCode", eoa, "latest").lower() ==
                (DELEGATION_PREFIX + verificato[2:]).lower())

        # --- G3b: autorita' non protetta ----------------------------------
        print("\nG3b - delega verso il contratto verificato firmata da un "
              "account NON protetto")
        altra = "0x" + keccak(text="walletguard-demo: altra chiave fittizia").hex()
        firma_altra = _cast(cast, nodo, "wallet", "sign-auth", verificato,
                            "--private-key", altra, "--nonce", "0",
                            "--chain", str(CHAIN_ID))
        inviata, msg = _invio_via(cast, casello, firma_altra)
        v.check("G3b: autorita' fuori dai conti protetti -> BLOCK",
                not inviata and "conti protetti" in msg)

        # --- G4: transazione normale -----------------------------------------
        print("\nG4 - transazione normale (non 7702) attraverso il casello")
        try:
            rec = json.loads(_cast(cast, casello, "send", "--json",
                                   "--private-key", SPONSOR_KEY, sponsor))
            ok4 = rec.get("status") in ("0x1", 1, "1")
        except RuntimeError as exc:
            ok4 = False
            print("   ", exc)
        v.check("G4: transazione normale inoltrata e minata", ok4)

        # --- G5: metodi che aggirerebbero la guardia ------------------------
        print("\nG5 - metodi che aggirerebbero la guardia")
        codice_prima = _rpc(nodo, "eth_getCode", eoa, "latest")
        r = _rpc_grezzo(casello, "anvil_setCode", eoa,
                        DELEGATION_PREFIX + ignoto[2:])
        v.check("G5: anvil_setCode rifiutato, codice dell'EOA invariato",
                "error" in r and _rpc(nodo, "eth_getCode", eoa, "latest")
                == codice_prima, r.get("error", "")[:120])
        r = _rpc_grezzo(casello, "evm_snapshot")
        v.check("G5: evm_snapshot rifiutato", "error" in r)
        r = _rpc_grezzo(casello, "eth_sendTransaction",
                        {"from": sponsor, "to": sponsor,
                         "authorizationList": [{"chainId": hex(CHAIN_ID),
                                                "address": ignoto,
                                                "nonce": "0x0"}]})
        v.check("G5: eth_sendTransaction con authorizationList rifiutato",
                "error" in r and "authorizationList" in r["error"])

        # --- G6: registro -----------------------------------------------------
        eventi = [json.loads(x) for x in log_path.read_text().splitlines()]
        tipi = [e["evento"] for e in eventi]
        v.check("G6: registro delle decisioni scritto",
                "RESPINTA" in tipi and "INOLTRATA" in tipi
                and "METODO_RIFIUTATO" in tipi, ", ".join(tipi))
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        node.close()

    ok = v.tutte_ok
    out = {
        "esito": "TUTTE LE VERIFICHE OK" if ok else "VERIFICHE FALLITE",
        "foundry": {"anvil": ".".join(map(str, va)),
                    "cast": ".".join(map(str, vc))},
        "chain": {"id": CHAIN_ID, "hardfork": "prague", "host": "127.0.0.1",
                  "fork": None},
        "client_wallet": "cast (Foundry) via casello RPC",
        "verifiche": v.voci,
    }
    (HERE / "risultato_casello.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\n{out['esito']} ({sum(x['ok'] for x in v.voci)}/{len(v.voci)})")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
