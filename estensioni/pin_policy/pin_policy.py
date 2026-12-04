"""
Estensione separata (prototipo) - NON fa parte del nucleo di WalletGuard,
non e' importata dal pacchetto `walletguard` e non e' attiva di default.

PERIMETRO (leggere prima di usarla):
  - P1/P2 proteggono SOLO le richieste che attraversano il wallet o il
    casello RPC configurato con questa politica. Una chiave legacy
    compromessa che firma e invia da un altro wallet o da un altro nodo
    NON passa di qui e non viene fermata.
  - W1 e' un monitor di RILEVAZIONE: avvisa dopo che la delega on-chain
    e' cambiata. Non impedisce da solo un'operazione malevola.
  - Nessuna di queste regole protegge da un attacco quantistico a ECDSA:
    riducono la superficie sul percorso di firma onesto e accorciano i
    tempi di reazione. La disattivazione della chiave legacy richiede un
    cambiamento di protocollo (es. EIP-7851, Draft a dicembre 2026).

Politica "conto migrato" (pin della delega) per EIP-7702:
un conto che ha completato la migrazione verso un delegato approvato
(es. smart account con firme passkey/post-quantum) viene "bloccato" su
quel delegato. Da quel momento:

  P1  qualunque autorizzazione 7702 firmata dalla chiave legacy che
      cambia o azzera la delega          -> BLOCK (il nucleo da' solo WARN
                                            se il nuovo delegato e' in allowlist)
  P2  chain_id = 0 sul conto migrato     -> BLOCK (il nucleo da' WARN)
  P3  stessa delega gia' attiva          -> nessun segnale aggiuntivo

Monitor (sola lettura) per il caso che nessun controllo pre-firma copre:
la chiave legacy compromessa firma e invia da un altro nodo.
  W1  codice on-chain del conto != 0xef0100||delegato_atteso -> ALERT
"""
from __future__ import annotations

from typing import Dict, Optional

from walletguard.detectors.eip7702 import analyze, _recover_authority
from walletguard.verdict import Verdict

PREFISSO_DELEGA = "ef0100"


def _norm(a: str) -> str:
    return a.lower()


def valuta_con_pin(request: dict, store, pin: Dict[str, str]):
    """Esegue il nucleo invariato e aggiunge i segnali P1/P2.
    pin: {eoa_migrato: delegato_atteso}."""
    res = analyze(request, store)
    auth = request.get("authorization") or {}
    try:
        autorita = _recover_authority(auth)
    except Exception:  # noqa: BLE001 - il nucleo ha gia' deciso BLOCK
        autorita = None
    if autorita is None:
        return res
    atteso = {_norm(k): _norm(v) for k, v in pin.items()}.get(_norm(autorita))
    if atteso is None:
        return res
    if _norm(str(auth.get("delegate", ""))) != atteso:
        res.add("P1", Verdict.BLOCK,
                f"Conto migrato {autorita}: la chiave legacy tenta di "
                f"cambiare o azzerare la delega (attesa {atteso}).")
    if auth.get("chain_id") == 0:
        res.add("P2", Verdict.BLOCK,
                f"Conto migrato {autorita}: autorizzazione con chain_id = 0 "
                "(valida su ogni rete EVM).")
    return res


def controlla_delega(codice_onchain: Optional[str], delegato_atteso: str) -> dict:
    """W1: confronta eth_getCode del conto migrato con la delega attesa."""
    c = (codice_onchain or "0x").lower()
    atteso = "0x" + PREFISSO_DELEGA + _norm(delegato_atteso)[2:]
    if c == atteso:
        return {"stato": "OK", "codice": c}
    if c in ("0x", ""):
        motivo = "delega azzerata"
    elif c.startswith("0x" + PREFISSO_DELEGA) and len(c) == 48:
        motivo = "ri-delegato a " + "0x" + c[8:]
    else:
        motivo = "codice inatteso"
    return {"stato": "ALERT", "motivo": motivo, "codice": c, "atteso": atteso}
