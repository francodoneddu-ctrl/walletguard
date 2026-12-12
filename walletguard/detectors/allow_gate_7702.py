"""
S1.2 - gate statico dell'ALLOW per i delegati EIP-7702 (v1.7).

Origine: osservazione pubblica di Carlos (Zealynx) sul filo Ethereum
Magicians t/30651 (11 dic 2026). Sotto EIP-7702 il codice del delegato gira
nel contesto dell'account: un proxy che legge l'implementazione da uno slot
EIP-1967 legge lo storage dell'ACCOUNT, un beacon sposta l'autorita' di
upgrade su un altro contratto, e un DELEGATECALL puo' prendere il bersaglio
dalla calldata o da un registry. Nessun controllo sugli slot vede
quest'ultimo caso.

Regola (solo bytecode, nessun metadato auto-dichiarato):
  ALLOW e' possibile solo se il runtime del delegato
    - non contiene DELEGATECALL ne' CALLCODE, oppure
    - ogni DELEGATECALL / CALLCODE ha come bersaglio una COSTANTE scritta
      nel bytecode, e quel bersaglio supera lo stesso controllo
      (allowlist + codehash + S1.2 ricorsivo, profondita' massima 3).
  Qualunque altro caso resta sotto ALLOW anche se il bersaglio di oggi e'
  innocuo:
    - bersaglio non costante (storage, calldata, registry)   -> WARN
    - bersaglio costante senza bytecode nel contesto         -> WARN
    - catena di bersagli oltre la profondita' massima        -> WARN
    - bersaglio costante non in allowlist per la chain       -> BLOCK
    - bersaglio costante con codehash diverso                -> BLOCK
  I precompilati (0x01..0x11, 0x100) sono ammessi: non hanno storage ne'
  codice modificabile.

Novita' rispetto a S1.1c: copre anche CALLCODE (S1.1c guarda solo
DELEGATECALL) e generalizza il caso EIP-1167 a qualunque bersaglio
costante, non solo allo schema esatto del minimal proxy.

Contesto letto (fornito da chi costruisce la richiesta con eth_getCode):
  "delegate_targets": {"0x<indirizzo>": "0x<bytecode runtime>", ...}
  In mancanza, per un minimal proxy vale anche
  context.delegate_proxy.implementation / implementation_code.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from eth_utils import keccak

from ..verdict import Result, Verdict
from . import evm_static
from .eip7702_validazione import _RE_BYTECODE, errore_indirizzo

CODICE = "S1.2"
PROFONDITA_MASSIMA = 3
PRECOMPILATI = set(range(0x01, 0x12)) | {0x100}


def mappa_bersagli(ctx_grezzo: Any) -> Tuple[Dict[str, str], List[str]]:
    """Bytecode dei bersagli costanti forniti nel contesto.
    Restituisce ({indirizzo_minuscolo: bytecode_minuscolo}, note)."""
    out: Dict[str, str] = {}
    note: List[str] = []
    if not isinstance(ctx_grezzo, dict):
        return out, note
    grezzi = ctx_grezzo.get("delegate_targets")
    if grezzi is not None:
        if not isinstance(grezzi, dict):
            note.append("context.delegate_targets non e' un oggetto, ignorato")
        else:
            for a, c in grezzi.items():
                if errore_indirizzo(a, "delegate_targets") or not (
                        isinstance(c, str) and _RE_BYTECODE.match(c)):
                    note.append(f"context.delegate_targets[{a!r}] malformato, "
                                "ignorato")
                    continue
                out[a.lower()] = c.lower()
    meta = ctx_grezzo.get("delegate_proxy")
    if isinstance(meta, dict):
        a, c = meta.get("implementation"), meta.get("implementation_code")
        if isinstance(a, str) and errore_indirizzo(a, "x") is None and \
                isinstance(c, str) and _RE_BYTECODE.match(c):
            out.setdefault(a.lower(), c.lower())
    return out, note


def valuta(res: Result, store, delegate: str, chain_id: int,
           delegate_code: str, ctx_grezzo: Any) -> None:
    """Chiamata solo dopo che il codehash del delegato ha superato
    l'allowlist (v1.4)."""
    bersagli, note = mappa_bersagli(ctx_grezzo)
    for n in note:
        res.add(CODICE, Verdict.WARN, f"Contesto malformato: {n}.")
    _verifica(res, store, delegate.lower(), delegate_code, chain_id,
              bersagli, 0, {delegate.lower()})


def _verifica(res: Result, store, chi: str, codice: str, chain_id: int,
              bersagli: Dict[str, str], profondita: int,
              visti: Set[str]) -> None:
    analisi = evm_static.analizza(codice)
    dinamici = [s for s in analisi.siti if s.bersaglio is None]
    if dinamici:
        elenco = ", ".join(f"{s.nome}@pc{s.pc}" for s in dinamici[:6])
        altro = f" e altri {len(dinamici) - 6}" if len(dinamici) > 6 else ""
        res.add(CODICE, Verdict.WARN,
                f"{chi}: {elenco}{altro} verso un bersaglio NON costante "
                "(letto da storage dell'account, calldata o registry). Il "
                "codice eseguito nel contesto dell'account non e' vincolato "
                "dal bytecode: ALLOW escluso anche se il bersaglio di oggi "
                "e' innocuo.")
    for sito in analisi.siti:
        t = sito.bersaglio
        if t is None or t in PRECOMPILATI:
            continue
        indirizzo = "0x%040x" % t
        if indirizzo in visti:
            continue
        visti.add(indirizzo)
        if profondita + 1 > PROFONDITA_MASSIMA:
            res.add(CODICE, Verdict.WARN,
                    f"{chi}: catena di {sito.nome} oltre la profondita' "
                    f"massima ({PROFONDITA_MASSIMA}) verso {indirizzo}.")
            continue
        atteso = store.expected_codehash(indirizzo, chain_id)
        if atteso is None:
            res.add(CODICE, Verdict.BLOCK,
                    f"{chi}: {sito.nome} verso {indirizzo} (costante nel "
                    f"bytecode) non in allowlist per la chain {chain_id}: "
                    "logica eseguita nel contesto dell'account non verificata.")
            continue
        codice_t = bersagli.get(indirizzo)
        if not codice_t or codice_t == "0x":
            res.add(CODICE, Verdict.WARN,
                    f"{chi}: bytecode del bersaglio {indirizzo} non fornito "
                    "(context.delegate_targets): impossibile verificarlo.")
            continue
        effettivo = "0x" + keccak(bytes.fromhex(codice_t[2:])).hex()
        if effettivo.lower() != atteso.lower():
            res.add(CODICE, Verdict.BLOCK,
                    f"{chi}: bersaglio {indirizzo} con codehash {effettivo} "
                    f"diverso da quello verificato {atteso}.")
            continue
        _verifica(res, store, indirizzo, codice_t, chain_id, bersagli,
                  profondita + 1, visti)
