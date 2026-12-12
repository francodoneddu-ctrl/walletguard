"""
S1.1c - mutabilita' del puntatore di un delegato EIP-7702 (v1.6, F4).

Problema (FINDING.md): l'allowlist v1.4 lega il delegato al keccak256 del
suo bytecode runtime. Se il delegato e' un proxy (EIP-1967, beacon,
transparent, UUPS) quel bytecode e' uno "stub" che inoltra con DELEGATECALL
a un'implementazione letta da storage o da un beacon: lo stub non cambia
quando l'implementazione viene sostituita. Il codehash quindi non vincola
la logica eseguita, che puo' cambiare DOPO la firma.

S1.1c giudica la MUTABILITA' DEL PUNTATORE, non il comportamento
dell'implementazione (che resta compito della simulazione, fase 2).

Classificazione del bytecode del delegato (solo analisi statica):
  - "diretto"            nessun DELEGATECALL           -> nessun segnale
  - "minimal_proxy"      EIP-1167: implementazione scritta nel bytecode,
                         puntatore NON modificabile     -> l'implementazione
                         deve essere in allowlist, altrimenti BLOCK
  - "proxy_aggiornabile" costante di slot EIP-1967 (implementation o
                         beacon) oppure DELEGATECALL + selettore
                         implementation() (beacon OpenZeppelin v5)
  - "delegatecall"       DELEGATECALL presente senza schema riconosciuto

La ricerca di DELEGATECALL esclude la coda di metadati del compilatore solo
quando e' dimostrabilmente non eseguibile (vedi parte_eseguibile): i byte
dell'hash IPFS possono contenere 0xf4 per caso e producevano falsi WARN.

Regole (conservative: un puntatore modificabile non ottiene mai ALLOW):
  proxy_aggiornabile
    - metadati del proxy assenti o malformati          -> BLOCK
    - implementazione non in allowlist / codehash diverso
      / bytecode dell'implementazione assente          -> BLOCK
    - autorita' di upgrade non indicate o anche una sola
      diversa dall'indirizzo zero                      -> BLOCK
    - implementazione a sua volta aggiornabile (UUPS:
      contiene lo slot EIP-1967 o un beacon)           -> BLOCK
    - upgrade rinunciato E implementazione verificata  -> WARN (massimo)
  delegatecall (schema non riconosciuto)               -> WARN
      (l'immutabilita' del bersaglio non e' dimostrabile staticamente;
       possibile falso positivo per delegati che usano DELEGATECALL
       verso moduli scelti a ogni chiamata)

Metadati attesi nel contesto (forniti da chi costruisce la richiesta,
letti on-chain con eth_getStorageAt / eth_call; WalletGuard li verifica
solo per coerenza, non li legge dalla rete):

  "delegate_proxy": {
      "implementation": "0x..",           # indirizzo dell'implementazione
      "implementation_code": "0x..",      # bytecode runtime (eth_getCode)
      "upgrade_authorities": {             # chi puo' cambiare il puntatore
          "admin": "0x..",                 #   es. slot admin EIP-1967 o
          "beacon_owner": "0x.."           #   owner del ProxyAdmin/beacon
      }
  }

Limiti dichiarati:
  - l'analisi e' statica: un proxy con schema non standard che non usa
    DELEGATECALL non viene riconosciuto (non e' un proxy nel senso
    EIP-1967, ma potrebbe comunque avere logica mutabile via CALL);
  - le autorita' di upgrade sono fatti forniti dal chiamante: un
    chiamante che mente su "admin = 0" ottiene al massimo WARN, mai ALLOW.
    Attenzione: nel wallet un WARN puo' essere confermato dall'utente e
    l'invio procede; il casello RPC invece respinge ogni WARN;
  - il casello RPC (v1.5) non fornisce ancora "delegate_proxy": per
    i proxy riconosciuti il casello quindi respinge (fail-closed).
"""

from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple

from eth_utils import keccak

from ..verdict import Result, Verdict
from .eip7702_validazione import _RE_BYTECODE, errore_indirizzo

# Slot EIP-1967 (keccak256("eip1967.proxy.<nome>") - 1).
SLOT_IMPLEMENTATION = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
SLOT_BEACON = "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
SLOT_ADMIN = "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
# Selettore di implementation() (IBeacon / proxy legacy).
SEL_IMPLEMENTATION = "5c60da1b"
# EIP-1167: 363d3d373d3d3d363d73 <20 byte> 5af43d82803e903d91602b57fd5bf3
_RE_EIP1167 = re.compile(
    r"^363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$")

OP_DELEGATECALL = 0xF4
INDIRIZZO_ZERO = "0x" + "00" * 20
CODICE = "S1.1c"


def _opcode(code_hex: str) -> List[Tuple[int, Optional[str]]]:
    """Scorre il bytecode saltando i dati di PUSH1..PUSH32."""
    b = bytes.fromhex(code_hex)
    out: List[Tuple[int, Optional[str]]] = []
    i = 0
    while i < len(b):
        op = b[i]
        if 0x60 <= op <= 0x7F:
            n = op - 0x5F
            out.append((op, b[i + 1:i + 1 + n].hex()))
            i += 1 + n
        else:
            out.append((op, None))
            i += 1
    return out


def _contiene_costante(code_hex: str, costante: str) -> bool:
    """Costante a 32 byte allineata al byte (anche in aree dati: il
    compilatore puo' metterla dopo il codice e leggerla con CODECOPY)."""
    i = code_hex.find(costante)
    while i != -1:
        if i % 2 == 0:
            return True
        i = code_hex.find(costante, i + 1)
    return False


# Istruzioni dopo le quali l'esecuzione non prosegue al byte successivo.
_OP_TERMINALI = {0x00, 0x56, 0xF3, 0xFD, 0xFE, 0xFF}
OP_JUMPDEST = 0x5B


def parte_eseguibile(code_hex: str) -> str:
    """Toglie la coda di metadati CBOR che solc aggiunge al bytecode
    (lunghezza negli ultimi 2 byte), ma SOLO se e' dimostrabilmente non
    eseguibile:
      - la coda inizia all'inizio di un'istruzione (nessun PUSH la scavalca);
      - l'istruzione che la precede e' terminale (STOP, JUMP, RETURN,
        REVERT, INVALID, SELFDESTRUCT): l'esecuzione non vi entra di seguito;
      - nella coda non c'e' alcun JUMPDEST valido: nessun salto puo'
        raggiungerla.
    In tutti gli altri casi restituisce il bytecode intero (comportamento
    prudente). Serve a evitare falsi DELEGATECALL: i metadati contengono
    l'hash IPFS del sorgente, dove il byte 0xf4 puo' comparire per caso."""
    b = bytes.fromhex(code_hex)
    if len(b) < 4:
        return code_hex
    n = int.from_bytes(b[-2:], "big") + 2
    inizio = len(b) - n
    if n <= 2 or inizio <= 0 or b[inizio] not in (0xA1, 0xA2, 0xA3, 0xA4):
        return code_hex
    i, precedente = 0, None
    while i < inizio:
        precedente = b[i]
        i += 1 + (b[i] - 0x5F if 0x60 <= b[i] <= 0x7F else 0)
    if i != inizio or precedente not in _OP_TERMINALI:
        return code_hex
    while i < len(b):                      # JUMPDEST validi nella coda?
        if b[i] == OP_JUMPDEST:
            return code_hex
        i += 1 + (b[i] - 0x5F if 0x60 <= b[i] <= 0x7F else 0)
    return code_hex[:inizio * 2]


def classifica(code: str) -> Tuple[str, Optional[str]]:
    """Restituisce (classe, implementazione_incorporata_o_None)."""
    h = code[2:].lower() if code.startswith("0x") else code.lower()
    m = _RE_EIP1167.match(h)
    if m:
        return "minimal_proxy", "0x" + m.group(1)
    ops = _opcode(parte_eseguibile(h))
    delegatecall = any(op == OP_DELEGATECALL for op, _ in ops)
    if not delegatecall:
        return "diretto", None
    if _contiene_costante(h, SLOT_IMPLEMENTATION) or \
            _contiene_costante(h, SLOT_BEACON):
        return "proxy_aggiornabile", None
    if any(d is not None and d.endswith(SEL_IMPLEMENTATION) for _, d in ops):
        return "proxy_aggiornabile", None
    return "delegatecall", None


def _aggiornabile_di_per_se(code: str) -> bool:
    """Implementazione che contiene essa stessa un meccanismo di upgrade
    (UUPS: scrive lo slot EIP-1967) o un riferimento a un beacon."""
    h = code[2:].lower()
    return (_contiene_costante(h, SLOT_IMPLEMENTATION)
            or _contiene_costante(h, SLOT_BEACON))


def metadati_puliti(meta: Any) -> Tuple[Optional[dict], Optional[str]]:
    """Valida context.delegate_proxy. Restituisce (metadati, errore)."""
    if not isinstance(meta, dict):
        return None, "delegate_proxy non e' un oggetto"
    impl = meta.get("implementation")
    if errore_indirizzo(impl, "implementation"):
        return None, "delegate_proxy.implementation malformato"
    ic = meta.get("implementation_code")
    if ic is not None and not (isinstance(ic, str) and _RE_BYTECODE.match(ic)):
        return None, "delegate_proxy.implementation_code malformato"
    aut = meta.get("upgrade_authorities")
    if aut is not None:
        if not isinstance(aut, dict) or any(
                errore_indirizzo(v, str(k)) for k, v in aut.items()):
            return None, "delegate_proxy.upgrade_authorities malformato"
    return {"implementation": impl.lower(),
            "implementation_code": ic.lower() if ic else None,
            "upgrade_authorities": dict(aut or {})}, None


def _implementazione_verificata(res: Result, store, impl: str,
                                codice: Optional[str],
                                chain_id: int) -> bool:
    atteso = store.expected_codehash(impl, chain_id)
    if atteso is None:
        res.add(CODICE, Verdict.BLOCK,
                f"Implementazione {impl} non in allowlist per la chain "
                f"{chain_id}: logica eseguita non verificata.")
        return False
    if not codice or codice == "0x":
        res.add(CODICE, Verdict.BLOCK,
                f"Bytecode dell'implementazione {impl} assente: impossibile "
                "verificarne il codehash.")
        return False
    effettivo = "0x" + keccak(bytes.fromhex(codice[2:])).hex()
    if effettivo.lower() != atteso.lower():
        res.add(CODICE, Verdict.BLOCK,
                f"Implementazione {impl}: codehash {effettivo} diverso da "
                f"quello verificato {atteso}.")
        return False
    return True


def valuta(res: Result, store, delegate: str, chain_id: int,
           delegate_code: str, meta_grezzi: Any) -> None:
    """Aggiunge i segnali S1.1c. Chiamata solo dopo che il codehash del
    delegato ha superato il controllo dell'allowlist (v1.4)."""
    classe, incorporata = classifica(delegate_code)
    if classe == "diretto":
        return

    if classe == "delegatecall":
        # v1.7: se ogni DELEGATECALL ha un bersaglio costante nel bytecode,
        # il giudizio passa a S1.2 (allowlist + codehash + ricorsione sul
        # bersaglio). Resta WARN qui solo il bersaglio non dimostrabile.
        from . import evm_static  # import locale: evm_static importa questo modulo
        siti = [x for x in evm_static.analizza(delegate_code).siti
                if x.op == OP_DELEGATECALL]
        if siti and all(x.bersaglio is not None for x in siti):
            return
        res.add(CODICE, Verdict.WARN,
                f"Delegato {delegate}: contiene DELEGATECALL con schema non "
                "riconosciuto; l'immutabilita' del bersaglio non e' "
                "dimostrabile staticamente.")
        return

    meta, errore = (None, "metadati del proxy assenti") if meta_grezzi is None \
        else metadati_puliti(meta_grezzi)

    if classe == "minimal_proxy":
        # Puntatore scritto nel bytecode (gia' vincolato dal codehash):
        # resta da verificare la logica a cui punta.
        if meta is None:
            res.add(CODICE, Verdict.BLOCK,
                    f"Delegato EIP-1167 verso {incorporata}: {errore}; "
                    "implementazione non verificabile.")
            return
        if meta["implementation"] != incorporata:
            res.add(CODICE, Verdict.BLOCK,
                    f"Delegato EIP-1167: implementazione dichiarata "
                    f"{meta['implementation']} diversa da quella nel "
                    f"bytecode ({incorporata}).")
            return
        if _implementazione_verificata(res, store, incorporata,
                                       meta["implementation_code"], chain_id) \
                and _aggiornabile_di_per_se(meta["implementation_code"]):
            res.add(CODICE, Verdict.BLOCK,
                    f"Implementazione {incorporata} a sua volta aggiornabile "
                    "(slot EIP-1967 o beacon).")
        return

    # classe == "proxy_aggiornabile"
    if meta is None:
        res.add(CODICE, Verdict.BLOCK,
                f"Delegato {delegate} e' un proxy aggiornabile: {errore}. "
                "Il codehash dello stub non vincola la logica eseguita, che "
                "puo' cambiare dopo la firma.")
        return
    impl_ok = _implementazione_verificata(
        res, store, meta["implementation"], meta["implementation_code"],
        chain_id)
    autorita = meta["upgrade_authorities"]
    attive = {k: v for k, v in autorita.items() if v.lower() != INDIRIZZO_ZERO}
    if not autorita:
        res.add(CODICE, Verdict.BLOCK,
                f"Proxy {delegate}: autorita' di upgrade non indicate; "
                "puntatore da considerare modificabile.")
    elif attive:
        elenco = ", ".join(f"{k}={v}" for k, v in attive.items())
        res.add(CODICE, Verdict.BLOCK,
                f"Proxy {delegate}: puntatore modificabile ({elenco}). "
                "L'implementazione puo' essere sostituita dopo la firma.")
    elif impl_ok and _aggiornabile_di_per_se(meta["implementation_code"]):
        res.add(CODICE, Verdict.BLOCK,
                f"Proxy {delegate}: l'implementazione contiene essa stessa un "
                "meccanismo di upgrade (UUPS/beacon); admin a zero non basta.")
    elif impl_ok:
        res.add(CODICE, Verdict.WARN,
                f"Proxy {delegate}: upgrade rinunciato (autorita' a zero) e "
                "implementazione verificata. Ammesso al massimo con WARN: i "
                "fatti sul proxy sono forniti dal chiamante.")
