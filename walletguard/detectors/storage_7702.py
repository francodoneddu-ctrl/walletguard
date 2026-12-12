"""
S1.3 - storage residuo dell'account e inizializzazione non atomica (v1.7).

Domanda a cui risponde: "dopo questa firma, chi oltre al proprietario puo'
controllare il wallet?". Un delegato immutabile e pulito non basta, per due
motivi propri della EIP-7702:

  1. STORAGE RESIDUO. Cambiare delegato NON cancella lo storage
     dell'account. Il nuovo codice legge quello che hanno scritto i
     delegati precedenti: un owner, un modulo, uno slot EIP-1967. Un
     delegato oggi sicuro, montato su uno storage "sporco", puo' dare il
     controllo a terzi.
  2. INIZIALIZZAZIONE NON ATOMICA. Molti delegati fissano il proprietario
     con initialize(). Se l'account e' vergine e initialize non viaggia
     nella stessa transazione dell'autorizzazione, chiunque puo' chiamarla
     per primo e diventare owner. Anche nella stessa transazione resta un
     rischio: l'autorizzazione firmata e' "al portatore", chi la vede puo'
     includerla in una propria transazione con il proprio initialize.

Regole (si applicano solo se il codice che girera' nell'account - delegato
e bersagli costanti di S1.2 - legge lo storage o ha un inizializzatore):
  - rinnovo della stessa delega gia' attiva            -> nessun segnale
    (stesso codice sullo stesso storage: la firma non cambia l'esposizione)
  - storage root dell'account non fornito              -> WARN
  - storage root = trie vuoto                          -> nessun residuo
  - storage non vuoto, delega diversa:
      slot EIP-1967 letto e non nullo                  -> BLOCK
      slot letto con valore "a forma di indirizzo"
        diverso dall'account stesso                    -> BLOCK
      altri slot letti non nulli                       -> WARN
      valori degli slot letti non forniti              -> WARN
      in ogni caso (slot calcolati non esclusi)        -> WARN
  - delegato con inizializzatore e account vergine (o storage ignoto):
      init_call assente o non nella stessa transazione -> BLOCK
      init_call che non chiama un inizializzatore      -> BLOCK
      init_call nella stessa transazione               -> WARN
        (autorizzazione al portatore: verificare che initialize richieda
         msg.sender == address(this) o una firma dell'account)

Contesto letto (fornito da chi costruisce la richiesta):
  "account_storage_root": "0x.."   storageHash dell'AUTORITA' (eth_getProof)
  "account_storage": {"0x<slot>": "0x<valore>"}  valori nell'AUTORITA'
                                   degli slot costanti letti (eth_getProof)
  "init_call": {"data": "0x..", "same_tx": true}

Limiti dichiarati: gli slot calcolati (mapping, namespace ERC-7201 con
offset, slot passati a funzioni interne) non vengono letti uno per uno; se
lo storage non e' vuoto restano coperti solo dal WARN generale. La lista
degli inizializzatori e' un elenco di firme note, non un'analisi della
logica: un initialize protetto da msg.sender == address(this) produce
comunque BLOCK se non e' atomico (falso positivo prudente).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from eth_utils import keccak

from ..verdict import Result, Verdict
from . import evm_static
from .allow_gate_7702 import mappa_bersagli
from .eip7702_validazione import _RE_BYTECODE

CODICE = "S1.3"

# keccak256 dell'RLP vuoto: storage root di un account senza storage.
STORAGE_ROOT_VUOTO = int(
    "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421", 16)

SLOT_1967 = {
    int("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc", 16):
        "EIP-1967 implementation",
    int("a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50", 16):
        "EIP-1967 beacon",
    int("b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103", 16):
        "EIP-1967 admin",
}

FIRME_INIZIALIZZATORI = (
    "initialize()", "initialize(address)", "initialize(address,address)",
    "initialize(address,bytes)", "initialize(bytes)", "initialize(bytes32,bytes32)",
    "initialize(address[],uint256)", "initialize(address,address[])",
    "initialize(address,uint256)", "init(address)", "init(bytes)",
    "initializeAccount(bytes)", "initializeAccount(address[],uint256)",
    "setup(address[],uint256,address,bytes,address,address,uint256,address)",
)
INIZIALIZZATORI = {int.from_bytes(keccak(text=f)[:4], "big"): f
                   for f in FIRME_INIZIALIZZATORI}

_RE_HEX32 = re.compile(r"^0x[0-9a-fA-F]{1,64}$")
# Un valore e' "a forma di indirizzo" se sta in 160 bit ma non e' un
# piccolo numero (contatori, flag, versioni di initializer).
SOGLIA_INDIRIZZO = 1 << 128


def _hex(v: Any) -> Optional[int]:
    if isinstance(v, str) and _RE_HEX32.match(v):
        return int(v, 16)
    return None


def requisiti(delegate_code: str,
              codici_bersagli: List[str] = ()) -> Tuple[bool, Set[int], Set[int]]:
    """Per chi costruisce il contesto (wallet, casello, demo).
    Restituisce (legge_storage, slot_da_leggere, selettori_inizializzatori)."""
    legge, slot, init = False, set(), set()
    for c in [delegate_code, *codici_bersagli]:
        if not c or c == "0x":
            continue
        a = evm_static.analizza(c)
        legge = legge or a.legge_storage
        slot |= a.slot_costanti
        slot |= {s for s in SLOT_1967 if s in a.costanti32}
        init |= a.selettori & set(INIZIALIZZATORI)
    return legge, slot, init


def _contesto(ctx: Any) -> Tuple[Optional[int], Optional[Dict[int, int]],
                                   Optional[dict], List[str]]:
    note: List[str] = []
    if not isinstance(ctx, dict):
        return None, None, None, note
    root = None
    if ctx.get("account_storage_root") is not None:
        root = _hex(ctx["account_storage_root"])
        if root is None:
            note.append("context.account_storage_root malformato, ignorato")
    storage = None
    grezzo = ctx.get("account_storage")
    if grezzo is not None:
        if not isinstance(grezzo, dict):
            note.append("context.account_storage non e' un oggetto, ignorato")
        else:
            storage = {}
            for k, v in grezzo.items():
                ki, vi = _hex(k), _hex(v)
                if ki is None or vi is None:
                    note.append(f"context.account_storage[{k!r}] malformato, "
                                "ignorato")
                    continue
                storage[ki] = vi
    init = None
    gi = ctx.get("init_call")
    if gi is not None:
        if isinstance(gi, dict) and isinstance(gi.get("data"), str) and \
                _RE_BYTECODE.match(gi["data"]) and \
                isinstance(gi.get("same_tx"), bool):
            init = {"data": gi["data"].lower(), "same_tx": gi["same_tx"]}
        else:
            note.append("context.init_call malformato, ignorato")
    return root, storage, init, note


def valuta(res: Result, ctx_grezzo: Any, ctx: dict, delegate: str,
           autorita: Optional[str]) -> None:
    codice = ctx.get("delegate_code")
    if not codice or codice == "0x":
        return                      # S1.1 ha gia' segnalato il contesto
    corrente = ctx.get("authority_current_code")
    if isinstance(corrente, dict) and \
            corrente["delegation"].lower() == delegate.lower():
        return                      # rinnovo della stessa delega
    bersagli, _ = mappa_bersagli(ctx_grezzo)   # note gia' emesse da S1.2
    legge, slot, init_sel = requisiti(codice, list(bersagli.values()))
    if not legge and not init_sel:
        return

    root, storage, init, note = _contesto(ctx_grezzo)
    for n in note:
        res.add(CODICE, Verdict.WARN, f"Contesto malformato: {n}.")

    vergine: Optional[bool] = None
    if root is None:
        res.add(CODICE, Verdict.WARN,
                "Storage root dell'account non fornito (eth_getProof): "
                "impossibile escludere residui lasciati da deleghe "
                "precedenti, che il nuovo codice leggerebbe.")
    elif root == STORAGE_ROOT_VUOTO:
        vergine = True
    else:
        vergine = False
        _residui(res, slot, storage, autorita)

    if init_sel and vergine is not False:
        _inizializzazione(res, init_sel, init)


def _residui(res: Result, slot: Set[int], storage: Optional[Dict[int, int]],
             autorita: Optional[str]) -> None:
    aut = int(autorita, 16) if autorita else None
    if slot:
        if storage is None:
            res.add(CODICE, Verdict.WARN,
                    "Storage dell'account non vuoto e valori degli slot letti "
                    "dal nuovo codice non forniti (context.account_storage).")
        else:
            mancanti, sporchi = [], []
            for s in sorted(slot):
                v = storage.get(s)
                if v is None:
                    mancanti.append(s)
                elif v == 0:
                    continue
                elif s in SLOT_1967:
                    res.add(CODICE, Verdict.BLOCK,
                            f"Slot {SLOT_1967[s]} gia' scritto nell'account "
                            f"(0x{v:x}): il nuovo delegato eseguirebbe o "
                            "obbedirebbe a un puntatore lasciato da una delega "
                            "precedente.")
                elif SOGLIA_INDIRIZZO <= v <= evm_static.MASK160 and v != aut:
                    res.add(CODICE, Verdict.BLOCK,
                            f"Slot 0x{s:x} dell'account contiene l'indirizzo "
                            f"0x{v:040x}, diverso dall'account stesso: "
                            "possibile owner/modulo residuo di una delega "
                            "precedente, che il nuovo codice leggerebbe.")
                else:
                    sporchi.append(s)
            if sporchi:
                res.add(CODICE, Verdict.WARN,
                        "Slot letti dal nuovo codice gia' non nulli: "
                        + ", ".join(f"0x{s:x}" for s in sporchi[:6]) + ".")
            if mancanti:
                res.add(CODICE, Verdict.WARN,
                        "Valori mancanti per slot letti dal nuovo codice: "
                        + ", ".join(f"0x{s:x}" for s in mancanti[:6]) + ".")
    res.add(CODICE, Verdict.WARN,
            "Storage dell'account non vuoto e delega diversa da quella "
            "attiva: il nuovo codice eredita lo stato dei delegati "
            "precedenti; residui in slot calcolati (mapping, namespace) non "
            "sono esclusi dall'analisi statica.")


def _inizializzazione(res: Result, init_sel: Set[int],
                      init: Optional[dict]) -> None:
    firme = ", ".join(INIZIALIZZATORI[s] for s in sorted(init_sel))
    if init is None or not init["same_tx"]:
        res.add(CODICE, Verdict.BLOCK,
                f"Delegato con inizializzatore ({firme}) su account non "
                "inizializzato, senza initialize nella stessa transazione "
                "dell'autorizzazione: chiunque puo' chiamarlo per primo e "
                "diventare owner del wallet.")
        return
    dati = init["data"]
    sel = int(dati[2:10], 16) if len(dati) >= 10 else None
    if sel not in init_sel:
        res.add(CODICE, Verdict.BLOCK,
                f"init_call non chiama un inizializzatore del delegato "
                f"({firme}): l'account resterebbe inizializzabile da terzi.")
        return
    res.add(CODICE, Verdict.WARN,
            f"Inizializzazione ({INIZIALIZZATORI[sel]}) nella stessa "
            "transazione, ma l'autorizzazione firmata e' al portatore: chi la "
            "intercetta puo' includerla in una propria transazione con il "
            "proprio initialize. Verificare che initialize richieda "
            "msg.sender == address(this) o una firma dell'account.")
