"""
Detector EIP-7702 - S1.1 e S1.1b del catalogo.

Analizza una richiesta di autorizzazione "set code" (EIP-7702) PRIMA
della firma/applicazione, distinguendo:

  - l'APPLICAZIONE dell'autorizzazione: chi e' l'autorita', qual e'
    lo stato corrente dell'autorita', e chi e' il delegato richiesto;
  - (fuori v1) l'ESECUZIONE del codice delegato: NON giudicata qui,
    richiede simulazione (fase 2). Un delegato in allowlist e' "noto",
    non "sicuro".

Digest firmato (EIP-7702):
    digest    = keccak256( 0x05 || rlp([chain_id, delegate, nonce]) )
    authority = ecrecover(digest, y_parity, r, s)

L'autorita' recuperata DEVE coincidere con l'EOA che l'utente intende
aggiornare. Il protocollo richiede inoltre che il codice dell'autorita'
sia vuoto o gia' una delega valida, e che il nonce dell'autorita'
coincida con il nonce firmato; chain_id deve essere 0 o la chain attiva.

Ordine dei controlli (v1.2):
  0. Validazione dell'input (eip7702_validazione.py): un'autorizzazione
     malformata o non valida per lo standard -> BLOCK, analisi ferma.
  1. Firma: assente -> WARN (richiesta non ancora firmata, autorita' non
     verificabile); presente ma non recuperabile -> BLOCK.
  2. S1.1 autorita' = EOA atteso, S1.1b chain_id, nonce, codice corrente
     e delegato richiesto, come in v1.
  Qualsiasi eccezione imprevista -> BLOCK (fail-closed).

Dati della richiesta (sintetica, gia' decodificata):

  {
    "type": "eip7702_authorization",
    "intended_eoa": "0x..",
    "authorization": {
        "chain_id": 1,
        "delegate": "0x..",
        "nonce": 7,
        "y_parity": 0, "r": "0x..", "s": "0x.."
    },
    "context": {
        "active_chain_id": 1,
        "authority_current_nonce": 7,
        "authority_current_code": "empty"
                 | {"delegation": "0x.."}
                 | "other",
        "delegate_code": "0x.."      (v1.4: bytecode runtime del delegato,
                                      come restituito da eth_getCode)
    }
  }

v1.6 (S1.1c, F4) - se il codehash coincide, il bytecode del delegato viene
classificato (proxy_7702.py): un proxy con puntatore modificabile non
ottiene mai ALLOW (BLOCK); upgrade rinunciato + implementazione verificata
-> al massimo WARN; DELEGATECALL con schema non riconosciuto -> WARN.

v1.7 (S1.2, S1.3) - due controlli in piu':
  - S1.2 (allow_gate_7702.py): ALLOW solo se il runtime non ha DELEGATECALL
    ne' CALLCODE, o se ogni bersaglio e' una costante nel bytecode che supera
    lo stesso controllo; altrimenti al massimo WARN (o BLOCK se il bersaglio
    costante non e' verificato);
  - S1.3 (storage_7702.py): storage residuo dell'account lasciato da deleghe
    precedenti e inizializzazione non atomica (initialize rubabile).

v1.4 (P0-3) - il delegato richiesto e' accettato solo se chain, indirizzo
e codehash coincidono con una voce dell'allowlist:
  - indirizzo non in allowlist                      -> BLOCK (come v1.3)
  - indirizzo in allowlist ma non per questa chain  -> BLOCK
  - chain di applicazione non determinabile         -> WARN
  - bytecode del delegato mancante o malformato     -> WARN (contesto
                                                       insufficiente)
  - keccak256(bytecode) diverso dal codehash atteso -> BLOCK
L'hash viene calcolato qui dal bytecode ricevuto nel contesto: WalletGuard
non si fida di un codehash dichiarato dal chiamante. Resta offline: chi
compila la richiesta (wallet, demo) e' responsabile di leggere il bytecode
dalla rete (eth_getCode).

Ogni campo di context puo' mancare (o essere malformato): in tal caso il
verdetto del controllo relativo scende a WARN (contesto insufficiente),
mai ALLOW.
"""

from __future__ import annotations

from typing import Optional

import rlp
from eth_keys import keys
from eth_utils import keccak, to_canonical_address

from ..verdict import Result, Verdict
from . import allow_gate_7702, proxy_7702, storage_7702
from .eip7702_validazione import (
    SECP256K1_HALF_N,
    contesto_pulito,
    firma_presente,
    valida_richiesta,
)

MAGIC = b"\x05"


def _auth_digest(chain_id: int, delegate: str, nonce: int) -> bytes:
    payload = rlp.encode(
        [chain_id, to_canonical_address(delegate), nonce]
    )
    return keccak(MAGIC + payload)


def _recover_authority(auth: dict) -> Optional[str]:
    """Recupera l'autorita' dal digest EIP-7702. None se i dati di firma
    mancano o la firma non e' valida."""
    for fld in ("chain_id", "delegate", "nonce", "y_parity", "r", "s"):
        if auth.get(fld) is None:
            return None
    try:
        digest = _auth_digest(auth["chain_id"], auth["delegate"], auth["nonce"])
        r = int(auth["r"], 16) if isinstance(auth["r"], str) else int(auth["r"])
        s = int(auth["s"], 16) if isinstance(auth["s"], str) else int(auth["s"])
        # v1.4: low-s esplicito anche qui (difesa in profondita'). La
        # validazione lo impone gia' dalla v1.2 (EIP-2, richiamato dalla
        # 7702): una firma con s alto non e' mai considerata valida, anche se
        # ecrecover restituirebbe la stessa autorita' della firma low-s.
        if not 1 <= s <= SECP256K1_HALF_N:
            return None
        vrs = (int(auth["y_parity"]), r, s)
        sig = keys.Signature(vrs=vrs)
        pub = sig.recover_public_key_from_msg_hash(digest)
        return pub.to_checksum_address()
    except Exception:  # noqa: BLE001 - qualsiasi errore = firma non recuperabile
        return None


def analyze(request: dict, store) -> Result:
    """Punto d'ingresso. Fail-closed: un errore imprevisto produce BLOCK."""
    try:
        return _analyze(request, store)
    except Exception as exc:  # noqa: BLE001
        res = Result()
        res.add("S1.1", Verdict.BLOCK,
                "Errore interno durante l'analisi "
                f"({type(exc).__name__}): richiesta respinta per prudenza.")
        return res


def _analyze(request: dict, store) -> Result:
    res = Result()

    # --- 0. Validazione dell'input: malformato -> BLOCK, analisi ferma ----
    errori = valida_richiesta(request)
    if errori:
        for e in errori:
            res.add("S1.1", Verdict.BLOCK, f"Autorizzazione non valida: {e}")
        return res

    auth = request["authorization"]
    ctx, note_ctx = contesto_pulito(request.get("context"))
    for nota in note_ctx:
        res.add("S1.1", Verdict.WARN,
                f"Contesto malformato: {nota} (contesto insufficiente).")
    intended = request.get("intended_eoa")
    delegate = auth["delegate"]

    # --- v1.3 (P0-1): delegato richiesto vs allowlist, SEMPRE ------------
    # Controllo indipendente dal codice corrente dell'autorita': un delegato
    # non in allowlist da' BLOCK anche se il codice corrente manca, e' in
    # formato non riconosciuto o e' una delega diversa (prima: solo WARN).
    chain_applicazione = auth["chain_id"] or ctx.get("active_chain_id")
    ctx_grezzo = request.get("context")
    meta_proxy = (ctx_grezzo.get("delegate_proxy")
                  if isinstance(ctx_grezzo, dict) else None)
    _check_requested_delegate(res, store, delegate, chain_applicazione,
                              ctx.get("delegate_code"), meta_proxy,
                              ctx_grezzo)

    # --- 1 / S1.1: recupero crittografico dell'autorita' -----------------
    if not firma_presente(auth):
        res.add("S1.1", Verdict.WARN,
                "Autorita' non ricostruibile dalla firma: contesto insufficiente.")
    else:
        authority = _recover_authority(auth)
        if authority is None:
            res.add("S1.1", Verdict.BLOCK,
                    "Firma presente ma non valida: l'autorita' non e' "
                    "recuperabile dal digest EIP-7702.")
        elif intended is None:
            res.add("S1.1", Verdict.WARN,
                    "EOA atteso non specificato: impossibile confrontare l'autorita'.")
        elif authority.lower() != intended.lower():
            res.add("S1.1", Verdict.BLOCK,
                    f"L'autorita' firmataria ({authority}) e' diversa dall'EOA "
                    f"atteso ({intended}).")

    # --- S1.1b: chain_id dell'autorizzazione ----------------------------
    chain_id = auth["chain_id"]
    active = ctx.get("active_chain_id")
    if chain_id == 0:
        if store.delegate_approved(delegate):
            res.add("S1.1b", Verdict.WARN,
                    "chain_id = 0: autorizzazione valida su tutte le reti "
                    "(replay cross-chain), pur con delegato approvato.")
        else:
            res.add("S1.1b", Verdict.BLOCK,
                    "chain_id = 0 con delegato non approvato: replay "
                    "cross-chain verso delegato sconosciuto.")
    elif active is None:
        res.add("S1.1b", Verdict.WARN,
                "chain attiva non nota: impossibile verificare che "
                "l'autorizzazione valga su questa rete.")
    elif chain_id != active:
        res.add("S1.1b", Verdict.BLOCK,
                f"chain_id ({chain_id}) diverso dalla chain attiva "
                f"({active}): autorizzazione non applicabile qui.")

    # --- S1.1: nonce corrente dell'autorita' ----------------------------
    cur_nonce = ctx.get("authority_current_nonce")
    auth_nonce = auth["nonce"]
    if cur_nonce is None:
        res.add("S1.1", Verdict.WARN,
                "Nonce corrente dell'autorita' non noto: impossibile "
                "verificare la validita'/replay.")
    elif cur_nonce != auth_nonce:
        res.add("S1.1", Verdict.BLOCK,
                f"Nonce firmato ({auth_nonce}) diverso dal nonce corrente "
                f"dell'autorita' ({cur_nonce}): autorizzazione stantia o replay.")

    # --- S1.1: codice corrente dell'autorita' + delegato richiesto ------
    code = ctx.get("authority_current_code")
    if code is None:
        res.add("S1.1", Verdict.WARN,
                "Codice corrente dell'autorita' non noto: contesto insufficiente.")
    elif code == "other":
        res.add("S1.1", Verdict.BLOCK,
                "L'autorita' ha gia' codice non-delega: autorizzazione non "
                "applicabile dal protocollo.")
    elif code == "empty":
        pass  # delegato richiesto gia' valutato sopra
    else:  # {"delegation": "0x.."}, gia' validato da contesto_pulito
        current = code["delegation"]
        if current.lower() == delegate.lower():
            # Stessa delega gia' attiva: nessun segnale su questo asse
            # (il delegato richiesto e' gia' stato valutato sopra).
            pass
        elif store.delegate_approved(current):
            res.add("S1.1", Verdict.WARN,
                    f"Delega corrente ({current}) diversa da quella richiesta "
                    f"ma approvata: cambio di delegato.")
        else:
            res.add("S1.1", Verdict.BLOCK,
                    f"Delega corrente ({current}) sconosciuta o non approvata.")

    # --- v1.7 S1.3: storage residuo e inizializzazione non atomica ------
    storage_7702.valuta(res, ctx_grezzo, ctx, delegate, intended)

    return res


def _check_requested_delegate(res: Result, store, delegate: str,
                              chain_id: Optional[int],
                              code: Optional[str],
                              meta_proxy=None, ctx_grezzo=None) -> None:
    """Valuta il delegato RICHIESTO contro l'allowlist: chain, indirizzo e
    codehash del bytecode runtime (v1.4). Identita' del codice, non
    giudizio sul suo comportamento (che richiede simulazione)."""
    if not store.delegate_listed(delegate):
        # Blocco predefinito verso delegati non verificati (invariato da v1.3).
        res.add("S1.1", Verdict.BLOCK,
                f"Delegato richiesto ({delegate}) non in allowlist: "
                "blocco predefinito verso delegati non verificati.")
        return
    if chain_id is None:
        res.add("S1.1", Verdict.WARN,
                "Chain di applicazione non determinabile: impossibile "
                "verificare la voce dell'allowlist del delegato.")
        return
    atteso = store.expected_codehash(delegate, chain_id)
    if atteso is None:
        res.add("S1.1", Verdict.BLOCK,
                f"Delegato richiesto ({delegate}) in allowlist ma non per la "
                f"chain {chain_id}: voce non applicabile su questa rete.")
        return
    if code is None:
        res.add("S1.1", Verdict.WARN,
                "Bytecode runtime del delegato non disponibile: impossibile "
                "verificarne il codehash (contesto insufficiente).")
        return
    effettivo = "0x" + keccak(bytes.fromhex(code[2:])).hex()
    if effettivo.lower() != atteso.lower():
        res.add("S1.1", Verdict.BLOCK,
                f"Bytecode del delegato ({delegate}) diverso da quello "
                f"verificato: codehash {effettivo} invece di {atteso}.")
        return
    # v1.6 (S1.1c, F4): il codehash vincola lo stub, non la logica eseguita
    # se il delegato e' un proxy. Giudica la mutabilita' del puntatore.
    proxy_7702.valuta(res, store, delegate, chain_id, code, meta_proxy)
    # v1.7 (S1.2): ALLOW solo con bersagli di DELEGATECALL/CALLCODE costanti
    # e verificati (bytecode, nessun metadato auto-dichiarato).
    allow_gate_7702.valuta(res, store, delegate, chain_id, code, ctx_grezzo)
