"""
Validazione rigorosa dell'input per il detector EIP-7702.

Ogni regola dichiara la propria origine:

  [EIP-7702]   requisito dello standard (eips.ethereum.org/EIPS/eip-7702):
               - limiti che rendono INVALIDA la transazione:
                   chain_id < 2**256, nonce < 2**64, len(address) == 20,
                   y_parity < 2**8, r < 2**256, s < 2**256
               - passi che fanno SCARTARE la tupla:
                   nonce < 2**64 - 1, ecrecover valido,
                   s <= secp256k1n/2 (EIP-2, richiamato dalla 7702)
  [secp256k1]  vincolo di ecrecover: y_parity in {0, 1}, 1 <= r < n,
               1 <= s. Verificato su Anvil (Prague, Foundry 1.7.1): tuple
               con y_parity = 2, r = 0, s = 0 o r >= n vengono scartate.
  [policy]     scelta prudenziale di WalletGuard, NON richiesta dallo
               standard (formato dei campi nel JSON, chiavi ammesse,
               checksum EIP-55, firma "tutta o niente").

Uso nel detector:
  - errori dell'AUTORIZZAZIONE o di intended_eoa -> BLOCK, l'analisi si
    ferma: una tupla malformata non deve mai essere firmata, rilasciata
    o inviata, nemmeno dopo conferma dell'utente;
  - campi del CONTESTO presenti ma malformati -> trattati come mancanti
    (WARN, contesto insufficiente), come gia' avveniva per i campi assenti.

Il chain_id 0 e' valido per lo standard: il suo rischio (replay
cross-chain) e' giudicato da S1.1b nel detector, non qui.
"""

from __future__ import annotations

import re
from typing import Any, List, Tuple

from eth_utils import is_checksum_address

# Ordine della curva secp256k1.
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N // 2

CAMPI_BASE = ("chain_id", "delegate", "nonce")
CAMPI_FIRMA = ("y_parity", "r", "s")
CAMPI_AMMESSI = frozenset(CAMPI_BASE + CAMPI_FIRMA)

_RE_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
_RE_HEX_256 = re.compile(r"^0x[0-9a-fA-F]{1,64}$")
CODICI_CORRENTI = ("empty", "other")
# v1.4: bytecode come stringa 0x + coppie di cifre esadecimali ("0x" = vuoto).
# Limite prudenziale: 2 * 49152 cifre (max initcode EIP-3860, oltre il
# limite di 24576 byte del codice di contratto EIP-170).
_RE_BYTECODE = re.compile(r"^0x(?:[0-9a-fA-F]{2}){0,49152}$")


def _intero(v: Any) -> bool:
    """[policy] Interi JSON veri: niente bool (in Python True e' un int),
    niente float, niente stringhe."""
    return isinstance(v, int) and not isinstance(v, bool)


def errore_indirizzo(v: Any, nome: str) -> str | None:
    """Indirizzo: 20 byte [EIP-7702], come stringa 0x + 40 cifre esadecimali
    [policy]; se a maiuscole/minuscole miste, checksum EIP-55 valido [policy]."""
    if not isinstance(v, str):
        return f"{nome}: deve essere una stringa esadecimale 0x… [policy]"
    if not _RE_ADDRESS.match(v):
        return (f"{nome}: deve essere 0x seguito da 40 cifre esadecimali "
                "(20 byte) [EIP-7702]")
    corpo = v[2:]
    if corpo != corpo.lower() and corpo != corpo.upper() \
            and not is_checksum_address(v):
        return f"{nome}: checksum EIP-55 non valido (possibile errore di battitura) [policy]"
    return None


def _valore_256(v: Any, nome: str) -> Tuple[int | None, str | None]:
    """r, s: intero oppure stringa 0x esadecimale di 1..64 cifre [policy];
    valore < 2**256 [EIP-7702]."""
    if _intero(v):
        n = v
    elif isinstance(v, str):
        if not _RE_HEX_256.match(v):
            return None, (f"{nome}: stringa non valida, attesa 0x + 1..64 "
                          "cifre esadecimali [policy]")
        n = int(v, 16)
    else:
        return None, f"{nome}: tipo non ammesso ({type(v).__name__}) [policy]"
    if n < 0 or n >= 2**256:
        return None, f"{nome}: fuori da 0 ≤ {nome} < 2^256 [EIP-7702]"
    return n, None


def valida_autorizzazione(auth: Any) -> List[str]:
    """Restituisce l'elenco degli errori (vuoto = autorizzazione ben formata).
    Una richiesta NON ancora firmata (nessuno di y_parity, r, s) e' ben
    formata: e' il caso del controllo prima della firma."""
    if not isinstance(auth, dict):
        return ["authorization: deve essere un oggetto [policy]"]
    err: List[str] = []

    estranei = sorted(str(k) for k in set(auth) - CAMPI_AMMESSI)
    if estranei:
        err.append(f"authorization: campi non ammessi {estranei} [policy]")

    for campo in CAMPI_BASE:
        if campo not in auth or auth[campo] is None:
            err.append(f"{campo}: campo obbligatorio mancante [EIP-7702]")

    # chain_id ---------------------------------------------------------------
    c = auth.get("chain_id")
    if c is not None:
        if not _intero(c):
            err.append("chain_id: deve essere un intero [policy]")
        elif not 0 <= c < 2**256:
            err.append("chain_id: fuori da 0 ≤ chain_id < 2^256 [EIP-7702]")

    # delegate (address della tupla) ---------------------------------------
    d = auth.get("delegate")
    if d is not None:
        e = errore_indirizzo(d, "delegate")
        if e:
            err.append(e)

    # nonce --------------------------------------------------------------------
    n = auth.get("nonce")
    if n is not None:
        if not _intero(n):
            err.append("nonce: deve essere un intero [policy]")
        elif n < 0 or n >= 2**64:
            err.append("nonce: fuori da 0 ≤ nonce < 2^64, transazione "
                       "invalida [EIP-7702]")
        elif n == 2**64 - 1:
            err.append("nonce: 2^64 − 1 non e' ammesso (deve essere < 2^64 − 1), "
                       "la tupla verrebbe scartata [EIP-7702]")

    # firma: tutta o niente --------------------------------------------------
    presenti = [f for f in CAMPI_FIRMA if auth.get(f) is not None]
    if 0 < len(presenti) < len(CAMPI_FIRMA):
        mancanti = [f for f in CAMPI_FIRMA if f not in presenti]
        err.append(f"firma incompleta: presenti {presenti}, mancanti "
                   f"{mancanti} [policy]")
    if presenti:
        y = auth.get("y_parity")
        if y is not None:
            if not _intero(y):
                err.append("y_parity: deve essere un intero [policy]")
            elif not 0 <= y < 2**8:
                err.append("y_parity: fuori da 0 ≤ y_parity < 2^8 [EIP-7702]")
            elif y not in (0, 1):
                err.append("y_parity: deve valere 0 o 1, ecrecover fallirebbe "
                           "e la tupla verrebbe scartata [secp256k1]")
        if auth.get("r") is not None:
            r, e = _valore_256(auth["r"], "r")
            if e:
                err.append(e)
            elif not 1 <= r < SECP256K1_N:
                err.append("r: deve essere 1 ≤ r < n della curva, firma "
                           "non valida [secp256k1]")
        if auth.get("s") is not None:
            s, e = _valore_256(auth["s"], "s")
            if e:
                err.append(e)
            elif s == 0:
                err.append("s: non puo' essere 0, firma non valida [secp256k1]")
            elif s > SECP256K1_HALF_N:
                err.append("s: maggiore di secp256k1n/2 (firma non canonica), "
                           "la tupla verrebbe scartata [EIP-7702 / EIP-2]")
    return err


def firma_presente(auth: dict) -> bool:
    return all(auth.get(f) is not None for f in CAMPI_FIRMA)


def valida_richiesta(request: Any) -> List[str]:
    """Errori bloccanti della richiesta: forma della richiesta, intended_eoa
    (se presente) e autorizzazione."""
    if not isinstance(request, dict):
        return ["richiesta: deve essere un oggetto [policy]"]
    err: List[str] = []
    eoa = request.get("intended_eoa")
    if eoa is not None:
        e = errore_indirizzo(eoa, "intended_eoa")
        if e:
            err.append(e)
    if "authorization" not in request:
        err.append("authorization: campo obbligatorio mancante [EIP-7702]")
    else:
        err.extend(valida_autorizzazione(request["authorization"]))
    # Il contesto non e' qui: se malformato viene trattato come assente
    # (WARN) da contesto_pulito(), non come errore bloccante.
    return err


def contesto_pulito(ctx: Any) -> Tuple[dict, List[str]]:
    """Copia del contesto con i soli campi ben formati. I campi presenti ma
    malformati vengono scartati (diventano 'mancanti' -> WARN) e segnalati."""
    if ctx is None:
        return {}, []
    if not isinstance(ctx, dict):
        return {}, ["context: non e' un oggetto, ignorato"]
    out: dict = {}
    note: List[str] = []

    a = ctx.get("active_chain_id")
    if a is not None:
        if _intero(a) and 0 < a < 2**256:
            out["active_chain_id"] = a
        else:
            note.append("context.active_chain_id malformato, ignorato")

    n = ctx.get("authority_current_nonce")
    if n is not None:
        if _intero(n) and 0 <= n < 2**64:
            out["authority_current_nonce"] = n
        else:
            note.append("context.authority_current_nonce malformato, ignorato")

    code = ctx.get("authority_current_code")
    if code is not None:
        if code in CODICI_CORRENTI:
            out["authority_current_code"] = code
        elif isinstance(code, dict) and set(code) == {"delegation"} \
                and errore_indirizzo(code["delegation"], "delegation") is None:
            out["authority_current_code"] = code
        else:
            note.append("context.authority_current_code malformato, ignorato")

    # v1.4: bytecode runtime del delegato richiesto (da eth_getCode).
    dc = ctx.get("delegate_code")
    if dc is not None:
        if isinstance(dc, str) and _RE_BYTECODE.match(dc):
            out["delegate_code"] = dc.lower()
        else:
            note.append("context.delegate_code malformato (atteso 0x + "
                        "numero pari di cifre esadecimali), ignorato")
    return out, note
