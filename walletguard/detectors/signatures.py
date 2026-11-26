"""
Detector firme off-chain - Gruppo 2 del catalogo.

Contratto: analyze(request, store) -> Result
Tipi di richiesta: "permit2612", "permit2_allowance", "permit2_signature",
"eth_sign", "eip712".

Regole (dal catalogo, da implementare):
  S2.1 Permit (EIP-2612): value max o spender sconosciuto -> BLOCK;
       spender noto senza contesto importo -> WARN.
  S2.2a Permit2 AllowanceTransfer (PermitSingle/PermitBatch):
       dati firmati = {token, amount, expiration, nonce} + spender +
       sigDeadline. Tre scadenze/contatori distinti:
         - expiration : scade l'ALLOWANCE
         - sigDeadline: scade la FIRMA (entro cui va sottomessa)
         - nonce      : nonce ordinato dello slot di allowance
       amount illimitato o spender non noto -> BLOCK.
  S2.2b Permit2 SignatureTransfer (PermitTransferFrom/...):
       dati FIRMATI = permitted{token, amount(tetto)}, nonce, deadline.
       NON firmati (transferDetails, decisi a runtime dallo spender):
       `to` e `requestedAmount` (<= amount), SALVO witness verificato.
       Se e' visibile solo la firma -> `to`/trasferimento = contesto
       insufficiente -> WARN. Valutabili: token, amount(tetto),
       deadline, nonce, spender.
  S2.3 eth_sign: metodo RPC `eth_sign`, payload di lunghezza ARBITRARIA
       (non assumere 32 byte). BLOCK prudenziale a prescindere dalla
       lunghezza: l'intento non e' mostrabile in forma leggibile.
  S2.4 EIP-712 opaco: tipi non riconosciuti / campi con destinatario
       arbitrario -> WARN/BLOCK; struct nota e leggibile -> ALLOW.
"""

from __future__ import annotations

from ..verdict import Result
from ._stub import not_implemented

_TITLES = {
    "permit2612": ("S2.1", "Permit EIP-2612"),
    "permit2_allowance": ("S2.2a", "Permit2 AllowanceTransfer"),
    "permit2_signature": ("S2.2b", "Permit2 SignatureTransfer"),
    "eth_sign": ("S2.3", "Firma opaca eth_sign"),
    "eip712": ("S2.4", "EIP-712 opaco"),
}


def analyze(request: dict, store) -> Result:
    code, title = _TITLES.get(request.get("type"), ("S2", "Firma off-chain"))
    return not_implemented(code, title)
