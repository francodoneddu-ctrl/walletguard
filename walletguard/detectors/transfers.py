"""
Detector trasferimenti - S1.5 (destinatario nuovo) e S1.6 (address
poisoning / indirizzo sosia).

Contratto: analyze(request, store) -> Result
Tipo di richiesta gestito: "native_transfer".

Regole (dal catalogo, da implementare):
  S1.5 destinatario nuovo:
    - destinatario mai usato prima -> WARN (manca reputazione)
    - cronologia non disponibile -> WARN (il "nuovo" non e'
      determinabile). Soglia percentuale sul saldo -> fase 2.
  S1.6 address poisoning (SEPARATO da S1.5):
    - destinatario != indirizzo noto ma fortemente somigliante
      (stessi primi/ultimi N caratteri) -> BLOCK
    - nessun insieme di confronto (store.known_addresses vuoto)
      -> NON rilevabile, da dichiarare; mai ALLOW silenzioso
"""

from __future__ import annotations

from ..verdict import Result
from ._stub import not_implemented


def analyze(request: dict, store) -> Result:
    return not_implemented("S1.5", "Trasferimento nativo / address poisoning")
