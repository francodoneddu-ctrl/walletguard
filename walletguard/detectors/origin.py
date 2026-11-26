"""
Detector dominio/origine dApp - Gruppo 3 del catalogo.

Contratto: analyze(request, store) -> Result
Usa store.dapp_map, con per ogni dApp tre valori distinti e NON
equivalenti: origine (host), dominio atteso, verifyingContract atteso.
Ciascuno si confronta con la propria voce in mappa, mai tra loro.

Regole (dal catalogo, da implementare):
  S3.1 coerenza con la mappa:
    - dApp in mappa ma dominio/verifyingContract != attesi -> BLOCK
    - dApp non in mappa -> WARN
    - tutti i campi coerenti -> ALLOW
  S3.2 somiglianza ingannevole dell'origine:
    - brand token noto come etichetta ma dominio registrabile !=
      dominio mappato per quel brand -> BLOCK (brand embedding)
    - caratteri confusabili/omoglifi rispetto a una chiave -> BLOCK
    - sola vicinanza per distanza di edit -> WARN (MAI BLOCK da sola)
    - host non in mappa e senza altri segnali -> WARN
"""

from __future__ import annotations

from ..verdict import Result
from ._stub import not_implemented


def analyze(request: dict, store) -> Result:
    return not_implemented("S3", "Origine/dominio dApp")
