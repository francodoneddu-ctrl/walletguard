"""
Detector approvazioni on-chain - S1.3 (approve ERC-20) e S1.4
(setApprovalForAll NFT).

Contratto: analyze(request, store) -> Result
Tipi di richiesta gestiti: "erc20_approve", "set_approval_for_all".

Regole (dal catalogo, da implementare):
  S1.3 approve ERC-20:
    - importo = max uint256 verso spender non in allowlist -> BLOCK
    - spender sconosciuto -> WARN
    - senza contesto operazione (token, importo richiesto, scopo)
      -> WARN/contesto insufficiente; l'importo appropriato NON si
      deduce dalla sola calldata
    - ALLOW solo con spender in allowlist, importo finito e contesto
      presente e coerente
  S1.4 setApprovalForAll:
    - approved=true verso operator non in allowlist -> BLOCK
    - verso operator noto -> WARN
    - approved=false (revoca) -> ALLOW
"""

from __future__ import annotations

from ..verdict import Result
from ._stub import not_implemented


def analyze(request: dict, store) -> Result:
    kind = request.get("type")
    if kind == "set_approval_for_all":
        return not_implemented("S1.4", "setApprovalForAll")
    return not_implemented("S1.3", "approve ERC-20")
