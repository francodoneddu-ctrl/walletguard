"""
Analizzatore offline di Wallet Guard (v1.4).

Riceve una richiesta sintetica (gia' decodificata) e restituisce un
Result con verdetto ALLOW/WARN/BLOCK e l'elenco dei segnali.

NON contatta alcuna rete, NON si integra con wallet reali, NON esegue
monitoraggio ne' recupero: e' un analizzatore statico di richieste
sintetiche, come da perimetro v1.

Fail-closed (v1.3, P0-2): qualunque errore lungo l'intero percorso
(caricamento dei dati, richiesta malformata, eccezione dentro un
detector, risultato non valido) produce BLOCK con motivo esplicito.
Questa funzione non solleva eccezioni verso il chiamante.
"""

from __future__ import annotations

from .data_store import DataStore
from .detectors import approvals, eip7702, origin, signatures, transfers
from .verdict import Result, Verdict

FAIL_CLOSED = "FAIL-CLOSED"

# Instradamento: tipo di richiesta -> funzione analyze(request, store)
_ROUTES = {
    "eip7702_authorization": eip7702.analyze,
    "erc20_approve": approvals.analyze,
    "set_approval_for_all": approvals.analyze,
    "native_transfer": transfers.analyze,
    "permit2612": signatures.analyze,
    "permit2_allowance": signatures.analyze,
    "permit2_signature": signatures.analyze,
    "eth_sign": signatures.analyze,
    "eip712": signatures.analyze,
    "dapp_origin": origin.analyze,
}


def _blocked(reason: str) -> Result:
    res = Result()
    res.add(FAIL_CLOSED, Verdict.BLOCK, reason)
    return res


def analyze(request: dict, store: DataStore | None = None) -> Result:
    try:
        return _analyze(request, store)
    except Exception as exc:  # noqa: BLE001 - fail-closed voluto
        return _blocked(
            "Errore interno durante l'analisi (fail-closed): "
            f"{type(exc).__name__}: {exc}"
        )


def _analyze(request, store) -> Result:
    if store is None:
        try:
            store = DataStore()
        except Exception as exc:  # noqa: BLE001
            return _blocked(
                "Dati di policy (allowlist) non caricabili (fail-closed): "
                f"{type(exc).__name__}: {exc}"
            )

    if not isinstance(request, dict):
        return _blocked(
            "Richiesta malformata (fail-closed): attesa un oggetto JSON, "
            f"ricevuto {type(request).__name__}."
        )

    kind = request.get("type")
    if kind is not None and not isinstance(kind, str):
        return _blocked(
            "Richiesta malformata (fail-closed): campo 'type' non testuale."
        )

    handler = _ROUTES.get(kind)
    if handler is None:
        res = Result()
        res.add("-", Verdict.WARN,
                f"Tipo di richiesta non riconosciuto: {kind!r}. "
                "Contesto insufficiente.")
        return res

    res = handler(request, store)
    if not isinstance(res, Result):
        return _blocked(
            "Il detector non ha restituito un risultato valido (fail-closed)."
        )
    return res
