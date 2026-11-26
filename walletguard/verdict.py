"""
Verdetti e aggregazione dei segnali di Wallet Guard.

Un verdetto ha tre valori, definiti in modo stretto:

- ALLOW  : nessun segnale negativo rilevato nei dati disponibili.
           NON e' una garanzia che l'operazione sia sicura.
- WARN   : segnale negativo debole, OPPURE contesto insufficiente
           (mancano dati necessari per decidere). Firma solo con
           conferma esplicita dell'utente.
- BLOCK  : segnale negativo forte. Rifiuta.

Regola di aggregazione: il verdetto finale e' la severita' massima
tra i segnali prodotti. In assenza di segnali negativi il verdetto
e' ALLOW.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import List


class Verdict(IntEnum):
    """Ordinati per severita' crescente: BLOCK vince su WARN vince su ALLOW."""

    ALLOW = 0
    WARN = 1
    BLOCK = 2

    def __str__(self) -> str:  # pragma: no cover - cosmetico
        return self.name


@dataclass(frozen=True)
class Signal:
    """Un singolo segnale emesso da un detector.

    code    : identificativo del segnale del catalogo (es. "S1.1").
    verdict : severita' di questo segnale.
    reason  : motivo in chiaro, mostrabile all'utente.
    """

    code: str
    verdict: Verdict
    reason: str


@dataclass
class Result:
    """Esito dell'analisi di una richiesta."""

    signals: List[Signal] = field(default_factory=list)

    def add(self, code: str, verdict: Verdict, reason: str) -> None:
        self.signals.append(Signal(code=code, verdict=verdict, reason=reason))

    @property
    def verdict(self) -> Verdict:
        if not self.signals:
            return Verdict.ALLOW
        return max(s.verdict for s in self.signals)

    def to_dict(self) -> dict:
        return {
            "verdict": str(self.verdict),
            "signals": [
                {"code": s.code, "verdict": str(s.verdict), "reason": s.reason}
                for s in self.signals
            ],
        }
