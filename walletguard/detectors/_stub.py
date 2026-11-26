"""
Helper per i detector non ancora implementati in v1.

Un detector stub NON deve mai produrre ALLOW: restituisce un singolo
segnale WARN che dichiara l'assenza di implementazione, cosi' il
verdetto complessivo resta cauto finche' le regole del gruppo non
vengono scritte seguendo il catalogo.
"""

from __future__ import annotations

from ..verdict import Result, Verdict


def not_implemented(code: str, title: str) -> Result:
    res = Result()
    res.add(code, Verdict.WARN,
            f"{title}: detector non ancora implementato in v1 "
            "(contesto insufficiente).")
    return res
