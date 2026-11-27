"""Wallet Guard - analizzatore difensivo di richieste wallet (v1 offline)."""

from .analyzer import analyze
from .data_store import DataStore
from .verdict import Result, Signal, Verdict

__all__ = ["analyze", "DataStore", "Result", "Signal", "Verdict"]
__version__ = "1.5.0"
