"""
Analisi statica minima del bytecode EVM (v1.7) - base di S1.2 e S1.3.

Scorre il bytecode eseguibile (senza la coda di metadati, vedi
proxy_7702.parte_eseguibile) simulando lo stack in modo astratto: un valore
e' "noto" solo se e' stato messo sullo stack da un PUSH nello stesso tratto
di codice lineare (eventualmente copiato da DUP/SWAP o combinato con
AND/OR). Ogni JUMPDEST, salto o istruzione terminale azzera la conoscenza
(lo stack puo' arrivare da altrove). Nessun valore viene mai "indovinato":
cio' che non e' dimostrabile resta ignoto (None).

Ricava:
  - i siti DELEGATECALL / CALLCODE con il bersaglio, se e' una costante
    scritta nel bytecode (il bersaglio e' il 2o elemento dello stack);
  - la presenza di SLOAD e gli slot costanti letti;
  - le costanti a 4 byte (PUSH4), cioe' i selettori del dispatcher.

Limiti dichiarati: un bersaglio o uno slot che attraversa un salto
(funzione interna di Solidity) risulta ignoto, quindi il verdetto resta
prudente (mai ALLOW per un bersaglio ignoto). Codice morto dopo
un'istruzione terminale viene comunque esaminato (falso positivo possibile,
mai falso negativo).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from typing import Dict, List, Optional, Set, Tuple

from .proxy_7702 import parte_eseguibile

OP_SLOAD = 0x54
OP_DELEGATECALL = 0xF4
OP_CALLCODE = 0xF2
OP_JUMPDEST = 0x5B
OP_AND = 0x16
OP_OR = 0x17
MASK160 = (1 << 160) - 1
MASK256 = (1 << 256) - 1

# Dopo queste istruzioni l'esecuzione non prosegue al byte successivo.
TERMINALI = {0x00, 0x56, 0xF3, 0xFD, 0xFE, 0xFF}


def _tabella() -> Dict[int, Tuple[int, int]]:
    """(elementi tolti, elementi messi) per ogni opcode definito (fino a
    Prague/Osaka). Un opcode assente e' non definito: trattato come
    terminale (INVALID)."""
    t: Dict[int, Tuple[int, int]] = {}

    def s(op: int, tolti: int, messi: int) -> None:
        t[op] = (tolti, messi)

    s(0x00, 0, 0)                                   # STOP
    for op in (0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0A, 0x0B):
        s(op, 2, 1)                                 # ADD..SMOD, EXP, SIGNEXTEND
    s(0x08, 3, 1)                                   # ADDMOD
    s(0x09, 3, 1)                                   # MULMOD
    for op in (0x10, 0x11, 0x12, 0x13, 0x14):
        s(op, 2, 1)                                 # LT GT SLT SGT EQ
    s(0x15, 1, 1)                                   # ISZERO
    for op in (0x16, 0x17, 0x18, 0x1A, 0x1B, 0x1C, 0x1D):
        s(op, 2, 1)                                 # AND OR XOR BYTE SHL SHR SAR
    s(0x19, 1, 1)                                   # NOT
    s(0x1E, 1, 1)                                   # CLZ (Osaka)
    s(0x20, 2, 1)                                   # KECCAK256
    s(0x30, 0, 1); s(0x31, 1, 1); s(0x32, 0, 1); s(0x33, 0, 1)
    s(0x34, 0, 1); s(0x35, 1, 1); s(0x36, 0, 1); s(0x37, 3, 0)
    s(0x38, 0, 1); s(0x39, 3, 0); s(0x3A, 0, 1); s(0x3B, 1, 1)
    s(0x3C, 4, 0); s(0x3D, 0, 1); s(0x3E, 3, 0); s(0x3F, 1, 1)
    s(0x40, 1, 1)                                   # BLOCKHASH
    for op in range(0x41, 0x49):
        s(op, 0, 1)                                 # COINBASE..BASEFEE
    s(0x49, 1, 1)                                   # BLOBHASH
    s(0x4A, 0, 1)                                   # BLOBBASEFEE
    s(0x50, 1, 0); s(0x51, 1, 1); s(0x52, 2, 0); s(0x53, 2, 0)
    s(0x54, 1, 1); s(0x55, 2, 0); s(0x56, 1, 0); s(0x57, 2, 0)
    s(0x58, 0, 1); s(0x59, 0, 1); s(0x5A, 0, 1); s(0x5B, 0, 0)
    s(0x5C, 1, 1); s(0x5D, 2, 0); s(0x5E, 3, 0); s(0x5F, 0, 1)
    for op in range(0x60, 0x80):
        s(op, 0, 1)                                 # PUSH1..PUSH32
    for n in range(16):
        s(0x80 + n, n + 1, n + 2)                   # DUP1..DUP16
        s(0x90 + n, n + 2, n + 2)                   # SWAP1..SWAP16
    for n in range(5):
        s(0xA0 + n, 2 + n, 0)                       # LOG0..LOG4
    s(0xF0, 3, 1); s(0xF1, 7, 1); s(0xF2, 7, 1); s(0xF3, 2, 0)
    s(0xF4, 6, 1); s(0xF5, 4, 1); s(0xFA, 6, 1); s(0xFD, 2, 0)
    s(0xFE, 0, 0); s(0xFF, 1, 0)
    return t


EFFETTI = _tabella()


@dataclass(frozen=True)
class Sito:
    pc: int
    op: int                  # OP_DELEGATECALL o OP_CALLCODE
    bersaglio: Optional[int]  # indirizzo a 160 bit se costante, altrimenti None

    @property
    def nome(self) -> str:
        return "DELEGATECALL" if self.op == OP_DELEGATECALL else "CALLCODE"


@dataclass
class Analisi:
    siti: List[Sito] = field(default_factory=list)
    legge_storage: bool = False
    slot_costanti: Set[int] = field(default_factory=set)
    slot_ignoti: bool = False
    selettori: Set[int] = field(default_factory=set)
    costanti32: Set[int] = field(default_factory=set)


class _Stack:
    """Stack astratto: lista con la cima in fondo; sotto c'e' l'ignoto."""

    def __init__(self) -> None:
        self.v: List[Optional[int]] = []

    def azzera(self) -> None:
        self.v = []

    def guarda(self, k: int) -> Optional[int]:      # k = 1 -> cima
        return self.v[-k] if len(self.v) >= k else None

    def togli(self, n: int) -> None:
        if n:
            del self.v[max(0, len(self.v) - n):]

    def metti(self, x: Optional[int]) -> None:
        self.v.append(x)

    def scambia(self, k: int) -> None:              # SWAPk
        if len(self.v) < k + 1:
            self.v = [None] * (k + 1 - len(self.v)) + self.v
        self.v[-1], self.v[-1 - k] = self.v[-1 - k], self.v[-1]


@lru_cache(maxsize=256)
def analizza(code_hex: str) -> Analisi:
    h = code_hex[2:] if code_hex.startswith("0x") else code_hex
    h = parte_eseguibile(h.lower())
    b = bytes.fromhex(h)
    out = Analisi()
    st = _Stack()
    i = 0
    while i < len(b):
        op = b[i]
        if op == OP_JUMPDEST:
            st.azzera()
            i += 1
            continue
        if 0x60 <= op <= 0x7F:                       # PUSHn (dati troncati = zeri)
            n = op - 0x5F
            dati = b[i + 1:i + 1 + n]
            val = int.from_bytes(dati + b"\x00" * (n - len(dati)), "big")
            if n == 4:
                out.selettori.add(val)
            if n == 32:
                out.costanti32.add(val)
            st.metti(val)
            i += 1 + n
            continue
        if op == 0x5F:                               # PUSH0
            st.metti(0)
        elif 0x80 <= op <= 0x8F:                     # DUPk
            st.metti(st.guarda(op - 0x7F))
        elif 0x90 <= op <= 0x9F:                     # SWAPk
            st.scambia(op - 0x8F)
        elif op in (OP_DELEGATECALL, OP_CALLCODE):
            a = st.guarda(2)
            out.siti.append(Sito(i, op, None if a is None else a & MASK160))
            st.togli(EFFETTI[op][0])
            st.metti(None)
        elif op == OP_SLOAD:
            out.legge_storage = True
            slot = st.guarda(1)
            if slot is None:
                out.slot_ignoti = True
            else:
                out.slot_costanti.add(slot)
            st.togli(1)
            st.metti(None)
        elif op in (OP_AND, OP_OR):
            x, y = st.guarda(1), st.guarda(2)
            st.togli(2)
            if x is None or y is None:
                st.metti(None)
            else:
                st.metti((x & y) if op == OP_AND else (x | y))
        elif op in EFFETTI:
            tolti, messi = EFFETTI[op]
            st.togli(tolti)
            for _ in range(messi):
                st.metti(None)
        else:                                        # opcode non definito
            st.azzera()
        if op in TERMINALI or op not in EFFETTI:
            st.azzera()
        i += 1
    return out
