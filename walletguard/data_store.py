"""
Caricamento dei dati versionati (allowlist e mappa dApp).

Questi dati sono la fonte di verita' dei verdetti ALLOW/WARN: vanno
mantenuti nel repository come file JSON versionati, non improvvisati.
Tutti gli indirizzi sono normalizzati a minuscolo per il confronto.

v1.4 (P0-3) - allowlist dei delegati EIP-7702 legata al bytecode
---------------------------------------------------------------
Ogni voce di `delegates_allowlist.json` vincola TRE valori:

    chain_id  : la rete su cui il delegato e' verificato (intero > 0)
    address   : l'indirizzo del contratto delegato (20 byte)
    codehash  : keccak256 del bytecode RUNTIME del delegato (32 byte),
                cioe' quello restituito da eth_getCode / EXTCODEHASH;
                non l'hash dell'indirizzo, del sorgente, del creation
                bytecode o dell'indicatore di delega 0xef0100...

Formato (schema "walletguard.delegates.v2"):

    {"schema": "walletguard.delegates.v2",
     "entries": [{"chain_id": 31337,
                  "address": "0x...",
                  "codehash": "0x<64 cifre esadecimali>",
                  "label": "...", "evidence": "..."}]}

Il caricamento e' rigoroso: un file nel vecchio formato (solo indirizzi),
una voce senza codehash, un valore malformato o una voce duplicata
sollevano ValueError. L'analizzatore trasforma l'errore in BLOCK
(fail-closed, v1.3): un'allowlist non interpretabile non produce mai ALLOW.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

DATA_DIR = Path(__file__).resolve().parent / "data"

DELEGATES_FILE_NAME = "delegates_allowlist.json"
DEMO_VERIFIED_FILE_NAME = "delegates_verificati_demo.json"
DELEGATES_SCHEMA = "walletguard.delegates.v2"

_RE_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
_RE_CODEHASH = re.compile(r"^0x[0-9a-fA-F]{64}$")
_CAMPI_VOCE = {"chain_id", "address", "codehash", "label", "evidence"}


def _load(name: str) -> dict:
    path = DATA_DIR / name
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def _norm(addr: str) -> str:
    return addr.strip().lower()


def _intero_positivo(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 < v < 2**256


def valida_voce_delegato(voce) -> Tuple[int, str, str]:
    """Valida una voce dell'allowlist; restituisce (chain_id, address, codehash)
    normalizzati o solleva ValueError."""
    if not isinstance(voce, dict):
        raise ValueError("voce dell'allowlist: attesa un oggetto")
    estranei = sorted(set(voce) - _CAMPI_VOCE)
    if estranei:
        raise ValueError(f"voce dell'allowlist: campi non ammessi {estranei}")
    for campo in ("chain_id", "address", "codehash"):
        if campo not in voce or voce[campo] is None:
            raise ValueError(f"voce dell'allowlist: campo obbligatorio "
                             f"'{campo}' mancante")
    if not _intero_positivo(voce["chain_id"]):
        raise ValueError(f"voce dell'allowlist: chain_id non valido "
                         f"({voce['chain_id']!r})")
    if not isinstance(voce["address"], str) or not _RE_ADDRESS.match(voce["address"]):
        raise ValueError(f"voce dell'allowlist: address non valido "
                         f"({voce['address']!r})")
    if not isinstance(voce["codehash"], str) or not _RE_CODEHASH.match(voce["codehash"]):
        raise ValueError(f"voce dell'allowlist: codehash non valido "
                         f"({voce['codehash']!r}), atteso 0x + 64 cifre esadecimali")
    return voce["chain_id"], _norm(voce["address"]), voce["codehash"].lower()


def carica_allowlist_delegati(path: Path) -> Dict[Tuple[int, str], dict]:
    """Legge e valida un file di allowlist dei delegati (schema v2)."""
    with Path(path).open(encoding="utf-8") as fh:
        dati = json.load(fh)
    if not isinstance(dati, dict) or dati.get("schema") != DELEGATES_SCHEMA:
        raise ValueError(
            f"allowlist delegati {Path(path).name}: schema mancante o non "
            f"supportato (atteso '{DELEGATES_SCHEMA}'); il vecchio formato "
            "basato sul solo indirizzo non e' piu' accettato")
    voci = dati.get("entries")
    if not isinstance(voci, list):
        raise ValueError(f"allowlist delegati {Path(path).name}: 'entries' "
                         "deve essere una lista")
    out: Dict[Tuple[int, str], dict] = {}
    for voce in voci:
        chain_id, addr, codehash = valida_voce_delegato(voce)
        if (chain_id, addr) in out:
            raise ValueError(f"allowlist delegati {Path(path).name}: voce "
                             f"duplicata per chain {chain_id}, {addr}")
        out[(chain_id, addr)] = {**voce, "codehash": codehash}
    return out


class DataStore:
    """Allowlist e mappa dApp caricate dai file JSON di data/.

    delegates_file: file dell'allowlist dei delegati da usare al posto di
    data/delegates_allowlist.json (ad es. l'allowlist verificata della demo
    o una fixture di test). Gli altri dati vengono sempre da data/.
    """

    def __init__(self, delegates_file: Optional[Path] = None) -> None:
        path = Path(delegates_file) if delegates_file else DATA_DIR / DELEGATES_FILE_NAME
        self.delegates_source: str = str(path)
        self._delegates: Dict[Tuple[int, str], dict] = carica_allowlist_delegati(path)
        self.spenders: Dict[str, dict] = {
            _norm(k): v for k, v in _load("spenders_allowlist.json").items()
        }
        self.operators: Dict[str, dict] = {
            _norm(k): v for k, v in _load("operators_allowlist.json").items()
        }
        self.dapp_map: dict = _load("dapp_map.json")
        self.known_addresses: List[str] = [
            _norm(a) for a in _load("known_addresses.json")
        ]

    @classmethod
    def demo_verificati(cls) -> "DataStore":
        """Allowlist con il solo MarkerDelegate della demo locale (chain
        31337), con codehash verificato su Anvil. Non e' l'allowlist
        operativa e non vale per reti reali."""
        return cls(delegates_file=DATA_DIR / DEMO_VERIFIED_FILE_NAME)

    # -- delegati EIP-7702 ------------------------------------------------
    def add_delegate(self, chain_id: int, address: str, codehash: str,
                     label: str = "", evidence: str = "") -> None:
        """Aggiunge una voce in memoria (demo/test), con la stessa
        validazione del caricamento da file. Non modifica i file di data/."""
        voce = {"chain_id": chain_id, "address": address, "codehash": codehash,
                "label": label, "evidence": evidence}
        c, a, h = valida_voce_delegato(voce)
        if (c, a) in self._delegates:
            raise ValueError(f"voce duplicata per chain {c}, {a}")
        self._delegates[(c, a)] = {**voce, "codehash": h}

    def delegate_entries(self) -> List[dict]:
        return [dict(v) for v in self._delegates.values()]

    def delegate_listed(self, addr: str, chain_id: Optional[int] = None) -> bool:
        """Indirizzo presente in allowlist (su qualunque chain, o su quella
        indicata). Identita' dell'indirizzo, non verifica del bytecode."""
        a = _norm(addr)
        if chain_id is None:
            return any(k[1] == a for k in self._delegates)
        return (chain_id, a) in self._delegates

    def expected_codehash(self, addr: str, chain_id: int) -> Optional[str]:
        """Codehash atteso per (chain_id, indirizzo); None se la coppia non
        e' in allowlist."""
        voce = self._delegates.get((chain_id, _norm(addr)))
        return voce["codehash"] if voce else None

    # Compatibilita' con v1.3: "approvato" = indirizzo presente in allowlist.
    # L'ALLOW richiede in piu' chain e codehash corrispondenti (detector).
    def delegate_approved(self, addr: str) -> bool:
        return self.delegate_listed(addr)

    def delegate_known(self, addr: str) -> bool:
        return self.delegate_listed(addr)

    # -- spender ERC-20 ---------------------------------------------------
    def spender_approved(self, addr: str) -> bool:
        return _norm(addr) in self.spenders

    # -- operator NFT -----------------------------------------------------
    def operator_approved(self, addr: str) -> bool:
        return _norm(addr) in self.operators
