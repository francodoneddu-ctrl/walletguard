"""Allowlist di FIXTURE per i test (v1.4).

Dalla v1.4 l'allowlist operativa (walletguard/data/delegates_allowlist.json)
non contiene delegati: le voci d'esempio senza bytecode reale sono state
tolte. I test che esercitano le regole su un delegato "approvato" usano
questa fixture separata, con un bytecode SINTETICO dichiarato come tale.
Non e' bytecode reale e non e' usato fuori dai test.
"""

from pathlib import Path

from eth_utils import keccak

from walletguard import DataStore

FIXTURE_FILE = Path(__file__).parent / "fixtures" / "delegates_fixture.json"
FIXTURE_CODE = "0x5f5ff3"   # PUSH0 PUSH0 RETURN: codice sintetico minimo
FIXTURE_CODEHASH = "0x" + keccak(bytes.fromhex(FIXTURE_CODE[2:])).hex()


def fixture_store() -> DataStore:
    return DataStore(delegates_file=FIXTURE_FILE)
