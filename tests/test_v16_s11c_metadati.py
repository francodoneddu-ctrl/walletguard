"""S1.1c: la coda di metadati del compilatore non genera falsi DELEGATECALL,
ma viene esclusa solo quando e' dimostrabilmente non eseguibile."""
import json
from pathlib import Path

from walletguard.detectors.proxy_7702 import classifica, parte_eseguibile

FIX = Path(__file__).parent / "fixtures" / "metadati_falso_delegatecall.json"

# Coda CBOR come quella di solc: {"ipfs": <34 byte>, "solc": 0.8.28}, con il
# byte 0xf4 (DELEGATECALL) dentro l'hash.
_HASH = "1220" + "f4" * 32
_CODA = "a2646970667358" + "22" + _HASH + "64736f6c6343" + "00081c"
_CODA += format(len(_CODA) // 2, "04x")


def test_bytecode_reale_con_f4_nei_metadati_e_diretto():
    code = json.loads(FIX.read_text())["runtime"]
    assert "f4" in code
    assert classifica(code)[0] == "diretto"


def test_coda_non_eseguibile_esclusa():
    code = "0x6000" + "fe" + _CODA          # PUSH1 0, INVALID, metadati
    assert classifica(code)[0] == "diretto"
    assert parte_eseguibile(code[2:]) == "6000fe"


def test_coda_con_jumpdest_resta_analizzata():
    # una finta coda che contiene JUMPDEST + DELEGATECALL e' raggiungibile
    coda = "a2646970667358" + "22" + "1220" + "5bf4" + "00" * 30 + "64736f6c6343" + "00081c"
    coda += format(len(coda) // 2, "04x")
    assert classifica("0x6000fe" + coda)[0] == "delegatecall"


def test_coda_senza_istruzione_terminale_resta_analizzata():
    # prima della coda c'e' ADD (0x01): l'esecuzione puo' proseguire nella coda
    assert classifica("0x600001" + _CODA)[0] == "delegatecall"


def test_push_che_scavalca_la_coda_resta_analizzata():
    # PUSH2 i cui dati coprono il primo byte della coda: confine non valido
    assert classifica("0x6000fe61aa" + _CODA)[0] == "delegatecall"


def test_delegatecall_vero_fuori_dai_metadati_resta():
    assert classifica("0x6000f4fe" + _CODA)[0] == "delegatecall"
