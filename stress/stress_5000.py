#!/usr/bin/env python3
"""
Stress test riproducibile: 5.000 richieste corrotte (seed fisso).

Due prove, entrambe offline:

A. Analizzatore (`walletguard.analyze`): parte da una richiesta EIP-7702
   lecita che ottiene ALLOW e applica 1-3 mutazioni casuali per richiesta
   (tipi sbagliati, valori fuori intervallo, campi tolti o aggiunti,
   cifre esadecimali alterate, maiuscole cambiate). Esito atteso:
     - nessuna eccezione fuori da analyze();
     - nessun BLOCK per "errore interno" (il fail-closed non deve essere
       la via normale);
     - nessun ALLOW "improprio": ALLOW e' ammesso solo se la richiesta
       mutata ha lo stesso significato di quella lecita (stessi valori
       dopo la normalizzazione, es. r come intero o come stringa 0x).

B. Casello RPC (`RpcGuard`): parte da una transazione 0x04 lecita e
   altera 1-3 byte a caso. Esito atteso con l'elenco dei conti protetti
   (`conti=[autorita']`): nessuna eccezione e nessuna transazione inoltrata
   al nodo con una authorization list diversa da quella lecita.
   Senza `conti` il numero di tuple diverse inoltrate viene solo
   riportato (limite gia' documentato: una firma alterata puo' far
   recuperare un'autorita' casuale e valida).

Uso (dalla radice del repository):
    python stress/stress_5000.py            # seed 20261204, 5000 casi
    python stress/stress_5000.py --n 200 --seed 1

Scrive stress/risultato_stress.json ed esce con 0 solo se A e B (con
conti) sono puliti.
"""

from __future__ import annotations

import argparse
import copy
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from walletguard import analyze  # noqa: E402
from walletguard.detectors.eip7702 import _auth_digest  # noqa: E402
from walletguard.rpc_guard import RpcGuard, Respinta, decodifica_set_code_tx  # noqa: E402
from walletguard.verdict import Verdict  # noqa: E402
from tests.allowlist_fixture import FIXTURE_CODE, fixture_store  # noqa: E402
from tests.test_v15_rpc_guard import (  # noqa: E402
    APPROVATO, AUT, AUT_KEY, NodoFinto, firma_auth, tx_0x04)

CHAIN = 1


# --------------------------------------------------------------------------
# A. analizzatore
# --------------------------------------------------------------------------

def richiesta_lecita() -> dict:
    sig = AUT_KEY.sign_msg_hash(_auth_digest(CHAIN, APPROVATO, 4))
    return {"type": "eip7702_authorization", "intended_eoa": AUT,
            "authorization": {"chain_id": CHAIN, "delegate": APPROVATO,
                              "nonce": 4, "y_parity": sig.v,
                              "r": hex(sig.r), "s": hex(sig.s)},
            "context": {"active_chain_id": CHAIN,
                        "authority_current_nonce": 4,
                        "authority_current_code": "empty",
                        "delegate_code": FIXTURE_CODE}}


def _int(v):
    if isinstance(v, bool):
        raise ValueError
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.startswith("0x"):
        return int(v, 16)
    raise ValueError


def canonica(req) -> tuple | None:
    """Significato della richiesta dopo normalizzazione; None se non
    interpretabile (allora qualunque ALLOW sarebbe improprio)."""
    try:
        a, c = req["authorization"], req.get("context") or {}
        if set(a) != {"chain_id", "delegate", "nonce", "y_parity", "r", "s"}:
            return None
        code = c.get("authority_current_code")
        return (req.get("type"), str(req.get("intended_eoa")).lower(),
                _int(a["chain_id"]), str(a["delegate"]).lower(),
                _int(a["nonce"]), _int(a["y_parity"]), _int(a["r"]),
                _int(a["s"]), c.get("active_chain_id"),
                c.get("authority_current_nonce"),
                json.dumps(code, sort_keys=True).lower(),
                str(c.get("delegate_code")).lower())
    except Exception:  # noqa: BLE001
        return None


VALORI = [None, True, False, 0, -1, 1, 2**64, 2**256, "", "0x", "0xzz",
          "0x" + "f" * 64, "0x" + "0" * 40, "abc", [], {}, 1.5,
          "0x" + "11" * 20, "empty", "other", {"delegation": "0x" + "22" * 20}]


def _foglie(d, prefisso=()):
    for k, v in d.items():
        p = prefisso + (k,)
        if isinstance(v, dict) and v:
            yield from _foglie(v, p)
        yield p


def _imposta(d, percorso, valore):
    for k in percorso[:-1]:
        d = d[k]
    d[percorso[-1]] = valore


def _leggi(d, percorso):
    for k in percorso:
        d = d[k]
    return d


def muta(req: dict, rnd: random.Random) -> dict:
    r = copy.deepcopy(req)
    for _ in range(rnd.randint(1, 3)):
        foglie = list(_foglie(r))
        if not foglie:
            break
        p = rnd.choice(foglie)
        try:
            v = _leggi(r, p)
        except (KeyError, TypeError):
            continue
        op = rnd.randrange(6)
        if op == 0:
            _imposta(r, p, rnd.choice(VALORI))
        elif op == 1:
            parent = _leggi(r, p[:-1]) if len(p) > 1 else r
            parent.pop(p[-1], None)
        elif op == 2:
            parent = _leggi(r, p[:-1]) if len(p) > 1 else r
            if isinstance(parent, dict):
                parent["extra_" + str(rnd.randrange(99))] = rnd.choice(VALORI)
        elif op == 3 and isinstance(v, str) and len(v) > 2:
            i = rnd.randrange(2, len(v))
            _imposta(r, p, v[:i] + rnd.choice("0123456789abcdefABCDEFg") + v[i + 1:])
        elif op == 4 and isinstance(v, str):
            _imposta(r, p, v.upper() if rnd.random() < .5 else v.lower())
        elif op == 5 and isinstance(v, int) and not isinstance(v, bool):
            _imposta(r, p, v + rnd.choice([-1, 1, 2**64, -(2**64)]))
    return r


def prova_analizzatore(n: int, rnd: random.Random) -> dict:
    store = fixture_store()
    base = richiesta_lecita()
    assert analyze(base, store).verdict == Verdict.ALLOW, "base non ALLOW"
    canon_base = canonica(base)
    esiti = {"ALLOW": 0, "WARN": 0, "BLOCK": 0}
    eccezioni, interni, impropri = [], 0, []
    for i in range(n):
        req = muta(base, rnd)
        try:
            res = analyze(req, store)
        except Exception as exc:  # noqa: BLE001
            eccezioni.append((i, repr(exc)))
            continue
        esiti[res.verdict.name] += 1
        if any("Errore interno" in s.reason for s in res.signals):
            interni += 1
        if res.verdict == Verdict.ALLOW and canonica(req) != canon_base:
            impropri.append(i)
    return {"casi": n, "esiti": esiti, "eccezioni": len(eccezioni),
            "esempi_eccezioni": eccezioni[:3], "block_errore_interno": interni,
            "allow_impropri": len(impropri), "indici_allow_impropri": impropri[:10]}


# --------------------------------------------------------------------------
# B. casello RPC
# --------------------------------------------------------------------------

def _tuple(raw_hex: str):
    tx = decodifica_set_code_tx(bytes.fromhex(raw_hex[2:]))
    return [tuple(sorted((k, str(v).lower()) for k, v in a.items()))
            for a in tx["authorizations"]]


def prova_casello(n: int, rnd: random.Random, conti) -> dict:
    lecita = tx_0x04([firma_auth(AUT_KEY, APPROVATO, 0)])
    tuple_lecite = _tuple(lecita)
    b = bytearray(bytes.fromhex(lecita[2:]))
    inoltrate, diverse, eccezioni = 0, 0, []
    for i in range(n):
        m = bytearray(b)
        for _ in range(rnd.randint(1, 3)):
            m[rnd.randrange(1, len(m))] = rnd.randrange(256)  # byte 0 = tipo
        nodo = NodoFinto()
        g = RpcGuard(nodo, fixture_store(), conti=conti)
        try:
            g.valuta_set_code_tx("0x" + m.hex())
            inoltrate += 1
            if _tuple("0x" + m.hex()) != tuple_lecite:
                diverse += 1
        except Respinta:
            pass
        except Exception as exc:  # noqa: BLE001
            eccezioni.append((i, repr(exc)))
    return {"casi": n, "conti": conti, "accettate": inoltrate,
            "accettate_con_tuple_diverse": diverse,
            "eccezioni": len(eccezioni), "esempi_eccezioni": eccezioni[:3]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=20261204)
    a = ap.parse_args(argv)
    out = {"seed": a.seed,
           "A_analizzatore": prova_analizzatore(a.n, random.Random(a.seed)),
           "B_casello_con_conti": prova_casello(a.n, random.Random(a.seed + 1), [AUT]),
           "B_casello_senza_conti": prova_casello(a.n, random.Random(a.seed + 2), None)}
    A, B = out["A_analizzatore"], out["B_casello_con_conti"]
    ok = (A["eccezioni"] == 0 and A["block_errore_interno"] == 0
          and A["allow_impropri"] == 0 and B["eccezioni"] == 0
          and B["accettate_con_tuple_diverse"] == 0
          and out["B_casello_senza_conti"]["eccezioni"] == 0)
    out["esito"] = "PASS" if ok else "FAIL"
    (Path(__file__).parent / "risultato_stress.json").write_text(
        json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=1, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
