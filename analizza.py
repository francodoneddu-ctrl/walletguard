#!/usr/bin/env python3
"""
Demo da riga di comando: analizza una richiesta sintetica e stampa il
verdetto con i segnali.

Uso:
    python3 analizza.py tests/fixtures/s1_1_benign.json
    python3 analizza.py tests/fixtures/s1_1_authority_mismatch.json
"""

import json
import sys

from walletguard import analyze


def main() -> int:
    if len(sys.argv) != 2:
        print("Uso: python3 analizza.py <richiesta.json>")
        return 2
    with open(sys.argv[1], encoding="utf-8") as fh:
        request = json.load(fh)
    result = analyze(request)
    print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
