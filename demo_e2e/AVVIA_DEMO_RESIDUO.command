#!/bin/bash
cd "$(dirname "$0")"
export PATH="$HOME/.foundry/bin:$PATH"
PY="../.venv/bin/python"
[ -x "$PY" ] || PY="python3"
TS=$(date +%Y%m%d-%H%M%S)
LOG="risultato_residuo_${TS}.txt"
echo "Avvio demo S1.3 - storage residuo e initialize rubato (chain locale, fondi finti)..."
echo ""
"$PY" demo_residuo.py 2>&1 | tee "$LOG"
echo ""
echo "Output salvato in: $LOG"
echo "Premi Invio per chiudere."
read _
