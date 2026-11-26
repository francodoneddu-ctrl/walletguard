"""Detector di Wallet Guard, uno per gruppo del catalogo.

In v1 e' implementato per intero solo il detector EIP-7702 (eip7702.py,
segnali S1.1 e S1.1b). Gli altri moduli espongono la stessa firma
`analyze(request, store) -> Result` e restituiscono, finche' non
implementati, un WARN "contesto insufficiente / non implementato", in
modo che il perimetro resti coerente: nessun verdetto ALLOW puo' uscire
da un detector non ancora implementato.
"""
