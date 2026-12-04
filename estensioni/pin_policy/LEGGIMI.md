# Estensione `pin_policy` — conto migrato (prototipo separato)

Questa cartella **non fa parte del nucleo** di WalletGuard: il pacchetto
`walletguard` non la importa, `verify.py` non la esegue e non cambia alcun
verdetto del nucleo. È un prototipo da valutare, non una funzione rilasciata.

## Che cosa fa

Per un conto che ha completato la migrazione verso un delegato approvato
(ad esempio uno smart account con passkey o firme post-quantistiche), la
politica "blocca" la delega su quel delegato:

| Regola | Situazione | Nucleo v1.5 | Con `pin_policy` |
|---|---|---|---|
| P1 | la chiave legacy firma un cambio o un azzeramento della delega | WARN (nuovo delegato in allowlist) / BLOCK | BLOCK |
| P2 | autorizzazione con `chain_id = 0` sul conto migrato | WARN | BLOCK |
| P3 | stessa delega già attiva | ALLOW | ALLOW (nessun segnale aggiunto) |
| W1 | monitor: `eth_getCode` del conto ≠ `0xef0100 ‖ delegato atteso` | — | ALERT |

## Perimetro — che cosa NON fa

- **P1 e P2 proteggono solo le richieste che attraversano il wallet o il
  casello configurato** con questa politica. Se la chiave legacy è
  compromessa (oggi per furto, in futuro eventualmente per via quantistica),
  chi la possiede può firmare e inviare l'autorizzazione da un altro wallet o
  da un altro nodo: quella richiesta non passa di qui.
- **W1 è solo rilevazione.** Avvisa *dopo* che la delega on-chain è cambiata o
  è stata azzerata. Non impedisce l'operazione; serve a reagire in fretta.
- **Non è una protezione dagli attacchi quantistici.** EIP-7702 autorizza
  con firme secp256k1 e la chiave legacy resta attiva dopo la delega.
  Disattivarla richiede un cambiamento di protocollo (EIP-7851, in stato
  Draft a dicembre 2026) o un'architettura che non dipenda dall'EOA.

## Esecuzione dei test

Dalla radice del repository:

```
python -m pytest -q estensioni/pin_policy
```

Esito registrato (Linux, Python 3.13): **7 passed**.
