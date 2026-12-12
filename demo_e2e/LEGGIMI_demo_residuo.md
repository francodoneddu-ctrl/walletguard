# Demo S1.3 — il wallet si svuota anche con un delegato pulito

**Simulazione in laboratorio chiuso**: Anvil su 127.0.0.1, hardfork
Prague, nessun fork, fondi finti, chiavi di test.

Avvio: doppio clic su `AVVIA_DEMO_RESIDUO.command`. Il risultato viene
salvato in `risultato_residuo_<data-ora>.txt`.

## Cosa dimostra

Il delegato usato dalla vittima, `CleanWallet`, è **pulito**: immutabile,
senza DELEGATECALL, senza proxy, in allowlist con il suo codehash. Supera
S1.1, S1.1c e S1.2. Eppure il wallet si svuota, per due motivi propri della
EIP-7702.

**Caso 1 — storage residuo ("ho revocato la delega malevola").** In passato
la vittima ha delegato per errore a `LegacyDelegate` e l'attaccante ha
scritto se stesso come owner nello storage dell'account. La vittima revoca
la delega: il codice torna vuoto, **lo storage no**. Quando passa a
`CleanWallet`, il nuovo codice legge l'owner lasciato dal vecchio.

| Run | Guardia | Verdetto | Saldo |
|---|---|---|---|
| A | WalletGuard senza S1.3 (= v1.6 + S1.2) | ALLOW | 10 → 0 ETH |
| B | WalletGuard v1.7 (S1.3) | BLOCK prima dell'invio | 10 → 10 ETH |

**Caso 2 — initialize rubato (account nuovo).** La vittima delega a
`CleanWallet` senza inizializzarlo nella stessa transazione; l'attaccante
chiama `initialize` per primo e diventa owner.

| Run | Guardia | Verdetto | Saldo |
|---|---|---|---|
| C | WalletGuard senza S1.3 | ALLOW | 10 → 0 ETH |
| D | WalletGuard v1.7 (S1.3) | BLOCK prima dell'invio | 10 → 10 ETH |

Esito atteso: `TUTTO OK (4/4)`. Verificato il 12 dic 2026 con Foundry 1.7.1.

## File

- `ResiduoDemo.sol` — i due contratti (solo laboratorio)
- `artifacts_residuo.json` — compilati con solc 0.8.30, evm prague,
  senza metadati CBOR
- `demo_residuo.py` — la demo
- prova automatica: `tests/test_e2e_anvil.py::test_demo_residuo_s13_anvil_prague`
