# Wallet Guard — v1.5 (analizzatore + casello RPC) + demo EIP-7702 su chain locale

Analizzatore **difensivo** di richieste wallet. Riceve una richiesta
sintetica (già decodificata), applica le regole del catalogo e
restituisce un verdetto **ALLOW / WARN / BLOCK** con l'elenco dei
segnali e il motivo.

È un lavoro di **rilevamento e mitigazione**, su ambiente locale con
dati simulati. Niente integrazione con wallet reali, niente
monitoraggio, niente procedure di recupero.

## Verdetti

- **ALLOW** — nessun segnale negativo rilevato nei dati disponibili.
  Non è una garanzia di sicurezza.
- **WARN** — segnale negativo debole, oppure contesto insufficiente
  (mancano dati per decidere). Firmare solo con conferma esplicita.
- **BLOCK** — segnale negativo forte. Rifiutare.

Il verdetto finale è la severità massima tra i segnali. Regola
trasversale: se mancano i dati necessari a una regola, il verdetto
scende a WARN, mai ad ALLOW.

## Cosa c'è in v1

- **Implementato per intero:** detector **EIP-7702** (`S1.1`, `S1.1b`)
  in `walletguard/detectors/eip7702.py`, con recupero crittografico
  reale dell'autorità dal digest `keccak256(0x05 || rlp([chain_id,
  delegate, nonce]))` e tutti i controlli: autorità = EOA atteso,
  chain_id, nonce corrente, codice corrente dell'autorità, allowlist
  del delegato richiesto e del delegato corrente.
- **Demo difensiva end-to-end** (`demo_e2e/`, 25 nov 2026): su una
  chain **locale** Anvil in modalità Prague, un wallet simulato chiede a
  WalletGuard il verdetto prima di firmare un'autorizzazione EIP-7702
  verso un delegato non approvato e la blocca. Dettagli più sotto.
- **Struttura pronta (stub coerenti):** approvazioni (`S1.3`, `S1.4`),
  trasferimenti/poisoning (`S1.5`, `S1.6`), firme off-chain (Gruppo 2),
  origine dApp (Gruppo 3). Ogni stub espone la firma
  `analyze(request, store) -> Result` e restituisce WARN finché non è
  implementato: nessun ALLOW può uscire da un detector incompleto.

## Struttura

```
WalletGuard/
  LEGGIMI.md
  pyproject.toml
  analizza.py                  demo da riga di comando
  walletguard/
    __init__.py
    verdict.py                 Verdict, Signal, Result (aggregazione)
    analyzer.py                instradamento per tipo di richiesta
    data_store.py              caricamento allowlist e mappa dApp
    detectors/
      eip7702.py               S1.1, S1.1b  (implementato)
      eip7702_validazione.py   validazione input 7702 (v1.2)
      approvals.py             S1.3, S1.4   (stub + contratto)
      transfers.py             S1.5, S1.6   (stub + contratto)
      signatures.py            S2.*         (stub + contratto)
      origin.py                S3.*         (stub + contratto)
      _stub.py
    data/                      dati versionati (fonte di verità)
      delegates_allowlist.json allowlist OPERATIVA dei delegati (v1.4: vuota)
      delegates_verificati_demo.json  MarkerDelegate della demo, codehash
                               verificato su Anvil (solo chain 31337)
      spenders_allowlist.json
      operators_allowlist.json
      dapp_map.json
      known_addresses.json
  demo_e2e/                    demo locale EIP-7702 (Anvil, Prague)
    demo_7702.py               la demo (27 verifiche dalla v1.4)
    MarkerDelegate.sol         delegato innocuo: solo un contatore
    MarkerDelegate.json        abi + bytecode compilati (solc 0.8.30)
    compila_delegato.mjs       per ricompilare il delegato (facoltativo)
    FOUNDRY_VERSION            versione di Foundry verificata (1.7.1)
    output_demo.txt            output reale dell'ultima esecuzione
    risultato_demo.json        esito strutturato dell'ultima esecuzione
  tests/
    fixtures/                  richieste sintetiche (firme 7702 reali)
      cast_signed_auths.json   firme prodotte da Foundry cast (riscontro)
      delegates_fixture.json   allowlist di FIXTURE (v1.4): delegato
                               d'esempio con bytecode SINTETICO, solo test
    allowlist_fixture.py       carica la fixture (v1.4)
    test_p0_regressions.py     regressioni P0-1 / P0-2 (v1.3)
    test_v14_allowlist_codehash.py  P0-3 e low-s (v1.4)
    test_eip7702.py
    test_analyzer.py
    test_scenari_richiesti.py  i 6 scenari della demo + regressione
    test_validazione_7702.py   validazione input 7702 (v1.2)
    test_e2e_anvil.py          lancia la demo; si salta senza Foundry
    conftest.py
```

I file in `data/` sono la **fonte di verità** dei verdetti ALLOW/WARN:
vanno mantenuti nel repository come dati versionati, non improvvisati.
Dalla v1.4 l'allowlist operativa dei delegati non contiene voci (nessun
delegato è verificato per reti reali); spender, operator e domini sono
ancora esempi, da sostituire con dati realmente verificati.

## Installazione e test (su Mac)

```
cd WalletGuard
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[test]"
.venv/bin/python -m pytest -q
```

Risultato effettivo (25 nov 2026, v1.2, Python 3.13, su Linux):

- senza Foundry installato: **134 passed, 1 skipped** (il test e2e si
  salta e dichiara che la parte EVM non è verificata);
- con Foundry 1.7.1: **135 passed**.

v1.3 (26 nov 2026): **154 passed, 1 skipped** sul Mac (senza Foundry).

v1.4 (26 nov 2026), su Linux, Python 3.13: **205 passed** con Foundry
1.7.1 (demo e2e compresa), **204 passed, 1 skipped** senza Foundry.
Sul Mac (26 nov 2026, Python 3.13, senza Foundry), con doppio clic su
`AVVIA_TEST.command`: **204 passed, 1 skipped** (saltato il test e2e
Anvil). Risultato in `risultato_test.txt`.

Nota v1.2: fino alla v1.1 `pip install -e .` falliva su una cartella
appena estratta (setuptools trovava due pacchetti, `walletguard` e
`demo_e2e`). Ora `pyproject.toml` dichiara solo `walletguard` con i suoi
dati JSON; verificata anche l'installazione non modificabile (`pip
install .`).

Comando di prova sulle fixture:

```
python3 analizza.py tests/fixtures/s1_1_benign.json
python3 analizza.py tests/fixtures/s1_1_authority_mismatch.json
```

Dalla v1.4 `analizza.py` usa l'allowlist operativa, che non contiene
delegati: anche la richiesta "benigna" dà BLOCK (delegato d'esempio non
in allowlist). È il comportamento voluto; i test usano la fixture.

## Formato della richiesta sintetica (EIP-7702)

```json
{
  "type": "eip7702_authorization",
  "intended_eoa": "0x..",
  "authorization": {
    "chain_id": 1,
    "delegate": "0x..",
    "nonce": 7,
    "y_parity": 0, "r": "0x..", "s": "0x.."
  },
  "context": {
    "active_chain_id": 1,
    "authority_current_nonce": 7,
    "authority_current_code": "empty",
    "delegate_code": "0x6080…"
  }
}
```

`authority_current_code` può valere `"empty"`, `"other"`, oppure
`{"delegation": "0x.."}`. `delegate_code` (v1.4) è il bytecode
**runtime** del delegato richiesto, come restituito da `eth_getCode`:
WalletGuard ne calcola keccak256 e lo confronta con il codehash
dell'allowlist. Ogni campo di `context` può mancare: in tal caso il
controllo relativo scende a WARN.

## Demo difensiva EIP-7702 su chain locale

### Cosa dimostra

Un account **fittizio** (chiave derivata da una stringa fissa, nessun
fondo) riceve la richiesta di delegare il proprio codice a
`MarkerDelegate`, un contratto **non** presente in allowlist. Il
delegato è innocuo: registra solo un contatore e un evento; non ha
funzioni che accettano ETH, non fa chiamate esterne, non crea né
distrugge contratti (verificato sul bytecode disassemblato).

| Fase | Cosa succede | Esito verificato |
|---|---|---|
| A | Richiesta **prima della firma** verso delegato non approvato | BLOCK, nessuna firma prodotta, stato dell'EOA invariato |
| B | Stessa autorizzazione **già firmata** (es. arrivata da una dApp), prima dell'invio | Autorità ricostruita uguale a quella di `cast` (digest coerente); BLOCK; nessuna transazione |
| B | Stessa richiesta firmata da **un'altra chiave** | BLOCK (autorità diversa dall'EOA atteso) |
| C | **Controllo senza guardia**, su snapshot poi annullato | La chain Prague applica davvero la delega (`0xef0100…`), il delegato scrive il marcatore nello storage dell'EOA, nessun movimento di fondi; dopo l'annullamento l'EOA è tornato com'era |
| D | Delegato messo in un'allowlist **temporanea** di demo (`data/` non viene toccata) | ALLOW, delega applicata, marcatore = 1 |
| E | EOA già delegato; passaggio a un altro delegato approvato | WARN: senza conferma esplicita non parte nulla |
| E | EOA già delegato; passaggio a un delegato **non** approvato | BLOCK prima della firma |

La fase C serve a rendere credibile il blocco: dimostra che, senza
WalletGuard, la stessa autorizzazione sarebbe stata applicata sulla
chain locale.

### Comandi

Foundry, una volta sola (versione fissata in `demo_e2e/FOUNDRY_VERSION`):

```
curl -L https://foundry.paradigm.xyz | bash
foundryup --install 1.7.1
```

In alternativa, con Node installato:
`npm install -g @foundry-rs/anvil@1.7.1 @foundry-rs/cast@1.7.1`.

Poi, dalla cartella WalletGuard:

```
.venv/bin/python demo_e2e/demo_7702.py
```

Se `anvil` e `cast` non sono nel PATH si indicano con le variabili
`WG_ANVIL` e `WG_CAST`. Uscita 0 solo se tutte le verifiche passano.

### Risultato effettivo

v1.4: eseguita il 26 nov 2026 con anvil e cast 1.7.1 (release
ufficiale GitHub `foundry_v1.7.1_linux_amd64`, Linux x86-64):
**TUTTE LE VERIFICHE OK (27/27)** — le 25 della v1.2 più le 2 della
Fase 0 (codehash). Non ancora eseguita sul Mac.

v1.2: eseguita il 25 nov 2026 con anvil e cast 1.7.1 (pacchetti ufficiali
`@foundry-rs`, Linux x86-64): **TUTTE LE VERIFICHE OK (25/25)**.
Le fasi A–E danno lo stesso output della v1.1 (17 verifiche); la v1.2
aggiunge la fase F (8 verifiche, vedi sotto).
Output completo in `demo_e2e/output_demo.txt`, esito in
`demo_e2e/risultato_demo.json`. Sul Mac va rieseguita una volta con il
comando sopra per confermarla anche lì.

### Perimetro (applicato nel codice, non solo dichiarato)

- Anvil viene avviato dallo script su `127.0.0.1` con
  `--hardfork prague`, senza `--fork-url`, e chiuso alla fine.
- Ogni chiamata RPC rifiuta host diversi da `127.0.0.1` e non passa da
  proxy; `cast` riceve sempre `--no-proxy` e l'indirizzo locale.
- Nessun wallet reale, nessuna chiave reale: lo sponsor che paga il gas
  locale usa la chiave di test pubblica n. 0 di Anvil.
- Le transazioni vanno solo all'Anvil locale. Nessun broadcast su reti
  pubbliche.

### Correzione emersa dalla demo

Nel caso "delega corrente diversa ma approvata" il detector non
controllava il delegato **richiesto**: passare da un delegato approvato
a uno **sconosciuto** dava solo WARN, e un utente che confermava
l'avviso avrebbe delegato l'account a un contratto non verificato. Ora
in quel ramo il delegato richiesto viene controllato contro
l'allowlist (BLOCK se assente). Test di regressione:
`test_regressione_cambio_verso_delegato_sconosciuto_block`, che è stato
verificato fallire senza la correzione.

### Limiti

- **Prima della firma l'autorità non è verificabile.** Su una richiesta
  non firmata S1.1 resta WARN, quindi il controllo pre-firma può solo
  bloccare (BLOCK) o lasciar firmare. Il verdetto decisivo (ALLOW,
  oppure WARN con conferma) arriva al controllo **pre-invio**, sulla
  firma, che resta dentro il wallet finché non passa.
- **Allowlist = identità, non sicurezza del codice.** Un delegato in
  allowlist è "noto", non "sicuro": il codice del delegato non viene
  giudicato (resta fase 2).
- **Contesto fornito dal chiamante.** In un wallet reale chain attiva,
  nonce e codice corrente dell'autorità vanno letti da un nodo di
  fiducia; nella demo li legge l'Anvil locale.
- I controlli di forma (`s` alto, `y_parity`, nonce ai limiti, ecc.)
  mancanti in v1.1 sono stati aggiunti in v1.2: vedi la sezione
  successiva.
- La demo è stata eseguita su Linux; sul Mac va rieseguita.

## v1.2 — Validazione rigorosa delle autorizzazioni EIP-7702

### Regole di riferimento (verificate sullo standard)

Fonte: EIP-7702 (eips.ethereum.org/EIPS/eip-7702), letta il 25 nov 2026.

- Tupla: `[chain_id, address, nonce, y_parity, r, s]`; digest firmato
  `keccak(0x05 || rlp([chain_id, address, nonce]))`.
- **Transazione invalida** se un campo esce da: `chain_id < 2^256`,
  `nonce < 2^64`, `len(address) == 20`, `y_parity < 2^8`, `r < 2^256`,
  `s < 2^256`.
- **Tupla scartata** (la transazione resta valida, la delega non si
  applica) se: chain_id né 0 né la chain corrente; `nonce ≥ 2^64 − 1`;
  ecrecover fallisce; `s > secp256k1n/2` (EIP-2); codice dell'autorità
  non vuoto e non delega; nonce dell'autorità diverso.

### Controlli aggiunti e loro origine

In `walletguard/detectors/eip7702_validazione.py`. Ogni messaggio
riporta tra parentesi quadre da dove viene la regola.

| Campo | Controllo | Origine |
|---|---|---|
| chain_id | intero, `0 ≤ chain_id < 2^256` | EIP-7702 (limite); intero = policy |
| delegate | stringa `0x` + 40 cifre esadecimali (20 byte) | EIP-7702 (20 byte); formato stringa = policy |
| delegate, intended_eoa | se maiuscole/minuscole miste, checksum EIP-55 valido | policy |
| nonce | intero, `0 ≤ nonce < 2^64` | EIP-7702 (transazione invalida) |
| nonce | diverso da `2^64 − 1` | EIP-7702 (tupla scartata) |
| y_parity | intero, `< 2^8` | EIP-7702 |
| y_parity | 0 oppure 1 | secp256k1/ecrecover, **verificato su Anvil** |
| r | `1 ≤ r < n` | `< 2^256` EIP-7702; `1 ≤ r < n` secp256k1, verificato su Anvil |
| s | `1 ≤ s ≤ n/2` | EIP-7702 + EIP-2; `s ≠ 0` secp256k1, verificato su Anvil |
| r, s | intero, oppure stringa `0x` + 1..64 cifre esadecimali | policy |
| tutti gli interi | niente bool, float o stringhe | policy |
| authorization | solo le chiavi `chain_id, delegate, nonce, y_parity, r, s` | policy |
| authorization | `chain_id`, `delegate`, `nonce` obbligatori | EIP-7702 (campi della tupla) |
| firma | tutti e tre i campi (`y_parity, r, s`) o nessuno | policy |

### Verdetti

- **Autorizzazione malformata o non valida → BLOCK**, e l'analisi si
  ferma lì. Non può mai uscire ALLOW o WARN, quindi né il controllo
  pre-firma né quello pre-invio la lasciano passare, nemmeno con
  conferma dell'utente.
- **Firma assente** (richiesta non ancora firmata) → resta WARN come in
  v1.1: è il caso del controllo prima della firma.
- **Firma presente ma non recuperabile** → ora BLOCK (in v1.1 era WARN).
- **Campi del contesto presenti ma malformati** → trattati come assenti:
  WARN (contesto insufficiente), con un segnale che li indica. Prima
  alcuni di questi casi (es. `{"delegation": 123}`) facevano andare in
  errore il programma.
- **Errore imprevisto durante l'analisi → BLOCK** (fail-closed), invece
  di un'eccezione che in un wallet potrebbe saltare il controllo.
- **chain_id 0** resta valido in forma: il rischio di replay è giudicato
  da S1.1b come prima (BLOCK con delegato non approvato, WARN con
  approvato).

### Cambi di verdetto rispetto alla v1.1 (tutti motivati)

| Caso | v1.1 | v1.2 | Motivo |
|---|---|---|---|
| `s` alto (variante non canonica della stessa firma) | ALLOW | BLOCK | EIP-2 / EIP-7702: l'EVM scarta la tupla (verificato) |
| nonce `2^64 − 1` | ALLOW | BLOCK | EIP-7702 passo 2: tupla scartata (verificato) |
| nonce ≥ `2^64` | ALLOW | BLOCK | EIP-7702: transazione invalida |
| `y_parity` True/False | ALLOW | BLOCK | policy: tipo errato |
| `y_parity` = 2, `r` = 0, `s` = 0, `r ≥ n` | WARN | BLOCK | ecrecover fallisce: tupla scartata (verificato) |
| firma parziale (manca solo r, s o y_parity) | WARN | BLOCK | malformata: con conferma sarebbe proseguita |
| chain_id, delegate o nonce mancante | WARN | BLOCK | campi obbligatori della tupla |
| firma presente ma non recuperabile | WARN | BLOCK | firma non valida |
| nonce negativo/decimale, chain_id −1, indirizzo corto o numerico | errore Python | BLOCK | input malformato |

Tutti gli altri verdetti sono invariati: le 4 fixture originali, i test
v1.0 e v1.1 e le fasi A–E della demo danno lo stesso risultato. Resta
anche la regola di regressione v1.1 (delegato approvato → sconosciuto =
BLOCK). Unica modifica a un test esistente: in
`test_scenari_richiesti.py` i tre casi "firma parziale → WARN" sono
stati sostituiti dal caso "firma intera assente → WARN"; il nuovo
comportamento della firma parziale è coperto in
`test_validazione_7702.py`.

### Verifica sull'EVM (fase F della demo)

Con il delegato approvato, così che l'unico problema sia la forma,
ogni variante viene analizzata da WalletGuard e poi inviata comunque ad
Anvil su uno snapshot annullato subito dopo:

| Variante | WalletGuard | EVM Prague |
|---|---|---|
| canonica (controllo) | ALLOW | applica la delega (fase C/D) |
| `s` alto | BLOCK | scarta |
| `y_parity` = 2 | BLOCK | scarta |
| `r` = 0 | BLOCK | scarta |
| `s` = 0 | BLOCK | scarta |
| `r ≥ n` | BLOCK | scarta |
| nonce `2^64 − 1` | BLOCK | scarta |

Nonce `2^64` e `y_parity` = 256 non sono inviabili: `cast` rifiuta di
codificarli. È coerente con lo standard, ma è un controllo del client,
non del nodo.

### Limiti rimasti

- **Delegare all'indirizzo zero** (`0x000…0`) per lo standard non è
  un'autorizzazione malformata: cancella la delega. WalletGuard oggi la
  tratta come un qualsiasi delegato fuori allowlist (BLOCK). Trattarla
  come revoca, con un verdetto diverso, è una scelta da decidere: non
  l'ho cambiata.
- **Più tuple nella stessa transazione:** WalletGuard analizza una
  autorizzazione per volta. Lo standard dice che con più tuple della
  stessa autorità vale l'ultima valida; questo caso non è modellato.
- **Lista di autorizzazioni vuota** (transazione invalida per lo
  standard): fuori perimetro, perché WalletGuard analizza la singola
  tupla e non la transazione.
- **Fase F, nonce 2^64 − 1:** l'EVM scarta la tupla, ma nella prova il
  nonce reale dell'account è diverso, quindi il rifiuto può dipendere
  anche dal passo 6. La regola resta comunque del passo 2 dello
  standard.
- **Formato JSON** (interi veri, stringhe `0x`, chiavi ammesse,
  checksum): sono scelte di WalletGuard, non dello standard. Un
  integratore che produce altri formati (es. interi come stringhe
  decimali) verrà bloccato finché non si adegua.
- Le prove sono state eseguite su Linux; sul Mac vanno ripetute.

### Come tornare alla v1.1

Usare lo ZIP precedente (`WalletGuard-demo7702.zip`), oppure: togliere
`walletguard/detectors/eip7702_validazione.py` e
`tests/test_validazione_7702.py`, ripristinare `eip7702.py` e
`test_scenari_richiesti.py` dallo ZIP v1.1. Tenere comunque la
correzione di `pyproject.toml`, senza la quale l'installazione fallisce.

## v1.3 — Correzione delle anomalie P0-1 e P0-2 (26 nov 2026)

Base: v1.2 (0.1.2), 134 passed + 1 skipped riprodotti prima di
modificare. Sono cambiati solo due file del codice:
`walletguard/detectors/eip7702.py` e `walletguard/analyzer.py`. Nuovo file
di test: `tests/test_p0_regressions.py` (20 test).

### P0-1 — Delegato sconosciuto declassato a WARN

- **Prima:** il delegato richiesto veniva confrontato con l'allowlist
  solo se il codice corrente dell'autorità era `empty` o una delega.
  Con il codice mancante (o un contesto malformato che lo rendeva
  mancante) un delegato **non in allowlist** riceveva solo WARN.
- **Ora:** il controllo dell'allowlist viene eseguito sempre, subito dopo
  la validazione e prima di ogni altro ramo. Un delegato non in
  allowlist dà BLOCK in ogni caso.
- Riprodotto prima della correzione da 3 test che fallivano.

### P0-2 — Fail-closed non esteso all'intero analizzatore

- **Prima:** il fail-closed copriva solo il detector EIP-7702. Una
  richiesta non-oggetto (`null`, lista, testo), un campo `type` non
  testuale, allowlist non caricabili o un'eccezione in un altro detector
  facevano sollevare un'eccezione al chiamante.
- **Ora:** `analyze()` protegge caricamento dei dati, instradamento,
  detector e risultato: ogni errore dà BLOCK con codice `FAIL-CLOSED`
  e motivo esplicito. Non solleva mai eccezioni.
- Riprodotto prima della correzione da 6 test che fallivano.

### Invariato (scelte della v1.2 mantenute)

- Contesto malformato = WARN (contesto insufficiente), non BLOCK: resta
  come in v1.2. Il nuovo test verifica solo che non dia mai ALLOW.
- Digest EIP-7702, recupero della firma, validazione rigorosa, demo
  e2e, dati di `data/`.

### Verifica aggiuntiva

5.000 richieste corrotte casuali: zero eccezioni. Gli unici ALLOW sono i
casi in cui la mutazione casuale ha lasciato la richiesta identica a
quella lecita.
*(Nota del 4 dic 2026: lo script di questa prova non era nel repository,
quindi il risultato non era riproducibile. Sostituito da
`stress/stress_5000.py`, vedi la sezione v1.6.)*

### Ancora aperto

- **P0-3:** allowlist basata solo sull'indirizzo, con dati di esempio
  (da legare a chain + codehash del bytecode).
- Integrazione con un wallet reale (blocco prima della firma o
  dell'invio).
- e2e su Anvil da rieseguire sul Mac con la v1.3.

### Come tornare alla v1.2

Ripristinare `walletguard/detectors/eip7702.py` e `walletguard/analyzer.py`
dalla copia `backup_v1.2.zip` (nella cartella della v1.3), riportare la
versione a 0.1.2 e cancellare `tests/test_p0_regressions.py`.

## v1.4 — Allowlist legata al bytecode (P0-3) e low-s esplicito (26 nov 2026)

Base: v1.3 (154 passed + 1 skipped sul Mac; 155 passed e demo 25/25 con
Foundry 1.7.1, riprodotti prima di modificare). La v1.3 resta intatta
nella sua cartella.

### Cosa vincola ora l'allowlist

Ogni voce dell'allowlist dei delegati vincola **chain ID, indirizzo e
codehash**, dove il codehash è keccak256 del **bytecode runtime** del
delegato (quello di `eth_getCode` / `EXTCODEHASH`), non dell'indirizzo,
del sorgente, del creation bytecode o dell'indicatore `0xef0100…`.
Formato `walletguard.delegates.v2` (vedi `walletguard/data_store.py`);
il caricamento è rigoroso e il vecchio formato "solo indirizzi" viene
rifiutato.

ALLOW sul delegato è possibile solo se tutti e tre corrispondono. Il
codehash è calcolato da WalletGuard sul bytecode ricevuto nel campo
`context.delegate_code`: un hash dichiarato dal chiamante non viene
accettato.

### Cambi di verdetto (tutti intenzionali)

| Caso | v1.3 | v1.4 |
| --- | --- | --- |
| Delegato in allowlist, stesso indirizzo, **bytecode diverso** | ALLOW | **BLOCK** |
| Delegato in allowlist, **bytecode non fornito** o malformato | ALLOW | **WARN** (contesto insufficiente) |
| Delegato in allowlist per un'**altra chain** | ALLOW | **BLOCK** |
| `chain_id` 0 e chain attiva **ignota**, delegato in allowlist | WARN | WARN (+ segnale "chain non determinabile") |
| Delegato d'esempio `0x1111…` (senza bytecode reale) con l'allowlist operativa | ALLOW | **BLOCK** (non è più in allowlist) |
| Allowlist nel **vecchio formato**, con voce senza codehash o malformata | caricata | **BLOCK** (fail-closed v1.3) |
| Firma con **s alto** (n − s, y invertito) | BLOCK | BLOCK — **nessun cambio** |

Sulla firma con s alto: il controllo low-s (EIP-2, richiamato dalla
EIP-7702) era **già** in vigore dalla v1.2 nella validazione
(`eip7702_validazione.py`) e verificato sull'EVM nella Fase F della
demo. La richiesta di v1.4 lo descriveva come "da possibile accettazione
a BLOCK": non è così, il verdetto era già BLOCK. La v1.4 aggiunge un
test esplicito (firma low-s e firma high-s equivalente, che ecrecover
"grezzo" riporta alla stessa autorità) e un secondo controllo dentro il
recupero dell'autorità (difesa in profondità).

Invariati: regole v1.3 su delegati sconosciuti (BLOCK), errori
(fail-closed), deleghe correnti (identità dell'indirizzo, come prima),
contesto malformato (WARN).

### MarkerDelegate: codehash verificato, e con quale evidenza

`walletguard/data/delegates_verificati_demo.json` contiene **una** voce:

- chain ID **31337** (Anvil della demo)
- indirizzo **0x5FbDB2315678afecb367f032d93F642f64180aa3** (primo
  deploy dell'account di test n. 0 di Anvil, nonce 0)
- codehash **0x0b68413b34c39cfc1e57fea2ad9fe5581e07a013d1bb08c4156632a4a16ed8b9**

Provenienza: bytecode runtime (150 byte) estratto dal creation bytecode
versionato in `demo_e2e/MarkerDelegate.json`. Verifica del 26 nov 2026
su Anvil 1.7.1 (`--hardfork prague`, chain 31337): dopo il deploy,
`eth_getCode` coincide byte per byte con il runtime estratto, e
keccak256(`eth_getCode`) = `eth_getProof.codeHash` = il valore sopra.

Cosa questo **dimostra** e cosa **no**:

- l'hash salvato nel file è un dato versionato: da solo **non** prova
  quale bytecode ci sia in questo momento su una rete;
- la prova sul bytecode on-chain la fa la **demo**, a ogni esecuzione
  (Fase 0): legge `eth_getCode` dall'Anvil locale appena avviato e lo
  confronta con il codehash versionato; durante le fasi A–F il campo
  `delegate_code` è letto con `eth_getCode` al momento della richiesta;
- vale solo per la chain locale 31337 della demo: nessuna rete reale è
  stata controllata;
- i test Python restano offline e usano il runtime estratto dal file,
  non la chain.

Questa allowlist demo è **separata** dall'operativa
(`delegates_allowlist.json`, vuota) e si carica esplicitamente con
`DataStore.demo_verificati()`.

### Delegati d'esempio

La voce `0x1111…` (nessun bytecode reale) è stata tolta dall'allowlist
operativa. Resta solo in `tests/fixtures/delegates_fixture.json`,
dichiarata come FIXTURE, con il codice **sintetico** `0x5f5ff3`
(PUSH0 PUSH0 RETURN), per esercitare le regole nei test. I test che
prima usavano l'allowlist operativa per un delegato "approvato" usano ora
questa fixture (`tests/allowlist_fixture.py`) e il campo
`delegate_code`; nessuna aspettativa di verdetto è stata cambiata.

### File modificati

- `walletguard/data_store.py` — allowlist v2: caricamento rigoroso,
  `add_delegate`, `expected_codehash`, `demo_verificati()`
- `walletguard/detectors/eip7702.py` — verifica chain + codehash del
  delegato richiesto; low-s anche nel recupero dell'autorità
- `walletguard/detectors/eip7702_validazione.py` — campo
  `context.delegate_code`
- `walletguard/data/delegates_allowlist.json` — formato v2, nessuna voce
- `walletguard/data/delegates_verificati_demo.json` — nuovo
- `demo_e2e/demo_7702.py` — Fase 0, `delegate_code` da `eth_getCode`,
  allowlist demo v2; `output_demo.txt` e `risultato_demo.json`
  rigenerati
- `tests/` — `test_v14_allowlist_codehash.py` (50 test),
  `allowlist_fixture.py`, `fixtures/delegates_fixture.json`; nelle
  altre suite solo il passaggio alla fixture e il campo `delegate_code`
- versione 1.4.0 in `pyproject.toml` e `walletguard/__init__.py`

### Verifiche eseguite e aperte

- Eseguito (Linux, Python 3.13, Foundry 1.7.1): 205 passed; demo 27/27;
  5.000 richieste corrotte casuali senza eccezioni (gli unici ALLOW sono
  richieste rimaste identiche a quella lecita).
  *(Nota del 4 dic 2026: script non versionato all'epoca; prova
  riproducibile in `stress/stress_5000.py`, sezione v1.6.)*
- Eseguito sul Mac (26 nov 2026): 204 passed, 1 skipped (`risultato_test.txt`).
- **Aperto:** demo su Anvil sul Mac (Foundry non installato lì); prova end-to-end unica
  PASS/FAIL (obiettivo 3); integrazione con un wallet reale.
- La v1.4 **non** è dichiarata pronta al rilascio.

### Come tornare alla v1.3

Le versioni precedenti sono conservate dall'autore come archivi separati.

## Verifica con un solo comando e CI (26 nov 2026)

`python verify.py` esegue i test offline e, se Foundry è installato, la
demo end-to-end su Anvil Prague; stampa una sola riga finale, `PASS` o
`FAIL` (codice di uscita 0 solo con `PASS`). Con `--require-e2e` l'assenza
di Foundry dà `FAIL`. Verificato: PASS con Foundry 1.7.1 (204 test + demo
27/27); FAIL, con il motivo, alterando di un carattere il codehash
versionato di MarkerDelegate. GitHub Actions (`.github/workflows/verify.yml`,
Foundry fissato a 1.7.1) lo esegue a ogni push.

## v1.5 — Casello RPC: il blocco tra wallet e nodo (27 nov 2026)

Base: v1.4 (204 passed + demo 27/27, PASS anche sul Mac il 27 nov 2026
con `AVVIA_VERIFICA.command`). La v1.5 aggiunge un pezzo nuovo; il
detector, la validazione e l'allowlist non sono cambiati.

### Cosa fa

`walletguard/rpc_guard.py` è un piccolo server JSON-RPC che si mette tra
un wallet qualunque e il nodo. Nel wallet si indica come RPC l'indirizzo
del casello invece di quello del nodo:

```
.venv/bin/python -m walletguard.rpc_guard --upstream http://127.0.0.1:8545 \
    --port 8546 --demo-allowlist --conto 0x<account protetto> --log casello.jsonl
```

| Richiesta del wallet | Cosa fa il casello |
| --- | --- |
| `eth_sendRawTransaction` con transazione **tipo 0x04** (EIP-7702) | decodifica la authorization list, legge dal nodo chain, nonce e codice dell'autorità e il bytecode del delegato, analizza ogni tupla con WalletGuard. **Inoltra solo se tutte sono ALLOW**, altrimenti risponde con errore `-32003` e i motivi: la transazione non arriva mai al nodo |
| `eth_sendRawTransaction` di altri tipi | inoltra (fuori dal perimetro EIP-7702) |
| `eth_sendTransaction` con `authorizationList` | **rifiuta**: firmerebbe il nodo e la guardia non potrebbe verificare la firma prima dell'invio |
| altri `eth_*`, `net_*`, `web3_*` | inoltra |
| tutto il resto (`anvil_*`, `evm_*`, `debug_*`, `personal_*`, `admin_*`…) | **rifiuta**: un wallet non ne ha bisogno e alcuni aggirerebbero la guardia (es. `anvil_setCode`) |

Regole (fail-closed): WARN viene **respinto** (nel casello non c'è un
utente a cui chiedere conferma); transazione non decodificabile, firma
del mittente non valida, lista vuota, nodo che non risponde, errore
interno → respinta. Con `--conto` (ripetibile) solo le autorità indicate
possono delegare: una tupla firmata da un altro account è BLOCK.

Dettagli dello standard gestiti: se l'autorità è anche il mittente della
transazione, il nonce firmato deve essere quello del conto **+ 1**
(EIP-7702 incrementa il nonce del mittente prima della lista); più tuple
della stessa autorità nella stessa transazione sono valutate in
sequenza (nonce crescente, delega già impostata dalla precedente).

### Prova end-to-end (`demo_e2e/demo_casello.py`)

Il wallet è `cast` di Foundry, un client reale che firma e invia da solo;
punta al casello, che inoltra a un Anvil Prague locale.

| Fase | Esito verificato |
| --- | --- |
| G1 delega a contratto **non** approvato | il wallet riceve "WalletGuard BLOCK"; nessun blocco nuovo, nonce dello sponsor invariato, EOA invariato |
| G2 **controllo**: stessa transazione direttamente al nodo (snapshot annullato) | la delega viene applicata davvero: il blocco del casello ha un effetto reale |
| G3 delega al contratto verificato (chain + indirizzo + codehash) | inoltrata, minata, delega applicata on-chain |
| G3b stessa delega firmata da un account non protetto | BLOCK |
| G4 transazione normale | inoltrata e minata |
| G5 `anvil_setCode`, `evm_snapshot`, `eth_sendTransaction` con authorizationList | rifiutati, codice dell'EOA invariato |
| G6 registro delle decisioni | scritto (RESPINTA / INOLTRATA / METODO_RIFIUTATO) |

Risultato: **TUTTE LE VERIFICHE OK (17/17)**. `verify.py` ora esegue
entrambe le demo; GitHub Actions le esegue a ogni push.

### Test

- `tests/test_v15_rpc_guard.py`: 45 test offline (nodo simulato):
  decodifica, inoltro/rifiuto, codehash cambiato, nonce stantio, chain
  diversa, autorità con codice, autosponsorizzazione (nonce + 1), tuple
  ripetute, s alto, lista vuota, raw illeggibile, firma del mittente
  corrotta, nodo spento, errore interno, allowlist operativa vuota, metodi
  amministrativi, perimetro solo locale, server HTTP con batch.
- `tests/test_e2e_anvil.py`: aggiunto il test della demo del casello.
- 5.000 transazioni 0x04 corrotte a caso: zero eccezioni. Con `--conto`,
  nessuna transazione inoltrata ha una tupla diversa da quella lecita
  (sono passate solo mutazioni del corpo della transazione: gas, commissioni,
  mittente). Senza `--conto` una firma alterata può far recuperare
  un'autorità casuale: la tupla resta valida per quell'account e il delegato
  è approvato, quindi passa. È il motivo per cui `--conto` esiste.
  *(Nota del 4 dic 2026: script non versionato all'epoca; prova
  riproducibile in `stress/stress_5000.py`, sezione v1.6.)*

Totale: **249 passed, 2 skipped** senza Foundry; con Foundry 1.7.1
`verify.py --require-e2e` dà **PASS** (249 test + demo 27/27 + casello 17/17).

### Limiti dichiarati

- **Blocca prima dell'invio, non prima della firma.** La firma avviene
  nel wallet; per bloccare prima della firma serve un'integrazione dentro
  il wallet (es. MetaMask Snaps — non verificato se oggi permetta di
  intercettare le firme 7702).
- **Solo chain locale.** Il casello ascolta solo su 127.0.0.1 e inoltra
  solo a un nodo 127.0.0.1/localhost. Collegarlo a una rete reale è fuori
  perimetro.
- **Fiducia nel nodo.** Nonce, codice e bytecode sono letti dal nodo a
  cui il casello inoltra: un nodo compromesso può mentire.
- **Solo EIP-7702.** Le altre transazioni passano senza analisi (i
  detector per approvazioni, Permit ecc. sono ancora stub).
- **Revoca** (delega verso l'indirizzo zero): trattata come delegato
  fuori allowlist, quindi BLOCK. Scelta prudente, da decidere.
- **Provato con `cast`**, non con MetaMask o Rabby: qualunque wallet che
  accetta un RPC personalizzato dovrebbe funzionare allo stesso modo, ma
  non è stato verificato.

### File

- nuovi: `walletguard/rpc_guard.py`, `demo_e2e/demo_casello.py`,
  `demo_e2e/risultato_casello.json`, `tests/test_v15_rpc_guard.py`
- modificati: `verify.py` (seconda demo), `tests/test_e2e_anvil.py`,
  `.github/workflows/verify.yml` (conserva anche l'esito del casello),
  versione 1.5.0 in `pyproject.toml` e `walletguard/__init__.py`

### Come tornare alla v1.4

Cancellare i quattro file nuovi e ripristinare gli altri dal commit
v1.4 su GitHub (o da `backup_prima_della_v1.5.zip` nella cartella sul Mac).

## Fase 2 (fuori v1)

Giudizio sul **codice** del delegato e soglia percentuale sul saldo
richiedono la simulazione dell'esecuzione. Va usato Foundry/Anvil con
`evm_version = "prague"` e `anvil --hardfork prague`, su una versione
**≥ 1.5.0** (il supporto Anvil end-to-end per la authorization list
7702 è arrivato in Foundry v1.5.0). La versione va **fissata nel
repository e confermata eseguendo davvero l'e2e**, non data per buona
dalle sole note di rilascio. La v1 non dipende da Foundry.
```

## v1.6 — non rilasciata, in preparazione (4 dic 2026)

Base: `c0d8f1f` (codice di `8ae3c56` più i soli documenti FINDING.md e
LEGACY-KEY-NOTE.md). I commit della v1.6 invece contengono codice, test e
script. `pyproject.toml` dichiara ancora **1.5.0** finché la release non
viene decisa: per questo non esistono ancora tag.

### F4 — S1.1c, mutabilità del puntatore dei delegati proxy

Nuovo modulo `walletguard/detectors/proxy_7702.py`, chiamato da
`_check_requested_delegate` solo dopo che il codehash del delegato ha
superato l'allowlist. Classifica il bytecode e applica regole conservative:

| Delegato | Condizione | Verdetto |
|---|---|---|
| senza `DELEGATECALL` (diretto) | — | invariato |
| proxy EIP-1967 / beacon / transparent | metadati del proxy assenti o malformati | BLOCK |
| idem | un'autorità di upgrade ≠ zero, o nessuna indicata | BLOCK |
| idem | implementazione non in allowlist, codehash diverso o bytecode assente | BLOCK |
| idem | implementazione a sua volta aggiornabile (UUPS/beacon) | BLOCK |
| idem | autorità tutte a zero **e** implementazione verificata | **WARN** (mai ALLOW) |
| proxy minimale EIP-1167 | implementazione verificata | nessun segnale |
| altro codice con `DELEGATECALL` | schema non riconosciuto | WARN |

I metadati (`context.delegate_proxy`: implementazione, suo bytecode,
autorità di upgrade) li fornisce chi costruisce la richiesta. Il casello
v1.5 non li legge ancora: per i proxy riconosciuti respinge (fail-closed).

**Che cosa verifica il codice e che cosa riceve.** WalletGuard lavora
offline: tutto il contesto arriva dalla richiesta. Il codice verifica la
coerenza dei dati ricevuti (keccak del bytecode del delegato e
dell'implementazione contro l'allowlist, classe del bytecode, indirizzo
incorporato nei proxy EIP-1167, assenza di upgrade nell'implementazione,
autorità dichiarate a zero). Non può verificare che quei bytecode siano
davvero on-chain a quegli indirizzi, che l'implementazione dichiarata sia
quella nello slot o nel beacon, né i valori reali di admin e beacon owner.

**Un WARN non è un blocco per l'utente del wallet.** Nell'integrazione con
il wallet un WARN richiede la conferma dell'utente e poi l'invio procede
(`demo_e2e/demo_7702.py`); il casello RPC invece respinge ogni WARN
(`walletguard/rpc_guard.py`). Quindi un proxy dichiarato "congelato" con
dati falsi, o un delegato con DELEGATECALL generico, nel wallet può essere
firmato se l'utente conferma.
Possibile falso positivo: delegati che usano `DELEGATECALL` verso moduli
scelti a ogni chiamata ottengono WARN.

Test: `tests/test_v16_s11c_proxy.py`, 29 test su bytecode compilati da
OpenZeppelin Contracts 5.1.0 (`tests/fixtures/proxy_runtime.json`,
sorgente e script di compilazione nella stessa cartella). Togliendo la
chiamata a S1.1c, 20 di questi test falliscono.

### Estensione separata `pin_policy`

In `estensioni/pin_policy/`, **fuori dal nucleo** (non importata da
`walletguard`, non eseguita da `verify.py`). P1/P2 proteggono solo le
richieste che attraversano il wallet o il casello configurato; W1 rileva
un cambio di delega dopo il fatto e non lo impedisce. Dettagli nel suo
LEGGIMI.

### Stress test riproducibile

`python stress/stress_5000.py` (seed 20261204, 5.000 casi per prova,
circa 2,5 minuti). Esito eseguito il 4 dic 2026 (`stress/risultato_stress.json`):

- **A — analizzatore:** 5.000 richieste mutate; 0 eccezioni; 0 BLOCK per
  errore interno; **0 ALLOW impropri**. Gli ALLOW (1.120) sono mutazioni
  senza effetto sul significato (chiavi extra ignorate, maiuscole di un
  indirizzo, mutazioni nulle) secondo la normalizzazione dello script.
- **B — casello con `conti`:** 5.000 transazioni 0x04 alterate; 0
  eccezioni; 1.021 accettate, **0 con authorization list diversa** da quella
  lecita.
- **B — casello senza `conti`:** 0 eccezioni; 1.194 accettate con tuple
  diverse. È il limite già documentato: una firma alterata può far
  recuperare un'autorità casuale e valida. Per questo esiste `--conto`.
- Esito complessivo: **PASS**.

### Verifiche eseguite (Linux, Python 3.13.18)

- `python -m pytest -q`: **284 passed, 2 skipped** (senza Foundry).
- Con Foundry 1.7.1: `pytest` **286 passed**; `verify.py --require-e2e`
  **PASS** (284 test + demo 27/27 + casello 17/17).
- `python -m pytest -q estensioni/pin_policy`: **7 passed**.
- Non ancora eseguito sul Mac.

### Come tornare alla v1.5

`git checkout 8ae3c56` per il codice v1.5.0; in alternativa togliere
`walletguard/detectors/proxy_7702.py` e la chiamata a `proxy_7702.valuta`
in `eip7702.py`.

## v1.7.0 — S1.2 e S1.3: chi controlla l'account dopo la firma (12 dic 2026)

![WalletGuard v1.7](docs/walletguard_v17_it.png)

*(Versione inglese: `docs/walletguard_v17_en.png`.)*

Domanda a cui risponde la v1.7: **«dopo questa firma, chi oltre al
proprietario può controllare il wallet?»**. S1.1c giudica se il puntatore
del codice può cambiare; la v1.7 aggiunge due controlli che riguardano il
**controllo** del wallet, non solo il codice.

### S1.2 — gate statico dell'ALLOW (`detectors/allow_gate_7702.py`)

Suggerita pubblicamente da Carlos (Zealynx) nel filo Ethereum Magicians
t/30651 (11 dic 2026). Regola, solo sul bytecode e senza metadati dichiarati
dal chiamante: ALLOW solo se nel runtime non ci sono DELEGATECALL né
CALLCODE, oppure se ogni bersaglio è una costante nel bytecode che supera
lo stesso controllo (allowlist + codehash + ricorsione, profondità 3).

| Caso | Verdetto |
|---|---|
| bersaglio non costante (storage, calldata, registry) | WARN |
| bersaglio costante senza bytecode nel contesto | WARN |
| bersaglio costante non in allowlist / codehash diverso | BLOCK |
| bersaglio costante verificato, anche lui pulito | nessun segnale |

Novità rispetto a S1.1c: copre **CALLCODE** (prima ignorato) e qualunque
bersaglio costante (anche `immutable`), non solo lo schema EIP-1167.
Unico ritocco a S1.1c: per un DELEGATECALL con bersagli tutti costanti il
giudizio passa a S1.2 (prima era sempre WARN).

### S1.3 — storage residuo e inizializzazione (`detectors/storage_7702.py`, novità nostra)

1. **Storage residuo.** Con la 7702 cambiare delegato non cancella lo
   storage dell'account: il nuovo codice eredita owner, moduli e slot
   EIP-1967 scritti dai delegati precedenti. WalletGuard usa lo storage
   root dell'account (`eth_getProof`): trie vuoto → nessun residuo;
   storage non vuoto con delega diversa → mai ALLOW, e BLOCK se uno slot
   letto dal nuovo codice contiene un indirizzo estraneo o uno slot
   EIP-1967 è già scritto.
2. **Inizializzazione non atomica.** Delegato con `initialize` su account
   vergine: se l'inizializzazione non viaggia nella stessa transazione
   dell'autorizzazione → BLOCK (chiunque può chiamarla per primo e
   diventare owner). Nella stessa transazione → WARN, perché
   l'autorizzazione firmata è al portatore.

**Lavori precedenti.** Entrambi i rischi sono già documentati: pagina
EIP-7702 di ethereum.org (front-running dell'inizializzazione; lo storage
non viene cancellato cambiando delega), ERC-7779 (gestione dello storage
nelle ri-deleghe) e l'analisi DelegProof (IACR ePrint 2026/2060). Il
contributo di S1.3 è il **verdetto prima della firma** su
un'autorizzazione concreta, più la prova on-chain riproducibile.

Rinnovo della stessa delega già attiva: nessun segnale (stesso codice,
stesso storage).

### Contesto nuovo (facoltativo, letto da chi costruisce la richiesta)

```
"delegate_targets":     {"0x<bersaglio>": "0x<bytecode>"}   (eth_getCode)
"account_storage_root": "0x<storageHash dell'EOA>"          (eth_getProof)
"account_storage":      {"0x<slot>": "0x<valore>"}          (eth_getProof)
"init_call":            {"data": "0x..", "same_tx": true}
```

Il casello RPC (v1.5) e la demo leggono da soli root e slot dal nodo
quando il codice del delegato legge lo storage, e ricavano `init_call`
da una transazione 0x04 diretta all'account stesso.

### Cambi di verdetto (intenzionali)

- delegato che legge lo storage senza storage root nel contesto: da ALLOW
  a **WARN** (contesto insufficiente). Per questo nel test di
  MarkerDelegate (`test_v14_allowlist_codehash.py`) il contesto ora
  contiene lo storage root di un account vergine;
- delegato con CALLCODE a bersaglio dinamico: da ALLOW a **WARN**;
- delegato con DELEGATECALL a bersaglio costante verificato: da WARN ad
  **ALLOW**; a bersaglio costante non verificato (anche 0x0): da WARN a
  **BLOCK**. Per questo in `tests/test_v16_s11c_proxy.py` il test del
  DELEGATECALL generico ora usa un bersaglio letto dalla calldata (stesso
  scopo, WARN), e il contesto contiene lo storage root di un account
  vergine.

### Limiti dichiarati

- Analisi statica a tratti lineari: un bersaglio o uno slot che passa
  attraverso una funzione interna (salto) risulta ignoto → verdetto
  prudente (falso positivo possibile, mai ALLOW per un bersaglio ignoto).
- Gli slot calcolati (mapping, namespace con offset) non vengono letti uno
  per uno: con storage non vuoto li copre solo il WARN generale.
- Gli inizializzatori sono riconosciuti da un elenco di firme note; un
  `initialize` protetto da `msg.sender == address(this)` dà comunque
  BLOCK se non è atomico (falso positivo prudente).

### File

- nuovi: `walletguard/detectors/evm_static.py`, `allow_gate_7702.py`,
  `storage_7702.py`, `tests/test_v17_s12_s13.py` (34 test),
  `demo_e2e/demo_residuo.py`, `ResiduoDemo.sol`, `artifacts_residuo.json`,
  `AVVIA_DEMO_RESIDUO.command`, `LEGGIMI_demo_residuo.md`,
  `docs/walletguard_v17_en.png`, `docs/walletguard_v17_it.png`
- modificati: `detectors/eip7702.py` (aggancio di S1.2 e S1.3),
  `detectors/proxy_7702.py` (ritocco sopra), `rpc_guard.py` (lettura
  storage e `init_call`), `demo_e2e/demo_7702.py` (lettura storage),
  `tests/test_v14_allowlist_codehash.py` e `tests/test_v16_s11c_proxy.py`
  (storage root nel contesto), `tests/test_e2e_anvil.py` (demo S1.3),
  versione **1.7.0** in `pyproject.toml` e `walletguard/__init__.py`

### Verifiche eseguite

Suite completa sul repository: **318 test passati offline, 321 con
Foundry 1.7.1** (comprese le tre prove end-to-end su Anvil Prague).
Stress test da 5.000 casi: PASS, risultato invariato.

### Prova on-chain di S1.3 (`demo_e2e/demo_residuo.py`)

Doppio clic su `demo_e2e/AVVIA_DEMO_RESIDUO.command`. Delegato pulito e
verificato, due attacchi reali su Anvil: storage residuo dopo una revoca
e initialize rubato. Senza S1.3 il saldo va da 10 a 0 ETH, con S1.3 resta
10 ETH (TUTTO OK 4/4). Dettagli in `demo_e2e/LEGGIMI_demo_residuo.md`.

### Come tornare alla v1.6

Ripristinare i file dal commit precedente su GitHub (`fcbf231`) e
cancellare i file nuovi elencati sopra.
