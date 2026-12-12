# WalletGuard

[![verify](https://github.com/francodoneddu-ctrl/walletguard/actions/workflows/verify.yml/badge.svg)](https://github.com/francodoneddu-ctrl/walletguard/actions/workflows/verify.yml)

A defensive analyzer for EIP-7702 authorization requests. It looks at an
authorization **before** it is signed or broadcast and returns a verdict —
`ALLOW`, `WARN` or `BLOCK` — with the reasons. Since v1.5 it also ships an
**RPC guard**: a JSON-RPC endpoint placed between any wallet and a node that
drops unapproved EIP-7702 delegations before they reach the network.

> **Status:** research demonstrator. Version declared in `pyproject.toml`:
> **1.7.0** (S1.1c proxy/beacon pointer, S1.2 static ALLOW gate, S1.3
> account-control checks). No release tag exists yet. Not a product, not a
> wallet, not audited, and **not** a protection against quantum attacks. On
> `main`: 318 tests pass offline (321 with Foundry 1.7.1); the local Anvil
> demos pass 27/27 (wallet hooks), 17/17 (RPC guard) and 4/4 (leftover
> storage / initialize, v1.7). See [Open items](#open-items) for what is
> **not** done.

## Why

An EIP-7702 authorization hands control of an account to delegate code. Once
it is signed, anyone can submit it. The check has to happen before the
signature, and it has to fail closed: if data is missing or something breaks,
the answer must never be `ALLOW`.

## What it checks

| Check | Result when it fails |
| --- | --- |
| Authorization well formed per EIP-7702 (field bounds, `nonce < 2^64 − 1`, `y_parity ∈ {0,1}`, `1 ≤ r < n`, **low-s** per EIP-2) | `BLOCK` |
| Recovered authority = the account the user intends to delegate | `BLOCK` |
| `chain_id` = active chain (`chain_id = 0` is never `ALLOW`) | `BLOCK` / `WARN` |
| Signed nonce = current account nonce | `BLOCK` |
| Account code is empty or an existing delegation | `BLOCK` |
| Requested delegate is in the allowlist **for this chain** | `BLOCK` |
| `keccak256` of the delegate's **runtime bytecode** matches the allowlisted codehash | `BLOCK` |
| *(unreleased S1.1c)* Delegate is an upgradeable proxy/beacon: pointer mutable, implementation not verified, or proxy facts missing | `BLOCK` (frozen + verified: at most `WARN`) |
| *(v1.7 S1.2)* Delegate runtime has `DELEGATECALL` / `CALLCODE` to a target that is not a constant in the bytecode, or a constant target that does not pass the same check | `WARN` (dynamic) / `BLOCK` (unverified constant) |
| *(v1.7 S1.3)* Account storage left by a previous delegation: foreign owner or EIP-1967 slot already set; any non-empty storage with a different delegate | `BLOCK` / `WARN` |
| *(v1.7 S1.3)* Delegate with an initializer on an uninitialized account, without `initialize` in the same transaction | `BLOCK` (same tx: `WARN`) |
| Missing context (nonce, code, bytecode, chain, storage root) | `WARN` — never `ALLOW` |
| Any internal error, unreadable allowlist, malformed request | `BLOCK` (fail-closed) |

The final verdict is the most severe signal.

### Allowlist bound to bytecode

Every allowlist entry binds three values: `chain_id`, delegate `address` and
`codehash`, where the codehash is keccak256 of the **runtime** bytecode (what
`eth_getCode` / `EXTCODEHASH` return) — not of the address, the source, the
creation bytecode or the `0xef0100…` delegation indicator. WalletGuard
computes the hash itself from the bytecode passed in the request; a codehash
asserted by the caller is not accepted. Same address with different bytecode
is `BLOCK`.

The **operational** allowlist (`walletguard/data/delegates_allowlist.json`) is
intentionally **empty**: no delegate has been verified for a real network.
A separate demo allowlist contains one entry, used only on the local chain:

| | |
| --- | --- |
| Contract | `MarkerDelegate` (`demo_e2e/MarkerDelegate.sol`, harmless: a counter and an event) |
| Chain | 31337 (local Anvil) |
| Address | `0x5FbDB2315678afecb367f032d93F642f64180aa3` |
| Codehash | `0x0b68413b34c39cfc1e57fea2ad9fe5581e07a013d1bb08c4156632a4a16ed8b9` |

Evidence: the runtime bytecode (150 bytes) is extracted from the versioned
creation bytecode; on Anvil 1.7.1 (`--hardfork prague`) `eth_getCode` matches
it byte for byte, and keccak256(`eth_getCode`) equals `eth_getProof.codeHash`.
A stored hash alone does not prove what is on-chain now: the demo re-reads
`eth_getCode` on every run (phase 0). No real network was checked.

## Quick start

```
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[test]"
.venv/bin/python -m pytest -q
```

Expected on `main`: `284 passed, 2 skipped` without Foundry (the two
end-to-end tests are skipped), `286 passed` with Foundry ≥ 1.5.0 on the `PATH`
(v1.5.0: 249 / 251).

Stress test (5,000 corrupted requests per run, fixed seed, about 2.5 min):
`python stress/stress_5000.py` — result in `stress/risultato_stress.json`.

### One command: PASS / FAIL

```
.venv/bin/python verify.py
```

Runs the offline tests and, if Foundry is installed, both end-to-end demos
on a local Anvil chain, then prints a single `PASS` or `FAIL` line (exit
code 0 only on `PASS`). `--require-e2e` makes a missing Foundry a `FAIL`;
that is how CI runs it on every push (see `.github/workflows/verify.yml`,
Foundry pinned to 1.7.1).

## Local demo (Anvil, Prague)

```
.venv/bin/python demo_e2e/demo_7702.py
```

Requires Foundry (`anvil`, `cast`; verified with 1.7.1). The script starts its
own Anvil on `127.0.0.1`, no fork, no external RPC, test-only keys, an
unfunded fictitious account. A simulated wallet asks WalletGuard before
signing and before sending:

- delegation to an unapproved delegate → `BLOCK`, no signature produced;
- the same authorization already signed → `BLOCK` before broadcast;
- **control branch without the guard** (on a reverted snapshot): the EVM
  really applies the delegation — so the block is meaningful;
- malformed tuples (high-s, `y_parity = 2`, `r = 0`, `s = 0`, `r ≥ n`,
  `nonce = 2^64 − 1`) → `BLOCK`, and the EVM skips them too;
- verified delegate with matching codehash → `ALLOW`, delegation applied.

Last run: `TUTTE LE VERIFICHE OK (27/27)` — full output in
`demo_e2e/output_demo.txt`, structured result in `demo_e2e/risultato_demo.json`.

## RPC guard (v1.5)

```
.venv/bin/python -m walletguard.rpc_guard --upstream http://127.0.0.1:8545 \
    --port 8546 --demo-allowlist --conto 0x<protected account> --log guard.jsonl
```

Point the wallet's RPC at `http://127.0.0.1:8546` instead of the node.

| Wallet request | Guard |
| --- | --- |
| `eth_sendRawTransaction`, **type 0x04** | decodes the authorization list, reads chain, authority nonce/code and delegate bytecode from the node, analyzes every tuple; forwards **only if all are `ALLOW`**, otherwise returns JSON-RPC error `-32003` with the reasons |
| `eth_sendRawTransaction`, other types | forwarded |
| `eth_sendTransaction` with `authorizationList` | rejected (the node would sign; the guard cannot check the signature first) |
| other `eth_*`, `net_*`, `web3_*` | forwarded |
| anything else (`anvil_*`, `evm_*`, `debug_*`, `personal_*`, …) | rejected (e.g. `anvil_setCode` would bypass the guard) |

Fail-closed: `WARN` is rejected (no user to confirm inside the guard); an
undecodable transaction, bad sender signature, empty list, unreachable node or
internal error is rejected. `--conto` (repeatable) restricts which authorities
may delegate. Handles the EIP-7702 nonce rule for self-sponsored transactions
(authority = sender → signed nonce = account nonce + 1) and several tuples from
the same authority in one list. Listens on `127.0.0.1` only and forwards only to
a local node.

End-to-end proof, `demo_e2e/demo_casello.py`: a real client (Foundry `cast`)
signs and sends through the guard to a local Anvil Prague node.

- unapproved delegate → the wallet gets `WalletGuard BLOCK`; no new block,
  sponsor nonce and account code unchanged;
- **control branch** (same transaction sent straight to the node, on a
  reverted snapshot): the delegation is really applied;
- verified delegate (chain + address + codehash) → forwarded, mined, applied;
- same delegation signed by a non-protected account → `BLOCK`;
- plain transaction → forwarded; `anvil_setCode`, `evm_snapshot`,
  `eth_sendTransaction` with `authorizationList` → rejected;
- decision log written.

Last run: `TUTTE LE VERIFICHE OK (17/17)`, result in
`demo_e2e/risultato_casello.json`.

Limits: it blocks **before broadcast, not before signing** (the signature is
made inside the wallet); it trusts the node it forwards to; only EIP-7702
transactions are analyzed; tested with `cast`, not yet with MetaMask or Rabby.

## v1.7 — who controls the account after signing?

![WalletGuard v1.7](docs/walletguard_v17_en.png)

*(Italian version: [docs/walletguard_v17_it.png](docs/walletguard_v17_it.png).)*

S1.1c asks whether the code pointer can change. v1.7 asks a wider question:
**after this signature, who other than the owner can move the funds?**

**S1.2 — static ALLOW gate.** Suggested publicly by Carlos (Zealynx) on
Ethereum Magicians ([t/30651](https://ethereum-magicians.org/t/30651)).
Under EIP-7702 the delegate runs in the account's context: an EIP-1967
proxy reads its implementation from the *account's* storage, a beacon moves
upgrade authority to another contract, and a `DELEGATECALL` can take its
target from calldata or a registry, which no slot check sees. Rule, bytecode
only, no self-declared metadata: `ALLOW` only if the runtime has no
`DELEGATECALL` / `CALLCODE`, or every target is a constant in the bytecode
that passes the same check (allowlist + codehash, recursively, depth 3).
Anything else stays below `ALLOW` even when today's target is benign.
`CALLCODE` was not checked before; constant targets (including
`immutable`) are now accepted beyond the exact EIP-1167 pattern.

**S1.3 — leftover storage and front-runnable initialize (new).**

1. *Leftover storage.* Changing or revoking a delegation does **not** clear
   the account's storage. A clean, immutable, verified delegate still reads
   the owner, modules or EIP-1967 slots that earlier delegates wrote.
   WalletGuard checks the account's storage root (`eth_getProof`): empty
   trie → no leftovers; non-empty storage with a different delegate → never
   `ALLOW`, and `BLOCK` if a slot the new code reads holds a foreign
   address or an EIP-1967 slot is already set.
2. *Front-runnable initialize.* A delegate with an initializer on an
   uninitialized account: if `initialize` does not travel in the same
   transaction as the authorization, anyone can call it first and become
   the owner → `BLOCK`. In the same transaction → `WARN`, because a signed
   authorization is a bearer token.

Prior art: both risks are documented — the ethereum.org EIP-7702 page
(initialization front-running; storage is not cleared on re-delegation),
[ERC-7779](https://ercs.ethereum.org/ERCS/erc-7779) (storage management
across re-delegation) and the DelegProof analysis
([IACR ePrint 2026/2060](https://eprint.iacr.org/2026/2060)). What S1.3 adds
is a **pre-signature verdict** that enforces them on a concrete
authorization, plus a reproducible on-chain demo.

Renewing the delegation already in place gives no S1.3 signal (same code,
same storage). New optional context fields, read by whoever builds the
request: `delegate_targets`, `account_storage_root`, `account_storage`,
`init_call`. The RPC guard reads the storage root and slots from the node
by itself when the delegate code reads storage, and derives `init_call`
from a 0x04 transaction sent to the account itself.

**On-chain demo** (`demo_e2e/demo_residuo.py`, local Anvil, Prague, test
funds): a clean wallet (`CleanWallet`, allowlisted, no `DELEGATECALL`)
after a revoked malicious delegation, and on a fresh account without atomic
initialize. Without S1.3 the balance goes 10 → 0 ETH in both cases; with
WalletGuard v1.7 the authorization is blocked before broadcast and the
balance stays 10 ETH. Result: `TUTTO OK (4/4)`.

Verdict changes (intentional): a delegate that reads storage without a
storage root in the context goes from `ALLOW` to `WARN`; `CALLCODE` to a
dynamic target from `ALLOW` to `WARN`; a constant `DELEGATECALL` target
that is verified from `WARN` to `ALLOW`, and one that is not verified from
`WARN` to `BLOCK`.

Limits: the static analysis follows straight-line code only, so a target or
slot passed through an internal function is treated as unknown (extra
`WARN` possible, never `ALLOW`); computed slots (mappings, namespaced
storage with offsets) are covered only by the generic non-empty-storage
`WARN`; initializers are recognised from a list of known signatures, and a
protected `initialize` still gets `BLOCK` if it is not atomic.

## Request format

```json
{
  "type": "eip7702_authorization",
  "intended_eoa": "0x…",
  "authorization": {"chain_id": 31337, "delegate": "0x…", "nonce": 7,
                    "y_parity": 0, "r": "0x…", "s": "0x…"},
  "context": {"active_chain_id": 31337,
              "authority_current_nonce": 7,
              "authority_current_code": "empty",
              "delegate_code": "0x6080…"}
}
```

`authority_current_code` is `"empty"`, `"other"` or `{"delegation": "0x…"}`.
An unsigned request (no `y_parity`, `r`, `s`) is the pre-signature case.

## Open items

- Blocking **before signing** inside a real wallet (the RPC guard blocks
  before broadcast). Not verified whether MetaMask Snaps can intercept
  EIP-7702 signatures today.
- RPC guard tested with `cast` only; MetaMask / Rabby on a custom RPC not
  yet tried.
- Revocation (delegation to the zero address) is treated as an unlisted
  delegate (`BLOCK`). Note (v1.7): revocation clears the code, not the
  storage — see S1.3.
- Other request types (ERC-20 approvals, Permit/Permit2, `eth_sign`, EIP-712,
  dApp origin) are **stubs** that always return `WARN`.
- The analyzer judges the **identity** of the delegate code, not its
  behaviour: an allowlisted delegate is *known*, not *safe*.
- Unreleased S1.1c: an upgradeable proxy/beacon delegate never gets `ALLOW`;
  frozen upgrade + verified implementation gives at most `WARN`. A `WARN` can
  be overridden by the user in a wallet integration (confirmation required);
  the RPC guard rejects every `WARN`. Proxy facts
  are supplied by the request builder; the RPC guard does not fetch them yet,
  so it rejects recognised proxies (fail-closed). See `FINDING.md`.

## Project layout

```
walletguard/            analyzer, EIP-7702 detector, input validation, data,
                        rpc_guard.py (v1.5)
demo_e2e/               local Anvil demos (wallet hooks, RPC guard) and the
                        MarkerDelegate contract
tests/                  318 offline tests + 3 end-to-end tests (main)
docs/                   v1.7 graphics (English and Italian)
stress/                 reproducible 5,000-case stress test
estensioni/pin_policy/  separate prototype (migrated-account policy, monitor);
                        not part of the core, see its LEGGIMI.md
verify.py               one-command PASS / FAIL (tests + both Anvil demos)
LEGGIMI_it.md           full Italian notes and per-version changelog
```

## Related

- `eip7702-auth-vectors` — test vectors for EIP-7702 authorization tuples,
  confirmed on a local Prague node (to be published).
- [eip7702-eoa-lab](https://github.com/francodoneddu-ctrl/eip7702-eoa-lab) —
  the earlier lab this work started from.

## License

MIT — see `LICENSE`.
