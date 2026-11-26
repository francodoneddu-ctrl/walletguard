# WalletGuard

[![verify](https://github.com/francodoneddu-ctrl/walletguard/actions/workflows/verify.yml/badge.svg)](https://github.com/francodoneddu-ctrl/walletguard/actions/workflows/verify.yml)

A defensive, **offline** analyzer for EIP-7702 authorization requests. It
looks at an authorization **before** it is signed or broadcast and returns a
verdict — `ALLOW`, `WARN` or `BLOCK` — with the reasons.

> **Status:** research demonstrator, v1.4.0. Not a product, not a wallet, not
> audited. 204 tests pass offline (205 with Foundry); the local Anvil demo
> passes 27/27 checks. See [Open items](#open-items) for what is **not** done.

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
| Missing context (nonce, code, bytecode, chain) | `WARN` — never `ALLOW` |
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

Expected: `204 passed, 1 skipped` without Foundry (the end-to-end test is
skipped), `205 passed` with Foundry ≥ 1.5.0 on the `PATH`.

### One command: PASS / FAIL

```
.venv/bin/python verify.py
```

Runs the offline tests and, if Foundry is installed, the end-to-end demo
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

- Integration with a real wallet (blocking before signing or sending).
- Other request types (ERC-20 approvals, Permit/Permit2, `eth_sign`, EIP-712,
  dApp origin) are **stubs** that always return `WARN`.
- The analyzer judges the **identity** of the delegate code, not its
  behaviour: an allowlisted delegate is *known*, not *safe*.

## Project layout

```
walletguard/            analyzer, EIP-7702 detector, input validation, data
demo_e2e/               local Anvil demo and the MarkerDelegate contract
tests/                  204 offline tests + 1 end-to-end test
verify.py               one-command PASS / FAIL (tests + Anvil demo)
LEGGIMI_it.md           full Italian notes and per-version changelog
```

## Related

- `eip7702-auth-vectors` — test vectors for EIP-7702 authorization tuples,
  confirmed on a local Prague node (to be published).
- [eip7702-eoa-lab](https://github.com/francodoneddu-ctrl/eip7702-eoa-lab) —
  the earlier lab this work started from.

## License

MIT — see `LICENSE`.
