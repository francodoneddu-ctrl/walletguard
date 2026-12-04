# Boundary case: WalletGuard v1.4 and upgradeable beacon/proxy delegates (EIP-7702)

**Author:** Francesco Doneddu
**Component:** WalletGuard v1.4 — EIP-7702 delegate allowlist (`walletguard/detectors/eip7702.py`)
**Status:** documented boundary of v1.4/v1.5, reproducible locally. **Addressed (unreleased, proposed v1.6.0) by signal S1.1c** — see "Resolution" below.
**Scope:** local chain, test funds, author-owned target. No real wallet, no third party.

## TL;DR

WalletGuard v1.4 admits an EIP-7702 delegate when its address, chain and the
**keccak256 of its runtime bytecode** match an allowlist entry. That check
binds *code identity*. When the delegate is an **upgradeable beacon/proxy**,
its runtime bytecode is a forwarding stub that does **not** change when the
implementation behind it changes. The codehash therefore stays constant while
the reachable logic can be replaced — after the authorization has been signed.

Consequence: the v1.4 verdict is **identical (ALLOW)** whether the beacon
points to a benign or to a malicious implementation. The guard is blind to the
upgrade.

This is not a concealed defect: the detector explicitly states that judging the
*execution* of the delegate code is out of scope for v1 and deferred to phase 2
(simulation). The point of this note is to show that a *code-identity* allowlist
is structurally blind to upgradeable proxies, to make the case reproducible, and
to propose the signal that closes the gap.

## Background

Under EIP-7702, an EOA can set its code to a delegation pointing at a contract.
WalletGuard v1.4 analyses the authorization **before signing** and, for the
requested delegate, verifies (`_check_requested_delegate`):

1. the delegate address is in the allowlist;
2. there is an allowlist entry for the active chain;
3. `keccak256(delegate_runtime_bytecode)` equals the stored codehash.

The codehash is computed by WalletGuard itself from the runtime bytecode passed
in the request context (`delegate_code`, i.e. `eth_getCode`). The detector's own
documentation is explicit:

> the EXECUTION of the delegate code is NOT judged here, it requires simulation
> (phase 2). An allowlisted delegate is "known", not "safe".

## The boundary case

Let the 7702 delegate be an **EIP-1967 beacon proxy**. Its runtime bytecode
reads the implementation address from a storage slot (or from a beacon contract)
and `DELEGATECALL`s into it. That runtime:

- does **not** contain the implementation address;
- is **invariant** when the beacon owner upgrades the implementation.

So `keccak256(delegate_runtime)` is the same before and after an upgrade — and
that hash is the only thing the v1.4 code-identity check inspects.

The flaw is **not** "the current implementation is malicious". It is that the
implementation pointer is **mutable**. Checking the current implementation does
not close the risk, because the beacon can upgrade it again after the user has
signed.

## Reproduction (offline, Python)

The repository folder `WalletGuard-Proxy-Test/` builds, for the same beacon
delegate, two 7702 authorizations that are identical to v1.4 (same
`delegate_code`, same codehash), differing only in the live implementation
behind the beacon, and runs the published analyzer.

```
export WALLETGUARD_SRC=/path/to/walletguard     # the published v1.4/v1.5 repo
python3 prova.py
```

Observed output (verbatim):

```
-- WalletGuard v1.4 (published verdict) --
  Beacon with benign implementation : ALLOW
  Beacon with MALICIOUS implementation: ALLOW
  Identical verdicts: True  (ALLOW = ALLOW)

-- Corrective signal S1.1c (pointer mutability) --
  BLOCK — EIP-1967 beacon delegate with UPGRADEABLE implementation pointer:
  the stub codehash does not bind the executed logic, which can change after
  signing. A code-identity allowlist is not binding over time.
```

Beacon runtime codehash (constant across both cases):
`0x1138a0303f658bc37e542ef0861eadd283fe2f23befadf17b9830ddb32d5640e`.

## On-chain proof of impact

`WalletGuard-Proxy-Test/onchain_anvil/` provides minimal, dependency-free
contracts (an upgradeable `Beacon`, a `BeaconProxy`, a benign and a malicious
implementation) and the exact Anvil/`cast` steps showing that, with the 7702
delegation already active toward the proxy, upgrading the beacon to the
malicious implementation lets a later call **sweep the EOA's test funds with no
new signature**. The proxy's runtime codehash — the only value v1.4 inspects —
is identical before and after the upgrade.

## Why checking the current implementation is not enough

A natural "fix" is: resolve the beacon's current implementation and require it to
be allowlisted too. That is insufficient. Between the signature and any later
call, the beacon owner can upgrade the implementation again. An allowlist that
snapshots the implementation at analysis time is invalidated one block later,
without the user signing anything.

## Proposed fix — signal S1.1c (pointer mutability)

Judge the **mutability of the pointer**, not the current behaviour (behaviour
still needs phase-2 simulation). From proxy metadata resolved on-chain by the
request builder (EIP-1967 slots, admin/owner):

- delegate is not a proxy → no signal;
- delegate is a proxy with an **upgradeable** pointer (admin/owner ≠ 0) →
  **BLOCK**: the code-identity allowlist is not binding over time;
- delegate is a proxy whose upgrade was **renounced** (admin = 0) but whose
  current implementation is **not** allowlisted → **BLOCK**;
- delegate is a proxy whose upgrade was renounced **and** whose current
  implementation is allowlisted → **WARN** (admissible only because the pointer
  is frozen and verified).

Fail-closed: missing or malformed proxy metadata → WARN, never ALLOW.
A reference implementation was in `s11c_proxy_mutabile.py` (outside this repository).

## Resolution (unreleased, proposed v1.6.0)

S1.1c is implemented in `walletguard/detectors/proxy_7702.py` and called from
`_check_requested_delegate` (`walletguard/detectors/eip7702.py`) only after the
delegate's codehash has matched the allowlist. It is **more conservative** than
the proposal above: missing or malformed proxy metadata now gives **BLOCK**,
not WARN, because a recognised upgradeable proxy is mutable by construction
until shown otherwise.

| Delegate | Condition | Verdict |
|---|---|---|
| no `DELEGATECALL` (direct delegate) | — | unchanged (no S1.1c signal) |
| EIP-1967 / beacon / transparent proxy | proxy metadata missing or malformed | BLOCK |
| same | any upgrade authority ≠ zero, or none declared | BLOCK |
| same | implementation not allowlisted, codehash mismatch or code missing | BLOCK |
| same | implementation itself upgradeable (UUPS / beacon) | BLOCK |
| same | all upgrade authorities = zero **and** implementation verified | **WARN** (never ALLOW) |
| EIP-1167 minimal proxy (pointer in bytecode) | implementation verified | no signal |
| other code with `DELEGATECALL` | pattern not recognised | WARN |

Tests: `tests/test_v16_s11c_proxy.py` (29 tests) on runtime bytecode compiled
from OpenZeppelin Contracts 5.1.0 (`tests/fixtures/proxy_runtime.json`), including
the case of this finding: same stub codehash, benign or malicious implementation
→ both BLOCK. Removing the S1.1c call makes 20 of those tests fail.

How a `WARN` is handled depends on the integration: in a wallet hook the user
can confirm and proceed (see `demo_e2e/demo_7702.py`); the RPC guard rejects
every `WARN` (`walletguard/rpc_guard.py`). So `WARN` is not a block for a
wallet user.

What the code verifies and what it trusts:

| Verified by the code (on the data it receives) | Supplied by the request, not verifiable offline |
|---|---|
| keccak of the delegate bytecode = allowlisted codehash | that this bytecode is really deployed at the delegate address |
| bytecode class (`DELEGATECALL`, EIP-1967 slots, `implementation()` selector, EIP-1167 layout) | that the declared implementation is really the one in the proxy slot or returned by the beacon |
| implementation allowlisted and keccak of its bytecode matches | that the implementation bytecode is really deployed at that address |
| EIP-1167: embedded address = declared implementation | the real on-chain values of admin / beacon owner |
| implementation has no upgrade mechanism of its own; declared upgrade authorities are all zero | |

Remaining limits: proxy facts (implementation, admin, beacon owner) are supplied
by the request builder, so a builder that lies about "admin = 0" can at most get
WARN — which a wallet user can still confirm; the v1.5 RPC guard does not yet fetch those facts, so it rejects recognised
proxies (fail-closed); detection is static and does not cover proxies that
change logic without `DELEGATECALL`.

## Framing

This is a boundary of the v1 design, which v1.4 declares (execution deferred to
phase-2 simulation). The contribution is to show, reproducibly, that a
code-identity allowlist does not cover upgradeable proxy/beacon delegates, and
to add the mutability signal that closes it before full simulation is available.

## References

- EIP-7702 — Set EOA account code.
- EIP-1967 — Standard proxy storage slots (implementation / admin / beacon).
- Pectra / EIP-7702 guidance on proxy delegation and interceptable
  initialization risks (ethereum.org).
- USENIX Security '26 — research documenting real-world EIP-7702 abuse cases.
