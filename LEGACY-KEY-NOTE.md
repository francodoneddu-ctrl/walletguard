# EIP-7702 and auth migrations: the legacy-key problem

*Technical note — WalletGuard project — December 2026 (revised 4 Dec 2026)*
*Author: Francesco Doneddu (solidity.verify@icloud.com)*

## Versions this note refers to

| Version | Commit | State |
|---|---|---|
| v1.4.0 | `ca8c962` (code), `b795fb7` (+ `verify.py` and CI) | 204 passed, 1 skipped offline |
| v1.5.0 (RPC guard) | `8ae3c56` | 249 passed, 2 skipped offline |
| unreleased (proposed v1.6.0) | `main` after this revision | S1.1c for proxy delegates; 284 passed, 2 skipped offline, 286 passed with Foundry 1.7.1 |

"Version" means the version declared in `pyproject.toml` at that commit.
No release tags exist yet; they will be created only after the declared
version matches the code being tagged.

## Why this note

Recent US government guidance asks organisations to inventory their
cryptographic dependencies and plan a migration to post-quantum standards
(NSA press release of 2 December 2026; NIST IR 8547). Several wallet teams
present EIP-7702 as a path to stronger authentication (passkeys, multi-key
schemes, and eventually post-quantum signatures) implemented in the delegate
contract.

This note describes one structural limit of that path and what can be tested
today. It does **not** claim that any wallet is broken, it does **not** claim
that ECDSA/secp256k1 has been broken (the NSA release names no algorithm), and
WalletGuard is **not** a protection against quantum attacks.

## The limit

An EIP-7702 delegation does not retire the account's original key.

1. Every 7702 authorization tuple is signed with the EOA's secp256k1 key
   (`ecrecover` over `keccak(0x05 || rlp([chain_id, address, nonce]))`).
2. After delegation the same key can still sign ordinary transactions from the
   account and a **new authorization** that re-delegates the account to any
   other code, or clears the delegation (delegation to the zero address).
3. Any stronger authentication implemented in the delegate therefore sits *on
   top of* the legacy key, not in place of it.

ethereum.org states that the EOA's private key retains full control over the
account after delegation (roadmap page on EIP-7702).

## Current vulnerability vs. future post-quantum risk

These are different things and must not be confused.

**Reproducible today (implementation and policy level)**

| Item | Where | Status |
|---|---|---|
| Upgradeable proxy/beacon delegate: the allowlisted stub codehash does not bind the executed logic | `FINDING.md` | fixed in `main` by S1.1c (unreleased): a mutable pointer never gets `ALLOW` |
| Re-delegation from an approved delegate to another approved delegate | `eip7702.py`, current-code check | core gives `WARN`: in a wallet integration the user can confirm and proceed; the RPC guard rejects it. Stricter rule available only in the separate extension `estensioni/pin_policy/` (P1 → `BLOCK`) |
| `chain_id = 0` with an approved delegate | `eip7702.py`, S1.1b | core gives `WARN`; extension P2 gives `BLOCK` on a migrated account |

**Future risk of a post-quantum migration (protocol level)**

If the legacy key is ever compromised — by theft today, or by a future
cryptanalytic capability — its holder can re-delegate the account to a sweeper
contract from any wallet or node. No pre-signing check can stop that, because
the request never passes through it. An account that has signed a 7702
authorization has, by doing so, exposed its public key (it is recoverable from
the signature). Whether and when ECDSA becomes breakable is **not** established
by any public source cited here.

## What WalletGuard can and cannot do

| Can | Cannot |
|---|---|
| Refuse, on the honest signing path (wallet hook or RPC guard), any authorization whose delegate is not allowlisted, has the wrong codehash, or is a mutable proxy | Stop a compromised legacy key that signs and broadcasts elsewhere |
| With the separate `pin_policy` extension: refuse any change of delegation on an account declared as migrated (P1/P2) — **only for requests that go through the configured wallet or guard** | Disable the legacy key |
| With the separate monitor W1: alert **after** the on-chain delegation has changed or been cleared | Prevent the change by itself |

## Protocol-level work (not live)

- **EIP-7851** (Code-Controlled EOA Delegation), status *Draft*: adds an
  ECDSA-disabled delegation prefix `0xef0101` and a self-only instruction so
  that wallet code can permanently disable the residual protocol-level ECDSA
  authority. Contracts that verify ECDSA signatures directly (e.g. `permit`)
  are not covered.
- **EIP-8151** (Account Code Restricted ecRecover), status *Draft*: `ecrecover`
  returns an address only if its code is empty or exactly an EIP-7702
  delegation indicator.

Neither is live on Ethereum mainnet as of December 2026.

## What can be tested today

| # | Question | Why it matters |
|---|---|---|
| 1 | Can the legacy key still sign a re-delegation to arbitrary code? | Expected: yes, at protocol level. The question is what else stops it. |
| 2 | Does the wallet or signing policy refuse any type-4 authorization whose target is not the approved delegate? | The only control in front of the legacy key on the honest signing path. |
| 3 | Is a re-delegation away from the approved delegate detected and alerted after the fact? | Detection is the fallback when prevention is bypassed. |
| 4 | Are `chain_id = 0` authorizations ever produced? | They are valid on every EVM chain and widen the replay surface. |
| 5 | Does the new delegate read storage left by a previous delegate safely? | Re-delegation keeps the account's storage; collisions can corrupt state. |
| 6 | Is the approved delegate itself upgradeable? | A fixed codehash does not guarantee fixed logic (`FINDING.md`, S1.1c). |

Points 1–4 and 6 have offline tests in this repository
(`tests/test_v16_s11c_proxy.py`, `estensioni/pin_policy/test_pin_policy.py`);
point 5 is checked case by case on a local Prague chain during a review.

## References

- EIP-7702, Set EOA account code — https://eips.ethereum.org/EIPS/eip-7702
- EIP-7851 (Draft) — https://eips.ethereum.org/EIPS/eip-7851
- EIP-8151 (Draft) — https://eips.ethereum.org/EIPS/eip-8151
- ethereum.org, Pectra: EIP-7702 — https://ethereum.org/roadmap/pectra/7702/
- NSA press release, 2 December 2026 — https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards — https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography
- NIST PQC standards (FIPS 203, 204, 205) — https://csrc.nist.gov/projects/post-quantum-cryptography
- Related work: M. S. Kiraz, S. Kardas, *Post-Quantum Migration for Bitcoin and
  Ethereum: Hidden-Key Proofs, Finalization, and Enforcement*, IACR ePrint
  2026/352. (An earlier revision of this note attributed the EIP-7702 point to
  this paper; that attribution could not be re-verified on the full text, so it
  has been removed.)

## Contact

Scoped reviews of EIP-7702 authorization flows and signing policies:
Francesco Doneddu — solidity.verify@icloud.com
Repository: https://github.com/francodoneddu-ctrl/walletguard
