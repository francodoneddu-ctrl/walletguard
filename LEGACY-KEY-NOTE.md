# EIP-7702 and auth migrations: the legacy-key problem

*Technical note — WalletGuard project — December 2026*
*Author: Francesco Doneddu (solidity.verify@icloud.com)*

## Why this note

Recent US government and industry guidance asks organisations to prepare the
migration of cryptographic systems towards post-quantum standards. Several
wallet teams present EIP-7702 as a path to stronger authentication (passkeys,
multi-key schemes, and eventually post-quantum signatures) implemented in the
delegate contract.

This note describes one structural limit of that path, and what can be tested
today. It does **not** claim that any wallet is broken, and it does **not**
claim that WalletGuard protects against a break of ECDSA.

## The limit

An EIP-7702 delegation does not retire the account's original key.

1. Every 7702 authorization tuple is signed with the EOA's secp256k1 ECDSA key.
2. After delegation, the same key can still sign ordinary transactions from the
   account and, crucially, a **new authorization** that re-delegates the account
   to any other code, or clears the delegation.
3. Any stronger authentication implemented in the delegate (passkeys,
   post-quantum signatures, multi-key policies) therefore sits *on top of* the
   legacy key, not in place of it.

Consequence: if the legacy key is ever compromised, by any means, an attacker
can re-delegate the account to a sweeper contract and bypass the new
authentication entirely. A migration that leaves the legacy key live is only
as strong as that key.

This is not a wallet bug; it is how EIP-7702 works. ethereum.org states it
plainly: the EOA's private key keeps full control after delegation, so a single
key can still bypass any signing policy implemented in the delegate.

The same limit is noted in the academic literature: Kiraz and Kardas observe
that EIP-7702 does not by itself create an irreversible post-quantum authority
switch, because the delegation authorization is still produced under the legacy
secp256k1 key, which can later authorize a different delegation
("Post-Quantum Migration for Bitcoin and Ethereum: Hidden-Key Proofs,
Finalization, and Enforcement", IACR ePrint 2026/352,
https://eprint.iacr.org/2026/352).

Protocol-level fixes are being designed but are not live. EIP-7851
("Code-Controlled EOA Delegation") would let a delegated EOA permanently disable
its residual ECDSA authority, and EIP-8151 would make `ecrecover` aware of that
deactivation. As of December 2026 both are Draft; neither is live on Ethereum
mainnet.

## What can be tested today

For a wallet or custody team planning an auth migration through EIP-7702:

| # | Question | Why it matters |
|---|----------|----------------|
| 1 | Can the legacy key still sign a re-delegation to arbitrary code? | Expected: yes, at protocol level. The question is what else stops it. |
| 2 | Does the wallet or signing policy refuse any type-4 authorization whose target is not the approved delegate? | This is the only control in front of the legacy key on the honest signing path. |
| 3 | Is a re-delegation away from the approved delegate detected and alerted after the fact? | Detection is the fallback when prevention is bypassed. |
| 4 | Are `chain_id = 0` authorizations ever produced? | They are valid on every EVM chain and widen the replay surface. |
| 5 | Does the new delegate read storage left by a previous delegate safely? | Re-delegation keeps the account's storage; collisions can corrupt state. |
| 6 | Is the approved delegate itself upgradeable? | A fixed codehash does not guarantee fixed logic (see FINDING.md). |

## Scope and honesty

- WalletGuard checks **what** is being signed before signing. It cannot help if
  the signing key itself is broken or stolen; no pre-signing check can.
- WalletGuard v1.4 does not yet include a dedicated test for points 1 and 3.
  This note defines the review scope; the tests are run case by case on a local
  Prague chain during an engagement.

## Contact

Scoped reviews of EIP-7702 authorization flows and signing policies:
Francesco Doneddu — solidity.verify@icloud.com
Repository: https://github.com/francodoneddu-ctrl/walletguard
