# Unlabeled EIP-7702 address-poisoning infrastructure on Ethereum mainnet

Reporter: Francesco Doneddu (solidity.verify@icloud.com) — independent security researcher, author of WalletGuard (https://github.com/francodoneddu-ctrl/walletguard).
Data: census of all EIP-7702 authorizations in blocks 26,515,053 – 26,565,452 (about 7 days, ending 5 Dec 2026), read-only, from a public node. Current state read on 6 Dec 2026.

## Summary

Two delegate contracts, not labeled on Etherscan at the time of writing, are used by 26,687 freshly created accounts that perform address poisoning. Each contract only executes calls requested by one hard-coded controller address. The delegated accounts are vanity look-alikes of real counterparties of the victims: minutes after a victim sends funds to a real address, a look-alike account delegated to one of these contracts sends the victim a dust amount, so that the look-alike appears in the victim's history.

| Delegate contract | Accounts delegated (6 Dec 2026) | Controller (hard-coded) | Deployed |
|---|---:|---|---|
| 0x7bafbC8C81159fDdF5e1b825D7BA88de0007E40a | 22,522 | 0xe23d4c395C0aC388D7CE06F3BD12EBEe0b684F9E | ~11 days before 6 Dec 2026 |
| 0x0BcbfF74764Ca86325F0A3aCfC3deD47F2e7f9BE | 4,165 | 0xC501653e08F0155f56E1E14E2868a921267F3438 (itself delegated to the same contract) | ~6 days before 6 Dec 2026 |

The same pattern (batch executor gated to one address, thousands of zero-balance delegated accounts) is already labeled on Etherscan for other contracts, e.g. 0xe6B97aA1490c93c28A14D86C13C9dc9c950643ed ("Poisoner", Fake_Phishing2114928) and 0xC43B6C6a43e5760A756a67756b2155C7fA735310 (Fake_Phishing3106597).

## Evidence 1 — 0x7bafbC8C81159fDdF5e1b825D7BA88de0007E40a

Victim: 0x58d78a0B66224A5A673630bbd194C44952C1E694 (active account, tens of ETH per day).

| Time (UTC, 5 Dec 2026) | Event |
|---|---|
| 11:23:47 | Victim sends 0.45983804 ETH to its real counterparty **0xe0EfF25a**2ac295Fff164b62c46142c18F7**0884E4** |
| 11:29 | Look-alike **0xE0Ef7fF2**2b458a5070eE77515367e74a87**0884E4** sends dust to the victim |
| 11:43:23 | Look-alike **0xe0eF1828**B87EfE7f696370DCD57bF931ee**0884E4** — delegated to 0x7bafbC8C…E40a — sends dust (~0.000001 ETH) to the victim, tx 0xd8e81bd04f30a185883e0bda4c31b99034b8de063229a3f16387201ba467b64e |

Another delegated account with the same prefix/suffix: 0xe0Ef2fC4Db4366DbD12FA387B879Df9B850884e4.

## Evidence 2 — 0x0BcbfF74764Ca86325F0A3aCfC3deD47F2e7f9BE

Victim: 0x634e3C53a4e6494Ff1A079BAa82b59e4239434f1.

| Time (UTC, 3 Dec 2026) | Event |
|---|---|
| 04:55:35 | Victim sends 3.033644 ETH to its real counterparty **0xf104**473EC4166E22F5Ad55aCA9aa9f5Ebc37**C53c** |
| 04:57:23 | Look-alike **0xF104**c0F55e18A83B5cDe5fBd4171716EB659**C53c** — delegated to 0x0BcbfF74…f9BE — sends **0.000003033** ETH (the same digits as the real amount) to the victim; the dust is routed from the controller 0xC501653e…3438 |
| 06:38:23 | Victim sends 1.56582 ETH to the real counterparty |
| 06:41:11 | The same look-alike sends **0.000001565** ETH to the victim |

## How the controller gating was established

Runtime bytecode of both delegates (unverified): a single batch-execution entry point that reverts unless `msg.sender` equals the hard-coded controller, then performs caller-supplied CALLs. Zero balance, no source code published. Method and census script: https://github.com/francodoneddu-ctrl/walletguard (detector S1.1c) — census tool available on request.

## Requested action

Label both delegate contracts and both controllers as address-poisoning infrastructure. A list of the 26,687 delegated accounts (CSV) is available on request.
