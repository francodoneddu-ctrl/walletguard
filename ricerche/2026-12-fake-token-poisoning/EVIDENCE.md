# Unlabeled fake-token poisoning dispatcher on Ethereum mainnet (Dec 2026)

Reporter: Francesco Doneddu (solidity.verify@icloud.com). First seen via a public X post by @tracefast_xyz (1 Dec 2026); bytecode and token data read by us from a public node on 7 Dec 2026.

## Summary

Dispatcher contract `0x0c1dc820851db6cc178c46766e6f942753c56382` (unverified, solc 0.8.24, ~1,330 transactions, created ~2 Dec 2026 by EOA `0x6a20d065c26BfEf7a33892cfA6a633812453c13c`, creation tx `0xb6aaa411f187fed306a95a23995cf78fa2dafffb05f4cd5429b389ee0cce400d`). No public label on Etherscan as of 7 Dec 2026.

Not EIP-7702: the operators checked are plain EOAs with no delegation. This is classic fake-token address poisoning.

## What the bytecode does

- Owner hard-coded as `0x6a20d065…c13c`. Three owner-only functions manage an operator allow-list (selectors `0x9870d7fe` add, `0xac8a584a` remove, `0x6d70f7ae` query).
- Fallback: callable only by an allowed operator, and only when the calldata starts with `0xa9059cbb` (the ERC-20 `transfer` selector), so explorers display the call as "Transfer".
- The payload carries up to 6 entries. Each picks one of six hard-coded token contracts by index and forwards a call to it, so the fake tokens emit transfer events between look-alike addresses and victims.

## The six hard-coded fake tokens (names use homoglyphs and spaces)

| Contract | name() / symbol() | Imitates |
|---|---|---|
| 0xb19fdb1203a2b8d8336932379ac566265dd08f0d | "U S DΤ" (Greek Tau) | USDT |
| 0xbc5532ff5a150bcf77f3a687c902fb658112f9dc | "U S DC" | USDC |
| 0xbe3131af49282f61914194ddd840b0f47a96062b | "W E ТН" (Cyrillic Т, Н) | WETH |
| 0x01a99ca22a492cf32f0a687a66cd98897c00c9f9 | "Р ΥUS D" (Cyrillic Р, Greek Υ) | PYUSD |
| 0xdf56b59bc6e8d15b867e2174972de12798f69b93 | "Х А Ut" (Cyrillic Х, А) | XAUt |
| 0x32690377b389bd9f83f57213cbf3ae4113c843cb | "Е Τ Н" (Cyrillic Е, Greek Τ) | ETH |

All six share near-identical runtime bytecode (1,986–1,998 hex chars, same prefix).

## Status on Etherscan (checked 7 Dec 2026)

- The six tokens are already flagged: five as "Phish / Hack" (fake token), the fake USDC as "Suspicious" (impersonating a well-known cryptocurrency).
- Not labeled: the dispatcher `0x0c1dc820851db6cc178c46766e6f942753c56382`, its owner `0x6a20d065c26BfEf7a33892cfA6a633812453c13c` and the four operators.

## Operators and sample transactions

Operators seen calling the dispatcher (plain EOAs, no EIP-7702 delegation on the one checked):
`0x63f77fAa5EeFCA6Aa443ffbfE1FDE2A124DB6D56`, `0x322c2cD23d41e22DD53F557E083c35Fdc71DD148`, `0xd6705DB6d7dD40760c66E4b465D628B0B2A85d25`, `0x9Ec1Ffb355782E9B47e2779C5ea77A40116407c8`.

Sample calls (block 26,547,452, 3 Dec 2026 05:14:59 UTC), all shown by explorers as "Transfer":
- `0x4e36316cf71910d95206f6de405e3ff14df3ce1704e30540e83f045e111bd3d0`
- `0xd540e71f17475e7516c0485f34dc06ff8bef680bdc8c784ffe84d1537c2b930c`
- `0x79b38772e8362ae8cbd944d385de2e41124bfee1361264f7e87493d3588b2d3b`
- `0xb51c61fccdcb8df2af246e21e6ad5e98a5279b79c0e59186e784ee134c259566`

Last activity seen on the dispatcher: 3 Dec 2026, 05:14 UTC.

## Requested action

Label the dispatcher, its owner and the four operators as address-poisoning infrastructure. The fake tokens are already flagged.
