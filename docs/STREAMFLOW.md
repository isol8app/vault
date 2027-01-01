# Streamflow claims

Claiming unlocked tokens from a Streamflow vesting or lock contract whose recipient is an isol8 vault. **Only claiming:** creating, cancelling, topping up or transferring contracts isn't supported, and the vault refuses those instructions.

**Why:** unless the sender paid for auto-claim, only the recipient can claim. For a vault that had meant tokens stuck until the recovery phrase went into a hot wallet.

## The transaction

`[AdvanceNonceAccount] [SetComputeUnitLimit, SetComputeUnitPrice] CreateIdempotent withdraw`, a legacy message signed by the vault alone, durable or quick.

`withdraw` on `strmRqUCoQUgGUan5YhzUZa6KqdzwX5L6FpUxfmKg5m`, from Streamflow's js-sdk (`withdrawStreamInstruction`) and Rust SDK (`Withdraw`). Data: `b712469c946da122`, `u64::MAX` ("everything unlocked"), 10 zero bytes. Accounts: authority, recipient, recipient's tokens, contract, escrow, Streamflow's treasury and its tokens, partner and its tokens, mint, token program.

## What the vault checks

Implemented in `protocol/src/acceptance.ts` and `Acceptance.kt`; cases in `protocol/vectors/claims.json`.
- The data is exactly the claim-all form. No other Streamflow instruction, no partial amount.
- Exactly 11 accounts (so no transfer-hook tokens).
- Authority and recipient are both the vault, and the tokens go to the vault's own associated token account.
- The contract, escrow and partner aren't the vault or that token account.
- The treasury is Streamflow's, and both fee accounts are the associated token accounts of the treasury and the partner.
- It stands alone: next to it only the nonce advance, the compute budget, and opening the vault's own account for that token.

## What it can't check

- **The amount.** It isn't in the transaction, and the vault is offline. The review screen says so; the dashboard shows what a simulation returned.
- **The contract.** It shows the address. A wrong one makes the transaction fail on chain.
- **Streamflow's program.** As with Jupiter, the vault's signature is passed to a program others can upgrade. The rules limit which accounts are named, not what a malicious upgrade would do with them.
