// Cases for "read first, sign second" (PROTOCOL.md §6.2). Swaps come from the recorded Jupiter builds.
import { toHex, utf8 } from "./bytes.ts";
import { WSOL_MINT } from "./acceptance.ts";
import { address, base58Encode } from "./base58.ts";
import { sha256 } from "./crypto.ts";
import type { Reread } from "./reread.ts";
import { TOKEN_2022_PROGRAM, TOKEN_PROGRAM, associatedTokenAddress, compileMessage, ix, type Instruction, type V1ConfigSpec } from "./solana.ts";
import { RECIPIENT, V1_CONFIG, VAULT, instructionsOf, loadFixture, type Fixture, type JupIx } from "./swapVectors.ts";

const hash = (s: string) => sha256(utf8(`isol8 reread vector: ${s}`));
const FIRST = hash("first blockhash");
const SECOND = hash("second blockhash");

/** Jupiter's data: 8-byte discriminator, an id byte when shared, in amount, quoted out, slippage. */
function edit(f: Fixture, change: { quoted?: bigint; slippage?: number; amount?: bigint; fee?: number }): Instruction[] {
  const swap = (j: JupIx): JupIx => {
    const d = Buffer.from(j.data, "base64");
    const at = d.subarray(0, 8).toString("hex") === "d19853937cfed8e9" ? 9 : 8;
    if (change.amount !== undefined) d.writeBigUInt64LE(change.amount, at);
    if (change.quoted !== undefined) d.writeBigUInt64LE(change.quoted, at + 8);
    if (change.slippage !== undefined) d.writeUInt16LE(change.slippage, at + 16);
    if (change.fee !== undefined) d.writeUInt16LE(change.fee, at + 18);
    return { ...j, data: d.toString("base64") };
  };
  return instructionsOf(f, { swap }).slice(1); // without the nonce advance: a quick transaction
}

const minOf = (quoted: bigint, slippage: number) => (quoted * BigInt(10_000 - slippage) + 9_999n) / 10_000n;

export function rereadVectors() {
  const usdc = loadFixture("v1_sol_to_usdc");
  const other = loadFixture("v1_sol_to_pompompurin");
  const quoted = BigInt(usdc.response.outAmount);
  const slip = usdc.response.slippageBps;
  const min = minOf(quoted, slip);
  const message = (instructions: Instruction[], lifetime: Uint8Array, v1?: V1ConfigSpec) => compileMessage({ feePayer: VAULT, lifetime, instructions, ...(v1 ? { v1 } : {}) });
  const fee = (lamports: bigint) => ({ ...V1_CONFIG, priorityFeeLamports: lamports });
  const maxFee = (lamports: bigint) => (5_000n + lamports).toString();
  const swap1 = message(edit(usdc, {}), FIRST, V1_CONFIG);
  const again = (change: Parameters<typeof edit>[1], v1: V1ConfigSpec = V1_CONFIG) => message(edit(usdc, change), SECOND, v1);
  const send = (lamports: bigint, to = RECIPIENT, price = 1_000n) => [ix.setComputeUnitLimit(15_000), ix.setComputeUnitPrice(price), ix.systemTransfer(VAULT, to, lamports)];
  const send1 = message(send(1_000_000_000n), FIRST);
  const nonced = (f: Fixture) => message(instructionsOf(f), FIRST, V1_CONFIG);
  const lower = quoted * 97n / 100n;
  const risen = quoted * 102n / 100n;
  /** The slippage that keeps the minimum that was read, for a quote that fell a little. */
  const dipped = quoted * 9_990n / 10_000n;
  const tighter = Number(10_000n - (min * 10_000n + dipped - 1n) / dipped);
  const VIA = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo"; // PYUSD
  const viaAccount = associatedTokenAddress(VAULT, address(VIA), TOKEN_2022_PROGRAM);
  const opens = (owner: Uint8Array) => ix.createAtaIdempotent(VAULT, viaAccount, owner, address(VIA), TOKEN_2022_PROGRAM);
  const same: Reread = { result: "same" };
  const different: Reread = { result: "different" };

  const cases: { name: string; description: string; first: Uint8Array; second: Uint8Array; expected: Reread }[] = [
    { name: "send_new_blockhash", description: "A send rebuilt with only a new blockhash.", first: send1, second: message(send(1_000_000_000n), SECOND), expected: same },
    { name: "send_other_amount", description: "One lamport more.", first: send1, second: message(send(1_000_000_001n), SECOND), expected: different },
    { name: "send_other_recipient", description: "The same amount to someone else.", first: send1, second: message(send(1_000_000_000n, hash("someone else")), SECOND), expected: different },
    { name: "send_other_fee", description: "A send's fee may not move either: nothing in a send needs to.", first: send1, second: message(send(1_000_000_000n, RECIPIENT, 900n), SECOND), expected: different },
    { name: "send_with_memo_added", description: "The send that was read, and a note.", first: send1, second: message([...send(1_000_000_000n), ix.memo("hello")], SECOND), expected: different },
    { name: "send_then_swap", description: "A swap where a send was read.", first: send1, second: again({}), expected: different },
    { name: "swap_then_send", description: "A send where a swap was read.", first: swap1, second: message(send(1_000_000_000n), SECOND), expected: different },
    { name: "swap_new_blockhash", description: "A swap with only a new blockhash.", first: swap1, second: again({}), expected: same },
    { name: "swap_price_rose", description: "A better quote at the same slippage: a higher minimum.", first: swap1, second: again({ quoted: risen }), expected: same },
    { name: "swap_price_dipped_minimum_kept", description: "A lower quote with less slippage, so the minimum is no lower.", first: swap1, second: again({ quoted: dipped, slippage: tighter }), expected: same },
    { name: "swap_minimum_one_unit_lower", description: "The smallest possible drop in the minimum still shows.", first: swap1, second: again({ quoted: min - 1n, slippage: 0 }),
      expected: { result: "changed", min_out_amount: [min.toString(), (min - 1n).toString()] } },
    { name: "swap_minimum_lower", description: "The price fell too far to keep the minimum.", first: swap1, second: again({ quoted: lower }),
      expected: { result: "changed", min_out_amount: [min.toString(), minOf(lower, slip).toString()] } },
    { name: "swap_fee_lower", description: "A lower network fee.", first: swap1, second: again({}, fee(4_000n)), expected: same },
    { name: "swap_fee_higher", description: "A higher network fee.", first: swap1, second: again({}, fee(5_001n)),
      expected: { result: "changed", max_fee_lamports: [maxFee(5_000n), maxFee(5_001n)] } },
    { name: "swap_minimum_lower_and_fee_higher", description: "Both figures got worse.", first: swap1, second: again({ quoted: lower }, fee(9_000n)),
      expected: { result: "changed", min_out_amount: [min.toString(), minOf(lower, slip).toString()], max_fee_lamports: [maxFee(5_000n), maxFee(9_000n)] } },
    { name: "swap_more_slippage", description: "A better minimum, but more slippage than was read.", first: swap1, second: again({ quoted: quoted * 2n, slippage: slip + 1 }), expected: different },
    { name: "swap_fee_warning_appears", description: "A network fee high enough for a warning that wasn't there.", first: swap1, second: again({}, fee(20_000_000n)), expected: different },
    { name: "swap_other_amount", description: "One unit more paid.", first: swap1, second: again({ amount: BigInt(usdc.response.inAmount) + 1n }), expected: different },
    { name: "swap_other_isol8_fee", description: "A different isol8 fee, even a lower one.", first: swap1, second: again({ fee: (usdc.fee?.bps ?? 0) - 1 }), expected: different },
    { name: "swap_other_token", description: "The same SOL for another token.", first: swap1, second: message(instructionsOf(other).slice(1), SECOND, V1_CONFIG), expected: different },
    { name: "swap_with_memo_added", description: "The swap that was read, and a note.", first: swap1, second: message([...edit(usdc, {}), ix.memo("hello")], SECOND, V1_CONFIG), expected: different },
    { name: "swap_route_opens_own_account", description: "The price route now goes through a third token, so it opens the vault's own account for it.", first: swap1,
      second: message([opens(VAULT), ...edit(usdc, {})], SECOND, V1_CONFIG),
      expected: { result: "changed", opened_accounts: [{ kind: "create_token_account", owner: base58Encode(VAULT), mint: VIA, account: base58Encode(viaAccount), rent_payer: base58Encode(VAULT) }] } },
    { name: "swap_opens_fewer_accounts", description: "The swap that was read opened one more of the vault's own accounts.", first: message([opens(VAULT), ...edit(usdc, {})], FIRST, V1_CONFIG), second: again({}), expected: same },
    { name: "swap_wraps_more", description: "More SOL wrapped than was read.", first: swap1,
      second: message([ix.systemTransfer(VAULT, associatedTokenAddress(VAULT, address(WSOL_MINT), TOKEN_PROGRAM), 1n), ...edit(usdc, {})], SECOND, V1_CONFIG), expected: different },
    { name: "quick_then_durable", description: "A durable version of the swap that was read: it never expires.", first: swap1, second: nonced(usdc), expected: different },
    { name: "durable_then_quick", description: "Durable transactions aren't read twice.", first: nonced(usdc), second: again({}), expected: different },
  ];
  return {
    warning: "TEST KEYS ONLY. Never broadcast.",
    spec: "docs/PROTOCOL.md §6.2",
    cases: cases.map((c) => ({ name: c.name, description: c.description, first_message_hex: toHex(c.first), second_message_hex: toHex(c.second), expected: c.expected })),
  };
}
