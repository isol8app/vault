// Read first, sign second (PROTOCOL.md §6.2): is a fresh code for a transaction the user has already read the same?
// Mirrored by the vault's Reread.kt; both pass protocol/vectors/reread.json.
import type { Decision } from "./acceptance.ts";
import { base58Encode } from "./base58.ts";
import { parseMessage } from "./message.ts";
import type { SignTxRequest } from "./payload.ts";

type Accept = Extract<Decision, { decision: "accept" }>;
type OwnAccount = Extract<Accept["actions"][number], { kind: "create_token_account" }>;
type Swap = Extract<Accept["actions"][number], { kind: "swap" }>;

export type Reread =
  | { result: "same" }
  /** A swap with the same terms but worse figures, each as [what was read, now], or more of the vault's own accounts opened. */
  | { result: "changed"; min_out_amount?: [string, string]; max_fee_lamports?: [string, string]; opened_accounts?: OwnAccount[] }
  | { result: "different" };

/** Where a legacy or v1 message keeps its blockhash. */
export function lifetimeOffset(message: Uint8Array): number {
  const m = parseMessage(message);
  if (m.version === 1) return 8; // version, three counts, config mask
  if (m.version !== "legacy") throw new Error("only legacy and v1 messages");
  return 3 + (m.staticKeys.length < 128 ? 1 : 2) + 32 * m.staticKeys.length;
}

function withoutLifetime(message: Uint8Array): string {
  const copy = message.slice();
  const at = lifetimeOffset(copy);
  copy.fill(0, at, at + 32);
  return Buffer.from(copy).toString("hex");
}

/** The vault's own token accounts a transaction opens. Which ones a swap needs depends on its route. */
const ownAccounts = (d: Accept) => d.actions.filter((a): a is OwnAccount => a.kind === "create_token_account" && a.owner === a.rent_payer);

/** A swap's terms without what moves with the price or the route: everything here must match exactly. */
const fixedTerms = (d: Accept) => JSON.stringify(d.actions.filter((a) => !(a.kind === "create_token_account" && a.owner === a.rent_payer)).map((a) =>
  a.kind === "swap" ? { ...a, quoted_out_amount: "", min_out_amount: "", slippage_bps: 0 } : a));

/** Both must already be accepted by the vault's rules, each on its own. */
export function compareReread(read: SignTxRequest, readDecision: Accept, fresh: SignTxRequest, freshDecision: Accept): Reread {
  const different: Reread = { result: "different" };
  if (base58Encode(read.signer) !== base58Encode(fresh.signer)) return different;
  if (readDecision.lifetime !== "recent_blockhash" || freshDecision.lifetime !== "recent_blockhash") return different;
  if (withoutLifetime(read.message) === withoutLifetime(fresh.message)) return { result: "same" };

  const before = readDecision.actions.find((a): a is Swap => a.kind === "swap");
  const now = freshDecision.actions.find((a): a is Swap => a.kind === "swap");
  if (!before || !now || fixedTerms(readDecision) !== fixedTerms(freshDecision)) return different;
  if (now.slippage_bps > before.slippage_bps) return different;
  if (freshDecision.warnings.some((w) => !readDecision.warnings.some((r) => r.code === w.code))) return different;

  const changed: Reread = { result: "changed" };
  if (BigInt(now.min_out_amount) < BigInt(before.min_out_amount)) changed.min_out_amount = [before.min_out_amount, now.min_out_amount];
  if (BigInt(freshDecision.max_fee_lamports) > BigInt(readDecision.max_fee_lamports)) {
    changed.max_fee_lamports = [readDecision.max_fee_lamports, freshDecision.max_fee_lamports];
  }
  const known = new Set(ownAccounts(readDecision).map((a) => a.account));
  const opened = ownAccounts(freshDecision).filter((a) => !known.has(a.account));
  if (opened.length) changed.opened_accounts = opened;
  return changed.min_out_amount || changed.max_fee_lamports || changed.opened_accounts ? changed : { result: "same" };
}
