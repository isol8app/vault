// Streamflow claim test vectors (docs/STREAMFLOW.md). The instruction is laid out by hand from Streamflow's published
// SDKs (js-sdk withdrawStreamInstruction, streamflow-sdk Withdraw), not with the evaluator's constants.
import { address, base58Encode } from "./base58.ts";
import { fromHex, toHex, utf8 } from "./bytes.ts";
import { publicKeyFromSeed, sha256 } from "./crypto.ts";
import { encodeFrames } from "./frame.ts";
import { DECLINE_RULE, encodePayload, type SignTxRequest } from "./payload.ts";
import { createDeclined, createSignTxResponse } from "./signing.ts";
import {
  SYSTEM_PROGRAM,
  TOKEN_2022_PROGRAM,
  TOKEN_PROGRAM,
  associatedTokenAddress,
  compileMessage,
  createWithSeed,
  ix,
  maxFeeLamports,
  type AccountMeta,
  type Instruction,
} from "./solana.ts";

const label = (s: string) => sha256(utf8(`isol8 test vector: ${s}`));
const b58 = base58Encode;
const VAULT_SEED = label("vault seed");
const VAULT = publicKeyFromSeed(VAULT_SEED);
const RECIPIENT = publicKeyFromSeed(label("recipient seed"));
const NONCE_ACCOUNT = createWithSeed(VAULT, "isol8-nonce-0", SYSTEM_PROGRAM);
const NONCE_VALUE = label("nonce value");
const STREAMFLOW = address("strmRqUCoQUgGUan5YhzUZa6KqdzwX5L6FpUxfmKg5m");
const TREASURY = address("5SEpbdjFK5FxwTvfsGMXVQTD2v4M2c5tyRTxhdsPkgDw");
const USDC = address("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
const MINT = label("vested mint");
const CONTRACT = label("streamflow contract");
const ESCROW = label("streamflow escrow");
const PARTNER = label("streamflow partner");
const DISCRIMINATOR = sha256(utf8("global:withdraw")).slice(0, 8);
const CLAIM_ALL = Uint8Array.from([...DISCRIMINATOR, ...fromHex("ff".repeat(8)), ...new Uint8Array(10)]);

type Options = { mint?: Uint8Array; program?: Uint8Array; partner?: Uint8Array; data?: Uint8Array; set?: Record<number, Uint8Array>; extra?: Uint8Array };

function claim(o: Options = {}): Instruction {
  const mint = o.mint ?? MINT;
  const program = o.program ?? TOKEN_PROGRAM;
  const partner = o.partner ?? TREASURY;
  const ata = (owner: Uint8Array) => associatedTokenAddress(owner, mint, program);
  const keys = [VAULT, VAULT, ata(VAULT), CONTRACT, ESCROW, TREASURY, ata(TREASURY), partner, ata(partner), mint, program];
  for (const [slot, k] of Object.entries(o.set ?? {})) keys[Number(slot)] = k;
  if (o.extra) keys.push(o.extra);
  const accounts: AccountMeta[] = keys.map((pubkey, i) => ({ pubkey, isSigner: i === 0, isWritable: i < 10 }));
  return { programId: STREAMFLOW, accounts, data: o.data ?? CLAIM_ALL };
}

type Case = { name: string; description: string; instructions: Instruction[]; expected: Record<string, unknown> };

function cases(): Case[] {
  const advance = ix.advanceNonce(NONCE_ACCOUNT, VAULT);
  const budget = [ix.setComputeUnitLimit(100_000), ix.setComputeUnitPrice(20_000n)];
  const open = (mint: Uint8Array, program: Uint8Array, owner = VAULT) => ix.createAtaIdempotent(VAULT, associatedTokenAddress(owner, mint, program), owner, mint, program);
  const accept = (mint: Uint8Array, program: Uint8Array, durable = true, symbol?: string) => {
    const account = b58(associatedTokenAddress(VAULT, mint, program));
    const named = symbol ? { mint_symbol: symbol } : {};
    return {
      decision: "accept",
      lifetime: durable ? "durable_nonce" : "recent_blockhash",
      max_fee_lamports: maxFeeLamports(1, 100_000, 20_000n).toString(),
      actions: [
        { kind: "create_token_account", owner: b58(VAULT), mint: b58(mint), account, rent_payer: b58(VAULT), ...named },
        { kind: "streamflow_claim", contract: b58(CONTRACT), mint: b58(mint), to_account: account, ...named },
      ],
      warnings: [],
      ...(durable ? { nonce_account: b58(NONCE_ACCOUNT) } : {}),
    };
  };
  const refuse = (name: string, description: string, instructions: Instruction[], why: string): Case =>
    ({ name, description, instructions: [advance, ...budget, ...instructions], expected: { decision: "decline", reason: DECLINE_RULE, why } });
  const recipientAta = associatedTokenAddress(RECIPIENT, MINT, TOKEN_PROGRAM);
  const vaultAta = associatedTokenAddress(VAULT, MINT, TOKEN_PROGRAM);
  const onlyClaim = "the only Streamflow instruction the vault signs is claiming everything unlocked";
  const alone = "a claim may only come with opening the vault's own account for the claimed token";
  const byVault = "a Streamflow claim must be by the vault, for the vault";
  const own = "a claim must not name the vault's own accounts as the contract's";
  const treasury = "a claim's Streamflow fee must go to Streamflow's treasury";
  const withData = (data: Uint8Array) => [claim({ data })];
  const named = (n: string) => Uint8Array.from([...sha256(utf8(`global:${n}`)).slice(0, 8), ...CLAIM_ALL.slice(8)]);

  return [
    { name: "claim_durable", description: "Claim everything unlocked, with a durable nonce.", instructions: [advance, ...budget, open(MINT, TOKEN_PROGRAM), claim()], expected: accept(MINT, TOKEN_PROGRAM) },
    { name: "claim_quick", description: "The same with a recent blockhash.", instructions: [...budget, open(MINT, TOKEN_PROGRAM), claim()], expected: accept(MINT, TOKEN_PROGRAM, false) },
    { name: "claim_token_2022_with_partner", description: "A Token-2022 token, and a fee partner other than Streamflow.", instructions: [advance, ...budget, open(MINT, TOKEN_2022_PROGRAM), claim({ program: TOKEN_2022_PROGRAM, partner: PARTNER })], expected: accept(MINT, TOKEN_2022_PROGRAM) },
    { name: "claim_named_mint", description: "Vested USDC: a mint the vault can name.", instructions: [advance, ...budget, open(USDC, TOKEN_PROGRAM), claim({ mint: USDC })], expected: accept(USDC, TOKEN_PROGRAM, true, "USDC") },
    refuse("decline_claim_cancel", "Streamflow's cancel instead of withdraw.", withData(named("cancel")), onlyClaim),
    refuse("decline_claim_transfer_contract", "Streamflow's transfer_recipient, which would give the contract away.", withData(named("transfer_recipient")), onlyClaim),
    refuse("decline_claim_partial_amount", "A chosen amount instead of everything unlocked.", withData(Uint8Array.from([...DISCRIMINATOR, 1, ...new Uint8Array(17)])), onlyClaim),
    refuse("decline_claim_trailing_data", "Bytes in the padding.", withData(Uint8Array.from([...CLAIM_ALL.slice(0, -1), 1])), onlyClaim),
    refuse("decline_claim_short_data", "No instruction data.", withData(new Uint8Array(0)), onlyClaim),
    refuse("decline_claim_for_someone_else", "The recipient (slot 1) isn't the vault.", [claim({ set: { 1: RECIPIENT } })], byVault),
    refuse("decline_claim_pays_someone_else", "The recipient's token account (slot 2) is someone else's.", [claim({ set: { 2: recipientAta } })], "a claim must pay into the vault's own token account"),
    refuse("decline_claim_wrong_token_program", "Token-2022 named for a token account derived with Token.", [claim({ set: { 10: TOKEN_2022_PROGRAM } })], "a claim must pay into the vault's own token account"),
    refuse("decline_claim_unknown_token_program", "Slot 10 isn't a token program.", [claim({ set: { 10: RECIPIENT } })], "unknown token program in the claim"),
    refuse("decline_claim_escrow_is_the_vaults", "The escrow (slot 4) is the vault's own token account.", [claim({ set: { 4: vaultAta } })], own),
    refuse("decline_claim_contract_is_the_vault", "The contract (slot 3) is the vault itself.", [claim({ set: { 3: VAULT } })], own),
    refuse("decline_claim_other_treasury", "The fee treasury (slot 5) replaced.", [claim({ set: { 5: RECIPIENT } })], treasury),
    refuse("decline_claim_other_treasury_tokens", "The treasury's token account (slot 6) replaced.", [claim({ set: { 6: recipientAta } })], treasury),
    refuse("decline_claim_other_partner_tokens", "The partner's token account (slot 8) replaced.", [claim({ set: { 8: recipientAta } })], "a claim's partner token account must be the partner's own"),
    refuse("decline_claim_extra_account", "A 12th account, as a transfer hook would need.", [claim({ extra: RECIPIENT })], "a Streamflow claim needs exactly 11 accounts"),
    refuse("decline_claim_with_send", "A SOL send next to the claim.", [claim(), ix.systemTransfer(VAULT, RECIPIENT, 1_000n)], alone),
    refuse("decline_claim_with_close", "A token account closed next to the claim.", [claim(), { programId: TOKEN_PROGRAM, accounts: [{ pubkey: vaultAta, isSigner: false, isWritable: true }, { pubkey: VAULT, isSigner: true, isWritable: true }, { pubkey: VAULT, isSigner: true, isWritable: true }], data: Uint8Array.of(9) }], alone),
    refuse("decline_claim_opens_other_account", "Opening an account for an unrelated token next to the claim.", [open(USDC, TOKEN_PROGRAM), claim()], alone),
    refuse("decline_two_claims", "Two claims in one transaction.", [claim(), claim()], alone),
  ];
}

const framesOf = (payload: Uint8Array) => ({ payload_hex: toHex(payload), frames: encodeFrames(payload) });

export function claimVectors() {
  return {
    warning: "TEST KEYS ONLY. Composed offline; the contract doesn't exist. Never broadcast.",
    spec: "docs/STREAMFLOW.md",
    cases: cases().map((c) => {
      const message = compileMessage({ feePayer: VAULT, lifetime: NONCE_VALUE, instructions: c.instructions });
      const request: SignTxRequest = { type: "sign_tx_request", requestId: sha256(utf8(`request:claim:${c.name}`)).slice(0, 16), signer: VAULT, message };
      const out: Record<string, unknown> = {
        name: c.name,
        description: c.description,
        message_hex: toHex(message),
        message_len: message.length,
        request: { request_id_hex: toHex(request.requestId), signer: b58(VAULT), ...framesOf(encodePayload(request)) },
        expected: c.expected,
      };
      if (c.expected.decision === "accept") {
        const response = createSignTxResponse(VAULT_SEED, request);
        out.response = { message_hash_hex: toHex(response.messageHash), signature_hex: toHex(response.signature), ...framesOf(encodePayload(response)) };
      } else {
        out.declined = framesOf(encodePayload(createDeclined(request, c.expected.reason as number)));
      }
      return out;
    }),
  };
}
