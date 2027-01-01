package app.isol8.vault.core

import java.math.BigInteger

/**
 * Read first, sign second (PROTOCOL.md §6.2): is a fresh code for a transaction the user has already read the same?
 * Pure function, mirrors protocol/src/reread.ts.
 */
sealed class Reread {
    object Same : Reread()

    /**
     * A swap with the same terms but worse figures, each as (what was read, now), or null when that figure isn't worse.
     * [openedAccounts]: the vault's own token accounts this one opens and the other didn't.
     */
    data class Changed(
        val minOutAmount: Pair<String, String>?,
        val maxFeeLamports: Pair<String, String>?,
        val openedAccounts: List<Action.CreateTokenAccount> = emptyList(),
    ) : Reread()

    object Different : Reread()

    companion object {
        /** Both must already be accepted by [Acceptance.evaluate], each on its own. */
        fun compare(read: Payload.SignTxRequest, readDecision: Decision.Accept, fresh: Payload.SignTxRequest, freshDecision: Decision.Accept): Reread {
            if (!bytesEqual(read.signer, fresh.signer)) return Different
            if (readDecision.durableNonce || freshDecision.durableNonce) return Different
            if (bytesEqual(withoutLifetime(read.message), withoutLifetime(fresh.message))) return Same

            val before = readDecision.actions.filterIsInstance<Action.Swap>().firstOrNull() ?: return Different
            val now = freshDecision.actions.filterIsInstance<Action.Swap>().firstOrNull() ?: return Different
            if (fixedTerms(readDecision) != fixedTerms(freshDecision)) return Different
            if (now.slippageBps > before.slippageBps) return Different
            if (freshDecision.warnings.any { w -> readDecision.warnings.none { it.javaClass == w.javaClass } }) return Different

            val minOut = (before.minOutAmount to now.minOutAmount).takeIf { BigInteger(it.second) < BigInteger(it.first) }
            val maxFee = (readDecision.maxFeeLamports to freshDecision.maxFeeLamports).takeIf { BigInteger(it.second) > BigInteger(it.first) }
            val known = readDecision.actions.filter(::isOwnAccount).map { (it as Action.CreateTokenAccount).account }.toSet()
            val opened = freshDecision.actions.filter(::isOwnAccount).map { it as Action.CreateTokenAccount }.filter { it.account !in known }
            return if (minOut == null && maxFee == null && opened.isEmpty()) Same else Changed(minOut, maxFee, opened)
        }

        /** One of the vault's own token accounts being opened. Which ones a swap needs depends on its route. */
        private fun isOwnAccount(a: Action) = a is Action.CreateTokenAccount && a.owner == a.rentPayer

        /** A swap's terms without what moves with the price or the route: everything here must match exactly. */
        private fun fixedTerms(d: Decision.Accept): List<Action> =
            d.actions.filterNot(::isOwnAccount).map { if (it is Action.Swap) it.copy(quotedOutAmount = "", minOutAmount = "", slippageBps = 0) else it }

        /** The message with its blockhash zeroed. Parsing first: only a well-formed message has a known place for it. */
        private fun withoutLifetime(message: ByteArray): ByteArray {
            val m = ParsedMessage.parse(message)
            val at = when (m.version) {
                ParsedMessage.V1 -> 8 // version, three counts, config mask
                ParsedMessage.LEGACY -> 3 + (if (m.staticKeys.size < 128) 1 else 2) + 32 * m.staticKeys.size
                else -> throw ProtocolException("MALFORMED_MESSAGE", "only legacy and v1 messages")
            }
            return message.copyOf().also { it.fill(0, at, at + 32) }
        }
    }
}
