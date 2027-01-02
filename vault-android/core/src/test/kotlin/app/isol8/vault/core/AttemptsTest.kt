package app.isol8.vault.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AttemptsTest {
    @Test
    fun fiveFreeTriesThenEscalatingWaits() {
        var a = PassphraseAttempts()
        val waits = (1..10).map { a = a.failed(); a.waitSeconds }
        assertEquals(listOf(0L, 0, 0, 0, 0, 60, 300, 1800, 3600, 3600), waits)
        assertEquals(10, a.failures)
    }

    @Test
    fun theWaitCountsDownOnlyAsServed() {
        val a = PassphraseAttempts(failures = 7, waitSeconds = 300)
        assertTrue(a.mustWait)
        assertEquals(240, a.waited(60).waitSeconds)
        assertFalse(a.waited(301).mustWait)
        assertEquals(0, a.waited(301).waitSeconds)
        assertEquals(7, a.waited(301).failures) // serving the wait doesn't forgive the failures
    }

    @Test
    fun roundTripsAndRejectsDamage() {
        val a = PassphraseAttempts(failures = 8, waitSeconds = 1234)
        assertEquals(a, PassphraseAttempts.decode(a.encode()))
        assertFailsWith<ProtocolException> { PassphraseAttempts.decode(byteArrayOf(2, 0, 0, 0, 0, 0, 0, 0, 0)) }
        assertFailsWith<ProtocolException> { PassphraseAttempts.decode(a.encode() + 0) }
        assertFailsWith<ProtocolException> { PassphraseAttempts.decode(a.encode().copyOf(5)) }
    }

    private class Wrong : Exception()

    /** A store whose writes fail while the screen is off; clearing (deleting the file) always works. */
    private class Store(var value: PassphraseAttempts = PassphraseAttempts()) {
        var screenOn = true
        fun save(a: PassphraseAttempts) {
            check(screenOn || a == PassphraseAttempts()) { "the Keystore is locked" }
            value = a
        }
        fun tryIt(attempt: () -> String) = PassphraseAttempts.tryCounted(value, ::save, { it is Wrong }, attempt)
    }

    @Test
    fun aWrongTryCountsEvenIfTheScreenGoesOffWhileItRuns() {
        val store = Store()
        repeat(6) {
            store.screenOn = true
            assertFailsWith<Wrong> { store.tryIt { store.screenOn = false; throw Wrong() } }
        }
        assertEquals(PassphraseAttempts(failures = 6, waitSeconds = 60), store.value)
    }

    @Test
    fun nothingIsTriedWhenItCantBeCounted() {
        val store = Store().apply { screenOn = false }
        var tried = false
        assertFailsWith<IllegalStateException> { store.tryIt { tried = true; "secret" } }
        assertFalse(tried)
    }

    @Test
    fun theRightPassphraseClearsTheCountAndOtherFailuresGiveTheTryBack() {
        val store = Store(PassphraseAttempts(failures = 5))
        assertFailsWith<IllegalArgumentException> { store.tryIt { throw IllegalArgumentException("damaged") } }
        assertEquals(PassphraseAttempts(failures = 5), store.value)
        assertEquals("secret", store.tryIt { store.screenOn = false; "secret" })
        assertEquals(PassphraseAttempts(), store.value)
    }
}
