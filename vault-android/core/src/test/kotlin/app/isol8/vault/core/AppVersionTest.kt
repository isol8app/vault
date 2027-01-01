package app.isol8.vault.core

import kotlin.test.Test
import kotlin.test.assertEquals

class AppVersionTest {
    @Test
    fun reportsTheVersionNamesMajorAndMinor() {
        assertEquals(1 to 1, Pairing.majorMinor("1.1.1"))
        assertEquals(1 to 0, Pairing.majorMinor("1.0.0"))
        assertEquals(12 to 34, Pairing.majorMinor("12.34.5-dev"))
        assertEquals(2 to 0, Pairing.majorMinor("2.0"))
    }

    @Test
    fun anUnreadableVersionIsZeroNotACrash() {
        for (v in listOf(null, "", "1", "dev", "1.x.2", "1.99999.0", "-1.2.3")) assertEquals(0 to 0, Pairing.majorMinor(v))
    }
}
