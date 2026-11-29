package ai.bughunter.mobile

import java.io.ByteArrayInputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class BoundedInputTest {
    @Test
    fun acceptsInputExactlyAtLimit() {
        val input = byteArrayOf(1, 2, 3, 4)
        assertArrayEquals(input, readBounded(ByteArrayInputStream(input), 4))
    }

    @Test
    fun rejectsInputOneByteOverLimit() {
        val input = byteArrayOf(1, 2, 3)
        val error = assertThrows(IllegalArgumentException::class.java) {
            readBounded(ByteArrayInputStream(input), 2)
        }
        assertEquals("Input exceeds the 0 MB limit", error.message)
    }

    @Test
    fun acceptsEmptyInput() {
        assertArrayEquals(byteArrayOf(), readBounded(ByteArrayInputStream(byteArrayOf()), 1))
    }

    @Test
    fun rejectsNonPositiveLimit() {
        assertThrows(IllegalArgumentException::class.java) {
            readBounded(ByteArrayInputStream(byteArrayOf(1)), 0)
        }
    }

    @Test
    fun apiAndBackupLimitsRemainDistinct() {
        assertEquals(2_000_000, MAX_API_RESPONSE_BYTES)
        assertEquals(20_000_000, MAX_BACKUP_BYTES)
    }
}
