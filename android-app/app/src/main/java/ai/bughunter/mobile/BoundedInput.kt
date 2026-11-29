package ai.bughunter.mobile

import java.io.ByteArrayOutputStream
import java.io.InputStream

internal const val MAX_BACKUP_BYTES = 20_000_000
internal const val MAX_API_RESPONSE_BYTES = 2_000_000

/**
 * Reads at most [maxBytes] from an input stream and fails before writing bytes
 * beyond the limit. The caller remains responsible for closing the stream.
 */
internal fun readBounded(input: InputStream, maxBytes: Int): ByteArray {
    require(maxBytes > 0) { "Maximum input size must be positive" }
    val output = ByteArrayOutputStream(minOf(maxBytes, 8192))
    val buffer = ByteArray(8192)
    var total = 0
    while (true) {
        val count = input.read(buffer)
        if (count < 0) break
        if (count == 0) continue
        if (count > maxBytes - total) {
            throw IllegalArgumentException("Input exceeds the ${maxBytes / 1_000_000} MB limit")
        }
        output.write(buffer, 0, count)
        total += count
    }
    return output.toByteArray()
}
