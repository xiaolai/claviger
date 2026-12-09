package dev.claviger.android

import java.nio.ByteBuffer
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.pow

data class TotpSnapshot(
    val rawCode: String,
    val formattedCode: String,
    val remainingSec: Int,
    val periodSec: Int,
)

/**
 * Pure RFC 6238 TOTP generator backed by OtpAuthParser.
 * Computes live 6- or 8-digit verification codes without ever exposing the raw secret.
 */
object TotpGenerator {
    fun generate(rawSecretOrUri: String, epochSeconds: Long = System.currentTimeMillis() / 1000L): TotpSnapshot? {
        val payload = OtpAuthParser.parse(rawSecretOrUri) ?: return null
        if (!payload.type.equals("totp", ignoreCase = true)) return null
        val keyBytes = decodeBase32(payload.secret) ?: return null
        if (keyBytes.isEmpty()) return null

        val period = payload.period.coerceAtLeast(1)
        val digits = payload.digits.coerceIn(6, 8)
        val counter = Math.floorDiv(epochSeconds, period.toLong())
        val elapsed = Math.floorMod(epochSeconds, period.toLong()).toInt()
        val remaining = (period - elapsed).coerceIn(1, period)

        val macAlgorithm = when (payload.algorithm.uppercase(Locale.ROOT)) {
            "SHA256", "HMACSHA256" -> "HmacSHA256"
            "SHA512", "HMACSHA512" -> "HmacSHA512"
            else -> "HmacSHA1"
        }

        val hash = try {
            val mac = Mac.getInstance(macAlgorithm)
            mac.init(SecretKeySpec(keyBytes, macAlgorithm))
            val counterBytes = ByteBuffer.allocate(8).putLong(counter).array()
            mac.doFinal(counterBytes)
        } catch (_: Exception) {
            return null
        } finally {
            keyBytes.fill(0)
        }

        val offset = hash[hash.size - 1].toInt() and 0x0F
        val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
            ((hash[offset + 1].toInt() and 0xFF) shl 16) or
            ((hash[offset + 2].toInt() and 0xFF) shl 8) or
            (hash[offset + 3].toInt() and 0xFF)

        val modulo = 10.0.pow(digits).toInt()
        val otp = (binary % modulo).toString().padStart(digits, '0')
        return TotpSnapshot(
            rawCode = otp,
            formattedCode = formatCode(otp),
            remainingSec = remaining,
            periodSec = period,
        )
    }

    fun formatCode(code: String): String {
        val clean = code.filter { it.isDigit() }
        return when (clean.length) {
            6 -> "${clean.substring(0, 3)} ${clean.substring(3)}"
            8 -> "${clean.substring(0, 4)} ${clean.substring(4)}"
            else -> code
        }
    }

    internal fun decodeBase32(input: String): ByteArray? {
        val normalized = input.uppercase(Locale.ROOT).trimEnd('=')
        if (normalized.isEmpty()) return null
        val out = ByteArray((normalized.length * 5) / 8)
        var buffer = 0
        var bitsLeft = 0
        var index = 0
        for (c in normalized) {
            val value = when (c) {
                in 'A'..'Z' -> c - 'A'
                in '2'..'7' -> (c - '2') + 26
                else -> return null
            }
            buffer = (buffer shl 5) or value
            bitsLeft += 5
            if (bitsLeft >= 8) {
                bitsLeft -= 8
                if (index < out.size) {
                    out[index++] = ((buffer shr bitsLeft) and 0xFF).toByte()
                }
            }
        }
        return if (index == out.size) out else out.copyOf(index)
    }
}
