package com.fingerkey.app

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.UUID

/** Wire protocol shared with the Windows side (windows/common.h). */
object Proto {
    val SERVICE_UUID: UUID = UUID.fromString("7d9f6e52-3c1a-4b8e-9a47-5e2f0c8d1b36")

    const val CHALLENGE = 0x01
    const val RESPONSE = 0x02
    const val RESULT = 0x03
    const val ENROLL_REQ = 0x10
    const val ENROLL_OK = 0x11
    const val ENROLL_FAIL = 0x12

    val SIGN_PREFIX: ByteArray = "FINGERKEY-UNLOCK-v1".toByteArray(Charsets.US_ASCII)

    /** Frame: [type:1][len:2 big-endian][payload] */
    fun writeFrame(out: OutputStream, type: Int, payload: ByteArray) {
        val b = ByteArray(3 + payload.size)
        b[0] = type.toByte()
        b[1] = (payload.size shr 8).toByte()
        b[2] = (payload.size and 0xff).toByte()
        System.arraycopy(payload, 0, b, 3, payload.size)
        out.write(b)
        out.flush()
    }

    fun readFrame(inp: InputStream): Pair<Int, ByteArray> {
        val d = DataInputStream(inp)
        val type = d.readUnsignedByte()
        val len = d.readUnsignedShort()
        require(len <= 512) { "frame too large" }
        val p = ByteArray(len)
        d.readFully(p)
        return Pair(type, p)
    }
}

/** EC P-256 key kept inside the Android Keystore, usable only after a fingerprint. */
object Keys {
    private const val ALIAS = "fingerkey_unlock_key"

    private fun store(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun hasKey(): Boolean = store().containsAlias(ALIAS)

    fun delete() {
        val ks = store()
        if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
    }

    fun createKey() {
        delete()
        val builder = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        kpg.initialize(builder.build())
        kpg.generateKeyPair()
    }

    /** X.509 SubjectPublicKeyInfo (91 bytes for P-256). */
    fun publicKeyEncoded(): ByteArray = store().getCertificate(ALIAS).publicKey.encoded

    /** Throws KeyPermanentlyInvalidatedException if fingerprints were changed. */
    fun newSignature(): Signature {
        val key = store().getKey(ALIAS, null) as PrivateKey
        val s = Signature.getInstance("SHA256withECDSA")
        s.initSign(key)
        return s
    }
}
