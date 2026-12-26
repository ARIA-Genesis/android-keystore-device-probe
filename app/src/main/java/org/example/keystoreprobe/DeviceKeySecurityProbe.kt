package org.example.keystoreprobe

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.util.UUID
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

object DeviceKeySecurityProbe {
    fun run(): JSONObject {
        val report = JSONObject()
            .put("test", "android_keystore_security_level")
            .put("purpose", "temporary_synthetic_aes_256_gcm_key")
            .put("android_api", Build.VERSION.SDK_INT)
            .put("manufacturer", Build.MANUFACTURER)
            .put("model", Build.MODEL)
            .put("authentication_required", false)

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return report
                .put("status", "UNVERIFIABLE")
                .put("security_level", "unknown")
                .put("hardware_backed_policy_passed", false)
                .put("cleanup", "not_required")
                .put("detail", "Key security level API requires Android 12 / API 31 or newer.")
        }

        val alias = "device_probe_${UUID.randomUUID()}"
        var keyStore: java.security.KeyStore? = null
        var generated = false

        try {
            keyStore = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

            val generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                "AndroidKeyStore"
            )
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(false)
                .build()

            generator.init(spec)
            val key: SecretKey = generator.generateKey()
            generated = true

            val factory = SecretKeyFactory.getInstance(
                key.algorithm,
                "AndroidKeyStore"
            )
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            val platformLevel = try {
                KeyInfo::class.java.getMethod("getSecurityLevel").invoke(info) as? Int
            } catch (_: Exception) {
                null
            }

            val strongBox = readSecurityConstant("SECURITY_LEVEL_STRONGBOX")
            val tee = readSecurityConstant("SECURITY_LEVEL_TRUSTED_ENVIRONMENT")
            val software = readSecurityConstant("SECURITY_LEVEL_SOFTWARE")

            val level = when (platformLevel) {
                strongBox -> "strongbox"
                tee -> "trusted_environment"
                software -> "software"
                else -> "unknown"
            }
            val passed = level == "strongbox" || level == "trusted_environment"

            report
                .put("status", "COMPLETED")
                .put("security_level", level)
                .put("hardware_backed_policy_passed", passed)
                .put("policy", "HARDWARE_BACKED")
        } catch (e: Exception) {
            report
                .put("status", "UNVERIFIABLE")
                .put("security_level", "unknown")
                .put("hardware_backed_policy_passed", false)
                .put("detail", e.javaClass.simpleName)
        } finally {
            val removed = try {
                if (!generated) {
                    true
                } else {
                    val store = keyStore ?: java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                    if (store.containsAlias(alias)) store.deleteEntry(alias)
                    !store.containsAlias(alias)
                }
            } catch (_: Exception) {
                false
            }
            report.put("cleanup", if (removed) "removed_or_not_created" else "CLEANUP_FAILURE")
            if (!removed) {
                report.put("status", "CLEANUP_FAILURE")
                report.put("hardware_backed_policy_passed", false)
            }
        }

        return report
    }

    private fun readSecurityConstant(name: String): Int? {
        return try {
            KeyProperties::class.java.getField(name).getInt(null)
        } catch (_: Exception) {
            null
        }
    }
}
