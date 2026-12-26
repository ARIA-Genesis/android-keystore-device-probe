package org.example.keystoreprobe

import android.app.Activity
import android.app.KeyguardManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import java.security.SecureRandom

class MainActivity : Activity() {
    private val alias = "device_probe_auth_bound_v1"
    private val authRequestCode = 731
    private val authWindowMs = 31_500L
    private lateinit var output: TextView
    private lateinit var runButton: Button
    private var latestReport = JSONObject()
    private var pendingKey: SecretKey? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
        }
        val title = TextView(this).apply {
            text = "Android Keystore Auth-Bound Probe"
            textSize = 22f
        }
        val description = TextView(this).apply {
            text = "Tests a temporary AES-256-GCM key protected by the phone's screen lock. It checks pre-auth blocking, real encryption after confirmation, the 30-second authentication window, security level, and cleanup. No network or personal data is used."
            textSize = 15f
            setPadding(0, 16, 0, 20)
        }
        runButton = Button(this).apply {
            text = "Run auth-bound device test"
            setOnClickListener { runAuthBoundTest() }
        }
        val copyButton = Button(this).apply {
            text = "Copy JSON report"
            setOnClickListener { copyReport() }
        }
        output = TextView(this).apply {
            text = "No test has been run."
            textSize = 13f
            setTextIsSelectable(true)
            setPadding(0, 20, 0, 0)
        }
        root.addView(title)
        root.addView(description)
        root.addView(runButton)
        root.addView(copyButton)
        root.addView(output, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ))
        setContentView(ScrollView(this).apply { addView(root) })
    }

    private fun runAuthBoundTest() {
        runButton.isEnabled = false
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            finishReport("UNVERIFIABLE", "API 31 or newer is required for exact KeyInfo security-level verification.")
            runButton.isEnabled = true
            return
        }
        val keyguard = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        if (!keyguard.isDeviceSecure) {
            finishReport("BLOCKED", "Configure a secure screen lock (PIN, pattern, or password), then retry.")
            runButton.isEnabled = true
            return
        }
        try {
            val store = loadStore()
            if (store.containsAlias(alias)) store.deleteEntry(alias)
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(30, KeyProperties.AUTH_DEVICE_CREDENTIAL)
                .build()
            generator.init(spec)
            val key = generator.generateKey()
            pendingKey = key
            val info = getKeyInfo(key)
            val level = when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "trusted_environment"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                else -> "unknown"
            }
            val keyConfigPassed =
                info.keySize == 256 &&
                info.isUserAuthenticationRequired &&
                info.userAuthenticationValidityDurationSeconds == 30 &&
                info.userAuthenticationType == KeyProperties.AUTH_DEVICE_CREDENTIAL &&
                info.blockModes.contains(KeyProperties.BLOCK_MODE_GCM) &&
                info.encryptionPaddings.contains(KeyProperties.ENCRYPTION_PADDING_NONE) &&
                info.isRandomizedEncryptionRequired
            if (!keyConfigPassed) {
                cleanupKey()
                finishReport("FAIL", "Generated key did not match the requested AES-256-GCM/device-credential/30-second configuration.")
                runButton.isEnabled = true
                return
            }
            val preAuthBlocked = try {
                Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
                false
            } catch (_: UserNotAuthenticatedException) {
                true
            }
            if (!preAuthBlocked) {
                cleanupKey()
                finishReport("FAIL", "Key use unexpectedly succeeded before device authentication.")
                runButton.isEnabled = true
                return
            }
            latestReport = JSONObject()
                .put("test", "android_keystore_auth_bound_aes_gcm")
                .put("android_api", Build.VERSION.SDK_INT)
                .put("manufacturer", Build.MANUFACTURER)
                .put("model", Build.MODEL)
                .put("algorithm", "AES-256-GCM")
                .put("authentication_required", true)
                .put("authentication_type", "device_credential")
                .put("authentication_validity_seconds", 30)
                .put("pre_auth_key_use_blocked", true)
                .put("key_security_level", level)
                .put("key_configuration_passed", true)
                .put("status", "WAITING_FOR_DEVICE_CREDENTIAL")
            output.text = latestReport.toString(2) + "\n\nConfirm the phone's screen lock in the Android system prompt."
            val intent = keyguard.createConfirmDeviceCredentialIntent(
                "Confirm device credential",
                "Authorize the temporary Keystore diagnostic key test."
            )
            if (intent == null) {
                cleanupKey()
                finishReport("BLOCKED", "Android device-credential confirmation UI is unavailable.")
                runButton.isEnabled = true
                return
            }
            startActivityForResult(intent, authRequestCode)
        } catch (e: Exception) {
            cleanupKey()
            finishReport("ERROR", e.javaClass.simpleName + ": " + (e.message ?: "no details"))
            runButton.isEnabled = true
        }
    }

    @Deprecated("Deprecated in Android API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: android.content.Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != authRequestCode) return
        if (resultCode != RESULT_OK) {
            cleanupKey()
            finishReport("CANCELLED", "Device credential confirmation was cancelled; no post-auth encryption was performed.")
            runButton.isEnabled = true
            return
        }
        val key = pendingKey
        if (key == null) {
            finishReport("ERROR", "Temporary diagnostic key is unavailable.")
            runButton.isEnabled = true
            return
        }
        try {
            val plaintext = ByteArray(32).also { SecureRandom().nextBytes(it) }
            val encrypt = Cipher.getInstance("AES/GCM/NoPadding")
            encrypt.init(Cipher.ENCRYPT_MODE, key)
            val iv = encrypt.iv
            val ciphertext = encrypt.doFinal(plaintext)
            val decrypt = Cipher.getInstance("AES/GCM/NoPadding")
            decrypt.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            val recovered = decrypt.doFinal(ciphertext)
            val roundTrip = plaintext.contentEquals(recovered)
            latestReport.put("post_auth_aes_gcm_round_trip_passed", roundTrip)
                .put("synthetic_plaintext_bytes", plaintext.size)
                .put("ciphertext_bytes", ciphertext.size)
                .put("iv_bytes", iv.size)
                .put("status", if (roundTrip) "AUTHENTICATED_WAITING_FOR_EXPIRY" else "FAIL")
            output.text = latestReport.toString(2) + "\n\nWaiting 31.5 seconds to verify that the 30-second authorization expires…"
            Handler(Looper.getMainLooper()).postDelayed({
                try {
                    val expired = try {
                        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
                        false
                    } catch (_: UserNotAuthenticatedException) {
                        true
                    }
                    latestReport.put("authentication_expired_after_31_5_seconds", expired)
                        .put("cleanup", cleanupKey())
                        .put("status", if (roundTrip && expired) "COMPLETED" else "FAIL")
                    output.text = latestReport.toString(2)
                } catch (e: Exception) {
                    latestReport.put("status", "ERROR")
                        .put("detail", e.javaClass.simpleName)
                        .put("cleanup", cleanupKey())
                    output.text = latestReport.toString(2)
                } finally {
                    runButton.isEnabled = true
                }
            }, authWindowMs)
        } catch (e: Exception) {
            cleanupKey()
            finishReport("ERROR", e.javaClass.simpleName + ": " + (e.message ?: "no details"))
            runButton.isEnabled = true
        }
    }

    private fun getKeyInfo(key: SecretKey): KeyInfo {
        val factory = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
        return factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
    }

    private fun loadStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun cleanupKey(): String {
        return try {
            val store = loadStore()
            if (store.containsAlias(alias)) store.deleteEntry(alias)
            pendingKey = null
            if (store.containsAlias(alias)) "CLEANUP_FAILURE" else "removed"
        } catch (_: Exception) {
            "CLEANUP_FAILURE"
        }
    }

    private fun finishReport(status: String, detail: String) {
        latestReport = JSONObject()
            .put("test", "android_keystore_auth_bound_aes_gcm")
            .put("android_api", Build.VERSION.SDK_INT)
            .put("manufacturer", Build.MANUFACTURER)
            .put("model", Build.MODEL)
            .put("status", status)
            .put("detail", detail)
            .put("cleanup", cleanupKey())
        output.text = latestReport.toString(2)
    }

    private fun copyReport() {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("Auth-bound Keystore report", latestReport.toString(2)))
        output.text = latestReport.toString(2) + "\n\nJSON report copied."
    }
}
