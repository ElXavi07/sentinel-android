package com.borderprivacy.security

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

sealed class HardwareVaultResult {
    data class OperationSucceeded(val bytesWritten: Long) : HardwareVaultResult()
    data class UserAuthenticationRequired(val confirmationIntent: Intent?) : HardwareVaultResult()
    data class OperationFailed(val reason: String) : HardwareVaultResult()
}

class HardwareVaultManager @JvmOverloads constructor(
    context: Context,
    private val auditSink: AuditSink = AndroidAuditSink(AuditLog.getInstance(context)),
    private val keyRepository: KeyRepository = AndroidKeyRepository(),
    private val cipherFactory: CipherFactory = AndroidCipherFactory(),
    private val fileStore: FileStore = AndroidFileStore(),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext
    private val keyguardManager = appContext.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager?

    suspend fun encryptFile(
        plaintextFile: File,
        encryptedFile: File
    ): HardwareVaultResult = withContext(ioDispatcher) {
        try {
            val key = getOrCreateKey()
            val cipher = initializeCipher(Cipher.ENCRYPT_MODE, key, null)
                ?: return@withContext authenticationRequired()
            val plaintext = fileStore.readBytes(plaintextFile)
            val ciphertext = cipher.doFinal(plaintext)
            val envelope = wrap(cipher.iv, ciphertext)
            fileStore.writeBytes(encryptedFile, envelope.toByteArray(Charsets.UTF_8))
            auditSink.write(AuditEvent.lockdownEnforced(FEATURE, "Hardware vault encryption completed under device-credential authorization"))
            HardwareVaultResult.OperationSucceeded(envelope.length.toLong())
        } catch (e: UserNotAuthenticatedException) {
            authenticationRequired()
        } catch (e: Exception) {
            val reason = e.message ?: e.javaClass.simpleName
            auditSink.write(AuditEvent.lockdownFailed(FEATURE, "Hardware vault encryption failed: $reason"))
            HardwareVaultResult.OperationFailed(reason)
        }
    }

    suspend fun decryptFile(
        encryptedFile: File,
        plaintextFile: File
    ): HardwareVaultResult = withContext(ioDispatcher) {
        try {
            val wrapped = JSONObject(String(fileStore.readBytes(encryptedFile), Charsets.UTF_8))
            val iv = Base64.decode(wrapped.getString("iv"), Base64.NO_WRAP)
            val ciphertext = Base64.decode(wrapped.getString("ciphertext"), Base64.NO_WRAP)
            val key = getOrCreateKey()
            val cipher = initializeCipher(Cipher.DECRYPT_MODE, key, iv)
                ?: return@withContext authenticationRequired()
            val plaintext = cipher.doFinal(ciphertext)
            fileStore.writeBytes(plaintextFile, plaintext)
            auditSink.write(AuditEvent.lockdownEnforced(FEATURE, "Hardware vault decryption completed under device-credential authorization"))
            HardwareVaultResult.OperationSucceeded(plaintext.size.toLong())
        } catch (e: UserNotAuthenticatedException) {
            authenticationRequired()
        } catch (e: Exception) {
            val reason = e.message ?: e.javaClass.simpleName
            auditSink.write(AuditEvent.lockdownFailed(FEATURE, "Hardware vault decryption failed: $reason"))
            HardwareVaultResult.OperationFailed(reason)
        }
    }

    fun createCredentialConfirmationIntent(): Intent? =
        keyguardManager?.createConfirmDeviceCredentialIntent(
            "Device Credential Required",
            "Authenticate with the device PIN, password, or pattern to authorize one hardware-vault cryptographic operation."
        )

    private fun getOrCreateKey(): SecretKey {
        auditSink.write(AuditEvent.info(FEATURE, "Hardware Key Generation Attempt: Device Credential Required"))
        val key = keyRepository.getOrCreateKey(ALIAS, buildDeviceCredentialKeySpec(ALIAS))
        auditSink.write(AuditEvent.lockdownEnforced(FEATURE, "Hardware Key Generated: Device Credential Required"))
        return key
    }

    private fun initializeCipher(mode: Int, key: SecretKey, iv: ByteArray?): Cipher? {
        auditSink.write(AuditEvent.info(FEATURE, "Cipher Initialization Attempt: Device Credential Required"))
        return try {
            val cipher = cipherFactory.create(ALGORITHM)
            if (mode == Cipher.ENCRYPT_MODE) {
                cipher.init(mode, key)
            } else {
                cipher.init(mode, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
            auditSink.write(AuditEvent.info(FEATURE, "Cipher Initialization Authorized: Device Credential Accepted"))
            cipher
        } catch (e: UserNotAuthenticatedException) {
            auditSink.write(AuditEvent.warning(FEATURE, "Cipher Initialization Denied: Pending User Authentication"))
            null
        }
    }

    private fun authenticationRequired(): HardwareVaultResult =
        HardwareVaultResult.UserAuthenticationRequired(createCredentialConfirmationIntent())

    private fun wrap(iv: ByteArray, ciphertext: ByteArray): String =
        JSONObject()
            .put("version", 1)
            .put("protectionClass", "hardware_device_credential")
            .put("algorithm", ALGORITHM)
            .put("authenticationType", "AUTH_DEVICE_CREDENTIAL")
            .put("authenticationValiditySeconds", 0)
            .put("biometricAuthenticationPermitted", false)
            .put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
            .put("ciphertext", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            .toString()

    interface AuditSink {
        fun write(event: AuditEvent)
    }

    interface KeyRepository {
        fun getOrCreateKey(alias: String, spec: KeyGenParameterSpec): SecretKey
    }

    interface CipherFactory {
        fun create(transformation: String): Cipher
    }

    interface FileStore {
        fun readBytes(file: File): ByteArray
        fun writeBytes(file: File, bytes: ByteArray)
    }

    private class AndroidAuditSink(private val auditLog: AuditLog) : AuditSink {
        override fun write(event: AuditEvent) {
            auditLog.write(event)
        }
    }

    private class AndroidKeyRepository : KeyRepository {
        override fun getOrCreateKey(alias: String, spec: KeyGenParameterSpec): SecretKey {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
            keyStore.load(null)
            if (keyStore.containsAlias(alias)) {
                return (keyStore.getEntry(alias, null) as KeyStore.SecretKeyEntry).secretKey
            }
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            generator.init(spec)
            return generator.generateKey()
        }
    }

    private class AndroidCipherFactory : CipherFactory {
        override fun create(transformation: String): Cipher = Cipher.getInstance(transformation)
    }

    private class AndroidFileStore : FileStore {
        override fun readBytes(file: File): ByteArray = file.readBytes()

        override fun writeBytes(file: File, bytes: ByteArray) {
            file.parentFile?.mkdirs()
            file.writeBytes(bytes)
        }
    }

    companion object {
        const val ALIAS = "sentinel_hardware_vault_device_credential"
        const val ALGORITHM = "AES/GCM/NoPadding"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val FEATURE = "hardware_vault"
        private const val GCM_TAG_BITS = 128

        fun buildDeviceCredentialKeySpec(alias: String = ALIAS): KeyGenParameterSpec {
            require(Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                "Device-credential-only per-operation keys require API 30 or newer."
            }
            return KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_DEVICE_CREDENTIAL)
                .setInvalidatedByBiometricEnrollment(false)
                .build()
        }
    }
}
