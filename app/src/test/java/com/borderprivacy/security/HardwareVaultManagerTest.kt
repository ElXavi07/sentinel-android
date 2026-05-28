package com.borderprivacy.security

import android.os.Build
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import androidx.test.core.app.ApplicationProvider
import com.borderprivacy.security.audit.AuditEvent
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.VANILLA_ICE_CREAM])
class HardwareVaultManagerTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val dispatcher = StandardTestDispatcher()

    @Test
    fun keySpecRequiresAes256GcmAndDeviceCredentialOnlyWithZeroSecondValidity() {
        val spec = HardwareVaultManager.buildDeviceCredentialKeySpec("test_hardware_vault")

        assertEquals("test_hardware_vault", spec.keystoreAlias)
        assertEquals(
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            spec.purposes
        )
        assertEquals(256, spec.keySize)
        assertArrayEquals(arrayOf(KeyProperties.BLOCK_MODE_GCM), spec.blockModes)
        assertArrayEquals(arrayOf(KeyProperties.ENCRYPTION_PADDING_NONE), spec.encryptionPaddings)
        assertTrue(spec.isUserAuthenticationRequired)
        assertEquals(0, spec.userAuthenticationValidityDurationSeconds)
        assertEquals(KeyProperties.AUTH_DEVICE_CREDENTIAL, spec.userAuthenticationType)
        assertFalse(spec.isInvalidatedByBiometricEnrollment)
    }

    @Test
    fun encryptionReturnsAuthenticationRequiredWhenCipherInitializationRequiresFreshCredential() = runTest(dispatcher) {
        val audit = RecordingAuditSink()
        val fileStore = RecordingFileStore()
        val manager = HardwareVaultManager(
            context = context,
            auditSink = audit,
            keyRepository = FakeKeyRepository(),
            cipherFactory = AuthenticationDeniedCipherFactory(),
            fileStore = fileStore,
            ioDispatcher = dispatcher
        )

        val result = manager.encryptFile(File("plain"), File("encrypted"))

        assertTrue(result is HardwareVaultResult.UserAuthenticationRequired)
        assertTrue(fileStore.reads.isEmpty())
        assertTrue(fileStore.writes.isEmpty())
        assertTrue(audit.details.any { it.contains("Hardware Key Generated: Device Credential Required") })
        assertTrue(audit.details.any { it.contains("Cipher Initialization Denied: Pending User Authentication") })
    }

    @Test
    fun encryptAndDecryptPerformFileIoThroughInjectedStore() = runTest(dispatcher) {
        val audit = RecordingAuditSink()
        val fileStore = RecordingFileStore()
        val keyRepository = FakeKeyRepository()
        val manager = HardwareVaultManager(
            context = context,
            auditSink = audit,
            keyRepository = keyRepository,
            cipherFactory = JvmCipherFactory(),
            fileStore = fileStore,
            ioDispatcher = dispatcher
        )
        val plain = File("plain.txt")
        val encrypted = File("vault.bin")
        val decrypted = File("decrypted.txt")
        fileStore.files[plain.path] = "classified research notes".toByteArray()

        val encryptResult = manager.encryptFile(plain, encrypted)
        val decryptResult = manager.decryptFile(encrypted, decrypted)

        assertTrue(encryptResult is HardwareVaultResult.OperationSucceeded)
        assertTrue(decryptResult is HardwareVaultResult.OperationSucceeded)
        assertEquals(listOf(plain.path, encrypted.path), fileStore.reads)
        assertEquals(listOf(encrypted.path, decrypted.path), fileStore.writes)
        assertEquals("classified research notes", String(fileStore.files.getValue(decrypted.path)))
        assertTrue(audit.details.any { it.contains("Hardware vault encryption completed under device-credential authorization") })
        assertTrue(audit.details.any { it.contains("Hardware vault decryption completed under device-credential authorization") })
    }

    private class RecordingAuditSink : HardwareVaultManager.AuditSink {
        val details = mutableListOf<String>()
        override fun write(event: AuditEvent) {
            details += event.detail
        }
    }

    private class FakeKeyRepository : HardwareVaultManager.KeyRepository {
        private val key = SecretKeySpec(ByteArray(32) { index -> index.toByte() }, "AES")
        override fun getOrCreateKey(alias: String, spec: android.security.keystore.KeyGenParameterSpec): SecretKey = key
    }

    private class JvmCipherFactory : HardwareVaultManager.CipherFactory {
        override fun create(transformation: String): Cipher = Cipher.getInstance(transformation)
    }

    private class AuthenticationDeniedCipherFactory : HardwareVaultManager.CipherFactory {
        override fun create(transformation: String): Cipher {
            throw UserNotAuthenticatedException("credential authentication pending")
        }
    }

    private class RecordingFileStore : HardwareVaultManager.FileStore {
        val files = mutableMapOf<String, ByteArray>()
        val reads = mutableListOf<String>()
        val writes = mutableListOf<String>()

        override fun readBytes(file: File): ByteArray {
            reads += file.path
            return files.getValue(file.path)
        }

        override fun writeBytes(file: File, bytes: ByteArray) {
            writes += file.path
            files[file.path] = bytes
        }
    }
}
