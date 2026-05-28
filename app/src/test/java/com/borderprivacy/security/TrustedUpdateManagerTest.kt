package com.borderprivacy.security

import androidx.test.core.app.ApplicationProvider
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(RobolectricTestRunner::class)
class TrustedUpdateManagerTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private lateinit var auditLog: AuditLog
    private lateinit var keyPair: KeyPair
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        auditLog = AuditLog.getInstance(context)
        auditLog.clear()
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(2048)
        keyPair = generator.generateKeyPair()
    }

    @Test
    fun verifyPackageRejectsApkShaMismatch() {
        val manager = manager(RecordingRoot(), StaticDownloader(ByteArray(0)))
        val zip = File(context.cacheDir, "bad-update.zip")
        val apk = "apk".toByteArray()
        val manifest = """{"sha256":"deadbeef"}""".toByteArray()
        zip.writeBytes(updateZip(apk, manifest))

        val error = runCatching { manager.verifyPackage(zip) }.exceptionOrNull()

        assertTrue(error is SecurityException)
        assertEquals("APK SHA-256 mismatch.", error?.message)
    }

    @Test
    fun downloadVerifyAndInstallUsesLowLevelLibsuInstallCommand() = runTest(dispatcher) {
        val root = RecordingRoot()
        val apk = "verified apk bytes".toByteArray()
        val manifest = """{"sha256":"${sha256(apk)}","versionCode":99}""".toByteArray()
        val downloader = StaticDownloader(updateZip(apk, manifest))
        val manager = manager(root, downloader)

        val result = manager.downloadVerifyAndInstallAsync("http://updates.local")

        assertTrue(result.getBoolean("installed"))
        assertEquals(1, root.commands.size)
        assertTrue(root.commands.single().startsWith("pm install -r -d '"))
        assertTrue(root.commands.single().endsWith("pending_update.apk'"))
    }

    private fun manager(
        root: RecordingRoot,
        downloader: TrustedUpdateManager.Downloader
    ): TrustedUpdateManager =
        TrustedUpdateManager(
            context = context,
            auditLog = auditLog,
            rootExecutor = root,
            downloader = downloader,
            trustedPublicKey = keyPair.public,
            ioDispatcher = dispatcher
        )

    private fun updateZip(apk: ByteArray, manifest: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            zip.putNextEntry(ZipEntry("app.apk"))
            zip.write(apk)
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("signature.bin"))
            zip.write(sign(apk))
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("manifest.json"))
            zip.write(manifest)
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("manifest.sig"))
            zip.write(sign(manifest))
            zip.closeEntry()
        }
        return out.toByteArray()
    }

    private fun sign(data: ByteArray): ByteArray {
        val signature = Signature.getInstance("RSASSA-PSS")
        signature.setParameter(PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1))
        signature.initSign(keyPair.private)
        signature.update(data)
        return signature.sign()
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString(separator = "") { "%02x".format(it) }

    private class RecordingRoot : TrustedUpdateManager.RootExecutor {
        val commands = mutableListOf<String>()

        override fun exec(command: String, timeoutMs: Long): TrustedUpdateManager.RootCommandOutput {
            commands += command
            return TrustedUpdateManager.RootCommandOutput(isSuccess = true)
        }
    }

    private class StaticDownloader(
        private val body: ByteArray
    ) : TrustedUpdateManager.Downloader {
        override fun getBytes(url: String): ByteArray = body
    }
}
