package com.borderprivacy.security

import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.test.StandardTestDispatcher
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class BaselineCustodyManagerTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val dispatcher = StandardTestDispatcher()

    @Test
    fun compareBaselineObjectProducesDeterministicOrderedDiff() {
        val source = FakeSnapshotSource(
            current = JSONObject()
                .put("adbEnabled", 1)
                .put("airplaneMode", 0)
                .put("usbFunctions", "adb")
                .put("selinux", "Permissive")
                .put("verifiedBootState", "orange")
                .put("vbmetaDeviceState", "unlocked")
                .put("accounts", JSONArray().put(JSONObject()))
                .put("packages", JSONArray().put(JSONObject()).put(JSONObject()))
                .put("magiskModules", JSONArray())
                .put("tamperReport", JSONObject().put("sourceApkSha256", "new").put("signingCertSha256", "same"))
                .put("rootWarnings", JSONArray().put("ADB is enabled."))
        )
        val old = JSONObject()
            .put("adbEnabled", 0)
            .put("airplaneMode", 0)
            .put("usbFunctions", "none")
            .put("selinux", "Enforcing")
            .put("verifiedBootState", "green")
            .put("vbmetaDeviceState", "locked")
            .put("accounts", JSONArray())
            .put("packages", JSONArray().put(JSONObject()))
            .put("magiskModules", JSONArray().put("oldmodule"))
            .put("tamperReport", JSONObject().put("sourceApkSha256", "old").put("signingCertSha256", "same"))
        val manager = manager(source)
        val baseline = JSONObject().put("snapshot", old).put("signature", "sig:${old}")

        val result = manager.compareBaselineObject(baseline)
        val changes = result.getJSONArray("changes")

        assertTrue(result.getBoolean("baselineSignatureValid"))
        assertEquals("ADB setting changed", changes.getJSONObject(0).getString("label"))
        assertEquals("USB function state changed", changes.getJSONObject(1).getString("label"))
        assertEquals("SELinux mode changed", changes.getJSONObject(2).getString("label"))
        assertEquals("Verified boot state changed", changes.getJSONObject(3).getString("label"))
        assertEquals("VBMeta/device state changed", changes.getJSONObject(4).getString("label"))
        assertEquals("Account inventory count changed", changes.getJSONObject(5).getString("label"))
        assertEquals("Package inventory count changed", changes.getJSONObject(6).getString("label"))
        assertEquals("Magisk module count changed", changes.getJSONObject(7).getString("label"))
        assertEquals("Sentinel Privacy APK hash changed", changes.getJSONObject(8).getString("label"))
        assertEquals(9, changes.length())
    }

    @Test
    fun compareBaselineObjectMarksInvalidSignature() {
        val source = FakeSnapshotSource(JSONObject().put("rootWarnings", JSONArray()))
        val old = JSONObject().put("rootWarnings", JSONArray())
        val manager = manager(source)

        val result = manager.compareBaselineObject(JSONObject().put("snapshot", old).put("signature", "wrong"))

        assertFalse(result.getBoolean("baselineSignatureValid"))
    }

    private fun manager(source: FakeSnapshotSource): BaselineCustodyManager =
        BaselineCustodyManager(
            context = context,
            cryptoStore = CryptoStore(),
            dataProtectionManager = DataProtectionManager(CryptoStore()),
            reporter = DevicePostureReporter(context),
            auditLog = AuditLog(context),
            ioDispatcher = dispatcher,
            snapshotSource = source,
            baselineCrypto = FakeCrypto()
        )

    private class FakeSnapshotSource(
        private val current: JSONObject
    ) : BaselineCustodyManager.PostureSnapshotSource {
        override suspend fun snapshot(): JSONObject = current
        override suspend fun privacyPosture(): JSONObject = JSONObject().put("score", 100)
        override fun snapshotBlocking(): JSONObject = current
        override fun tapDetectionSummary(): JSONObject = JSONObject().put("neverScanned", true)
    }

    private class FakeCrypto : BaselineCustodyManager.BaselineCrypto {
        override fun sign(payload: String): String = "sig:$payload"
        override fun verify(payload: String, signature: String): Boolean = signature == sign(payload)
    }
}
