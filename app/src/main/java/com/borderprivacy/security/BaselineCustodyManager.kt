package com.borderprivacy.security

import android.hardware.biometrics.BiometricPrompt
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets

class BaselineCustodyManager @JvmOverloads constructor(
    private val context: android.content.Context,
    private val cryptoStore: CryptoStore,
    private val dataProtectionManager: DataProtectionManager,
    private val reporter: DevicePostureReporter,
    private val auditLog: AuditLog,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val snapshotSource: PostureSnapshotSource = ReporterSnapshotSource(reporter),
    private val baselineCrypto: BaselineCrypto = AndroidBaselineCrypto(cryptoStore)
) {
    private val appContext = context.applicationContext

    @Throws(Exception::class)
    fun createSignedBaseline(): JSONObject = runBlocking { createSignedBaselineAsync(null) }

    @Throws(Exception::class)
    fun createSignedBaseline(cryptoObject: BiometricPrompt.CryptoObject): JSONObject =
        runBlocking { createSignedBaselineAsync(cryptoObject) }

    @Throws(Exception::class)
    fun compareToBaseline(): JSONObject = runBlocking { compareToBaselineAsync(null) }

    @Throws(Exception::class)
    fun compareToBaseline(cryptoObject: BiometricPrompt.CryptoObject): JSONObject =
        runBlocking { compareToBaselineAsync(cryptoObject) }

    @Throws(Exception::class)
    fun exportCustodyReport(): JSONObject = runBlocking { exportCustodyReportAsync(null) }

    @Throws(Exception::class)
    fun exportCustodyReport(cryptoObject: BiometricPrompt.CryptoObject): JSONObject =
        runBlocking { exportCustodyReportAsync(cryptoObject) }

    suspend fun createSignedBaselineAsync(cryptoObject: BiometricPrompt.CryptoObject?): JSONObject = withContext(ioDispatcher) {
        val snapshot = snapshotSource.snapshot()
        val payload = snapshot.toString()
        val baseline = JSONObject()
            .put("version", 1)
            .put("snapshot", snapshot)
            .put("signature", baselineCrypto.sign(payload))
        writeProtectedFile("baseline.json", baseline.toString(2), cryptoObject)
        auditLog.append("baseline_created", if (cryptoObject == null) "Signed device baseline created" else "Class A protected signed device baseline created")
        baseline
    }

    suspend fun compareToBaselineAsync(cryptoObject: BiometricPrompt.CryptoObject?): JSONObject = withContext(ioDispatcher) {
        val file = File(appContext.filesDir, "baseline.json")
        if (!file.exists()) return@withContext JSONObject().put("error", "No signed baseline exists yet.")
        compareBaselineObject(readMaybeProtectedJson(file, cryptoObject))
    }

    suspend fun exportCustodyReportAsync(cryptoObject: BiometricPrompt.CryptoObject?): JSONObject = withContext(ioDispatcher) {
        val baselineComparison = if (cryptoObject == null) {
            compareToBaselineAsync(null)
        } else {
            runCatching { compareToBaselineAsync(null) }.getOrElse {
                JSONObject()
                    .put("warning", "Baseline comparison unavailable during report export")
                    .put("detail", it.toString())
            }
        }
        val report = JSONObject()
            .put("createdAtUtc", System.currentTimeMillis())
            .put("posture", snapshotSource.privacyPosture())
            .put("baselineComparison", baselineComparison)
            .put("signature", "")
        if (cryptoObject != null) {
            report.put("tamperReport", TamperDetector(appContext).report())
            report.put("tapDetection", snapshotSource.tapDetectionSummary())
        }
        val payload = report.toString()
        report.put("signature", cryptoStore.sign(payload))
        writeProtectedFile("custody-report.json", report.toString(2), cryptoObject)
        auditLog.append("custody_report_exported", if (cryptoObject == null) "Signed custody report exported" else "Class A protected signed custody report exported")
        report
    }

    fun compareBaselineObject(baseline: JSONObject): JSONObject {
        val oldState = baseline.getJSONObject("snapshot")
        val valid = baselineCrypto.verify(oldState.toString(), baseline.getString("signature"))
        val current = snapshotSource.snapshotBlocking()
        val changes = JSONArray()
        compareScalar(changes, oldState, current, "adbEnabled", "ADB setting changed")
        compareScalar(changes, oldState, current, "airplaneMode", "Airplane mode changed")
        compareScalar(changes, oldState, current, "usbFunctions", "USB function state changed")
        compareScalar(changes, oldState, current, "selinux", "SELinux mode changed")
        compareScalar(changes, oldState, current, "verifiedBootState", "Verified boot state changed")
        compareScalar(changes, oldState, current, "vbmetaDeviceState", "VBMeta/device state changed")
        compareArraySize(changes, oldState, current, "accounts", "Account inventory count changed")
        compareArraySize(changes, oldState, current, "packages", "Package inventory count changed")
        compareArraySize(changes, oldState, current, "magiskModules", "Magisk module count changed")
        val oldTamper = oldState.optJSONObject("tamperReport")
        val currentTamper = current.optJSONObject("tamperReport")
        if (oldTamper != null && currentTamper != null) {
            compareScalar(changes, oldTamper, currentTamper, "sourceApkSha256", "Sentinel Privacy APK hash changed")
            compareScalar(changes, oldTamper, currentTamper, "signingCertSha256", "Sentinel Privacy signing certificate changed")
        }
        return JSONObject()
            .put("baselineSignatureValid", valid)
            .put("changes", changes)
            .put("recentEvents", auditLog.readLatest(80))
            .put("currentWarnings", current.optJSONArray("rootWarnings"))
    }

    private fun writeProtectedFile(name: String, value: String, cryptoObject: BiometricPrompt.CryptoObject?) {
        val encrypted = if (cryptoObject == null) {
            dataProtectionManager.encryptWithClassA(value.toByteArray(StandardCharsets.UTF_8))
        } else {
            dataProtectionManager.encryptWithClassA(value.toByteArray(StandardCharsets.UTF_8), cryptoObject)
        }
        File(appContext.filesDir, name).writeBytes(encrypted)
    }

    private fun readMaybeProtectedJson(file: File, cryptoObject: BiometricPrompt.CryptoObject?): JSONObject {
        val bytes = file.readBytes()
        val raw = JSONObject(String(bytes, StandardCharsets.UTF_8))
        if (raw.has("snapshot")) return raw
        val decrypted = dataProtectionManager.decryptWithClassA(bytes, cryptoObject)
        return JSONObject(String(decrypted, StandardCharsets.UTF_8))
    }

    private fun compareScalar(changes: JSONArray, oldState: JSONObject, current: JSONObject, key: String, label: String) {
        val oldValue = oldState.optString(key, "")
        val newValue = current.optString(key, "")
        if (oldValue != newValue) {
            changes.put(JSONObject().put("label", label).put("before", oldValue).put("after", newValue).put("confidence", "high"))
        }
    }

    private fun compareArraySize(changes: JSONArray, oldState: JSONObject, current: JSONObject, key: String, label: String) {
        val oldSize = oldState.optJSONArray(key)?.length() ?: 0
        val newSize = current.optJSONArray(key)?.length() ?: 0
        if (oldSize != newSize) {
            changes.put(JSONObject().put("label", label).put("before", oldSize).put("after", newSize).put("confidence", "medium"))
        }
    }

    interface PostureSnapshotSource {
        suspend fun snapshot(): JSONObject
        suspend fun privacyPosture(): JSONObject
        fun snapshotBlocking(): JSONObject
        fun tapDetectionSummary(): JSONObject
    }

    interface BaselineCrypto {
        fun sign(payload: String): String
        fun verify(payload: String, signature: String): Boolean
    }

    private class ReporterSnapshotSource(
        private val reporter: DevicePostureReporter
    ) : PostureSnapshotSource {
        override suspend fun snapshot(): JSONObject = reporter.snapshotDeviceStateAsync()
        override suspend fun privacyPosture(): JSONObject = reporter.privacyPostureReportAsync()
        override fun snapshotBlocking(): JSONObject = reporter.snapshotDeviceState()
        override fun tapDetectionSummary(): JSONObject = reporter.lastTapDetectionSummary()
    }

    private class AndroidBaselineCrypto(
        private val cryptoStore: CryptoStore
    ) : BaselineCrypto {
        override fun sign(payload: String): String = cryptoStore.sign(payload)
        override fun verify(payload: String, signature: String): Boolean = cryptoStore.verify(payload, signature)
    }
}
