package com.borderprivacy.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

sealed class TamperInspectionResult {
    data class Attested(val report: JSONObject) : TamperInspectionResult()
    data class IntegrityDeviation(val report: JSONObject) : TamperInspectionResult()
    data class InspectionFailed(val report: JSONObject) : TamperInspectionResult()
}

class TamperDetector @JvmOverloads constructor(
    context: Context,
    private val auditLog: AuditLog = AuditLog.getInstance(context),
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext

    fun report(): JSONObject = runBlocking {
        when (val result = reportAsync()) {
            is TamperInspectionResult.Attested -> result.report
            is TamperInspectionResult.IntegrityDeviation -> result.report
            is TamperInspectionResult.InspectionFailed -> result.report
        }
    }

    suspend fun reportAsync(): TamperInspectionResult = withContext(ioDispatcher) {
        val report = JSONObject()
        try {
            auditLog.write(AuditEvent.info(FEATURE, "initiating Sentinel package-integrity attestation"))
            val packageName = appContext.packageName
            val sourceDir = appContext.applicationInfo.sourceDir
            val apkHash = sha256(File(sourceDir))
            val moduleExpected = command("[ -f $MODULE_HASH ] && cat $MODULE_HASH || true").trim()
            val moduleFound = command("[ -f $MODULE_APK ] && sha256sum $MODULE_APK 2>/dev/null | awk '{print \$1}' || true").trim()
            val modulePresent = moduleFound.isNotEmpty()
            val moduleHashOk = !modulePresent || (moduleExpected.isNotEmpty() && moduleExpected == moduleFound)
            val ok = packageName == "com.borderprivacy.security" && moduleHashOk && apkHash.length == 64
            report
                .put("packageName", packageName)
                .put("versionName", packageInfo().versionName)
                .put("sourceDir", sourceDir)
                .put("sourceApkSha256", apkHash)
                .put("signingCertSha256", signingCertificateDigest())
                .put("installerPackage", installerPackage() ?: JSONObject.NULL)
                .put("isSystemApp", appContext.applicationInfo.flags and ApplicationInfo.FLAG_SYSTEM != 0)
                .put("isUpdatedSystemApp", appContext.applicationInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0)
                .put("modulePresent", modulePresent)
                .put("moduleExpectedSha256", moduleExpected)
                .put("moduleFoundSha256", moduleFound)
                .put("moduleHashOk", moduleHashOk)
                .put("tamperLog", command("[ -s $MODULE_DIR/tamper.log ] && tail -n 20 $MODULE_DIR/tamper.log || true"))
                .put("ok", ok)
            if (ok) {
                auditLog.write(AuditEvent.info(FEATURE, "package-integrity attestation passed"))
                TamperInspectionResult.Attested(report)
            } else {
                auditLog.write(AuditEvent.warning(FEATURE, "package-integrity deviation observed"))
                TamperInspectionResult.IntegrityDeviation(report)
            }
        } catch (e: Exception) {
            report.put("ok", false).put("error", e.toString())
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "package-integrity attestation failed: ${e.message ?: e.javaClass.simpleName}"))
            TamperInspectionResult.InspectionFailed(report)
        }
    }

    private fun packageInfo(): PackageInfo =
        appContext.packageManager.getPackageInfo(
            appContext.packageName,
            if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        )

    private fun signingCertificateDigest(): String {
        val info = packageInfo()
        val signingInfo = if (Build.VERSION.SDK_INT >= 28) info.signingInfo else null
        val signatures: Array<Signature>? =
            if (Build.VERSION.SDK_INT >= 28 && signingInfo != null) {
                if (signingInfo.hasMultipleSigners()) signingInfo.apkContentsSigners else signingInfo.signingCertificateHistory
            } else {
                @Suppress("DEPRECATION")
                info.signatures
            }
        if (signatures.isNullOrEmpty()) return ""
        return MessageDigest.getInstance("SHA-256")
            .digest(signatures[0].toByteArray())
            .toHex()
    }

    private fun installerPackage(): String? =
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                appContext.packageManager.getInstallSourceInfo(appContext.packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                appContext.packageManager.getInstallerPackageName(appContext.packageName)
            }
        } catch (_: Exception) {
            null
        }

    private fun sha256(file: File): String =
        MessageDigest.getInstance("SHA-256")
            .digest(file.readBytes())
            .toHex()

    private fun command(command: String): String {
        val result = rootExecutor.exec(command)
        return if (result.success) result.stdout else ""
    }

    interface RootExecutor {
        fun exec(command: String): RootCommandOutput
    }

    data class RootCommandOutput(
        val success: Boolean,
        val stdout: String = "",
        val stderr: String = ""
    )

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RootCommandOutput {
            val result = RootCommandExecutor.run(context, "tamper detection", command)
            return RootCommandOutput(
                success = result.success,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    companion object {
        private const val FEATURE = "tamper_detection"
        private const val MODULE_DIR = "/data/adb/modules/PrivacyLock"
        private const val MODULE_APK = "$MODULE_DIR/system/priv-app/PrivacyLock/PrivacyLock.apk"
        private const val MODULE_HASH = "$MODULE_DIR/apk_sha256.txt"

        private fun ByteArray.toHex(): String = joinToString(separator = "") { "%02x".format(it) }
    }
}
