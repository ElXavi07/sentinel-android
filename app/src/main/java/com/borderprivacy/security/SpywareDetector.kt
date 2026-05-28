package com.borderprivacy.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.view.accessibility.AccessibilityManager
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.util.Locale

sealed class SpywareScanResult {
    data class Completed(val result: TapDetectionResult) : SpywareScanResult()
    data class CompletedWithObservationGaps(val result: TapDetectionResult) : SpywareScanResult()
}

class SpywareDetector @JvmOverloads constructor(
    context: Context,
    private val auditLog: AuditLog = AuditLog.getInstance(context),
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext

    fun scan(): TapDetectionResult = runBlocking {
        when (val result = scanAsync()) {
            is SpywareScanResult.Completed -> result.result
            is SpywareScanResult.CompletedWithObservationGaps -> result.result
        }
    }

    suspend fun scanAsync(): SpywareScanResult = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "initiating surveillanceware heuristic inspection"))
        val result = TapDetectionResult("Spy Apps")
        var observationGap = false
        runCatching { checkKnownPackages(result) }.onFailure { observationGap = true }
        runCatching { checkSuspiciousPermissions(result) }.onFailure { observationGap = true }
        runCatching { checkHiddenApps(result) }.onFailure { observationGap = true }
        runCatching { checkProcesses(result) }.onFailure { observationGap = true }
        runCatching { checkAccessibility(result) }.onFailure { observationGap = true }
        auditLog.write(
            if (result.hasHigh()) AuditEvent.warning(FEATURE, "surveillanceware inspection produced high-severity findings")
            else AuditEvent.info(FEATURE, "surveillanceware inspection completed without high-severity findings")
        )
        if (observationGap) SpywareScanResult.CompletedWithObservationGaps(result) else SpywareScanResult.Completed(result)
    }

    private fun checkKnownPackages(result: TapDetectionResult) {
        val pm = appContext.packageManager
        for (pkg in pm.getInstalledPackages(0)) {
            if (KNOWN_SPYWARE_PACKAGES.contains(pkg.packageName)) {
                result.add(
                    TapFinding(
                        TapFinding.Severity.HIGH,
                        "Known monitoring app detected: ${pkg.packageName}",
                        "An app commonly used for surveillance or tracking has been found on your device.",
                        pkg.packageName
                    )
                )
            }
        }
    }

    private fun checkSuspiciousPermissions(result: TapDetectionResult) {
        val pm = appContext.packageManager
        for (pkg in pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
            if (isSystem(pkg) || isSafe(pkg.packageName)) continue
            val perms = pkg.requestedPermissions?.toSet() ?: emptySet()
            val combo1 = perms.contains("android.permission.READ_SMS") &&
                perms.contains("android.permission.ACCESS_FINE_LOCATION") &&
                perms.contains("android.permission.RECORD_AUDIO")
            val combo2 = perms.contains("android.permission.READ_CONTACTS") &&
                perms.contains("android.permission.READ_CALL_LOG") &&
                perms.contains("android.permission.ACCESS_FINE_LOCATION") &&
                perms.contains("android.permission.CAMERA")
            if (combo1 || combo2) {
                val label = pkg.applicationInfo?.loadLabel(pm) ?: pkg.packageName
                result.add(
                    TapFinding(
                        TapFinding.Severity.HIGH,
                        "App with surveillance-level permissions: $label",
                        "This app has an unusual combination of permissions that could monitor location, communications, and surroundings.",
                        "${pkg.packageName} permissions=$perms"
                    )
                )
            }
        }
    }

    private fun checkHiddenApps(result: TapDetectionResult) {
        val pm = appContext.packageManager
        for (pkg in pm.getInstalledPackages(0)) {
            if (isSystem(pkg) || isSafe(pkg.packageName)) continue
            val launch: Intent? = pm.getLaunchIntentForPackage(pkg.packageName)
            if (launch == null) {
                result.add(
                    TapFinding(
                        TapFinding.Severity.MEDIUM,
                        "Hidden app with no icon: ${pkg.packageName}",
                        "An app is installed that has no visible icon. Some monitoring apps hide this way.",
                        pkg.packageName
                    )
                )
            }
        }
    }

    private fun checkProcesses(result: TapDetectionResult) {
        val ps = rootExecutor.exec("ps -A").stdout
        for (line in ps.split(Regex("\\R"))) {
            val lower = line.lowercase(Locale.US)
            if (lower.contains("spy") || lower.contains("track") || lower.contains("monitor") ||
                lower.contains("keylog") || lower.contains("record") || lower.contains("intercept") ||
                lower.contains("inject")
            ) {
                result.add(
                    TapFinding(
                        TapFinding.Severity.MEDIUM,
                        "Suspicious process running",
                        "A running process has a name associated with monitoring software. This may be a false positive.",
                        line
                    )
                )
            }
        }
    }

    private fun checkAccessibility(result: TapDetectionResult) {
        val manager = appContext.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        val services = manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
        for (service in services) {
            val id = service.id
            if (!isSafe(id)) {
                result.add(
                    TapFinding(
                        TapFinding.Severity.HIGH,
                        "Accessibility service enabled",
                        "An accessibility service can read your screen and what you type. Review it if you did not enable it.",
                        id
                    )
                )
            }
        }
    }

    private fun isSystem(pkg: PackageInfo): Boolean =
        pkg.applicationInfo?.let { it.flags and ApplicationInfo.FLAG_SYSTEM != 0 } == true

    private fun isSafe(pkg: String?): Boolean =
        pkg == null || SAFE_PREFIXES.any { pkg.startsWith(it) }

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
            val result = RootCommandExecutor.run(context, "spyware detection", command)
            return RootCommandOutput(
                success = result.success,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    companion object {
        private const val FEATURE = "spyware_detection"
        private val KNOWN_SPYWARE_PACKAGES = setOf(
            "com.android.remotecontrol", "com.hellospy.system", "com.copy9.android",
            "com.mspy.android", "com.flexispy.android", "com.spymaster.android",
            "com.highster.android", "com.iSpyoo.android", "com.spybubble",
            "com.android.systemmanager.rat", "org.microemu.android.model.common.RAT",
            "com.cerberusapp.agent", "com.kidsguard", "com.safekidzone",
            "com.familykeeper", "com.trackview", "com.ispyoo",
            "com.wifianalyzer.mobile.rat", "com.android.callrecorder", "com.evenwell.evassistant"
        )
        private val SAFE_PREFIXES = listOf(
            "com.android", "com.google", "com.qualcomm", "com.samsung", "com.oneplus",
            "com.oplus", "com.coloros", "com.mediatek"
        )
    }
}
