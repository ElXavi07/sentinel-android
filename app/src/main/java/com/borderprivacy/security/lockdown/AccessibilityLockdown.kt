package com.borderprivacy.security.lockdown

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.view.accessibility.AccessibilityManager
import com.borderprivacy.security.RootCommandExecutor
import com.borderprivacy.security.admin.SentinelAdminReceiver
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

sealed class LockdownResult {
    data class Enforced(
        val whitelistedPackages: List<String>,
        val selinuxMethod: SelinuxMethod
    ) : LockdownResult()

    data class DpmFailed(
        val reason: String,
        val whitelistedPackages: List<String> = emptyList()
    ) : LockdownResult()

    data class SelinuxFailed(
        val reason: String,
        val whitelistedPackages: List<String>
    ) : LockdownResult()
}

enum class SelinuxMethod {
    MAGISK_POLICY,
    LOAD_POLICY
}

class AccessibilityLockdown(
    context: Context,
    private val auditLog: AuditLog,
    private val devicePolicy: DevicePolicyController =
        AndroidDevicePolicyController(context, SentinelAdminReceiver.component(context)),
    private val accessibilityServices: AccessibilityServiceSource =
        AndroidAccessibilityServiceSource(context),
    private val selinuxInjector: SelinuxPolicyInjector =
        LibsuSelinuxPolicyInjector(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val packageName = context.applicationContext.packageName

    suspend fun enforce(): LockdownResult {
        auditLog.write(AuditEvent.info(FEATURE, "building accessibility whitelist"))
        val whitelist = buildWhitelist()
        auditLog.write(
            AuditEvent.info(
                FEATURE,
                "whitelisted packages: ${whitelist.joinToString(separator = ",")}"
            )
        )

        auditLog.write(AuditEvent.info(FEATURE, "applying DPM accessibility whitelist"))
        val dpmResult = try {
            devicePolicy.setPermittedAccessibilityServices(whitelist)
        } catch (e: RuntimeException) {
            DpmApplyResult.Failure(e.message ?: e.javaClass.simpleName)
        }

        if (dpmResult is DpmApplyResult.Failure) {
            val reason = dpmResult.reason.ifBlank { "DPM rejected accessibility whitelist" }
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "DPM failed: $reason"))
            return LockdownResult.DpmFailed(reason, whitelist)
        }

        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "DPM whitelist active"))
        auditLog.write(
            AuditEvent.info(
                FEATURE,
                "injecting SELinux deny rule: $SELINUX_DENY_RULE"
            )
        )

        val selinuxResult = withContext(ioDispatcher) {
            selinuxInjector.injectDenyRule(SELINUX_DENY_RULE)
        }

        return when (selinuxResult) {
            is SelinuxInjectionResult.Success -> {
                auditLog.write(
                    AuditEvent.lockdownEnforced(
                        FEATURE,
                        "SELinux injection succeeded via ${selinuxResult.method}"
                    )
                )
                LockdownResult.Enforced(whitelist, selinuxResult.method)
            }
            is SelinuxInjectionResult.Failure -> {
                auditLog.write(
                    AuditEvent.lockdownFailed(
                        FEATURE,
                        "SELinux injection failed: ${selinuxResult.reason}"
                    )
                )
                LockdownResult.SelinuxFailed(selinuxResult.reason, whitelist)
            }
        }
    }

    private fun buildWhitelist(): List<String> =
        (accessibilityServices.installedSystemServicePackages() + packageName)
            .filter { it.isNotBlank() }
            .distinct()
            .sorted()

    interface DevicePolicyController {
        fun setPermittedAccessibilityServices(whitelistedPackages: List<String>): DpmApplyResult
    }

    interface AccessibilityServiceSource {
        fun installedSystemServicePackages(): List<String>
    }

    interface SelinuxPolicyInjector {
        fun injectDenyRule(rule: String): SelinuxInjectionResult
    }

    sealed class DpmApplyResult {
        data object Applied : DpmApplyResult()
        data class Failure(val reason: String) : DpmApplyResult()
    }

    sealed class SelinuxInjectionResult {
        data class Success(val method: SelinuxMethod) : SelinuxInjectionResult()
        data class Failure(val reason: String) : SelinuxInjectionResult()
    }

    private class AndroidDevicePolicyController(
        private val context: Context,
        private val adminComponent: ComponentName
    ) : DevicePolicyController {
        private val dpm =
            context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager

        override fun setPermittedAccessibilityServices(
            whitelistedPackages: List<String>
        ): DpmApplyResult =
            try {
                dpm.setPermittedAccessibilityServices(adminComponent, whitelistedPackages)
                DpmApplyResult.Applied
            } catch (e: SecurityException) {
                DpmApplyResult.Failure(e.message ?: "Device Owner privilege missing")
            } catch (e: IllegalArgumentException) {
                DpmApplyResult.Failure(e.message ?: "Malformed accessibility whitelist")
            }
    }

    private class AndroidAccessibilityServiceSource(
        context: Context
    ) : AccessibilityServiceSource {
        private val appContext = context.applicationContext
        private val accessibilityManager =
            appContext.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager

        override fun installedSystemServicePackages(): List<String> =
            accessibilityManager.installedAccessibilityServiceList
                .mapNotNull { info: AccessibilityServiceInfo ->
                    val pkg = info.resolveInfo?.serviceInfo?.packageName ?: return@mapNotNull null
                    val flags = try {
                        appContext.packageManager.getApplicationInfo(pkg, 0).flags
                    } catch (_: PackageManager.NameNotFoundException) {
                        return@mapNotNull null
                    }
                    if (flags and ApplicationInfo.FLAG_SYSTEM != 0) pkg else null
                }
                .distinct()
    }

    private class LibsuSelinuxPolicyInjector(private val context: Context) : SelinuxPolicyInjector {
        override fun injectDenyRule(rule: String): SelinuxInjectionResult {
            if (!Shell.getShell().isRoot) {
                return SelinuxInjectionResult.Failure("Root shell unavailable")
            }

            val magiskPolicy = RootCommandExecutor.run(
                context,
                "accessibility lockdown magiskpolicy",
                "magiskpolicy --live ${shellQuote(rule)}"
            )
            if (magiskPolicy.success) {
                return SelinuxInjectionResult.Success(SelinuxMethod.MAGISK_POLICY)
            }

            val loadPolicy = RootCommandExecutor.run(
                context,
                "accessibility lockdown load_policy",
                "echo ${shellQuote(rule)} | load_policy"
            )
            if (loadPolicy.success) {
                return SelinuxInjectionResult.Success(SelinuxMethod.LOAD_POLICY)
            }

            return SelinuxInjectionResult.Failure(
                listOf(
                    "magiskpolicy: ${magiskPolicy.stderr.ifBlank { "failed" }}",
                    "load_policy: ${loadPolicy.stderr.ifBlank { "failed" }}"
                ).joinToString(separator = " | ")
            )
        }

        private fun shellQuote(value: String): String =
            "'" + value.replace("'", "'\\''") + "'"
    }

    companion object {
        const val FEATURE = "accessibility_lockdown"
        const val SELINUX_DENY_RULE =
            "deny untrusted_app accessibility_manager_service binder call"
    }
}
