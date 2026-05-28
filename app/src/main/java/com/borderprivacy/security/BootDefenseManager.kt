package com.borderprivacy.security

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.os.UserManager
import com.borderprivacy.security.admin.SentinelAdminReceiver
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject

class BootDefenseManager @JvmOverloads constructor(
    context: Context,
    private val auditLog: AuditLog = AuditLog.getInstance(context),
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext
    private val adminComponent: ComponentName = SentinelAdminReceiver.component(appContext)

    fun armBfuUsbLock(reason: String): JSONObject = runBlocking {
        armBfuUsbLockAsync(reason)
    }

    suspend fun armBfuUsbLockAsync(reason: String): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "Stateful BFU USB defense arming requested: $reason"))
        enforceSafeBootDisabled()
        val result = rootExecutor.exec(
            listOf(
                "mkdir -p ${shellQuote(STATE_DIR)}",
                "printf '%s\n' ${shellQuote(reason)} > ${shellQuote(STATE_FILE)}",
                "chmod 600 ${shellQuote(STATE_FILE)}"
            ).joinToString(separator = "; ")
        )
        audit(result, "Stateful BFU USB defense armed", "Stateful BFU USB defense arming failed")
        result.toJson("arm BFU USB defense")
    }

    suspend fun isBfuUsbLockArmedAsync(): Boolean = withContext(ioDispatcher) {
        val result = rootExecutor.exec(
            "[ -f ${shellQuote(STATE_FILE)} ] && printf armed || printf disarmed; exit 0"
        )
        result.stdout.trim() == "armed"
    }

    internal suspend fun disarmBfuUsbLockAndRestoreAsync(): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "Stateful BFU USB defense disarm requested after credential-gated vault access"))
        val result = rootExecutor.exec(
            """
            STATE_FILE=${shellQuote(STATE_FILE)}
            rm -f "${'$'}STATE_FILE"
            setprop sys.usb.config mtp,adb
            setprop persist.sys.usb.config mtp,adb
            start adbd
            exit 0
            """.trimIndent()
        )
        restoreKeyguardAuthenticationPolicy()
        audit(result, "Stateful BFU USB defense disarmed; USB data pipeline restored", "Stateful BFU USB defense disarm failed")
        result.toJson("disarm BFU USB defense and restore USB data pipeline")
    }

    private fun enforceSafeBootDisabled() {
        try {
            val dpm = appContext.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            if (dpm.isDeviceOwnerApp(appContext.packageName)) {
                val directPolicyApplied = runCatching {
                    val method = dpm.javaClass.getMethod(
                        "setSafeBootDisabled",
                        ComponentName::class.java,
                        Boolean::class.javaPrimitiveType
                    )
                    method.invoke(dpm, adminComponent, true)
                }.isSuccess
                dpm.addUserRestriction(adminComponent, UserManager.DISALLOW_SAFE_BOOT)
                auditLog.write(
                    AuditEvent.lockdownEnforced(
                        FEATURE,
                        "Device Policy Manager: Safe Mode boot disabled; directPolicyApplied=$directPolicyApplied"
                    )
                )
            } else {
                auditLog.write(AuditEvent.warning(FEATURE, "Device Policy Manager: Safe Mode disable skipped; Device Owner not active"))
            }
        } catch (e: Exception) {
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "Device Policy Manager: Safe Mode disable failed: ${e.message ?: e.javaClass.simpleName}"))
        }
    }

    private fun restoreKeyguardAuthenticationPolicy() {
        try {
            val dpm = appContext.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            if (dpm.isAdminActive(adminComponent)) {
                dpm.setKeyguardDisabledFeatures(
                    adminComponent,
                    DevicePolicyManager.KEYGUARD_DISABLE_FEATURES_NONE
                )
                auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "Device Policy Manager: biometric unlock policy restored"))
            }
        } catch (e: Exception) {
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "Device Policy Manager: biometric policy restoration failed: ${e.message ?: e.javaClass.simpleName}"))
        }
    }

    private fun audit(result: RootCommandOutput, success: String, failure: String) {
        auditLog.write(
            if (result.success) AuditEvent.lockdownEnforced(FEATURE, success)
            else AuditEvent.lockdownFailed(FEATURE, "$failure: ${result.failureReason()}")
        )
    }

    interface RootExecutor {
        fun exec(command: String): RootCommandOutput
    }

    data class RootCommandOutput(
        val success: Boolean,
        val exitCode: Int,
        val stdout: String,
        val stderr: String
    ) {
        fun failureReason(): String =
            stderr.ifBlank { stdout }.ifBlank { "command exited unsuccessfully without output" }

        fun toJson(action: String): JSONObject =
            JSONObject()
                .put("action", action)
                .put("ok", success)
                .put("exitCode", exitCode)
                .put("stdout", stdout)
                .put("stderr", stderr)
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RootCommandOutput {
            val result = RootCommandExecutor.run(context, "boot defense", command)
            return RootCommandOutput(
                success = result.success,
                exitCode = result.exitCode,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    companion object {
        const val FEATURE = "boot_defense"
        const val STATE_DIR = "/data/adb/modules/sentinel"
        const val STATE_FILE = "$STATE_DIR/udc_lock_active"

        private fun shellQuote(value: String): String =
            "'" + value.replace("'", "'\\''") + "'"
    }
}
