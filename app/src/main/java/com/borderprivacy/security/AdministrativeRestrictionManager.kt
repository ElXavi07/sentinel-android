package com.borderprivacy.security

import android.Manifest
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.os.UserManager
import com.borderprivacy.security.admin.SentinelAdminReceiver
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import org.json.JSONObject

class AdministrativeRestrictionManager(context: Context) {
    private val appContext = context.applicationContext
    private val auditLog = AuditLog.getInstance(appContext)
    private val legacyAudit = com.borderprivacy.security.AuditLog(appContext)
    private val dpm = appContext.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
    private val admin = SentinelAdminReceiver.component(appContext)

    fun applyNetworkPersistenceRestrictions(): JSONObject {
        if (RootCommandExecutor.isDryRunActive) {
            android.util.Log.w("SentinelRootDryRun", "LOCKDOWN_SIMULATED: DPM network persistence restrictions")
            legacyAudit.append("LOCKDOWN_SIMULATED", "DPM network persistence restrictions")
            return JSONObject().put("ok", true).put("dryRun", true)
        }
        if (!dpm.isAdminActive(admin)) {
            return JSONObject().put("ok", false).put("reason", "device admin inactive")
        }
        dpm.addUserRestriction(admin, UserManager.DISALLOW_AIRPLANE_MODE)
        dpm.addUserRestriction(admin, UserManager.DISALLOW_CONFIG_WIFI)
        dpm.setPermissionGrantState(
            admin,
            appContext.packageName,
            Manifest.permission.ACCESS_NETWORK_STATE,
            DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED
        )
        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "DPM network persistence restrictions applied"))
        return JSONObject().put("ok", true)
    }

    fun requestShutdownCredentialPrompt(): Boolean {
        val state = FortressStateCoordinator(appContext).current()
        if (!state.shutdownAuthEnabled) return false
        if (RootCommandExecutor.isDryRunActive) {
            legacyAudit.append("LOCKDOWN_SIMULATED", "Shutdown credential prompt")
            android.util.Log.w("SentinelRootDryRun", "LOCKDOWN_SIMULATED: Shutdown credential prompt")
            return true
        }

        runCatching {
            if (dpm.isAdminActive(admin)) {
                dpm.lockNow()
            }
        }.onFailure {
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "DPM lockNow before shutdown failed: ${it.message}"))
        }

        val keyguard = appContext.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val prompt = keyguard.createConfirmDeviceCredentialIntent(
            "Sentinel shutdown authorization",
            "Authenticate to confirm administrative shutdown."
        ) ?: return false
        prompt.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return runCatching {
            appContext.startActivity(prompt)
            auditLog.write(AuditEvent.info(FEATURE, "Shutdown credential prompt requested"))
            true
        }.getOrElse {
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "Shutdown credential prompt failed: ${it.message}"))
            false
        }
    }

    companion object {
        private const val FEATURE = "administrative_restrictions"
    }
}
