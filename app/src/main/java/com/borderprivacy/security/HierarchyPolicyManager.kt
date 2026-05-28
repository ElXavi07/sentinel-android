package com.borderprivacy.security

import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

class HierarchyPolicyManager @JvmOverloads constructor(
    context: Context,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext
    private val auditLog = AuditLog.getInstance(appContext)
    private val legacyAuditLog = com.borderprivacy.security.AuditLog(appContext)
    private val stateCoordinator = FortressStateCoordinator(appContext)
    private val restrictionManager = AdministrativeRestrictionManager(appContext)

    suspend fun applyFortressMode(enabled: Boolean): JSONObject = withContext(ioDispatcher) {
        val result = JSONObject().put("fortressMode", enabled)
        val prefs = appContext.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(PREF_FORTRESS_MODE, enabled).apply()
        stateCoordinator.update(FortressMode(enabled, enabled, enabled))

        if (RootCommandExecutor.isDryRunActive) {
            logSimulated(if (enabled) "apply hierarchy levels 0-2" else "clear hierarchy levels 0-2")
            return@withContext result.put("dryRun", true).put("ok", true)
        }

        if (enabled) {
            result.put("level0", applyNetworkPersistence())
            result.put("level1", enableScreenOffUsbSeal())
            result.put("level2", enableShutdownAuthSeal())
            auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "Fortress Mode hierarchy applied"))
        } else {
            result.put("level1", stopFortressObserver())
            auditLog.write(AuditEvent.info(FEATURE, "Fortress Mode observer stopped; DPM restrictions remain until explicitly cleared by administrator"))
        }
        result.put("ok", true)
    }

    fun applyFortressModeBlocking(enabled: Boolean): JSONObject =
        kotlinx.coroutines.runBlocking { applyFortressMode(enabled) }

    private fun applyNetworkPersistence(): JSONObject {
        val out = restrictionManager.applyNetworkPersistenceRestrictions().put("level", 0)
        legacyAuditLog.append("FORTRESS_LEVEL_0", "DPM network persistence restrictions applied")
        return out
    }

    private fun enableScreenOffUsbSeal(): JSONObject {
        startFortressObserver()
        legacyAuditLog.append("FORTRESS_LEVEL_1", "ACTION_SCREEN_OFF USB UDC unbind observer enabled")
        return JSONObject().put("level", 1).put("ok", true)
    }

    private fun enableShutdownAuthSeal(): JSONObject {
        appContext.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(PREF_SHUTDOWN_AUTH_SEAL, true)
            .apply()
        legacyAuditLog.append("FORTRESS_LEVEL_2", "Shutdown strong-auth seal enabled")
        return JSONObject().put("level", 2).put("ok", true)
    }

    private fun startFortressObserver() {
        val intent = Intent(appContext, PolicyObserverService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            appContext.startForegroundService(intent)
        } else {
            appContext.startService(intent)
        }
    }

    private fun stopFortressObserver(): JSONObject {
        appContext.stopService(Intent(appContext, PolicyObserverService::class.java))
        return JSONObject().put("level", 1).put("ok", true)
    }

    private fun logSimulated(action: String) {
        val steps = listOf(
            "LOCKDOWN_SIMULATED: [Level 0] DISALLOW_AIRPLANE_MODE + DISALLOW_CONFIG_WIFI",
            "LOCKDOWN_SIMULATED: [Level 1] ACTION_SCREEN_OFF UDC unbind observer",
            "LOCKDOWN_SIMULATED: [Level 2] ACTION_SHUTDOWN strong-auth seal"
        )
        legacyAuditLog.append("LOCKDOWN_SIMULATED", "Fortress Mode $action")
        steps.forEach {
            Log.w("SentinelRootDryRun", it)
            legacyAuditLog.append("LOCKDOWN_SIMULATED", it)
        }
    }

    companion object {
        const val PREF_FORTRESS_MODE = "fortress_mode_enabled"
        const val PREF_SHUTDOWN_AUTH_SEAL = "fortress_shutdown_auth_seal"
        private const val FEATURE = "fortress_hierarchy"
    }
}
