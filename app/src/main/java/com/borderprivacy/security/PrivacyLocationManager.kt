package com.borderprivacy.security

import android.Manifest
import android.content.Context
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

class PrivacyLocationManager(
    context: Context,
    private val auditLog: AuditLog = AuditLog.getInstance(context),
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext

    constructor(context: Context) : this(
        context = context,
        auditLog = AuditLog.getInstance(context)
    )

    fun killLocation(): JSONObject = runBlocking {
        killLocationAsync()
    }

    fun restoreLocation(): JSONObject = runBlocking {
        restoreLocationAsync()
    }

    fun getLocationExposure(): JSONArray {
        val result = JSONArray()
        val pm = appContext.packageManager
        for (info in installedPackages(pm)) {
            val appInfo = info.applicationInfo ?: continue
            if (!requestsLocation(info) || isSystem(appInfo)) continue
            result.put(
                JSONObject()
                    .put("package", info.packageName)
                    .put("label", pm.getApplicationLabel(appInfo).toString())
            )
        }
        return result
    }

    fun isKilled(): Boolean =
        prefs().getBoolean(PREF_LOCATION_KILLED, false)

    suspend fun killLocationAsync(): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "location revocation started"))

        val revokedPackages = JSONArray()
        val commandResults = JSONArray()
        val packages = locationPermissionPackages()
        var failures = 0

        for (packageName in packages) {
            var packageChanged = false
            for (permission in LOCATION_PERMISSIONS) {
                val command = "pm revoke ${shellQuote(packageName)} $permission"
                val output = rootExecutor.exec(command)
                commandResults.put(commandResultJson(packageName, permission, command, output))
                if (output.isSuccess) {
                    packageChanged = true
                    auditLog.write(AuditEvent.info(FEATURE, "revoked $permission from $packageName"))
                } else {
                    failures++
                    auditLog.write(
                        AuditEvent.warning(
                            FEATURE,
                            "revoke failed package=$packageName permission=$permission reason=${output.failureReason()}"
                        )
                    )
                }
            }
            if (packageChanged) {
                revokedPackages.put(packageName)
            }
        }

        val locationOff = rootExecutor.exec("settings put secure location_mode 0")
        commandResults.put(commandResultJson("android", "location_mode", "settings put secure location_mode 0", locationOff))
        if (!locationOff.isSuccess) failures++

        prefs().edit()
            .putBoolean(PREF_LOCATION_KILLED, failures == 0)
            .putString(PREF_REVOKED, revokedPackages.toString())
            .apply()

        if (failures == 0) {
            auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "location killed packages=${revokedPackages.length()}"))
        } else {
            auditLog.write(AuditEvent.lockdownPartial(FEATURE, "location partially killed packages=${revokedPackages.length()} failures=$failures"))
        }

        JSONObject()
            .put("ok", failures == 0)
            .put("revokedPackages", revokedPackages)
            .put("failures", failures)
            .put("commands", commandResults)
    }

    suspend fun restoreLocationAsync(): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "location restore started"))

        val restoredPackages = JSONArray()
        val commandResults = JSONArray()
        val revoked = JSONArray(prefs().getString(PREF_REVOKED, "[]"))
        var failures = 0

        for (i in 0 until revoked.length()) {
            val packageName = revoked.optString(i)
            if (packageName.isBlank()) continue
            var packageChanged = false
            for (permission in LOCATION_PERMISSIONS) {
                val command = "pm grant ${shellQuote(packageName)} $permission"
                val output = rootExecutor.exec(command)
                commandResults.put(commandResultJson(packageName, permission, command, output))
                if (output.isSuccess) {
                    packageChanged = true
                    auditLog.write(AuditEvent.info(FEATURE, "restored $permission to $packageName"))
                } else {
                    failures++
                    auditLog.write(
                        AuditEvent.warning(
                            FEATURE,
                            "grant failed package=$packageName permission=$permission reason=${output.failureReason()}"
                        )
                    )
                }
            }
            if (packageChanged) {
                restoredPackages.put(packageName)
            }
        }

        val locationOn = rootExecutor.exec("settings put secure location_mode 3")
        commandResults.put(commandResultJson("android", "location_mode", "settings put secure location_mode 3", locationOn))
        if (!locationOn.isSuccess) failures++

        prefs().edit()
            .putBoolean(PREF_LOCATION_KILLED, false)
            .putString(PREF_REVOKED, "[]")
            .apply()

        if (failures == 0) {
            auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "location restored packages=${restoredPackages.length()}"))
        } else {
            auditLog.write(AuditEvent.lockdownPartial(FEATURE, "location restore partial packages=${restoredPackages.length()} failures=$failures"))
        }

        JSONObject()
            .put("ok", failures == 0)
            .put("restoredPackages", restoredPackages)
            .put("failures", failures)
            .put("commands", commandResults)
    }

    private fun locationPermissionPackages(): List<String> {
        val pm = appContext.packageManager
        return installedPackages(pm)
            .asSequence()
            .filter { it.packageName != appContext.packageName }
            .filter { requestsLocation(it) }
            .mapNotNull { it.packageName }
            .filterNot { isEssential(it) }
            .distinct()
            .sorted()
            .toList()
    }

    private fun installedPackages(pm: PackageManager): List<PackageInfo> =
        pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)

    private fun requestsLocation(info: PackageInfo): Boolean =
        info.requestedPermissions?.any { permission ->
            permission == Manifest.permission.ACCESS_FINE_LOCATION ||
                permission == Manifest.permission.ACCESS_COARSE_LOCATION
        } == true

    private fun isSystem(info: ApplicationInfo): Boolean =
        (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
            (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0

    private fun isEssential(packageName: String): Boolean =
        packageName.startsWith("com.android.") ||
            packageName.startsWith("com.google.android.gms")

    private fun commandResultJson(
        packageName: String,
        permission: String,
        command: String,
        output: RootCommandOutput
    ): JSONObject =
        JSONObject()
            .put("package", packageName)
            .put("permission", permission)
            .put("command", command)
            .put("ok", output.isSuccess)
            .put("stdout", output.stdout)
            .put("stderr", output.stderr)

    private fun prefs(): SharedPreferences =
        appContext.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)

    interface RootExecutor {
        fun exec(command: String): RootCommandOutput
    }

    data class RootCommandOutput(
        val isSuccess: Boolean,
        val stdout: String = "",
        val stderr: String = ""
    ) {
        fun failureReason(): String =
            stderr.ifBlank { stdout }.ifBlank { "command exited unsuccessfully without output" }
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RootCommandOutput {
            val result = RootCommandExecutor.run(context, "privacy location", command)
            return RootCommandOutput(
                isSuccess = result.success,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    companion object {
        const val PREF_LOCATION_KILLED = "location_killed"
        const val PREF_REVOKED = "location_revoked_packages"
        private const val FEATURE = "privacy_location"

        private val LOCATION_PERMISSIONS = listOf(
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.ACCESS_COARSE_LOCATION
        )

        private fun shellQuote(value: String): String =
            "'" + value.replace("'", "'\\''") + "'"
    }
}
