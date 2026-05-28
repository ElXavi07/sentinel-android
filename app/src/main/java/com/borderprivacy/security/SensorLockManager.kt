package com.borderprivacy.security

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.SharedPreferences
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import com.borderprivacy.security.admin.SentinelAdminReceiver
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

class SensorLockManager(
    context: Context,
    private val auditLog: AuditLog,
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val packageSource: PackagePermissionSource = AndroidPackagePermissionSource(context),
    private val dpmController: DpmController = AndroidDpmController(context),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext

    constructor(context: Context) : this(
        context = context,
        auditLog = AuditLog.getInstance(context)
    )

    @Throws(Exception::class)
    fun lockMicrophone(): JSONObject = runBlocking { lockMicrophoneAsync() }

    @Throws(Exception::class)
    fun unlockMicrophone(): JSONObject = runBlocking { unlockMicrophoneAsync() }

    @Throws(Exception::class)
    fun lockCamera(): JSONObject = runBlocking { lockCameraAsync() }

    @Throws(Exception::class)
    fun unlockCamera(): JSONObject = runBlocking { unlockCameraAsync() }

    @Throws(Exception::class)
    fun lockMotionSensors(): JSONObject = runBlocking { lockMotionSensorsAsync() }

    @Throws(Exception::class)
    fun unlockMotionSensors(): JSONObject = runBlocking { unlockMotionSensorsAsync() }

    @Throws(Exception::class)
    fun lockAll(): JSONArray = runBlocking {
        JSONArray()
            .put(lockMicrophoneAsync())
            .put(lockCameraAsync())
            .put(lockMotionSensorsAsync())
    }

    @Throws(Exception::class)
    fun unlockAll(): JSONArray = runBlocking {
        JSONArray()
            .put(unlockMicrophoneAsync())
            .put(unlockCameraAsync())
            .put(unlockMotionSensorsAsync())
    }

    @Throws(Exception::class)
    fun state(): JSONObject =
        JSONObject()
            .put("microphoneLocked", prefs().getBoolean(PREF_MIC, false))
            .put("cameraLocked", prefs().getBoolean(PREF_CAMERA, false))
            .put("motionLocked", prefs().getBoolean(PREF_MOTION, false))

    suspend fun lockMicrophoneAsync(): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "locking microphone"))
        val attempts = JSONArray()
            .put(rootAttempt("sensorPrivacy", "cmd sensor_privacy enable 0 microphone"))
            .put(rootAttempt("setting", "settings put global microphone_mute_state 1"))
        val dpm = dpmController.addUserRestriction(DISALLOW_MICROPHONE_TOGGLE)
        val appOps = setAppOpsForPermission(android.Manifest.permission.RECORD_AUDIO, listOf("RECORD_AUDIO"), "deny")
        val ok = anyOk(attempts) || dpm || appOps.optInt("packagesChanged", 0) > 0
        prefs().edit().putBoolean(PREF_MIC, ok).apply()
        auditLog.write(if (ok) AuditEvent.lockdownEnforced(FEATURE, "microphone locked appOps=${appOps.optInt("packagesChanged", 0)} dpm=$dpm") else AuditEvent.lockdownFailed(FEATURE, "microphone lock failed"))
        JSONObject()
            .put("sensor", "microphone")
            .put("locked", ok)
            .put("dpmRestrictionApplied", dpm)
            .put("attempts", attempts)
            .put("appOps", appOps)
    }

    suspend fun unlockMicrophoneAsync(): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "unlocking microphone"))
        val attempts = JSONArray()
            .put(rootAttempt("sensorPrivacy", "cmd sensor_privacy disable 0 microphone"))
            .put(rootAttempt("setting", "settings put global microphone_mute_state 0"))
        val dpm = dpmController.clearUserRestriction(DISALLOW_MICROPHONE_TOGGLE)
        val appOps = setAppOpsForPermission(android.Manifest.permission.RECORD_AUDIO, listOf("RECORD_AUDIO"), "default")
        prefs().edit().putBoolean(PREF_MIC, false).apply()
        auditLog.write(AuditEvent.info(FEATURE, "microphone unlocked appOps=${appOps.optInt("packagesChanged", 0)} dpm=$dpm"))
        JSONObject()
            .put("sensor", "microphone")
            .put("locked", false)
            .put("dpmRestrictionCleared", dpm)
            .put("attempts", attempts)
            .put("appOps", appOps)
    }

    suspend fun lockCameraAsync(): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "locking camera"))
        val attempts = JSONArray()
            .put(rootAttempt("sensorPrivacy", "cmd sensor_privacy enable 0 camera"))
            .put(rootAttempt("setting", "settings put global camera_disabled 1"))
        val userRestriction = dpmController.addUserRestriction(DISALLOW_CAMERA)
        val policy = dpmController.setCameraDisabled(true)
        val appOps = setAppOpsForPermission(android.Manifest.permission.CAMERA, listOf("CAMERA"), "deny")
        val ok = anyOk(attempts) || userRestriction || policy || appOps.optInt("packagesChanged", 0) > 0
        prefs().edit().putBoolean(PREF_CAMERA, ok).apply()
        auditLog.write(if (ok) AuditEvent.lockdownEnforced(FEATURE, "camera locked appOps=${appOps.optInt("packagesChanged", 0)} dpmRestriction=$userRestriction policy=$policy") else AuditEvent.lockdownFailed(FEATURE, "camera lock failed"))
        JSONObject()
            .put("sensor", "camera")
            .put("locked", ok)
            .put("dpmRestrictionApplied", userRestriction)
            .put("devicePolicyApplied", policy)
            .put("attempts", attempts)
            .put("appOps", appOps)
    }

    suspend fun unlockCameraAsync(): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "unlocking camera"))
        val attempts = JSONArray()
            .put(rootAttempt("sensorPrivacy", "cmd sensor_privacy disable 0 camera"))
            .put(rootAttempt("setting", "settings put global camera_disabled 0"))
        val userRestriction = dpmController.clearUserRestriction(DISALLOW_CAMERA)
        val policy = dpmController.setCameraDisabled(false)
        val appOps = setAppOpsForPermission(android.Manifest.permission.CAMERA, listOf("CAMERA"), "default")
        prefs().edit().putBoolean(PREF_CAMERA, false).apply()
        auditLog.write(AuditEvent.info(FEATURE, "camera unlocked appOps=${appOps.optInt("packagesChanged", 0)} dpmRestriction=$userRestriction policy=$policy"))
        JSONObject()
            .put("sensor", "camera")
            .put("locked", false)
            .put("dpmRestrictionCleared", userRestriction)
            .put("devicePolicyApplied", policy)
            .put("attempts", attempts)
            .put("appOps", appOps)
    }

    suspend fun lockMotionSensorsAsync(): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "locking motion sensors"))
        val attempts = motionAttempts("0")
        val bodyOps = setAppOpsForPermission(android.Manifest.permission.BODY_SENSORS, listOf("BODY_SENSORS"), "deny")
        val activityOps = setAppOpsForPermission("android.permission.ACTIVITY_RECOGNITION", listOf("ACTIVITY_RECOGNITION"), "deny")
        val ok = anyOk(attempts) || bodyOps.optInt("packagesChanged", 0) > 0 || activityOps.optInt("packagesChanged", 0) > 0
        prefs().edit().putBoolean(PREF_MOTION, ok).apply()
        auditLog.write(if (ok) AuditEvent.lockdownEnforced(FEATURE, "motion sensors locked") else AuditEvent.lockdownFailed(FEATURE, "motion sensor lock failed"))
        JSONObject()
            .put("sensor", "motion")
            .put("locked", ok)
            .put("attempts", attempts)
            .put("bodySensorAppOps", bodyOps)
            .put("activityRecognitionAppOps", activityOps)
            .put("note", "Android does not expose a universal public switch for every accelerometer/gyro. Sentinel applies supported root/sysfs controls plus AppOps for protected motion-related permissions.")
    }

    suspend fun unlockMotionSensorsAsync(): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "unlocking motion sensors"))
        val attempts = motionAttempts("1")
        val bodyOps = setAppOpsForPermission(android.Manifest.permission.BODY_SENSORS, listOf("BODY_SENSORS"), "default")
        val activityOps = setAppOpsForPermission("android.permission.ACTIVITY_RECOGNITION", listOf("ACTIVITY_RECOGNITION"), "default")
        prefs().edit().putBoolean(PREF_MOTION, false).apply()
        auditLog.write(AuditEvent.info(FEATURE, "motion sensors unlocked"))
        JSONObject()
            .put("sensor", "motion")
            .put("locked", false)
            .put("attempts", attempts)
            .put("bodySensorAppOps", bodyOps)
            .put("activityRecognitionAppOps", activityOps)
    }

    private fun motionAttempts(value: String): JSONArray =
        JSONArray()
            .put(rootAttempt("globalSensorsOff", "settings put global sensors_off ${if (value == "0") "1" else "0"}"))
            .put(rootAttempt("secureSensorsOff", "settings put secure sensors_off ${if (value == "0") "1" else "0"}"))
            .put(rootAttempt("iioAndClassSensorEnable", motionShell(value)))

    private fun motionShell(value: String): String =
        "changed=0; for p in " +
            "/sys/bus/iio/devices/*/enable " +
            "/sys/class/sensors/*/enable " +
            "/sys/devices/virtual/sensors/*/enable; do " +
            "[ -e \"\$p\" ] || continue; " +
            "case \"\$p\" in *accel*|*gyro*|*motion*|*step*|*tilt*) echo $value > \"\$p\" 2>/dev/null && changed=1;; esac; " +
            "done; [ \"\$changed\" = 1 ]"

    private fun setAppOpsForPermission(permission: String, ops: List<String>, mode: String): JSONObject {
        val packages = packageSource.packagesRequesting(permission, appContext.packageName)
        var changed = 0
        val attempts = JSONArray()
        for (pkg in packages) {
            for (op in ops) {
                val result = rootExecutor.exec("appops set --user 0 ${shellQuote(pkg)} $op $mode")
                if (result.isSuccess) changed++
                attempts.put(
                    JSONObject()
                        .put("package", pkg)
                        .put("op", op)
                        .put("mode", mode)
                        .put("ok", result.isSuccess)
                        .put("stderr", result.stderr)
                )
            }
        }
        if (changed > 0) rootExecutor.exec("appops write-settings")
        return JSONObject()
            .put("permission", permission)
            .put("mode", mode)
            .put("packagesChecked", packages.size)
            .put("packagesChanged", changed)
            .put("attempts", attempts)
    }

    private fun rootAttempt(name: String, command: String): JSONObject {
        val result = rootExecutor.exec(command)
        return JSONObject()
            .put("name", name)
            .put("ok", result.isSuccess)
            .put("stdout", result.stdout)
            .put("stderr", result.stderr)
    }

    private fun anyOk(array: JSONArray): Boolean =
        (0 until array.length()).any { array.optJSONObject(it)?.optBoolean("ok") == true }

    private fun prefs(): SharedPreferences =
        appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    interface RootExecutor {
        fun exec(command: String): RootCommandOutput
    }

    data class RootCommandOutput(
        val isSuccess: Boolean,
        val stdout: String = "",
        val stderr: String = ""
    )

    interface PackagePermissionSource {
        fun packagesRequesting(permission: String, ownPackage: String): List<String>
    }

    interface DpmController {
        fun addUserRestriction(restriction: String): Boolean
        fun clearUserRestriction(restriction: String): Boolean
        fun setCameraDisabled(disabled: Boolean): Boolean
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RootCommandOutput {
            val result = RootCommandExecutor.run(context, "sensor lock", command)
            return RootCommandOutput(
                isSuccess = result.success,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    private class AndroidPackagePermissionSource(context: Context) : PackagePermissionSource {
        private val pm = context.applicationContext.packageManager

        override fun packagesRequesting(permission: String, ownPackage: String): List<String> =
            try {
                pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
                    .asSequence()
                    .filter { it.packageName != ownPackage }
                    .filter { info: PackageInfo -> info.requestedPermissions?.contains(permission) == true }
                    .mapNotNull { it.packageName }
                    .distinct()
                    .sorted()
                    .toList()
            } catch (_: Exception) {
                emptyList()
            }
    }

    private class AndroidDpmController(context: Context) : DpmController {
        private val appContext = context.applicationContext
        private val dpm = appContext.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        private val admins = listOf(
            SentinelAdminReceiver.component(appContext),
            ComponentName(appContext, BorderDeviceAdminReceiver::class.java)
        )

        override fun addUserRestriction(restriction: String): Boolean =
            withActiveAdmin { dpm.addUserRestriction(it, restriction) }

        override fun clearUserRestriction(restriction: String): Boolean =
            withActiveAdmin { dpm.clearUserRestriction(it, restriction) }

        override fun setCameraDisabled(disabled: Boolean): Boolean =
            withActiveAdmin { dpm.setCameraDisabled(it, disabled) }

        private fun withActiveAdmin(block: (ComponentName) -> Unit): Boolean {
            for (admin in admins) {
                try {
                    if (dpm.isAdminActive(admin)) {
                        block(admin)
                        return true
                    }
                } catch (_: Exception) {
                }
            }
            return false
        }
    }

    companion object {
        @JvmField val PREF_MIC = "sensor_mic_locked"
        @JvmField val PREF_CAMERA = "sensor_camera_locked"
        @JvmField val PREF_MOTION = "sensor_motion_locked"
        private const val PREFS = AuditMonitorService.PREFS
        private const val FEATURE = "sensor_lock"
        private const val DISALLOW_CAMERA = "no_camera"
        private const val DISALLOW_MICROPHONE_TOGGLE = "disallow_microphone_toggle"

        private fun shellQuote(value: String): String =
            "'" + value.replace("'", "'\\''") + "'"
    }
}
