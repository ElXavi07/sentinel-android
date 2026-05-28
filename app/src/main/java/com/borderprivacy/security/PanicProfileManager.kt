package com.borderprivacy.security

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import com.borderprivacy.security.admin.SentinelAdminReceiver
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.async
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

class PanicProfileManager @JvmOverloads constructor(
    context: Context,
    private val auditLog: AuditLog = AuditLog.getInstance(context),
    private val radioUsb: RadioAndUsbHardeningManager = RadioAndUsbHardeningManager(context, auditLog),
    private val travelProfile: TravelProfileManager = TravelProfileManager(context, AuditLog.getInstance(context)),
    private val locationManager: PrivacyLocationManager = PrivacyLocationManager(context),
    private val sensorLockManager: SensorLockManager = SensorLockManager(context),
    private val bootDefenseManager: BootDefenseManager = BootDefenseManager(context),
    private val strongAuthenticationManager: StrongAuthenticationManager = StrongAuthenticationManager(context),
    private val devicePolicyController: DevicePolicyController =
        AndroidDevicePolicyController(context, SentinelAdminReceiver.component(context)),
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext

    fun applyPanicProfile(profile: String?): JSONArray = runBlocking { applyPanicProfileAsync(profile) }
    fun hardenNotifications(): JSONArray = runBlocking { hardenNotificationsAsync() }
    fun pauseSecondaryUsersAndProfiles(): JSONArray = runBlocking { pauseSecondaryUsersAndProfilesAsync() }
    fun prepareForBfuReboot(): JSONArray = runBlocking { prepareForBfuRebootAsync() }
    fun hardenUsersAndAccountsSurface(): JSONArray = runBlocking { hardenUsersAndAccountsSurfaceAsync() }
    fun restoreUsersAndAccountsSurface(): JSONArray = runBlocking { restoreUsersAndAccountsSurfaceAsync() }
    fun executeFullLockdown(): JSONObject = runBlocking { executeFullLockdownAsync() }

    suspend fun executeFullLockdownAsync(): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.critical(FEATURE, "absolute lockdown initiated"))
        coroutineScope {
            val bootDefense = async { bootDefenseManager.armBfuUsbLockAsync("absolute lockdown") }
            val strongAuth = async { strongAuthenticationManager.requireDeviceCredentialNowAsync() }
            val usbData = async { radioUsb.blockUsbDataNowAsync("absolute lockdown") }
            val radioPolicy = async {
                radioUsb.enforceAirplaneLockAndNetworkRadiosOffAsync(
                    "absolute lockdown: airplane locked OFF, radios on",
                    airplaneModeOn = false,
                    forceNetworkRadiosOff = false
                )
            }
            val screenLock = async { forcePhysicalScreenLock() }

            JSONObject()
                .put("bootDefense", bootDefense.await())
                .put("strongAuthentication", strongAuth.await())
                .put("usbData", usbData.await())
                .put("radioPolicy", radioPolicy.await())
                .put("screenLock", screenLock.await())
                .put("magicSysRqPowerOff", issueMagicSysRqPowerOff())
        }.also {
            auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "absolute lockdown execution completed"))
        }
    }

    private fun issueMagicSysRqPowerOff(): JSONObject {
        val command = "sh -c '(echo 1 > /proc/sys/kernel/sysrq; echo s > /proc/sysrq-trigger; sleep 1; echo o > /proc/sysrq-trigger) >/dev/null 2>&1 &'"
        val result = rootExecutor.exec(command)
        auditLog.write(
            if (result.success) {
                AuditEvent.lockdownEnforced(FEATURE, "Magic SysRq hardware power-off sequence issued")
            } else {
                AuditEvent.lockdownFailed(FEATURE, "Magic SysRq hardware power-off sequence failed: ${result.stderr.ifBlank { result.stdout }}")
            }
        )
        return result.toJson("magic sysrq hardware power off")
    }

    suspend fun applyPanicProfileAsync(profile: String?): JSONArray = withContext(ioDispatcher) {
        val normalized = profile?.lowercase(Locale.US) ?: "travel"
        val results = JSONArray()
        auditLog.write(AuditEvent.info(FEATURE, "panic profile started: $normalized"))

        appendArray(results, radioUsb.lockdownUsbAndAdbAsync())
        appendArray(results, hardenNotificationsAsync())
        appendArray(results, hardenUsersAndAccountsSurfaceAsync())

        when (normalized) {
            "travel" -> Unit
            "border" -> appendArray(results, pauseSecondaryUsersAndProfilesAsync())
            "lost" -> {
                appendArray(results, sensorLockManager.lockAll())
                results.put(JSONObject().put("action", "location kill").put("result", locationManager.killLocation()))
            }
            "compromise" -> {
                results.put(JSONObject().put("action", "tamper report").put("result", TamperDetector(appContext).report()))
                results.put(JSONObject().put("action", "baseline compare").put("result", runCatching {
                    BaselineCustodyManager(
                        appContext,
                        CryptoStore(),
                        DataProtectionManager(CryptoStore()),
                        DevicePostureReporter(appContext),
                        com.borderprivacy.security.AuditLog(appContext)
                    ).compareToBaseline()
                }.getOrElse { JSONObject().put("error", it.toString()) }))
            }
            else -> results.put(JSONObject().put("action", "panic profile").put("ok", false).put("stderr", "Unknown profile: $profile"))
        }
        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "panic profile completed: $normalized"))
        results
    }

    suspend fun hardenNotificationsAsync(): JSONArray = withContext(ioDispatcher) {
        runCommands(
            "notification privacy",
            listOf(
                "settings put secure lock_screen_show_notifications 0",
                "settings put secure lock_screen_allow_private_notifications 0",
                "settings put global heads_up_notifications_enabled 0",
                "cmd notification set_dnd priority"
            )
        )
    }

    suspend fun pauseSecondaryUsersAndProfilesAsync(): JSONArray = withContext(ioDispatcher) {
        val results = JSONArray()
        val users = rootExecutor.exec("pm list users")
        if (users.success) {
            Regex("UserInfo\\{(\\d+):").findAll(users.stdout).map { it.groupValues[1] }
                .filter { it != "0" }
                .forEach { id -> results.put(rootExecutor.exec("am stop-user -f $id").toJson("stop user/profile $id")) }
        } else {
            results.put(users.toJson("list users"))
        }
        results
    }

    suspend fun prepareForBfuRebootAsync(): JSONArray = withContext(ioDispatcher) {
        RebootGuard(appContext).markIntentional()
        runCommands(
            "prepare BFU reboot",
            listOf(
                "settings put global adb_enabled 0",
                "setprop persist.adb.tcp.port -1",
                "svc usb setFunctions none",
                "setprop sys.powerctl reboot"
            )
        )
    }

    suspend fun hardenUsersAndAccountsSurfaceAsync(): JSONArray = withContext(ioDispatcher) {
        runCatching { android.content.ContentResolver.setMasterSyncAutomatically(false) }
        runCommands(
            "users/accounts surface hardening",
            listOf(
                "settings put global add_users_when_locked 0",
                "settings put secure show_users_on_lock_screen 0",
                "settings put global user_switcher_enabled 0"
            )
        )
    }

    suspend fun restoreUsersAndAccountsSurfaceAsync(): JSONArray = withContext(ioDispatcher) {
        runCatching { android.content.ContentResolver.setMasterSyncAutomatically(true) }
        runCommands(
            "users/accounts surface restore",
            listOf(
                "settings put global user_switcher_enabled 1",
                "settings put global add_users_when_locked 0"
            )
        )
    }

    private fun runCommands(label: String, commands: List<String>): JSONArray {
        val out = JSONArray()
        commands.forEachIndexed { index, command ->
            out.put(rootExecutor.exec(command).toJson("$label #${index + 1}"))
        }
        return out
    }

    private fun appendArray(target: JSONArray, source: JSONArray?) {
        if (source == null) return
        for (i in 0 until source.length()) target.put(source.opt(i))
    }

    private fun forcePhysicalScreenLock(): JSONObject {
        val result = JSONObject()
        return try {
            if (!devicePolicyController.isAdminActive()) {
                val fallback = rootExecutor.exec("input keyevent 26")
                auditLog.write(AuditEvent.lockdownFailed(FEATURE, "DPM administrator inactive; power-key fallback executed=${fallback.success}"))
                result.put("dpmLockNow", false).put("fallback", fallback.toJson("input keyevent 26"))
            } else {
                devicePolicyController.setKeyguardDisabledFeatures(
                    DevicePolicyManager.KEYGUARD_DISABLE_BIOMETRICS or
                        DevicePolicyManager.KEYGUARD_DISABLE_TRUST_AGENTS
                )
                devicePolicyController.lockNow()
                auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "Device Policy Manager: Forced Screen Lock Executed"))
                result.put("dpmLockNow", true).put("fallback", JSONObject.NULL)
            }
        } catch (e: Exception) {
            val fallback = rootExecutor.exec("input keyevent 26")
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "DPM lockNow failed: ${e.message ?: e.javaClass.simpleName}; power-key fallback executed=${fallback.success}"))
            result.put("dpmLockNow", false)
                .put("error", e.message ?: e.javaClass.simpleName)
                .put("fallback", fallback.toJson("input keyevent 26"))
        }
    }

    interface RootExecutor {
        fun exec(command: String): RadioAndUsbHardeningManager.RootCommandOutput
    }

    interface DevicePolicyController {
        fun isAdminActive(): Boolean
        fun setKeyguardDisabledFeatures(flags: Int)
        fun lockNow()
    }

    private class AndroidDevicePolicyController(
        context: Context,
        private val admin: ComponentName
    ) : DevicePolicyController {
        private val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager

        override fun isAdminActive(): Boolean = dpm.isAdminActive(admin)

        override fun setKeyguardDisabledFeatures(flags: Int) {
            dpm.setKeyguardDisabledFeatures(admin, flags)
        }

        override fun lockNow() {
            dpm.lockNow()
        }
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RadioAndUsbHardeningManager.RootCommandOutput {
            val result = RootCommandExecutor.run(context, "panic profile", command)
            return RadioAndUsbHardeningManager.RootCommandOutput(
                success = result.success,
                exitCode = result.exitCode,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    companion object {
        private const val FEATURE = "panic_profile"
    }
}
