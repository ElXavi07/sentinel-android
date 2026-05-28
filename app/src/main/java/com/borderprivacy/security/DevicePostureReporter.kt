package com.borderprivacy.security

import android.accounts.AccountManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

class DevicePostureReporter @JvmOverloads constructor(
    context: Context,
    private val cryptoStore: CryptoStore = CryptoStore(),
    private val dataProtectionManager: DataProtectionManager = DataProtectionManager(cryptoStore),
    private val bootStateTracker: BootStateTracker = BootStateTracker(context),
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext
    private var cachedPosture: JSONObject? = null
    private var cachedPostureMs: Long = 0L

    @Throws(Exception::class)
    fun snapshotDeviceState(): JSONObject = runBlocking { snapshotDeviceStateAsync() }

    @Throws(Exception::class)
    fun privacyPostureReport(): JSONObject = runBlocking { privacyPostureReportAsync() }

    @Throws(Exception::class)
    fun travelReadinessReport(): JSONObject = runBlocking { travelReadinessReportAsync() }

    @Throws(Exception::class)
    fun accountExposureReport(): JSONObject = runBlocking { accountExposureReportAsync() }

    @Throws(Exception::class)
    fun rootBootRiskReport(): JSONObject = runBlocking { rootBootRiskReportAsync() }

    fun usbEventTimeline(auditLog: AuditLog): JSONObject =
        JSONObject()
            .put("title", "USB event timeline")
            .put("events", auditLog.readLatest(120))

    suspend fun snapshotDeviceStateAsync(): JSONObject = withContext(ioDispatcher) {
        val state = JSONObject()
        state.put("capturedAtUtc", System.currentTimeMillis())
        state.put("androidRelease", Build.VERSION.RELEASE)
        state.put("sdkInt", Build.VERSION.SDK_INT)
        state.put("securityPatch", Build.VERSION.SECURITY_PATCH)
        state.put("fingerprint", Build.FINGERPRINT)
        state.put("adbEnabled", Settings.Global.getInt(appContext.contentResolver, Settings.Global.ADB_ENABLED, 0))
        state.put("airplaneMode", Settings.Global.getInt(appContext.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0))
        state.put("rootAvailable", command("id").contains("uid=0"))
        state.put("usbFunctions", command("getprop sys.usb.config"))
        state.put("selinux", command("getenforce"))
        state.put("verifiedBootState", command("getprop ro.boot.verifiedbootstate"))
        state.put("vbmetaDeviceState", command("getprop ro.boot.vbmeta.device_state"))
        state.put("bootState", command("getprop ro.boot.flash.locked"))
        state.put("bootloaderState", BootloaderStatusChecker(appContext).state.name)
        state.put("keySecurityLevel", cryptoStore.keySecurityLevel.name)
        state.put("keySecurityLabel", cryptoStore.keySecurityLabel)
        state.put("dataProtectionClassAAvailable", dataProtectionManager.isClassAAvailable())
        state.put("unlockState", bootStateTracker.currentState.name)
        state.put("uptime", bootStateTracker.formattedUptime)
        state.put("timeSinceBootMs", bootStateTracker.timeSinceBoot)
        state.put(
            "instantUsbLockEnabled",
            appContext.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)
                .getBoolean(AuditMonitorService.PREF_INSTANT_USB_LOCK, true)
        )
        state.put("accounts", accounts())
        state.put("packages", packageList())
        state.put("magiskModules", magiskModules())
        state.put("tamperReport", TamperDetector(appContext).report())
        state.put("rootWarnings", rootWarnings(state))
        state
    }

    suspend fun privacyPostureReportAsync(): JSONObject = withContext(ioDispatcher) {
        cachedPosture?.let {
            if (System.currentTimeMillis() - cachedPostureMs < POSTURE_CACHE_MS) return@withContext it
        }

        val state = snapshotDeviceStateAsync()
        val actions = JSONArray()
        val factors = JSONArray()
        var score = 100
        val prefs = appContext.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)
        val tapSummary = lastTapDetectionSummary()
        val tamperReport = state.optJSONObject("tamperReport")

        if (tamperReport != null && !tamperReport.optBoolean("ok", false)) {
            score -= 30
            actions.put("Review Sentinel Privacy integrity. Reinstall from your trusted seller package if tamper indicators appear.")
            factors.put(factor("Sentinel Privacy integrity warning", -30))
        } else {
            factors.put(factor("Sentinel Privacy integrity OK", 0))
        }

        val tapPenalty = minOf(50, tapSummary.optInt("high") * 25) + minOf(20, tapSummary.optInt("medium") * 10)
        if (tapSummary.optBoolean("neverScanned", true)) {
            score -= 5
            actions.put("Run a surveillance scan.")
            factors.put(factor("Surveillance scan not yet run", -5))
        } else if (tapPenalty > 0) {
            score -= tapPenalty
            actions.put("Review surveillance scan findings.")
            factors.put(factor("Surveillance findings", -tapPenalty))
        } else {
            factors.put(factor("Surveillance scan clear", 0))
        }

        if (state.optInt("adbEnabled", 0) != 0) {
            score -= 20
            actions.put("Disable ADB and revoke trusted computers.")
            factors.put(factor("ADB enabled", -20))
        } else {
            factors.put(factor("ADB disabled", 0))
        }

        if (!"none".equals(state.optString("usbFunctions"), ignoreCase = true) && state.optString("usbFunctions").contains("adb")) {
            score -= 15
            actions.put("Set USB functions to charge-only/no data where supported.")
            factors.put(factor("USB data function exposed", -15))
        } else {
            factors.put(factor("USB data not exposing ADB", 0))
        }

        val bootloaderChecker = BootloaderStatusChecker(appContext)
        val bootloaderPenalty = bootloaderChecker.scorePenalty
        if (bootloaderPenalty > 0) {
            score = maxOf(0, score - bootloaderPenalty)
            actions.put("Bootloader state is ${bootloaderChecker.stateLabel}; power off when not in use and review bootloader security tips.")
            factors.put(factor("Bootloader: ${bootloaderChecker.stateLabel}", -bootloaderPenalty))
        } else {
            factors.put(factor("Bootloader: Locked", 0))
        }

        if (!"Enforcing".equals(state.optString("selinux"), ignoreCase = true)) {
            score -= 10
            actions.put("Return SELinux to enforcing before travel.")
            factors.put(factor("SELinux not enforcing", -10))
        } else {
            factors.put(factor("SELinux enforcing", 0))
        }

        val accounts = state.optJSONArray("accounts")
        if (accounts != null && accounts.length() > 0) {
            val penalty = minOf(20, accounts.length() * 3)
            score -= penalty
            actions.put("Sign out of nonessential accounts and remove work/source accounts before crossing.")
            factors.put(factor("Accounts present", -penalty))
        }

        val packages = state.optJSONArray("packages")
        if (packages != null && packages.length() > 120) {
            score -= 10
            actions.put("Use a minimal travel profile with fewer apps installed or enabled.")
            factors.put(factor("Large package inventory", -10))
        }

        val keyLevel = cryptoStore.keySecurityLevel
        when (keyLevel) {
            CryptoStore.KeySecurityLevel.SOFTWARE -> {
                score -= 20
                actions.put("Keys are software-backed; use a device with StrongBox/TEE keystore support for stronger protection.")
                factors.put(factor("Software-backed keys", -20))
            }
            CryptoStore.KeySecurityLevel.TEE -> {
                score -= 5
                actions.put("Keys are TEE-backed; StrongBox hardware would provide stronger isolation if available.")
                factors.put(factor("TEE-backed keys", -5))
            }
            CryptoStore.KeySecurityLevel.STRONGBOX -> factors.put(factor("StrongBox-backed keys", 0))
        }

        val instantUsbLock = prefs.getBoolean(AuditMonitorService.PREF_INSTANT_USB_LOCK, true)
        if (!instantUsbLock) {
            score -= 15
            actions.put("Enable instant USB lock on screen-off.")
            factors.put(factor("Instant USB lock disabled", -15))
        } else {
            factors.put(factor("Instant USB lock enabled", 0))
        }

        val unlockState = bootStateTracker.currentState
        if (unlockState == BootStateTracker.DeviceUnlockState.BFU) {
            score += 10
            actions.put("Device is in BFU state: maximum file-encryption protection.")
            factors.put(factor("BFU state", 10))
        } else if (bootStateTracker.timeSinceBoot > 86400000L) {
            score -= 10
            actions.put("Device has been AFU for more than 24 hours; reboot for maximum protection before crossing.")
            factors.put(factor("AFU more than 24 hours", -10))
        } else {
            factors.put(factor("AFU under 24 hours", 0))
        }

        score = score.coerceIn(0, 100)
        val sensorState = SensorLockManager(appContext).state()
        if (instantUsbLock && !sensorState.optBoolean("microphoneLocked")) {
            score = maxOf(0, score - 10)
            actions.put("Lock the microphone before travel.")
            factors.put(factor("Microphone active in travel mode", -10))
        }
        if (instantUsbLock && !sensorState.optBoolean("cameraLocked")) {
            score = maxOf(0, score - 10)
            actions.put("Lock the camera before travel.")
            factors.put(factor("Camera active in travel mode", -10))
        }
        if (instantUsbLock && !prefs.getBoolean(ClipboardGuard.PREF_ENABLED, false)) {
            score = maxOf(0, score - 5)
            actions.put("Enable clipboard guard while the monitor is running.")
            factors.put(factor("Clipboard guard off", -5))
        }
        runCatching {
            val locationApps = PrivacyLocationManager(appContext).getLocationExposure().length()
            if (instantUsbLock && locationApps >= 3 && !prefs.getBoolean(PrivacyLocationManager.PREF_LOCATION_KILLED, false)) {
                score = maxOf(0, score - 15)
                actions.put("Use location kill switch before travel.")
                factors.put(factor("Location active for apps", -15))
            }
        }
        runCatching {
            val wifi = WifiThreatDetector(appContext).scan()
            if (wifi.hasHigh()) {
                score = maxOf(0, score - 20)
                actions.put("Review WiFi security before travel.")
                factors.put(factor("WiFi threat detected", -20))
            }
        }

        val report = JSONObject()
            .put("score", score)
            .put("rating", if (score >= 85) "strong" else if (score >= 65) "needs attention" else "high exposure")
            .put("keySecurityLevel", keyLevel.name)
            .put("keySecurityLabel", cryptoStore.keySecurityLabel)
            .put("instantUsbLockEnabled", instantUsbLock)
            .put("unlockState", unlockState.name)
            .put("unlockStateMessage", if (unlockState == BootStateTracker.DeviceUnlockState.BFU) "Device in BFU state - maximum encryption protection" else "Device in AFU state - keys are in memory since last unlock. Reboot for maximum protection.")
            .put("uptime", bootStateTracker.formattedUptime)
            .put("tapDetection", tapSummary)
            .put("sensorLocks", sensorState)
            .put("factors", factors)
            .put("recommendedActions", actions)
            .put("rightsNotes", rightsNotes())
            .put(
                "stateSummary",
                JSONObject()
                    .put("adbEnabled", state.optInt("adbEnabled", 0))
                    .put("usbFunctions", state.optString("usbFunctions"))
                    .put("keySecurity", cryptoStore.keySecurityLabel)
                    .put("classAAvailable", dataProtectionManager.isClassAAvailable())
                    .put("instantUsbLock", instantUsbLock)
                    .put("unlockState", unlockState.name)
                    .put("uptime", bootStateTracker.formattedUptime)
                    .put("verifiedBootState", state.optString("verifiedBootState"))
                    .put("selinux", state.optString("selinux"))
                    .put("accountCount", accounts?.length() ?: 0)
                    .put("packageCount", packages?.length() ?: 0)
            )
        cachedPosture = report
        cachedPostureMs = System.currentTimeMillis()
        report
    }

    suspend fun travelReadinessReportAsync(): JSONObject = withContext(ioDispatcher) {
        val posture = privacyPostureReportAsync()
        val steps = JSONArray()
            .put(step("Back up important data", "Do this before clearing or suspending apps.", "manual"))
            .put(step("Remove travel-unneeded accounts", "Fewer accounts means less visible personal data.", "manual"))
            .put(step("Activate protections", "Turns on USB lock, audit monitor, and account-surface hardening.", "app"))
            .put(step("Create baseline", "Captures the phone state before travel.", "app"))
            .put(step("Reboot before crossing", "Returns the phone to stronger before-first-unlock protection.", "manual"))
        JSONObject()
            .put("title", "Travel readiness")
            .put("score", posture.optInt("score"))
            .put("status", posture.optString("rating"))
            .put("nextSteps", steps)
            .put("plainEnglish", if (posture.optInt("score") >= 85) "Your phone is close to travel-ready." else "A few protections need attention before travel.")
    }

    suspend fun accountExposureReportAsync(): JSONObject = withContext(ioDispatcher) {
        val state = snapshotDeviceStateAsync()
        val accounts = state.optJSONArray("accounts") ?: JSONArray()
        val advice = JSONArray()
        if (accounts.length() == 0) {
            advice.put("No account metadata was visible to this app.")
        } else {
            advice.put("Sign out of accounts you do not need while crossing.")
            advice.put("Keep source, newsroom, cloud drive, and password-manager accounts off the travel profile when possible.")
        }
        JSONObject().put("accountCount", accounts.length()).put("accounts", accounts).put("advice", advice)
    }

    suspend fun rootBootRiskReportAsync(): JSONObject = withContext(ioDispatcher) {
        val state = snapshotDeviceStateAsync()
        val risks = rootWarnings(state)
        if (state.optBoolean("rootAvailable")) {
            risks.put("Root is available. This enables Sentinel Privacy controls, but root also increases exposure if another actor gets privileged access.")
        }
        JSONObject()
            .put("verifiedBoot", state.optString("verifiedBootState"))
            .put("bootloader", state.optString("vbmetaDeviceState"))
            .put("selinux", state.optString("selinux"))
            .put("magiskModules", state.optJSONArray("magiskModules"))
            .put("tamperReport", state.optJSONObject("tamperReport"))
            .put("risks", risks)
    }

    fun rightsNotes(): JSONArray =
        JSONArray()
            .put("Fourth Amendment: state that you do not consent to a device search, while understanding border rules are contested and different from ordinary searches.")
            .put("First Amendment: journalists should minimize source-identifying data and coordinate with counsel/editorial security before travel.")
            .put("Fifth Amendment: prefer passcode-only unlock. Do not share passwords unless you choose to after legal advice.")
            .put("Remote data: sign out before crossing; CBP policy and rights groups distinguish local-device data from cloud-only data.")
            .put("Advanced search: USB/computer attachment is the key event this tool records and tries to reduce by disabling ADB and USB data.")

    fun lastTapDetectionSummary(): JSONObject {
        return try {
            val file = java.io.File(appContext.filesDir, "tap-detection-last.json")
            if (!file.exists()) return JSONObject().put("neverScanned", true)
            val result = JSONObject(file.readText(Charsets.UTF_8))
            var high = 0
            var medium = 0
            var low = 0
            val groups = result.optJSONArray("groups")
            if (groups != null) {
                for (i in 0 until groups.length()) {
                    val group = groups.getJSONObject(i)
                    high += group.optInt("high")
                    medium += group.optInt("medium")
                    low += group.optInt("low")
                }
            }
            JSONObject()
                .put("neverScanned", false)
                .put("lastScanMs", result.optLong("scanTimeMs"))
                .put("high", high)
                .put("medium", medium)
                .put("low", low)
        } catch (e: Exception) {
            JSONObject().put("neverScanned", true).put("error", e.toString())
        }
    }

    private fun packageList(): JSONArray {
        val script =
            "DISABLED=\$(pm list packages -d 2>/dev/null | sed 's/^package://')\n" +
                "pm list packages -f -U 2>/dev/null | while IFS= read -r line; do\n" +
                "  case \"\$line\" in package:*) ;; *) continue ;; esac\n" +
                "  rest=\"\${line#package:}\"\n" +
                "  uid=\"\"\n" +
                "  case \"\$rest\" in\n" +
                "    *\" uid:\"*) uid=\"\${rest##* uid:}\"; rest=\"\${rest% uid:*}\" ;;\n" +
                "  esac\n" +
                "  path=\"\${rest%=*}\"\n" +
                "  pkg=\"\${rest##*=}\"\n" +
                "  hash=\"\"\n" +
                "  [ -f \"\$path\" ] && hash=\$(sha256sum \"\$path\" 2>/dev/null | cut -d' ' -f1)\n" +
                "  enabled=1\n" +
                "  case \"\$DISABLED\" in *\"\$pkg\"*) enabled=0 ;; esac\n" +
                "  printf '%s\\t%s\\t%s\\t%s\\t%d\\n' \"\$pkg\" \"\$uid\" \"\$path\" \"\$hash\" \"\$enabled\"\n" +
                "done"
        val packages = JSONArray()
        val result = rootExecutor.exec(script, 60000)
        if (!result.isSuccess || result.stdout.isBlank()) return packages
        for (line in result.stdout.split(Regex("\\R"))) {
            if (line.isEmpty()) continue
            val parts = line.split("\t")
            if (parts.size < 5) continue
            val item = JSONObject().put("name", parts[0])
            if (parts[1].isNotEmpty()) item.put("uid", parts[1])
            if (parts[2].isNotEmpty()) item.put("apkPath", parts[2])
            if (parts[3].isNotEmpty()) item.put("apkSha256", parts[3])
            item.put("enabled", parts[4] == "1")
            packages.put(item)
        }
        return packages
    }

    private fun accounts(): JSONArray {
        val out = JSONArray()
        runCatching {
            for (account in AccountManager.get(appContext).accounts) {
                out.put(JSONObject().put("type", account.type).put("nameHash", sha256(account.name)))
            }
        }
        return out
    }

    private fun magiskModules(): JSONArray {
        val modules = JSONArray()
        for (line in command("for d in /data/adb/modules/*; do [ -d \"\$d\" ] && basename \"\$d\"; done").split(Regex("\\R"))) {
            if (line.trim().isNotEmpty()) modules.put(line.trim())
        }
        return modules
    }

    private fun rootWarnings(state: JSONObject): JSONArray {
        val warnings = JSONArray()
        if (!"green".equals(state.optString("verifiedBootState"), ignoreCase = true)) {
            warnings.put("Verified boot is not green; rooted/modified boot state can weaken seizure resilience.")
        }
        if (!"Enforcing".equals(state.optString("selinux"), ignoreCase = true)) {
            warnings.put("SELinux is not enforcing.")
        }
        if (state.optInt("adbEnabled", 0) != 0) {
            warnings.put("ADB is enabled.")
        }
        val tamper = state.optJSONObject("tamperReport")
        if (tamper != null && !tamper.optBoolean("ok", false)) {
            warnings.put("Sentinel Privacy integrity warning: APK/module hash or package state needs review.")
        }
        return warnings
    }

    private fun command(command: String): String {
        val result = rootExecutor.exec(command)
        return if (result.isSuccess) result.stdout else ""
    }

    private fun step(title: String, detail: String, type: String): JSONObject =
        JSONObject().put("title", title).put("detail", detail).put("type", type)

    private fun factor(label: String, points: Int): JSONObject =
        JSONObject().put("label", label).put("points", points)

    interface RootExecutor {
        fun exec(command: String, timeoutMs: Long = 15000): RootCommandOutput
    }

    data class RootCommandOutput(
        val isSuccess: Boolean,
        val stdout: String = "",
        val stderr: String = ""
    )

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String, timeoutMs: Long): RootCommandOutput {
            val result = RootCommandExecutor.run(context, "device posture", command, timeoutMs)
            return RootCommandOutput(
                isSuccess = result.success,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    companion object {
        private const val POSTURE_CACHE_MS = 30_000L

        private fun sha256(value: String): String =
            MessageDigest.getInstance("SHA-256")
                .digest(value.toByteArray(Charsets.UTF_8))
                .joinToString(separator = "") { "%02x".format(it) }
    }
}
