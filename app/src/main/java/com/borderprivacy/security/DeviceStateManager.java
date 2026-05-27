package com.borderprivacy.security;

import android.content.Context;
import android.content.ContentResolver;
import android.accounts.Account;
import android.accounts.AccountManager;
import android.os.Build;
import android.provider.Settings;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

final class DeviceStateManager {
    private final Context context;
    private final RootShell rootShell;
    private final CryptoStore cryptoStore;
    private final DataProtectionManager dataProtectionManager;
    private final BootStateTracker bootStateTracker;
    private final AuditLog auditLog;
    private JSONObject cachedPosture;
    private long cachedPostureMs;
    private static final long POSTURE_CACHE_MS = 30_000L;

    DeviceStateManager(Context context) {
        this.context = context.getApplicationContext();
        this.rootShell = new RootShell();
        this.cryptoStore = new CryptoStore();
        this.dataProtectionManager = new DataProtectionManager(cryptoStore);
        this.bootStateTracker = new BootStateTracker(context);
        this.auditLog = new AuditLog(context);
    }

    JSONObject snapshotDeviceState() throws Exception {
        JSONObject state = new JSONObject();
        state.put("capturedAtUtc", System.currentTimeMillis());
        state.put("androidRelease", Build.VERSION.RELEASE);
        state.put("sdkInt", Build.VERSION.SDK_INT);
        state.put("securityPatch", Build.VERSION.SECURITY_PATCH);
        state.put("fingerprint", Build.FINGERPRINT);
        state.put("adbEnabled", Settings.Global.getInt(context.getContentResolver(), Settings.Global.ADB_ENABLED, 0));
        state.put("airplaneMode", Settings.Global.getInt(context.getContentResolver(), Settings.Global.AIRPLANE_MODE_ON, 0));
        state.put("rootAvailable", rootShell.run("id").stdout.contains("uid=0"));
        state.put("usbFunctions", command("getprop sys.usb.config"));
        state.put("selinux", command("getenforce"));
        state.put("verifiedBootState", command("getprop ro.boot.verifiedbootstate"));
        state.put("vbmetaDeviceState", command("getprop ro.boot.vbmeta.device_state"));
        state.put("bootState", command("getprop ro.boot.flash.locked"));
        state.put("bootloaderState", new BootloaderStatusChecker(context).getState().name());
        state.put("keySecurityLevel", cryptoStore.getKeySecurityLevel().name());
        state.put("keySecurityLabel", cryptoStore.getKeySecurityLabel());
        state.put("dataProtectionClassAAvailable", dataProtectionManager.isClassAAvailable());
        state.put("unlockState", bootStateTracker.getCurrentState().name());
        state.put("uptime", bootStateTracker.getFormattedUptime());
        state.put("timeSinceBootMs", bootStateTracker.getTimeSinceBoot());
        state.put("instantUsbLockEnabled", context.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)
                .getBoolean(AuditMonitorService.PREF_INSTANT_USB_LOCK, true));
        state.put("accounts", accounts());
        state.put("packages", packageList());
        state.put("magiskModules", magiskModules());
        state.put("tamperReport", new TamperDetector(context).report());
        state.put("rootWarnings", rootWarnings(state));
        return state;
    }

    JSONObject createSignedBaseline() throws Exception {
        JSONObject snapshot = snapshotDeviceState();
        String payload = snapshot.toString();
        JSONObject baseline = new JSONObject()
                .put("version", 1)
                .put("snapshot", snapshot)
                .put("signature", cryptoStore.sign(payload));
        writeProtectedFile("baseline.json", baseline.toString(2), null);
        auditLog.append("baseline_created", "Signed device baseline created");
        return baseline;
    }

    JSONObject createSignedBaseline(android.hardware.biometrics.BiometricPrompt.CryptoObject cryptoObject) throws Exception {
        JSONObject snapshot = snapshotDeviceState();
        String payload = snapshot.toString();
        JSONObject baseline = new JSONObject()
                .put("version", 1)
                .put("snapshot", snapshot)
                .put("signature", cryptoStore.sign(payload));
        writeProtectedFile("baseline.json", baseline.toString(2), cryptoObject);
        auditLog.append("baseline_created", "Class A protected signed device baseline created");
        return baseline;
    }

    JSONObject compareToBaseline() throws Exception {
        File file = new File(context.getFilesDir(), "baseline.json");
        if (!file.exists()) {
            return new JSONObject().put("error", "No signed baseline exists yet.");
        }
        JSONObject baseline = readMaybeProtectedJson(file, null);
        return compareBaselineObject(baseline);
    }

    JSONObject compareToBaseline(android.hardware.biometrics.BiometricPrompt.CryptoObject cryptoObject) throws Exception {
        File file = new File(context.getFilesDir(), "baseline.json");
        if (!file.exists()) {
            return new JSONObject().put("error", "No signed baseline exists yet.");
        }
        return compareBaselineObject(readMaybeProtectedJson(file, cryptoObject));
    }

    private JSONObject compareBaselineObject(JSONObject baseline) throws Exception {
        JSONObject oldState = baseline.getJSONObject("snapshot");
        boolean valid = cryptoStore.verify(oldState.toString(), baseline.getString("signature"));
        JSONObject current = snapshotDeviceState();
        JSONArray changes = new JSONArray();
        compareScalar(changes, oldState, current, "adbEnabled", "ADB setting changed");
        compareScalar(changes, oldState, current, "airplaneMode", "Airplane mode changed");
        compareScalar(changes, oldState, current, "usbFunctions", "USB function state changed");
        compareScalar(changes, oldState, current, "selinux", "SELinux mode changed");
        compareScalar(changes, oldState, current, "verifiedBootState", "Verified boot state changed");
        compareScalar(changes, oldState, current, "vbmetaDeviceState", "VBMeta/device state changed");
        compareArraySize(changes, oldState, current, "accounts", "Account inventory count changed");
        compareArraySize(changes, oldState, current, "packages", "Package inventory count changed");
        compareArraySize(changes, oldState, current, "magiskModules", "Magisk module count changed");
        org.json.JSONObject oldTamper     = oldState.optJSONObject("tamperReport");
        org.json.JSONObject currentTamper = current.optJSONObject("tamperReport");
        if (oldTamper != null && currentTamper != null) {
            compareScalar(changes, oldTamper, currentTamper, "sourceApkSha256", "Sentinel Privacy APK hash changed");
            compareScalar(changes, oldTamper, currentTamper, "signingCertSha256", "Sentinel Privacy signing certificate changed");
        }
        return new JSONObject()
                .put("baselineSignatureValid", valid)
                .put("changes", changes)
                .put("recentEvents", auditLog.readLatest(80))
                .put("currentWarnings", current.optJSONArray("rootWarnings"));
    }

    JSONObject privacyPostureReport() throws Exception {
        if (cachedPosture != null && System.currentTimeMillis() - cachedPostureMs < POSTURE_CACHE_MS) {
            return cachedPosture;
        }
        JSONObject report = computePrivacyPostureReport();
        cachedPosture = report;
        cachedPostureMs = System.currentTimeMillis();
        return report;
    }

    private JSONObject computePrivacyPostureReport() throws Exception {
        JSONObject state = snapshotDeviceState();
        JSONArray actions = new JSONArray();
        JSONArray factors = new JSONArray();
        int score = 100;
        android.content.SharedPreferences prefs = context.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE);
        JSONObject tapSummary = lastTapDetectionSummary();
        JSONObject tamperReport = state.optJSONObject("tamperReport");
        if (tamperReport != null && !tamperReport.optBoolean("ok", false)) {
            score -= 30;
            actions.put("Review Sentinel Privacy integrity. Reinstall from your trusted seller package if tamper indicators appear.");
            factors.put(factor("Sentinel Privacy integrity warning", -30));
        } else {
            factors.put(factor("Sentinel Privacy integrity OK", 0));
        }
        int tapPenalty = Math.min(50, tapSummary.optInt("high") * 25) + Math.min(20, tapSummary.optInt("medium") * 10);
        if (tapSummary.optBoolean("neverScanned", true)) {
            score -= 5;
            actions.put("Run a surveillance scan.");
            factors.put(factor("Surveillance scan not yet run", -5));
        } else if (tapPenalty > 0) {
            score -= tapPenalty;
            actions.put("Review surveillance scan findings.");
            factors.put(factor("Surveillance findings", -tapPenalty));
        } else {
            factors.put(factor("Surveillance scan clear", 0));
        }
        if (state.optInt("adbEnabled", 0) != 0) {
            score -= 20;
            actions.put("Disable ADB and revoke trusted computers.");
            factors.put(factor("ADB enabled", -20));
        } else {
            factors.put(factor("ADB disabled", 0));
        }
        if (!"none".equalsIgnoreCase(state.optString("usbFunctions"))
                && state.optString("usbFunctions").contains("adb")) {
            score -= 15;
            actions.put("Set USB functions to charge-only/no data where supported.");
            factors.put(factor("USB data function exposed", -15));
        } else {
            factors.put(factor("USB data not exposing ADB", 0));
        }
        BootloaderStatusChecker bootloaderChecker = new BootloaderStatusChecker(context);
        int bootloaderPenalty = bootloaderChecker.getScorePenalty();
        if (bootloaderPenalty > 0) {
            score = Math.max(0, score - bootloaderPenalty);
            actions.put("Bootloader state is " + bootloaderChecker.getStateLabel() + "; power off when not in use and review bootloader security tips.");
            factors.put(factor("Bootloader: " + bootloaderChecker.getStateLabel(), -bootloaderPenalty));
        } else {
            factors.put(factor("Bootloader: Locked", 0));
        }
        if (!"Enforcing".equalsIgnoreCase(state.optString("selinux"))) {
            score -= 10;
            actions.put("Return SELinux to enforcing before travel.");
            factors.put(factor("SELinux not enforcing", -10));
        } else {
            factors.put(factor("SELinux enforcing", 0));
        }
        if (state.optJSONArray("accounts") != null && state.optJSONArray("accounts").length() > 0) {
            int penalty = Math.min(20, state.optJSONArray("accounts").length() * 3);
            score -= penalty;
            actions.put("Sign out of nonessential accounts and remove work/source accounts before crossing.");
            factors.put(factor("Accounts present", -penalty));
        }
        if (state.optJSONArray("packages") != null && state.optJSONArray("packages").length() > 120) {
            score -= 10;
            actions.put("Use a minimal travel profile with fewer apps installed or enabled.");
            factors.put(factor("Large package inventory", -10));
        }
        CryptoStore.KeySecurityLevel keyLevel = cryptoStore.getKeySecurityLevel();
        if (keyLevel == CryptoStore.KeySecurityLevel.SOFTWARE) {
            score -= 20;
            actions.put("Keys are software-backed; use a device with StrongBox/TEE keystore support for stronger protection.");
            factors.put(factor("Software-backed keys", -20));
        } else if (keyLevel == CryptoStore.KeySecurityLevel.TEE) {
            score -= 5;
            actions.put("Keys are TEE-backed; StrongBox hardware would provide stronger isolation if available.");
            factors.put(factor("TEE-backed keys", -5));
        } else {
            factors.put(factor("StrongBox-backed keys", 0));
        }
        boolean instantUsbLock = prefs.getBoolean(AuditMonitorService.PREF_INSTANT_USB_LOCK, true);
        if (!instantUsbLock) {
            score -= 15;
            actions.put("Enable instant USB lock on screen-off.");
            factors.put(factor("Instant USB lock disabled", -15));
        } else {
            factors.put(factor("Instant USB lock enabled", 0));
        }
        BootStateTracker.DeviceUnlockState unlockState = bootStateTracker.getCurrentState();
        if (unlockState == BootStateTracker.DeviceUnlockState.BFU) {
            score += 10;
            actions.put("Device is in BFU state: maximum file-encryption protection.");
            factors.put(factor("BFU state", 10));
        } else if (bootStateTracker.getTimeSinceBoot() > 86400000L) {
            score -= 10;
            actions.put("Device has been AFU for more than 24 hours; reboot for maximum protection before crossing.");
            factors.put(factor("AFU more than 24 hours", -10));
        } else {
            factors.put(factor("AFU under 24 hours", 0));
        }
        if (score < 0) {
            score = 0;
        } else if (score > 100) {
            score = 100;
        }
        SensorLockManager sensors = new SensorLockManager(context);
        JSONObject sensorState = sensors.state();
        if (instantUsbLock && !sensorState.optBoolean("microphoneLocked")) {
            score = Math.max(0, score - 10);
            actions.put("Lock the microphone before travel.");
            factors.put(factor("Microphone active in travel mode", -10));
        }
        if (instantUsbLock && !sensorState.optBoolean("cameraLocked")) {
            score = Math.max(0, score - 10);
            actions.put("Lock the camera before travel.");
            factors.put(factor("Camera active in travel mode", -10));
        }
        if (instantUsbLock && !prefs.getBoolean(ClipboardGuard.PREF_ENABLED, false)) {
            score = Math.max(0, score - 5);
            actions.put("Enable clipboard guard while the monitor is running.");
            factors.put(factor("Clipboard guard off", -5));
        }
        try {
            int locationApps = new PrivacyLocationManager(context).getLocationExposure().length();
            if (instantUsbLock && locationApps >= 3 && !prefs.getBoolean(PrivacyLocationManager.PREF_LOCATION_KILLED, false)) {
                score = Math.max(0, score - 15);
                actions.put("Use location kill switch before travel.");
                factors.put(factor("Location active for apps", -15));
            }
        } catch (Exception ignored) {
        }
        try {
            TapDetectionResult wifi = new WifiThreatDetector(context).scan();
            if (wifi.hasHigh()) {
                score = Math.max(0, score - 20);
                actions.put("Review WiFi security before travel.");
                factors.put(factor("WiFi threat detected", -20));
            }
        } catch (Exception ignored) {
        }
        return new JSONObject()
                .put("score", score)
                .put("rating", score >= 85 ? "strong" : score >= 65 ? "needs attention" : "high exposure")
                .put("keySecurityLevel", keyLevel.name())
                .put("keySecurityLabel", cryptoStore.getKeySecurityLabel())
                .put("instantUsbLockEnabled", instantUsbLock)
                .put("unlockState", unlockState.name())
                .put("unlockStateMessage", unlockState == BootStateTracker.DeviceUnlockState.BFU
                        ? "Device in BFU state - maximum encryption protection"
                        : "Device in AFU state - keys are in memory since last unlock. Reboot for maximum protection.")
                .put("uptime", bootStateTracker.getFormattedUptime())
                .put("tapDetection", tapSummary)
                .put("sensorLocks", sensorState)
                .put("factors", factors)
                .put("recommendedActions", actions)
                .put("rightsNotes", rightsNotes())
                .put("stateSummary", new JSONObject()
                        .put("adbEnabled", state.optInt("adbEnabled", 0))
                        .put("usbFunctions", state.optString("usbFunctions"))
                        .put("keySecurity", cryptoStore.getKeySecurityLabel())
                        .put("classAAvailable", dataProtectionManager.isClassAAvailable())
                        .put("instantUsbLock", instantUsbLock)
                        .put("unlockState", unlockState.name())
                        .put("uptime", bootStateTracker.getFormattedUptime())
                        .put("verifiedBootState", state.optString("verifiedBootState"))
                        .put("selinux", state.optString("selinux"))
                        .put("accountCount", state.optJSONArray("accounts") == null ? 0 : state.optJSONArray("accounts").length())
                        .put("packageCount", state.optJSONArray("packages") == null ? 0 : state.optJSONArray("packages").length()));
    }

    JSONObject exportCustodyReport() throws Exception {
        JSONObject report = new JSONObject()
                .put("createdAtUtc", System.currentTimeMillis())
                .put("posture", privacyPostureReport())
                .put("baselineComparison", compareToBaseline())
                .put("signature", "");
        String payload = report.toString();
        report.put("signature", cryptoStore.sign(payload));
        writeProtectedFile("custody-report.json", report.toString(2), null);
        auditLog.append("custody_report_exported", "Signed custody report exported");
        return report;
    }

    JSONObject exportCustodyReport(android.hardware.biometrics.BiometricPrompt.CryptoObject cryptoObject) throws Exception {
        JSONObject baselineComparison;
        try {
            baselineComparison = compareToBaseline();
        } catch (Exception e) {
            baselineComparison = new JSONObject()
                    .put("warning", "Baseline comparison unavailable during report export")
                    .put("detail", e.toString());
        }
        JSONObject report = new JSONObject()
                .put("createdAtUtc", System.currentTimeMillis())
                .put("posture", privacyPostureReport())
                .put("tamperReport", new TamperDetector(context).report())
                .put("tapDetection", lastTapDetectionSummary())
                .put("baselineComparison", baselineComparison)
                .put("signature", "");
        String payload = report.toString();
        report.put("signature", cryptoStore.sign(payload));
        writeProtectedFile("custody-report.json", report.toString(2), cryptoObject);
        auditLog.append("custody_report_exported", "Class A protected signed custody report exported");
        return report;
    }

    JSONObject hardwareKeyInfo() throws Exception {
        return new JSONObject()
                .put("keySecurityLevel", cryptoStore.getKeySecurityLevel().name())
                .put("keySecurityLabel", cryptoStore.getKeySecurityLabel())
                .put("classAAvailable", dataProtectionManager.isClassAAvailable());
    }

    JSONObject dataProtectionInfo() throws Exception {
        return new JSONObject()
                .put("class", "A")
                .put("available", dataProtectionManager.isClassAAvailable())
                .put("unlockedDeviceState", bootStateTracker.getCurrentState().name())
                .put("note", "Class A keys require a fresh biometric/PIN-backed crypto authorization for protected file operations.");
    }

    DataProtectionManager dataProtectionManager() {
        return dataProtectionManager;
    }

    android.hardware.biometrics.BiometricPrompt.CryptoObject createClassAEncryptCryptoObject() throws Exception {
        return dataProtectionManager.createEncryptCryptoObject();
    }

    android.hardware.biometrics.BiometricPrompt.CryptoObject createBaselineDecryptCryptoObject() throws Exception {
        File file = new File(context.getFilesDir(), "baseline.json");
        if (!file.exists()) {
            throw new java.io.FileNotFoundException("No signed baseline exists yet.");
        }
        return dataProtectionManager.createDecryptCryptoObject(readFile(file));
    }

    boolean baselineUsesClassAProtection() {
        File file = new File(context.getFilesDir(), "baseline.json");
        if (!file.exists()) {
            return true;
        }
        try {
            JSONObject object = new JSONObject(new String(readFile(file), StandardCharsets.UTF_8));
            return !object.has("snapshot");
        } catch (Exception ignored) {
            return true;
        }
    }

    JSONArray rightsNotes() {
        JSONArray notes = new JSONArray();
        notes.put("Fourth Amendment: state that you do not consent to a device search, while understanding border rules are contested and different from ordinary searches.");
        notes.put("First Amendment: journalists should minimize source-identifying data and coordinate with counsel/editorial security before travel.");
        notes.put("Fifth Amendment: prefer passcode-only unlock. Do not share passwords unless you choose to after legal advice.");
        notes.put("Remote data: sign out before crossing; CBP policy and rights groups distinguish local-device data from cloud-only data.");
        notes.put("Advanced search: USB/computer attachment is the key event this tool records and tries to reduce by disabling ADB and USB data.");
        return notes;
    }

    JSONObject exportEncryptedTravelManifest(String profileName, List<String> packages) throws Exception {
        JSONObject manifest = new JSONObject()
                .put("profileName", profileName)
                .put("createdAtUtc", System.currentTimeMillis())
                .put("packages", new JSONArray(packages));
        JSONObject encrypted = cryptoStore.encryptJson(manifest);
        writeFile("travel-profile-" + sanitize(profileName) + ".json", encrypted.toString(2));
        auditLog.append("profile_exported", "Encrypted manifest exported for " + profileName);
        return encrypted;
    }

    JSONArray applyTravelProfile(List<String> packageNames, boolean clearData) {
        JSONArray results = new JSONArray();
        List<String> preflight = Arrays.asList(
                "settings put global adb_enabled 0",
                "rm -f /data/misc/adb/adb_keys",
                "svc usb setFunctions none");
        appendResults(results, "lockdown", rootShell.runAll(preflight));
        for (String packageName : packageNames) {
            String safe = shellQuote(packageName);
            if (clearData) {
                appendResult(results, "clear " + packageName, rootShell.run("pm clear " + safe));
            }
            appendResult(results, "suspend " + packageName, rootShell.run("cmd package suspend " + safe));
        }
        auditLog.append("travel_profile_applied", packageNames.size() + " packages processed; clearData=" + clearData);
        return results;
    }

    JSONArray restoreProfile(List<String> packageNames) {
        JSONArray results = new JSONArray();
        for (String packageName : packageNames) {
            appendResult(results, "unsuspend " + packageName, rootShell.run("cmd package unsuspend " + shellQuote(packageName)));
        }
        auditLog.append("profile_restored", packageNames.size() + " packages unsuspended");
        return results;
    }

    JSONArray lockdownUsbAndAdb() {
        JSONArray results = new JSONArray();
        appendResults(results, "lockdown", rootShell.runAll(Arrays.asList(
                "settings put global adb_enabled 0",
                "rm -f /data/misc/adb/adb_keys",
                "svc usb setFunctions none",
                "cmd notification set_dnd priority")));
        auditLog.append("usb_adb_lockdown", "ADB disabled, ADB keys revoked, USB functions set to none when supported");
        return results;
    }

    RootShell.Result blockUsbDataNow(String reason) {
        // Three-command sequence: volatile config, persistent config, runtime enforcement
        RootShell.Result result = rootShell.batch(new String[]{
                "setprop sys.usb.config none",
                "setprop persist.sys.usb.config none",
                "svc usb setFunctions none"
        });
        auditLog.append("usb_data_blocked", reason + "; ok=" + result.ok() + "; stderr=" + result.stderr);
        return result;
    }

    JSONArray instantUsbScreenOffLock(String reason) {
        JSONArray results = new JSONArray();
        appendResults(results, "instant screen-off USB lock", rootShell.runAll(Arrays.asList(
                "svc usb setFunctions none",
                "settings put global adb_enabled 0")));
        auditLog.append("USB_LOCKED_ON_SCREEN_OFF", reason);
        return results;
    }

    JSONArray enforceAirplaneLockAndNetworkRadiosOff(String reason, boolean airplaneModeOn, boolean forceNetworkRadiosOff) {
        JSONArray results = new JSONArray();
        java.util.ArrayList<String> commands = new java.util.ArrayList<>();
        String airplaneValue = airplaneModeOn ? "1" : "0";
        String airplaneState = airplaneModeOn ? "true" : "false";
        commands.add("settings put global airplane_mode_on " + airplaneValue);
        commands.add("cmd connectivity airplane-mode " + (airplaneModeOn ? "enable" : "disable"));
        commands.add("am broadcast -a android.intent.action.AIRPLANE_MODE --ez state " + airplaneState);
        if (forceNetworkRadiosOff) {
            commands.add("svc wifi disable");
            commands.add("cmd wifi set-wifi-enabled disabled");
            commands.add("svc data disable");
            commands.add("cmd phone data disable");
        }
        appendResults(results, "airplane mode lock and network radios", rootShell.runAll(commands));
        auditLog.append("radio_state_enforced", reason + "; airplaneModeOn=" + airplaneModeOn + "; networkRadiosOff=" + forceNetworkRadiosOff);
        return results;
    }

    JSONArray restoreNetworkRadios() {
        JSONArray results = new JSONArray();
        appendResults(results, "network radios restore", rootShell.runAll(Arrays.asList(
                "svc wifi enable",
                "cmd wifi set-wifi-enabled enabled",
                "svc data enable",
                "cmd phone data enable")));
        auditLog.append("radio_state_released", "WiFi and cellular data restore attempted; airplane mode is no longer locked");
        return results;
    }

    JSONArray maximumPrivacyChecklistActions() {
        JSONArray checklist = new JSONArray();
        checklist.put("Use a clean travel phone or profile whenever possible.");
        checklist.put("Move sensitive reporting material off-device before travel and confirm it is recoverable.");
        checklist.put("Sign out of email, cloud drives, social apps, messaging apps, source-management tools, and password managers not needed for travel.");
        checklist.put("Disable biometrics with Android Lockdown or reboot/power off so passcode is required.");
        checklist.put("Use a long alphanumeric passcode and disable lock-screen notification previews.");
        checklist.put("Create a signed baseline and start the audit monitor before crossing.");
        checklist.put("Disable ADB, revoke ADB keys, set USB to no-data, and use a wall charger instead of unknown USB ports.");
        checklist.put("After return, compare to baseline and export the custody report before restoring apps/accounts.");
        return checklist;
    }

    JSONObject travelReadinessReport() throws Exception {
        JSONObject posture = privacyPostureReport();
        JSONArray steps = new JSONArray();
        steps.put(step("Back up important data", "Do this before clearing or suspending apps.", "manual"));
        steps.put(step("Remove travel-unneeded accounts", "Fewer accounts means less visible personal data.", "manual"));
        steps.put(step("Activate protections", "Turns on USB lock, audit monitor, and account-surface hardening.", "app"));
        steps.put(step("Create baseline", "Captures the phone state before travel.", "app"));
        steps.put(step("Reboot before crossing", "Returns the phone to stronger before-first-unlock protection.", "manual"));
        return new JSONObject()
                .put("title", "Travel readiness")
                .put("score", posture.optInt("score"))
                .put("status", posture.optString("rating"))
                .put("nextSteps", steps)
                .put("plainEnglish", posture.optInt("score") >= 85
                        ? "Your phone is close to travel-ready."
                        : "A few protections need attention before travel.");
    }

    JSONObject accountExposureReport() throws Exception {
        JSONObject state = snapshotDeviceState();
        JSONArray accounts = state.optJSONArray("accounts") == null ? new JSONArray() : state.optJSONArray("accounts");
        JSONArray advice = new JSONArray();
        if (accounts.length() == 0) {
            advice.put("No account metadata was visible to this app.");
        } else {
            advice.put("Sign out of accounts you do not need while crossing.");
            advice.put("Keep source, newsroom, cloud drive, and password-manager accounts off the travel profile when possible.");
        }
        return new JSONObject()
                .put("accountCount", accounts.length())
                .put("accounts", accounts)
                .put("advice", advice);
    }

    JSONObject usbEventTimeline() throws Exception {
        return new JSONObject()
                .put("title", "USB event timeline")
                .put("events", auditLog.readLatest(120));
    }

    JSONObject rootBootRiskReport() throws Exception {
        JSONObject state = snapshotDeviceState();
        JSONArray risks = rootWarnings(state);
        if (state.optBoolean("rootAvailable")) {
            risks.put("Root is available. This enables Sentinel Privacy controls, but root also increases exposure if another actor gets privileged access.");
        }
        return new JSONObject()
                .put("verifiedBoot", state.optString("verifiedBootState"))
                .put("bootloader", state.optString("vbmetaDeviceState"))
                .put("selinux", state.optString("selinux"))
                .put("magiskModules", state.optJSONArray("magiskModules"))
                .put("tamperReport", state.optJSONObject("tamperReport"))
                .put("risks", risks);
    }

    JSONObject tamperReport() {
        JSONObject report = new TamperDetector(context).report();
        auditLog.append("tamper_report_viewed", report.toString());
        return report;
    }

    JSONArray applyPanicProfile(String profile) {
        JSONArray results = new JSONArray();
        String normalized = profile == null ? "travel" : profile.toLowerCase(java.util.Locale.US);
        auditLog.append("panic_profile_started", normalized);

        // All profiles: harden developer options + wipe ADB keys first
        try {
            JSONObject devHarden = new DeveloperOptionsHardener(context).harden();
            results.put(new JSONObject().put("action", "developer_options_hardened").put("result", devHarden));
        } catch (Exception e) {
            appendLocalFailure(results, "developer options hardening", e);
        }

        if ("travel".equals(normalized)) {
            appendArray(results, lockdownUsbAndAdb());
            appendArray(results, hardenNotifications());
            appendArray(results, hardenUsersAndAccountsSurface());
        } else if ("border".equals(normalized)) {
            new RebootGuard(context).markIntentional();
            appendArray(results, lockdownUsbAndAdb());
            appendArray(results, hardenNotifications());
            appendArray(results, hardenUsersAndAccountsSurface());
            appendArray(results, pauseSecondaryUsersAndProfiles());
        } else if ("lost".equals(normalized)) {
            appendArray(results, lockdownUsbAndAdb());
            appendArray(results, hardenNotifications());
            try {
                appendArray(results, new SensorLockManager(context).lockAll());
            } catch (Exception e) {
                appendLocalFailure(results, "sensor lockdown", e);
            }
            try {
                results.put(new JSONObject().put("action", "location kill").put("result", new PrivacyLocationManager(context).killLocation()));
            } catch (Exception e) {
                appendLocalFailure(results, "location kill", e);
            }
        } else if ("compromise".equals(normalized)) {
            appendArray(results, lockdownUsbAndAdb());
            appendArray(results, hardenNotifications());
            appendArray(results, hardenUsersAndAccountsSurface());
            try {
                results.put(new JSONObject().put("action", "tamper report").put("result", tamperReport()));
                results.put(new JSONObject().put("action", "baseline comparison").put("result", compareToBaseline()));
            } catch (Exception e) {
                appendLocalFailure(results, "compromise evidence collection", e);
            }
        } else {
            appendLocalFailure(results, "panic profile", new IllegalArgumentException("Unknown profile: " + profile));
        }
        auditLog.append("panic_profile_finished", normalized + "; results=" + results.length());
        return results;
    }

    JSONObject deviceCleanlinessScore() throws Exception {
        JSONObject posture = privacyPostureReport();
        JSONObject accounts = accountExposureReport();
        JSONObject risk = rootBootRiskReport();
        return new JSONObject()
                .put("score", posture.optInt("score"))
                .put("status", posture.optString("rating"))
                .put("accountsVisible", accounts.optInt("accountCount"))
                .put("rootRiskItems", risk.optJSONArray("risks") == null ? 0 : risk.optJSONArray("risks").length())
                .put("message", posture.optInt("score") >= 85
                        ? "Clean travel profile."
                        : "Review accounts, USB/ADB, and boot state before travel.");
    }

    JSONArray hardenNotifications() {
        JSONArray results = new JSONArray();
        appendResults(results, "notification privacy", rootShell.runAll(Arrays.asList(
                "settings put secure lock_screen_show_notifications 0",
                "settings put secure lock_screen_allow_private_notifications 0",
                "settings put system lockscreen_show_controls 0")));
        auditLog.append("notification_privacy_hardened", "Lock-screen notifications and controls reduced where supported");
        return results;
    }

    JSONArray pauseSecondaryUsersAndProfiles() {
        JSONArray results = new JSONArray();
        try {
            String users = command("pm list users");
            JSONArray found = new JSONArray();
            for (String line : users.split("\\R")) {
                String trimmed = line.trim();
                if (!trimmed.startsWith("UserInfo{")) {
                    continue;
                }
                String id = trimmed.substring("UserInfo{".length()).split(":")[0];
                found.put(id);
                if (!"0".equals(id)) {
                    appendResult(results, "stop user/profile " + id, rootShell.run("am stop-user -f " + id));
                }
            }
            results.put(new JSONObject().put("action", "detected users/profiles").put("ok", true).put("ids", found));
        } catch (Exception e) {
            appendLocalFailure(results, "pause users/profiles", e);
        }
        auditLog.append("profiles_pause_attempted", results.toString());
        return results;
    }

    JSONArray prepareForBfuReboot() {
        JSONArray results = new JSONArray();
        new RebootGuard(context).markIntentional();
        appendResults(results, "prepare BFU reboot", rootShell.runAll(Arrays.asList(
                "settings put global adb_enabled 0",
                "rm -f /data/misc/adb/adb_keys",
                "svc usb setFunctions none",
                "reboot")));
        auditLog.append("bfu_reboot_requested", "USB/ADB disabled before reboot");
        return results;
    }

    JSONObject exportRedactedHtmlReport() throws Exception {
        JSONObject posture = privacyPostureReport();
        JSONObject accountReport = accountExposureReport();
        JSONObject riskReport = rootBootRiskReport();
        String html = "<html><head><meta charset=\"utf-8\"><title>Sentinel Privacy Report</title></head><body>"
                + "<h1>Sentinel Privacy Travel Report</h1>"
                + "<p>Score: " + posture.optInt("score") + " - " + escape(posture.optString("rating")) + "</p>"
                + "<h2>Accounts</h2><p>Visible account count: " + accountReport.optInt("accountCount") + "</p>"
                + "<h2>Boot and root risk</h2><pre>" + escape(riskReport.toString(2)) + "</pre>"
                + "<h2>Recent events</h2><pre>" + escape(auditLog.readLatest(120).toString(2)) + "</pre>"
                + "<h2>Surveillance scan</h2><pre>" + escape(lastTapDetectionSummary().toString(2)) + "</pre>"
                + "</body></html>";
        writeFile("privacy-lock-report.html", html);
        auditLog.append("redacted_report_exported", "privacy-lock-report.html");
        return new JSONObject()
                .put("file", new File(context.getFilesDir(), "privacy-lock-report.html").getAbsolutePath())
                .put("note", "Report is redacted: account names are hashed or counted, not printed.");
    }

    private JSONObject step(String title, String detail, String type) throws Exception {
        return new JSONObject().put("title", title).put("detail", detail).put("type", type);
    }

    void saveTapDetectionResult(JSONObject result) {
        try {
            writeFile("tap-detection-last.json", result.toString(2));
            auditLog.append("tap_detection_scan", result.toString());
        } catch (Exception ignored) {
        }
    }

    JSONObject lastTapDetectionSummary() {
        try {
            File file = new File(context.getFilesDir(), "tap-detection-last.json");
            if (!file.exists()) {
                return new JSONObject().put("neverScanned", true);
            }
            JSONObject result = new JSONObject(new String(readFile(file), StandardCharsets.UTF_8));
            int high = 0, medium = 0, low = 0;
            JSONArray groups = result.optJSONArray("groups");
            if (groups != null) {
                for (int i = 0; i < groups.length(); i++) {
                    JSONObject group = groups.getJSONObject(i);
                    high += group.optInt("high");
                    medium += group.optInt("medium");
                    low += group.optInt("low");
                }
            }
            return new JSONObject()
                    .put("neverScanned", false)
                    .put("lastScanMs", result.optLong("scanTimeMs"))
                    .put("high", high)
                    .put("medium", medium)
                    .put("low", low);
        } catch (Exception e) {
            try {
                return new JSONObject().put("neverScanned", true).put("error", e.toString());
            } catch (Exception ignored) {
                return new JSONObject();
            }
        }
    }

    JSONArray hardenUsersAndAccountsSurface() {
        JSONArray results = new JSONArray();
        try {
            ContentResolver.setMasterSyncAutomatically(false);
            results.put(new JSONObject().put("action", "disable master auto-sync").put("ok", true));
        } catch (Exception e) {
            appendLocalFailure(results, "disable master auto-sync", e);
        }
        appendResults(results, "users/accounts surface hardening", rootShell.runAll(Arrays.asList(
                "settings put global add_users_when_locked 0",
                "settings put global guest_user_enabled 0",
                "settings put global user_switcher_enabled 0")));
        auditLog.append("users_accounts_hardened", "Auto-sync off; guest/add-user/user-switcher settings disabled where supported");
        return results;
    }

    JSONArray restoreUsersAndAccountsSurface() {
        JSONArray results = new JSONArray();
        try {
            ContentResolver.setMasterSyncAutomatically(true);
            results.put(new JSONObject().put("action", "enable master auto-sync").put("ok", true));
        } catch (Exception e) {
            appendLocalFailure(results, "enable master auto-sync", e);
        }
        appendResults(results, "users/accounts surface restore", rootShell.runAll(Arrays.asList(
                "settings put global add_users_when_locked 1",
                "settings put global guest_user_enabled 1",
                "settings put global user_switcher_enabled 1")));
        auditLog.append("users_accounts_restored", "Auto-sync on; guest/add-user/user-switcher settings restored where supported");
        return results;
    }

    private JSONArray packageList() throws Exception {
        // Single su execution: pm list packages -f (inline path) -U (inline uid),
        // sha256sum per package inside the same shell — no per-package su fork overhead.
        String script =
                "DISABLED=$(pm list packages -d 2>/dev/null | sed 's/^package://')\n" +
                "pm list packages -f -U 2>/dev/null | while IFS= read -r line; do\n" +
                "  case \"$line\" in package:*) ;; *) continue ;; esac\n" +
                "  rest=\"${line#package:}\"\n" +
                "  uid=\"\"\n" +
                "  case \"$rest\" in\n" +
                "    *\" uid:\"*) uid=\"${rest##* uid:}\"; rest=\"${rest% uid:*}\" ;;\n" +
                "  esac\n" +
                "  path=\"${rest%=*}\"\n" +
                "  pkg=\"${rest##*=}\"\n" +
                "  hash=\"\"\n" +
                "  [ -f \"$path\" ] && hash=$(sha256sum \"$path\" 2>/dev/null | cut -d' ' -f1)\n" +
                "  enabled=1\n" +
                "  case \"$DISABLED\" in *\"$pkg\"*) enabled=0 ;; esac\n" +
                "  printf '%s\\t%s\\t%s\\t%s\\t%d\\n' \"$pkg\" \"$uid\" \"$path\" \"$hash\" \"$enabled\"\n" +
                "done";
        JSONArray packages = new JSONArray();
        RootShell.Result result = rootShell.run(script, 60000); // 60s — generous for large installs
        if (!result.ok() || result.stdout.isEmpty()) {
            return packages;
        }
        for (String line : result.stdout.split("\\R")) {
            if (line.isEmpty()) continue;
            String[] parts = line.split("\t", -1);
            if (parts.length < 5) continue;
            JSONObject item = new JSONObject();
            item.put("name", parts[0]);
            if (!parts[1].isEmpty()) item.put("uid", parts[1]);
            if (!parts[2].isEmpty()) item.put("apkPath", parts[2]);
            if (!parts[3].isEmpty()) item.put("apkSha256", parts[3]);
            item.put("enabled", "1".equals(parts[4]));
            packages.put(item);
        }
        return packages;
    }

    private JSONArray accounts() {
        JSONArray accounts = new JSONArray();
        try {
            for (Account account : AccountManager.get(context).getAccounts()) {
                accounts.put(new JSONObject()
                        .put("type", account.type)
                        .put("nameHash", sha256(account.name)));
            }
        } catch (Exception ignored) {
        }
        return accounts;
    }

    private JSONArray magiskModules() throws Exception {
        JSONArray modules = new JSONArray();
        String output = command("for d in /data/adb/modules/*; do [ -d \"$d\" ] && basename \"$d\"; done");
        for (String line : output.split("\\R")) {
            if (!line.trim().isEmpty()) {
                modules.put(line.trim());
            }
        }
        return modules;
    }

    private JSONArray rootWarnings(JSONObject state) {
        JSONArray warnings = new JSONArray();
        if (!"green".equalsIgnoreCase(state.optString("verifiedBootState"))) {
            warnings.put("Verified boot is not green; rooted/modified boot state can weaken seizure resilience.");
        }
        if (!"Enforcing".equalsIgnoreCase(state.optString("selinux"))) {
            warnings.put("SELinux is not enforcing.");
        }
        if (state.optInt("adbEnabled", 0) != 0) {
            warnings.put("ADB is enabled.");
        }
        JSONObject tamper = state.optJSONObject("tamperReport");
        if (tamper != null && !tamper.optBoolean("ok", false)) {
            warnings.put("Sentinel Privacy integrity warning: APK/module hash or package state needs review.");
        }
        return warnings;
    }

    private void appendArray(JSONArray target, JSONArray source) {
        if (source == null) {
            return;
        }
        for (int i = 0; i < source.length(); i++) {
            target.put(source.opt(i));
        }
    }

    private String command(String command) throws Exception {
        RootShell.Result result = rootShell.run(command);
        return result.ok() ? result.stdout : "";
    }

    private void writeFile(String name, String value) throws Exception {
        try (FileOutputStream out = new FileOutputStream(new File(context.getFilesDir(), name))) {
            out.write(value.getBytes(StandardCharsets.UTF_8));
        }
    }

    private void writeProtectedFile(String name, String value, android.hardware.biometrics.BiometricPrompt.CryptoObject cryptoObject) throws Exception {
        byte[] encrypted = cryptoObject == null
                ? dataProtectionManager.encryptWithClassA(value.getBytes(StandardCharsets.UTF_8))
                : dataProtectionManager.encryptWithClassA(value.getBytes(StandardCharsets.UTF_8), cryptoObject);
        try (FileOutputStream out = new FileOutputStream(new File(context.getFilesDir(), name))) {
            out.write(encrypted);
        }
    }

    private JSONObject readMaybeProtectedJson(File file, android.hardware.biometrics.BiometricPrompt.CryptoObject cryptoObject) throws Exception {
        byte[] bytes = readFile(file);
        JSONObject raw = new JSONObject(new String(bytes, StandardCharsets.UTF_8));
        if (raw.has("snapshot")) {
            return raw;
        }
        byte[] decrypted = dataProtectionManager.decryptWithClassA(bytes, cryptoObject);
        return new JSONObject(new String(decrypted, StandardCharsets.UTF_8));
    }

    private byte[] readFile(File file) throws Exception {
        try (FileInputStream in = new FileInputStream(file)) {
            byte[] data = new byte[(int) file.length()];
            int offset = 0;
            while (offset < data.length) {
                int read = in.read(data, offset, data.length - offset);
                if (read < 0) {
                    break;
                }
                offset += read;
            }
            return data;
        }
    }

    private void appendResults(JSONArray array, String label, List<RootShell.Result> results) {
        int index = 1;
        for (RootShell.Result result : results) {
            appendResult(array, label + " #" + index, result);
            index++;
        }
    }

    private void appendResult(JSONArray array, String label, RootShell.Result result) {
        try {
            array.put(new JSONObject()
                    .put("action", label)
                    .put("ok", result.ok())
                    .put("exitCode", result.exitCode)
                    .put("stdout", result.stdout)
                    .put("stderr", result.stderr));
        } catch (Exception ignored) {
        }
    }

    private void appendLocalFailure(JSONArray array, String label, Exception exception) {
        try {
            array.put(new JSONObject()
                    .put("action", label)
                    .put("ok", false)
                    .put("stderr", exception.toString()));
        } catch (Exception ignored) {
        }
    }

    private void compareScalar(JSONArray changes, JSONObject oldState, JSONObject current, String key, String label) throws Exception {
        String oldValue = oldState.optString(key, "");
        String newValue = current.optString(key, "");
        if (!oldValue.equals(newValue)) {
            changes.put(new JSONObject().put("label", label).put("before", oldValue).put("after", newValue).put("confidence", "high"));
        }
    }

    private void compareArraySize(JSONArray changes, JSONObject oldState, JSONObject current, String key, String label) throws Exception {
        int oldSize = oldState.optJSONArray(key) == null ? 0 : oldState.optJSONArray(key).length();
        int newSize = current.optJSONArray(key) == null ? 0 : current.optJSONArray(key).length();
        if (oldSize != newSize) {
   