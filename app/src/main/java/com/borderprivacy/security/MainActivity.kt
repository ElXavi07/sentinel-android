package com.borderprivacy.security

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.Window
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.toArgb
import com.borderprivacy.security.admin.SentinelAdminReceiver
import com.borderprivacy.security.orchestration.LockdownOrchestrator
import com.borderprivacy.security.reboot.EmergencyRebootManager
import com.borderprivacy.security.usb.UsbDataControllerManager
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private lateinit var managers: SentinelManagers

    override fun onCreate(savedInstanceState: Bundle?) {
        requestWindowFeature(Window.FEATURE_NO_TITLE)
        super.onCreate(savedInstanceState)
        configureLibsu()
        protectWindowContents()
        requestCoreRuntimePermissions()

        managers = SentinelManagers.create(this)
        lifecycle.addObserver(
            androidx.lifecycle.LifecycleEventObserver { _, event ->
                if (event == androidx.lifecycle.Lifecycle.Event.ON_PAUSE) {
                    SentinelSecureNavigationSeal.sealToPublicHome()
                }
            }
        )

        setContent {
            SentinelTheme {
                val scope = rememberCoroutineScope()
                var isLocked by remember { mutableStateOf(false) }
                var statusText by remember { mutableStateOf("Checking lockdown state") }
                var bootloaderStateLabel by remember { mutableStateOf("Checking") }
                var bootloaderSecure by remember { mutableStateOf(false) }
                var developerStatus by remember { mutableStateOf("Checking developer options") }
                var scanSummary by remember { mutableStateOf("No scan run yet") }
                var reviewSummary by remember { mutableStateOf("Posture report pending") }
                var rightsText by remember { mutableStateOf("Loading local rights reference") }
                var rootAvailable by remember { mutableStateOf(true) }
                val vaultSettingsState = rememberVaultSettingsState()

                fun refreshHomeState() {
                    scope.launch {
                        isLocked = managers.bootDefenseManager.isBfuUsbLockArmedAsync()
                        statusText = if (isLocked) "Threat level elevated" else "NFC gate ready"
                        val checker = BootloaderStatusChecker(this@MainActivity)
                        bootloaderStateLabel = withContext(Dispatchers.IO) { checker.stateLabel }
                        bootloaderSecure = withContext(Dispatchers.IO) { checker.isSecure }
                        developerStatus = withContext(Dispatchers.IO) {
                            val status = managers.developerOptionsHardener.statusAsync()
                            if (status.optBoolean("hardened", false)) {
                                "ADB disabled, developer surface hardened"
                            } else {
                                "Developer surface exposed: adb=${status.optBoolean("adbEnabled", false)}"
                            }
                        }
                    }
                }

                LaunchedEffect(Unit) {
                    rootAvailable = withContext(Dispatchers.IO) {
                        val result = RootCommandExecutor.run(
                            this@MainActivity,
                            "root availability probe",
                            "id"
                        )
                        result.success && result.stdout.contains("uid=0")
                    }
                    if (!rootAvailable) {
                        SentinelFailureReporter.report("Root not available - most features will not function")
                    }
                    refreshHomeState()
                    rightsText = withContext(Dispatchers.IO) {
                        listOf("forensic_defense_guide.md", "border_rights_reference.md")
                            .joinToString(separator = "\n\n") { name ->
                                assets.open(name).bufferedReader().use { it.readText() }
                            }
                    }
                }

                SentinelNavHost(
                    managers = managers,
                    isLocked = isLocked,
                    rootAvailable = rootAvailable,
                    statusText = statusText,
                    bootloaderStateLabel = bootloaderStateLabel,
                    bootloaderSecure = bootloaderSecure,
                    developerStatus = developerStatus,
                    scanSummary = scanSummary,
                    reviewSummary = reviewSummary,
                    rightsText = rightsText,
                    onMainActionClick = {
                        scope.launch {
                            if (isLocked) {
                                statusText = "Disarming BFU USB defense"
                                managers.bootDefenseManager.disarmBfuUsbLockAndRestoreAsync()
                            } else {
                                statusText = "Arming BFU USB defense"
                                managers.bootDefenseManager.armBfuUsbLockAsync("manual tactical control")
                            }
                            refreshHomeState()
                        }
                    },
                    onOrchestratorLockdown = {
                        scope.launch {
                            statusText = "Absolute lockdown sequence executing"
                            val result = managers.lockdownOrchestrator.executeAbsoluteLockdown()
                            if (result != com.borderprivacy.security.orchestration.OrchestratorLockdownResult.Success) {
                                SentinelFailureReporter.report("Absolute lockdown did not complete: $result")
                            }
                            refreshHomeState()
                        }
                    },
                    onRunSurveillanceScan = {
                        scope.launch {
                            statusText = "Running sealed surveillance scan"
                            scanSummary = withContext(Dispatchers.IO) {
                                val spyware = when (val result = managers.spywareDetector.scanAsync()) {
                                    is SpywareScanResult.Completed -> result.result
                                    is SpywareScanResult.CompletedWithObservationGaps -> result.result
                                }
                                val tamper = when (val result = managers.tamperDetector.reportAsync()) {
                                    is TamperInspectionResult.Attested -> result.report
                                    is TamperInspectionResult.IntegrityDeviation -> result.report
                                    is TamperInspectionResult.InspectionFailed -> result.report
                                }
                                val network = NetworkTapDetector(this@MainActivity).scan()
                                val physical = PhysicalAccessDetector(this@MainActivity).scan()
                                val wifi = WifiThreatDetector(this@MainActivity).scan()
                                val high = spyware.count(TapFinding.Severity.HIGH) +
                                    network.count(TapFinding.Severity.HIGH) +
                                    physical.count(TapFinding.Severity.HIGH) +
                                    wifi.count(TapFinding.Severity.HIGH)
                                "high=$high tamperOk=${tamper.optBoolean("ok", false)}"
                            }
                            statusText = "Scan complete"
                        }
                    },
                    onApplyTravelProfile = {
                        scope.launch {
                            statusText = "Applying travel profile"
                            withContext(Dispatchers.IO) {
                                managers.travelProfileManager.applyProfile(emptyList(), clearData = false)
                                managers.panicProfileManager.applyPanicProfileAsync("travel")
                                managers.decoyProfileManager.getOrCreateDecoyUser()
                            }
                            statusText = "Travel profile staged"
                        }
                    },
                    onRefreshCompliance = {
                        scope.launch {
                            reviewSummary = withContext(Dispatchers.IO) {
                                val posture = managers.devicePostureReporter.privacyPostureReportAsync()
                                val export = managers.baselineCustodyManager.exportCustodyReportAsync(null)
                                "score=${posture.optInt("score", -1)} export=${export.optString("file", "ready")}"
                            }
                        }
                    },
                    onPrepareCheckpoint = {
                        scope.launch {
                            statusText = "Locking hardware layers"
                            withContext(Dispatchers.IO) {
                                managers.sensorLockManager.lockMicrophoneAsync()
                                managers.sensorLockManager.lockCameraAsync()
                                managers.sensorLockManager.lockMotionSensorsAsync()
                                val usbResult = managers.usbDataControllerManager.sever()
                                if (usbResult is com.borderprivacy.security.usb.UsbDataResult.Failure) {
                                    SentinelFailureReporter.report(usbResult.reason)
                                }
                                managers.privacyLocationManager.killLocationAsync()
                            }
                            statusText = "Checkpoint hardware locks applied"
                        }
                    },
                    onDeviceOwnerLock = {
                        scope.launch {
                            statusText = "Applying Device Owner lock policy"
                            withContext(Dispatchers.IO) {
                                managers.lockdownManager.activate()
                                managers.radioAndUsbHardeningManager.blockUsbDataNowAsync("device owner lock tab")
                            }
                            refreshHomeState()
                        }
                    },
                    onTrustedUpdateCheck = {
                        scope.launch {
                            statusText = withContext(Dispatchers.IO) {
                                runCatching { managers.trustedUpdateManager.checkForUpdate().optString("status", "Update check complete") }
                                    .getOrElse { "Update check failed: ${it.message ?: it.javaClass.simpleName}" }
                            }
                        }
                    },
                    onSafeShutdown = {
                        scope.launch {
                            statusText = "Safe shutdown requested"
                            withContext(Dispatchers.IO) {
                                RebootGuard(this@MainActivity).markIntentional()
                                managers.legacyAuditLog.append("SAFE_SHUTDOWN", "Intentional shutdown marked by user confirmation")
                                RootCommandExecutor.run(
                                    this@MainActivity,
                                    "safe shutdown",
                                    "sync; reboot -p || svc power shutdown || setprop sys.powerctl shutdown"
                                )
                            }
                        }
                    },
                    onForceBfuWipe = {
                        scope.launch {
                            val dpm = getSystemService(DevicePolicyManager::class.java)
                            val isDeviceOwner = withContext(Dispatchers.IO) {
                                dpm?.isDeviceOwnerApp(packageName) == true
                            }
                            if (!isDeviceOwner || dpm == null) {
                                SentinelFailureReporter.report("Device Owner not active - wipe unavailable")
                                return@launch
                            }
                            statusText = "FORCE BFU WIPE issued"
                            withContext(Dispatchers.IO) {
                                managers.legacyAuditLog.append("FORCE_BFU_WIPE", "Device Owner wipe requested")
                                dpm.wipeData(DevicePolicyManager.WIPE_RESET_PROTECTION_DATA)
                            }
                        }
                    },
                    vaultSettingsState = vaultSettingsState
                )
            }
        }
    }

    private fun configureLibsu() {
        Shell.enableVerboseLogging = BuildConfig.DEBUG
        Shell.setDefaultBuilder(
            Shell.Builder.create()
                .setFlags(Shell.FLAG_MOUNT_MASTER)
                .setTimeout(15)
                .setContext(this)
        )
    }

    private fun protectWindowContents() {
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        window.statusBarColor = SentinelColors.Background.toArgb()
        window.navigationBarColor = SentinelColors.Background.toArgb()
        if (Build.VERSION.SDK_INT >= 33) {
            setRecentsScreenshotEnabled(false)
        }
    }

    private fun requestCoreRuntimePermissions() {
        val permissions = buildList {
            if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                add(Manifest.permission.POST_NOTIFICATIONS)
            }
            if (checkSelfPermission(Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) {
                add(Manifest.permission.READ_PHONE_STATE)
            }
            if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
                add(Manifest.permission.ACCESS_FINE_LOCATION)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                checkSelfPermission(Manifest.permission.ACTIVITY_RECOGNITION) != PackageManager.PERMISSION_GRANTED
            ) {
                add(Manifest.permission.ACTIVITY_RECOGNITION)
            }
        }
        if (permissions.isNotEmpty()) {
            requestPermissions(permissions.toTypedArray(), REQ_CORE_PERMISSIONS)
        }
    }

    companion object {
        private const val REQ_CORE_PERMISSIONS = 9
    }
}

internal data class SentinelManagers(
    val securityKeyAuthManager: SecurityKeyAuthManager,
    val bootDefenseManager: BootDefenseManager,
    val usbDataControllerManager: UsbDataControllerManager,
    val radioAndUsbHardeningManager: RadioAndUsbHardeningManager,
    val panicProfileManager: PanicProfileManager,
    val travelProfileManager: TravelProfileManager,
    val decoyProfileManager: DecoyProfileManager,
    val privacyLocationManager: PrivacyLocationManager,
    val sensorLockManager: SensorLockManager,
    val trustedUpdateManager: TrustedUpdateManager,
    val developerOptionsHardener: DeveloperOptionsHardener,
    val tamperDetector: TamperDetector,
    val spywareDetector: SpywareDetector,
    val emergencyRebootManager: EmergencyRebootManager,
    val lockdownOrchestrator: LockdownOrchestrator,
    val devicePostureReporter: DevicePostureReporter,
    val baselineCustodyManager: BaselineCustodyManager,
    val duressPinManager: DuressPinManager,
    val decoyUserSeeder: DecoyUserSeeder,
    val encryptedVault: EncryptedVault,
    val dataProtectionManager: DataProtectionManager,
    val legacyAuditLog: AuditLog,
    val lockdownManager: LockdownManager,
    val securityStateCoordinator: SecurityStateCoordinator
) {
    companion object {
        fun create(context: Context): SentinelManagers {
            val app = context.applicationContext
            val audit = com.borderprivacy.security.audit.AuditLog.getInstance(app)
            val cryptoStore = CryptoStore()
            val dataProtectionManager = DataProtectionManager(cryptoStore)
            val posture = DevicePostureReporter(app)
            val legacyAuditLog = AuditLog(app)
            return SentinelManagers(
                securityKeyAuthManager = SecurityKeyAuthManager(app),
                bootDefenseManager = BootDefenseManager(app),
                usbDataControllerManager = UsbDataControllerManager(app, audit),
                radioAndUsbHardeningManager = RadioAndUsbHardeningManager(app, audit),
                panicProfileManager = PanicProfileManager(app, audit),
                travelProfileManager = TravelProfileManager(app, audit),
                decoyProfileManager = DecoyProfileManager(app, audit),
                privacyLocationManager = PrivacyLocationManager(app, audit),
                sensorLockManager = SensorLockManager(app, audit),
                trustedUpdateManager = TrustedUpdateManager(app, audit),
                developerOptionsHardener = DeveloperOptionsHardener(app, audit),
                tamperDetector = TamperDetector(app, audit),
                spywareDetector = SpywareDetector(app, audit),
                emergencyRebootManager = EmergencyRebootManager(app, audit),
                lockdownOrchestrator = LockdownOrchestrator(app, audit),
                devicePostureReporter = posture,
                baselineCustodyManager = BaselineCustodyManager(
                    app,
                    cryptoStore,
                    dataProtectionManager,
                    posture,
                    legacyAuditLog
                ),
                duressPinManager = DuressPinManager(app),
                decoyUserSeeder = DecoyUserSeeder(app),
                encryptedVault = EncryptedVault(app),
                dataProtectionManager = dataProtectionManager,
                legacyAuditLog = legacyAuditLog,
                lockdownManager = LockdownManager(app),
                securityStateCoordinator = SecurityStateCoordinator(app)
            )
        }
    }
}
