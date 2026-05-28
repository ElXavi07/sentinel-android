package com.borderprivacy.security

import android.app.Activity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

internal object SentinelSecureNavigationSeal {
    private var onSeal: (() -> Unit)? = null

    fun bind(callback: () -> Unit) {
        onSeal = callback
    }

    fun unbind(callback: () -> Unit) {
        if (onSeal === callback) onSeal = null
    }

    fun sealToPublicHome() {
        onSeal?.invoke()
    }
}

@Composable
internal fun SentinelNavHost(
    managers: SentinelManagers,
    isLocked: Boolean,
    rootAvailable: Boolean,
    statusText: String,
    bootloaderStateLabel: String,
    bootloaderSecure: Boolean,
    developerStatus: String,
    scanSummary: String,
    reviewSummary: String,
    rightsText: String,
    onMainActionClick: () -> Unit,
    onOrchestratorLockdown: () -> Unit,
    onRunSurveillanceScan: () -> Unit,
    onApplyTravelProfile: () -> Unit,
    onRefreshCompliance: () -> Unit,
    onPrepareCheckpoint: () -> Unit,
    onDeviceOwnerLock: () -> Unit,
    onTrustedUpdateCheck: () -> Unit,
    onSafeShutdown: () -> Unit,
    onForceBfuWipe: () -> Unit,
    vaultSettingsState: VaultSettingsState,
    modifier: Modifier = Modifier
) {
    val activity = LocalContext.current as Activity
    var selectedTab by remember { mutableStateOf(SentinelTab.Home) }
    var authInProgress by remember { mutableStateOf(false) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(Unit) {
        SentinelFailureReporter.failures.collect { message ->
            snackbarHostState.showSnackbar(message)
        }
    }

    DisposableEffect(Unit) {
        val seal = {
            selectedTab = SentinelTab.Home
            authInProgress = false
        }
        SentinelSecureNavigationSeal.bind(seal)
        onDispose { SentinelSecureNavigationSeal.unbind(seal) }
    }

    fun requestTab(tab: SentinelTab) {
        if (!tab.hardwareGated) {
            selectedTab = tab
            return
        }
        if (authInProgress) return
        authInProgress = true
        managers.securityKeyAuthManager.requestNfcAuthentication(
            activity = activity,
            onFido2Success = {
                authInProgress = false
                selectedTab = tab
            },
            onError = {
                authInProgress = false
            }
        )
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = SentinelColors.Background,
        snackbarHost = {
            SnackbarHost(hostState = snackbarHostState) { data ->
                Snackbar(
                    snackbarData = data,
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError
                )
            }
        },
        bottomBar = {
            SentinelBottomNavigationBar(
                selectedTab = selectedTab,
                onTabSelected = ::requestTab
            )
        }
    ) { innerPadding ->
        when (selectedTab) {
            SentinelTab.Home -> TacticalScreen(
                isLocked = isLocked,
                rootAvailable = rootAvailable,
                statusText = if (authInProgress) "Hardware key authorization in progress" else statusText,
                bootloaderStateLabel = bootloaderStateLabel,
                bootloaderSecure = bootloaderSecure,
                developerStatus = developerStatus,
                onMainActionClick = onMainActionClick,
                onAbsoluteLockdownClick = onOrchestratorLockdown,
                modifier = Modifier.padding(innerPadding)
            )

            SentinelTab.Scan -> FeatureActionScreen(
                title = "Active Scan",
                subtitle = "Sealed detection pipeline for spyware, tamper, network, and physical-access signals.",
                rows = listOf(
                    "SpywareDetector" to "Heuristic surveillanceware package, process, permission, and accessibility inspection.",
                    "TamperDetector" to "APK hash, signing certificate, Magisk module hash, and tamper log verification.",
                    "NetworkTapDetector" to "VPN, proxy, DNS, and radio downgrade monitoring.",
                    "PhysicalAccessDetector" to "USB timelines, ADB trust keys, package deltas, and reboot evidence.",
                    "WiFi Security" to "Open network, duplicate SSID, weak signal, and unknown-network checks.",
                    "Last scan" to scanSummary
                ),
                primaryAction = "Run sealed scan",
                onPrimaryAction = onRunSurveillanceScan,
                contentPadding = innerPadding
            )

            SentinelTab.Travel -> PanicProfileBuilderScreen(
                panicProfileManager = managers.panicProfileManager,
                modifier = Modifier.padding(innerPadding)
            )

            SentinelTab.Review -> AuditLogViewerScreen(
                auditLog = managers.legacyAuditLog,
                baselineCustodyManager = managers.baselineCustodyManager,
                modifier = Modifier.padding(innerPadding)
            )

            SentinelTab.Prepare -> HardwareSensorScreen(
                sensorLockManager = managers.sensorLockManager,
                modifier = Modifier.padding(innerPadding)
            )

            SentinelTab.Lock -> FeatureActionScreen(
                title = "Device Owner Lock",
                subtitle = "Device Policy Manager and root-backed lockdown controls.",
                rows = listOf(
                    "LockdownManager.java" to "Legacy compatibility path for screen lock, keyguard policy, USB block, and lockdown prefs.",
                    "SecurityStateCoordinator.java" to "Preserved for legacy state coordination and Java component compatibility.",
                    "RootCommandExecutor.kt" to "Compatibility hook for Java receivers and blocking root command callers.",
                    "Lockdown state" to if (isLocked) "BFU USB defense is armed." else "BFU USB defense is disarmed."
                ),
                primaryAction = "Enforce DPM lock",
                onPrimaryAction = onDeviceOwnerLock,
                contentPadding = innerPadding
            )

            SentinelTab.Rights -> LegalReferenceScreen(
                rightsText = rightsText,
                contentPadding = innerPadding
            )

            SentinelTab.Settings -> ProtectedSettingsHubScreen(
                managers = managers,
                vaultSettingsState = vaultSettingsState,
                onTrustedUpdateCheck = onTrustedUpdateCheck,
                onSafeShutdown = onSafeShutdown,
                onForceBfuWipe = onForceBfuWipe,
                contentPadding = innerPadding
            )
        }
    }
}

@Composable
private fun FeatureActionScreen(
    title: String,
    subtitle: String,
    rows: List<Pair<String, String>>,
    primaryAction: String,
    onPrimaryAction: () -> Unit,
    contentPadding: PaddingValues
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(contentPadding),
        contentPadding = PaddingValues(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item { ScreenHeader(title, subtitle) }
        rows.forEach { (rowTitle, rowBody) ->
            item { SolidFeatureCard(rowTitle, rowBody) }
        }
        item {
            SentinelButton(text = primaryAction, onClick = onPrimaryAction)
        }
    }
}

@Composable
private fun LegalReferenceScreen(
    rightsText: String,
    contentPadding: PaddingValues
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(contentPadding),
        contentPadding = PaddingValues(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item { ScreenHeader("Rights", "Local forensic-defense references and custody scripts.") }
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = SentinelColors.Surface),
                elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
            ) {
                Text(
                    text = rightsText,
                    modifier = Modifier.padding(16.dp),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }
    }
}

@Composable
private fun CoreEngineSettingsScreen(
    vaultSettingsState: VaultSettingsState,
    onTrustedUpdateCheck: () -> Unit,
    onSafeShutdown: () -> Unit,
    onForceBfuWipe: () -> Unit,
    contentPadding: PaddingValues
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(contentPadding),
        contentPadding = PaddingValues(18.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item { ScreenHeader("Core Engine Settings", "Passive receivers, root daemons, trusted update checks, and emergency reboot controls.") }
        item {
            SecurityToggleRow(
                title = "Fortress Mode",
                description = "Applies network persistence, screen-off USB sealing, and shutdown strong-auth policy in hierarchy order.",
                checked = vaultSettingsState.fortressModeEnabled,
                onCheckedChange = vaultSettingsState.onFortressModeChanged
            )
        }
        item {
            RemoteTelemetrySection(vaultSettingsState = vaultSettingsState)
        }
        item {
            SecurityToggleRow(
                title = "SmsCommandReceiver",
                description = "Encrypted SMS command receiver preference gate.",
                checked = vaultSettingsState.smsCommandEnabled,
                onCheckedChange = vaultSettingsState.onSmsCommandChanged
            )
        }
        item {
            SecurityToggleRow(
                title = "VolumeButtonDuressService",
                description = "Foreground volume-button duress detector.",
                checked = vaultSettingsState.volumeDuressEnabled,
                onCheckedChange = vaultSettingsState.onVolumeDuressChanged
            )
        }
        item {
            SecurityToggleRow(
                title = "WatchdogReceiver",
                description = "Dead-man network watchdog alarm receiver.",
                checked = vaultSettingsState.watchdogReceiverEnabled,
                onCheckedChange = vaultSettingsState.onWatchdogReceiverChanged
            )
        }
        item {
            SecurityToggleRow(
                title = "Failed-Password Auto-Wipe",
                description = "Android Device Owner policy wipes after repeated failed lock-screen credentials.",
                checked = vaultSettingsState.failedPasswordWipeEnabled,
                onCheckedChange = vaultSettingsState.onFailedPasswordWipeChanged
            )
        }
        item {
            SecurityToggleRow(
                title = "VFS Forensic Canary",
                description = "Magisk inotifyd canary watcher.",
                checked = vaultSettingsState.vfsCanaryEnabled,
                onCheckedChange = vaultSettingsState.onVfsCanaryChanged
            )
        }
        item {
            SecurityToggleRow(
                title = "Kinetic Snatch Watchdog",
                description = "Acceleration and rotation foreground daemon.",
                checked = vaultSettingsState.kineticWatchdogEnabled,
                onCheckedChange = vaultSettingsState.onKineticWatchdogChanged
            )
        }
        item {
            SecurityToggleRow(
                title = "Baseband Downgrade Monitor",
                description = "Telephony downgrade and ciphering monitor.",
                checked = vaultSettingsState.basebandMonitorEnabled,
                onCheckedChange = vaultSettingsState.onBasebandMonitorChanged
            )
        }
        item {
            SecurityToggleRow(
                title = "Core-Dump Sabotage",
                description = "Root boot hook for memory dump suppression.",
                checked = vaultSettingsState.coreDumpSabotageEnabled,
                onCheckedChange = vaultSettingsState.onCoreDumpSabotageChanged
            )
        }
        item {
            SentinelButton(text = "Check Trusted Update", onClick = onTrustedUpdateCheck)
        }
        item {
            SentinelDestructiveButton(
                text = "SAFE SHUTDOWN",
                confirmationText = "Type SHUTDOWN to power off without triggering the unexpected-shutdown vault seal.",
                requiredPhrase = "SHUTDOWN",
                onClick = onSafeShutdown
            )
        }
        item {
            SentinelDestructiveButton(
                text = "FORCE BFU WIPE",
                confirmationText = "Type WIPE to confirm. All encrypted data will be unrecoverable.",
                requiredPhrase = "WIPE",
                onClick = onForceBfuWipe
            )
        }
    }
}

@Composable
private fun ProtectedSettingsHubScreen(
    managers: SentinelManagers,
    vaultSettingsState: VaultSettingsState,
    onTrustedUpdateCheck: () -> Unit,
    onSafeShutdown: () -> Unit,
    onForceBfuWipe: () -> Unit,
    contentPadding: PaddingValues
) {
    val sections = listOf("Engine", "Duress", "Vault", "Diagnostics")
    var section by remember { mutableStateOf("Engine") }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(contentPadding)
    ) {
        ScrollableTabRow(
            selectedTabIndex = sections.indexOf(section).coerceAtLeast(0),
            containerColor = SentinelColors.Background,
            contentColor = SentinelColors.Primary,
            edgePadding = 18.dp,
            modifier = Modifier.fillMaxWidth()
        ) {
            sections.forEach { label ->
                Tab(
                    selected = section == label,
                    onClick = { section = label },
                    text = { Text(label) },
                    icon = {
                        Icon(
                            imageVector = when (label) {
                                "Engine" -> Icons.Filled.Tune
                                "Duress" -> Icons.Filled.VpnKey
                                "Vault" -> Icons.Filled.Lock
                                else -> Icons.Filled.BugReport
                            },
                            contentDescription = label
                        )
                    },
                    selectedContentColor = SentinelColors.Primary,
                    unselectedContentColor = SentinelColors.OnSurfaceVariant
                )
            }
        }
        when (section) {
            "Duress" -> DuressSetupScreen(
                duressPinManager = managers.duressPinManager,
                decoyUserSeeder = managers.decoyUserSeeder
            )
            "Vault" -> VaultManagerScreen(
                encryptedVault = managers.encryptedVault,
                dataProtectionManager = managers.dataProtectionManager
            )
            "Diagnostics" -> DiagnosticSimulationScreen()
            else -> CoreEngineSettingsScreen(
                vaultSettingsState = vaultSettingsState,
                onTrustedUpdateCheck = onTrustedUpdateCheck,
                onSafeShutdown = onSafeShutdown,
                onForceBfuWipe = onForceBfuWipe,
                contentPadding = PaddingValues(0.dp)
            )
        }
    }
}
