package com.borderprivacy.security

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class VaultSettingsState(
    val fortressModeEnabled: Boolean,
    val vfsCanaryEnabled: Boolean,
    val kineticWatchdogEnabled: Boolean,
    val basebandMonitorEnabled: Boolean,
    val coreDumpSabotageEnabled: Boolean,
    val smsCommandEnabled: Boolean,
    val volumeDuressEnabled: Boolean,
    val watchdogReceiverEnabled: Boolean,
    val failedPasswordWipeEnabled: Boolean,
    val emergencyReportingNumber: String,
    val onFortressModeChanged: (Boolean) -> Unit,
    val onVfsCanaryChanged: (Boolean) -> Unit,
    val onKineticWatchdogChanged: (Boolean) -> Unit,
    val onBasebandMonitorChanged: (Boolean) -> Unit,
    val onCoreDumpSabotageChanged: (Boolean) -> Unit,
    val onSmsCommandChanged: (Boolean) -> Unit,
    val onVolumeDuressChanged: (Boolean) -> Unit,
    val onWatchdogReceiverChanged: (Boolean) -> Unit,
    val onFailedPasswordWipeChanged: (Boolean) -> Unit,
    val onSmsTriggerKeywordChanged: (String) -> Unit,
    val onEmergencyReportingNumberChanged: (String) -> Unit
)

@Composable
fun rememberVaultSettingsState(): VaultSettingsState {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val prefs = remember {
        context.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)
    }
    val smsPrefs = remember {
        context.createDeviceProtectedStorageContext()
            .getSharedPreferences("sentinel_sms_dps", Context.MODE_PRIVATE)
    }
    val fortressMode = rememberBooleanPreference(prefs, HierarchyPolicyManager.PREF_FORTRESS_MODE, false)
    val vfsCanary = rememberBooleanPreference(prefs, PREF_VFS_CANARY, true)
    val kineticWatchdog = rememberBooleanPreference(prefs, PREF_KINETIC_WATCHDOG, true)
    val basebandMonitor = rememberBooleanPreference(prefs, PREF_BASEBAND_MONITOR, true)
    val coreDumpSabotage = rememberBooleanPreference(prefs, PREF_CORE_DUMP_SABOTAGE, true)
    val smsCommand = remember { mutableStateOf(SmsCommandReceiver.isEnabled(context)) }
    val volumeDuress = rememberBooleanPreference(prefs, "volume_duress_enabled", false)
    val watchdogReceiver = rememberBooleanPreference(prefs, PREF_WATCHDOG_RECEIVER, true)
    val failedPasswordWipe = remember { mutableStateOf(WipePolicy(context).getMaxFailures() > 0) }
    var emergencyReportingNumber by remember {
        mutableStateOf(smsPrefs.getString("emergency_reporting_number", "") ?: "")
    }

    return VaultSettingsState(
        fortressModeEnabled = fortressMode.value,
        vfsCanaryEnabled = vfsCanary.value,
        kineticWatchdogEnabled = kineticWatchdog.value,
        basebandMonitorEnabled = basebandMonitor.value,
        coreDumpSabotageEnabled = coreDumpSabotage.value,
        smsCommandEnabled = smsCommand.value,
        volumeDuressEnabled = volumeDuress.value,
        watchdogReceiverEnabled = watchdogReceiver.value,
        failedPasswordWipeEnabled = failedPasswordWipe.value,
        emergencyReportingNumber = emergencyReportingNumber,
        onFortressModeChanged = { enabled ->
            fortressMode.value = enabled
            scope.launch(Dispatchers.IO) {
                runCatching { HierarchyPolicyManager(context).applyFortressMode(enabled) }
                    .onFailure { SentinelFailureReporter.report("Fortress Mode hierarchy failed: ${it.message ?: it.javaClass.simpleName}") }
            }
        },
        onVfsCanaryChanged = { enabled ->
            vfsCanary.value = enabled
            scope.launch(Dispatchers.IO) {
                prefs.edit().putBoolean(PREF_VFS_CANARY, enabled).apply()
                val command = if (enabled) {
                    "rm -f /data/adb/modules/sentinel/vfs_canary_disabled; sh /data/adb/modules/sentinel/vfs_canary_watchdog.sh"
                } else {
                    "mkdir -p /data/adb/modules/sentinel; touch /data/adb/modules/sentinel/vfs_canary_disabled; " +
                        "pid=$(cat /data/adb/modules/sentinel/vfs_canary_watchdog.pid 2>/dev/null); " +
                        "[ -n \"${'$'}pid\" ] && kill \"${'$'}pid\" 2>/dev/null; rm -f /data/adb/modules/sentinel/vfs_canary_watchdog.pid"
                }
                RootCommandExecutor.run(context, "vfs canary ${if (enabled) "enable" else "disable"}", command)
            }
        },
        onKineticWatchdogChanged = { enabled ->
            kineticWatchdog.value = enabled
            prefs.edit().putBoolean(PREF_KINETIC_WATCHDOG, enabled).apply()
            context.setServiceEnabled<KineticWatchdogService>(enabled)
        },
        onBasebandMonitorChanged = { enabled ->
            basebandMonitor.value = enabled
            prefs.edit().putBoolean(PREF_BASEBAND_MONITOR, enabled).apply()
            context.setServiceEnabled<NetworkSecurityMonitorService>(enabled)
        },
        onCoreDumpSabotageChanged = { enabled ->
            coreDumpSabotage.value = enabled
            scope.launch(Dispatchers.IO) {
                prefs.edit().putBoolean(PREF_CORE_DUMP_SABOTAGE, enabled).apply()
                val command = if (enabled) {
                    "rm -f /data/adb/modules/sentinel/core_dump_disabled; sh /data/adb/modules/sentinel/core_dump_suppression.sh"
                } else {
                    "mkdir -p /data/adb/modules/sentinel; touch /data/adb/modules/sentinel/core_dump_disabled"
                }
                RootCommandExecutor.run(context, "core dump sabotage ${if (enabled) "enable" else "disable"}", command)
            }
        },
        onSmsCommandChanged = { enabled ->
            smsCommand.value = enabled
            scope.launch(Dispatchers.IO) {
                if (enabled) {
                    val configured = SmsCommandReceiver.isConfigured(context)
                    if (configured) {
                        context.createDeviceProtectedStorageContext()
                            .getSharedPreferences("sentinel_sms_dps", Context.MODE_PRIVATE)
                            .edit()
                            .putBoolean(SmsCommandReceiver.PREF_SMS_COMMAND_ENABLED, true)
                            .apply()
                        AuditLog(context).append("SMS_COMMAND_ENABLED", "SMS command receiver enabled")
                } else {
                        withContext(Dispatchers.Main) { smsCommand.value = false }
                        SentinelFailureReporter.report("Configure an SMS keyword before enabling the receiver")
                    }
                } else {
                    SmsCommandReceiver.disable(context)
                    AuditLog(context).append("SMS_COMMAND_DISABLED", "SMS command receiver disabled")
                }
            }
        },
        onVolumeDuressChanged = { enabled ->
            volumeDuress.value = enabled
            prefs.edit().putBoolean("volume_duress_enabled", enabled).apply()
            context.setServiceEnabled<VolumeButtonDuressService>(enabled)
        },
        onWatchdogReceiverChanged = { enabled ->
            watchdogReceiver.value = enabled
            prefs.edit().putBoolean(PREF_WATCHDOG_RECEIVER, enabled).apply()
            if (enabled) {
                NetworkWatchdog.startPersistent(context)
            } else {
                NetworkWatchdog.stopPersistent(context)
            }
        },
        onFailedPasswordWipeChanged = { enabled ->
            failedPasswordWipe.value = enabled
            scope.launch(Dispatchers.IO) {
                val policy = WipePolicy(context)
                val ok = if (enabled) policy.setDefault() else policy.disable()
                if (!ok) {
                    withContext(Dispatchers.Main) { failedPasswordWipe.value = !enabled }
                    SentinelFailureReporter.report("Failed-password wipe policy could not be updated")
                } else {
                    AuditLog(context).append(
                        "FAILED_PASSWORD_WIPE_POLICY",
                        if (enabled) "Enabled Android failed-password wipe threshold" else "Disabled Android failed-password wipe threshold"
                    )
                }
            }
        },
        onSmsTriggerKeywordChanged = { keyword ->
            if (keyword.isNotBlank()) {
                runCatching { SmsCommandReceiver.configureKeyword(context, keyword) }
                    .onFailure { SentinelFailureReporter.report("SMS keyword configuration failed: ${it.message ?: it.javaClass.simpleName}") }
            }
        },
        onEmergencyReportingNumberChanged = { number ->
            emergencyReportingNumber = number
            scope.launch(Dispatchers.IO) {
                SmsCommandReceiver.configureReportingNumber(context, number)
            }
        }
    )
}

@Composable
private fun rememberBooleanPreference(
    prefs: android.content.SharedPreferences,
    key: String,
    defaultValue: Boolean
): androidx.compose.runtime.MutableState<Boolean> =
    remember { mutableStateOf(prefs.getBoolean(key, defaultValue)) }

@Composable
fun VaultSettingsScreen(
    vfsCanaryEnabled: Boolean,
    kineticWatchdogEnabled: Boolean,
    basebandMonitorEnabled: Boolean,
    coreDumpSabotageEnabled: Boolean,
    onVfsCanaryChanged: (Boolean) -> Unit,
    onKineticWatchdogChanged: (Boolean) -> Unit,
    onBasebandMonitorChanged: (Boolean) -> Unit,
    onCoreDumpSabotageChanged: (Boolean) -> Unit,
    onForceBfuWipe: () -> Unit,
    modifier: Modifier = Modifier
) {
    Scaffold(
        modifier = modifier.safeDrawingPadding(),
        containerColor = SentinelColors.Background
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = innerPadding
        ) {
            item {
                SecurityToggleRow(
                    title = "VFS Forensic Canary",
                    description = "Tripwire file watcher for unauthorized BFU access attempts.",
                    checked = vfsCanaryEnabled,
                    onCheckedChange = onVfsCanaryChanged
                )
            }
            item {
                SecurityToggleRow(
                    title = "Kinetic Snatch Watchdog",
                    description = "Monitors acceleration and rotational shock signatures.",
                    checked = kineticWatchdogEnabled,
                    onCheckedChange = onKineticWatchdogChanged
                )
            }
            item {
                SecurityToggleRow(
                    title = "Baseband Downgrade Monitor",
                    description = "Detects suspicious cellular downgrade and ciphering changes.",
                    checked = basebandMonitorEnabled,
                    onCheckedChange = onBasebandMonitorChanged
                )
            }
            item {
                SecurityToggleRow(
                    title = "Core-Dump Sabotage",
                    description = "Keeps memory dump suppression and volatile residue clearance active.",
                    checked = coreDumpSabotageEnabled,
                    onCheckedChange = onCoreDumpSabotageChanged
                )
            }
            item {
                Button(
                    onClick = onForceBfuWipe,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 24.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError
                    )
                ) {
                    Text("FORCE BFU WIPE", fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@Composable
fun SecurityToggleRow(
    title: String,
    description: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
internal fun RemoteTelemetrySection(
    vaultSettingsState: VaultSettingsState,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val appContext = context.applicationContext
    val scope = rememberCoroutineScope()
    var triggerKeyword by remember { mutableStateOf("") }
    var smsStatus by remember { mutableStateOf("Checking") }
    var saving by remember { mutableStateOf(false) }
    val phonePattern = remember { Regex("^\\+?[0-9\\s\\-()]{7,20}$") }
    val number = vaultSettingsState.emergencyReportingNumber
    val numberValid = number.isBlank() || phonePattern.matches(number)
    val hasSmsPermissions =
        appContext.checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED &&
            appContext.checkSelfPermission(Manifest.permission.SEND_SMS) == PackageManager.PERMISSION_GRANTED

    fun reloadSmsStatus() {
        scope.launch {
            smsStatus = withContext(Dispatchers.IO) {
                val configured = SmsCommandReceiver.isConfigured(appContext)
                val enabled = SmsCommandReceiver.isEnabled(appContext)
                when {
                    configured && enabled -> "configured"
                    configured -> "Keyword configured - receiver ready"
                    else -> "not set"
                }
            }
        }
    }

    LaunchedEffect(Unit) { reloadSmsStatus() }

    SentinelCard(
        title = "Remote Telemetry (SMS)",
        body = "Encrypted SMS command receiver and emergency reply routing.",
        severity = if (smsStatus.contains("configured", ignoreCase = true)) {
            SentinelSeverity.SUCCESS
        } else {
            SentinelSeverity.WARNING
        },
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("SMS Command Receiver", color = SentinelColors.OnSurface)
            SentinelStatusPill(text = smsStatus)
        }
        if (!hasSmsPermissions) {
            SentinelCard(
                title = "SMS permissions not granted",
                body = "The receiver will not function until SMS permissions are enabled.",
                severity = SentinelSeverity.WARNING
            ) {
                SentinelButton(
                    text = "Open App Permissions",
                    onClick = {
                        context.startActivity(
                            Intent(
                                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.fromParts("package", appContext.packageName, null)
                            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        )
                    }
                )
            }
        }
        SentinelTextField(
            value = triggerKeyword,
            onValueChange = { triggerKeyword = it.take(96) },
            label = "New SMS trigger keyword",
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            helperText = "Written once - cannot be read back.",
            trailingStatus = if (smsStatus.contains("configured", ignoreCase = true)) "set" else null
        )
        SentinelTextField(
            value = number,
            onValueChange = vaultSettingsState.onEmergencyReportingNumberChanged,
            label = "Emergency reply-to number",
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
            isError = !numberValid,
            helperText = if (numberValid) null else "Enter a valid phone number"
        )
        SentinelButton(
            text = "Save SMS trigger keyword",
            onClick = {
                val keyword = triggerKeyword
                saving = true
                scope.launch {
                    withContext(Dispatchers.IO) {
                        vaultSettingsState.onSmsTriggerKeywordChanged(keyword)
                    }
                    triggerKeyword = ""
                    saving = false
                    reloadSmsStatus()
                    SentinelFailureReporter.report("SMS keyword saved. Enable the receiver in Engine settings.")
                }
            },
            enabled = triggerKeyword.isNotBlank() && numberValid && hasSmsPermissions,
            loading = saving
        )
        Text(
            text = "The receiver requires BROADCAST_SMS - only the system telephony stack can trigger it.",
            style = MaterialTheme.typography.bodySmall,
            color = SentinelColors.OnSurfaceVariant
        )
    }
}

private inline fun <reified T> Context.setServiceEnabled(enabled: Boolean) {
    val intent = Intent(this, T::class.java)
    if (enabled) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    } else {
        stopService(intent)
    }
}

private const val PREF_VFS_CANARY = "vfs_forensic_canary_enabled"
private const val PREF_KINETIC_WATCHDOG = "kinetic_snatch_watchdog_enabled"
private const val PREF_BASEBAND_MONITOR = "baseband_downgrade_monitor_enabled"
private const val PREF_CORE_DUMP_SABOTAGE = "core_dump_sabotage_enabled"
private const val PREF_WATCHDOG_RECEIVER = "watchdog_receiver_enabled"
