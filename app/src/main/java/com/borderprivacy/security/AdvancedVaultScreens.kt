package com.borderprivacy.security

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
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
import org.json.JSONObject
import java.io.File

@Composable
internal fun DuressSetupScreen(
    duressPinManager: DuressPinManager,
    decoyUserSeeder: DecoyUserSeeder,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current.applicationContext
    val prefs = remember { context.getSharedPreferences("sentinel_decoy_seed", Context.MODE_PRIVATE) }
    val scope = rememberCoroutineScope()
    var pin by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    var status by remember { mutableStateOf(if (duressPinManager.isConfigured()) "Duress credential configured" else "No duress credential registered") }
    var dummySms by remember { mutableStateOf(prefs.getBoolean("dummy_sms", true)) }
    var fakeContacts by remember { mutableStateOf(prefs.getBoolean("fake_contacts", true)) }
    var browserHistory by remember { mutableStateOf(prefs.getBoolean("browser_history", true)) }
    var loading by remember { mutableStateOf(false) }
    var isConfigured by remember { mutableStateOf(duressPinManager.isConfigured()) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item { ScreenHeader("Duress Setup", "Register the secondary PBKDF2 credential and stage decoy profile material.") }
        item {
            SentinelCard(
                title = "Credential state",
                body = status,
                severity = if (isConfigured) SentinelSeverity.SUCCESS else SentinelSeverity.WARNING,
                icon = if (isConfigured) Icons.Filled.VerifiedUser else Icons.Filled.Lock
            )
        }
        item {
            SentinelTextField(
                value = pin,
                onValueChange = { pin = it.filter(Char::isDigit).take(12) },
                label = "Duress PIN",
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
            )
        }
        item {
            val confirms = confirmation == pin && pin.isNotEmpty()
            val differs = confirmation.isNotEmpty() && pin.isNotEmpty() && confirmation != pin
            SentinelTextField(
                value = confirmation,
                onValueChange = { confirmation = it.filter(Char::isDigit).take(12) },
                label = "Confirm PIN",
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                isError = differs,
                trailingStatus = when {
                    confirms -> "saved"
                    differs -> "error"
                    else -> null
                }
            )
        }
        item {
            SentinelCard(
                title = "Decoy profile content",
                body = "These items are added to the decoy user profile so it appears lived-in."
            ) {
                DecoySeederCheckbox("Generate dummy SMS", dummySms) { dummySms = it; prefs.edit().putBoolean("dummy_sms", it).apply() }
                DecoySeederCheckbox("Populate fake contacts", fakeContacts) { fakeContacts = it; prefs.edit().putBoolean("fake_contacts", it).apply() }
                DecoySeederCheckbox("Generate browser history", browserHistory) { browserHistory = it; prefs.edit().putBoolean("browser_history", it).apply() }
            }
        }
        item {
            SentinelButton(
                text = "Register duress credential",
                onClick = {
                    scope.launch {
                        loading = true
                        val pinChars = pin.toCharArray()
                        status = when {
                            pinChars.size < 4 -> "PIN must be at least 4 digits"
                            pin != confirmation -> "PIN confirmation does not match"
                            else -> withContext(Dispatchers.IO) {
                                runCatching {
                                    duressPinManager.configure(pinChars)
                                    val userId = duressPinManager.ensureDecoyUserExists()
                                    if (userId > 0) {
                                        decoyUserSeeder.seed(userId, dummySms, fakeContacts, browserHistory)
                                        "Duress credential registered - decoy user $userId ready"
                                    } else {
                                        "Duress credential registered - decoy user creation deferred (no root?)"
                                    }
                                }.getOrElse { "Registration failed: ${it.message ?: it.javaClass.simpleName}" }
                            }
                        }
                        isConfigured = duressPinManager.isConfigured()
                        pin = ""
                        confirmation = ""
                        loading = false
                    }
                },
                loading = loading
            )
        }
        if (isConfigured) {
            item {
                SentinelDestructiveButton(
                    text = "Remove duress credential",
                    confirmationText = "This removes the duress PIN. The decoy user profile is not deleted.",
                    onClick = {
                        scope.launch(Dispatchers.IO) {
                            duressPinManager.clear()
                            withContext(Dispatchers.Main) {
                                isConfigured = false
                                status = "Duress credential removed"
                            }
                        }
                    }
                )
            }
        }
        item {
            SentinelButton(
                text = "Test duress path (dry-run)",
                onClick = {
                    scope.launch(Dispatchers.IO) {
                        val prior = RootCommandExecutor.isDryRunActive
                        RootCommandExecutor.isDryRunActive = true
                        runCatching { duressPinManager.executeDuressResponse(context) }
                            .onSuccess { SentinelFailureReporter.report("Duress dry-run path invoked") }
                            .onFailure { SentinelFailureReporter.report("Duress dry-run failed: ${it.message ?: it.javaClass.simpleName}") }
                        RootCommandExecutor.isDryRunActive = prior
                    }
                }
            )
        }
    }
    LoadingOverlay(visible = loading)
}

@Composable
internal fun PanicProfileBuilderScreen(
    panicProfileManager: PanicProfileManager,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current.applicationContext
    val prefs = remember { context.getSharedPreferences("sentinel_panic_profile_builder", Context.MODE_PRIVATE) }
    val scope = rememberCoroutineScope()
    val profiles = listOf("Travel", "Border", "Lost", "Compromise")
    val actions = listOf(
        "dpm_camera" to "Enforce DPM Camera Lock",
        "udc" to "Sever UDC Binding",
        "suspend_apps" to "Suspend Targeted Apps",
        "sysrq" to "Force SysRq Kernel Panic"
    )
    var selectedProfile by remember { mutableStateOf(prefs.getString("selected_profile", "Travel") ?: "Travel") }
    var status by remember { mutableStateOf("Profile bindings ready") }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item { ScreenHeader("Panic Profiles", "Bind high-risk actions to named response profiles.") }
        item {
            SentinelCard("Response profile", "$selectedProfile profile action matrix") {
                profiles.forEach { profile ->
                    ProfileSelectRow(profile, selectedProfile == profile) {
                        selectedProfile = profile
                        prefs.edit().putString("selected_profile", profile).apply()
                    }
                }
            }
        }
        actions.forEach { (key, label) ->
            item {
                val prefKey = "${selectedProfile.lowercase()}_$key"
                var checked by remember(selectedProfile, key) { mutableStateOf(prefs.getBoolean(prefKey, false)) }
                SentinelCard(title = label, body = "Included in $selectedProfile response profile") {
                    ToggleLine("Enabled", checked) {
                        checked = it
                        prefs.edit().putBoolean(prefKey, it).apply()
                    }
                }
            }
        }
        item {
            SentinelButton(
                text = "Apply selected profile",
                onClick = {
                    scope.launch {
                        status = "Applying ${selectedProfile.lowercase()} profile"
                        val result = withContext(Dispatchers.IO) {
                            runCatching { panicProfileManager.applyPanicProfileAsync(selectedProfile.lowercase()).length() }
                                .fold(onSuccess = { "$it actions executed" }, onFailure = { "Failed: ${it.message ?: it.javaClass.simpleName}" })
                        }
                        status = result
                    }
                }
            )
        }
        item {
            SentinelCard(
                title = "Execution state",
                body = status,
                severity = if (status.contains("Failed", ignoreCase = true)) SentinelSeverity.ERROR else SentinelSeverity.SUCCESS
            )
        }
    }
}

@Composable
internal fun AuditLogViewerScreen(
    auditLog: AuditLog,
    baselineCustodyManager: BaselineCustodyManager,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val events = remember { mutableStateListOf<JSONObject>() }
    var status by remember { mutableStateOf("Loaded forensic log tail") }

    fun refresh() {
        events.clear()
        val latest = auditLog.readLatest(120)
        for (i in 0 until latest.length()) {
            latest.optJSONObject(i)?.let(events::add)
        }
    }

    LaunchedEffect(Unit) { refresh() }

    androidx.compose.material3.Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = SentinelColors.Background,
        floatingActionButton = {
            ExtendedFloatingActionButton(
                onClick = {
                    scope.launch {
                        status = withContext(Dispatchers.IO) {
                            runCatching {
                                val report = baselineCustodyManager.exportCustodyReportAsync(null)
                                val out = File(context.getExternalFilesDir(null), "custody-report-${System.currentTimeMillis()}.json")
                                out.writeText(report.toString(2))
                                "Exported ${out.absolutePath}"
                            }.getOrElse { "Export failed: ${it.message ?: it.javaClass.simpleName}" }
                        }
                    }
                },
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 3.dp)
            ) {
                Text("Export Signed Custody Report")
            }
        }
    ) { inner ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(inner),
            contentPadding = PaddingValues(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item { ScreenHeader("Audit Log", "Structured JSONL forensic event stream.") }
            item { SolidFeatureCard("Export state", status) }
            items(events) { event -> AuditEventRow(event) }
        }
    }
}

@Composable
internal fun VaultManagerScreen(
    encryptedVault: EncryptedVault,
    dataProtectionManager: DataProtectionManager,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val assets = remember { mutableStateListOf<String>() }
    var note by remember { mutableStateOf("") }
    var status by remember { mutableStateOf("Class A protected viewport") }

    fun refresh() {
        assets.clear()
        runCatching {
            val files = encryptedVault.listFiles()
            for (i in 0 until files.length()) {
                val item = files.optJSONObject(i)
                assets.add(item?.optString("name", "Encrypted asset") ?: "Encrypted asset")
            }
            val noteDir = File(context.filesDir, "vault_notes")
            noteDir.listFiles()?.sortedByDescending { it.lastModified() }?.forEach { assets.add(it.nameWithoutExtension) }
        }.onFailure {
            status = if (encryptedVault.isLocked()) "Vault locked: unlock device credential first" else "Vault index unavailable"
        }
    }

    LaunchedEffect(Unit) { refresh() }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item { ScreenHeader("Vault Manager", "Class A encrypted notes and assets.") }
        item {
            SentinelCard(
                title = if (encryptedVault.isLocked()) "Vault Locked" else "Vault state",
                body = if (encryptedVault.isLocked()) "Authenticate to unlock. This vault uses Class A keys." else status,
                severity = if (encryptedVault.isLocked()) SentinelSeverity.WARNING else SentinelSeverity.SUCCESS,
                icon = Icons.Filled.Lock
            )
        }
        if (assets.isEmpty()) {
            item {
                SentinelCard(
                    title = "No assets stored yet",
                    body = "Encrypted notes and files will appear here after saving.",
                    severity = SentinelSeverity.NORMAL
                )
            }
        } else {
            items(assets) { asset -> SentinelCard(asset, "AES-256-GCM - Class A", icon = Icons.Filled.Lock) }
        }
        item {
            SentinelTextField(
                value = note,
                onValueChange = { note = it.take(4000) },
                label = "Secure note",
                minLines = 4,
                singleLine = false,
                helperText = "${note.length}/4000"
            )
        }
        item {
            SentinelButton(
                text = "Encrypt and save note",
                onClick = {
                    scope.launch {
                        status = withContext(Dispatchers.IO) {
                            runCatching {
                                val dir = File(context.filesDir, "vault_notes").also { it.mkdirs() }
                                val encrypted = dataProtectionManager.encryptWithClassA(note.toByteArray(Charsets.UTF_8))
                                File(dir, "secure-note-${System.currentTimeMillis()}.json").writeBytes(encrypted)
                                "Secure note encrypted"
                            }.getOrElse { "Encryption failed: ${it.message ?: it.javaClass.simpleName}" }
                        }
                        note = ""
                        refresh()
                    }
                },
                enabled = note.isNotBlank()
            )
        }
    }
}

@Composable
internal fun HardwareSensorScreen(
    sensorLockManager: SensorLockManager,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    var micLocked by remember { mutableStateOf(false) }
    var cameraLocked by remember { mutableStateOf(false) }
    var motionLocked by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("Sensor state pending") }

    LaunchedEffect(Unit) {
        val state = withContext(Dispatchers.IO) { sensorLockManager.state() }
        micLocked = state.optBoolean("microphoneLocked", false)
        cameraLocked = state.optBoolean("cameraLocked", false)
        motionLocked = state.optBoolean("motionLocked", false)
        status = "Granular sensor controls ready"
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item { ScreenHeader("Hardware Sensors", "Selective degradation for camera, microphone, and motion surfaces.") }
        item {
            SentinelCard(
                title = "Sensor Policy Controls",
                body = status,
                severity = SentinelSeverity.WARNING
            )
        }
        item {
            SensorPolicyToggle("UserManager.DISALLOW_MICROPHONE", "Microphone appops, DPM restriction, and sensor privacy controls.", micLocked) { enabled ->
                micLocked = enabled
                scope.launch {
                    status = withContext(Dispatchers.IO) {
                        runCatching {
                            if (enabled) sensorLockManager.lockMicrophoneAsync() else sensorLockManager.unlockMicrophoneAsync()
                            "Microphone policy updated"
                        }.getOrElse { "Microphone update failed: ${it.message ?: it.javaClass.simpleName}" }
                    }
                }
            }
        }
        item {
            SentinelCard(
                title = "DPM restrictions apply immediately",
                body = "Some camera and microphone features system-wide will be blocked.",
                severity = SentinelSeverity.WARNING
            )
        }
        item {
            SensorPolicyToggle("UserManager.DISALLOW_CAMERA", "DPM camera disable, user restriction, and appops controls.", cameraLocked) { enabled ->
                cameraLocked = enabled
                scope.launch {
                    status = withContext(Dispatchers.IO) {
                        runCatching {
                            if (enabled) sensorLockManager.lockCameraAsync() else sensorLockManager.unlockCameraAsync()
                            "Camera policy updated"
                        }.getOrElse { "Camera update failed: ${it.message ?: it.javaClass.simpleName}" }
                    }
                }
            }
        }
        item {
            SensorPolicyToggle("Motion Sensors", "Root/sysfs, global sensor flags, BODY_SENSORS, and ACTIVITY_RECOGNITION controls.", motionLocked) { enabled ->
                motionLocked = enabled
                scope.launch {
                    status = withContext(Dispatchers.IO) {
                        runCatching {
                            if (enabled) sensorLockManager.lockMotionSensorsAsync() else sensorLockManager.unlockMotionSensorsAsync()
                            "Motion policy updated"
                        }.getOrElse { "Motion update failed: ${it.message ?: it.javaClass.simpleName}" }
                    }
                }
            }
        }
    }
}

@Composable
private fun DecoySeederCheckbox(title: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Checkbox(checked = checked, onCheckedChange = onCheckedChange)
        Text(title, modifier = Modifier.padding(start = 8.dp), color = MaterialTheme.colorScheme.onSurface)
    }
}

@Composable
private fun ProfileSelectRow(title: String, selected: Boolean, onSelected: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RadioButton(selected = selected, onClick = onSelected)
        Text(title, modifier = Modifier.padding(start = 8.dp), fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal)
    }
}

@Composable
private fun ToggleLine(title: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(title, modifier = Modifier.weight(1f), color = MaterialTheme.colorScheme.onSurface)
        Checkbox(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun SensorPolicyToggle(
    title: String,
    description: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, fontWeight = FontWeight.SemiBold)
            Text(description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun AuditEventRow(event: JSONObject) {
    val type = event.optString("type", "event")
    val failure = type.contains("FAIL", ignoreCase = true) ||
        type.contains("ERROR", ignoreCase = true) ||
        event.optString("detail").contains("failed", ignoreCase = true)
    val intent = type.contains("INTENT", ignoreCase = true) ||
        type.contains("START", ignoreCase = true) ||
        type.contains("REQUEST", ignoreCase = true)
    val color = when {
        failure -> MaterialTheme.colorScheme.error
        intent -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    SolidFeatureCard(
        title = "${event.optString("timeUtc", "time unavailable")}  $type",
        body = event.optString("detail", event.toString()),
        bodyColor = color
    )
}
