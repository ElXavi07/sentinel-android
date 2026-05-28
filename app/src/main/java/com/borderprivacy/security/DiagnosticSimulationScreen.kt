package com.borderprivacy.security

import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun DiagnosticSimulationScreen(
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var dryRun by remember { mutableStateOf(RootCommandExecutor.isDryRunActive) }
    var smsPayload by remember { mutableStateOf("sentinel-test") }
    var status by remember { mutableStateOf("Diagnostics armed in dry-run mode") }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item { ScreenHeader("Diagnostics", "Mock receiver triggers with kernel and DPM deployment bypassed.") }
        item {
            SentinelCard(
                title = "Diagnostics - Developer Mode",
                body = "Mock triggers run through the same receiver paths and report audit results.",
                severity = SentinelSeverity.WARNING
            )
        }
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Dry-run root gate", fontWeight = FontWeight.SemiBold)
                Switch(
                    checked = dryRun,
                    onCheckedChange = {
                        dryRun = it
                        RootCommandExecutor.isDryRunActive = it
                        status = if (it) "Dry-run active: root payloads log only" else "Dry-run disabled"
                    }
                )
            }
        }
        item {
            SentinelCard(
                title = "Simulation state",
                body = status,
                severity = if (dryRun) SentinelSeverity.SUCCESS else SentinelSeverity.ERROR
            )
        }
        if (!dryRun) {
            item {
                SentinelCard(
                    title = "Dry-run is OFF",
                    body = "Mock triggers may execute real root commands on this device.",
                    severity = SentinelSeverity.ERROR
                )
            }
        }
        item {
            SentinelTextField(
                value = smsPayload,
                onValueChange = { smsPayload = it.take(128) },
                label = "Mock SMS payload",
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password)
            )
        }
        item {
            SentinelButton(
                text = "Mock Trigger: Simulate SMS Duress",
                onClick = {
                    val wasAlreadyDryRun = RootCommandExecutor.isDryRunActive
                    if (!wasAlreadyDryRun) {
                        RootCommandExecutor.isDryRunActive = true
                        dryRun = true
                    }
                    val intent = Intent(context, SmsCommandReceiver::class.java)
                        .setAction(SmsCommandReceiver.ACTION_MOCK_SMS_DURESS)
                        .putExtra(SmsCommandReceiver.EXTRA_MOCK_PAYLOAD, smsPayload)
                    context.sendBroadcast(intent)
                    status = "Mock SMS duress broadcast sent${if (!wasAlreadyDryRun) " (dry-run enabled automatically)" else ""}"
                    scope.launch {
                        delay(500)
                        val result = withContext(Dispatchers.IO) {
                            val latest = AuditLog(context).readLatest(5)
                            (0 until latest.length())
                                .mapNotNull { latest.optJSONObject(it) }
                                .lastOrNull { it.optString("type") == "diagnostic_sms_duress" }
                                ?.optString("detail", "")
                        }
                        status = when {
                            result == null -> "SMS receiver not configured"
                            result.contains("configured=false") -> "SMS receiver not configured"
                            result.contains("match=true") -> "Keyword matched - SMS command would trigger"
                            else -> "Keyword did not match - check keyword configuration"
                        }
                    }
                }
            )
        }
        item {
            SentinelButton(
                text = "Mock Trigger: Simulate Volume Cadence",
                onClick = {
                    val wasAlreadyDryRun = RootCommandExecutor.isDryRunActive
                    if (!wasAlreadyDryRun) {
                        RootCommandExecutor.isDryRunActive = true
                        dryRun = true
                    }
                    val intent = Intent(context, VolumeButtonDuressService::class.java)
                        .setAction(VolumeButtonDuressService.ACTION_MOCK_VOLUME_CADENCE)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        context.startForegroundService(intent)
                    } else {
                        context.startService(intent)
                    }
                    status = "Mock volume cadence injected${if (!wasAlreadyDryRun) " (dry-run enabled automatically)" else ""}"
                }
            )
        }
        item {
            SentinelButton(
                text = "Mock Trigger: Simulate Kinetic Snatch",
                onClick = {
                    val wasAlreadyDryRun = RootCommandExecutor.isDryRunActive
                    if (!wasAlreadyDryRun) {
                        RootCommandExecutor.isDryRunActive = true
                        dryRun = true
                    }
                    val intent = Intent(context, KineticWatchdogService::class.java)
                        .setAction(KineticWatchdogService.ACTION_MOCK_KINETIC_SNATCH)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        context.startForegroundService(intent)
                    } else {
                        context.startService(intent)
                    }
                    status = "Mock high-G kinetic snatch injected${if (!wasAlreadyDryRun) " (dry-run enabled automatically)" else ""}"
                }
            )
        }
    }
}
