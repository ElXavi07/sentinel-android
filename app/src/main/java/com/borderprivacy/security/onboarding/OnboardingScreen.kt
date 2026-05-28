package com.borderprivacy.security.onboarding

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OnboardingScreen(
    modifier: Modifier = Modifier,
    manager: OnboardingManager = rememberOnboardingManager(),
    onEnrollmentComplete: () -> Unit = {}
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val state by manager.state.collectAsState()
    var batteryExempt by remember { mutableStateOf(isIgnoringBatteryOptimizations(context)) }
    val batteryLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) {
        batteryExempt = isIgnoringBatteryOptimizations(context)
        manager.markAwaitingBatteryOptimization()
    }

    LaunchedEffect(Unit) {
        manager.checkAccountPreflight()
        batteryExempt = isIgnoringBatteryOptimizations(context)
    }

    LaunchedEffect(state) {
        if (state is OnboardingState.Success) onEnrollmentComplete()
    }

    Scaffold(
        modifier = modifier,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "Device Owner Setup",
                        fontWeight = FontWeight.SemiBold
                    )
                }
            )
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            item {
                Text(
                    text = "Complete the required pre-flight checks before Sentinel Privacy can enroll as Device Owner.",
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            item {
                AccountPreflightSection(
                    state = state,
                    onRefresh = {
                        scope.launch {
                            manager.checkAccountPreflight()
                            batteryExempt = isIgnoringBatteryOptimizations(context)
                        }
                    },
                    onOpenAccountSettings = {
                        openAccountSettings(context)
                    }
                )
            }

            item {
                BatteryOptimizationSection(
                    batteryExempt = batteryExempt,
                    onRequestExemption = {
                        batteryLauncher.launch(manager.batteryWhitelistIntent())
                    },
                    onRefresh = {
                        batteryExempt = isIgnoringBatteryOptimizations(context)
                        manager.markAwaitingBatteryOptimization()
                    }
                )
            }

            item {
                EnrollmentExecutionSection(
                    state = state,
                    canExecute = state is OnboardingState.AwaitingBatteryOptimization && batteryExempt,
                    onExecute = {
                        scope.launch {
                            manager.enrollDeviceOwner()
                            batteryExempt = isIgnoringBatteryOptimizations(context)
                        }
                    }
                )
            }
        }
    }
}

@Composable
private fun AccountPreflightSection(
    state: OnboardingState,
    onRefresh: () -> Unit,
    onOpenAccountSettings: () -> Unit
) {
    val accounts = (state as? OnboardingState.AccountsExist)?.accountNames.orEmpty()
    StatusCard(
        title = "Account pre-flight",
        status = when {
            state is OnboardingState.CheckingAccounts -> "Checking account inventory"
            accounts.isNotEmpty() -> "Blocked by existing accounts"
            else -> "No account conflict detected"
        },
        critical = accounts.isNotEmpty()
    ) {
        if (accounts.isNotEmpty()) {
            Text(
                text = "Device Owner enrollment cannot proceed while accounts are present. Temporarily remove these accounts in device settings, then return to this screen and run the pre-flight check again.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onErrorContainer
            )
            Spacer(Modifier.height(12.dp))
            accounts.forEachIndexed { index, account ->
                Text(
                    text = account,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
                if (index != accounts.lastIndex) {
                    HorizontalDivider(
                        modifier = Modifier.padding(vertical = 8.dp),
                        color = MaterialTheme.colorScheme.error.copy(alpha = 0.25f)
                    )
                }
            }
            Spacer(Modifier.height(16.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton(onClick = onOpenAccountSettings) {
                    Text("Open account settings")
                }
                Button(onClick = onRefresh) {
                    Text("Recheck accounts")
                }
            }
        } else {
            Text(
                text = "The account inventory check must pass before battery optimization and Device Owner enrollment.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(12.dp))
            OutlinedButton(
                onClick = onRefresh,
                enabled = state !is OnboardingState.CheckingAccounts
            ) {
                Text("Run account pre-flight")
            }
        }
    }
}

@Composable
private fun BatteryOptimizationSection(
    batteryExempt: Boolean,
    onRequestExemption: () -> Unit,
    onRefresh: () -> Unit
) {
    StatusCard(
        title = "Battery optimization",
        status = if (batteryExempt) "Exemption granted" else "Exemption required",
        critical = !batteryExempt
    ) {
        Text(
            text = if (batteryExempt) {
                "The application is allowed to operate without battery optimization deferral."
            } else {
                "Grant the battery optimization exemption so watchdog and enforcement work is not deferred by the operating system."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = if (batteryExempt) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onErrorContainer
        )
        Spacer(Modifier.height(16.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(onClick = onRequestExemption) {
                Text("Request exemption")
            }
            OutlinedButton(onClick = onRefresh) {
                Text("Refresh status")
            }
        }
    }
}

@Composable
private fun EnrollmentExecutionSection(
    state: OnboardingState,
    canExecute: Boolean,
    onExecute: () -> Unit
) {
    StatusCard(
        title = "Device Owner enrollment",
        status = enrollmentStatus(state),
        critical = state is OnboardingState.Failure
    ) {
        when (state) {
            OnboardingState.Executing -> ProgressRow("Executing Device Policy Manager enrollment command")
            OnboardingState.Success -> OutcomeText("Device Owner enrollment completed successfully.", success = true)
            is OnboardingState.Failure -> FailureMessage(state.result)
            else -> {
                Text(
                    text = "Run enrollment after the account pre-flight is clear and the battery optimization exemption is granted.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = onExecute,
                    enabled = canExecute,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Execute Device Owner enrollment")
                }
            }
        }
    }
}

@Composable
private fun FailureMessage(result: OnboardingResult) {
    val message = when (result) {
        OnboardingResult.RootDenied ->
            "Root authorization was denied. Confirm KernelSU or APatch grants root access to Sentinel Privacy, then retry enrollment."
        is OnboardingResult.DpmFailure ->
            "Device Policy Manager enrollment failed: ${result.reason}"
        is OnboardingResult.AccountsExist ->
            "Enrollment is blocked by existing accounts. Remove the listed accounts and run the account pre-flight again."
        OnboardingResult.Success ->
            "Device Owner enrollment completed successfully."
    }
    OutcomeText(message, success = result is OnboardingResult.Success)
}

@Composable
private fun StatusCard(
    title: String,
    status: String,
    critical: Boolean,
    content: ColumnScopeContent
) {
    val colors = if (critical) {
        CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
    } else {
        CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = colors,
        shape = MaterialTheme.shapes.medium
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = if (critical) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = status,
                style = MaterialTheme.typography.labelLarge,
                color = if (critical) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.primary
            )
            Spacer(Modifier.height(8.dp))
            content()
        }
    }
}

@Composable
private fun ProgressRow(text: String) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        CircularProgressIndicator()
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium
        )
    }
}

@Composable
private fun OutcomeText(
    text: String,
    success: Boolean
) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodyMedium,
        color = if (success) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onErrorContainer
    )
}

private fun enrollmentStatus(state: OnboardingState): String =
    when (state) {
        OnboardingState.Executing -> "Executing"
        OnboardingState.Success -> "Enrollment complete"
        is OnboardingState.Failure -> when (state.result) {
            OnboardingResult.RootDenied -> "Root authorization denied"
            is OnboardingResult.DpmFailure -> "DPM command failed"
            is OnboardingResult.AccountsExist -> "Account conflict detected"
            OnboardingResult.Success -> "Enrollment complete"
        }
        else -> "Ready after prerequisites"
    }

@Composable
private fun rememberOnboardingManager(): OnboardingManager {
    val context = LocalContext.current.applicationContext
    return remember(context) {
        OnboardingManager(
            context = context,
            auditLog = AuditLog.getInstance(context)
        )
    }
}

private fun isIgnoringBatteryOptimizations(context: Context): Boolean {
    val powerManager = context.getSystemService(Context.POWER_SERVICE) as PowerManager
    return powerManager.isIgnoringBatteryOptimizations(context.packageName)
}

private fun openAccountSettings(context: Context) {
    val appContext = context.applicationContext
    val targeted = Intent(Settings.ACTION_SYNC_SETTINGS).withLaunchFlags()
    val fallback = Intent(Settings.ACTION_SETTINGS).withLaunchFlags()

    try {
        if (targeted.resolveActivity(context.packageManager) == null) {
            logSettingsFallback(appContext)
            startSettingsIntent(appContext, fallback)
            return
        }
        startSettingsIntent(context, targeted)
    } catch (_: ActivityNotFoundException) {
        logSettingsFallback(appContext)
        startSettingsIntent(appContext, fallback)
    } catch (_: Exception) {
        logSettingsFallback(appContext)
        startSettingsIntent(appContext, fallback)
    }
}

private fun startSettingsIntent(context: Context, intent: Intent) {
    try {
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        logSettingsLaunchFailure(context.applicationContext)
    } catch (_: Exception) {
        logSettingsLaunchFailure(context.applicationContext)
    }
}

private fun Intent.withLaunchFlags(): Intent =
    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

private fun logSettingsFallback(context: Context) {
    CoroutineScope(Dispatchers.IO).launch {
        AuditLog.getInstance(context.applicationContext).write(
            AuditEvent.warning(
                OnboardingManager.FEATURE,
                "Targeted Settings Intent Failed. Falling back to generic Settings UI"
            )
        )
    }
}

private fun logSettingsLaunchFailure(context: Context) {
    CoroutineScope(Dispatchers.IO).launch {
        AuditLog.getInstance(context.applicationContext).write(
            AuditEvent.lockdownFailed(
                OnboardingManager.FEATURE,
                "Generic Settings Intent Failed. Manual settings navigation required"
            )
        )
    }
}

private typealias ColumnScopeContent = @Composable ColumnScope.() -> Unit
