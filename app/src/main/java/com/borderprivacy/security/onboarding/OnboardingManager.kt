package com.borderprivacy.security.onboarding

import android.accounts.AccountManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import com.borderprivacy.security.RootCommandExecutor
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

sealed class OnboardingState {
    data object Idle : OnboardingState()
    data object CheckingAccounts : OnboardingState()
    data class AccountsExist(val accountNames: List<String>) : OnboardingState()
    data object AwaitingBatteryOptimization : OnboardingState()
    data object Executing : OnboardingState()
    data object Success : OnboardingState()
    data class Failure(val result: OnboardingResult) : OnboardingState()
}

sealed class OnboardingResult {
    data object Success : OnboardingResult()
    data object RootDenied : OnboardingResult()
    data class AccountsExist(val accountNames: List<String>) : OnboardingResult()
    data class DpmFailure(val reason: String) : OnboardingResult()
}

class OnboardingManager(
    context: Context,
    private val auditLog: AuditLog,
    private val accountProvider: AccountProvider = AndroidAccountProvider(context),
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext
    private val mutableState = MutableStateFlow<OnboardingState>(OnboardingState.Idle)
    val state: StateFlow<OnboardingState> = mutableState.asStateFlow()

    suspend fun checkAccountPreflight(): OnboardingResult = withContext(ioDispatcher) {
        mutableState.value = OnboardingState.CheckingAccounts
        auditLog.write(AuditEvent.info(FEATURE, "starting account pre-flight check"))
        val accountNames = readAccountNames() ?: return@withContext OnboardingResult.DpmFailure("Account pre-flight failed")
        if (accountNames.isNotEmpty()) {
            auditLog.write(
                AuditEvent.warning(
                    FEATURE,
                    "Device Owner blocked; remove accounts first: ${accountNames.joinToString()}"
                )
            )
            mutableState.value = OnboardingState.AccountsExist(accountNames)
            OnboardingResult.AccountsExist(accountNames)
        } else {
            mutableState.value = OnboardingState.AwaitingBatteryOptimization
            OnboardingResult.Success
        }
    }

    fun markAwaitingBatteryOptimization() {
        mutableState.value = OnboardingState.AwaitingBatteryOptimization
    }

    suspend fun enrollDeviceOwner(): OnboardingResult = withContext(ioDispatcher) {
        mutableState.value = OnboardingState.CheckingAccounts

        val accountNames = readAccountNames() ?: return@withContext fail(OnboardingResult.DpmFailure("Account pre-flight failed"))

        if (accountNames.isNotEmpty()) {
            auditLog.write(
                AuditEvent.warning(
                    FEATURE,
                    "Device Owner blocked; remove accounts first: ${accountNames.joinToString()}"
                )
            )
            mutableState.value = OnboardingState.AccountsExist(accountNames)
            return@withContext OnboardingResult.AccountsExist(accountNames)
        }

        auditLog.write(AuditEvent.info(FEATURE, "account pre-flight passed; checking root shell"))
        if (!rootExecutor.isRootAvailable()) {
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "root shell denied"))
            return@withContext fail(OnboardingResult.RootDenied)
        }

        mutableState.value = OnboardingState.Executing
        auditLog.write(AuditEvent.info(FEATURE, "executing Device Owner DPM command"))
        val shellResult = rootExecutor.exec(DPM_COMMAND)
        if (shellResult.isSuccess) {
            auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "Device Owner enrollment succeeded"))
            mutableState.value = OnboardingState.Success
            OnboardingResult.Success
        } else {
            val reason = shellResult.failureReason()
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "DPM command failed: $reason"))
            fail(OnboardingResult.DpmFailure(reason))
        }
    }

    fun batteryWhitelistIntent(): Intent =
        Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:${appContext.packageName}")
        }

    interface AccountProvider {
        fun accountNames(): List<String>
    }

    interface RootExecutor {
        fun isRootAvailable(): Boolean
        fun exec(command: String): RootCommandResult
        fun accountNames(): List<String> = emptyList()
    }

    data class RootCommandResult(
        val isSuccess: Boolean,
        val out: List<String> = emptyList(),
        val err: List<String> = emptyList()
    ) {
        fun failureReason(): String {
            val stderr = err.joinToString(separator = "\n").trim()
            if (stderr.isNotEmpty()) return stderr
            val stdout = out.joinToString(separator = "\n").trim()
            return stdout.ifEmpty { "DPM command exited unsuccessfully without output" }
        }
    }

    private fun readAccountNames(): List<String>? =
        try {
            val frameworkAccounts = accountProvider.accountNames()
            val privilegedAccounts = if (rootExecutor.isRootAvailable()) {
                rootExecutor.accountNames()
            } else {
                emptyList()
            }
            (frameworkAccounts + privilegedAccounts).distinct().sorted()
        } catch (e: SecurityException) {
            val reason = "Account pre-flight denied: ${e.message ?: e.javaClass.simpleName}"
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
            mutableState.value = OnboardingState.Failure(OnboardingResult.DpmFailure(reason))
            null
        } catch (e: RuntimeException) {
            val reason = "Account pre-flight failed: ${e.message ?: e.javaClass.simpleName}"
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
            mutableState.value = OnboardingState.Failure(OnboardingResult.DpmFailure(reason))
            null
        }

    private fun fail(result: OnboardingResult): OnboardingResult {
        mutableState.value = OnboardingState.Failure(result)
        return result
    }

    private class AndroidAccountProvider(context: Context) : AccountProvider {
        private val appContext = context.applicationContext

        override fun accountNames(): List<String> =
            AccountManager.get(appContext).accounts
                .mapNotNull { account -> account.name?.takeIf { it.isNotBlank() } }
                .distinct()
                .sorted()
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun isRootAvailable(): Boolean =
            Shell.getShell().isRoot

        override fun exec(command: String): RootCommandResult {
            val result = RootCommandExecutor.run(context, "onboarding", command)
            return RootCommandResult(
                isSuccess = result.success,
                out = result.stdout.lines(),
                err = result.stderr.lines()
            )
        }

        override fun accountNames(): List<String> {
            val result = RootCommandExecutor.run(context, "onboarding account preflight", "dumpsys account")
            if (!result.success) return emptyList()
            val accountPattern = Regex("""Account \{name=([^,}]+), type=([^}]+)}""")
            return result.stdout.lines()
                .flatMap { line ->
                    accountPattern.findAll(line).map { match ->
                        val name = match.groupValues[1].trim()
                        val type = match.groupValues[2].trim()
                        "$name ($type)"
                    }.toList()
                }
                .distinct()
                .sorted()
        }
    }

    companion object {
        const val FEATURE = "onboarding"
        const val DPM_COMMAND =
            "dpm set-device-owner com.borderprivacy.security/.admin.SentinelAdminReceiver"
    }
}
