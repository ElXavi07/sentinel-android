package com.borderprivacy.security.reboot

import android.content.Context
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import com.borderprivacy.security.RootCommandExecutor
import com.borderprivacy.security.SentinelFailureReporter
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

sealed class EmergencyRebootResult {
    data object RebootIssued : EmergencyRebootResult()
    data class DisplayResetFailed(val reason: String) : EmergencyRebootResult()
    data class RebootFailed(val reason: String) : EmergencyRebootResult()
}

class EmergencyRebootManager(
    context: Context,
    auditLog: AuditLog,
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val auditSink: AuditSink = AndroidAuditSink(auditLog)
) {
    suspend fun rebootNow(): EmergencyRebootResult = withContext(ioDispatcher) {
        val displayReset = rootExecutor.exec(DISPLAY_RESET_COMMAND)
        if (!displayReset.isSuccess) {
            val reason = displayReset.failureReason()
            auditSink.write(
                AuditEvent.lockdownFailed(FEATURE, "display reset failed before emergency reboot: $reason")
            )
            SentinelFailureReporter.report("Emergency reboot display reset failed: $reason")
            return@withContext EmergencyRebootResult.DisplayResetFailed(reason)
        }

        // Synchronous by design: this must hit disk before sys.powerctl ends userspace.
        auditSink.write(AuditEvent.critical(FEATURE, "emergency reboot initiated"))

        val reboot = rootExecutor.exec(REBOOT_COMMAND)
        if (reboot.isSuccess) {
            EmergencyRebootResult.RebootIssued
        } else {
            val reason = reboot.failureReason()
            auditSink.write(AuditEvent.lockdownFailed(FEATURE, "low-level reboot command failed: $reason"))
            SentinelFailureReporter.report("Emergency reboot command failed: $reason")
            EmergencyRebootResult.RebootFailed(reason)
        }
    }

    suspend fun executeVolatilePurge(): EmergencyRebootResult {
        auditSink.write(AuditEvent.critical(FEATURE, "volatile memory purge requested"))
        if (com.borderprivacy.security.RootCommandExecutor.isDryRunActive) {
            android.util.Log.w("SentinelRootDryRun", "LOCKDOWN_SIMULATED: volatile memory purge")
            auditSink.write(AuditEvent.info(FEATURE, "LOCKDOWN_SIMULATED: volatile memory purge"))
        }
        return rebootNow()
    }

    interface AuditSink {
        fun write(event: AuditEvent)
    }

    interface RootExecutor {
        fun exec(command: String): RootCommandResult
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
            return stdout.ifEmpty { "command exited unsuccessfully without output" }
        }
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RootCommandResult {
            val result = RootCommandExecutor.run(context, "emergency reboot", command)
            return RootCommandResult(
                isSuccess = result.success,
                out = result.stdout.lines(),
                err = result.stderr.lines()
            )
        }
    }

    private class AndroidAuditSink(
        private val auditLog: AuditLog
    ) : AuditSink {
        override fun write(event: AuditEvent) {
            auditLog.write(event)
        }
    }

    companion object {
        const val FEATURE = "emergency_reboot"
        const val DISPLAY_RESET_COMMAND =
            "settings put system screen_brightness 0; input keyevent 26"
        const val REBOOT_COMMAND = "setprop sys.powerctl reboot"
    }
}
