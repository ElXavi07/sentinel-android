package com.borderprivacy.security

import android.content.Context
import com.borderprivacy.security.audit.AuditEvent
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

sealed class TravelProfileResult {
    data class Applied(val commands: List<TravelCommandResult>) : TravelProfileResult()
    data class Restored(val commands: List<TravelCommandResult>) : TravelProfileResult()
    data class Partial(val commands: List<TravelCommandResult>) : TravelProfileResult()
}

data class TravelCommandResult(
    val label: String,
    val command: String,
    val success: Boolean,
    val stdout: String,
    val stderr: String
)

class TravelProfileManager(
    context: Context,
    private val auditLog: com.borderprivacy.security.audit.AuditLog,
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    suspend fun applyProfile(
        packageNames: List<String>,
        clearData: Boolean
    ): TravelProfileResult = withContext(ioDispatcher) {
        auditLog.write(
            AuditEvent.info(
                FEATURE,
                "applying travel profile packages=${packageNames.size} clearData=$clearData"
            )
        )

        val results = mutableListOf<TravelCommandResult>()
        results += runCommand("disable adb", "settings put global adb_enabled 0")
        results += runCommand("revoke adb keys", "rm -f /data/misc/adb/adb_keys")
        results += runCommand("disable usb functions", "svc usb setFunctions none")

        for (packageName in packageNames.distinct().filter { it.isNotBlank() }) {
            val safePackage = shellQuote(packageName)
            if (clearData) {
                results += runCommand("clear $packageName", "pm clear $safePackage")
            }
            results += runCommand("suspend $packageName", "cmd package suspend $safePackage")
        }

        val failed = results.filterNot { it.success }
        if (failed.isEmpty()) {
            auditLog.write(
                AuditEvent.lockdownEnforced(
                    FEATURE,
                    "travel profile applied packages=${packageNames.size} clearData=$clearData"
                )
            )
            TravelProfileResult.Applied(results)
        } else {
            auditLog.write(
                AuditEvent.lockdownPartial(
                    FEATURE,
                    "travel profile partially applied failures=${failed.map { it.label }.joinToString()}"
                )
            )
            TravelProfileResult.Partial(results)
        }
    }

    suspend fun restoreProfile(packageNames: List<String>): TravelProfileResult = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "restoring travel profile packages=${packageNames.size}"))

        val results = packageNames
            .distinct()
            .filter { it.isNotBlank() }
            .map { packageName ->
                runCommand("unsuspend $packageName", "cmd package unsuspend ${shellQuote(packageName)}")
            }

        val failed = results.filterNot { it.success }
        if (failed.isEmpty()) {
            auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "travel profile restored packages=${packageNames.size}"))
            TravelProfileResult.Restored(results)
        } else {
            auditLog.write(
                AuditEvent.lockdownPartial(
                    FEATURE,
                    "travel profile restore partial failures=${failed.map { it.label }.joinToString()}"
                )
            )
            TravelProfileResult.Partial(results)
        }
    }

    private fun runCommand(label: String, command: String): TravelCommandResult {
        auditLog.write(AuditEvent.info(FEATURE, "running $label"))
        val result = rootExecutor.exec(command)
        val commandResult = TravelCommandResult(
            label = label,
            command = command,
            success = result.isSuccess,
            stdout = result.stdout,
            stderr = result.stderr
        )

        if (commandResult.success) {
            auditLog.write(AuditEvent.info(FEATURE, "$label succeeded"))
        } else {
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "$label failed: ${commandResult.stderr.ifBlank { commandResult.stdout }}"))
        }
        return commandResult
    }

    interface RootExecutor {
        fun exec(command: String): RootCommandOutput
    }

    data class RootCommandOutput(
        val isSuccess: Boolean,
        val stdout: String = "",
        val stderr: String = ""
    )

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RootCommandOutput {
            val result = RootCommandExecutor.run(context, "travel profile", command)
            return RootCommandOutput(
                isSuccess = result.success,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    companion object {
        private const val FEATURE = "travel_profile"

        private fun shellQuote(value: String): String =
            "'" + value.replace("'", "'\\''") + "'"
    }
}
