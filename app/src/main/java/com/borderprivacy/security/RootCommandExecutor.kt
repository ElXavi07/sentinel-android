package com.borderprivacy.security

import android.content.Context
import android.util.Log
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext

data class RootCommandResult(
    @JvmField val success: Boolean,
    @JvmField val exitCode: Int,
    @JvmField val stdout: String,
    @JvmField val stderr: String
) {
    fun ok(): Boolean = success
}

object RootCommandExecutor {
    @JvmField
    @Volatile
    var isDryRunActive: Boolean = false

    @JvmStatic
    @JvmOverloads
    fun run(context: Context, label: String, command: String, timeoutMs: Long = 15000): RootCommandResult =
        runBlocking {
            withContext(Dispatchers.IO) {
                if (isDryRunActive) {
                    Log.w(TAG, "DRY RUN [$label]: $command")
                    AuditLog(context.applicationContext).append("ROOT_CMD_DRY_RUN", "$label :: $command")
                    return@withContext RootCommandResult(
                        success = true,
                        exitCode = 0,
                        stdout = "dry-run: $command",
                        stderr = ""
                    )
                }
                val result = Shell.cmd(command).exec()
                val output = RootCommandResult(
                    success = result.isSuccess,
                    exitCode = result.code,
                    stdout = result.out.joinToString(separator = "\n"),
                    stderr = result.err.joinToString(separator = "\n")
                )
                val auditLog = AuditLog(context.applicationContext)
                if (output.success) {
                    auditLog.append("ROOT_CMD_OK", label)
                } else {
                    auditLog.append("ROOT_CMD_FAILED", "$label exit=${output.exitCode} err=${output.stderr}")
                    SentinelFailureReporter.report("$label failed: ${output.stderr.ifBlank { output.stdout }.ifBlank { "exit=${output.exitCode}" }}")
                }
                output
            }
        }

    @JvmStatic
    fun batch(context: Context, label: String, commands: Array<String>): RootCommandResult =
        run(context, label, commands.joinToString(separator = "; "))

    private const val TAG = "SentinelRootDryRun"
}
