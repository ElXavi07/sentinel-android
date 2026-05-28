package com.borderprivacy.security

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext

object ReceiverRootCommands {
    @JvmStatic
    fun run(context: Context, label: String, command: String): Boolean =
        runBlocking {
            withContext(Dispatchers.IO) {
                exec(context.applicationContext, label, command, 1)
            }
        }

    @JvmStatic
    fun batch(context: Context, label: String, commands: Array<String>): Boolean =
        runBlocking {
            withContext(Dispatchers.IO) {
                var ok = true
                commands.forEachIndexed { index, command ->
                    ok = exec(context.applicationContext, label, command, index + 1) && ok
                }
                ok
            }
        }

    private fun exec(context: Context, label: String, command: String, index: Int): Boolean {
        val auditLog = AuditLog(context)
        if (RootCommandExecutor.isDryRunActive) {
            Log.w("SentinelRootDryRun", "DRY RUN [$label #$index]: $command")
            auditLog.append("ROOT_CMD_DRY_RUN", "$label #$index :: $command")
            return true
        }
        val result = RootCommandExecutor.run(context, "$label #$index", command)
        return result.success
    }
}
