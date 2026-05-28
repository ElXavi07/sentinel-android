package com.borderprivacy.security

import android.content.Context
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

class StrongAuthenticationManager @JvmOverloads constructor(
    context: Context,
    private val auditLog: AuditLog = AuditLog.getInstance(context),
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    fun requireDeviceCredentialNow(): JSONObject = runBlocking {
        requireDeviceCredentialNowAsync()
    }

    suspend fun requireDeviceCredentialNowAsync(): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "Strong authentication enforcement initiated"))
        val attempts = JSONArray()

        val strongAuthCommands = listOf(
            "cmd lock_settings require-strong-auth --user 0 STRONG_AUTH_REQUIRED_AFTER_USER_LOCKDOWN",
            "cmd lock_settings require-strong-auth STRONG_AUTH_REQUIRED_AFTER_USER_LOCKDOWN",
            "locksettings require-strong-auth --user 0 STRONG_AUTH_REQUIRED_AFTER_USER_LOCKDOWN",
            "locksettings require-strong-auth STRONG_AUTH_REQUIRED_AFTER_USER_LOCKDOWN"
        )

        val strongAuthResult = firstSuccessful(strongAuthCommands, attempts)
        if (strongAuthResult != null) {
            auditLog.write(
                AuditEvent.lockdownEnforced(
                    FEATURE,
                    "Lock Settings Service: device credential authentication required"
                )
            )
        } else {
            auditLog.write(
                AuditEvent.lockdownFailed(
                    FEATURE,
                    "Lock Settings Service: strong-auth requirement failed"
                )
            )
        }

        val lockdownBroadcasts = listOf(
            "am broadcast --user 0 -a com.android.systemui.action.LOCKDOWN",
            "am broadcast --user 0 -a android.intent.action.LOCKDOWN"
        )
        val broadcastResult = firstSuccessful(lockdownBroadcasts, attempts)
        if (broadcastResult != null) {
            auditLog.write(
                AuditEvent.lockdownEnforced(
                    FEATURE,
                    "Native lockdown broadcast accepted by system process"
                )
            )
        } else {
            auditLog.write(
                AuditEvent.lockdownPartial(
                    FEATURE,
                    "Native lockdown broadcast unavailable; strong-auth shell path retained"
                )
            )
        }

        JSONObject()
            .put("strongAuthApplied", strongAuthResult != null)
            .put("nativeLockdownBroadcastAccepted", broadcastResult != null)
            .put("attempts", attempts)
    }

    private fun firstSuccessful(commands: List<String>, attempts: JSONArray): RootCommandOutput? {
        commands.forEach { command ->
            val result = rootExecutor.exec(command)
            attempts.put(result.toJson(command))
            if (result.success) return result
        }
        return null
    }

    interface RootExecutor {
        fun exec(command: String): RootCommandOutput
    }

    data class RootCommandOutput(
        val success: Boolean,
        val exitCode: Int,
        val stdout: String,
        val stderr: String
    ) {
        fun toJson(command: String): JSONObject =
            JSONObject()
                .put("command", command)
                .put("ok", success)
                .put("exitCode", exitCode)
                .put("stdout", stdout)
                .put("stderr", stderr)
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RootCommandOutput {
            val result = RootCommandExecutor.run(context, "strong authentication", command)
            return RootCommandOutput(
                success = result.success,
                exitCode = result.exitCode,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    companion object {
        const val FEATURE = "strong_authentication"
    }
}
