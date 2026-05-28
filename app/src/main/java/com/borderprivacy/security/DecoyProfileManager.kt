package com.borderprivacy.security

import android.content.Context
import android.content.SharedPreferences
import com.borderprivacy.security.audit.AuditEvent
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

sealed class DecoyProfileResult {
    data class Ready(val userId: Int, val created: Boolean) : DecoyProfileResult()
    data class Switched(val userId: Int) : DecoyProfileResult()
    data object Cleared : DecoyProfileResult()
    data class Failed(val reason: String) : DecoyProfileResult()
}

/**
 * Coroutine/root orchestration helper for decoy user creation and switching.
 * DuressPinManager remains the authoritative unlock-screen PIN verifier and
 * legacy marker owner; this class intentionally uses the same prefs/files until
 * a future single-source duress-state refactor.
 */
class DecoyProfileManager(
    context: Context,
    private val auditLog: com.borderprivacy.security.audit.AuditLog,
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext
    private val prefs: SharedPreferences =
        appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    suspend fun getOrCreateDecoyUser(): DecoyProfileResult = withContext(ioDispatcher) {
        val cached = prefs.getInt(KEY_DECOY_USER_ID, -1)
        if (cached > 0 && userExists(cached)) {
            auditLog.write(AuditEvent.info(FEATURE, "cached decoy user found id=$cached"))
            return@withContext DecoyProfileResult.Ready(cached, created = false)
        }

        auditLog.write(AuditEvent.info(FEATURE, "creating persistent decoy user"))
        val create = rootExecutor.exec("pm create-user 'User'")
        if (!create.isSuccess) {
            val reason = create.failureReason()
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "decoy user creation failed: $reason"))
            return@withContext DecoyProfileResult.Failed(reason)
        }

        val userId = parseCreatedUserId(create.stdout)
        if (userId <= 0) {
            val reason = "could not parse decoy user id from: ${create.stdout}"
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
            return@withContext DecoyProfileResult.Failed(reason)
        }

        prefs.edit().putInt(KEY_DECOY_USER_ID, userId).apply()
        val start = rootExecutor.exec("am start-user $userId")
        if (start.isSuccess) {
            auditLog.write(AuditEvent.info(FEATURE, "decoy user started id=$userId"))
        } else {
            auditLog.write(AuditEvent.warning(FEATURE, "decoy user created but start failed id=$userId reason=${start.failureReason()}"))
        }

        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "decoy user ready id=$userId created=true"))
        DecoyProfileResult.Ready(userId, created = true)
    }

    suspend fun switchToDecoyUser(): DecoyProfileResult = withContext(ioDispatcher) {
        val ready = getOrCreateDecoyUser()
        val userId = when (ready) {
            is DecoyProfileResult.Ready -> ready.userId
            is DecoyProfileResult.Failed -> return@withContext ready
            else -> return@withContext DecoyProfileResult.Failed("unexpected decoy state: $ready")
        }

        writeDuressActive(userId)

        val start = rootExecutor.exec("am start-user $userId")
        if (!start.isSuccess) {
            val reason = "am start-user $userId failed: ${start.failureReason()}"
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
            return@withContext DecoyProfileResult.Failed(reason)
        }

        val switch = rootExecutor.exec("am switch-user $userId")
        if (!switch.isSuccess) {
            val reason = "am switch-user $userId failed: ${switch.failureReason()}"
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
            return@withContext DecoyProfileResult.Failed(reason)
        }

        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "switched to decoy user id=$userId"))
        DecoyProfileResult.Switched(userId)
    }

    fun clearDuressActive(): DecoyProfileResult {
        prefs.edit().putBoolean(KEY_DURESS_ACTIVE, false).apply()
        runCatching { File(appContext.filesDir, MARKER_FILE).delete() }
        runCatching { File(appContext.filesDir, UID_FILE).delete() }
        auditLog.write(AuditEvent.info(FEATURE, "duress marker cleared"))
        return DecoyProfileResult.Cleared
    }

    private fun userExists(userId: Int): Boolean {
        val users = rootExecutor.exec("pm list users")
        return users.isSuccess && users.stdout.contains("UserInfo{$userId:")
    }

    private fun writeDuressActive(userId: Int) {
        prefs.edit()
            .putBoolean(KEY_DURESS_ACTIVE, true)
            .putInt(KEY_DECOY_USER_ID, userId)
            .apply()

        runCatching {
            File(appContext.filesDir, MARKER_FILE).createNewFile()
            File(appContext.filesDir, UID_FILE).writeText(userId.toString())
        }.onFailure { error ->
            auditLog.write(AuditEvent.warning(FEATURE, "could not write duress marker: ${error.message}"))
        }
    }

    private fun parseCreatedUserId(output: String): Int =
        output.trim()
            .split(Regex("\\s+"))
            .lastOrNull()
            ?.toIntOrNull()
            ?: -1

    interface RootExecutor {
        fun exec(command: String): RootCommandOutput
    }

    data class RootCommandOutput(
        val isSuccess: Boolean,
        val stdout: String = "",
        val stderr: String = ""
    ) {
        fun failureReason(): String =
            stderr.ifBlank { stdout }.ifBlank { "command exited unsuccessfully without output" }
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RootCommandOutput {
            val result = RootCommandExecutor.run(context, "decoy profile", command)
            return RootCommandOutput(
                isSuccess = result.success,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    companion object {
        private const val FEATURE = "decoy_profile"
        private const val PREFS = "duress_pin_gate"
        private const val KEY_DECOY_USER_ID = "decoy_user_id"
        private const val KEY_DURESS_ACTIVE = "duress_active"
        private const val MARKER_FILE = "duress_active"
        private const val UID_FILE = "decoy_uid"
    }
}
