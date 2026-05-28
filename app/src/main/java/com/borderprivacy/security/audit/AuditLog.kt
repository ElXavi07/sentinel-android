package com.borderprivacy.security.audit

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class AuditEvent(
    val timestamp: Long,
    val level: Level,
    val feature: String,
    val detail: String
) {
    enum class Level { INFO, WARNING, CRITICAL, ENFORCED, PARTIAL, FAILED }

    fun serialize(): String {
        val format = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        format.timeZone = TimeZone.getTimeZone("UTC")
        return "${format.format(Date(timestamp))} [${level.name}] [$feature] $detail"
    }

    companion object {
        fun lockdownEnforced(feature: String, detail: String) =
            AuditEvent(System.currentTimeMillis(), Level.ENFORCED, feature, detail)

        fun lockdownPartial(feature: String, detail: String) =
            AuditEvent(System.currentTimeMillis(), Level.PARTIAL, feature, detail)

        fun lockdownFailed(feature: String, detail: String) =
            AuditEvent(System.currentTimeMillis(), Level.FAILED, feature, detail)

        fun warning(feature: String, detail: String) =
            AuditEvent(System.currentTimeMillis(), Level.WARNING, feature, detail)

        fun info(feature: String, detail: String) =
            AuditEvent(System.currentTimeMillis(), Level.INFO, feature, detail)

        fun critical(feature: String, detail: String) =
            AuditEvent(System.currentTimeMillis(), Level.CRITICAL, feature, detail)
    }
}

/**
 * Canonical Kotlin audit log for new enforcement components. The legacy
 * com.borderprivacy.security.AuditLog JSONL log remains for older Java
 * receivers and UI history until those callers are migrated deliberately.
 */
class AuditLog private constructor(private val logFile: File) {
    companion object {
        @Volatile
        private var instance: AuditLog? = null

        fun getInstance(context: Context): AuditLog =
            instance ?: synchronized(this) {
                instance ?: AuditLog(File(context.filesDir, "sentinel_audit.log"))
                    .also { instance = it }
            }
    }

    fun write(event: AuditEvent) {
        try {
            logFile.parentFile?.mkdirs()
            logFile.appendText(event.serialize() + "\n")
        } catch (_: Exception) {
            // Audit writes must never crash enforcement paths.
        }
    }

    suspend fun writeAsync(event: AuditEvent) = withContext(Dispatchers.IO) {
        write(event)
    }

    fun tail(lines: Int = 200): List<String> {
        if (!logFile.exists()) return emptyList()
        return logFile.readLines().takeLast(lines)
    }

    fun clear() {
        logFile.delete()
    }
}
