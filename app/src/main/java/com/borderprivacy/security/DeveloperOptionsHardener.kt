package com.borderprivacy.security

import android.content.Context
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject

sealed class DeveloperOptionsHardeningResult {
    data class Enforced(val output: JSONObject) : DeveloperOptionsHardeningResult()
    data class Incomplete(val output: JSONObject) : DeveloperOptionsHardeningResult()
}

class DeveloperOptionsHardener @JvmOverloads constructor(
    context: Context,
    private val structuredAuditLog: AuditLog = AuditLog.getInstance(context),
    private val legacyAuditLog: com.borderprivacy.security.AuditLog = com.borderprivacy.security.AuditLog(context),
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    fun harden(): JSONObject = runBlocking {
        when (val result = hardenAsync()) {
            is DeveloperOptionsHardeningResult.Enforced -> result.output
            is DeveloperOptionsHardeningResult.Incomplete -> result.output
        }
    }

    fun wipeAdbKeys(): Boolean = runBlocking {
        when (wipeAdbKeysAsync()) {
            is DeveloperOptionsHardeningResult.Enforced -> true
            is DeveloperOptionsHardeningResult.Incomplete -> false
        }
    }

    fun status(): JSONObject = runBlocking { statusAsync() }

    suspend fun hardenAsync(): DeveloperOptionsHardeningResult = withContext(ioDispatcher) {
        structuredAuditLog.write(AuditEvent.info(FEATURE, "initiating developer-options attack-surface reduction protocol"))
        val result = runBatch(
            listOf(
                "settings put global adb_enabled 0",
                "settings put global development_settings_enabled 0",
                "echo '' > /data/misc/adb/adb_keys",
                "chmod 600 /data/misc/adb/adb_keys",
                "svc usb setFunctions none",
                "setprop sys.usb.config none",
                "setprop persist.sys.usb.config none",
                "setprop service.adb.tcp.port -1",
                "stop adbd"
            )
        )
        val output = result.toJson()
            .put("actions", "adb_disabled, dev_options_hidden, adb_keys_wiped, usb_charge_only, adb_tcp_disabled")
        if (result.success) {
            structuredAuditLog.write(AuditEvent.lockdownEnforced(FEATURE, "developer-options attack surface reduced; ADB trust corpus invalidated"))
            legacyAuditLog.append("DEV_OPTIONS_HARDENED", "Developer options disabled, ADB keys wiped, USB locked to charge-only")
            DeveloperOptionsHardeningResult.Enforced(output)
        } else {
            structuredAuditLog.write(AuditEvent.lockdownPartial(FEATURE, "developer-options hardening incomplete: ${result.stderr.ifBlank { result.stdout }}"))
            DeveloperOptionsHardeningResult.Incomplete(output)
        }
    }

    suspend fun wipeAdbKeysAsync(): DeveloperOptionsHardeningResult = withContext(ioDispatcher) {
        structuredAuditLog.write(AuditEvent.info(FEATURE, "initiating ADB authorization-key corpus erasure"))
        val result = runBatch(listOf("echo '' > /data/misc/adb/adb_keys", "chmod 600 /data/misc/adb/adb_keys"))
        val output = result.toJson().put("actions", "adb_keys_wiped")
        if (result.success) {
            structuredAuditLog.write(AuditEvent.lockdownEnforced(FEATURE, "ADB authorization-key corpus erased"))
            legacyAuditLog.append("ADB_KEYS_WIPED", "ADB authorization keys wiped")
            DeveloperOptionsHardeningResult.Enforced(output)
        } else {
            structuredAuditLog.write(AuditEvent.lockdownFailed(FEATURE, "ADB authorization-key erasure failed: ${result.stderr.ifBlank { result.stdout }}"))
            DeveloperOptionsHardeningResult.Incomplete(output)
        }
    }

    suspend fun statusAsync(): JSONObject = withContext(ioDispatcher) {
        val adb = rootExecutor.exec("settings get global adb_enabled").stdout.trim()
        val devOpts = rootExecutor.exec("settings get global development_settings_enabled").stdout.trim()
        val usbConf = rootExecutor.exec("getprop persist.sys.usb.config").stdout.trim()
        val adbKeys = rootExecutor.exec("cat /data/misc/adb/adb_keys 2>/dev/null | wc -c").stdout.trim()
        val keyBytes = adbKeys.toIntOrNull() ?: 0
        JSONObject()
            .put("adbEnabled", adb == "1")
            .put("devOptionsOn", devOpts == "1")
            .put("usbConfig", usbConf)
            .put("adbKeyBytes", keyBytes)
            .put("adbKeysPresent", keyBytes > 2)
            .put("hardened", adb != "1" && devOpts != "1")
    }

    private fun runBatch(commands: List<String>): RootCommandOutput {
        val outputs = commands.map { rootExecutor.exec(it) }
        return RootCommandOutput(
            success = outputs.all { it.success },
            exitCode = outputs.firstOrNull { !it.success }?.exitCode ?: 0,
            stdout = outputs.joinToString(separator = "\n") { it.stdout }.trim(),
            stderr = outputs.joinToString(separator = "\n") { it.stderr }.trim()
        )
    }

    interface RootExecutor {
        fun exec(command: String): RootCommandOutput
    }

    data class RootCommandOutput(
        val success: Boolean,
        val exitCode: Int = if (success) 0 else 1,
        val stdout: String = "",
        val stderr: String = ""
    ) {
        fun toJson(): JSONObject =
            JSONObject()
                .put("ok", success)
                .put("exitCode", exitCode)
                .put("stdout", stdout)
                .put("stderr", stderr)
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RootCommandOutput {
            val result = RootCommandExecutor.run(context, "developer options hardening", command)
            return RootCommandOutput(
                success = result.success,
                exitCode = result.exitCode,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    companion object {
        private const val FEATURE = "developer_options_hardening"
    }
}
