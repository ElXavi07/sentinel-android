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

class RadioAndUsbHardeningManager @JvmOverloads constructor(
    context: Context,
    private val auditLog: AuditLog = AuditLog.getInstance(context),
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    fun lockdownUsbAndAdb(): JSONArray = runBlocking { lockdownUsbAndAdbAsync() }
    fun instantUsbScreenOffLock(reason: String): JSONArray = runBlocking { instantUsbScreenOffLockAsync(reason) }
    fun blockUsbDataNow(reason: String): JSONObject = runBlocking { blockUsbDataNowAsync(reason) }
    fun enforceAirplaneLockAndNetworkRadiosOff(reason: String, airplaneModeOn: Boolean, forceNetworkRadiosOff: Boolean): JSONArray =
        runBlocking { enforceAirplaneLockAndNetworkRadiosOffAsync(reason, airplaneModeOn, forceNetworkRadiosOff) }
    fun restoreNetworkRadios(): JSONArray = runBlocking { restoreNetworkRadiosAsync() }

    suspend fun lockdownUsbAndAdbAsync(): JSONArray = withContext(ioDispatcher) {
        runCommands(
            label = "usb_adb_lockdown",
            commands = listOf(
                "settings put global adb_enabled 0",
                "setprop persist.adb.tcp.port -1",
                "rm -f /data/misc/adb/adb_keys",
                "svc usb setFunctions none",
                "cmd notification set_dnd priority"
            )
        ).also {
            auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "ADB disabled, ADB keys revoked, USB functions set to none when supported"))
        }
    }

    suspend fun instantUsbScreenOffLockAsync(reason: String): JSONArray = withContext(ioDispatcher) {
        val results = JSONArray()
        val propertyResult = blockUsbDataNowAsync(reason)
        results.put(propertyResult)
        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "USB data pipeline property suppression applied on screen off: $reason"))
        results
    }

    suspend fun blockUsbDataNowAsync(reason: String): JSONObject = withContext(ioDispatcher) {
        val result = execBatch(
            listOf(
                "setprop sys.usb.config none",
                "setprop persist.sys.usb.config none",
                "setprop persist.adb.tcp.port -1",
                "settings put global adb_enabled 0",
                "svc usb setFunctions none"
            )
        )
        val json = result.toJson("USB data block")
        auditLog.write(
            if (result.success) AuditEvent.lockdownEnforced(FEATURE, "$reason; ok=true")
            else AuditEvent.lockdownFailed(FEATURE, "$reason; ${result.stderr}")
        )
        json
    }

    suspend fun enforceAirplaneLockAndNetworkRadiosOffAsync(
        reason: String,
        airplaneModeOn: Boolean,
        forceNetworkRadiosOff: Boolean
    ): JSONArray = withContext(ioDispatcher) {
        val commands = mutableListOf<String>()
        if (airplaneModeOn) {
            commands += "settings put global airplane_mode_on 1"
            commands += "cmd connectivity airplane-mode enable"
            commands += "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state true"
        } else {
            commands += "settings put global airplane_mode_on 0"
            commands += "cmd connectivity airplane-mode disable"
            commands += "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state false"
        }
        if (forceNetworkRadiosOff) {
            commands += "svc wifi disable"
            commands += "svc data disable"
            commands += "cmd phone data disable"
        }
        runCommands("airplane mode lock and network radios", commands).also {
            auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "$reason; airplaneModeOn=$airplaneModeOn forceNetworkRadiosOff=$forceNetworkRadiosOff"))
        }
    }

    suspend fun restoreNetworkRadiosAsync(): JSONArray = withContext(ioDispatcher) {
        runCommands(
            label = "network radios restore",
            commands = listOf(
                "svc wifi enable",
                "svc data enable",
                "cmd phone data enable"
            )
        ).also {
            auditLog.write(AuditEvent.info(FEATURE, "network radios restore requested"))
        }
    }

    private fun runCommands(label: String, commands: List<String>): JSONArray {
        val out = JSONArray()
        commands.forEachIndexed { index, command ->
            append(out, "$label #${index + 1}", exec(command))
        }
        return out
    }

    private fun exec(command: String): RootCommandOutput = rootExecutor.exec(command)

    private fun execBatch(commands: List<String>): RootCommandOutput =
        rootExecutor.exec(commands.joinToString(separator = "; "))

    private fun append(array: JSONArray, label: String, result: RootCommandOutput) {
        array.put(result.toJson(label))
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
        fun toJson(label: String): JSONObject =
            JSONObject()
                .put("action", label)
                .put("ok", success)
                .put("exitCode", exitCode)
                .put("stdout", stdout)
                .put("stderr", stderr)
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RootCommandOutput {
            val result = RootCommandExecutor.run(context, "radio and usb hardening", command)
            return RootCommandOutput(
                success = result.success,
                exitCode = result.exitCode,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    companion object {
        private const val FEATURE = "radio_usb_hardening"
    }
}
