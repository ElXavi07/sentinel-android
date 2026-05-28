package com.borderprivacy.security.usb

import android.content.Context
import com.borderprivacy.security.RootCommandExecutor
import com.borderprivacy.security.SentinelFailureReporter
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext

sealed class UsbDataResult {
    data class Severed(val gadgetPath: String, val binding: String) : UsbDataResult()
    data class Restored(val gadgetPath: String, val binding: String) : UsbDataResult()
    data object NoSavedBinding : UsbDataResult()
    data class Failure(val reason: String) : UsbDataResult()
}

open class UsbDataControllerManager @JvmOverloads constructor(
    context: Context,
    private val auditLog: AuditLog = AuditLog.getInstance(context),
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val stateStore: StateStore = SharedPrefsStateStore(context),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    open suspend fun sever(): UsbDataResult = withContext(ioDispatcher) {
        val gadget = discoverGadgetPath()
            ?: return@withContext fail("failed to discover USB gadget path")
        val bindingResult = rootExecutor.exec("cat '${gadget}/UDC'")
        if (!bindingResult.isSuccess) {
            return@withContext fail("failed to read UDC binding: ${bindingResult.failureReason()}")
        }
        val binding = bindingResult.out.joinToString(separator = "\n").trim()
        if (binding.isBlank()) {
            return@withContext fail("UDC binding already blank")
        }
        stateStore.save(binding)
        val unbind = rootExecutor.exec("printf '' > '${gadget}/UDC'")
        if (!unbind.isSuccess) {
            return@withContext fail("failed to sever USB data: ${unbind.failureReason()}")
        }
        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "USB data severed gadget=$gadget binding=$binding"))
        UsbDataResult.Severed(gadget, binding)
    }

    open suspend fun unbindAllPorts(): UsbDataResult = withContext(ioDispatcher) {
        val gadget = discoverGadgetPath()
            ?: return@withContext fail("failed to discover USB gadget path")
        val bindingResult = rootExecutor.exec("cat '${gadget}/UDC'")
        if (!bindingResult.isSuccess) {
            return@withContext fail("failed to read UDC binding: ${bindingResult.failureReason()}")
        }
        val binding = bindingResult.out.joinToString(separator = "\n").trim()
        if (binding.isNotBlank()) stateStore.save(binding)
        val unbind = rootExecutor.exec("for g in /config/usb_gadget/* /sys/kernel/config/usb_gadget/*; do [ -f \"\$g/UDC\" ] && printf '' > \"\$g/UDC\"; done")
        if (!unbind.isSuccess) {
            return@withContext fail("failed to unbind USB gadget ports: ${unbind.failureReason()}")
        }
        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "all USB gadget ports unbound from configfs"))
        UsbDataResult.Severed(gadget, binding)
    }

    open suspend fun restore(): UsbDataResult = withContext(ioDispatcher) {
        val binding = stateStore.read()
            ?: run {
                auditLog.write(AuditEvent.info(FEATURE, "USB data restore skipped; no saved binding"))
                return@withContext UsbDataResult.NoSavedBinding
            }
        val gadget = discoverGadgetPath()
            ?: return@withContext fail("failed to discover USB gadget path")
        val restore = rootExecutor.exec("printf %s '$binding' > '${gadget}/UDC'")
        if (!restore.isSuccess) {
            return@withContext fail("failed to restore USB data: ${restore.failureReason()}")
        }
        stateStore.clear()
        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "USB data restored gadget=$gadget binding=$binding"))
        UsbDataResult.Restored(gadget, binding)
    }

    fun severBlocking(): UsbDataResult = runBlocking { sever() }

    fun restoreBlocking(): UsbDataResult = runBlocking { restore() }

    private fun discoverGadgetPath(): String? {
        val result = rootExecutor.exec(DISCOVER_COMMAND)
        if (!result.isSuccess) return null
        return result.out.firstOrNull()?.trim()?.takeIf { it.isNotBlank() }
    }

    private fun fail(reason: String): UsbDataResult.Failure {
        auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
        SentinelFailureReporter.report("USB data controller failed: $reason")
        return UsbDataResult.Failure(reason)
    }

    interface RootExecutor {
        fun exec(command: String): RootCommandResult
    }

    interface StateStore {
        fun save(value: String)
        fun read(): String?
        fun clear()
    }

    data class RootCommandResult(
        val isSuccess: Boolean,
        val out: List<String> = emptyList(),
        val err: List<String> = emptyList()
    ) {
        fun failureReason(): String =
            err.joinToString(separator = "\n").ifBlank {
                out.joinToString(separator = "\n")
            }.ifBlank { "command exited unsuccessfully without output" }
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String): RootCommandResult {
            val result = RootCommandExecutor.run(context, "usb data controller", command)
            return RootCommandResult(result.success, result.stdout.lines(), result.stderr.lines())
        }
    }

    private class SharedPrefsStateStore(context: Context) : StateStore {
        private val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        override fun save(value: String) {
            prefs.edit().putString(KEY_BINDING, value).apply()
        }

        override fun read(): String? =
            prefs.getString(KEY_BINDING, null)

        override fun clear() {
            prefs.edit().remove(KEY_BINDING).apply()
        }
    }

    companion object {
        private const val FEATURE = "usb_data_controller"
        private const val PREFS = "usb_data_controller"
        private const val KEY_BINDING = "saved_udc_binding"
        private const val DISCOVER_COMMAND =
            "for base in /config/usb_gadget /sys/kernel/config/usb_gadget; do for g in \"\$base\"/*; do [ -f \"\$g/UDC\" ] && echo \"\$g\" && exit 0; done; done; exit 1"
    }
}
