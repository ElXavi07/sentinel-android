package com.borderprivacy.security

import android.content.Context
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import com.borderprivacy.security.usb.UsbDataControllerManager
import com.borderprivacy.security.usb.UsbDataResult

class HardwareAbstractionLayer(context: Context) {
    private val appContext = context.applicationContext
    private val auditLog = AuditLog.getInstance(appContext)
    private val usbController = UsbDataControllerManager(appContext, auditLog)
    private val legacyAudit = com.borderprivacy.security.AuditLog(appContext)

    suspend fun transitionUsbPowerOnly(): UsbDataResult {
        if (RootCommandExecutor.isDryRunActive) {
            android.util.Log.w("SentinelRootDryRun", "LOCKDOWN_SIMULATED: USB gadget power-only")
            legacyAudit.append("LOCKDOWN_SIMULATED", "USB gadget power-only")
            return UsbDataResult.Severed("dry-run", "dry-run")
        }
        auditLog.write(AuditEvent.info(FEATURE, "transition USB gadget controller to power-only"))
        return usbController.unbindAllPorts()
    }

    suspend fun sealDataPipeline(): UsbDataResult =
        transitionUsbPowerOnly()

    suspend fun restoreUsbData(): UsbDataResult {
        if (RootCommandExecutor.isDryRunActive) {
            android.util.Log.w("SentinelRootDryRun", "LOCKDOWN_SIMULATED: USB gadget restore")
            legacyAudit.append("LOCKDOWN_SIMULATED", "USB gadget restore")
            return UsbDataResult.Restored("dry-run", "dry-run")
        }
        auditLog.write(AuditEvent.info(FEATURE, "restore USB gadget controller binding"))
        return usbController.restore()
    }

    companion object {
        private const val FEATURE = "hardware_abstraction_layer"
    }
}
