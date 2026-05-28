package com.borderprivacy.security.orchestration

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import com.borderprivacy.security.LockdownManager
import com.borderprivacy.security.RootCommandExecutor
import com.borderprivacy.security.SentinelFailureReporter
import com.borderprivacy.security.admin.SentinelAdminReceiver
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import com.borderprivacy.security.reboot.EmergencyRebootManager
import com.borderprivacy.security.reboot.EmergencyRebootResult
import com.borderprivacy.security.usb.UsbDataControllerManager
import com.borderprivacy.security.usb.UsbDataResult
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext

sealed class OrchestratorLockdownResult {
    data object Success : OrchestratorLockdownResult()
    data object NoDeviceOwner : OrchestratorLockdownResult()
    data class DpmFailed(val reason: String) : OrchestratorLockdownResult()
    data class NuclearFailed(val reason: String) : OrchestratorLockdownResult()
}

class LockdownOrchestrator @JvmOverloads constructor(
    context: Context,
    auditLog: AuditLog,
    private val usbDataControllerManager: UsbDataControllerManager =
        UsbDataControllerManager(context, auditLog),
    private val lockdownManager: LockdownManager = LockdownManager(context),
    private val emergencyRebootManager: EmergencyRebootManager = EmergencyRebootManager(context, auditLog),
    private val devicePolicy: DevicePolicyController =
        AndroidDevicePolicyController(context, SentinelAdminReceiver.component(context)),
    private val emergencyReboot: EmergencyRebootController =
        AndroidEmergencyRebootController(EmergencyRebootManager(context, auditLog)),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val auditSink: AuditSink = AndroidAuditSink(auditLog)
) {
    private val appContext = context.applicationContext
    private val packageName = context.applicationContext.packageName

    suspend fun enforcePhysicalLockdown(): OrchestratorLockdownResult = withContext(ioDispatcher) {
        auditSink.write(AuditEvent.info(FEATURE, "physical lockdown initiated"))

        if (!devicePolicy.isDeviceOwner(packageName)) {
            auditSink.write(AuditEvent.lockdownFailed(FEATURE, "Device Owner missing"))
            return@withContext OrchestratorLockdownResult.NoDeviceOwner
        }

        try {
            devicePolicy.setKeyguardDisabledFeatures(KEYGUARD_LOCKDOWN_FLAGS)
            devicePolicy.addUserRestriction(DISALLOW_CAMERA)
            devicePolicy.addUserRestriction(DISALLOW_MICROPHONE_TOGGLE)
            devicePolicy.lockNow()
        } catch (e: SecurityException) {
            val reason = e.message ?: "DPM security exception"
            auditSink.write(AuditEvent.lockdownFailed(FEATURE, "DPM failed: $reason"))
            return@withContext OrchestratorLockdownResult.DpmFailed(reason)
        } catch (e: RuntimeException) {
            val reason = e.message ?: e.javaClass.simpleName
            auditSink.write(AuditEvent.lockdownFailed(FEATURE, "DPM failed: $reason"))
            return@withContext OrchestratorLockdownResult.DpmFailed(reason)
        }

        auditSink.write(AuditEvent.lockdownEnforced(FEATURE, "physical lockdown enforced"))
        OrchestratorLockdownResult.Success
    }

    suspend fun executeNuclearLockdown(): OrchestratorLockdownResult = withContext(ioDispatcher) {
        auditSink.write(AuditEvent.critical(FEATURE, "nuclear lockdown initiated"))
        when (val result = emergencyReboot.rebootNow()) {
            EmergencyRebootResult.RebootIssued -> {
                auditSink.write(AuditEvent.lockdownEnforced(FEATURE, "nuclear reboot issued"))
                OrchestratorLockdownResult.Success
            }
            is EmergencyRebootResult.DisplayResetFailed -> {
                auditSink.write(AuditEvent.lockdownFailed(FEATURE, "nuclear display reset failed: ${result.reason}"))
                OrchestratorLockdownResult.NuclearFailed(result.reason)
            }
            is EmergencyRebootResult.RebootFailed -> {
                auditSink.write(AuditEvent.lockdownFailed(FEATURE, "nuclear reboot failed: ${result.reason}"))
                OrchestratorLockdownResult.NuclearFailed(result.reason)
            }
        }
    }

    suspend fun executeAbsoluteLockdown(): OrchestratorLockdownResult = withContext(ioDispatcher) {
        auditSink.write(AuditEvent.critical(FEATURE, "absolute lockdown atomic sequence initiated"))
        if (RootCommandExecutor.isDryRunActive) {
            android.util.Log.w("SentinelRootDryRun", "LOCKDOWN_SIMULATED: absolute lockdown sequence")
            auditSink.write(AuditEvent.info(FEATURE, "LOCKDOWN_SIMULATED: absolute lockdown sequence"))
        }

        when (val usb = usbDataControllerManager.unbindAllPorts()) {
            is UsbDataResult.Failure -> {
                val reason = "USB neutralization failed: ${usb.reason}"
                auditSink.write(AuditEvent.lockdownFailed(FEATURE, reason))
                SentinelFailureReporter.report(reason)
                return@withContext OrchestratorLockdownResult.DpmFailed(reason)
            }
            UsbDataResult.NoSavedBinding,
            is UsbDataResult.Restored,
            is UsbDataResult.Severed -> Unit
        }

        try {
            lockdownManager.enforceHardLockdown()
        } catch (e: RuntimeException) {
            val reason = e.message ?: e.javaClass.simpleName
            auditSink.write(AuditEvent.lockdownFailed(FEATURE, "hard DPM lockdown failed: $reason"))
            SentinelFailureReporter.report("Hard DPM lockdown failed: $reason")
            return@withContext OrchestratorLockdownResult.DpmFailed(reason)
        }

        when (val purge = emergencyRebootManager.executeVolatilePurge()) {
            EmergencyRebootResult.RebootIssued -> {
                auditSink.write(AuditEvent.lockdownEnforced(FEATURE, "absolute lockdown volatile purge issued"))
                OrchestratorLockdownResult.Success
            }
            is EmergencyRebootResult.DisplayResetFailed -> {
                auditSink.write(AuditEvent.lockdownFailed(FEATURE, "volatile purge display reset failed: ${purge.reason}"))
                SentinelFailureReporter.report("Volatile purge failed: ${purge.reason}")
                OrchestratorLockdownResult.NuclearFailed(purge.reason)
            }
            is EmergencyRebootResult.RebootFailed -> {
                auditSink.write(AuditEvent.lockdownFailed(FEATURE, "volatile purge reboot failed: ${purge.reason}"))
                SentinelFailureReporter.report("Volatile purge failed: ${purge.reason}")
                OrchestratorLockdownResult.NuclearFailed(purge.reason)
            }
        }
    }

    fun executeAbsoluteLockdownBlocking(): OrchestratorLockdownResult =
        runBlocking { executeAbsoluteLockdown() }

    interface AuditSink {
        fun write(event: AuditEvent)
    }

    interface DevicePolicyController {
        fun isDeviceOwner(packageName: String): Boolean
        fun setKeyguardDisabledFeatures(flags: Int)
        fun addUserRestriction(restriction: String)
        fun lockNow()
    }

    interface EmergencyRebootController {
        suspend fun rebootNow(): EmergencyRebootResult
    }

    private class AndroidDevicePolicyController(
        private val context: Context,
        private val adminComponent: ComponentName
    ) : DevicePolicyController {
        private val dpm =
            context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager

        override fun isDeviceOwner(packageName: String): Boolean =
            dpm.isDeviceOwnerApp(packageName)

        override fun setKeyguardDisabledFeatures(flags: Int) {
            dpm.setKeyguardDisabledFeatures(adminComponent, flags)
        }

        override fun addUserRestriction(restriction: String) {
            dpm.addUserRestriction(adminComponent, restriction)
        }

        override fun lockNow() {
            dpm.lockNow()
        }
    }

    private class AndroidEmergencyRebootController(
        private val emergencyRebootManager: EmergencyRebootManager
    ) : EmergencyRebootController {
        override suspend fun rebootNow(): EmergencyRebootResult =
            emergencyRebootManager.rebootNow()
    }

    private class AndroidAuditSink(
        private val auditLog: AuditLog
    ) : AuditSink {
        override fun write(event: AuditEvent) {
            auditLog.write(event)
        }
    }

    companion object {
        const val FEATURE = "lockdown_orchestrator"
        const val DISALLOW_CAMERA = "no_camera"
        const val DISALLOW_MICROPHONE_TOGGLE = "disallow_microphone_toggle"
        const val KEYGUARD_LOCKDOWN_FLAGS =
            DevicePolicyManager.KEYGUARD_DISABLE_TRUST_AGENTS or
                DevicePolicyManager.KEYGUARD_DISABLE_BIOMETRICS
    }
}
