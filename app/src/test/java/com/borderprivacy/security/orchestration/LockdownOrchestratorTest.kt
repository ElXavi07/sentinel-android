package com.borderprivacy.security.orchestration

import androidx.test.core.app.ApplicationProvider
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import com.borderprivacy.security.reboot.EmergencyRebootResult
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class LockdownOrchestratorTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private lateinit var auditLog: AuditLog
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        auditLog = AuditLog.getInstance(context)
        auditLog.clear()
    }

    @Test
    fun enforcePhysicalLockdownRunsDpmSequenceInOrder() = runTest(dispatcher) {
        val events = mutableListOf<String>()
        val dpm = RecordingDevicePolicy(events)
        val orchestrator = orchestrator(events, dpm)

        val result = orchestrator.enforcePhysicalLockdown()

        assertEquals(OrchestratorLockdownResult.Success, result)
        assertEquals(
            listOf(
                "audit:physical lockdown initiated",
                "dpm:isDeviceOwner:com.borderprivacy.security",
                "dpm:keyguard:${LockdownOrchestrator.KEYGUARD_LOCKDOWN_FLAGS}",
                "dpm:restriction:${LockdownOrchestrator.DISALLOW_CAMERA}",
                "dpm:restriction:${LockdownOrchestrator.DISALLOW_MICROPHONE_TOGGLE}",
                "dpm:lockNow",
                "audit:physical lockdown enforced"
            ),
            events
        )
    }

    @Test
    fun enforcePhysicalLockdownReturnsNoDeviceOwnerBeforeDpmMutation() = runTest(dispatcher) {
        val events = mutableListOf<String>()
        val dpm = RecordingDevicePolicy(events, isOwner = false)
        val orchestrator = orchestrator(events, dpm)

        val result = orchestrator.enforcePhysicalLockdown()

        assertEquals(OrchestratorLockdownResult.NoDeviceOwner, result)
        assertEquals(
            listOf(
                "audit:physical lockdown initiated",
                "dpm:isDeviceOwner:com.borderprivacy.security",
                "audit:Device Owner missing"
            ),
            events
        )
    }

    @Test
    fun enforcePhysicalLockdownReturnsDpmFailedWhenRestrictionThrows() = runTest(dispatcher) {
        val events = mutableListOf<String>()
        val dpm = RecordingDevicePolicy(
            events = events,
            failOnRestriction = LockdownOrchestrator.DISALLOW_MICROPHONE_TOGGLE
        )
        val orchestrator = orchestrator(events, dpm)

        val result = orchestrator.enforcePhysicalLockdown()

        assertEquals(
            OrchestratorLockdownResult.DpmFailed("failed: ${LockdownOrchestrator.DISALLOW_MICROPHONE_TOGGLE}"),
            result
        )
        assertEquals(
            listOf(
                "audit:physical lockdown initiated",
                "dpm:isDeviceOwner:com.borderprivacy.security",
                "dpm:keyguard:${LockdownOrchestrator.KEYGUARD_LOCKDOWN_FLAGS}",
                "dpm:restriction:${LockdownOrchestrator.DISALLOW_CAMERA}",
                "dpm:restriction:${LockdownOrchestrator.DISALLOW_MICROPHONE_TOGGLE}",
                "audit:DPM failed: failed: ${LockdownOrchestrator.DISALLOW_MICROPHONE_TOGGLE}"
            ),
            events
        )
    }

    @Test
    fun executeNuclearLockdownDelegatesToEmergencyRebootManager() = runTest(dispatcher) {
        val events = mutableListOf<String>()
        val reboot = RecordingEmergencyReboot(
            events = events,
            result = EmergencyRebootResult.RebootIssued
        )
        val orchestrator = orchestrator(events, emergencyReboot = reboot)

        val result = orchestrator.executeNuclearLockdown()

        assertEquals(OrchestratorLockdownResult.Success, result)
        assertEquals(
            listOf(
                "audit:nuclear lockdown initiated",
                "reboot:rebootNow",
                "audit:nuclear reboot issued"
            ),
            events
        )
    }

    @Test
    fun executeNuclearLockdownReturnsFailureWhenEmergencyRebootFails() = runTest(dispatcher) {
        val events = mutableListOf<String>()
        val reboot = RecordingEmergencyReboot(
            events = events,
            result = EmergencyRebootResult.RebootFailed("permission denied")
        )
        val orchestrator = orchestrator(events, emergencyReboot = reboot)

        val result = orchestrator.executeNuclearLockdown()

        assertEquals(OrchestratorLockdownResult.NuclearFailed("permission denied"), result)
        assertEquals(
            listOf(
                "audit:nuclear lockdown initiated",
                "reboot:rebootNow",
                "audit:nuclear reboot failed: permission denied"
            ),
            events
        )
    }

    private fun orchestrator(
        events: MutableList<String>,
        dpm: RecordingDevicePolicy = RecordingDevicePolicy(events),
        emergencyReboot: RecordingEmergencyReboot =
            RecordingEmergencyReboot(events, EmergencyRebootResult.RebootIssued)
    ): LockdownOrchestrator =
        LockdownOrchestrator(
            context = context,
            auditLog = auditLog,
            devicePolicy = dpm,
            emergencyReboot = emergencyReboot,
            ioDispatcher = dispatcher,
            auditSink = RecordingAuditSink(auditLog, events)
        )

    private class RecordingAuditSink(
        private val delegate: AuditLog,
        private val events: MutableList<String>
    ) : LockdownOrchestrator.AuditSink {
        override fun write(event: AuditEvent) {
            events += "audit:${event.detail}"
            delegate.write(event)
        }
    }

    private class RecordingDevicePolicy(
        private val events: MutableList<String>,
        private val isOwner: Boolean = true,
        private val failOnRestriction: String? = null
    ) : LockdownOrchestrator.DevicePolicyController {
        override fun isDeviceOwner(packageName: String): Boolean {
            events += "dpm:isDeviceOwner:$packageName"
            return isOwner
        }

        override fun setKeyguardDisabledFeatures(flags: Int) {
            events += "dpm:keyguard:$flags"
        }

        override fun addUserRestriction(restriction: String) {
            events += "dpm:restriction:$restriction"
            if (restriction == failOnRestriction) {
                throw SecurityException("failed: $restriction")
            }
        }

        override fun lockNow() {
            events += "dpm:lockNow"
        }
    }

    private class RecordingEmergencyReboot(
        private val events: MutableList<String>,
        private val result: EmergencyRebootResult
    ) : LockdownOrchestrator.EmergencyRebootController {
        override suspend fun rebootNow(): EmergencyRebootResult {
            events += "reboot:rebootNow"
            return result
        }
    }
}
