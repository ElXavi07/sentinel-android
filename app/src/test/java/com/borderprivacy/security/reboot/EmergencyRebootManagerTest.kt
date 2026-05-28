package com.borderprivacy.security.reboot

import androidx.test.core.app.ApplicationProvider
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class EmergencyRebootManagerTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private lateinit var auditLog: AuditLog
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        auditLog = AuditLog.getInstance(context)
        auditLog.clear()
    }

    @Test
    fun rebootNowRunsDisplayResetThenSynchronousAuditThenPowerctl() = runTest(dispatcher) {
        val root = RecordingRootExecutor(
            results = listOf(
                EmergencyRebootManager.RootCommandResult(isSuccess = true),
                EmergencyRebootManager.RootCommandResult(isSuccess = true)
            ),
            eventLog = mutableListOf()
        )
        val manager = manager(root)

        val result = manager.rebootNow()

        assertEquals(EmergencyRebootResult.RebootIssued, result)
        assertEquals(
            listOf(
                "shell:${EmergencyRebootManager.DISPLAY_RESET_COMMAND}",
                "audit:emergency reboot initiated",
                "shell:${EmergencyRebootManager.REBOOT_COMMAND}"
            ),
            root.eventLog
        )
    }

    @Test
    fun rebootNowStopsBeforeAuditAndPowerctlWhenDisplayResetFails() = runTest(dispatcher) {
        val root = RecordingRootExecutor(
            results = listOf(
                EmergencyRebootManager.RootCommandResult(
                    isSuccess = false,
                    err = listOf("settings provider unavailable")
                )
            ),
            eventLog = mutableListOf()
        )
        val manager = manager(root)

        val result = manager.rebootNow()

        assertEquals(
            EmergencyRebootResult.DisplayResetFailed("settings provider unavailable"),
            result
        )
        assertEquals(
            listOf(
                "shell:${EmergencyRebootManager.DISPLAY_RESET_COMMAND}",
                "audit:display reset failed before emergency reboot: settings provider unavailable"
            ),
            root.eventLog
        )
    }

    @Test
    fun rebootNowLogsFailureWhenPowerctlFailsAfterAudit() = runTest(dispatcher) {
        val root = RecordingRootExecutor(
            results = listOf(
                EmergencyRebootManager.RootCommandResult(isSuccess = true),
                EmergencyRebootManager.RootCommandResult(
                    isSuccess = false,
                    err = listOf("permission denied")
                )
            ),
            eventLog = mutableListOf()
        )
        val manager = manager(root)

        val result = manager.rebootNow()

        assertEquals(EmergencyRebootResult.RebootFailed("permission denied"), result)
        assertEquals(
            listOf(
                "shell:${EmergencyRebootManager.DISPLAY_RESET_COMMAND}",
                "audit:emergency reboot initiated",
                "shell:${EmergencyRebootManager.REBOOT_COMMAND}",
                "audit:low-level reboot command failed: permission denied"
            ),
            root.eventLog
        )
    }

    private fun manager(root: RecordingRootExecutor): EmergencyRebootManager =
        EmergencyRebootManager(
            context = context,
            auditLog = auditLog,
            rootExecutor = root,
            ioDispatcher = dispatcher,
            auditSink = RecordingAuditSink(auditLog, root.eventLog)
        )

    private class RecordingRootExecutor(
        private val results: List<EmergencyRebootManager.RootCommandResult>,
        val eventLog: MutableList<String>
    ) : EmergencyRebootManager.RootExecutor {
        private var index = 0

        override fun exec(command: String): EmergencyRebootManager.RootCommandResult {
            eventLog += "shell:$command"
            return results[index++]
        }
    }

    private class RecordingAuditSink(
        private val delegate: AuditLog,
        private val eventLog: MutableList<String>
    ) : EmergencyRebootManager.AuditSink {
        override fun write(event: com.borderprivacy.security.audit.AuditEvent) {
            eventLog += "audit:${event.detail}"
            delegate.write(event)
        }
    }
}
