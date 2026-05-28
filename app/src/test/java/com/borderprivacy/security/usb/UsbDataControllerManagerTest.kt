package com.borderprivacy.security.usb

import androidx.test.core.app.ApplicationProvider
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class UsbDataControllerManagerTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private lateinit var auditLog: AuditLog
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        auditLog = AuditLog.getInstance(context)
        auditLog.clear()
    }

    @Test
    fun severDiscoversReadsSavesThenUnbindsWithPrintf() = runTest(dispatcher) {
        val events = mutableListOf<String>()
        val state = RecordingStateStore(events)
        val root = RecordingRootExecutor(
            events = events,
            results = listOf(
                UsbDataControllerManager.RootCommandResult(
                    isSuccess = true,
                    out = listOf("/sys/kernel/config/usb_gadget/g1")
                ),
                UsbDataControllerManager.RootCommandResult(
                    isSuccess = true,
                    out = listOf("11210000.dwc3")
                ),
                UsbDataControllerManager.RootCommandResult(isSuccess = true)
            )
        )

        val result = manager(root, state).sever()

        assertEquals(
            UsbDataResult.Severed("/sys/kernel/config/usb_gadget/g1", "11210000.dwc3"),
            result
        )
        assertEquals("11210000.dwc3", state.value)
        assertEquals(
            listOf(
                "shell:discover",
                "shell:cat '/sys/kernel/config/usb_gadget/g1/UDC'",
                "state:save:11210000.dwc3",
                "shell:printf '' > '/sys/kernel/config/usb_gadget/g1/UDC'"
            ),
            events
        )
        assertAuditContains("USB data severed")
    }

    @Test
    fun restoreDiscoversThenWritesSavedBindingBackWithPrintf() = runTest(dispatcher) {
        val events = mutableListOf<String>()
        val state = RecordingStateStore(events, initial = "11210000.dwc3")
        val root = RecordingRootExecutor(
            events = events,
            results = listOf(
                UsbDataControllerManager.RootCommandResult(
                    isSuccess = true,
                    out = listOf("/config/usb_gadget/g1")
                ),
                UsbDataControllerManager.RootCommandResult(isSuccess = true)
            )
        )

        val result = manager(root, state).restore()

        assertEquals(
            UsbDataResult.Restored("/config/usb_gadget/g1", "11210000.dwc3"),
            result
        )
        assertEquals(
            listOf(
                "state:read:11210000.dwc3",
                "shell:discover",
                "shell:printf %s '11210000.dwc3' > '/config/usb_gadget/g1/UDC'",
                "state:clear"
            ),
            events
        )
        assertEquals(null, state.value)
        assertAuditContains("USB data restored")
    }

    @Test
    fun restoreSkipsWhenNoSavedBindingExists() = runTest(dispatcher) {
        val events = mutableListOf<String>()
        val state = RecordingStateStore(events)
        val root = RecordingRootExecutor(events = events, results = emptyList())

        val result = manager(root, state).restore()

        assertEquals(UsbDataResult.NoSavedBinding, result)
        assertEquals(listOf("state:read:null"), events)
        assertAuditContains("restore skipped")
    }

    @Test
    fun severFailsBeforeStateSaveWhenUdcReadFails() = runTest(dispatcher) {
        val events = mutableListOf<String>()
        val state = RecordingStateStore(events)
        val root = RecordingRootExecutor(
            events = events,
            results = listOf(
                UsbDataControllerManager.RootCommandResult(
                    isSuccess = true,
                    out = listOf("/config/usb_gadget/g1")
                ),
                UsbDataControllerManager.RootCommandResult(
                    isSuccess = false,
                    err = listOf("permission denied")
                )
            )
        )

        val result = manager(root, state).sever()

        assertEquals(
            UsbDataResult.Failure("failed to read UDC binding: permission denied"),
            result
        )
        assertEquals(
            listOf(
                "shell:discover",
                "shell:cat '/config/usb_gadget/g1/UDC'"
            ),
            events
        )
        assertEquals(null, state.value)
    }

    private fun manager(
        root: RecordingRootExecutor,
        state: RecordingStateStore
    ): UsbDataControllerManager =
        UsbDataControllerManager(
            context = context,
            auditLog = auditLog,
            rootExecutor = root,
            stateStore = state,
            ioDispatcher = dispatcher
        )

    private fun assertAuditContains(value: String) {
        assertFalse(auditLog.tail().isEmpty())
        assertTrue(auditLog.tail().any { line -> line.contains(value) })
    }

    private class RecordingRootExecutor(
        private val events: MutableList<String>,
        private val results: List<UsbDataControllerManager.RootCommandResult>
    ) : UsbDataControllerManager.RootExecutor {
        private var index = 0

        override fun exec(command: String): UsbDataControllerManager.RootCommandResult {
            events += if (command.startsWith("for base in ")) "shell:discover" else "shell:$command"
            return results[index++]
        }
    }

    private class RecordingStateStore(
        private val events: MutableList<String>,
        initial: String? = null
    ) : UsbDataControllerManager.StateStore {
        var value: String? = initial

        override fun save(value: String) {
            events += "state:save:$value"
            this.value = value
        }

        override fun read(): String? {
            events += "state:read:$value"
            return value
        }

        override fun clear() {
            events += "state:clear"
            value = null
        }
    }
}
