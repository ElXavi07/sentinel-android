package com.borderprivacy.security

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
class RadioAndUsbHardeningManagerTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private lateinit var auditLog: AuditLog
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        auditLog = AuditLog.getInstance(context)
        auditLog.clear()
    }

    @Test
    fun lockdownUsbAndAdbUsesAdbKillAndUsbNoneCommands() = runTest(dispatcher) {
        val root = RecordingRoot()
        val manager = manager(root)

        val result = manager.lockdownUsbAndAdbAsync()

        assertEquals(5, result.length())
        assertEquals(
            listOf(
                "settings put global adb_enabled 0",
                "setprop persist.adb.tcp.port -1",
                "rm -f /data/misc/adb/adb_keys",
                "svc usb setFunctions none",
                "cmd notification set_dnd priority"
            ),
            root.commands
        )
    }

    @Test
    fun airplaneLockWithForcedRadiosOffRestoresProtectedAirplaneStateAndDisablesWifiCellular() = runTest(dispatcher) {
        val root = RecordingRoot()
        val manager = manager(root)

        manager.enforceAirplaneLockAndNetworkRadiosOffAsync("test", airplaneModeOn = false, forceNetworkRadiosOff = true)

        assertEquals(
            listOf(
                "settings put global airplane_mode_on 0",
                "cmd connectivity airplane-mode disable",
                "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state false",
                "svc wifi disable",
                "svc data disable",
                "cmd phone data disable"
            ),
            root.commands
        )
    }

    @Test
    fun blockUsbDataNowUsesPersistentUsbAndAdbControls() = runTest(dispatcher) {
        val root = RecordingRoot()
        val manager = manager(root)

        val result = manager.blockUsbDataNowAsync("manual")

        assertTrue(result.getBoolean("ok"))
        assertEquals(
            "setprop sys.usb.config none; setprop persist.sys.usb.config none; setprop persist.adb.tcp.port -1; settings put global adb_enabled 0; svc usb setFunctions none",
            root.commands.single()
        )
    }

    private fun manager(root: RecordingRoot): RadioAndUsbHardeningManager =
        RadioAndUsbHardeningManager(
            context = context,
            auditLog = auditLog,
            rootExecutor = root,
            ioDispatcher = dispatcher
        )

    private class RecordingRoot : RadioAndUsbHardeningManager.RootExecutor {
        val commands = mutableListOf<String>()
        override fun exec(command: String): RadioAndUsbHardeningManager.RootCommandOutput {
            commands += command
            return RadioAndUsbHardeningManager.RootCommandOutput(success = true)
        }
    }

}
