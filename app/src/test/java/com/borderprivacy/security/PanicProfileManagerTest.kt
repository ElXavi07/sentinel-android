package com.borderprivacy.security

import androidx.test.core.app.ApplicationProvider
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class PanicProfileManagerTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val dispatcher = StandardTestDispatcher()

    @Test
    fun pauseSecondaryUsersStopsOnlyNonOwnerUsers() = runTest(dispatcher) {
        val root = RecordingRoot(
            mutableListOf(
                RadioAndUsbHardeningManager.RootCommandOutput(
                    success = true,
                    stdout = "Users:\n\tUserInfo{0:Owner:13} running\n\tUserInfo{10:User:10} running"
                )
            )
        )
        val manager = PanicProfileManager(
            context = context,
            auditLog = AuditLog.getInstance(context),
            rootExecutor = root,
            ioDispatcher = dispatcher
        )

        manager.pauseSecondaryUsersAndProfilesAsync()

        assertEquals(listOf("pm list users", "am stop-user -f 10"), root.commands)
    }

    private class RecordingRoot(
        private val outputs: MutableList<RadioAndUsbHardeningManager.RootCommandOutput> = mutableListOf()
    ) : PanicProfileManager.RootExecutor {
        val commands = mutableListOf<String>()
        override fun exec(command: String): RadioAndUsbHardeningManager.RootCommandOutput {
            commands += command
            return if (outputs.isEmpty()) {
                RadioAndUsbHardeningManager.RootCommandOutput(success = true)
            } else {
                outputs.removeAt(0)
            }
        }
    }
}
