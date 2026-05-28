package com.borderprivacy.security.onboarding

import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class OnboardingManagerTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private lateinit var auditLog: AuditLog
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        auditLog = AuditLog.getInstance(context)
        auditLog.clear()
    }

    @Test
    fun enrollDeviceOwnerReturnsAccountsExistAndDoesNotRunDpmWhenAccountsArePresent() = runTest(dispatcher) {
        val root = FakeRootExecutor(rootAvailable = true)
        val manager = manager(
            accountNames = listOf("owner@example.com", "work@example.com"),
            root = root
        )

        val result = manager.enrollDeviceOwner()

        assertEquals(
            OnboardingResult.AccountsExist(listOf("owner@example.com", "work@example.com")),
            result
        )
        assertTrue(root.commands.isEmpty())
        assertAuditContains("remove accounts first")
    }

    @Test
    fun enrollDeviceOwnerReturnsRootDeniedWhenLibsuCannotAcquireRoot() = runTest(dispatcher) {
        val root = FakeRootExecutor(rootAvailable = false)
        val manager = manager(accountNames = emptyList(), root = root)

        val result = manager.enrollDeviceOwner()

        assertSame(OnboardingResult.RootDenied, result)
        assertTrue(root.commands.isEmpty())
        assertAuditContains("root shell denied")
    }

    @Test
    fun enrollDeviceOwnerReturnsDpmFailureWithStderrWhenCommandFails() = runTest(dispatcher) {
        val root = FakeRootExecutor(
            rootAvailable = true,
            nextResult = OnboardingManager.RootCommandResult(
                isSuccess = false,
                err = listOf("Not allowed to set the device owner because there are already several users")
            )
        )
        val manager = manager(accountNames = emptyList(), root = root)

        val result = manager.enrollDeviceOwner()

        assertEquals(
            OnboardingResult.DpmFailure(
                "Not allowed to set the device owner because there are already several users"
            ),
            result
        )
        assertEquals(listOf(OnboardingManager.DPM_COMMAND), root.commands)
        assertAuditContains("DPM command failed")
    }

    @Test
    fun enrollDeviceOwnerReturnsSuccessWhenDpmCommandSucceeds() = runTest(dispatcher) {
        val root = FakeRootExecutor(rootAvailable = true)
        val manager = manager(accountNames = emptyList(), root = root)

        val result = manager.enrollDeviceOwner()

        assertSame(OnboardingResult.Success, result)
        assertEquals(listOf(OnboardingManager.DPM_COMMAND), root.commands)
        assertAuditContains("Device Owner enrollment succeeded")
    }

    @Test
    fun batteryWhitelistIntentTargetsCurrentPackage() {
        val manager = manager(accountNames = emptyList(), root = FakeRootExecutor(rootAvailable = true))

        val intent = manager.batteryWhitelistIntent()

        assertEquals(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, intent.action)
        assertEquals("package:${context.packageName}", intent.data.toString())
    }

    private fun manager(
        accountNames: List<String>,
        root: FakeRootExecutor
    ): OnboardingManager =
        OnboardingManager(
            context = context,
            auditLog = auditLog,
            accountProvider = FakeAccountProvider(accountNames),
            rootExecutor = root,
            ioDispatcher = dispatcher
        )

    private fun assertAuditContains(value: String) {
        assertFalse(auditLog.tail().isEmpty())
        assertTrue(auditLog.tail().any { line -> line.contains(value) })
    }

    private class FakeAccountProvider(
        private val names: List<String>
    ) : OnboardingManager.AccountProvider {
        override fun accountNames(): List<String> = names
    }

    private class FakeRootExecutor(
        private val rootAvailable: Boolean,
        private val nextResult: OnboardingManager.RootCommandResult =
            OnboardingManager.RootCommandResult(isSuccess = true)
    ) : OnboardingManager.RootExecutor {
        val commands = mutableListOf<String>()

        override fun isRootAvailable(): Boolean = rootAvailable

        override fun exec(command: String): OnboardingManager.RootCommandResult {
            commands += command
            return nextResult
        }
    }
}
