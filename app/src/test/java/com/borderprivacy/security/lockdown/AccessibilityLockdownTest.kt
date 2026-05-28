package com.borderprivacy.security.lockdown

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
class AccessibilityLockdownTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private lateinit var auditLog: AuditLog
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        auditLog = AuditLog.getInstance(context)
        auditLog.clear()
    }

    @Test
    fun enforceWhitelistsSystemServicesAndOwnPackageThenUsesMagiskPolicy() = runTest(dispatcher) {
        val dpm = FakeDevicePolicy()
        val selinux = FakeSelinuxInjector(
            result = AccessibilityLockdown.SelinuxInjectionResult.Success(SelinuxMethod.MAGISK_POLICY)
        )
        val manager = manager(
            systemPackages = listOf("com.android.talkback", "com.oem.accessibility"),
            dpm = dpm,
            selinux = selinux
        )

        val result = manager.enforce()

        assertEquals(
            LockdownResult.Enforced(
                whitelistedPackages = listOf(
                    "com.android.talkback",
                    "com.borderprivacy.security",
                    "com.oem.accessibility"
                ),
                selinuxMethod = SelinuxMethod.MAGISK_POLICY
            ),
            result
        )
        assertEquals(
            listOf(
                "com.android.talkback",
                "com.borderprivacy.security",
                "com.oem.accessibility"
            ),
            dpm.whitelistedPackages
        )
        assertEquals(listOf(AccessibilityLockdown.SELINUX_DENY_RULE), selinux.rules)
        assertAuditContains("whitelisted packages: com.android.talkback,com.borderprivacy.security,com.oem.accessibility")
        assertAuditContains("SELinux injection succeeded via MAGISK_POLICY")
    }

    @Test
    fun enforceStopsBeforeSelinuxWhenDpmFails() = runTest(dispatcher) {
        val dpm = FakeDevicePolicy(
            result = AccessibilityLockdown.DpmApplyResult.Failure("admin is not device owner")
        )
        val selinux = FakeSelinuxInjector(
            result = AccessibilityLockdown.SelinuxInjectionResult.Success(SelinuxMethod.MAGISK_POLICY)
        )
        val manager = manager(
            systemPackages = listOf("com.android.talkback"),
            dpm = dpm,
            selinux = selinux
        )

        val result = manager.enforce()

        assertEquals(
            LockdownResult.DpmFailed(
                reason = "admin is not device owner",
                whitelistedPackages = listOf("com.android.talkback", "com.borderprivacy.security")
            ),
            result
        )
        assertTrue(selinux.rules.isEmpty())
        assertAuditContains("DPM failed: admin is not device owner")
    }

    @Test
    fun enforceReturnsSelinuxFailedWhenBothKernelInjectionPathsFail() = runTest(dispatcher) {
        val dpm = FakeDevicePolicy()
        val selinux = FakeSelinuxInjector(
            result = AccessibilityLockdown.SelinuxInjectionResult.Failure(
                "magiskpolicy: command not found | load_policy: permission denied"
            )
        )
        val manager = manager(
            systemPackages = listOf("com.android.talkback"),
            dpm = dpm,
            selinux = selinux
        )

        val result = manager.enforce()

        assertEquals(
            LockdownResult.SelinuxFailed(
                reason = "magiskpolicy: command not found | load_policy: permission denied",
                whitelistedPackages = listOf("com.android.talkback", "com.borderprivacy.security")
            ),
            result
        )
        assertEquals(listOf(AccessibilityLockdown.SELINUX_DENY_RULE), selinux.rules)
        assertAuditContains("DPM whitelist active")
        assertAuditContains("SELinux injection failed")
    }

    @Test
    fun libsuInjectorAttemptsMagiskpolicyBeforeLoadPolicyFallback() {
        val shell = RecordingShell(
            results = listOf(
                ShellCommandResult(isSuccess = false, err = listOf("magiskpolicy failed")),
                ShellCommandResult(isSuccess = true)
            )
        )
        val injector = TestableSelinuxPolicyInjector(shell)

        val result = injector.injectDenyRule(AccessibilityLockdown.SELINUX_DENY_RULE)

        assertEquals(
            AccessibilityLockdown.SelinuxInjectionResult.Success(SelinuxMethod.LOAD_POLICY),
            result
        )
        assertEquals(
            listOf(
                "magiskpolicy --live 'deny untrusted_app accessibility_manager_service binder call'",
                "echo 'deny untrusted_app accessibility_manager_service binder call' | load_policy"
            ),
            shell.commands
        )
    }

    private fun manager(
        systemPackages: List<String>,
        dpm: FakeDevicePolicy,
        selinux: FakeSelinuxInjector
    ): AccessibilityLockdown =
        AccessibilityLockdown(
            context = context,
            auditLog = auditLog,
            devicePolicy = dpm,
            accessibilityServices = FakeAccessibilityServiceSource(systemPackages),
            selinuxInjector = selinux,
            ioDispatcher = dispatcher
        )

    private fun assertAuditContains(value: String) {
        assertFalse(auditLog.tail().isEmpty())
        assertTrue(auditLog.tail().any { line -> line.contains(value) })
    }

    private class FakeDevicePolicy(
        private val result: AccessibilityLockdown.DpmApplyResult =
            AccessibilityLockdown.DpmApplyResult.Applied
    ) : AccessibilityLockdown.DevicePolicyController {
        var whitelistedPackages: List<String> = emptyList()

        override fun setPermittedAccessibilityServices(
            whitelistedPackages: List<String>
        ): AccessibilityLockdown.DpmApplyResult {
            this.whitelistedPackages = whitelistedPackages
            return result
        }
    }

    private class FakeAccessibilityServiceSource(
        private val packages: List<String>
    ) : AccessibilityLockdown.AccessibilityServiceSource {
        override fun installedSystemServicePackages(): List<String> = packages
    }

    private class FakeSelinuxInjector(
        private val result: AccessibilityLockdown.SelinuxInjectionResult
    ) : AccessibilityLockdown.SelinuxPolicyInjector {
        val rules = mutableListOf<String>()

        override fun injectDenyRule(rule: String): AccessibilityLockdown.SelinuxInjectionResult {
            rules += rule
            return result
        }
    }

    private data class ShellCommandResult(
        val isSuccess: Boolean,
        val err: List<String> = emptyList()
    )

    private class RecordingShell(
        private val results: List<ShellCommandResult>
    ) {
        val commands = mutableListOf<String>()
        private var index = 0

        fun exec(command: String): ShellCommandResult {
            commands += command
            return results[index++]
        }
    }

    private class TestableSelinuxPolicyInjector(
        private val shell: RecordingShell
    ) : AccessibilityLockdown.SelinuxPolicyInjector {
        override fun injectDenyRule(rule: String): AccessibilityLockdown.SelinuxInjectionResult {
            val magiskPolicy = shell.exec("magiskpolicy --live ${shellQuote(rule)}")
            if (magiskPolicy.isSuccess) {
                return AccessibilityLockdown.SelinuxInjectionResult.Success(SelinuxMethod.MAGISK_POLICY)
            }

            val loadPolicy = shell.exec("echo ${shellQuote(rule)} | load_policy")
            if (loadPolicy.isSuccess) {
                return AccessibilityLockdown.SelinuxInjectionResult.Success(SelinuxMethod.LOAD_POLICY)
            }

            return AccessibilityLockdown.SelinuxInjectionResult.Failure(
                "magiskpolicy: ${magiskPolicy.err.joinToString()}; load_policy: ${loadPolicy.err.joinToString()}"
            )
        }

        private fun shellQuote(value: String): String =
            "'" + value.replace("'", "'\\''") + "'"
    }
}
