package com.borderprivacy.security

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
class SensorLockManagerTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private lateinit var auditLog: AuditLog
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        auditLog = AuditLog.getInstance(context)
        auditLog.clear()
    }

    @Test
    fun lockCameraAppliesDpmAndLibsuAppOps() = runTest(dispatcher) {
        val root = RecordingRoot()
        val dpm = RecordingDpm()
        val manager = manager(
            root = root,
            dpm = dpm,
            packages = mapOf(android.Manifest.permission.CAMERA to listOf("com.example.camera"))
        )

        val result = manager.lockCameraAsync()

        assertTrue(result.getBoolean("locked"))
        assertEquals(
            listOf(
                "cmd sensor_privacy enable 0 camera",
                "settings put global camera_disabled 1",
                "appops set --user 0 'com.example.camera' CAMERA deny",
                "appops write-settings"
            ),
            root.commands
        )
        assertEquals(listOf("add:no_camera", "camera:true"), dpm.events)
        assertAuditContains("camera locked")
    }

    @Test
    fun lockMicrophoneAppliesMicrophoneRestrictionAndRecordAudioAppOps() = runTest(dispatcher) {
        val root = RecordingRoot()
        val dpm = RecordingDpm()
        val manager = manager(
            root = root,
            dpm = dpm,
            packages = mapOf(android.Manifest.permission.RECORD_AUDIO to listOf("com.example.recorder"))
        )

        val result = manager.lockMicrophoneAsync()

        assertTrue(result.getBoolean("locked"))
        assertEquals(
            listOf(
                "cmd sensor_privacy enable 0 microphone",
                "settings put global microphone_mute_state 1",
                "appops set --user 0 'com.example.recorder' RECORD_AUDIO deny",
                "appops write-settings"
            ),
            root.commands
        )
        assertEquals(listOf("add:disallow_microphone_toggle"), dpm.events)
    }

    @Test
    fun lockMotionSensorsUsesSensorsOffAndProtectedMotionAppOps() = runTest(dispatcher) {
        val root = RecordingRoot()
        val manager = manager(
            root = root,
            packages = mapOf(
                android.Manifest.permission.BODY_SENSORS to listOf("com.example.health"),
                "android.permission.ACTIVITY_RECOGNITION" to listOf("com.example.fitness")
            )
        )

        val result = manager.lockMotionSensorsAsync()

        assertTrue(result.getBoolean("locked"))
        assertTrue(root.commands.contains("settings put global sensors_off 1"))
        assertTrue(root.commands.contains("settings put secure sensors_off 1"))
        assertTrue(root.commands.contains("appops set --user 0 'com.example.health' BODY_SENSORS deny"))
        assertTrue(root.commands.contains("appops set --user 0 'com.example.fitness' ACTIVITY_RECOGNITION deny"))
    }

    private fun manager(
        root: RecordingRoot,
        dpm: RecordingDpm = RecordingDpm(),
        packages: Map<String, List<String>>
    ): SensorLockManager =
        SensorLockManager(
            context = context,
            auditLog = auditLog,
            rootExecutor = root,
            packageSource = FakePackageSource(packages),
            dpmController = dpm,
            ioDispatcher = dispatcher
        )

    private fun assertAuditContains(value: String) {
        assertFalse(auditLog.tail().isEmpty())
        assertTrue(auditLog.tail().any { it.contains(value) })
    }

    private class RecordingRoot : SensorLockManager.RootExecutor {
        val commands = mutableListOf<String>()

        override fun exec(command: String): SensorLockManager.RootCommandOutput {
            commands += command
            return SensorLockManager.RootCommandOutput(isSuccess = true)
        }
    }

    private class FakePackageSource(
        private val values: Map<String, List<String>>
    ) : SensorLockManager.PackagePermissionSource {
        override fun packagesRequesting(permission: String, ownPackage: String): List<String> =
            values[permission].orEmpty()
    }

    private class RecordingDpm : SensorLockManager.DpmController {
        val events = mutableListOf<String>()

        override fun addUserRestriction(restriction: String): Boolean {
            events += "add:$restriction"
            return true
        }

        override fun clearUserRestriction(restriction: String): Boolean {
            events += "clear:$restriction"
            return true
        }

        override fun setCameraDisabled(disabled: Boolean): Boolean {
            events += "camera:$disabled"
            return true
        }
    }
}
