package com.borderprivacy.security

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Build
import android.os.IBinder
import com.borderprivacy.security.orchestration.LockdownOrchestrator
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlin.math.max
import kotlin.math.sqrt

class KineticWatchdogService : Service(), SensorEventListener {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var auditLog: AuditLog
    private lateinit var bootDefenseManager: BootDefenseManager
    private var sensorManager: SensorManager? = null

    private val gravityEstimate = FloatArray(3)
    private var gravityInitialized = false
    private var lastGyroMagnitude = 0.0
    private var lastGyroTimestampNanos = 0L
    private var lastChaoticRotationMs = 0L
    private var lastFreefallMs = 0L
    private var lastTriggerMs = 0L

    override fun onCreate() {
        super.onCreate()
        auditLog = AuditLog.getInstance(this)
        bootDefenseManager = BootDefenseManager(this)
        startForeground(NOTIFICATION_ID, buildNotification("Kinetic security monitor active"))
        registerSensors()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        auditLog.write(AuditEvent.info(FEATURE, "Kinetic watchdog service start requested"))
        if (intent?.action == ACTION_MOCK_KINETIC_SNATCH) {
            simulateKineticSnatch()
        }
        return START_STICKY
    }

    override fun onDestroy() {
        sensorManager?.unregisterListener(this)
        serviceScope.cancel()
        auditLog.write(AuditEvent.info(FEATURE, "Kinetic watchdog service stopped"))
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) = Unit

    override fun onSensorChanged(event: SensorEvent) {
        when (event.sensor.type) {
            Sensor.TYPE_ACCELEROMETER -> evaluateAcceleration(event.values, event.timestamp)
            Sensor.TYPE_GYROSCOPE -> evaluateRotation(event.values, event.timestamp)
        }
    }

    private fun registerSensors() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            checkSelfPermission(Manifest.permission.ACTIVITY_RECOGNITION) != PackageManager.PERMISSION_GRANTED
        ) {
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "Kinetic watchdog denied: ACTIVITY_RECOGNITION permission unavailable"))
            stopSelf()
            return
        }

        val manager = getSystemService(Context.SENSOR_SERVICE) as SensorManager
        val accelerometer = manager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
        val gyroscope = manager.getDefaultSensor(Sensor.TYPE_GYROSCOPE)

        if (accelerometer == null || gyroscope == null) {
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "Kinetic watchdog unavailable: required inertial sensors absent"))
            stopSelf()
            return
        }

        manager.registerListener(this, accelerometer, SensorManager.SENSOR_DELAY_GAME)
        manager.registerListener(this, gyroscope, SensorManager.SENSOR_DELAY_GAME)
        sensorManager = manager
        auditLog.write(AuditEvent.info(FEATURE, "Kinetic watchdog registered accelerometer and gyroscope listeners"))
    }

    private fun evaluateAcceleration(values: FloatArray, timestampNanos: Long) {
        val nowMs = nanosToMillis(timestampNanos)
        val accelerationMagnitude = magnitude(values)

        if (accelerationMagnitude <= FREEFALL_THRESHOLD_METERS_PER_SECOND_SQUARED) {
            lastFreefallMs = nowMs
            auditLog.write(AuditEvent.info(FEATURE, "Kinetic freefall observation recorded; impact classifier suppressed temporarily"))
            return
        }

        updateGravityEstimate(values)
        val linearAcceleration = floatArrayOf(
            values[0] - gravityEstimate[0],
            values[1] - gravityEstimate[1],
            values[2] - gravityEstimate[2]
        )
        val linearMagnitude = magnitude(linearAcceleration)
        val lateralMagnitude = perpendicularMagnitude(linearAcceleration, gravityEstimate)

        val recentFreefall = nowMs - lastFreefallMs <= FREEFALL_SUPPRESSION_WINDOW_MILLIS
        val recentChaoticRotation = nowMs - lastChaoticRotationMs <= SENSOR_CORRELATION_WINDOW_MILLIS
        val forcefulLateralSnatch =
            accelerationMagnitude >= VIOLENT_SPIKE_METERS_PER_SECOND_SQUARED &&
                linearMagnitude >= LINEAR_ACCELERATION_THRESHOLD_METERS_PER_SECOND_SQUARED &&
                lateralMagnitude >= LATERAL_ACCELERATION_THRESHOLD_METERS_PER_SECOND_SQUARED

        if (forcefulLateralSnatch && recentChaoticRotation && !recentFreefall) {
            triggerLockdown(
                "forceful lateral acceleration=${format(linearMagnitude)}m/s^2 " +
                    "lateral=${format(lateralMagnitude)}m/s^2 rotationWindowMs=${nowMs - lastChaoticRotationMs}"
            )
        } else if (forcefulLateralSnatch && recentFreefall) {
            auditLog.write(AuditEvent.warning(FEATURE, "Kinetic impact suppressed: freefall preceded acceleration spike"))
        }
    }

    private fun evaluateRotation(values: FloatArray, timestampNanos: Long) {
        val nowMs = nanosToMillis(timestampNanos)
        val gyroMagnitude = magnitude(values)
        val deltaSeconds = if (lastGyroTimestampNanos > 0L) {
            max((timestampNanos - lastGyroTimestampNanos) / NANOS_PER_SECOND, MIN_DELTA_SECONDS)
        } else {
            MIN_DELTA_SECONDS
        }
        val angularJerk = kotlin.math.abs(gyroMagnitude - lastGyroMagnitude) / deltaSeconds

        if (gyroMagnitude >= CHAOTIC_ROTATION_RADIANS_PER_SECOND ||
            angularJerk >= ANGULAR_JERK_RADIANS_PER_SECOND_SQUARED
        ) {
            lastChaoticRotationMs = nowMs
        }

        lastGyroMagnitude = gyroMagnitude
        lastGyroTimestampNanos = timestampNanos
    }

    private fun updateGravityEstimate(values: FloatArray) {
        if (!gravityInitialized) {
            gravityEstimate[0] = values[0]
            gravityEstimate[1] = values[1]
            gravityEstimate[2] = values[2]
            gravityInitialized = true
            return
        }
        gravityEstimate[0] = LOW_PASS_ALPHA * gravityEstimate[0] + (1f - LOW_PASS_ALPHA) * values[0]
        gravityEstimate[1] = LOW_PASS_ALPHA * gravityEstimate[1] + (1f - LOW_PASS_ALPHA) * values[1]
        gravityEstimate[2] = LOW_PASS_ALPHA * gravityEstimate[2] + (1f - LOW_PASS_ALPHA) * values[2]
    }

    private fun perpendicularMagnitude(vector: FloatArray, basis: FloatArray): Double {
        val basisMagnitude = magnitude(basis)
        if (basisMagnitude <= 0.001) return magnitude(vector)
        val dot = vector[0] * basis[0] + vector[1] * basis[1] + vector[2] * basis[2]
        val parallelMagnitude = kotlin.math.abs(dot / basisMagnitude)
        val totalMagnitude = magnitude(vector)
        return sqrt(max(0.0, totalMagnitude * totalMagnitude - parallelMagnitude * parallelMagnitude))
    }

    private fun triggerLockdown(reason: String) {
        val now = System.currentTimeMillis()
        if (now - lastTriggerMs < TRIGGER_COOLDOWN_MILLIS) {
            auditLog.write(AuditEvent.warning(FEATURE, "Duplicate kinetic security trigger suppressed: $reason"))
            return
        }
        lastTriggerMs = now
        auditLog.write(AuditEvent.critical(FEATURE, "Kinetic snatch signature detected: $reason"))
        if (RootCommandExecutor.isDryRunActive) {
            auditLog.write(AuditEvent.info(FEATURE, "Dry-run kinetic snatch trigger bypassed BFU arming"))
            android.util.Log.i("SentinelDiagnostics", "Mock kinetic snatch reached trigger threshold")
            return
        }
        serviceScope.launch {
            LockdownOrchestrator(this@KineticWatchdogService, auditLog)
                .executeAbsoluteLockdown()
        }
    }

    private fun simulateKineticSnatch() {
        lastChaoticRotationMs = System.currentTimeMillis()
        auditLog.write(AuditEvent.info(FEATURE, "Mock high-G kinetic snatch metrics injected"))
        triggerLockdown("diagnostic mock high-G acceleration=32.00m/s^2 lateral=18.00m/s^2")
    }

    private fun buildNotification(contentText: String): Notification {
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            notificationManager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Kinetic Security Monitor",
                    NotificationManager.IMPORTANCE_LOW
                )
            )
        }
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Physical Security Monitor")
            .setContentText(contentText)
            .setOngoing(true)
            .build()
    }

    private fun magnitude(values: FloatArray): Double =
        sqrt(
            values[0].toDouble() * values[0].toDouble() +
                values[1].toDouble() * values[1].toDouble() +
                values[2].toDouble() * values[2].toDouble()
        )

    private fun nanosToMillis(nanos: Long): Long = nanos / 1_000_000L

    private fun format(value: Double): String = "%.2f".format(value)

    companion object {
        const val ACTION_MOCK_KINETIC_SNATCH = "com.borderprivacy.security.action.MOCK_KINETIC_SNATCH"
        private const val FEATURE = "kinetic_watchdog"
        private const val CHANNEL_ID = "kinetic_watchdog"
        private const val NOTIFICATION_ID = 4208
        private const val LOW_PASS_ALPHA = 0.82f
        private const val NANOS_PER_SECOND = 1_000_000_000.0
        private const val MIN_DELTA_SECONDS = 0.001
        private const val VIOLENT_SPIKE_METERS_PER_SECOND_SQUARED = 29.4
        private const val LINEAR_ACCELERATION_THRESHOLD_METERS_PER_SECOND_SQUARED = 18.0
        private const val LATERAL_ACCELERATION_THRESHOLD_METERS_PER_SECOND_SQUARED = 15.0
        private const val FREEFALL_THRESHOLD_METERS_PER_SECOND_SQUARED = 2.5
        private const val CHAOTIC_ROTATION_RADIANS_PER_SECOND = 8.0
        private const val ANGULAR_JERK_RADIANS_PER_SECOND_SQUARED = 40.0
        private const val SENSOR_CORRELATION_WINDOW_MILLIS = 250L
        private const val FREEFALL_SUPPRESSION_WINDOW_MILLIS = 900L
        private const val TRIGGER_COOLDOWN_MILLIS = 30_000L
    }
}
