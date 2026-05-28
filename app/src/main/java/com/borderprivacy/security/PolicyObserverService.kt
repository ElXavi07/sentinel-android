package com.borderprivacy.security

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.IBinder
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class PolicyObserverService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var stateCoordinator: FortressStateCoordinator
    private lateinit var hal: HardwareAbstractionLayer
    private lateinit var auditLog: AuditLog
    private var currentState = FortressMode(false, false, false)
    private var prefListener: android.content.SharedPreferences.OnSharedPreferenceChangeListener? = null

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    if (currentState.usbSealEnabled) {
                        scope.launch {
                            auditLog.write(AuditEvent.info(FEATURE, "SCREEN_OFF observed; sealing USB gadget"))
                            hal.sealDataPipeline()
                        }
                    }
                }
                Intent.ACTION_USER_PRESENT -> {
                    if (currentState.usbSealEnabled) {
                        scope.launch {
                            auditLog.write(AuditEvent.info(FEATURE, "USER_PRESENT observed; restoring USB gadget"))
                            hal.restoreUsbData()
                        }
                    }
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        auditLog = AuditLog.getInstance(this)
        stateCoordinator = FortressStateCoordinator(this)
        hal = HardwareAbstractionLayer(this)
        currentState = stateCoordinator.current()
        startForeground(NOTIFICATION_ID, notification())
        registerReceiver(
            screenReceiver,
            IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_USER_PRESENT)
            }
        )
        prefListener = stateCoordinator.observe { currentState = it }
        auditLog.write(AuditEvent.info(FEATURE, "Policy observer service started"))
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(screenReceiver) }
        prefListener?.let { stateCoordinator.stopObserving(it) }
        scope.cancel()
        auditLog.write(AuditEvent.info(FEATURE, "Policy observer service stopped"))
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        currentState = stateCoordinator.current()
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun notification(): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Policy Observer", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            Notification.Builder(this)
        }
        return builder
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Sentinel policy observer")
            .setContentText("Fortress policies active")
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val FEATURE = "policy_observer_service"
        private const val CHANNEL_ID = "sentinel_policy_observer"
        private const val NOTIFICATION_ID = 4301
    }
}
