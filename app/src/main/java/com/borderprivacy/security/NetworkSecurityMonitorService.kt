package com.borderprivacy.security

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.IBinder
import android.telephony.CellInfo
import android.telephony.NetworkRegistrationInfo
import android.telephony.ServiceState
import android.telephony.TelephonyCallback
import android.telephony.TelephonyManager
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.lang.reflect.Method

class NetworkSecurityMonitorService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var auditLog: AuditLog
    private lateinit var bootDefenseManager: BootDefenseManager
    private var telephonyManager: TelephonyManager? = null
    private var cellularCallback: CellularSecurityCallback? = null

    @Volatile
    private var lastNetworkType: Int = TelephonyManager.NETWORK_TYPE_UNKNOWN

    @Volatile
    private var lastLockTimestamp: Long = 0L

    override fun onCreate() {
        super.onCreate()
        auditLog = AuditLog.getInstance(this)
        bootDefenseManager = BootDefenseManager(this)
        startForeground(NOTIFICATION_ID, buildNotification("Cellular security monitor active"))
        registerTelephonyMonitor()
    }

    override fun onDestroy() {
        unregisterTelephonyMonitor()
        serviceScope.cancel()
        auditLog.write(AuditEvent.info(FEATURE, "Cellular security monitor service stopped"))
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        auditLog.write(AuditEvent.info(FEATURE, "Cellular security monitor service start requested"))
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    @SuppressLint("MissingPermission")
    private fun registerTelephonyMonitor() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            auditLog.write(AuditEvent.warning(FEATURE, "Cellular security monitor requires API 31 or later"))
            stopSelf()
            return
        }

        if (checkSelfPermission(Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) {
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "Cellular security monitor denied: READ_PHONE_STATE permission unavailable"))
            stopSelf()
            return
        }
        if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "Cellular security monitor denied: ACCESS_FINE_LOCATION permission unavailable"))
            stopSelf()
            return
        }

        val manager = getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
        val callback = CellularSecurityCallback()
        manager.registerTelephonyCallback(mainExecutor, callback)
        telephonyManager = manager
        cellularCallback = callback
        auditLog.write(AuditEvent.info(FEATURE, "Cellular security monitor registered with TelephonyCallback"))
    }

    private fun unregisterTelephonyMonitor() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val manager = telephonyManager
            val callback = cellularCallback
            if (manager != null && callback != null) {
                manager.unregisterTelephonyCallback(callback)
            }
        }
        cellularCallback = null
        telephonyManager = null
    }

    private inner class CellularSecurityCallback :
        TelephonyCallback(),
        TelephonyCallback.CellInfoListener,
        TelephonyCallback.DataConnectionStateListener,
        TelephonyCallback.ServiceStateListener {

        override fun onCellInfoChanged(cellInfo: MutableList<CellInfo>) {
            val registeredCells = cellInfo.count { it.isRegistered }
            auditLog.write(
                AuditEvent.info(
                    FEATURE,
                    "Cellular topology update received: registeredCells=$registeredCells totalCells=${cellInfo.size}"
                )
            )
        }

        override fun onDataConnectionStateChanged(state: Int, networkType: Int) {
            evaluateNetworkType("data_connection_state", networkType)
        }

        override fun onServiceStateChanged(serviceState: ServiceState) {
            val registrationInfos = readRegistrationInfos(serviceState)
            if (registrationInfos.isEmpty()) {
                evaluateCipheringIndicator("service_state", serviceState)
                return
            }

            registrationInfos.forEach { registrationInfo ->
                evaluateNetworkType("network_registration_info", registrationInfo.accessNetworkTechnology)
                evaluateCipheringIndicator("network_registration_info", registrationInfo)
            }
        }
    }

    private fun evaluateNetworkType(source: String, networkType: Int) {
        val previousType = lastNetworkType
        lastNetworkType = networkType

        if (isLegacyTwoG(networkType) && previousType != TelephonyManager.NETWORK_TYPE_UNKNOWN && !isLegacyTwoG(previousType)) {
            lockApplicationState(
                "Protocol downgrade detected by $source: ${networkTypeName(previousType)} to ${networkTypeName(networkType)}"
            )
        }
    }

    private fun evaluateCipheringIndicator(source: String, carrierState: Any) {
        when (val encrypted = readCipheringIndicator(carrierState)) {
            false -> lockApplicationState("Cellular ciphering indicator disabled by $source")
            true -> auditLog.write(AuditEvent.info(FEATURE, "Cellular ciphering indicator affirmed by $source"))
            null -> auditLog.write(AuditEvent.warning(FEATURE, "Cellular ciphering indicator unavailable from $source"))
        }
    }

    private fun lockApplicationState(reason: String) {
        val now = System.currentTimeMillis()
        if (now - lastLockTimestamp < LOCK_RATE_LIMIT_MILLIS) {
            auditLog.write(AuditEvent.warning(FEATURE, "Duplicate cellular security trigger suppressed: $reason"))
            return
        }
        lastLockTimestamp = now

        auditLog.write(AuditEvent.critical(FEATURE, "Cellular security degradation detected: $reason"))
        serviceScope.launch {
            bootDefenseManager.armBfuUsbLockAsync("cellular security monitor: $reason")
        }
    }

    private fun readRegistrationInfos(serviceState: ServiceState): List<NetworkRegistrationInfo> =
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                serviceState.networkRegistrationInfoList
            } else {
                emptyList()
            }
        }.getOrElse { error ->
            auditLog.write(AuditEvent.warning(FEATURE, "Network registration inspection failed: ${error.message ?: error.javaClass.simpleName}"))
            emptyList()
        }

    private fun readCipheringIndicator(source: Any): Boolean? {
        val methodNames = listOf(
            "isCipheringEnabled",
            "isDataCipheringEnabled",
            "getCipheringIndicator",
            "getDataCipheringIndicator",
            "getVoiceCipheringIndicator"
        )

        for (methodName in methodNames) {
            val method = source.javaClass.methods.firstOrNull { it.name == methodName && it.parameterTypes.isEmpty() }
                ?: source.javaClass.declaredMethods.firstOrNull { it.name == methodName && it.parameterTypes.isEmpty() }
                ?: continue
            val value = invokeCipheringMethod(source, method) ?: continue
            return interpretCipheringValue(value)
        }
        return null
    }

    private fun invokeCipheringMethod(source: Any, method: Method): Any? =
        runCatching {
            method.isAccessible = true
            method.invoke(source)
        }.getOrNull()

    private fun interpretCipheringValue(value: Any): Boolean? =
        when (value) {
            is Boolean -> value
            is Number -> value.toInt() > 0
            is String -> when {
                value.equals("true", ignoreCase = true) || value == "1" -> true
                value.equals("false", ignoreCase = true) || value == "0" -> false
                else -> null
            }
            else -> null
        }

    private fun isLegacyTwoG(networkType: Int): Boolean =
        networkType == TelephonyManager.NETWORK_TYPE_EDGE ||
            networkType == TelephonyManager.NETWORK_TYPE_GPRS

    private fun networkTypeName(networkType: Int): String =
        when (networkType) {
            TelephonyManager.NETWORK_TYPE_GPRS -> "GPRS"
            TelephonyManager.NETWORK_TYPE_EDGE -> "EDGE"
            TelephonyManager.NETWORK_TYPE_UMTS -> "UMTS"
            TelephonyManager.NETWORK_TYPE_CDMA -> "CDMA"
            TelephonyManager.NETWORK_TYPE_EVDO_0 -> "EVDO_0"
            TelephonyManager.NETWORK_TYPE_EVDO_A -> "EVDO_A"
            TelephonyManager.NETWORK_TYPE_1xRTT -> "1xRTT"
            TelephonyManager.NETWORK_TYPE_HSDPA -> "HSDPA"
            TelephonyManager.NETWORK_TYPE_HSUPA -> "HSUPA"
            TelephonyManager.NETWORK_TYPE_HSPA -> "HSPA"
            TelephonyManager.NETWORK_TYPE_IDEN -> "IDEN"
            TelephonyManager.NETWORK_TYPE_EVDO_B -> "EVDO_B"
            TelephonyManager.NETWORK_TYPE_LTE -> "LTE"
            TelephonyManager.NETWORK_TYPE_EHRPD -> "EHRPD"
            TelephonyManager.NETWORK_TYPE_HSPAP -> "HSPAP"
            TelephonyManager.NETWORK_TYPE_GSM -> "GSM"
            TelephonyManager.NETWORK_TYPE_TD_SCDMA -> "TD_SCDMA"
            TelephonyManager.NETWORK_TYPE_IWLAN -> "IWLAN"
            TelephonyManager.NETWORK_TYPE_NR -> "NR"
            else -> "UNKNOWN_$networkType"
        }

    private fun buildNotification(contentText: String): Notification {
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Cellular Security Monitor",
                NotificationManager.IMPORTANCE_LOW
            )
            notificationManager.createNotificationChannel(channel)
        }

        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Network Security Monitor")
            .setContentText(contentText)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val FEATURE = "network_security_monitor"
        private const val CHANNEL_ID = "network_security_monitor"
        private const val NOTIFICATION_ID = 4207
        private const val LOCK_RATE_LIMIT_MILLIS = 10_000L
    }
}
