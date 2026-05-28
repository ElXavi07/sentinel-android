package com.borderprivacy.security

import android.content.Context
import android.content.SharedPreferences

data class FortressMode(
    val usbSealEnabled: Boolean,
    val networkLockEnabled: Boolean,
    val shutdownAuthEnabled: Boolean
)

class FortressStateCoordinator(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)

    fun current(): FortressMode =
        FortressMode(
            usbSealEnabled = prefs.getBoolean(PREF_USB_SEAL, false),
            networkLockEnabled = prefs.getBoolean(PREF_NETWORK_LOCK, false),
            shutdownAuthEnabled = prefs.getBoolean(PREF_SHUTDOWN_AUTH, false)
        )

    fun update(mode: FortressMode) {
        prefs.edit()
            .putBoolean(PREF_USB_SEAL, mode.usbSealEnabled)
            .putBoolean(PREF_NETWORK_LOCK, mode.networkLockEnabled)
            .putBoolean(PREF_SHUTDOWN_AUTH, mode.shutdownAuthEnabled)
            .apply()
    }

    fun observe(listener: (FortressMode) -> Unit): SharedPreferences.OnSharedPreferenceChangeListener {
        val prefListener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == PREF_USB_SEAL || key == PREF_NETWORK_LOCK || key == PREF_SHUTDOWN_AUTH) {
                listener(current())
            }
        }
        prefs.registerOnSharedPreferenceChangeListener(prefListener)
        return prefListener
    }

    fun stopObserving(listener: SharedPreferences.OnSharedPreferenceChangeListener) {
        prefs.unregisterOnSharedPreferenceChangeListener(listener)
    }

    companion object {
        const val PREF_USB_SEAL = "fortress_usb_seal_enabled"
        const val PREF_NETWORK_LOCK = "fortress_network_lock_enabled"
        const val PREF_SHUTDOWN_AUTH = "fortress_shutdown_auth_enabled"
    }
}
