package com.borderprivacy.security

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.view.Gravity
import android.view.KeyEvent
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class SecurityKeyAuthActivity : Activity() {
    private lateinit var manager: SecurityKeyAuthManager
    private lateinit var title: TextView
    private lateinit var status: TextView
    private lateinit var setupButton: Button
    private lateinit var auditLog: AuditLog
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var challengeIssued = false
    private var registrationIssued = false
    private var verified = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        auditLog = AuditLog.getInstance(this)
        manager = SecurityKeyAuthManager(this)
        setFinishOnTouchOutside(false)
        setContentView(buildPrompt())

        if (!manager.hasRegisteredSecurityKey()) {
            showSetupMode()
            return
        }

        startAssertionFlow()
    }

    private fun showSetupMode() {
        title.text = "First-Time Setup: Register Hardware Key"
        status.text = "No local FIDO2 credential is registered. Tap the setup control and present the NFC hardware key to bind it to this device."
        setupButton.visibility = Button.VISIBLE
        setupButton.setOnClickListener {
            if (registrationIssued) return@setOnClickListener
            registrationIssued = true
            setupButton.isEnabled = false
            status.text = "Dev mode: simulating NFC hardware-key registration."
            manager.registerNewHardwareKey(
                activity = this,
                requestCode = REQ_FIDO_REGISTRATION,
                onSuccess = {
                    runOnUiThread {
                        status.text = "Hardware key registered. Preparing assertion flow."
                        setupButton.isEnabled = true
                        setupButton.visibility = Button.GONE
                        startAssertionFlow()
                    }
                },
                onFailure = { reason ->
                    runOnUiThread {
                        registrationIssued = false
                        setupButton.isEnabled = true
                        status.text = reason
                        setResult(Activity.RESULT_CANCELED)
                    }
                }
            )
        }
    }

    private fun startAssertionFlow() {
        title.text = "Tap Security Key"
        status.text = "Hold the registered NFC hardware token against the device to authorize application-state restoration."
        setupButton.visibility = Button.GONE
        registrationIssued = false
        challengeIssued = false

        if (!challengeIssued) {
            challengeIssued = true
            status.text = "Dev mode: simulating NFC hardware-key assertion."
            manager.issueAssertionChallenge(
                activity = this,
                requestCode = REQ_FIDO_ASSERTION,
                onSuccess = {
                    runOnUiThread {
                        verified = true
                        status.text = "Security key verified. Application state restored."
                        setResult(Activity.RESULT_OK)
                        finish()
                    }
                },
                onFailure = { reason ->
                    runOnUiThread {
                        challengeIssued = false
                        status.text = reason
                        setResult(Activity.RESULT_CANCELED)
                    }
                }
            )
        }
    }

    override fun onDestroy() {
        manager.disableIsoDepReaderMode(this)
        scope.cancel()
        super.onDestroy()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQ_FIDO_ASSERTION -> handleAssertionResult(resultCode, data)
            REQ_FIDO_REGISTRATION -> handleRegistrationResult(resultCode, data)
        }
    }

    private fun handleAssertionResult(resultCode: Int, data: Intent?) {
        status.text = "Verifying hardware security-key assertion."
        scope.launch {
            when (val result = manager.verifyAssertionAndDisarm(resultCode, data)) {
                SecurityKeyAuthResult.VerificationSucceeded -> {
                    verified = true
                    status.text = "Security key verified. Application state restored."
                    setResult(Activity.RESULT_OK)
                    finish()
                }
                is SecurityKeyAuthResult.VerificationFailed -> {
                    status.text = result.reason
                    setResult(Activity.RESULT_CANCELED)
                    challengeIssued = false
                }
                SecurityKeyAuthResult.ChallengeIssued -> {
                    status.text = "Security key challenge issued."
                }
            }
        }
    }

    private fun handleRegistrationResult(resultCode: Int, data: Intent?) {
        status.text = "Saving hardware security-key credential."
        scope.launch {
            when (val result = manager.completeHardwareKeyRegistration(resultCode, data)) {
                SecurityKeyAuthResult.VerificationSucceeded -> {
                    status.text = "Hardware key registered. Tap the same security key to unlock."
                    setupButton.isEnabled = true
                    setupButton.visibility = Button.GONE
                    manager.disableIsoDepReaderMode(this@SecurityKeyAuthActivity)
                    startAssertionFlow()
                }
                is SecurityKeyAuthResult.VerificationFailed -> {
                    registrationIssued = false
                    setupButton.isEnabled = true
                    setupButton.visibility = Button.VISIBLE
                    status.text = result.reason
                    setResult(Activity.RESULT_CANCELED)
                }
                SecurityKeyAuthResult.ChallengeIssued -> {
                    status.text = "Hardware key registration challenge issued."
                }
            }
        }
    }

    override fun onBackPressed() {
        auditLog.write(AuditEvent.warning(SecurityKeyAuthManager.FEATURE, "Security-key authentication back navigation suppressed; BFU lockdown remains active"))
        status.text = if (manager.hasRegisteredSecurityKey()) {
            "Tap Security Key"
        } else {
            "First-time setup is required before hardware-key authentication can unlock Sentinel."
        }
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent?): Boolean {
        if (keyCode == KeyEvent.KEYCODE_BACK) {
            onBackPressed()
            return true
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun finish() {
        if (!verified && !isFinishing) {
            auditLog.write(AuditEvent.warning(SecurityKeyAuthManager.FEATURE, "Security-key authentication closure denied before verification"))
            status.text = "Tap Security Key"
            return
        }
        super.finish()
    }

    private fun buildPrompt(): LinearLayout {
        val root = LinearLayout(this)
        root.orientation = LinearLayout.VERTICAL
        root.gravity = Gravity.CENTER
        root.setPadding(40, 40, 40, 40)
        root.setBackgroundColor(0xFF0B0F14.toInt())

        title = TextView(this)
        title.text = "Tap Security Key"
        title.setTextColor(0xFFFFFFFF.toInt())
        title.textSize = 28f
        title.gravity = Gravity.CENTER
        root.addView(title, LinearLayout.LayoutParams(-1, -2))

        status = TextView(this)
        status.text = "Hold the registered NFC hardware token against the device to authorize application-state restoration."
        status.setTextColor(0xFFB0BEC5.toInt())
        status.textSize = 15f
        status.gravity = Gravity.CENTER
        status.setPadding(0, 28, 0, 0)
        root.addView(status, LinearLayout.LayoutParams(-1, -2))

        setupButton = Button(this)
        setupButton.text = "Register Hardware Key"
        setupButton.visibility = Button.GONE
        val buttonParams = LinearLayout.LayoutParams(-1, -2)
        buttonParams.setMargins(0, 36, 0, 0)
        root.addView(setupButton, buttonParams)

        return root
    }

    companion object {
        private const val REQ_FIDO_ASSERTION = 8101
        private const val REQ_FIDO_REGISTRATION = 8102
    }
}
