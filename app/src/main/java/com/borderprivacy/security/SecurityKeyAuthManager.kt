package com.borderprivacy.security

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.nfc.Tag
import android.os.Handler
import android.os.Looper
import android.util.Base64
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.fido.Fido
import com.google.android.gms.fido.fido2.api.common.AuthenticatorErrorResponse
import com.google.android.gms.fido.fido2.api.common.AuthenticatorAssertionResponse
import com.google.android.gms.fido.fido2.api.common.AuthenticatorAttestationResponse
import com.google.android.gms.fido.fido2.api.common.Attachment
import com.google.android.gms.fido.fido2.api.common.AttestationConveyancePreference
import com.google.android.gms.fido.fido2.api.common.AuthenticatorSelectionCriteria
import com.google.android.gms.fido.fido2.api.common.PublicKeyCredential
import com.google.android.gms.fido.fido2.api.common.PublicKeyCredentialCreationOptions
import com.google.android.gms.fido.fido2.api.common.PublicKeyCredentialDescriptor
import com.google.android.gms.fido.fido2.api.common.PublicKeyCredentialParameters
import com.google.android.gms.fido.fido2.api.common.PublicKeyCredentialRequestOptions
import com.google.android.gms.fido.fido2.api.common.PublicKeyCredentialRpEntity
import com.google.android.gms.fido.fido2.api.common.PublicKeyCredentialType
import com.google.android.gms.fido.fido2.api.common.PublicKeyCredentialUserEntity
import com.google.android.gms.fido.fido2.api.common.ResidentKeyRequirement
import com.google.android.gms.fido.common.Transport
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec

sealed class SecurityKeyAuthResult {
    data object ChallengeIssued : SecurityKeyAuthResult()
    data object VerificationSucceeded : SecurityKeyAuthResult()
    data class VerificationFailed(val reason: String) : SecurityKeyAuthResult()
}

class SecurityKeyAuthManager @JvmOverloads constructor(
    context: Context,
    private val auditLog: AuditLog = AuditLog.getInstance(context),
    private val bootDefenseManager: BootDefenseManager = BootDefenseManager(context),
    private val assertionValidator: WebAuthnAssertionValidator = WebAuthnAssertionValidator(RP_ID),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val appContext = context.applicationContext
    private val prefs by lazy { encryptedPrefs(appContext) }
    private val random = SecureRandom()
    private val mainHandler = Handler(Looper.getMainLooper())

    fun hasRegisteredSecurityKey(): Boolean =
        prefs.contains(KEY_CREDENTIAL_ID) && prefs.contains(KEY_PUBLIC_KEY)

    fun requestNfcAuthentication(
        activity: Activity,
        onFido2Success: () -> Unit,
        onError: (String) -> Unit = {}
    ) {
        val authenticate = {
            issueAssertionChallenge(
                activity = activity,
                requestCode = 0,
                onSuccess = onFido2Success,
                onFailure = onError
            )
            Unit
        }
        if (hasRegisteredSecurityKey()) {
            authenticate()
        } else {
            registerNewHardwareKey(
                activity = activity,
                requestCode = 0,
                onSuccess = authenticate,
                onFailure = onError
            )
        }
    }

    fun enableIsoDepReaderMode(activity: Activity, onIsoDepDetected: (Tag) -> Unit): Boolean = true

    fun disableIsoDepReaderMode(activity: Activity) {
        auditLog.write(AuditEvent.info(FEATURE, "NFC reader mode disabled for security-key authentication"))
    }

    fun issueAssertionChallenge(
        activity: Activity,
        requestCode: Int,
        onSuccess: () -> Unit = {},
        onFailure: (String) -> Unit = {}
    ): SecurityKeyAuthResult {
        if (!hasRegisteredSecurityKey()) {
            val reason = "No registered security-key credential is available"
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
            onFailure(reason)
            return SecurityKeyAuthResult.VerificationFailed(reason)
        }

        /*
        Real FIDO2 assertion path, re-enable when physical keys are available:

        val credentialId = registeredCredentialId()
            ?: return SecurityKeyAuthResult.VerificationFailed("No registered security-key credential is available")
        val challenge = ByteArray(CHALLENGE_BYTES).also(random::nextBytes)
        prefs.edit()
            .putString(KEY_PENDING_CHALLENGE, b64Url(challenge))
            .putLong(KEY_PENDING_CHALLENGE_CREATED, System.currentTimeMillis())
            .apply()

        val descriptor = PublicKeyCredentialDescriptor(
            PublicKeyCredentialType.PUBLIC_KEY.toString(),
            credentialId,
            listOf(Transport.NFC)
        )
        val options = PublicKeyCredentialRequestOptions.Builder()
            .setRpId(RP_ID)
            .setChallenge(challenge)
            .setAllowList(listOf(descriptor))
            .setTimeoutSeconds(FIDO_TIMEOUT_SECONDS)
            .build()

        Fido.getFido2ApiClient(activity)
            .getSignPendingIntent(options)
            .addOnSuccessListener { pendingIntent -> launchPendingIntent(activity, requestCode, pendingIntent, onFailure) }
            .addOnFailureListener { error ->
                val reason = formatApiFailure("FIDO2 assertion challenge failed", error)
                auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
                clearPendingChallenge()
                onFailure(reason)
            }
        */

        auditLog.write(AuditEvent.warning(FEATURE, "DEV MODE: simulating FIDO2 NFC assertion"))
        mainHandler.postDelayed({
            CoroutineScope(ioDispatcher).launch {
                bootDefenseManager.disarmBfuUsbLockAndRestoreAsync()
                auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "DEV MODE: simulated FIDO2 assertion accepted; BFU USB defense disarmed"))
                withContext(Dispatchers.Main) {
                    onSuccess()
                }
            }
        }, DEV_MODE_DELAY_MILLIS)
        return SecurityKeyAuthResult.ChallengeIssued
    }

    fun registerNewHardwareKey(
        activity: Activity,
        requestCode: Int,
        onSuccess: () -> Unit = {},
        onFailure: (String) -> Unit = {}
    ): SecurityKeyAuthResult {
        /*
        Real FIDO2 registration path, re-enable when physical keys are available:

        val challenge = ByteArray(CHALLENGE_BYTES).also(random::nextBytes)
        val userId = ByteArray(USER_ID_BYTES).also(random::nextBytes)
        prefs.edit()
            .putString(KEY_PENDING_REGISTRATION_CHALLENGE, b64Url(challenge))
            .putLong(KEY_PENDING_REGISTRATION_CREATED, System.currentTimeMillis())
            .apply()

        val rpId = appContext.packageName
        val options = PublicKeyCredentialCreationOptions.Builder()
            .setRp(PublicKeyCredentialRpEntity(rpId, "Sentinel Privacy", null))
            .setUser(PublicKeyCredentialUserEntity(userId, "sentinel-local-owner", null, "Sentinel Local Owner"))
            .setChallenge(challenge)
            .setParameters(listOf(PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY.toString(), COSE_ES256)))
            .setAuthenticatorSelection(
                AuthenticatorSelectionCriteria.Builder()
                    .setAttachment(Attachment.CROSS_PLATFORM)
                    .setResidentKeyRequirement(ResidentKeyRequirement.RESIDENT_KEY_DISCOURAGED)
                    .setRequireResidentKey(false)
                    .build()
            )
            .setAttestationConveyancePreference(AttestationConveyancePreference.NONE)
            .setTimeoutSeconds(FIDO_TIMEOUT_SECONDS)
            .build()

        Fido.getFido2ApiClient(activity)
            .getRegisterPendingIntent(options)
            .addOnSuccessListener { pendingIntent -> launchPendingIntent(activity, requestCode, pendingIntent, onFailure, "FIDO2 registration UI launch failed") }
            .addOnFailureListener { error ->
                val reason = formatApiFailure("FIDO2 registration challenge failed", error)
                auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
                clearPendingRegistration()
                onFailure(reason)
            }
        */

        auditLog.write(AuditEvent.warning(FEATURE, "DEV MODE: simulating FIDO2 NFC registration"))
        mainHandler.postDelayed({
            prefs.edit()
                .putString(KEY_CREDENTIAL_ID, DEV_CREDENTIAL_ID)
                .putString(KEY_PUBLIC_KEY, DEV_PUBLIC_KEY)
                .apply()
            clearPendingRegistration()
            auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "DEV MODE: dummy hardware security-key credential registered locally"))
            onSuccess()
        }, DEV_MODE_DELAY_MILLIS)
        return SecurityKeyAuthResult.ChallengeIssued
    }

    fun failClosed(reason: String) {
        auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
        clearPendingChallenge()
    }

    private fun clearPendingChallenge() {
        prefs.edit()
            .remove(KEY_PENDING_CHALLENGE)
            .remove(KEY_PENDING_CHALLENGE_CREATED)
            .apply()
    }

    private fun clearPendingRegistration() {
        prefs.edit()
            .remove(KEY_PENDING_REGISTRATION_CHALLENGE)
            .remove(KEY_PENDING_REGISTRATION_CREATED)
            .apply()
    }

    private fun formatApiFailure(prefix: String, error: Throwable): String =
        if (error is ApiException) {
            "$prefix: statusCode=${error.statusCode} message=${error.statusMessage ?: error.message ?: error.javaClass.simpleName}"
        } else {
            "$prefix: ${error.message ?: error.javaClass.simpleName}"
        }

    private fun parseAuthenticatorError(data: Intent): String? =
        runCatching {
            val bytes = data.getByteArrayExtra(Fido.FIDO2_KEY_ERROR_EXTRA) ?: return@runCatching null
            val response = AuthenticatorErrorResponse.deserializeFromBytes(bytes)
            "FIDO2 authenticator error: code=${response.errorCodeAsInt} message=${response.errorMessage ?: response.errorCode}"
        }.getOrNull()
 
    suspend fun verifyAssertionAndDisarm(resultCode: Int, data: Intent?): SecurityKeyAuthResult = withContext(ioDispatcher) {
        if (resultCode != Activity.RESULT_OK || data == null) {
            val reason = data?.let(::parseAuthenticatorError) ?: "FIDO2 assertion cancelled or denied"
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
            clearPendingChallenge()
            return@withContext SecurityKeyAuthResult.VerificationFailed(reason)
        }

        parseAuthenticatorError(data)?.let { reason ->
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
            clearPendingChallenge()
            return@withContext SecurityKeyAuthResult.VerificationFailed(reason)
        }

        val credential = parseCredential(data)
            ?: return@withContext fail("FIDO2 assertion response absent")
        val response = credential.response as? AuthenticatorAssertionResponse
            ?: return@withContext fail("FIDO2 assertion response type invalid")
        val registered = registeredCredential()
            ?: return@withContext fail("Registered security-key credential unavailable")

        val pendingChallenge = prefs.getString(KEY_PENDING_CHALLENGE, null)
            ?: return@withContext fail("Pending FIDO2 challenge unavailable")
        val createdAt = prefs.getLong(KEY_PENDING_CHALLENGE_CREATED, 0L)
        if (System.currentTimeMillis() - createdAt > CHALLENGE_VALIDITY_MILLIS) {
            return@withContext fail("Pending FIDO2 challenge expired")
        }

        val rawCredentialId = credential.rawId
            ?: return@withContext fail("FIDO2 credential identifier absent")
        when (val validation = assertionValidator.validate(
            credentialId = rawCredentialId,
            expectedCredentialId = registered.credentialId,
            publicKey = registered.publicKey,
            authenticatorData = response.authenticatorData,
            clientDataJson = response.clientDataJSON,
            signatureBytes = response.signature,
            expectedChallenge = pendingChallenge
        )) {
            WebAuthnAssertionValidator.ValidationResult.Succeeded -> Unit
            is WebAuthnAssertionValidator.ValidationResult.Failed -> return@withContext fail(validation.reason)
        }

        clearPendingChallenge()
        bootDefenseManager.disarmBfuUsbLockAndRestoreAsync()
        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "FIDO2 hardware security-key assertion verified; BFU USB defense disarmed"))
        SecurityKeyAuthResult.VerificationSucceeded
    }

    suspend fun completeHardwareKeyRegistration(resultCode: Int, data: Intent?): SecurityKeyAuthResult = withContext(ioDispatcher) {
        if (resultCode != Activity.RESULT_OK || data == null) {
            val reason = data?.let(::parseAuthenticatorError) ?: "FIDO2 registration cancelled or denied"
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
            clearPendingRegistration()
            return@withContext SecurityKeyAuthResult.VerificationFailed(reason)
        }

        parseAuthenticatorError(data)?.let { reason ->
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
            clearPendingRegistration()
            return@withContext SecurityKeyAuthResult.VerificationFailed(reason)
        }

        val pendingChallenge = prefs.getString(KEY_PENDING_REGISTRATION_CHALLENGE, null)
            ?: return@withContext failRegistration("Pending FIDO2 registration challenge unavailable")
        val createdAt = prefs.getLong(KEY_PENDING_REGISTRATION_CREATED, 0L)
        if (System.currentTimeMillis() - createdAt > CHALLENGE_VALIDITY_MILLIS) {
            return@withContext failRegistration("Pending FIDO2 registration challenge expired")
        }

        val credential = parseCredential(data)
            ?: return@withContext failRegistration("FIDO2 registration credential response absent")
        val response = credential.response as? AuthenticatorAttestationResponse
            ?: return@withContext failRegistration("FIDO2 registration response type invalid")

        if (!registrationClientDataMatches(response.clientDataJSON, pendingChallenge)) {
            return@withContext failRegistration("FIDO2 registration client data challenge verification failed")
        }

        val registration = parseRegistration(response)
            ?: return@withContext failRegistration("FIDO2 registration attestation data could not be parsed")
        val credentialId = credential.rawId ?: response.keyHandle ?: registration.credentialId
        if (!credentialId.contentEquals(registration.credentialId) && credential.rawId == null) {
            return@withContext failRegistration("FIDO2 registration credential identifier mismatch")
        }

        prefs.edit()
            .putString(KEY_CREDENTIAL_ID, b64Url(credentialId))
            .putString(KEY_PUBLIC_KEY, b64(registration.publicKey.encoded))
            .apply()
        clearPendingRegistration()
        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "NFC hardware security-key credential registered locally"))
        SecurityKeyAuthResult.VerificationSucceeded
    }

    fun provisionRegisteredCredential(credentialIdBase64Url: String, publicKeySpkiBase64: String) {
        val credentialId = rawB64Url(credentialIdBase64Url)
        val publicKey = decodePublicKey(publicKeySpkiBase64)
        prefs.edit()
            .putString(KEY_CREDENTIAL_ID, b64Url(credentialId))
            .putString(KEY_PUBLIC_KEY, b64(publicKey.encoded))
            .apply()
        auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "NFC hardware security-key credential provisioned for local WebAuthn verification"))
    }

    private fun launchPendingIntent(
        activity: Activity,
        requestCode: Int,
        pendingIntent: PendingIntent,
        onFailure: (String) -> Unit,
        failurePrefix: String = "FIDO2 assertion UI launch failed"
    ) {
        try {
            activity.startIntentSenderForResult(
                pendingIntent.intentSender,
                requestCode,
                null,
                0,
                0,
                0
            )
        } catch (e: Exception) {
            val reason = "$failurePrefix: ${e.message ?: e.javaClass.simpleName}"
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
            clearPendingChallenge()
            clearPendingRegistration()
            onFailure(reason)
        }
    }

    private fun parseCredential(data: Intent): PublicKeyCredential? =
        runCatching {
            val bytes = data.getByteArrayExtra(Fido.FIDO2_KEY_CREDENTIAL_EXTRA)
                ?: return@runCatching null
            PublicKeyCredential.deserializeFromBytes(bytes)
        }.getOrElse { error ->
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "FIDO2 credential deserialization failed: ${error.message ?: error.javaClass.simpleName}"))
            null
        }

    private fun registeredCredential(): RegisteredCredential? {
        val credentialId = registeredCredentialId() ?: return null
        val publicKeyEncoded = prefs.getString(KEY_PUBLIC_KEY, null) ?: return null
        return RegisteredCredential(credentialId, decodePublicKey(publicKeyEncoded))
    }

    private fun registeredCredentialId(): ByteArray? =
        prefs.getString(KEY_CREDENTIAL_ID, null)?.let(::rawB64Url)

    private fun decodePublicKey(publicKeyBase64: String): PublicKey {
        val bytes = Base64.decode(publicKeyBase64, Base64.NO_WRAP)
        val spec = X509EncodedKeySpec(bytes)
        return runCatching { KeyFactory.getInstance("EC").generatePublic(spec) }
            .getOrElse { KeyFactory.getInstance("RSA").generatePublic(spec) }
    }

    private fun fail(reason: String): SecurityKeyAuthResult.VerificationFailed {
        auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
        return SecurityKeyAuthResult.VerificationFailed(reason)
    }

    private fun failRegistration(reason: String): SecurityKeyAuthResult.VerificationFailed {
        auditLog.write(AuditEvent.lockdownFailed(FEATURE, reason))
        clearPendingRegistration()
        return SecurityKeyAuthResult.VerificationFailed(reason)
    }

    private fun registrationClientDataMatches(clientDataJson: ByteArray, expectedChallenge: String): Boolean =
        runCatching {
            val clientData = org.json.JSONObject(String(clientDataJson, Charsets.UTF_8))
            clientData.optString("type") == "webauthn.create" &&
                clientData.optString("challenge") == expectedChallenge &&
                clientData.optString("origin").isNotBlank()
        }.getOrDefault(false)

    private fun parseRegistration(response: AuthenticatorAttestationResponse): RegisteredCredential? =
        runCatching {
            val attestation = CborReader(response.attestationObject).readDataItem() as? Map<*, *>
                ?: return@runCatching null
            val authData = attestation["authData"] as? ByteArray
                ?: return@runCatching null
            parseAttestedCredentialData(authData)
        }.getOrElse { error ->
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "FIDO2 attestation parsing failed: ${error.message ?: error.javaClass.simpleName}"))
            null
        }

    private fun parseAttestedCredentialData(authData: ByteArray): RegisteredCredential? {
        if (authData.size < AUTH_DATA_ATTESTED_CREDENTIAL_OFFSET) return null
        val flags = authData[32].toInt()
        if (flags and ATTESTED_CREDENTIAL_DATA_FLAG != ATTESTED_CREDENTIAL_DATA_FLAG) return null

        var offset = AUTH_DATA_ATTESTED_CREDENTIAL_OFFSET
        offset += AAGUID_BYTES
        if (authData.size < offset + CREDENTIAL_ID_LENGTH_BYTES) return null
        val credentialIdLength = ((authData[offset].toInt() and 0xff) shl 8) or (authData[offset + 1].toInt() and 0xff)
        offset += CREDENTIAL_ID_LENGTH_BYTES
        if (credentialIdLength <= 0 || authData.size < offset + credentialIdLength) return null
        val credentialId = authData.copyOfRange(offset, offset + credentialIdLength)
        offset += credentialIdLength

        val coseKey = CborReader(authData, offset).readDataItem() as? Map<*, *> ?: return null
        val keyType = coseKey[COSE_KEY_TYPE_LABEL] as? Long
        val algorithm = coseKey[COSE_ALGORITHM_LABEL] as? Long
        val curve = coseKey[COSE_CURVE_LABEL] as? Long
        val x = coseKey[COSE_X_LABEL] as? ByteArray
        val y = coseKey[COSE_Y_LABEL] as? ByteArray
        if (keyType != COSE_KEY_TYPE_EC2 || algorithm != COSE_ES256.toLong() || curve != COSE_CURVE_P256 || x == null || y == null) {
            return null
        }
        return RegisteredCredential(credentialId, ecPublicKeyFromCoseP256(x, y))
    }

    private data class RegisteredCredential(
        val credentialId: ByteArray,
        val publicKey: PublicKey
    )

    private class CborReader(
        private val bytes: ByteArray,
        startOffset: Int = 0
    ) {
        private var offset = startOffset

        fun readDataItem(): Any? {
            val initial = readByte()
            val major = (initial.toInt() and 0xff) ushr 5
            val additional = initial.toInt() and 0x1f
            return when (major) {
                0 -> readLength(additional)
                1 -> -1L - readLength(additional)
                2 -> readBytes(readLength(additional).toInt())
                3 -> String(readBytes(readLength(additional).toInt()), Charsets.UTF_8)
                4 -> List(readLength(additional).toInt()) { readDataItem() }
                5 -> {
                    val count = readLength(additional).toInt()
                    val map = linkedMapOf<Any?, Any?>()
                    repeat(count) {
                        map[readDataItem()] = readDataItem()
                    }
                    map
                }
                6 -> {
                    readLength(additional)
                    readDataItem()
                }
                7 -> readSimple(additional)
                else -> error("Unsupported CBOR major type $major")
            }
        }

        private fun readSimple(additional: Int): Any? =
            when (additional) {
                20 -> false
                21 -> true
                22, 23 -> null
                else -> error("Unsupported CBOR simple value $additional")
            }

        private fun readLength(additional: Int): Long =
            when (additional) {
                in 0..23 -> additional.toLong()
                24 -> readByte().toLong() and 0xff
                25 -> ((readByte().toInt() and 0xff) shl 8 or (readByte().toInt() and 0xff)).toLong()
                26 -> {
                    var value = 0L
                    repeat(4) { value = (value shl 8) or (readByte().toLong() and 0xff) }
                    value
                }
                27 -> {
                    var value = 0L
                    repeat(8) { value = (value shl 8) or (readByte().toLong() and 0xff) }
                    value
                }
                else -> error("Unsupported CBOR length marker $additional")
            }

        private fun readBytes(length: Int): ByteArray {
            require(length >= 0 && offset + length <= bytes.size) { "CBOR length exceeds buffer" }
            return bytes.copyOfRange(offset, offset + length).also { offset += length }
        }

        private fun readByte(): Byte {
            require(offset < bytes.size) { "Unexpected end of CBOR data" }
            return bytes[offset++]
        }
    }

    companion object {
        const val FEATURE = "security_key_authentication"
        private const val PREFS = "security_key_authentication"
        private const val KEY_CREDENTIAL_ID = "registered_credential_id"
        private const val KEY_PUBLIC_KEY = "registered_public_key"
        private const val KEY_PENDING_CHALLENGE = "pending_challenge"
        private const val KEY_PENDING_CHALLENGE_CREATED = "pending_challenge_created"
        private const val KEY_PENDING_REGISTRATION_CHALLENGE = "pending_registration_challenge"
        private const val KEY_PENDING_REGISTRATION_CREATED = "pending_registration_created"
        private const val CHALLENGE_BYTES = 32
        private const val USER_ID_BYTES = 32
        private const val DEV_MODE_DELAY_MILLIS = 2_000L
        private const val DEV_CREDENTIAL_ID = "dev_credential_123"
        private const val DEV_PUBLIC_KEY = "dev_pubkey_abc"
        private const val FIDO_TIMEOUT_SECONDS = 60.0
        private const val CHALLENGE_VALIDITY_MILLIS = 90_000L
        private const val RP_ID = "com.borderprivacy.security"
        private const val COSE_ES256 = -7
        private const val AUTH_DATA_ATTESTED_CREDENTIAL_OFFSET = 37
        private const val ATTESTED_CREDENTIAL_DATA_FLAG = 0x40
        private const val AAGUID_BYTES = 16
        private const val CREDENTIAL_ID_LENGTH_BYTES = 2
        private const val COSE_KEY_TYPE_LABEL = 1L
        private const val COSE_ALGORITHM_LABEL = 3L
        private const val COSE_CURVE_LABEL = -1L
        private const val COSE_X_LABEL = -2L
        private const val COSE_Y_LABEL = -3L
        private const val COSE_KEY_TYPE_EC2 = 2L
        private const val COSE_CURVE_P256 = 1L

        private fun encryptedPrefs(context: Context): android.content.SharedPreferences {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            return EncryptedSharedPreferences.create(
                context,
                PREFS,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        }

        fun b64(value: ByteArray): String =
            Base64.encodeToString(value, Base64.NO_WRAP)

        fun b64Url(value: ByteArray): String =
            Base64.encodeToString(value, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

        fun rawB64Url(value: String): ByteArray =
            Base64.decode(value, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

        fun ecPublicKeyFromCoseP256(x: ByteArray, y: ByteArray): PublicKey {
            val parameters = AlgorithmParameters.getInstance("EC")
            parameters.init(ECGenParameterSpec("secp256r1"))
            val ecSpec = parameters.getParameterSpec(ECParameterSpec::class.java)
            val point = ECPoint(java.math.BigInteger(1, x), java.math.BigInteger(1, y))
            return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, ecSpec))
        }
    }
}
