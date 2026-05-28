package com.borderprivacy.security

import org.json.JSONObject
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.util.Arrays

class WebAuthnAssertionValidator(
    private val rpId: String
) {
    fun validate(
        credentialId: ByteArray,
        expectedCredentialId: ByteArray,
        publicKey: PublicKey,
        authenticatorData: ByteArray,
        clientDataJson: ByteArray,
        signatureBytes: ByteArray,
        expectedChallenge: String
    ): ValidationResult {
        if (!credentialId.contentEquals(expectedCredentialId)) {
            return ValidationResult.Failed("FIDO2 credential identifier mismatch")
        }
        if (!verifyClientData(clientDataJson, expectedChallenge)) {
            return ValidationResult.Failed("FIDO2 client data challenge verification failed")
        }
        if (!verifyAuthenticatorData(authenticatorData)) {
            return ValidationResult.Failed("FIDO2 authenticator data verification failed")
        }
        if (!verifySignature(publicKey, authenticatorData, clientDataJson, signatureBytes)) {
            return ValidationResult.Failed("FIDO2 assertion signature verification failed")
        }
        return ValidationResult.Succeeded
    }

    private fun verifyClientData(clientDataJson: ByteArray, expectedChallenge: String): Boolean {
        val clientData = JSONObject(String(clientDataJson, Charsets.UTF_8))
        val type = clientData.optString("type")
        val challenge = clientData.optString("challenge")
        val origin = clientData.optString("origin")
        return type == "webauthn.get" &&
            challenge == expectedChallenge &&
            origin.isNotBlank()
    }

    private fun verifyAuthenticatorData(authenticatorData: ByteArray): Boolean {
        if (authenticatorData.size < AUTHENTICATOR_DATA_MIN_BYTES) return false
        val expectedRpIdHash = sha256(rpId.toByteArray(Charsets.UTF_8))
        val actualRpIdHash = authenticatorData.copyOfRange(0, 32)
        val flags = authenticatorData[32].toInt()
        val userPresent = flags and USER_PRESENT_FLAG == USER_PRESENT_FLAG
        return Arrays.equals(expectedRpIdHash, actualRpIdHash) && userPresent
    }

    private fun verifySignature(
        publicKey: PublicKey,
        authenticatorData: ByteArray,
        clientDataJson: ByteArray,
        signatureBytes: ByteArray
    ): Boolean {
        val signedBytes = authenticatorData + sha256(clientDataJson)
        val algorithm = when (publicKey) {
            is ECPublicKey -> "SHA256withECDSA"
            is RSAPublicKey -> "SHA256withRSA"
            else -> return false
        }
        return runCatching {
            Signature.getInstance(algorithm).apply {
                initVerify(publicKey)
                update(signedBytes)
            }.verify(signatureBytes)
        }.getOrDefault(false)
    }

    sealed class ValidationResult {
        data object Succeeded : ValidationResult()
        data class Failed(val reason: String) : ValidationResult()
    }

    companion object {
        private const val AUTHENTICATOR_DATA_MIN_BYTES = 37
        private const val USER_PRESENT_FLAG = 0x01

        fun sha256(value: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(value)
    }
}
