package com.borderprivacy.security

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.time.OffsetDateTime
import java.util.ArrayDeque
import java.util.Base64
import java.util.zip.ZipFile

class TrustedUpdateManager @Throws(Exception::class) constructor(
    context: Context,
    private val auditLog: AuditLog,
    private val rootExecutor: RootExecutor = LibsuRootExecutor(context.applicationContext),
    private val downloader: Downloader = HttpDownloader(),
    private val trustedPublicKey: PublicKey = loadTrustedPublicKey(context),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    interface Callback {
        fun onResult(result: JSONObject)
    }

    private val appContext = context.applicationContext
    private val prefs: SharedPreferences =
        appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    @Throws(Exception::class)
    constructor(context: Context) : this(
        context = context,
        auditLog = AuditLog.getInstance(context)
    )

    fun lastCheckMs(): Long =
        prefs.getLong(LAST_CHECK, 0L)

    fun configuredServerIp(): String =
        prefs.getString(UPDATE_SERVER_IP, "") ?: ""

    fun setConfiguredServerIp(value: String) {
        prefs.edit().putString(UPDATE_SERVER_IP, value.trim()).apply()
    }

    fun shouldAutoCheck(): Boolean =
        System.currentTimeMillis() - lastCheckMs() > DAY_MS

    fun checkAsync(callback: Callback) {
        Thread {
            try {
                callback.onResult(checkForUpdate())
            } catch (e: Exception) {
                callback.onResult(error("Update check failed", e.toString()))
            }
        }.start()
    }

    @Throws(Exception::class)
    fun checkForUpdate(): JSONObject {
        val base = resolveServer()
        prefs.edit().putLong(LAST_CHECK, System.currentTimeMillis()).apply()
        val command = checkPendingCommand(base)
        val manifest = getJson("$base/check")
        manifest.put("server", base)
        manifest.put("commandEnvelope", command)
        if (!manifest.optBoolean("available", false)) {
            return manifest.put("status", "Up to date.")
        }
        val serverCode = manifest.optInt("versionCode", 0)
        return if (serverCode > BuildConfig.VERSION_CODE) {
            manifest.put("updateAvailable", true)
        } else {
            manifest.put("updateAvailable", false).put("status", "Up to date.")
        }
    }

    @Throws(Exception::class)
    fun downloadVerifyAndInstall(server: String): JSONObject = runBlocking {
        downloadVerifyAndInstallAsync(server)
    }

    @Throws(Exception::class)
    suspend fun downloadVerifyAndInstallAsync(server: String): JSONObject = withContext(ioDispatcher) {
        auditLog.write(AuditEvent.info(FEATURE, "downloading trusted update from $server"))
        val zip = File(appContext.cacheDir, "trusted_update.zip")
        downloader.download("$server/package", zip)

        val verified = verifyPackage(zip)
        val target = File(appContext.filesDir, "pending_update.apk")
        FileOutputStream(target).use { it.write(verified.apk) }

        auditLog.write(AuditEvent.info(FEATURE, "installing verified APK sha256=${verified.manifest.optString("sha256")}"))
        val install = rootExecutor.exec("pm install -r -d ${shellQuote(target.absolutePath)}", 120000)
        zip.delete()
        target.delete()

        return@withContext if (!install.isSuccess) {
            auditLog.write(AuditEvent.lockdownFailed(FEATURE, "update install failed: ${install.failureReason()}"))
            error("Install failed", install.failureReason())
        } else {
            auditLog.write(AuditEvent.lockdownEnforced(FEATURE, "update installed manifest=${verified.manifest}"))
            verified.manifest.put("installed", true).put("message", "Update installed. Restarting...")
        }
    }

    fun verifyPendingCommand(envelope: JSONObject?): JSONObject {
        return try {
            if (envelope == null || !envelope.optBoolean("available", false)) {
                return JSONObject().put("available", false)
            }
            val command = envelope.getJSONObject("command")
            val commandBytes =
                if (envelope.has("command_raw")) {
                    Base64.getMimeDecoder().decode(envelope.getString("command_raw"))
                } else {
                    command.toString().toByteArray(StandardCharsets.UTF_8)
                }
            val signature = hex(envelope.getString("signature"))
            if (!verify(commandBytes, signature)) {
                return error("Command rejected", "Signature verification failed")
            }
            val timestamp = OffsetDateTime.parse(command.getString("timestamp")).toInstant()
            val ageMs = kotlin.math.abs(System.currentTimeMillis() - timestamp.toEpochMilli())
            if (ageMs > 600000L) {
                return error("Command rejected", "Command timestamp is outside the 10 minute window")
            }
            val nonce = command.getString("nonce")
            if (nonceSeen(nonce)) {
                return error("Command rejected", "Nonce was already used")
            }
            rememberNonce(nonce)
            auditLog.write(AuditEvent.info(FEATURE, "trusted command verified: $command"))
            JSONObject().put("verified", true).put("command", command)
        } catch (e: Exception) {
            error("Command rejected", e.toString())
        }
    }

    private fun checkPendingCommand(base: String): JSONObject =
        try {
            verifyPendingCommand(getJson("$base/command"))
        } catch (e: Exception) {
            error("Command check failed", e.toString())
        }

    @Throws(Exception::class)
    private fun resolveServer(): String {
        val configured = configuredServerIp()
        val candidates = arrayOf(
            "http://192.168.42.1:44444",
            "http://192.168.43.1:44444",
            if (configured.startsWith("http")) configured else "http://$configured:44444"
        )
        for (candidate in candidates) {
            if (candidate.contains("://:")) continue
            try {
                getJson("$candidate/check")
                return candidate
            } catch (_: Exception) {
            }
        }
        throw java.io.IOException("No trusted update server reachable.")
    }

    @Throws(Exception::class)
    fun verifyPackage(zipFile: File): VerifiedPackage {
        var apk: ByteArray? = null
        var apkSig: ByteArray? = null
        var manifestBytes: ByteArray? = null
        var manifestSig: ByteArray? = null
        var manifestB64: ByteArray? = null

        ZipFile(zipFile).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val data = readAll(zip.getInputStream(entry))
                when (entry.name) {
                    "app.apk" -> apk = data
                    "signature.bin" -> apkSig = data
                    "manifest.json" -> manifestBytes = data
                    "manifest.b64" -> manifestB64 = data
                    "manifest.sig" -> manifestSig = data
                }
            }
        }

        val finalApk = apk ?: throw SecurityException("Update package is missing required files.")
        val finalApkSig = apkSig ?: throw SecurityException("Update package is missing required files.")
        var finalManifestBytes = manifestBytes ?: throw SecurityException("Update package is missing required files.")
        val finalManifestSig = manifestSig ?: throw SecurityException("Update package is missing required files.")
        if (manifestB64 != null) {
            finalManifestBytes = Base64.getMimeDecoder().decode(manifestB64)
        }

        val manifest = JSONObject(String(finalManifestBytes, StandardCharsets.UTF_8))
        val expected = manifest.getString("sha256")
        val actual = sha256(finalApk)
        if (!expected.equals(actual, ignoreCase = true)) {
            throw SecurityException("APK SHA-256 mismatch.")
        }
        if (!verify(finalApk, finalApkSig)) {
            throw SecurityException("APK signature verification failed.")
        }
        if (!verify(finalManifestBytes, finalManifestSig)) {
            throw SecurityException("Manifest signature verification failed.")
        }
        return VerifiedPackage(finalApk, manifest)
    }

    private fun getJson(url: String): JSONObject =
        JSONObject(String(downloader.getBytes(url), StandardCharsets.UTF_8))

    private fun verify(data: ByteArray, signatureBytes: ByteArray): Boolean {
        val signature = Signature.getInstance("RSASSA-PSS")
        signature.setParameter(PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1))
        signature.initVerify(trustedPublicKey)
        signature.update(data)
        return signature.verify(signatureBytes)
    }

    private fun nonceSeen(nonce: String): Boolean =
        (prefs.getString(NONCES, "") ?: "").split(",").any { it == nonce }

    private fun rememberNonce(nonce: String) {
        val values = ArrayDeque<String>()
        for (item in (prefs.getString(NONCES, "") ?: "").split(",")) {
            if (item.isNotEmpty()) values.add(item)
        }
        values.addFirst(nonce)
        while (values.size > 20) values.removeLast()
        prefs.edit().putString(NONCES, values.joinToString(",")).apply()
    }

    interface RootExecutor {
        fun exec(command: String, timeoutMs: Long = 15000): RootCommandOutput
    }

    data class RootCommandOutput(
        val isSuccess: Boolean,
        val stdout: String = "",
        val stderr: String = ""
    ) {
        fun failureReason(): String =
            stderr.ifBlank { stdout }.ifBlank { "command exited unsuccessfully without output" }
    }

    interface Downloader {
        fun getBytes(url: String): ByteArray

        fun download(url: String, outFile: File) {
            FileOutputStream(outFile).use { it.write(getBytes(url)) }
        }
    }

    private class LibsuRootExecutor(private val context: Context) : RootExecutor {
        override fun exec(command: String, timeoutMs: Long): RootCommandOutput {
            val result = RootCommandExecutor.run(context, "trusted update", command, timeoutMs)
            return RootCommandOutput(
                isSuccess = result.success,
                stdout = result.stdout,
                stderr = result.stderr
            )
        }
    }

    private class HttpDownloader : Downloader {
        override fun getBytes(url: String): ByteArray {
            val connection = URL(url).openConnection() as HttpURLConnection
            connection.connectTimeout = 5000
            connection.readTimeout = 5000
            connection.requestMethod = "GET"
            val code = connection.responseCode
            if (code !in 200..299) {
                throw java.io.IOException("HTTP $code from $url")
            }
            return readAll(connection.inputStream)
        }
    }

    data class VerifiedPackage(
        val apk: ByteArray,
        val manifest: JSONObject
    )

    companion object {
        private const val FEATURE = "trusted_update"
        private const val PREFS = "trusted_updates"
        private const val UPDATE_SERVER_IP = "update_server_ip"
        private const val LAST_CHECK = "last_update_check_ms"
        private const val NONCES = "seen_command_nonces"
        private const val DAY_MS = 86400000L

        @JvmStatic
        @Throws(Exception::class)
        private fun loadTrustedPublicKey(context: Context): PublicKey {
            val id = context.resources.getIdentifier("trust_public_key", "raw", context.packageName)
            if (id == 0) {
                throw IllegalStateException("Missing res/raw/trust_public_key.der. Run tools/generate_trust_keys.py first.")
            }
            val encoded = readAll(context.resources.openRawResource(id))
            val der = Base64.getMimeDecoder().decode(encoded)
            return KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(der))
        }

        private fun error(title: String, detail: String): JSONObject =
            JSONObject().put("error", title).put("detail", detail)

        @JvmStatic
        @Throws(Exception::class)
        private fun readAll(input: InputStream): ByteArray =
            input.use { stream ->
                ByteArrayOutputStream().use { out ->
                    val buffer = ByteArray(8192)
                    while (true) {
                        val read = stream.read(buffer)
                        if (read < 0) break
                        out.write(buffer, 0, read)
                    }
                    out.toByteArray()
                }
            }

        @JvmStatic
        @Throws(Exception::class)
        private fun sha256(bytes: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(bytes)
                .joinToString(separator = "") { "%02x".format(it) }

        private fun hex(value: String): ByteArray {
            val out = ByteArray(value.length / 2)
            for (i in out.indices) {
                out[i] = value.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
            return out
        }

        private fun shellQuote(value: String): String =
            "'" + value.replace("'", "'\\''") + "'"
    }
}
