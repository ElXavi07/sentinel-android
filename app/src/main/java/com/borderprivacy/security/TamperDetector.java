package com.borderprivacy.security;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.Locale;

final class TamperDetector {
    private static final String MODULE_DIR = "/data/adb/modules/PrivacyLock";
    private static final String MODULE_APK = MODULE_DIR + "/system/priv-app/PrivacyLock/PrivacyLock.apk";
    private static final String MODULE_HASH = MODULE_DIR + "/apk_sha256.txt";
    private final Context context;
    private final RootShell rootShell = new RootShell();

    TamperDetector(Context context) {
        this.context = context.getApplicationContext();
    }

    JSONObject report() {
        JSONObject report = new JSONObject();
        try {
            String packageName = context.getPackageName();
            String sourceDir = context.getApplicationInfo().sourceDir;
            String apkHash = sha256(new File(sourceDir));
            String moduleExpected = rootShell.run("[ -f " + MODULE_HASH + " ] && cat " + MODULE_HASH + " || true").stdout.trim();
            String moduleFound = rootShell.run("[ -f " + MODULE_APK + " ] && sha256sum " + MODULE_APK + " 2>/dev/null | awk '{print $1}' || true").stdout.trim();
            boolean modulePresent = !moduleFound.isEmpty();
            boolean moduleHashOk = !modulePresent || (!moduleExpected.isEmpty() && moduleExpected.equals(moduleFound));
            String installer = installerPackage();
            report.put("packageName", packageName);
            report.put("versionName", packageInfo().versionName);
            report.put("sourceDir", sourceDir);
            report.put("sourceApkSha256", apkHash);
            report.put("signingCertSha256", signingCertificateDigest());
            report.put("installerPackage", installer == null ? JSONObject.NULL : installer);
            report.put("isSystemApp", (context.getApplicationInfo().flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0);
            report.put("isUpdatedSystemApp", (context.getApplicationInfo().flags & android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0);
            report.put("modulePresent", modulePresent);
            report.put("moduleExpectedSha256", moduleExpected);
            report.put("moduleFoundSha256", moduleFound);
            report.put("moduleHashOk", moduleHashOk);
            report.put("tamperLog", rootShell.run("[ -s " + MODULE_DIR + "/tamper.log ] && tail -n 20 " + MODULE_DIR + "/tamper.log || true").stdout);
            report.put("ok", packageName.equals("com.borderprivacy.security") && moduleHashOk && apkHash.length() == 64);
        } catch (Exception e) {
            try {
                report.put("ok", false).put("error", e.toString());
            } catch (Exception ignored) {
            }
        }
        return report;
    }

    private PackageInfo packageInfo() throws Exception {
        return context.getPackageManager().getPackageInfo(context.getPackageName(),
                Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES);
    }

    private String signingCertificateDigest() throws Exception {
        PackageInfo info = packageInfo();
        Signature[] signatures;
        if (Build.VERSION.SDK_INT >= 28 && info.signingInfo != null) {
            signatures = info.signingInfo.hasMultipleSigners()
                    ? info.signingInfo.getApkContentsSigners()
                    : info.signingInfo.getSigningCertificateHistory();
        } else {
            signatures = info.signatures;
        }
        if (signatures == null || signatures.length == 0) {
            return "";
        }
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(signatures[0].toByteArray());
        return hex(hash);
    }

    private String installerPackage() {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                return context.getPackageManager().getInstallSourceInfo(context.getPackageName()).getInstallingPackageName();
            }
            return context.getPackageManager().getInstallerPackageName(context.getPackageName());
        } catch (Exception e) {
            return null;
        }
    }

    private String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (FileInputStream in = new FileInputStream(file)) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
        }
        return hex(digest.digest());
    }

    private String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) {
            out.append(String.format(Locale.US, "%02x", b));
        }
        return out.toString();
    }
}
