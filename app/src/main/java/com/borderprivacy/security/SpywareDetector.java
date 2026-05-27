package com.borderprivacy.security;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.view.accessibility.AccessibilityManager;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

final class SpywareDetector {
    private static final String[] KNOWN_SPYWARE_PACKAGES = {
            "com.android.remotecontrol", "com.hellospy.system", "com.copy9.android",
            "com.mspy.android", "com.flexispy.android", "com.spymaster.android",
            "com.highster.android", "com.iSpyoo.android", "com.spybubble",
            "com.android.systemmanager.rat", "org.microemu.android.model.common.RAT",
            "com.cerberusapp.agent", "com.kidsguard", "com.safekidzone",
            "com.familykeeper", "com.trackview", "com.ispyoo",
            "com.wifianalyzer.mobile.rat", "com.android.callrecorder", "com.evenwell.evassistant"
    };
    private static final String[] SAFE_PREFIXES = {
            "com.android", "com.google", "com.qualcomm", "com.samsung", "com.oneplus",
            "com.oplus", "com.coloros", "com.mediatek"
    };
    private final Context context;
    private final RootShell rootShell = new RootShell();

    SpywareDetector(Context context) {
        this.context = context.getApplicationContext();
    }

    TapDetectionResult scan() {
        TapDetectionResult result = new TapDetectionResult("Spy Apps");
        checkKnownPackages(result);
        checkSuspiciousPermissions(result);
        checkHiddenApps(result);
        checkProcesses(result);
        checkAccessibility(result);
        return result;
    }

    private void checkKnownPackages(TapDetectionResult result) {
        Set<String> known = new HashSet<>(Arrays.asList(KNOWN_SPYWARE_PACKAGES));
        PackageManager pm = context.getPackageManager();
        for (PackageInfo pkg : pm.getInstalledPackages(0)) {
            if (known.contains(pkg.packageName)) {
                result.add(new TapFinding(TapFinding.Severity.HIGH, "Known monitoring app detected: " + pkg.packageName,
                        "An app commonly used for surveillance or tracking has been found on your device.",
                        pkg.packageName));
            }
        }
    }

    private void checkSuspiciousPermissions(TapDetectionResult result) {
        PackageManager pm = context.getPackageManager();
        for (PackageInfo pkg : pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
            if (isSystem(pkg) || isSafe(pkg.packageName)) continue;
            Set<String> perms = new HashSet<>();
            if (pkg.requestedPermissions != null) perms.addAll(Arrays.asList(pkg.requestedPermissions));
            boolean combo1 = perms.contains("android.permission.READ_SMS")
                    && perms.contains("android.permission.ACCESS_FINE_LOCATION")
                    && perms.contains("android.permission.RECORD_AUDIO");
            boolean combo2 = perms.contains("android.permission.READ_CONTACTS")
                    && perms.contains("android.permission.READ_CALL_LOG")
                    && perms.contains("android.permission.ACCESS_FINE_LOCATION")
                    && perms.contains("android.permission.CAMERA");
            if (combo1 || combo2) {
                CharSequence label = pkg.applicationInfo == null ? pkg.packageName : pkg.applicationInfo.loadLabel(pm);
                result.add(new TapFinding(TapFinding.Severity.HIGH, "App with surveillance-level permissions: " + label,
                        "This app has an unusual combination of permissions that could monitor location, communications, and surroundings.",
                        pkg.packageName + " permissions=" + perms));
            }
        }
    }

    private void checkHiddenApps(TapDetectionResult result) {
        PackageManager pm = context.getPackageManager();
        for (PackageInfo pkg : pm.getInstalledPackages(0)) {
            if (isSystem(pkg) || isSafe(pkg.packageName)) continue;
            Intent launch = pm.getLaunchIntentForPackage(pkg.packageName);
            if (launch == null) {
                result.add(new TapFinding(TapFinding.Severity.MEDIUM, "Hidden app with no icon: " + pkg.packageName,
                        "An app is installed that has no visible icon. Some monitoring apps hide this way.",
                        pkg.packageName));
            }
        }
    }

    private void checkProcesses(TapDetectionResult result) {
        String ps = rootShell.run("ps -A").stdout;
        for (String line : ps.split("\\R")) {
            String lower = line.toLowerCase(Locale.US);
            if (lower.contains("spy") || lower.contains("track") || lower.contains("monitor")
                    || lower.contains("keylog") || lower.contains("record") || lower.contains("intercept")
                    || lower.contains("inject")) {
                result.add(new TapFinding(TapFinding.Severity.MEDIUM, "Suspicious process running",
                        "A running process has a name associated with monitoring software. This may be a false positive.",
                        line));
            }
        }
    }

    private void checkAccessibility(TapDetectionResult result) {
        try {
            AccessibilityManager manager = (AccessibilityManager) context.getSystemService(Context.ACCESSIBILITY_SERVICE);
            List<AccessibilityServiceInfo> services = manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            for (AccessibilityServiceInfo service : services) {
                String id = service.getId();
                if (!isSafe(id)) {
                    result.add(new TapFinding(TapFinding.Severity.HIGH, "Accessibility service enabled",
                            "An accessibility service can read your screen and what you type. Review it if you did not enable it.",
                            id));
                }
            }
        } catch (Exception ignored) {
        }
    }

    private boolean isSystem(PackageInfo pkg) {
        return pkg.applicationInfo != null && (pkg.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
    }

    private boolean isSafe(String pkg) {
        if (pkg == null) return true;
        for (String prefix : SAFE_PREFIXES) {
            if (pkg.startsWith(prefix)) return true;
        }
        return false;
    }
}
