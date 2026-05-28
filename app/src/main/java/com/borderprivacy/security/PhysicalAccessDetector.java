package com.borderprivacy.security;

import android.content.Context;
import android.provider.Settings;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

final class PhysicalAccessDetector {
    private final Context context;
    private final AuditLog auditLog;

    PhysicalAccessDetector(Context context) {
        this.context = context.getApplicationContext();
        this.auditLog = new AuditLog(context);
    }

    TapDetectionResult scan() {
        TapDetectionResult result = new TapDetectionResult("Physical Access");
        checkNewPackages(result);
        checkLockedUsbEvents(result);
        checkAdbEnabled(result);
        checkAdbKeys(result);
        checkReboot(result);
        return result;
    }

    TapDetectionResult lightweightScan() {
        TapDetectionResult result = new TapDetectionResult("Physical Access");
        checkAdbEnabled(result);
        checkAdbKeys(result);
        return result;
    }

    private void checkNewPackages(TapDetectionResult result) {
        try {
            JSONObject baseline = readBaseline();
            if (baseline == null) return;
            Set<String> oldPackages = new HashSet<>();
            JSONArray old = baseline.getJSONObject("snapshot").optJSONArray("packages");
            if (old != null) {
                for (int i = 0; i < old.length(); i++) oldPackages.add(old.getJSONObject(i).optString("name"));
            }
            String list = RootCommandExecutor.run(context, "physical access package inventory", "pm list packages").stdout;
            for (String line : list.split("\\R")) {
                if (!line.startsWith("package:")) continue;
                String pkg = line.substring("package:".length());
                if (!oldPackages.contains(pkg)) {
                    result.add(new TapFinding(TapFinding.Severity.MEDIUM, "New app installed since your last baseline: " + pkg,
                            "This app appeared after your device snapshot. If you did not install it, someone may have added it.",
                            pkg));
                }
            }
        } catch (Exception ignored) {
        }
    }

    private void checkLockedUsbEvents(TapDetectionResult result) {
        JSONArray events = auditLog.readLatest(250);
        boolean screenOff = false;
        String screenOffTime = "";
        try {
            for (int i = 0; i < events.length(); i++) {
                JSONObject event = events.getJSONObject(i);
                String type = event.optString("type");
                if ("screen_off".equals(type)) {
                    screenOff = true;
                    screenOffTime = event.optString("timeUtc");
                } else if (screenOff && ("usb_state".equals(type) || type.toLowerCase().contains("adb"))) {
                    result.add(new TapFinding(TapFinding.Severity.HIGH, "USB connection while phone was locked",
                            "Your phone recorded a USB event after the screen was locked. Review this if you did not connect it.",
                            "screenOff=" + screenOffTime + " event=" + event));
                    screenOff = false;
                } else if ("user_present".equals(type)) {
                    screenOff = false;
                }
            }
        } catch (Exception ignored) {
        }
    }

    private void checkAdbEnabled(TapDetectionResult result) {
        try {
            int adb = Settings.Global.getInt(context.getContentResolver(), Settings.Global.ADB_ENABLED, 0);
            if (adb != 0) {
                result.add(new TapFinding(TapFinding.Severity.HIGH, "ADB / Developer options are enabled",
                        "ADB gives computers powerful access to your phone. If you did not enable this, review it immediately.",
                        "adb_enabled=" + adb));
            }
        } catch (Exception ignored) {
        }
    }

    private void checkAdbKeys(TapDetectionResult result) {
        String keys = RootCommandExecutor.run(context, "physical access adb keys", "[ -s /data/misc/adb/adb_keys ] && cat /data/misc/adb/adb_keys || true").stdout;
        if (!keys.trim().isEmpty()) {
            result.add(new TapFinding(TapFinding.Severity.HIGH, "Trusted computer key found in ADB",
                    "A computer is saved as trusted for USB debugging. If you did not approve it, a computer may have accessed your phone.",
                    "adb_keys length=" + keys.length()));
        }
    }

    private void checkReboot(TapDetectionResult result) {
        try {
            JSONObject baseline = readBaseline();
            if (baseline == null) return;
            long baselineTime = baseline.getJSONObject("snapshot").optLong("capturedAtUtc", 0L);
            long bootTime = System.currentTimeMillis() - android.os.SystemClock.elapsedRealtime();
            if (baselineTime > 0 && bootTime > baselineTime) {
                result.add(new TapFinding(TapFinding.Severity.LOW, "Device rebooted since last baseline",
                        "Your phone restarted after the last snapshot. This may be normal, but it is worth noting.",
                        "bootTimeMs=" + bootTime + " baselineMs=" + baselineTime));
            }
        } catch (Exception ignored) {
        }
    }

    private JSONObject readBaseline() {
        try {
            File file = new File(context.getFilesDir(), "baseline.json");
            if (!file.exists()) return null;
            byte[] data = new byte[(int) file.length()];
            try (FileInputStream in = new FileInputStream(file)) {
                int offset = 0;
                int remaining = data.length;
                while (remaining > 0) {
                    int read = in.read(data, offset, remaining);
                    if (read == -1) {
                        break;
                    }
                    offset += read;
                    remaining -= read;
                }
                if (offset != data.length) {
                    return null;
                }
            }
            JSONObject object = new JSONObject(new String(data, StandardCharsets.UTF_8));
            return object.has("snapshot") ? object : null;
        } catch (Exception ignored) {
            return null;
        }
    }
}
