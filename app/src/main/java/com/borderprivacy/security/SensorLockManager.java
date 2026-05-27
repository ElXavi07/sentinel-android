package com.borderprivacy.security;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

final class SensorLockManager {
    static final String PREF_MIC = "sensor_mic_locked";
    static final String PREF_CAMERA = "sensor_camera_locked";
    static final String PREF_MOTION = "sensor_motion_locked";
    private static final String PREFS = AuditMonitorService.PREFS;

    private final Context context;
    private final RootShell rootShell = new RootShell();
    private final AuditLog auditLog;

    SensorLockManager(Context context) {
        this.context = context.getApplicationContext();
        this.auditLog = new AuditLog(context);
    }

    JSONObject lockMicrophone() throws Exception {
        JSONArray attempts = new JSONArray();
        attempts.put(rootAttempt("sensorPrivacy", "cmd sensor_privacy enable 0 microphone"));
        attempts.put(rootAttempt("setting", "settings put global microphone_mute_state 1"));
        JSONObject appOps = setAppOpsForPermission("android.permission.RECORD_AUDIO", new String[]{"RECORD_AUDIO"}, "deny");
        boolean ok = anyOk(attempts) || appOps.optInt("packagesChanged", 0) > 0;
        prefs().edit().putBoolean(PREF_MIC, ok).apply();
        auditLog.append("sensor_mic_locked", "ok=" + ok + "; appOps=" + appOps.optInt("packagesChanged", 0));
        return new JSONObject()
                .put("sensor", "microphone")
                .put("locked", ok)
                .put("attempts", attempts)
                .put("appOps", appOps);
    }

    JSONObject unlockMicrophone() throws Exception {
        JSONArray attempts = new JSONArray();
        attempts.put(rootAttempt("sensorPrivacy", "cmd sensor_privacy disable 0 microphone"));
        attempts.put(rootAttempt("setting", "settings put global microphone_mute_state 0"));
        JSONObject appOps = setAppOpsForPermission("android.permission.RECORD_AUDIO", new String[]{"RECORD_AUDIO"}, "default");
        prefs().edit().putBoolean(PREF_MIC, false).apply();
        auditLog.append("sensor_mic_unlocked", "attempts=" + attempts.length() + "; appOps=" + appOps.optInt("packagesChanged", 0));
        return new JSONObject()
                .put("sensor", "microphone")
                .put("locked", false)
                .put("attempts", attempts)
                .put("appOps", appOps);
    }

    JSONObject lockCamera() throws Exception {
        JSONArray attempts = new JSONArray();
        attempts.put(rootAttempt("sensorPrivacy", "cmd sensor_privacy enable 0 camera"));
        attempts.put(rootAttempt("setting", "settings put global camera_disabled 1"));
        boolean policyOk = setCameraPolicy(true);
        JSONObject appOps = setAppOpsForPermission("android.permission.CAMERA", new String[]{"CAMERA"}, "deny");
        boolean ok = anyOk(attempts) || policyOk || appOps.optInt("packagesChanged", 0) > 0;
        prefs().edit().putBoolean(PREF_CAMERA, ok).apply();
        auditLog.append("sensor_camera_locked", "ok=" + ok + "; policyOk=" + policyOk + "; appOps=" + appOps.optInt("packagesChanged", 0));
        return new JSONObject()
                .put("sensor", "camera")
                .put("locked", ok)
                .put("devicePolicyApplied", policyOk)
                .put("attempts", attempts)
                .put("appOps", appOps);
    }

    JSONObject unlockCamera() throws Exception {
        JSONArray attempts = new JSONArray();
        attempts.put(rootAttempt("sensorPrivacy", "cmd sensor_privacy disable 0 camera"));
        attempts.put(rootAttempt("setting", "settings put global camera_disabled 0"));
        boolean policyOk = setCameraPolicy(false);
        JSONObject appOps = setAppOpsForPermission("android.permission.CAMERA", new String[]{"CAMERA"}, "default");
        prefs().edit().putBoolean(PREF_CAMERA, false).apply();
        auditLog.append("sensor_camera_unlocked", "policyOk=" + policyOk + "; appOps=" + appOps.optInt("packagesChanged", 0));
        return new JSONObject()
                .put("sensor", "camera")
                .put("locked", false)
                .put("devicePolicyApplied", policyOk)
                .put("attempts", attempts)
                .put("appOps", appOps);
    }

    JSONObject lockMotionSensors() throws Exception {
        JSONArray attempts = motionAttempts("0");
        JSONObject bodyOps = setAppOpsForPermission("android.permission.BODY_SENSORS", new String[]{"BODY_SENSORS"}, "deny");
        JSONObject activityOps = setAppOpsForPermission("android.permission.ACTIVITY_RECOGNITION", new String[]{"ACTIVITY_RECOGNITION"}, "deny");
        boolean ok = anyOk(attempts) || bodyOps.optInt("packagesChanged", 0) > 0 || activityOps.optInt("packagesChanged", 0) > 0;
        prefs().edit().putBoolean(PREF_MOTION, ok).apply();
        auditLog.append("sensor_motion_locked", "ok=" + ok + "; bodyOps=" + bodyOps.optInt("packagesChanged", 0) + "; activityOps=" + activityOps.optInt("packagesChanged", 0));
        return new JSONObject()
                .put("sensor", "motion")
                .put("locked", ok)
                .put("attempts", attempts)
                .put("bodySensorAppOps", bodyOps)
                .put("activityRecognitionAppOps", activityOps)
                .put("note", "Android does not expose a universal public switch for every accelerometer/gyro. Sentinel applies supported root/sysfs controls plus AppOps for protected motion-related permissions.");
    }

    JSONObject unlockMotionSensors() throws Exception {
        JSONArray attempts = motionAttempts("1");
        JSONObject bodyOps = setAppOpsForPermission("android.permission.BODY_SENSORS", new String[]{"BODY_SENSORS"}, "default");
        JSONObject activityOps = setAppOpsForPermission("android.permission.ACTIVITY_RECOGNITION", new String[]{"ACTIVITY_RECOGNITION"}, "default");
        prefs().edit().putBoolean(PREF_MOTION, false).apply();
        auditLog.append("sensor_motion_unlocked", "attempts=" + attempts.length());
        return new JSONObject()
                .put("sensor", "motion")
                .put("locked", false)
                .put("attempts", attempts)
                .put("bodySensorAppOps", bodyOps)
                .put("activityRecognitionAppOps", activityOps);
    }

    JSONArray lockAll() throws Exception {
        JSONArray results = new JSONArray();
        results.put(lockMicrophone());
        results.put(lockCamera());
        results.put(lockMotionSensors());
        return results;
    }

    JSONArray unlockAll() throws Exception {
        JSONArray results = new JSONArray();
        results.put(unlockMicrophone());
        results.put(unlockCamera());
        results.put(unlockMotionSensors());
        return results;
    }

    JSONObject state() throws Exception {
        SharedPreferences p = prefs();
        return new JSONObject()
                .put("microphoneLocked", p.getBoolean(PREF_MIC, false))
                .put("cameraLocked", p.getBoolean(PREF_CAMERA, false))
                .put("motionLocked", p.getBoolean(PREF_MOTION, false));
    }

    private JSONArray motionAttempts(String value) throws Exception {
        JSONArray attempts = new JSONArray();
        attempts.put(rootAttempt("globalSensorsOff", "settings put global sensors_off " + ("0".equals(value) ? "1" : "0")));
        attempts.put(rootAttempt("secureSensorsOff", "settings put secure sensors_off " + ("0".equals(value) ? "1" : "0")));
        attempts.put(rootAttempt("iioAndClassSensorEnable", motionShell(value)));
        return attempts;
    }

    private String motionShell(String value) {
        return "changed=0; for p in "
                + "/sys/bus/iio/devices/*/enable "
                + "/sys/class/sensors/*/enable "
                + "/sys/devices/virtual/sensors/*/enable; do "
                + "[ -e \"$p\" ] || continue; "
                + "case \"$p\" in *accel*|*gyro*|*motion*|*step*|*tilt*) echo " + value + " > \"$p\" 2>/dev/null && changed=1;; esac; "
                + "done; [ \"$changed\" = 1 ]";
    }

    private JSONObject setAppOpsForPermission(String permission, String[] ops, String mode) throws Exception {
        List<String> packages = packagesRequesting(permission);
        int changed = 0;
        JSONArray attempts = new JSONArray();
        for (String pkg : packages) {
            for (String op : ops) {
                RootShell.Result result = rootShell.run("appops set --user 0 " + shellQuote(pkg) + " " + op + " " + mode);
                if (result.ok()) {
                    changed++;
                }
                attempts.put(new JSONObject()
                        .put("package", pkg)
                        .put("op", op)
                        .put("mode", mode)
                        .put("ok", result.ok())
                        .put("stderr", result.stderr));
            }
        }
        if (changed > 0) {
            rootShell.run("appops write-settings");
        }
        return new JSONObject()
                .put("permission", permission)
                .put("mode", mode)
                .put("packagesChecked", packages.size())
                .put("packagesChanged", changed)
                .put("attempts", attempts);
    }

    private List<String> packagesRequesting(String permission) {
        List<String> out = new ArrayList<>();
        try {
            List<PackageInfo> packages = context.getPackageManager().getInstalledPackages(PackageManager.GET_PERMISSIONS);
            for (PackageInfo info : packages) {
                if (info == null || info.packageName == null || context.getPackageName().equals(info.packageName)) {
                    continue;
                }
                String[] requested = info.requestedPermissions;
                if (requested == null) {
                    continue;
                }
                for (String value : requested) {
                    if (permission.equals(value)) {
                        out.add(info.packageName);
                        break;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private JSONObject rootAttempt(String name, String command) throws Exception {
        RootShell.Result result = rootShell.run(command);
        return new JSONObject()
                .put("name", name)
                .put("ok", result.ok())
                .put("stdout", result.stdout)
                .put("stderr", result.stderr);
    }

    private boolean setCameraPolicy(boolean disabled) {
        try {
            DevicePolicyManager dpm = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            ComponentName admin = new ComponentName(context, BorderDeviceAdminReceiver.class);
            if (dpm != null && dpm.isAdminActive(admin)) {
                dpm.setCameraDisabled(admin, disabled);
                return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private boolean anyOk(JSONArray array) {
        for (int i = 0; i < array.length(); i++) {
            if (array.optJSONObject(i) != null && array.optJSONObject(i).optBoolean("ok")) {
                return true;
            }
        }
        return false;
    }

    private String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private SharedPreferences prefs() {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
