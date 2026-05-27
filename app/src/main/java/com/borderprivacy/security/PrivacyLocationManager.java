package com.borderprivacy.security;

import android.Manifest;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

final class PrivacyLocationManager {
    static final String PREF_LOCATION_KILLED = "location_killed";
    static final String PREF_REVOKED = "location_revoked_packages";
    private final Context context;
    private final RootShell rootShell = new RootShell();
    private final AuditLog auditLog;

    PrivacyLocationManager(Context context) {
        this.context = context.getApplicationContext();
        this.auditLog = new AuditLog(context);
    }

    JSONObject killLocation() throws Exception {
        JSONArray packages = getLocationExposure();
        List<String> commands = new ArrayList<>();
        JSONArray revoked = new JSONArray();
        for (int i = 0; i < packages.length(); i++) {
            JSONObject app = packages.getJSONObject(i);
            String pkg = app.optString("package");
            if (pkg.isEmpty() || isEssential(pkg)) {
                continue;
            }
            commands.add("appops set " + shellQuote(pkg) + " ACCESS_FINE_LOCATION deny");
            commands.add("appops set " + shellQuote(pkg) + " ACCESS_COARSE_LOCATION deny");
            revoked.put(pkg);
        }
        commands.add("settings put secure location_mode 0");
        RootShell.Result result = rootShell.batch(commands.toArray(new String[0]));
        prefs().edit()
                .putBoolean(PREF_LOCATION_KILLED, result.ok())
                .putString(PREF_REVOKED, revoked.toString())
                .apply();
        auditLog.append("location_killed", "packages=" + revoked.length() + "; ok=" + result.ok());
        return new JSONObject()
                .put("ok", result.ok())
                .put("revokedPackages", revoked)
                .put("stderr", result.stderr);
    }

    JSONObject restoreLocation() throws Exception {
        JSONArray revoked = new JSONArray(prefs().getString(PREF_REVOKED, "[]"));
        List<String> commands = new ArrayList<>();
        for (int i = 0; i < revoked.length(); i++) {
            String pkg = revoked.optString(i);
            if (!pkg.isEmpty()) {
                commands.add("appops set " + shellQuote(pkg) + " ACCESS_FINE_LOCATION allow");
                commands.add("appops set " + shellQuote(pkg) + " ACCESS_COARSE_LOCATION allow");
            }
        }
        commands.add("settings put secure location_mode 3");
        RootShell.Result result = rootShell.batch(commands.toArray(new String[0]));
        prefs().edit().putBoolean(PREF_LOCATION_KILLED, false).putString(PREF_REVOKED, "[]").apply();
        auditLog.append("location_restored", "packages=" + revoked.length() + "; ok=" + result.ok());
        return new JSONObject().put("ok", result.ok()).put("restoredPackages", revoked).put("stderr", result.stderr);
    }

    JSONArray getLocationExposure() throws Exception {
        JSONArray result = new JSONArray();
        PackageManager pm = context.getPackageManager();
        for (PackageInfo info : pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
            if (info.requestedPermissions == null || info.applicationInfo == null) {
                continue;
            }
            boolean hasLocation = false;
            for (String permission : info.requestedPermissions) {
                if (Manifest.permission.ACCESS_FINE_LOCATION.equals(permission)
                        || Manifest.permission.ACCESS_COARSE_LOCATION.equals(permission)) {
                    hasLocation = true;
                    break;
                }
            }
            if (hasLocation && !isSystem(info.applicationInfo)) {
                result.put(new JSONObject()
                        .put("package", info.packageName)
                        .put("label", pm.getApplicationLabel(info.applicationInfo).toString()));
            }
        }
        return result;
    }

    boolean isKilled() {
        return prefs().getBoolean(PREF_LOCATION_KILLED, false);
    }

    private boolean isSystem(ApplicationInfo info) {
        return (info.flags & ApplicationInfo.FLAG_SYSTEM) != 0
                || (info.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
    }

    private boolean isEssential(String pkg) {
        return pkg.startsWith("com.android.") || pkg.startsWith("com.google.android.gms");
    }

    private String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private SharedPreferences prefs() {
        return context.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE);
    }
}
