package com.borderprivacy.security;

import android.Manifest;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

final class WifiThreatDetector {
    private static final String PREF_KNOWN = "known_ssids";
    private final Context context;

    WifiThreatDetector(Context context) {
        this.context = context.getApplicationContext();
    }

    TapDetectionResult scan() {
        TapDetectionResult result = new TapDetectionResult("WiFi");
        WifiManager wifi = (WifiManager) context.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        if (wifi == null) {
            result.add(new TapFinding(TapFinding.Severity.LOW, "WiFi status unavailable", "Android did not expose WiFi status to the app.", "WifiManager unavailable"));
            return result;
        }
        try {
            WifiInfo info = wifi.getConnectionInfo();
            if (info == null || info.getNetworkId() == -1) {
                return result;
            }
            String ssid = cleanSsid(info.getSSID());
            int rssi = info.getRssi();
            if (isOpenNetwork(wifi, ssid, info.getBSSID())) {
                result.add(new TapFinding(TapFinding.Severity.HIGH, "Connected to open WiFi", "This network is not encrypted. Anyone nearby may observe traffic metadata.", "SSID=" + ssid));
            }
            if (duplicateSsid(wifi, ssid, info.getBSSID())) {
                result.add(new TapFinding(TapFinding.Severity.HIGH, "Duplicate WiFi name detected", "Another device is broadcasting the same network name. This can indicate an evil twin access point.", "SSID=" + ssid));
            }
            if (rssi < -85) {
                result.add(new TapFinding(TapFinding.Severity.LOW, "Very weak WiFi signal", "The phone is connected to a weak access point. Confirm this is the network you intended to use.", "RSSI=" + rssi));
            }
            if (!ssid.isEmpty() && !knownSsids().contains(ssid)) {
                result.add(new TapFinding(TapFinding.Severity.LOW, "Unknown WiFi network", "This network is not on your known list.", "SSID=" + ssid));
            }
        } catch (Exception e) {
            result.add(new TapFinding(TapFinding.Severity.LOW, "WiFi scan limited", "Android limited WiFi scan details.", e.toString()));
        }
        return result;
    }

    void addKnownNetwork(String ssid) {
        try {
            Set<String> set = knownSsids();
            set.add(cleanSsid(ssid));
            JSONArray array = new JSONArray();
            for (String value : set) {
                array.put(value);
            }
            prefs().edit().putString(PREF_KNOWN, array.toString()).apply();
        } catch (Exception ignored) {
        }
    }

    JSONObject getCurrentNetworkInfo() throws Exception {
        WifiManager wifi = (WifiManager) context.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        WifiInfo info = wifi == null ? null : wifi.getConnectionInfo();
        if (info == null) {
            return new JSONObject().put("connected", false);
        }
        String ssid = cleanSsid(info.getSSID());
        return new JSONObject()
                .put("connected", info.getNetworkId() != -1)
                .put("ssid", ssid)
                .put("bssid", info.getBSSID())
                .put("rssi", info.getRssi())
                .put("known", knownSsids().contains(ssid));
    }

    private boolean isOpenNetwork(WifiManager wifi, String ssid, String bssid) {
        for (ScanResult scan : scanResults(wifi)) {
            if (cleanSsid(scan.SSID).equals(ssid) && (bssid == null || bssid.equals(scan.BSSID))) {
                String caps = scan.capabilities == null ? "" : scan.capabilities;
                return !caps.contains("WEP") && !caps.contains("WPA") && !caps.contains("EAP") && !caps.contains("SAE");
            }
        }
        return false;
    }

    private boolean duplicateSsid(WifiManager wifi, String ssid, String currentBssid) {
        Set<String> bssids = new HashSet<>();
        for (ScanResult scan : scanResults(wifi)) {
            if (cleanSsid(scan.SSID).equals(ssid) && scan.BSSID != null) {
                bssids.add(scan.BSSID);
            }
        }
        return currentBssid != null && bssids.size() > 1;
    }

    private List<ScanResult> scanResults(WifiManager wifi) {
        if (context.checkSelfPermission(Manifest.permission.ACCESS_WIFI_STATE) != PackageManager.PERMISSION_GRANTED) {
            return java.util.Collections.emptyList();
        }
        try {
            return wifi.getScanResults();
        } catch (Exception e) {
            return java.util.Collections.emptyList();
        }
    }

    private Set<String> knownSsids() throws Exception {
        Set<String> set = new HashSet<>();
        JSONArray array = new JSONArray(prefs().getString(PREF_KNOWN, "[]"));
        for (int i = 0; i < array.length(); i++) {
            set.add(array.optString(i));
        }
        return set;
    }

    private String cleanSsid(String ssid) {
        if (ssid == null || "<unknown ssid>".equals(ssid)) {
            return "";
        }
        if (ssid.startsWith("\"") && ssid.endsWith("\"") && ssid.length() > 1) {
            return ssid.substring(1, ssid.length() - 1);
        }
        return ssid;
    }

    private SharedPreferences prefs() {
        return context.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE);
    }
}
