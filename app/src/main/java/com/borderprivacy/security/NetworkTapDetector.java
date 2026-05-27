package com.borderprivacy.security;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.provider.Settings;
import android.telephony.TelephonyManager;

import java.net.NetworkInterface;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;

final class NetworkTapDetector {
    private final Context context;
    private final RootShell rootShell = new RootShell();
    private final SharedPreferences prefs;

    NetworkTapDetector(Context context) {
        this.context = context.getApplicationContext();
        prefs = context.getSharedPreferences("tap_detection", Context.MODE_PRIVATE);
    }

    TapDetectionResult scan() {
        TapDetectionResult result = new TapDetectionResult("Network Tap");
        checkProxy(result);
        checkVpn(result);
        checkUserCa(result);
        checkCellDowngrade(result);
        checkDns(result);
        return result;
    }

    TapDetectionResult lightweightScan() {
        TapDetectionResult result = new TapDetectionResult("Network Tap");
        checkUserCa(result);
        return result;
    }

    private void checkProxy(TapDetectionResult result) {
        try {
            String proxy = Settings.Global.getString(context.getContentResolver(), "http_proxy");
            if (suspiciousProxy(proxy)) {
                result.add(new TapFinding(TapFinding.Severity.HIGH, "Suspicious network proxy detected",
                        "Your phone's network traffic may be routed through a third-party server. Proxy address: " + proxy,
                        "Settings.Global http_proxy=" + proxy));
            }
            Uri uri = Uri.parse("content://telephony/carriers");
            if (context.checkSelfPermission("android.permission.READ_APN_SETTINGS") != PackageManager.PERMISSION_GRANTED) {
                return;
            }
            try (Cursor cursor = context.getContentResolver().query(uri, new String[]{"proxy", "mmsc"}, null, null, null)) {
                if (cursor != null) {
                    while (cursor.moveToNext()) {
                        String apnProxy = cursor.getString(0);
                        if (suspiciousProxy(apnProxy)) {
                            result.add(new TapFinding(TapFinding.Severity.HIGH, "Suspicious APN proxy detected",
                                    "Your mobile network settings include a proxy. Proxy address: " + apnProxy,
                                    "APN proxy=" + apnProxy + " mmsc=" + cursor.getString(1)));
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
    }

    private void checkVpn(TapDetectionResult result) {
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces.hasMoreElements()) {
                String name = interfaces.nextElement().getName();
                if (name.startsWith("tun") || name.startsWith("ppp")) {
                    result.add(new TapFinding(TapFinding.Severity.MEDIUM, "Active VPN or tunnel interface detected",
                            "A VPN or tunnel is active. If you did not enable this yourself, traffic may be redirected.",
                            "Interface=" + name));
                }
            }
            ConnectivityManager manager = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            for (Network network : manager.getAllNetworks()) {
                NetworkCapabilities caps = manager.getNetworkCapabilities(network);
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    result.add(new TapFinding(TapFinding.Severity.MEDIUM, "Active VPN detected",
                            "Android reports an active VPN connection. Review it if you did not enable it.",
                            "NetworkCapabilities TRANSPORT_VPN"));
                }
            }
        } catch (Exception ignored) {
        }
    }

    private void checkUserCa(TapDetectionResult result) {
        try {
            KeyStore store = KeyStore.getInstance("AndroidCAStore");
            store.load(null);
            int userCount = 0;
            Enumeration<String> aliases = store.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                if (alias != null && alias.startsWith("user:")) userCount++;
            }
            if (userCount > 0) {
                result.add(new TapFinding(TapFinding.Severity.HIGH, "Custom SSL certificate installed",
                        "A custom security certificate has been added. This can allow encrypted web traffic to be intercepted. Count: " + userCount,
                        "User CA certificates=" + userCount));
            }
        } catch (Exception ignored) {
        }
    }

    private void checkCellDowngrade(TapDetectionResult result) {
        try {
            TelephonyManager manager = (TelephonyManager) context.getSystemService(Context.TELEPHONY_SERVICE);
            int current = manager.getNetworkType();
            int previous = prefs.getInt("last_network_type", current);
            prefs.edit().putInt("last_network_type", current).apply();
            if (!is2g(previous) && is2g(current)) {
                result.add(new TapFinding(TapFinding.Severity.HIGH, "Unexpected network downgrade to 2G detected",
                        "Your phone dropped from a faster network to 2G. Surveillance devices can force this downgrade, but weak signal can also cause it.",
                        "Previous=" + previous + " current=" + current + " operator=" + manager.getNetworkOperatorName()));
            }
        } catch (Exception ignored) {
        }
    }

    private void checkDns(TapDetectionResult result) {
        Set<String> safe = new HashSet<>(Arrays.asList("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220"));
        String dnsProps = rootShell.run("printf '%s\\n%s\\n' \"$(getprop net.dns1)\" \"$(getprop net.dns2)\"").stdout;
        String[] values = dnsProps.split("\\R", -1);
        String[] props = {"net.dns1", "net.dns2"};
        for (int i = 0; i < props.length; i++) {
            String prop = props[i];
            String dns = values.length > i ? values[i].trim() : "";
            if (!dns.isEmpty() && !safe.contains(dns) && !dns.startsWith("192.168.") && !dns.startsWith("10.")) {
                result.add(new TapFinding(TapFinding.Severity.MEDIUM, "Unusual DNS server active",
                        "Your device is using an unexpected DNS server (" + dns + "). DNS can reveal which services you connect to.",
                        prop + "=" + dns));
            }
        }
    }

    private boolean suspiciousProxy(String value) {
        if (value == null) return false;
        String v = value.trim().toLowerCase();
        return !v.isEmpty() && !v.contains("localhost") && !v.contains("127.0.0.1");
    }

    private boolean is2g(int type) {
        return type == TelephonyManager.NETWORK_TYPE_GPRS
                || type == TelephonyManager.NETWORK_TYPE_EDGE
                || type == TelephonyManager.NETWORK_TYPE_CDMA
                || type == TelephonyManager.NETWORK_TYPE_1xRTT
                || type == TelephonyManager.NETWORK_TYPE_IDEN
                || type == TelephonyManager.NETWORK_TYPE_GSM;
    }
}
