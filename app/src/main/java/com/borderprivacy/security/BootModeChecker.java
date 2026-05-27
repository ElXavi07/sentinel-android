package com.borderprivacy.security;

import org.json.JSONObject;

/**
 * Reads /proc/cmdline to detect whether the device was recently booted
 * from recovery or fastboot mode.
 *
 * Called from BootReceiver on every boot. If recovery access is detected,
 * the app logs a SECURITY_CRITICAL event and applies maximum lockdown,
 * because an adversary may have just imaged or modified the device.
 */
final class BootModeChecker {

    enum BootMode {
        NORMAL,
        RECOVERY,
        FASTBOOT,
        UNKNOWN
    }

    private final RootShell root = new RootShell();

    BootMode detect() {
        try {
            String cmdline = root.run("cat /proc/cmdline").stdout;
            if (cmdline == null || cmdline.isEmpty()) {
                // Try a direct read as fallback
                cmdline = new String(
                    java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("/proc/cmdline")),
                    java.nio.charset.StandardCharsets.UTF_8);
            }
            return classify(cmdline);
        } catch (Exception e) {
            return BootMode.UNKNOWN;
        }
    }

    JSONObject report() throws Exception {
        BootMode mode = detect();
        boolean suspicious = mode == BootMode.RECOVERY || mode == BootMode.FASTBOOT;
        return new JSONObject()
                .put("bootMode",   mode.name())
                .put("suspicious", suspicious)
                .put("message",    suspicious
                        ? "WARNING: Device appears to have been booted from "
                          + mode.name().toLowerCase() + ". Possible unauthorized access."
                        : "Boot mode normal.");
    }

    private BootMode classify(String cmdline) {
        if (cmdline == null) return BootMode.UNKNOWN;
        String lc = cmdline.toLowerCase(java.util.Locale.US);
        if (lc.contains("androidboot.mode=recovery")
                || lc.contains("skip_initramfs")   // common in TWRP
                || lc.contains("twrp")
                || lc.contains("recovery")) {
            return BootMode.RECOVERY;
        }
        if (lc.contains("androidboot.mode=bootloader")
                || lc.contains("androidboot.mode=ffbm")
                || lc.contains("fastboot")) {
            return BootMode.FASTBOOT;
        }
        return BootMode.NORMAL;
    }
}
