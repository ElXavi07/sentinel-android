package com.borderprivacy.security;

import android.os.Build;

final class DeviceBootloaderProfile {
    enum Manufacturer {
        GOOGLE,
        SAMSUNG,
        ONEPLUS,
        XIAOMI,
        MOTOROLA,
        OTHER
    }

    static Manufacturer detect() {
        String manufacturer = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.toLowerCase(java.util.Locale.US).trim();
        if (manufacturer.contains("google")) return Manufacturer.GOOGLE;
        if (manufacturer.contains("samsung")) return Manufacturer.SAMSUNG;
        if (manufacturer.contains("oneplus") || manufacturer.contains("oppo")) return Manufacturer.ONEPLUS;
        if (manufacturer.contains("xiaomi") || manufacturer.contains("redmi") || manufacturer.contains("poco")) return Manufacturer.XIAOMI;
        if (manufacturer.contains("motorola") || manufacturer.contains("moto")) return Manufacturer.MOTOROLA;
        return Manufacturer.OTHER;
    }

    static String getDisplayName() {
        return Build.MANUFACTURER + " / " + Build.MODEL;
    }

    static String getBootloaderNote() {
        switch (detect()) {
            case GOOGLE:
                return "Google Pixel note:\nPixel devices can support bootloader re-locking with trusted operating systems that use their own verified boot keys. Powering off remains the fastest emergency defense.";
            case SAMSUNG:
                return "Samsung note:\nSamsung Knox state can be permanently changed by unlocking. Re-locking may be possible on some devices, but Knox remains tripped. Full power off is the strongest immediate defense.";
            case ONEPLUS:
                return "OnePlus / OPPO note:\nRe-locking after Magisk can wipe data or break root. Treat power off and a minimal travel profile as the practical defense for high-risk physical access.";
            case XIAOMI:
                return "Xiaomi / Redmi / POCO note:\nSome models allow re-locking after flashing signed firmware. EDL/test-point access risk varies by model, so physical control and full power off matter.";
            case MOTOROLA:
                return "Motorola note:\nSome models support re-locking after restoring stock firmware. Check the exact model before attempting this because a bad re-lock can wipe or brick the device.";
            default:
                return "Device note:\nBootloader re-locking support varies by model. Regardless of support, fully powering off the device returns storage to BFU encryption state.";
        }
    }

    static boolean supportsRelocking() {
        switch (detect()) {
            case GOOGLE:
            case MOTOROLA:
                return true;
            default:
                return false;
        }
    }
}
