package com.borderprivacy.security;

import android.content.Context;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Fetches the best available device location.
 *
 * Strategy (called from a background thread — blocks up to 10 s):
 *  1. Request a fresh single-shot location update with a 10-second timeout.
 *     Uses LocationManager.getCurrentLocation() on API 30+;
 *     falls back to requestSingleUpdate() on API 28-29.
 *  2. If the fresh request times out or fails, fall back to getLastKnownLocation().
 *  3. Format as a Maps URL + coordinate string for SMS.
 */
final class LocationReporter {

    private static final long FRESH_TIMEOUT_MS = 10_000L;

    private final Context context;

    LocationReporter(Context context) {
        this.context = context.getApplicationContext();
    }

    /**
     * Blocks up to 10 seconds for a fresh GPS/network fix, then falls back to
     * last-known. Must be called from a background thread.
     */
    String getLocationSms() {
        try {
            LocationManager lm = (LocationManager)
                    context.getSystemService(Context.LOCATION_SERVICE);
            if (lm == null) return "Location: unavailable";

            Location best = requestFresh(lm);
            if (best == null) best = bestLastKnown(lm);
            if (best == null) return "Location: no fix available";

            return format(best);
        } catch (Exception e) {
            return "Location: error (" + e.getMessage() + ")";
        }
    }

    // ── Fresh single-shot request ─────────────────────────────────────────────

    /** Tries GPS then network; returns first non-null fresh fix, or null. */
    private Location requestFresh(LocationManager lm) {
        for (String provider : new String[]{
                LocationManager.GPS_PROVIDER,
                LocationManager.NETWORK_PROVIDER}) {
            try