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
            Location best = bestLocation();
            if (best == null) return "Location: no fix available";

            return format(best);
        } catch (Exception e) {
            return "Location: error (" + e.getMessage() + ")";
        }
    }

    String getCoordinatePair() {
        Location best = bestLocation();
        if (best == null) return "unavailable";
        return best.getLatitude() + "," + best.getLongitude();
    }

    String getMapsUrl() {
        String coordinates = getCoordinatePair();
        if ("unavailable".equals(coordinates)) return "Location: no fix available";
        return "https://maps.google.com/?q=" + coordinates;
    }

    private Location bestLocation() {
        LocationManager lm = (LocationManager)
                context.getSystemService(Context.LOCATION_SERVICE);
        if (lm == null) return null;
        Location best = requestFresh(lm);
        if (best == null) best = bestLastKnown(lm);
        return best;
    }

    // ── Fresh single-shot request ─────────────────────────────────────────────

    /** Tries GPS then network; returns first non-null fresh fix, or null. */
    private Location requestFresh(LocationManager lm) {
        for (String provider : new String[]{
                LocationManager.GPS_PROVIDER,
                LocationManager.NETWORK_PROVIDER}) {
            try {
                if (!lm.isProviderEnabled(provider)) continue;
                Location loc = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
                        ? freshApi30(lm, provider)
                        : freshCompat(lm, provider);
                if (loc != null) return loc;
            } catch (SecurityException | IllegalArgumentException ignored) {}
        }
        return null;
    }

    /** API 30+: LocationManager.getCurrentLocation() */
    private Location freshApi30(LocationManager lm, String provider) {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<Location> ref = new AtomicReference<>();
        CancellationSignal signal = new CancellationSignal();
        try {
            lm.getCurrentLocation(provider, signal,
                    Executors.newSingleThreadExecutor(),
                    loc -> { ref.set(loc); latch.countDown(); });
            latch.await(FRESH_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            signal.cancel();
        }
        return ref.get();
    }

    /** API 28-29: requestSingleUpdate() with CountDownLatch */
    private Location freshCompat(LocationManager lm, String provider) {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<Location> ref = new AtomicReference<>();
        LocationListener listener = new LocationListener() {
            @Override public void onLocationChanged(Location loc) {
                ref.set(loc);
                latch.countDown();
            }
            @Override public void onProviderEnabled(String p) {}
            @Override public void onProviderDisabled(String p) { latch.countDown(); }
            // Required on API 28; no-op (deprecated on API 29+)
            @Override public void onStatusChanged(String p, int status, Bundle extras) {}
        };
        try {
            lm.requestSingleUpdate(provider, listener, null);
            latch.await(FRESH_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (SecurityException | IllegalArgumentException ignored) {
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            try { lm.removeUpdates(listener); } catch (Exception ignored2) {}
        }
        return ref.get();
    }

    // ── Last-known fallback ───────────────────────────────────────────────────

    private Location bestLastKnown(LocationManager lm) {
        Location best = null;
        for (String provider : new String[]{
                LocationManager.GPS_PROVIDER,
                LocationManager.NETWORK_PROVIDER,
                LocationManager.PASSIVE_PROVIDER}) {
            try {
                if (!lm.isProviderEnabled(provider)) continue;
                Location loc = lm.getLastKnownLocation(provider);
                if (loc != null && (best == null || loc.getAccuracy() < best.getAccuracy())) {
                    best = loc;
                }
            } catch (SecurityException | IllegalArgumentException ignored) {}
        }
        return best;
    }

    // ── Formatter ─────────────────────────────────────────────────────────────

    private static String format(Location loc) {
        double lat    = loc.getLatitude();
        double lon    = loc.getLongitude();
        float  acc    = loc.getAccuracy();
        long   ageSec = (System.currentTimeMillis() - loc.getTime()) / 1000L;
        return "Lat: " + lat + ", Lon: " + lon
                + " (Accuracy: " + (int) acc + "m)";
    }
}
