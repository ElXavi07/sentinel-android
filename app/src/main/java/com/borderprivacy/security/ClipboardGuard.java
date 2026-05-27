package com.borderprivacy.security;

import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Handler;
import android.os.Looper;

import org.json.JSONArray;
import org.json.JSONObject;

final class ClipboardGuard {
    static final String PREF_ENABLED = "clipboard_guard_enabled";
    private static final String PREF_LOG = "clipboard_log";
    private static final String PREF_LAST_CLEAR = "clipboard_last_clear_ms";
    private static final long CLEAR_DELAY_MS = 60_000L;

    private final Context context;
    private final ClipboardManager clipboardManager;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final AuditLog auditLog;
    private final Runnable clearRunnable = this::clearNow;
    private final ClipboardManager.OnPrimaryClipChangedListener listener;
    private boolean registered;

    ClipboardGuard(Context context) {
        this.context = context.getApplicationContext();
        this.clipboardManager = (ClipboardManager) this.context.getSystemService(Context.CLIPBOARD_SERVICE);
        this.auditLog = new AuditLog(context);
        this.listener = () -> {
            String description = describeClip();
            auditLog.append("CLIPBOARD_WRITTEN", description);
            appendLog("written", description);
            handler.removeCallbacks(clearRunnable);
            handler.postDelayed(clearRunnable, CLEAR_DELAY_MS);
        };
    }

    void enable() {
        prefs().edit().putBoolean(PREF_ENABLED, true).apply();
        if (!registered && clipboardManager != null) {
            clipboardManager.addPrimaryClipChangedListener(listener);
            registered = true;
        }
    }

    void disable() {
        prefs().edit().putBoolean(PREF_ENABLED, false).apply();
        handler.removeCallbacks(clearRunnable);
        if (registered && clipboardManager != null) {
            clipboardManager.removePrimaryClipChangedListener(listener);
            registered = false;
        }
    }

    void clearNow() {
        if (clipboardManager == null) {
            return;
        }
        try {
            if (android.os.Build.VERSION.SDK_INT >= 28) {
                clipboardManager.clearPrimaryClip();
            } else {
                clipboardManager.setPrimaryClip(ClipData.newPlainText("", ""));
            }
            prefs().edit().putLong(PREF_LAST_CLEAR, System.currentTimeMillis()).apply();
            auditLog.append("CLIPBOARD_CLEARED", "Clipboard cleared by guard");
            appendLog("cleared", "Clipboard cleared by guard");
        } catch (Exception e) {
            auditLog.append("CLIPBOARD_CLEAR_FAILED", e.toString());
        }
    }

    JSONArray getLog() {
        try {
            return new JSONArray(prefs().getString(PREF_LOG, "[]"));
        } catch (Exception e) {
            return new JSONArray();
        }
    }

    boolean isEnabled() {
        return prefs().getBoolean(PREF_ENABLED, false);
    }

    long lastClearMs() {
        return prefs().getLong(PREF_LAST_CLEAR, 0L);
    }

    private void appendLog(String event, String description) {
        try {
            JSONArray old = getLog();
            JSONArray next = new JSONArray();
            next.put(new JSONObject()
                    .put("timeMs", System.currentTimeMillis())
                    .put("event", event)
                    .put("description", description));
            for (int i = 0; i < Math.min(9, old.length()); i++) {
                next.put(old.getJSONObject(i));
            }
            prefs().edit().putString(PREF_LOG, next.toString()).apply();
        } catch (Exception ignored) {
        }
    }

    private String describeClip() {
        try {
            ClipDescription description = clipboardManager.getPrimaryClipDescription();
            if (description == null) {
                return "Clipboard changed";
            }
            String label = description.getLabel() == null ? "" : description.getLabel().toString();
            String mime = description.getMimeTypeCount() > 0 ? description.getMimeType(0) : "unknown";
            return (label.isEmpty() ? "Clipboard" : label) + " (" + mime + ")";
        } catch (Exception e) {
            return "Clipboard changed";
        }
    }

    private SharedPreferences prefs() {
        return context.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE);
    }
}
