package com.borderprivacy.security;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Legacy JSONL audit log used by older Java receivers and UI history screens.
 * New Kotlin enforcement code should prefer com.borderprivacy.security.audit.AuditLog
 * for structured feature/level logging unless it must interoperate with this
 * JSON event stream.
 */
public final class AuditLog {
    /** Rotate the active log to .old.jsonl when it exceeds this size. */
    private static final long MAX_FILE_BYTES = 1024 * 1024L; // 1 MB

    private final File file;

    AuditLog(Context context) {
        file = new File(context.getFilesDir(), "audit-events.jsonl");
    }

    synchronized void append(String type, String detail) {
        maybeRotate();
        try (FileOutputStream out = new FileOutputStream(file, true)) {
            JSONObject event = new JSONObject()
                    .put("timeUtc", nowUtc())
                    .put("type", type)
                    .put("detail", detail);
            out.write((event.toString() + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            android.util.Log.e("AuditLog", "Failed to write audit event: " + e.getMessage(), e);
        }
    }

    /**
     * Returns the last {@code maxLines} events in chronological order.
     * Uses a backward-seeking RandomAccessFile so only the tail of the file
     * is touched — the whole file is never loaded into RAM.
     */
    synchronized JSONArray readLatest(int maxLines) {
        JSONArray events = new JSONArray();
        if (!file.exists() || file.length() == 0) return events;
        try (RandomAccessFile raf = new RandomAccessFile(file, "r")) {
            long fileSize = raf.length();

            // Collect byte positions of the last (maxLines) newline characters.
            // newlinePos[0] is the virtual end-of-file; subsequent entries go backward.
            List<Long> newlinePos = new ArrayList<>();
            newlinePos.add(fileSize); // sentinel: one past the last byte

            byte[] buf = new byte[4096];
            long pos = fileSize - 1;
            while (pos >= 0 && newlinePos.size() <= maxLines) {
                int chunkSize = (int) Math.min(buf.length, pos + 1);
                long chunkStart = pos - chunkSize + 1;
                raf.seek(chunkStart);
                raf.readFully(buf, 0, chunkSize);
                for (int i = chunkSize - 1; i >= 0; i--) {
                    if (buf[i] == '\n') {
                        newlinePos.add(chunkStart + i);
                        if (newlinePos.size() > maxLines) break;
                    }
                }
                pos = chunkStart - 1;
            }

            // Read lines in chronological order.
            // newlinePos.get(0) = fileSize (end); newlinePos.get(k) = position of k-th newline from end.
            // Line k spans from newlinePos.get(k)+1 to newlinePos.get(k-1) (exclusive).
            int lineCount = Math.min(maxLines, newlinePos.size() - 1);
            for (int i = lineCount; i >= 1; i--) {
                long lineStart = newlinePos.get(i) + 1;
                long lineEnd   = newlinePos.get(i - 1);
                int  lineLen   = (int) (lineEnd - lineStart);
                if (lineLen <= 0) continue;
                byte[] lineBytes = new byte[lineLen];
                raf.seek(lineStart);
                raf.readFully(lineBytes);
                String line = new String(lineBytes, StandardCharsets.UTF_8).trim();
                if (!line.isEmpty()) {
                    try { events.put(new JSONObject(line)); } catch (Exception ignored) {}
                }
            }
        } catch (Exception e) {
            android.util.Log.e("AuditLog", "Failed to read audit events: " + e.getMessage(), e);
        }
        return events;
    }

    // ── Internal helpers ──────────────────────────────────────────────────────

    /**
     * If the active log exceeds MAX_FILE_BYTES, rename it to audit-events.old.jsonl
     * (overwriting any previous backup) and start a fresh file.
     * Called inside the synchronized append() block.
     */
    private void maybeRotate() {
        if (!file.exists() || file.length() < MAX_FILE_BYTES) return;
        File old = new File(file.getParentFile(), "audit-events.old.jsonl");
        if (old.exists()) old.delete();
        //noinspection ResultOfMethodCallIgnored
        file.renameTo(old);
        // file no longer exists; next FileOutputStream(file, true) creates a fresh one.
    }

    private static String nowUtc() {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date());
    }
}
