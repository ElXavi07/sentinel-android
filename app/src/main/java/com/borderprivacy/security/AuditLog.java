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

final class AuditLog {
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
