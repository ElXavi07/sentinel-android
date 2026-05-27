package com.borderprivacy.security;

import android.media.ExifInterface;
import android.os.Environment;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

final class MetadataScrubber {
    private static final String[] TAGS = {
            ExifInterface.TAG_GPS_LATITUDE,
            ExifInterface.TAG_GPS_LONGITUDE,
            ExifInterface.TAG_GPS_ALTITUDE,
            ExifInterface.TAG_GPS_DATESTAMP,
            ExifInterface.TAG_GPS_TIMESTAMP,
            ExifInterface.TAG_MAKE,
            ExifInterface.TAG_MODEL,
            ExifInterface.TAG_SOFTWARE,
            ExifInterface.TAG_DATETIME,
            ExifInterface.TAG_DATETIME_ORIGINAL,
            ExifInterface.TAG_DATETIME_DIGITIZED,
            ExifInterface.TAG_ARTIST,
            ExifInterface.TAG_COPYRIGHT,
            ExifInterface.TAG_USER_COMMENT,
            ExifInterface.TAG_IMAGE_DESCRIPTION
    };

    JSONObject scrubFile(File file) throws Exception {
        JSONObject before = getExifSummary(file);
        ExifInterface exif = new ExifInterface(file.getAbsolutePath());
        int removed = 0;
        for (String tag : TAGS) {
            if (exif.getAttribute(tag) != null) {
                exif.setAttribute(tag, null);
                removed++;
            }
        }
        exif.saveAttributes();
        return new JSONObject()
                .put("path", file.getAbsolutePath())
                .put("fieldsRemoved", removed)
                .put("before", before);
    }

    JSONObject scrubDirectory(String path) throws Exception {
        List<File> files = new ArrayList<>();
        collectImages(new File(path), files);
        return scrubFiles(files);
    }

    JSONObject scrubRecent(int count) throws Exception {
        File camera = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DCIM), "Camera");
        List<File> files = new ArrayList<>();
        collectImages(camera, files);
        files.sort((a, b) -> Long.compare(b.lastModified(), a.lastModified()));
        if (files.size() > count) {
            files = new ArrayList<>(files.subList(0, count));
        }
        return scrubFiles(files);
    }

    JSONObject getExifSummary(File file) throws Exception {
        ExifInterface exif = new ExifInterface(file.getAbsolutePath());
        JSONArray present = new JSONArray();
        for (String tag : TAGS) {
            if (exif.getAttribute(tag) != null) {
                present.put(tag);
            }
        }
        return new JSONObject()
                .put("path", file.getAbsolutePath())
                .put("presentFields", present)
                .put("count", present.length());
    }

    private JSONObject scrubFiles(List<File> files) throws Exception {
        JSONArray results = new JSONArray();
        int removed = 0;
        for (File file : files) {
            JSONObject result = scrubFile(file);
            removed += result.optInt("fieldsRemoved");
            results.put(result);
        }
        return new JSONObject()
                .put("filesProcessed", files.size())
                .put("fieldsRemoved", removed)
                .put("results", results);
    }

    private void collectImages(File dir, List<File> out) {
        if (dir == null || !dir.exists()) {
            return;
        }
        File[] files = dir.listFiles();
        if (files == null) {
            return;
        }
        Arrays.sort(files, Comparator.comparing(File::getName));
        for (File file : files) {
            if (file.isDirectory()) {
                collectImages(file, out);
            } else if (isImage(file)) {
                out.add(file);
            }
        }
    }

    private boolean isImage(File file) {
        String name = file.getName().toLowerCase(java.util.Locale.US);
        return name.endsWith(".jpg") || name.endsWith(".jpeg") || name.endsWith(".png");
    }
}
