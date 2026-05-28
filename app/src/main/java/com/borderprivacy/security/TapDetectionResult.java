package com.borderprivacy.security;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

public final class TapDetectionResult {
    final String category;
    final List<TapFinding> findings = new ArrayList<>();

    public TapDetectionResult(String category) {
        this.category = category;
    }

    public void add(TapFinding finding) {
        findings.add(finding);
    }

    public boolean hasHigh() {
        for (TapFinding finding : findings) {
            if (finding.severity == TapFinding.Severity.HIGH) return true;
        }
        return false;
    }

    public int count(TapFinding.Severity severity) {
        int count = 0;
        for (TapFinding finding : findings) {
            if (finding.severity == severity) count++;
        }
        return count;
    }

    public JSONObject toJson() throws Exception {
        JSONArray array = new JSONArray();
        for (TapFinding finding : findings) array.put(finding.toJson());
        return new JSONObject()
                .put("category", category)
                .put("high", count(TapFinding.Severity.HIGH))
                .put("medium", count(TapFinding.Severity.MEDIUM))
                .put("low", count(TapFinding.Severity.LOW))
                .put("findings", array);
    }
}
