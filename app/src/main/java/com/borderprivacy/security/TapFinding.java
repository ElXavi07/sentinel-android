package com.borderprivacy.security;

import org.json.JSONObject;

public final class TapFinding {
    public enum Severity {
        HIGH,
        MEDIUM,
        LOW
    }

    final Severity severity;
    final String title;
    final String description;
    final String detail;

    public TapFinding(Severity severity, String title, String description, String detail) {
        this.severity = severity;
        this.title = title;
        this.description = description;
        this.detail = detail;
    }

    JSONObject toJson() throws Exception {
        return new JSONObject()
                .put("severity", severity.name())
                .put("title", title)
                .put("description", description)
                .put("detail", detail);
    }
}
