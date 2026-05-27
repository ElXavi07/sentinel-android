# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.0.8   | ✅ Current |
| < 1.0.8 | ❌ Not supported |

Only the latest release receives security fixes.

---

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Use GitHub's private security advisory system:
1. Go to the **Security** tab of this repository
2. Click **Report a vulnerability**
3. Fill out the form with as much detail as possible

You will receive a response within 72 hours acknowledging the report. If the issue is confirmed, a fix will be issued and the advisory will be published with full credit to the reporter.

---

## What qualifies

- Code that allows an attacker to bypass a documented security control
- Logic errors in the lockdown, duress, or decommission sequences
- Cryptographic weaknesses in key storage, PBKDF2 implementation, or signature verification
- Privilege escalation beyond what the app documents it needs
- Any behavior where the app does something it claims not to do (network calls, data collection, etc.)

## What does not qualify

- Attacks that require physical access to an already-unlocked device (out of scope by design — root apps cannot defend against a fully cooperating device)
- Issues in third-party Android system components (Magisk, the Android OS, OEM firmware)
- Denial-of-service attacks against the app itself

---

## Disclosure timeline

- **0 days** — Report received, acknowledgment sent
- **7 days** — Initial triage and severity assessment
- **30 days** — Fix developed and tested
- **45 days** — Patched release published, advisory disclosed

If a fix requires more time due to complexity, the reporter is notified with an updated timeline.
