# APK Signing Information

## How to verify a release APK

Every official release APK is signed with the SentinelPrivacy release key. You can verify any APK you received was built from this source and signed by us:

```bash
apksigner verify --print-certs SentinelPrivacy-v1.0.8.apk
```

Compare the output against the certificate fingerprint published below.

---

## v1.0.8 Certificate Fingerprint

Signer certificate:

```text
DN: CN=Sentinel Privacy, OU=Owner, O=Sentinel Privacy, L=Local, ST=CA, C=US
SHA-256: 619e8bee1b84f8cf77e1d742312b98ea5959dc726683efc96e2f2e70b75a566b
SHA-1: bf031f700fbbd50ae4d94d4da6bff692fc6250d6
MD5: 536078422f5f96c7ced01ce94d1b1145
```

To verify from the installed app on a device:

```bash
adb shell dumpsys package com.borderprivacy.security | grep -A 5 "Signatures"
```

---

## What a mismatch means

If the fingerprint you compute does not match what is published here:

- The APK was not built from this source code
- The APK was re-signed after build (common with repackaged malware)
- You did not receive the APK from the official release

Do not install a mismatched APK. Report it via the security advisory process in SECURITY.md.

---

## Building your own signed APK

If you build from source with your own keystore, your fingerprint will be different by design. That is expected — you control your own signing key. Document it in your own fork.

```bash
# Example release-signing.properties structure (never commit real values)
storeFile=path/to/your.keystore
storePassword=your_store_password
keyAlias=your_key_alias
keyPassword=your_key_password
```

See `release-signing.properties.example` for the template.
