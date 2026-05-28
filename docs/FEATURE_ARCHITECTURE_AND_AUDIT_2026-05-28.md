# SentinelPrivacy Feature Architecture and Audit

Date: 2026-05-28

Scope: public source for `com.borderprivacy.security`, the Android app, tests, and the bundled Magisk module.

Purpose: document what has been built since the project started, how each major feature works, why it works, what was fixed in the final audit pass, and what limitations remain.

## Executive Summary

SentinelPrivacy is a rooted Android defensive tool. It combines Android Device Policy Manager, root shell controls, Android Keystore, Jetpack Compose UI, direct-boot-aware receivers, and Magisk boot scripts.

The project is designed around one practical idea: when a phone is at higher physical-access risk, the device should move quickly into a state that is harder to inspect, harder to plug into another machine, harder to keep awake as a data source, and easier for the owner to recover or intentionally shut down.

It is not a magic shield. It raises the cost of attack. Root makes several defenses possible, but root also increases the device attack surface.

## Specialist Review Lenses Used

- Operating System and AOSP: Device Owner wiring, boot receivers, direct-boot behavior, Android users, lock state, Device Policy Manager, permissions, and lifecycle.
- Linux Kernel and Hardware: USB gadget unbind, Type-C role controls, runtime state versus reboot-persistent state, boot timing, and Magisk service hooks.
- Security and Cryptography: duress PIN storage, SMS keyword hashing, key destruction, audit traces, root command trust, and sensitive log reduction.
- Custom Application Development: Compose UI wiring, settings controls, receiver paths, root command helpers, feature state, and module packaging.
- Quality Assurance and Auditing: source trace, build/test checks, install checks, live device checks, and public-release artifact hygiene.

## Current Public State

- App package: `com.borderprivacy.security`
- Current release shown by the Android app: `1.0.9` / `11`
- Current Magisk module metadata: `v1.0.9` / `11`
- Device Owner component: `com.borderprivacy.security/.admin.SentinelAdminReceiver`
- Primary public docs:
  - `README.md`
  - `CHANGELOG.md`
  - `docs/RELEASE_NOTES_1.0.9.md`
  - this document

## Feature Map

### 1. Device Owner and Device Admin Controls

What it does:

- Lets the app use Android Device Policy Manager features when enrolled as Device Owner.
- Locks the screen.
- Disables selected keyguard affordances.
- Applies user restrictions.
- Issues wipe commands where explicitly confirmed.
- Applies failed-password wipe policy when enabled.

How it works:

- Device Owner enrollment points at `SentinelAdminReceiver`.
- Device Policy Manager calls use the same receiver component.
- `device_admin.xml` declares both `force-lock` and `wipe-data`.
- `WipePolicy` calls `setMaximumFailedPasswordsForWipe(...)` through the active `SentinelAdminReceiver`.

Why it works:

- Android only honors Device Policy Manager calls from an active admin component.
- The previous mismatch used the legacy `BorderDeviceAdminReceiver` for failed-password wipe while the device was actually owned by `SentinelAdminReceiver`.
- The final audit fixed that mismatch and added the missing admin policy declaration.

Important files:

- `app/src/main/java/com/borderprivacy/security/admin/SentinelAdminReceiver.kt`
- `app/src/main/java/com/borderprivacy/security/WipePolicy.java`
- `app/src/main/res/xml/device_admin.xml`
- `app/src/main/java/com/borderprivacy/security/VaultSettingsScreen.kt`
- `app/src/main/java/com/borderprivacy/security/SentinelNavHost.kt`

### 2. Lockdown Mode

What it does:

- Locks the device.
- Keeps radios reachable for owner-controlled SMS workflows.
- Disables USB data paths.
- Applies Device Owner restrictions.
- Arms persistent BFU USB defense for reboot survival.

How it works:

- `LockdownManager.activate()` applies runtime lockdown actions and calls `BootDefenseManager.armBfuUsbLock(...)`.
- `BootReceiver` restores lockdown state after boot.
- The final audit added a boot-restore re-arm call so the persistent USB state file is repaired if it is missing.

Why it works:

- Runtime Android settings act immediately.
- Device Policy Manager handles screen lock and restrictions.
- The Magisk state file gives boot scripts a durable signal to continue USB suppression after reboot.

Important files:

- `app/src/main/java/com/borderprivacy/security/LockdownManager.java`
- `app/src/main/java/com/borderprivacy/security/BootReceiver.java`
- `app/src/main/java/com/borderprivacy/security/BootDefenseManager.kt`

### 3. BFU USB Defense

What it does:

- Attempts to make USB charge-only in high-risk states.
- Disables ADB.
- Keeps suppressing USB data after reboot while the BFU lock state remains armed.
- Pushes Type-C roles away from unsafe host/data modes where the kernel exposes role controls.

How it works:

- App runtime paths call `setprop sys.usb.config none`, `setprop persist.sys.usb.config none`, `svc usb setFunctions none`, and disable ADB.
- `UsbDataControllerManager` can unbind the USB gadget controller at runtime.
- `BootDefenseManager` writes `/data/adb/modules/sentinel/udc_lock_active`.
- `magisk_module/udc_bfu_lockdown.sh` checks that state file and loops while it exists, reapplying USB suppression.
- `post-fs-data.sh` and `service.sh` launch the USB defense at boot.

Why it works:

- Runtime USB settings are fast but can be reset by reboot.
- Kernel gadget unbind is stronger but also runtime-only.
- A root-readable Magisk state file plus boot service hook is what makes the defense persist after reboot.

Audit fix:

- The installed live module was still reporting `v1.0.7` while the app was `1.0.9`.
- The module metadata, boot scripts, and bundled module payload were updated to `v1.0.9` / `11`.
- `BootReceiver` now re-arms BFU USB lock during lockdown restore.

Important files:

- `app/src/main/java/com/borderprivacy/security/BootDefenseManager.kt`
- `app/src/main/java/com/borderprivacy/security/usb/UsbDataControllerManager.kt`
- `magisk_module/udc_bfu_lockdown.sh`
- `magisk_module/post-fs-data.sh`
- `magisk_module/service.sh`
- `magisk_module/module.prop`

### 4. Duress PIN and Decoy User

What it does:

- Lets the owner configure a duress PIN.
- When entered, the app switches to a decoy Android user instead of exposing the real profile.
- Hides user-switcher UI where possible.
- Persists duress state across reboot so forced reboot does not land back on the real profile.

How it works:

- The duress PIN is stored separately from the real app gate.
- The duress PIN check uses PBKDF2 and AES-GCM check data rather than storing plaintext.
- The app creates or reuses a persistent decoy Android user.
- The app starts and switches to that user with root commands.
- App-local marker files are still written for compatibility.
- The final audit added mirrored root-readable markers under `/data/adb/modules/sentinel`.
- `magisk_module/service.sh` now checks the root-readable markers before app-data fallback paths.

Why it works:

- Android multi-user isolation hides the real user profile when the system switches users.
- Root can call `am start-user` and `am switch-user`.
- Credential-encrypted app storage is not readable before owner unlock, so the root-readable mirror is required for BFU boot persistence.

Important files:

- `app/src/main/java/com/borderprivacy/security/DuressPinManager.java`
- `app/src/main/java/com/borderprivacy/security/DecoyProfileManager.kt`
- `app/src/main/java/com/borderprivacy/security/DecoyUserSeeder.java`
- `app/src/main/java/com/borderprivacy/security/UserSwitcherHardener.java`
- `magisk_module/service.sh`

### 5. SMS Emergency Commands

What it does:

- Receives a configured SMS keyword.
- Silently handles matching emergency commands.
- Can trigger maximum or medium lockdown behavior.
- Sends telemetry to the configured emergency reporting number.

How it works:

- SMS command enablement and keyword material live in device-protected storage for direct-boot availability.
- The keyword is salted and hashed with PBKDF2.
- Matching uses constant-time byte comparison.
- A WakeLock is held only while handling the command.
- The receiver is permission-protected by Android telephony delivery.
- Release builds do not emit command-match breadcrumbs.

Why it works:

- Device-protected storage is available before first unlock.
- PBKDF2 avoids storing the raw keyword.
- Constant-time comparison avoids leaking match position.
- WakeLock prevents the phone from sleeping mid-command.

Audit fix:

- Removed the old report-to-sender helper path.
- Added a null guard around `PowerManager`.
- Gated diagnostic SMS logs behind debug builds.
- Removed the dead `buildStatus()` helper.

Important files:

- `app/src/main/java/com/borderprivacy/security/SmsCommandReceiver.java`
- `app/src/main/java/com/borderprivacy/security/CommandParser.java`
- `app/src/main/java/com/borderprivacy/security/VaultSettingsScreen.kt`

### 6. Safe Shutdown and Unexpected Shutdown Seal

What it does:

- Treats unexpected shutdown as suspicious.
- On suspicious shutdown, attempts to destroy keys, harden developer options, disable ADB, and suppress USB.
- Provides Safe Shutdown so the owner can intentionally power off without triggering the suspicious-shutdown seal.

How it works:

- `RebootGuard.markIntentional()` records an expected shutdown.
- Safe Shutdown calls `markIntentional()` before issuing the power-off command.
- `ShutdownReceiver` checks whether shutdown was intentional.
- Unexpected shutdown arms BFU USB lock and runs hardening commands.
- `BootReceiver` checks unexpected reboot state after boot and applies defensive hardening.

Why it works:

- Android shutdown broadcasts give a short opportunity to react.
- A persistent expected/unexpected marker lets the next boot distinguish owner-initiated shutdown from suspicious power loss.
- Root commands and DPM controls provide the actual hardening actions.

Audit fix:

- `EmergencyPowerOff` now uses `RebootGuard.markIntentional()`.
- Safe Shutdown was added as a confirmed UI action.
- `RebootGuard.isIntentionalShutdownPending()` no longer writes state while reading.

Important files:

- `app/src/main/java/com/borderprivacy/security/RebootGuard.java`
- `app/src/main/java/com/borderprivacy/security/ShutdownReceiver.java`
- `app/src/main/java/com/borderprivacy/security/EmergencyPowerOff.java`
- `app/src/main/java/com/borderprivacy/security/MainActivity.kt`
- `app/src/main/java/com/borderprivacy/security/SentinelNavHost.kt`

### 7. Force BFU Wipe

What it does:

- Provides a destructive Device Owner wipe action behind a typed confirmation.

How it works:

- The UI requires typing `WIPE`.
- The app verifies Device Owner availability.
- The app calls `DevicePolicyManager.wipeData(...)`.

Why it works:

- Device Owner can request wipe behavior through Android Device Policy Manager.
- The typed confirmation reduces accidental activation.

Important files:

- `app/src/main/java/com/borderprivacy/security/MainActivity.kt`
- `app/src/main/java/com/borderprivacy/security/SentinelNavHost.kt`

### 8. Failed-Password Auto-Wipe

What it does:

- Lets the owner enable Android's failed lock-screen credential wipe policy.

How it works:

- Core Engine Settings exposes a Failed-Password Auto-Wipe toggle.
- `WipePolicy.setDefault()` sets the maximum failed-password attempts threshold.
- `WipePolicy.disable()` clears the threshold.
- The policy uses `SentinelAdminReceiver`, the active Device Owner component.

Why it works:

- Android enforces failed-password wipe at the platform policy layer.
- The app no longer points this policy at an inactive legacy receiver.

Important files:

- `app/src/main/java/com/borderprivacy/security/WipePolicy.java`
- `app/src/main/res/xml/device_admin.xml`
- `app/src/main/java/com/borderprivacy/security/VaultSettingsScreen.kt`
- `app/src/main/java/com/borderprivacy/security/SentinelNavHost.kt`

### 9. Sensor and Radio Hardening

What it does:

- Controls microphone, camera, motion sensor restrictions, airplane-mode state, network radios, and related watchdogs.

How it works:

- Device Policy Manager is used where Android exposes policy APIs.
- Root commands and settings writes provide fallback behavior.
- Boot receivers restore configured states after reboot.

Why it works:

- Android exposes some sensor/radio controls to Device Owner.
- Root fills gaps where normal application APIs cannot enforce a setting.

Important files:

- `app/src/main/java/com/borderprivacy/security/SensorLockManager.kt`
- `app/src/main/java/com/borderprivacy/security/RadioAndUsbHardeningManager.kt`
- `app/src/main/java/com/borderprivacy/security/BootReceiver.java`
- `app/src/main/java/com/borderprivacy/security/NetworkWatchdog.java`
- `app/src/main/java/com/borderprivacy/security/NetworkSecurityMonitorService.kt`

### 10. Physical, Kinetic, and Posture Monitoring

What it does:

- Tracks suspicious movement, network/baseband posture, boot state, bootloader posture, and forensic tripwires.

How it works:

- Foreground services and boot receivers restart monitors.
- Magisk scripts run VFS canary and core-dump suppression hooks.
- Device posture reporters summarize state into user-visible diagnostics.

Why it works:

- Long-running monitors need service lifecycle management.
- Boot hooks catch states before the app UI is opened.
- Posture summaries help the owner see what is armed and what remains exposed.

Important files:

- `app/src/main/java/com/borderprivacy/security/KineticWatchdogService.kt`
- `app/src/main/java/com/borderprivacy/security/DevicePostureReporter.kt`
- `app/src/main/java/com/borderprivacy/security/BaselineCustodyManager.kt`
- `app/src/main/java/com/borderprivacy/security/TamperDetector.kt`
- `magisk_module/vfs_canary_watchdog.sh`
- `magisk_module/core_dump_suppression.sh`

### 11. Trusted Updates and Package Integrity

What it does:

- Supports owner-controlled update checks and package integrity verification paths.
- Records module APK hashes for tamper detection.

How it works:

- `TrustedUpdateManager` validates update metadata and command signatures.
- Magisk `post-fs-data.sh` can compare the system app APK hash to `apk_sha256.txt`.

Why it works:

- Signed update metadata prevents blind trust in arbitrary update instructions.
- Hash checking catches module APK replacement after packaging.

Important files:

- `app/src/main/java/com/borderprivacy/security/TrustedUpdateManager.kt`
- `app/src/main/java/com/borderprivacy/security/TamperDetector.kt`
- `magisk_module/post-fs-data.sh`
- `magisk_module/apk_sha256.txt`

### 12. User Interface and Control Wiring

What it does:

- Presents protected settings, tactical controls, travel/security actions, and destructive actions.
- Uses explicit confirmations for destructive commands.

How it works:

- `MainActivity.kt` creates the manager graph.
- `SentinelNavHost.kt` routes screens and action callbacks.
- `VaultSettingsScreen.kt` owns persistent settings toggles.
- Shared components implement consistent buttons, toggles, and confirmation patterns.

Why it works:

- The UI is wired to concrete manager calls instead of passive labels.
- Destructive operations require typed confirmation.
- Settings update backing preferences and immediately call the relevant service, policy, or root path.

Important files:

- `app/src/main/java/com/borderprivacy/security/MainActivity.kt`
- `app/src/main/java/com/borderprivacy/security/SentinelNavHost.kt`
- `app/src/main/java/com/borderprivacy/security/VaultSettingsScreen.kt`
- `app/src/main/java/com/borderprivacy/security/ui/components/SentinelComponents.kt`

## Final Audit Fixes Published in This Update

The final audit found and fixed these real gaps:

1. Failed-password wipe was using the wrong admin receiver.
2. Failed-password wipe policy was not exposed through the UI.
3. `device_admin.xml` did not declare wipe policy support.
4. Lockdown boot restore did not repair the BFU USB state file.
5. Duress reboot markers were only in credential-encrypted app storage.
6. Magisk service scripts did not prefer root-readable duress markers.
7. Magisk module metadata was behind the app release.
8. Module installer validation did not fail fast on missing boot hooks.
9. `RebootGuard` had a getter with a write side effect.
10. `SmsCommandReceiver` still had unused status dead code.

## Live Verification Performed

- Unit tests passed with `gradle testDebugUnitTest`.
- Release build passed with `gradle assembleRelease`.
- APK installed on a connected OnePlus 12R.
- Installed app reported `versionName=1.0.9`, `versionCode=11`.
- Device Owner was confirmed as `com.borderprivacy.security/.admin.SentinelAdminReceiver`.
- Root was available.
- Magisk module metadata was updated to `v1.0.9`, `versionCode=11`.
- Boot hooks were present in `/data/adb/post-fs-data.d` and `/data/adb/service.d`.
- The app launched without a fresh fatal crash in recent logcat.

## Limitations

- The project is tested on one rooted OnePlus 12R. Other phones, kernels, vendors, and ROMs may expose different USB, Type-C, DPM, and multi-user behavior.
- Runtime USB suppression can be reset by reboot unless the Magisk persistent path is installed and active.
- Some Type-C and USB gadget controls are kernel-specific.
- Duress decoy behavior depends on Android multi-user support and root access.
- SMS commands depend on SIM/SMS delivery, permissions, and carrier behavior.
- Device Owner features require the app to be enrolled as Device Owner.
- Root is both the reason these controls are possible and a security tradeoff.
- A determined adversary with physical possession, time, forensic tooling, or a coerced unlock can still defeat protections.

## Public Release Hygiene

The public repo must not include private signing files, keystores, PEM files, local build artifacts, or built APKs. Public source should include code, scripts, docs, examples, and tests only.
