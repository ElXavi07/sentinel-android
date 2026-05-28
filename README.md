# SentinelPrivacy

Current release: **1.0.9**

SentinelPrivacy is an open-source Android security app for a rooted phone. It is built for people who want local, inspectable defensive controls for physical access, coerced access, USB exposure, suspicious reboots, and emergency response.

It does not make a phone impossible to break. It raises the cost and effort of some attacks. Root gives the app deeper control, and root also widens what an attacker can do if they compromise the device.

## What's new in 1.0.9

- Clearing a duress PIN now also clears the hidden "duress is active" state and marker files.
- A confirmed **Safe Shutdown** action lets the owner power off intentionally without triggering the unexpected-shutdown vault seal.
- Force BFU Wipe requires typing `WIPE` before the Device Owner wipe call can run.
- Release builds no longer emit SMS command timing or match breadcrumbs to system logcat.
- An unused report-to-sender SMS path was removed.
- A stale duplicate source tree was removed from the release process.
- The SMS receiver now guards against a missing `PowerManager` before taking a wake lock.

See [docs/RELEASE_NOTES_1.0.9.md](docs/RELEASE_NOTES_1.0.9.md) for the longer explanation.

## May 28, 2026 post-audit hardening

After the 1.0.9 release audit, the public source was updated with the remaining wiring fixes:

- Failed-password auto-wipe now uses the same `SentinelAdminReceiver` component that Device Owner provisioning uses.
- The Device Admin policy XML now declares wipe support.
- Core Engine Settings now exposes and applies the failed-password auto-wipe policy.
- Lockdown boot restore re-arms the persistent BFU USB state file before applying runtime USB commands.
- Duress reboot markers are mirrored into root-readable Magisk state so the boot script can see them before owner unlock.
- The Magisk module metadata and boot scripts now match the 1.0.9 app release.

See [docs/FEATURE_ARCHITECTURE_AND_AUDIT_2026-05-28.md](docs/FEATURE_ARCHITECTURE_AND_AUDIT_2026-05-28.md) for the full feature map, how each feature works, why it works, and the remaining limitations.

## For everyday users

SentinelPrivacy is meant to help when a phone may be searched, taken, rebooted, plugged into another machine, or accessed under pressure.

It can:

- Keep USB data disabled in high-risk states so the phone charges but does not expose a data session where supported by the device and ROM.
- Let you configure a duress PIN that switches to a decoy Android user instead of revealing the real profile.
- Send emergency SMS telemetry to a configured reporting number when the SMS command feature is configured and enabled.
- Detect unexpected reboots and shutdowns and respond with defensive hardening.
- Use Device Owner privileges for stronger restrictions and wipe behavior when the owner has explicitly enrolled the app that way.

It asks you to do real setup work:

- Use a rooted device that you understand and maintain.
- Grant root access to the app.
- Set the app as Device Owner if you want Device Policy Manager controls.
- Configure duress PIN, SMS reporting number, and any watchdogs you want to rely on.
- Test your exact device before relying on it.

## For developers

The app is `com.borderprivacy.security`, built with Kotlin, Java, Jetpack Compose, Android Keystore, Device Policy Manager, libsu, and Magisk-side scripts.

Important implementation areas:

- BFU USB defense: `BootDefenseManager.kt`, `ShutdownReceiver.java`, `BootReceiver.java`, `magisk_module/udc_bfu_lockdown.sh`
- Duress and decoy profile: `DuressPinManager.java`, `DecoyProfileManager.kt`, `DecoyUserSeeder.java`
- SMS emergency command path: `SmsCommandReceiver.java`, `VaultSettingsScreen.kt`
- Root command routing: `RootCommandExecutor.kt`, `ReceiverRootCommands.kt`
- Lockdown orchestration: `orchestration/LockdownOrchestrator.kt`, `LockdownManager.java`
- Device posture and tamper checks: `DevicePostureReporter.kt`, `TamperDetector.kt`, `BaselineCustodyManager.kt`
- UI: `MainActivity.kt`, `SentinelNavHost.kt`, `TacticalScreen.kt`, `VaultSettingsScreen.kt`, `ui/components/SentinelComponents.kt`

The duress PIN and SMS keyword are stored in a way that makes offline guessing harder than storing raw text. The code uses Android Keystore-backed encryption and signing where the platform makes that available, with fallback behavior documented in source.

## Requirements

- Android 9 or later.
- Root. The release was tested with Magisk on a OnePlus 12R.
- Device Owner enrollment for Device Policy Manager features.
- A SIM and SMS permissions for SMS command features.
- Magisk module deployment for the deeper boot and USB persistence scripts.

Device Owner enrollment example:

```bash
adb shell dpm set-device-owner com.borderprivacy.security/.admin.SentinelAdminReceiver
```

## Building

This repository does not include a Gradle wrapper. Use Android Studio or a local Gradle install compatible with the Android Gradle Plugin version in the project.

```bash
gradle testDebugUnitTest
gradle assembleRelease
```

Use your own local release signing setup. Do not commit signing files, keystores, private keys, or built APKs.

## Limitations and threat model

This is built for and tested on a **rooted OnePlus 12R running the latest OS version available at release**. It is not guaranteed to behave the same on other devices, other ROMs, or other Android versions. Behavior on locked-bootloader or non-rooted phones is out of scope.

Rooting the phone is a security tradeoff. It enables defenses that normal apps cannot perform, but it also creates a larger attack surface if another app or person gains privileged access.

This software raises the cost and effort of compromise. It does not make the phone impossible to break. Someone with enough time, physical access, resources, a forensic lab, or a coerced unlock can still defeat protections.

Some protections do nothing until configured. If the duress PIN is not set, it cannot protect you. If Device Owner is not granted, Device Owner controls cannot run. If SMS reporting is not configured and enabled, the SMS command path will not help.

This software is provided as-is, without warranty. People relying on it in genuinely dangerous situations should not treat it as a guarantee of safety.

## Testing statement

Version 1.0.9 was built from clean source, installed, and smoke-tested on a real OnePlus 12R running the latest available OS version at release time. The app launched without an immediate crash, the installed version was confirmed, and root access was confirmed.

That is one device and OS combination. It has not been broadly tested across other hardware.

## License

MIT. See [LICENSE](LICENSE).

## Security reports

Please use GitHub's private vulnerability reporting tools when available, or open an issue for non-sensitive bugs.
