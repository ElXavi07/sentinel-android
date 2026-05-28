# SentinelPrivacy 1.0.9 Release Notes

SentinelPrivacy 1.0.9 is not a feature-hype release. It is a safety and correctness release for the parts of the app that are easiest to get wrong: duress state, shutdown handling, destructive actions, and quiet logging.

A defensive tool is only as good as its quietest failure modes. The bugs fixed here were the kind that could undermine protection without throwing a loud error. This update makes those paths more explicit and harder to trigger by accident.

## For everyday users

### Duress PIN cleanup now really cleans up duress state

Clearing your duress PIN now also clears the hidden "duress is active" state and removes the marker files used during boot.

Before this fix, clearing the PIN could leave the phone still believing it was in duress mode on the next boot. That is not the behavior an owner expects when they press clear.

Developer note: `DuressPinManager.clear()` now calls `clearDuressActive()`.

### Safe Shutdown added

The app now has a clearly labeled **Safe Shutdown** action. It lets the owner power the phone off on purpose without triggering the full unexpected-shutdown vault seal.

This matters because a normal Android power-menu shutdown can look the same as an attacker powering the phone off. The unexpected-shutdown seal remains in place, but the owner now has a deliberate, confirmed path for normal shutdown.

Developer note: the Safe Shutdown control calls `RebootGuard.markIntentional()` before issuing power-off. The unexpected-shutdown path is unchanged.

### Factory wipe now needs confirmation

The force-wipe action no longer runs from a single tap. The app requires the owner to type `WIPE` before the Device Owner wipe call can execute.

The action is still only available when SentinelPrivacy is enrolled as Device Owner. The confirmation is there to prevent the tool from hurting its own user by accident.

Developer note: this uses `SentinelDestructiveButton` with a required confirmation phrase.

### SMS command path stopped leaking traces in logs

On a rooted phone, system logs are easier to read. Older builds left diagnostic breadcrumbs showing the timing of the SMS command path, including a marker when a command matched.

Release builds now keep that path silent. The command still works when configured, but the release build does not announce its matching behavior through `SentinelSMS` log lines.

Developer note: all `SentinelSMS` logging is gated behind `BuildConfig.DEBUG`, and the explicit match marker was removed entirely.

### Dead and duplicate code cleaned up

The unused report-to-sender SMS method was removed. Reports go to the configured emergency reporting number, not back to whoever sent the SMS.

A stale duplicate source tree that could have caused public releases to ship outdated code was removed from the release process.

The code now documents which audit-log and duress-state classes are canonical or legacy, instead of leaving that ownership unclear.

Developer note: `sendReport()` was removed, the stale release copy was deleted, and canonical/legacy comments were added.

### SMS receiver null guard

The SMS receiver now checks that Android actually returned a power service before trying to take a wake lock.

This is a small defensive check, but it is the right place to be careful. The SMS path is an emergency path and should fail quietly rather than crash.

Developer note: `SmsCommandReceiver` now guards `PowerManager` before calling `newWakeLock()`.

## Existing defensive features

### Before-First-Unlock USB defense

SentinelPrivacy can keep USB data disabled in high-risk states so the phone should charge without exposing a data session where the device and ROM support that behavior.

This depends on root and, for the persistent boot behavior, Magisk-side scripts being installed correctly.

### Duress PIN and decoy profile switching

The owner can configure a duress PIN that appears to unlock the app but switches Android to a decoy user profile.

This assumes the device supports Android multi-user behavior and that root commands for user creation and switching work on the target build.

### Remote SMS commands

The app can listen for configured SMS emergency commands and send telemetry to the configured emergency reporting number.

This requires a SIM or working SMS path, SMS permissions, a configured keyword, a configured reporting number, and the SMS receiver toggle enabled.

### Device Owner wipe and key destruction

The app can use Device Owner APIs for stronger lockdown and wipe behavior, and it can destroy app-managed keys during severe lockdown paths.

These are destructive controls. They should be tested only on a sacrificial device or with full understanding of what data may be lost.

### Tamper, reboot, and shutdown detection

The app tracks expected vs unexpected reboot/shutdown state, records security events, and applies hardening when it sees suspicious transitions.

This depends on Android delivering the relevant boot/shutdown broadcasts and on the app having enough time and privilege to act.

### Magisk/root integration

Deeper actions use root and Magisk-side scripts, including USB data suppression and boot-time enforcement.

Root is powerful, but it is also a security tradeoff. If an attacker gains root, the same privilege that helps SentinelPrivacy defend the phone can help the attacker.

## For developers

The 1.0.9 work touched:

- `DuressPinManager.java`
- `SmsCommandReceiver.java`
- `EmergencyPowerOff.java`
- `MainActivity.kt`
- `SentinelNavHost.kt`
- `AuditLog.java`
- `audit/AuditLog.kt`
- `DecoyProfileManager.kt`
- build/release staging files

Relevant mechanisms:

- Android Device Policy Manager for Device Owner restrictions and wipe.
- libsu for root command execution.
- Android Keystore for app-managed key material.
- Device Protected Storage for SMS receiver configuration that must be available before first unlock.
- Magisk scripts for boot and USB persistence.
- Jetpack Compose for the Safe Shutdown and destructive-action confirmation UI.

The source names the actual algorithms and APIs where they are implemented. The user-facing docs avoid dressing that up as a guarantee, because it is not one.

## Limitations and threat model

This is built for and tested on a **rooted OnePlus 12R running the latest OS version available at release**. It is not guaranteed to behave the same on other devices, other ROMs, or other Android versions. Behavior on locked-bootloader or non-rooted phones is out of scope.

Rooting the phone is itself a security tradeoff. It enables these defenses, but it also widens what an attacker can do if they compromise the device.

SentinelPrivacy raises the cost and effort of compromise. It does not make the phone impossible to break. A determined, well-resourced adversary with physical access, time, forensic equipment, or a coerced unlock can still win.

Some protections only work after setup. If the duress PIN is not configured, it cannot help. If Device Owner is not granted, Device Owner controls cannot run. If SMS reporting is not configured, the SMS emergency path cannot report.

This software is provided as-is, without warranty. People relying on it in genuinely dangerous situations should not treat it as a guarantee of safety.

## Testing statement

The 1.0.9 build was built from clean source and installed on a real OnePlus 12R running the latest available OS version at release time.

Smoke test performed:

- The installed version was confirmed as `1.0.9` / `11`.
- The app launched without an immediate crash.
- Root access was confirmed on the device.

Testing has not been broad across other hardware, ROMs, or Android versions.
