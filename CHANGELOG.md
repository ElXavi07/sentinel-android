# Changelog

## v1.0.9

SentinelPrivacy 1.0.9 is a cleanup and safety release. It fixes quiet failure modes in duress state, shutdown handling, SMS logging, and destructive actions.

### For everyday users

- Clearing a duress PIN now also clears the hidden active-duress state. Before this fix, a cleared duress PIN could leave stale state that still looked active after boot.
- Added **Safe Shutdown**, a confirmed power-off action for times when the owner really wants to shut down without triggering the unexpected-shutdown vault seal.
- Force BFU Wipe now requires typing `WIPE` before the app can issue the Device Owner wipe call.
- SMS emergency command handling is quieter in release builds. It no longer leaves command-match timing markers in system logs.
- The SMS receiver has a crash guard for a missing power service.

### For developers

- `DuressPinManager.clear()` now calls `clearDuressActive()`.
- `EmergencyPowerOff` now records intentional shutdown through `RebootGuard.markIntentional()`.
- The Safe Shutdown control marks shutdown intentional before calling the power-off path.
- Force BFU Wipe remains Device Owner gated and uses `SentinelDestructiveButton` with a required confirmation phrase.
- `SmsCommandReceiver.sendReport()` was removed because reports are sent to the configured emergency reporting number, not back to the SMS sender.
- `SentinelSMS` logs are gated behind `BuildConfig.DEBUG`; the explicit match marker was removed.
- `SmsCommandReceiver` now checks for a null `PowerManager` before creating a wake lock.
- Parallel audit-log and duress-state classes now document canonical and legacy ownership instead of pretending there is only one path.
- The stale duplicate source checkout previously used for public release staging was removed from the release process.

### Testing

- Built and unit-tested locally.
- Installed and smoke-tested on a rooted OnePlus 12R.
- Confirmed installed version `1.0.9` / `11`.
- Confirmed app launch without immediate crash.
- Confirmed root access on the test device.

### Limits

This release was tested on one rooted OnePlus 12R. It should be treated as device-specific until other devices and ROMs are tested. Root enables these defenses, but root is also a security tradeoff.

## v1.0.8

Initial public source release for the SentinelPrivacy rooted Android defense tool.
