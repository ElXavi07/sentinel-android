package com.borderprivacy.security;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Pre-reboot vault seal.
 *
 * Android delivers ACTION_SHUTDOWN a few seconds before the system powers off.
 * If the shutdown was NOT triggered by Sentinel Privacy (i.e. unexpected), we
 * use that window to destroy Keystore keys and harden the perimeter — so even
 * if the device is imaged immediately after shutdown, the encrypted storage has
 * no accessible keys.
 *
 * Register in AndroidManifest.xml with:
 *   <action android:name="android.intent.action.ACTION_SHUTDOWN"/>
 *   <action android:name="android.intent.action.QUICKBOOT_POWEROFF"/>
 */
public final class ShutdownReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        if (!Intent.ACTION_SHUTDOWN.equals(action)
                && !"android.intent.action.QUICKBOOT_POWEROFF".equals(action)) {
            return;
        }

        // goAsync() extends our time budget past the 10-second onReceive limit so
        // the root batch has a better chance of completing before power cuts.
        final PendingResult pendingResult = goAsync();
        new Thread(() -> {
            try {
                doShutdownSeal(context);
            } finally {
                pendingResult.finish();
            }
        }).start();
    }

    private void doShutdownSeal(Context context) {
        RebootGuard guard = new RebootGuard(context);
        AuditLog    log   = new AuditLog(context);

        if (!guard.isIntentionalShutdownPending()) {
            try {
                new AdministrativeRestrictionManager(context).requestShutdownCredentialPrompt();
            } catch (Exception e) {
                log.append("SHUTDOWN_AUTH_PROMPT_ERR", e.getMessage());
            }

            // Unexpected shutdown — seal everything before power cuts
            log.append("SHUTDOWN_SEAL", "Unexpected shutdown detected — sealing vault and hardening");

            // 1. Destroy all Keystore keys — vault permanently unreadable
            try {
                new BootDefenseManager(context).armBfuUsbLock("unexpected shutdown detected");
            } catch (Exception e) {
                log.append("SHUTDOWN_BFU_ARM_ERR", e.getMessage());
            }

            boolean keysDestroyed = new KeyDestroyer().destroyAll();
            log.append("SHUTDOWN_KEYS", keysDestroyed
                    ? "All Keystore keys destroyed before shutdown"
                    : "Key destruction incomplete — check Keystore state");

            // 2. Harden developer options + wipe ADB keys
            try {
                new DeveloperOptionsHardener(context).harden();
            } catch (Exception e) {
                log.append("SHUTDOWN_DEV_HARDEN_ERR", e.getMessage());
            }

            // 3. Kill USB data and wipe persisted USB config
            ReceiverRootCommands.batch(context, "shutdown seal usb adb hardening", new String[]{
                    "settings put global adb_enabled 0",
                    "svc usb setFunctions none",
                    "setprop sys.usb.config none",
                    "setprop persist.sys.usb.config none"
            });

            log.append("SHUTDOWN_SEAL_DONE", "Pre-shutdown seal complete");
        } else {
            // Expected shutdown (user-initiated) — just log it
            log.append("SHUTDOWN_EXPECTED", "Intentional shutdown — no seal needed");
        }
    }
}
