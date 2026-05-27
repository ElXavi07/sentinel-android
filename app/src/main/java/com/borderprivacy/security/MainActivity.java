package com.borderprivacy.security;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.hardware.biometrics.BiometricPrompt;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final int BG = 0xFF0D0D0D;
    private static final int SURFACE = 0xFF111111;
    private static final int CARD = 0xFF1A1A1A;
    private static final int CARD_BORDER = 0xFF2A2A2A;
    private static final int DIVIDER = 0xFF1E1E1E;
    private static final int GREEN = 0xFF00C853;
    private static final int GREEN_DIM = 0xFF0D2D17;
    private static final int GREEN_BORDER = 0xFF1A4A2A;
    private static final int AMBER = 0xFFFFB300;
    private static final int AMBER_DIM = 0xFF2D1F0D;
    private static final int RED = 0xFFD32F2F;
    private static final int RED_DIM = 0xFF2D0D0D;
    private static final int RED_BORDER = 0xFF4A1A1A;
    private static final int BLUE = 0xFF4FC3F7;
    private static final int BLUE_DIM = 0xFF0A1929;
    private static final int PURPLE_DIM = 0xFF1A0D2D;
    private static final int TEXT = 0xFFFFFFFF;
    private static final int MUTED = 0xFF9E9E9E;
    private static final int TEXT_MUTED = 0xFF555555;

    private DeviceStateManager stateManager;
    private AppPasswordGate passwordGate;
    private DuressPinManager duressPinManager;
    private TrustedUpdateManager updateManager;
    private LinearLayout content;
    private EditText packageInput;
    private int activeTab = 0;
    private LinearLayout bottomNav;
    private TextView[] navLabels;
    private TextView[] navIcons;
    private LicenseManager licenseManager;
    private final List<String> selectedPackages = new ArrayList<>();
    private static final int REQ_LICENSE = 40;
    private static final int REQ_VAULT_ADD = 41;
    private static final int REQ_CORE_PERMISSIONS = 9;
    private static final int REQ_MEDIA_SCRUB = 42;
    private long lastSecurityTapMs;

    /**
     * Single lifecycle-scoped thread pool for all background work in this Activity.
     * Shut down in onDestroy() so in-flight root commands that call safeUi() never
     * touch a destroyed Activity context after the pool is drained.
     * newCachedThreadPool() reuses idle threads (root shell calls are bursty, not
     * sustained), so we don't hold more threads than are actively needed.
     */
    private final ExecutorService bg = Executors.newCachedThreadPool();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        super.onCreate(savedInstanceState);
        if (getActionBar() != null) {
            getActionBar().hide();
        }
        protectWindowContents();
        stateManager = new DeviceStateManager(this);
        passwordGate = new AppPasswordGate(this);
        duressPinManager = new DuressPinManager(this);
        licenseManager = new LicenseManager();
        selectedPackages.addAll(Arrays.asList("com.google.android.gm", "com.whatsapp", "org.telegram.messenger", "com.instagram.android"));
        List<String> permissions = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            permissions.add(Manifest.permission.POST_NOTIFICATIONS);
        }
        if (checkSelfPermission(Manifest.permission.GET_ACCOUNTS) != PackageManager.PERMISSION_GRANTED) {
            permissions.add(Manifest.permission.GET_ACCOUNTS);
        }
        if (checkSelfPermission(Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) {
            permissions.add(Manifest.permission.READ_PHONE_STATE);
        }
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.READ_MEDIA_IMAGES) != PackageManager.PERMISSION_GRANTED) {
            permissions.add(Manifest.permission.READ_MEDIA_IMAGES);
        }
        // SMS permissions — dangerous, must be requested at runtime.
        // Without RECEIVE_SMS the OS never delivers SMS_RECEIVED broadcasts.
        if (checkSelfPermission(Manifest.permission.RECEIVE_SMS) != PackageManager.PERMISSION_GRANTED) {
            permissions.add(Manifest.permission.RECEIVE_SMS);
        }
        if (checkSelfPermission(Manifest.permission.READ_SMS) != PackageManager.PERMISSION_GRANTED) {
            permissions.add(Manifest.permission.READ_SMS);
        }
        if (checkSelfPermission(Manifest.permission.SEND_SMS) != PackageManager.PERMISSION_GRANTED) {
            permissions.add(Manifest.permission.SEND_SMS);
        }
        // Location — required for SMS report reply via LocationReporter
        if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
            permissions.add(Manifest.permission.ACCESS_FINE_LOCATION);
        }
        // Background location (API 29+) — needed for SMS-triggered fix when screen is off
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                checkSelfPermission(Manifest.permission.ACCESS_BACKGROUND_LOCATION) != PackageManager.PERMISSION_GRANTED) {
            permissions.add(Manifest.permission.ACCESS_BACKGROUND_LOCATION);
        }
        if (!permissions.isEmpty()) {
            requestPermissions(permissions.toArray(new String[0]), REQ_CORE_PERMISSIONS);
        }
        bg.execute(() -> LockdownManager.enforceImmortal(getApplicationContext()));
        LicenseStatus licenseStatus = licenseManager.verify(this);
        if (licenseStatus != LicenseStatus.VALID) {
            showLicenseImportScreen(licenseMessage(licenseStatus));
            return;
        }
        if (passwordGate.isConfigured()) {
            showUnlockScreen();
        } else {
            showSetupPasswordScreen();
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        // Shut down the executor so threads that are waiting on a root shell result
        // cannot post back to this destroyed Activity via safeUi().
        // shutdownNow() interrupts waiting threads; already-running native su processes
        // are not interrupted (the OS will reap them), but no further UI callbacks fire.
        bg.shutdownNow();
    }

    private void protectWindowContents() {
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        if (Build.VERSION.SDK_INT >= 33) {
            setRecentsScreenshotEnabled(false);
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_CORE_PERMISSIONS || requestCode == REQ_MEDIA_SCRUB) {
            for (int i = 0; i < permissions.length; i++) {
                boolean denied = i >= grantResults.length || grantResults[i] == PackageManager.PERMISSION_DENIED;
                if (denied) {
                    String perm = permissions[i];
                    new AuditLog(this).append("permission_denied", perm);
                    if (!shouldShowRequestPermissionRationale(perm)) {
                        Toast.makeText(this, "Permission required: go to Settings > Apps > Permissions", Toast.LENGTH_LONG).show();
                    }
                } else if (requestCode == REQ_MEDIA_SCRUB && Manifest.permission.READ_MEDIA_IMAGES.equals(permissions[i])) {
                    scrubRecentPhotos();
                }
            }
        }
    }

    private void showLicenseImportScreen(String message) {
        LinearLayout root = passwordRoot("Sentinel Privacy");
        paragraphInto(root, message);
        String deviceId = licenseManager.getDeviceId(this);
        TextView id = new TextView(this);
        id.setText("Your full device ID:\n" + deviceId);
        id.setTextColor(MUTED);
        id.setTextSize(12);
        id.setTextIsSelectable(true);
        id.setPadding(0, dp(8), 0, dp(8));
        root.addView(id);
        Button copy = ghostButton("Copy ID");
        copy.setOnClickListener(v -> {
            android.content.ClipboardManager clipboard = (android.content.ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(android.content.ClipData.newPlainText("Sentinel Privacy device ID", deviceId));
            Toast.makeText(this, "Device ID copied", Toast.LENGTH_SHORT).show();
        });
        root.addView(copy, new LinearLayout.LayoutParams(-1, dp(48)));
        Button importButton = plainButton("Import license");
        importButton.setOnClickListener(v -> {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, REQ_LICENSE);
        });
        root.addView(importButton, new LinearLayout.LayoutParams(-1, dp(52)));
        setContentView(root);
    }

    private String licenseMessage(LicenseStatus status) {
        switch (status) {
            case NOT_FOUND:
                return "No license found. Import your license file to continue.";
            case INVALID_SIGNATURE:
                return "License file is invalid or has been tampered with.";
            case WRONG_DEVICE:
                return "This license is registered to a different device.";
            case EXPIRED:
                return "Your license has expired. Contact the seller.";
            default:
                return "Import your license file to continue.";
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        Uri uri = data.getData();
        if (requestCode == REQ_LICENSE) {
            LicenseStatus status = licenseManager.importLicenseStatus(this, uri);
            if (status == LicenseStatus.VALID) {
                Toast.makeText(this, "License accepted", Toast.LENGTH_LONG).show();
                if (passwordGate.isConfigured()) {
                    showUnlockScreen();
                } else {
                    showSetupPasswordScreen();
                }
            } else {
                showLicenseImportScreen(licenseMessage(status) + "\n\nMake sure the seller used the full device ID shown below.");
            }
        } else if (requestCode == REQ_VAULT_ADD) {
            runJson("Vault add", () -> new EncryptedVault(this).addFile(uri, displayName(uri)));
        }
    }

    private void showSetupPasswordScreen() {
        LinearLayout root = passwordRoot("Set Sentinel Privacy");
        paragraphInto(root, "Create a strong app passphrase. It protects the app with AES-256-GCM and an anti-brute-force lockout.");
        EditText pass = passwordField("Passphrase");
        EditText confirm = passwordField("Confirm passphrase");
        root.addView(pass);
        root.addView(confirm);
        Button button = plainButton("Create lock");
        button.setOnClickListener(v -> {
            String first = pass.getText().toString();
            String second = confirm.getText().toString();
            if (first.length() < 12) {
                Toast.makeText(this, "Use at least 12 characters.", Toast.LENGTH_LONG).show();
                return;
            }
            if (!first.equals(second)) {
                Toast.makeText(this, "Passphrases do not match.", Toast.LENGTH_LONG).show();
                return;
            }
            button.setEnabled(false);
            bg.execute(() -> {
                try {
                    passwordGate.configure(first.toCharArray());
                    safeUi(() -> {
                        initTrustedUpdates();
                        showShell();
                        maybeAutoCheckUpdates();
                    });
                } catch (Exception e) {
                    safeUi(() -> {
                        button.setEnabled(true);
                        Toast.makeText(this, "Could not create lock: " + e.getMessage(), Toast.LENGTH_LONG).show();
                    });
                }
            });
        });
        root.addView(button);
        setContentView(root);
    }

    private void showUnlockScreen() {
        LinearLayout root = passwordRoot("Sentinel Privacy");
        paragraphInto(root, "Unlock to activate protections, scan the phone, and review travel controls.");
        EditText pass = passwordField("Passphrase");
        root.addView(pass);
        TextView status = new TextView(this);
        status.setTextColor(0xFFEF5350);
        status.setTextSize(13);
        status.setPadding(0, dp(8), 0, dp(8));
        root.addView(status);
        Button button = plainButton("Unlock");
        button.setOnClickListener(v -> {
            long waitMs = passwordGate.lockoutRemainingMs();
            if (waitMs > 0) {
                status.setText("Too many attempts. Try again in " + ((waitMs + 999) / 1000) + " seconds.");
                return;
            }
            char[] input = pass.getText().toString().toCharArray();
            // Disable UI while PBKDF2 runs — it takes ~300ms and must NOT run on main thread
            button.setEnabled(false);
            status.setText("Verifying…");
            bg.execute(() -> {
                // Duress check (PBKDF2) — runs off main thread
                boolean duress = duressPinManager.isDuress(input);
                boolean unlocked = !duress && passwordGate.unlock(input);
                safeUi(() -> {
                    button.setEnabled(true);
                    if (duress) {
                        // Don't reveal anything — just blank the field and switch
                        pass.setText("");
                        status.setText("");
                        new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(
                                () -> duressPinManager.executeDuressResponse(MainActivity.this), 400);
                    } else if (unlocked) {
                        initTrustedUpdates();
                        showShell();
                        maybeAutoCheckUpdates();
                    } else {
                        long remaining = passwordGate.lockoutRemainingMs();
                        status.setText("Incorrect passphrase. Failed attempts: " + passwordGate.failedAttempts()
                                + (remaining > 0 ? ". Locked for " + ((remaining + 999) / 1000) + " seconds." : "."));
                        pass.setText("");
                    }
                });
            });
        });
        root.addView(button);
        addEmergencyUnlockAction(root);
        setContentView(root);
    }

    private void addEmergencyUnlockAction(LinearLayout root) {
        TextView divider = new TextView(this);
        divider.setText("Emergency access");
        divider.setTextColor(0xFFBDBDBD);
        divider.setTextSize(12);
        divider.setPadding(0, dp(22), 0, dp(8));
        root.addView(divider);

        TextView detail = new TextView(this);
        detail.setText("Use without unlocking when the phone needs immediate lockdown. Turning protections off still requires your passphrase.");
        detail.setTextColor(MUTED);
        detail.setTextSize(12);
        detail.setLineSpacing(0, 1.4f);
        detail.setPadding(0, 0, 0, dp(10));
        root.addView(detail);

        TextView emergencyStatus = new TextView(this);
        emergencyStatus.setTextColor(0xFFFF8A80);
        emergencyStatus.setTextSize(12);
        emergencyStatus.setPadding(0, 0, 0, dp(8));

        Button emergency = dangerButton("Emergency Lockdown");
        emergency.setOnClickListener(v -> {
            emergency.setEnabled(false);
            emergencyStatus.setText("Activating emergency protections...");
            activateEmergencyProtections(emergencyStatus, () -> emergency.setEnabled(true));
        });
        root.addView(emergency, new LinearLayout.LayoutParams(-1, dp(54)));
        root.addView(emergencyStatus);
    }

    private LinearLayout passwordRoot(String title) {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER_VERTICAL);
        root.setPadding(dp(24), dp(24), dp(24), dp(24));
        applySystemInsets(root, dp(24), dp(24), dp(24), dp(24));
        root.setBackgroundColor(BG);
        TextView heading = new TextView(this);
        heading.setText("Sentinel Privacy".equals(title) ? getString(R.string.app_name) : title);
        heading.setTextColor(TEXT);
        heading.setTextSize(26);
        heading.setPadding(0, 0, 0, dp(8));
        root.addView(heading);
        return root;
    }

    private EditText passwordField(String hint) {
        EditText field = new EditText(this);
        field.setHint(hint);
        field.setTextColor(TEXT);
        field.setHintTextColor(MUTED);
        field.setPadding(dp(14), 0, dp(14), 0);
        field.setBackground(roundRectStroke(CARD, dp(1), CARD_BORDER, dp(12)));
        field.setSingleLine(true);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(52));
        lp.setMargins(0, dp(8), 0, dp(8));
        field.setLayoutParams(lp);
        return field;
    }

    private EditText textField(String hint, String value) {
        EditText field = new EditText(this);
        field.setHint(hint);
        field.setText(value);
        field.setTextColor(TEXT);
        field.setHintTextColor(MUTED);
        field.setBackground(roundRectStroke(CARD, dp(1), CARD_BORDER, dp(12)));
        field.setPadding(dp(12), dp(10), dp(12), dp(10));
        field.setSingleLine(false);
        field.setMinLines(2);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        return field;
    }

    private Button plainButton(String text) {
        Button button = new Button(this);
        button.setText(text);
        button.setContentDescription(text);
        button.setAllCaps(false);
        button.setTextSize(14);
        button.setTextColor(0xFF050505);
        button.setBackground(roundRect(GREEN, dp(14)));
        return button;
    }

    private Button dangerButton(String text) {
        Button button = new Button(this);
        button.setText(text);
        button.setContentDescription(text);
        button.setAllCaps(false);
        button.setTextSize(14);
        button.setTextColor(TEXT);
        button.setBackground(roundRect(RED, dp(14)));
        return button;
    }

    private void paragraphInto(LinearLayout root, String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(MUTED);
        view.setTextSize(13);
        view.setLineSpacing(0, 1.5f);
        view.setPadding(0, dp(6), 0, dp(12));
        root.addView(view);
    }

    private void showShell() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        applySystemInsets(root, 0, 0, 0, 0);
        root.addView(tamperBanner());

        ScrollView scrollView = new ScrollView(this);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(12), dp(8), dp(12), dp(16));
        scrollView.addView(content);
        root.addView(scrollView, new LinearLayout.LayoutParams(-1, 0, 1));
        buildBottomNav(root);
        setContentView(root);
        activeTab = 0;
        showHome();
    }

    private void applySystemInsets(View view, int left, int top, int right, int bottom) {
        view.setPadding(left, top + systemBarHeight("status_bar"), right, bottom + systemBarHeight("navigation_bar"));
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.KITKAT_WATCH) {
            view.setOnApplyWindowInsetsListener((v, insets) -> {
                int insetLeft = 0;
                int insetTop = 0;
                int insetRight = 0;
                int insetBottom = 0;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    android.graphics.Insets bars = insets.getInsets(
                            WindowInsets.Type.statusBars()
                                    | WindowInsets.Type.navigationBars()
                                    | WindowInsets.Type.displayCutout());
                    insetLeft = bars.left;
                    insetTop = bars.top;
                    insetRight = bars.right;
                    insetBottom = bars.bottom;
                } else {
                    insetLeft = insets.getSystemWindowInsetLeft();
                    insetTop = insets.getSystemWindowInsetTop();
                    insetRight = insets.getSystemWindowInsetRight();
                    insetBottom = insets.getSystemWindowInsetBottom();
                }
                v.setPadding(left + insetLeft, top + insetTop, right + insetRight, bottom + insetBottom);
                return insets;
            });
        }
    }

    private int systemBarHeight(String name) {
        int id = getResources().getIdentifier(name, "dimen", "android");
        return id > 0 ? getResources().getDimensionPixelSize(id) : 0;
    }

    private LinearLayout securityStatusBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.VERTICAL);
        bar.setPadding(dp(12), dp(10), dp(12), dp(8));
        bar.setBackgroundColor(SURFACE);
        TextView title = new TextView(this);
        title.setText("Sentinel Privacy");
        title.setTextColor(TEXT);
        title.setTextSize(20);
        title.setGravity(Gravity.CENTER_VERTICAL);
        bar.addView(title);
        LinearLayout chips = new LinearLayout(this);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        chips.setPadding(0, dp(6), 0, 0);
        chips.addView(chip("...", MUTED));
        chips.addView(chip("BFU/AFU ...", MUTED));
        chips.addView(chip("Keys ...", MUTED));
        bar.addView(chips);
        bg.execute(() -> {
            try {
                JSONObject posture = stateManager.privacyPostureReport();
                safeUi(() -> {
                    chips.removeAllViews();
                    int score = posture.optInt("score", 0);
                    int color = score >= 85 ? GREEN : score >= 65 ? AMBER : RED;
                    chips.addView(chip(score + " " + posture.optString("rating", ""), color));
                    String state = posture.optString("unlockState", "AFU");
                    chips.addView(chip(state.equals("BFU") ? "BFU - Max Protection" : "AFU", state.equals("BFU") ? 0xFF1976D2 : 0xFF555555));
                    chips.addView(chip(posture.optString("keySecurityLevel", "KEYS"), colorForKey(posture.optString("keySecurityLevel"))));
                });
            } catch (Exception ignored) {
            }
        });
        return bar;
    }

    private void showHome() {
        clear(null);
        content.addView(securityStatusBar());
        addEmergencyPowerOffButton();
        addLockdownButton();
        addUnexpectedRebootBanner();
        addProtectionHero();
        addBootloaderStatusCard();
        content.addView(sectionLabel("Quick Actions"));
        addFeatureCard("S", BLUE_DIM, "Surveillance scan", "Network taps, spy apps, and physical-access signs.", "Manual scan", GREEN, "Scan", v -> {
            activeTab = 1;
            updateNavHighlight();
            showTapDetection();
        });
        addFeatureCard("W", CARD, "WiFi security", "Current network status and evil-twin checks.", "Check network", BLUE, "Scan", v -> runJson("WiFi security", () -> new WifiThreatDetector(this).getCurrentNetworkInfo()));
        addFeatureCard("T", BLUE_DIM, "Trusted WiFi", "Add the current or expected SSID to your trusted list.", "Manual entry", BLUE, "Add", v -> showAddTrustedNetworkDialog());
        addFeatureCard("L", RED_DIM, "Location", "Revoke location from apps before travel.", "Travel control", AMBER, "Open", v -> showLocationControls());
        addFeatureCard("S", AMBER_DIM, "Sensor lockdown", "Block microphone, camera, and motion sensors.", "Optional", AMBER, "Open", v -> {
            activeTab = 7;
            updateNavHighlight();
            showSettings();
        });
        addTravelReadinessCard();
        addFeatureCard("U", GREEN_DIM, "USB & ADB", "Instant lock on screen-off and manual USB data block.", "Data protection controls", GREEN, "Manage", v -> {
            activeTab = 7;
            updateNavHighlight();
            showSettings();
        });
        addFeatureCard("V", PURPLE_DIM, "Encrypted vault", "Files locked behind Class A encryption.", "Private files", BLUE, "Open", v -> showVault());
        addFeatureCard("A", CARD, "Audit log", "Events, baselines, custody reports, and restore tools.", "After return", MUTED, "View", v -> showAfterReturn());
        showBootRestoreBannerIfNeeded();
    }

    private void addEmergencyPowerOffButton() {
        Button button = dangerButton("EMERGENCY POWER OFF");
        button.setTypeface(null, android.graphics.Typeface.BOLD);
        button.setOnClickListener(v -> runDebouncedSecurityAction(this::confirmEmergencyPowerOff));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, dp(48));
        params.setMargins(0, dp(8), 0, dp(4));
        content.addView(button, params);
    }

    private void addLockdownButton() {
        LockdownManager lm = new LockdownManager(this);
        boolean active = lm.isActive();
        Button button = new Button(this);
        button.setText(active ? "🔴  LOCKDOWN ACTIVE — TAP TO DEACTIVATE" : "🔴  LOCKDOWN MODE");
        button.setContentDescription("Lockdown mode");
        button.setAllCaps(false);
        button.setTextSize(14);
        button.setTypeface(null, android.graphics.Typeface.BOLD);
        button.setTextColor(TEXT);
        button.setBackground(roundRect(active ? 0xFFB71C1C : RED, dp(14)));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, dp(54));
        params.setMargins(0, dp(4), 0, dp(8));
        button.setOnClickListener(v -> runDebouncedSecurityAction(() -> {
            if (lm.isActive()) {
                new AlertDialog.Builder(this)
                        .setTitle("Deactivate Lockdown?")
                        .setMessage("This will release the airplane-mode block. WiFi and LTE will remain on.")
                        .setNegativeButton("Cancel", null)
                        .setPositiveButton("Deactivate", (d, w) -> bg.execute(() -> {
                            lm.deactivate();
                            safeUi(this::showHome);
                        }))
                        .show();
            } else {
                new AlertDialog.Builder(this)
                        .setTitle("Activate Lockdown?")
                        .setMessage("Locks the screen, kills USB data, keeps WiFi + LTE on, and blocks airplane mode.\n\nSMS remote reporting stays active.")
                        .setNegativeButton("Cancel", null)
                        .setPositiveButton("LOCK DOWN", (d, w) -> bg.execute(() -> {
                            lm.activate();
                            safeUi(this::showHome);
                        }))
                        .show();
            }
        }));
        button.setOnLongClickListener(v -> {
            new AlertDialog.Builder(this)
                    .setTitle("Initiate BFU Reboot?")
                    .setMessage("This will activate lockdown and reboot the device into Before First Unlock state. All data will be encrypted until your PIN is entered.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("REBOOT NOW", (d, w) -> bg.execute(() -> {
                        new LockdownManager(this).activate();
                        new RootShell().run("reboot");
                    }))
                    .show();
            return true;
        });
        content.addView(button, params);
    }

    private void confirmEmergencyPowerOff() {
        new AuditLog(this).append("SECURITY", "Emergency power off initiated by user");
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Power Off Device?")
                .setMessage("This will immediately shut down your phone.\n\nAll data will be encrypted in BFU state.\nYou will need your password to unlock.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("POWER OFF NOW", (d, which) -> new EmergencyPowerOff(this).execute())
                .show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(RED);
    }

    private void addUnexpectedRebootBanner() {
        RebootGuard rebootGuard = new RebootGuard(this);
        int count = rebootGuard.getUnexpectedRebootCount();
        if (count <= 0) {
            return;
        }
        LinearLayout card = findingCard(AMBER, 0x331A1A1A, "Unexpected reboot detected (" + count + ")", "Tap Review to open the audit log, or dismiss after you have checked the device.");
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        Button review = outlineButton("Review", AMBER);
        review.setOnClickListener(v -> runDebouncedSecurityAction(this::showAudit));
        actions.addView(review, new LinearLayout.LayoutParams(0, dp(38), 1));
        Button dismiss = ghostButton("Dismiss");
        dismiss.setOnClickListener(v -> runDebouncedSecurityAction(() -> {
            rebootGuard.resetCount();
            UnexpectedRebootNotification.dismiss(this);
            showHome();
        }));
        LinearLayout.LayoutParams dismissParams = new LinearLayout.LayoutParams(0, dp(38), 1);
        dismissParams.setMargins(dp(8), 0, 0, 0);
        actions.addView(dismiss, dismissParams);
        LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.VERTICAL);
        wrap.addView(card);
        wrap.addView(actions);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.setMargins(0, 0, 0, dp(10));
        content.addView(wrap, params);
    }

    private void addBootloaderStatusCard() {
        BootloaderStatusChecker checker = new BootloaderStatusChecker(this);
        String state = checker.getStateLabel();
        int color = checker.getStateColor();
        String warning = checker.isSecure()
                ? "Verified boot reports a locked state."
                : "Physical access risk - see security tips.";
        addFeatureCard("B", color == GREEN ? GREEN_DIM : color == RED ? RED_DIM : AMBER_DIM,
                "Bootloader", "Verified boot state", state + " - " + warning,
                color, "Tips", v -> runDebouncedSecurityAction(this::showBootloaderSecurityTips));
    }

    private void addProtectionHero() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(12), dp(12), dp(12), dp(12));
        card.setBackground(roundRectStroke(SURFACE, dp(1), CARD_BORDER, dp(12)));

        TextView state = new TextView(this);
        state.setText("One tap enables USB/ADB lockdown, audit monitor, sensor/location controls, and account hardening.");
        state.setTextColor(MUTED);
        state.setTextSize(11);
        state.setLineSpacing(0, 1.5f);
        state.setPadding(0, 0, 0, dp(10));
        card.addView(state);

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);

        Button activate = plainButton("Activate All");
        activate.setTextColor(0xFF050505);
        activate.setTextSize(14);
        activate.setBackground(roundRect(GREEN, dp(14)));
        activate.setOnClickListener(v -> activateAllProtections());
        actions.addView(activate, new LinearLayout.LayoutParams(0, dp(46), 1.4f));

        Button deactivate = ghostButton("Deactivate");
        deactivate.setOnClickListener(v -> passwordGateForDeactivate());
        LinearLayout.LayoutParams offParams = new LinearLayout.LayoutParams(0, dp(46), 1);
        offParams.setMargins(dp(8), 0, 0, 0);
        actions.addView(deactivate, offParams);
        card.addView(actions);

        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.setMargins(0, dp(8), 0, dp(10));
        content.addView(card, params);
    }

    private void activateAllProtections() {
        confirm("Activate all protections now? This locks airplane mode in its current state, turns WiFi and cellular data off, disables ADB/USB data, starts the audit monitor, locks sensors, disables location, hides lock-screen notifications, and hardens users/accounts surface.", () -> {
            TextView runningLabel = label("Activating protections…");
            content.addView(runningLabel);
            activateEmergencyProtections(null, () -> safeUi(() -> {
                if (runningLabel.getParent() != null) {
                    ((android.view.ViewGroup) runningLabel.getParent()).removeView(runningLabel);
                }
            }));
        });
    }

    private void activateEmergencyProtections(TextView status, Runnable onDone) {
        persistEmergencyToggles();
        startAuditMonitor(false);
        bg.execute(() -> {
            JSONObject result = new JSONObject();
            try {
                result.put("usbAndAdb", stateManager.lockdownUsbAndAdb());
                result.put("airplaneModeLockAndNetworkRadios", stateManager.enforceAirplaneLockAndNetworkRadiosOff("emergency activation", lockedAirplaneModeState(), true));
                result.put("usersAndAccounts", stateManager.hardenUsersAndAccountsSurface());
                result.put("notifications", stateManager.hardenNotifications());
                result.put("sensors", new SensorLockManager(this).lockAll());
                result.put("location", new PrivacyLocationManager(this).killLocation());
                new AuditLog(this).append("EMERGENCY_LOCKDOWN", "Emergency protections activated from locked screen or home card");
                safeUi(() -> {
                    if (status != null) {
                        status.setText("Emergency protections are active. Airplane mode is locked, WiFi/cellular data are off, and your passphrase is required to turn protections off.");
                    } else {
                        output("Activate protections", pretty(result));
                    }
                    if (onDone != null) {
                        onDone.run();
                    }
                    if (status != null) {
                        lockNowIfAdminActive();
                    }
                });
            } catch (Exception e) {
                safeUi(() -> {
                    if (status != null) {
                        status.setText("Emergency activation hit an error: " + e.getMessage());
                    } else {
                        output("Activate protections failed", e.toString());
                    }
                    if (onDone != null) {
                        onDone.run();
                    }
                });
            }
        });
    }

    private void persistEmergencyToggles() {
        SharedPreferences prefs = getSharedPreferences(AuditMonitorService.PREFS, MODE_PRIVATE);
        boolean airplaneModeOn = currentAirplaneModeOn();
        prefs.edit()
                .putBoolean(AuditMonitorService.PREF_AUTO_BLOCK_USB_DATA, true)
                .putBoolean(AuditMonitorService.PREF_INSTANT_USB_LOCK, true)
                .putBoolean(AuditMonitorService.PREF_LOCK_AIRPLANE_MODE, true)
                .putBoolean(AuditMonitorService.PREF_LOCKED_AIRPLANE_MODE_STATE, airplaneModeOn)
                .putBoolean(AuditMonitorService.PREF_FORCE_NETWORK_RADIOS_OFF, true)
                .putBoolean(ClipboardGuard.PREF_ENABLED, true)
                .apply();
    }

    private boolean currentAirplaneModeOn() {
        return Settings.Global.getInt(getContentResolver(), Settings.Global.AIRPLANE_MODE_ON, 0) == 1;
    }

    private boolean lockedAirplaneModeState() {
        return getSharedPreferences(AuditMonitorService.PREFS, MODE_PRIVATE)
                .getBoolean(AuditMonitorService.PREF_LOCKED_AIRPLANE_MODE_STATE, currentAirplaneModeOn());
    }

    private void passwordGateForDeactivate() {
        final EditText pass = passwordField("App passphrase");
        pass.setTextColor(TEXT);
        pass.setHintTextColor(MUTED);
        new AlertDialog.Builder(this)
                .setTitle("Passphrase required")
                .setMessage("Enter your app passphrase to deactivate reversible protections.")
                .setView(pass)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Deactivate", (dialog, which) -> {
                    if (passwordGate.unlock(pass.getText().toString().toCharArray())) {
                        deactivateProtections();
                    } else {
                        Toast.makeText(this, "Incorrect passphrase", Toast.LENGTH_LONG).show();
                    }
                })
                .show();
    }

    private void deactivateProtections() {
        SharedPreferences prefs = getSharedPreferences(AuditMonitorService.PREFS, MODE_PRIVATE);
        prefs.edit()
                .putBoolean(AuditMonitorService.PREF_AUTO_BLOCK_USB_DATA, false)
                .putBoolean(AuditMonitorService.PREF_INSTANT_USB_LOCK, false)
                .putBoolean(AuditMonitorService.PREF_LOCK_AIRPLANE_MODE, false)
                .putBoolean(AuditMonitorService.PREF_FORCE_NETWORK_RADIOS_OFF, false)
                .putBoolean(ClipboardGuard.PREF_ENABLED, false)
                .apply();
        stopService(new Intent(this, AuditMonitorService.class));
        content.addView(label("Running Deactivate protections..."));
        bg.execute(() -> {
            JSONObject result = new JSONObject();
            try {
                result.put("usersAndAccounts", stateManager.restoreUsersAndAccountsSurface());
                result.put("networkRadios", stateManager.restoreNetworkRadios());
                result.put("sensors", new SensorLockManager(this).unlockAll());
                result.put("location", new PrivacyLocationManager(this).restoreLocation());
                new AuditLog(this).append("EMERGENCY_LOCKDOWN_OFF", "Reversible emergency protections deactivated after passphrase");
                safeUi(() -> output("Deactivate protections", pretty(result)
                        + "\n\nAudit monitor stopped. Airplane mode is no longer locked. USB auto-block, instant screen-off lock, clipboard guard, location kill, radio enforcement, and sensor locks are off. ADB is not automatically re-enabled; turn it on manually in Developer Options if needed."));
            } catch (Exception e) {
                safeUi(() -> output("Deactivate protections failed", e.toString()));
            }
        });
    }

    private void startAuditMonitor() {
        startAuditMonitor(true);
    }

    private void startAuditMonitor(boolean showToast) {
        Intent intent = new Intent(this, AuditMonitorService.class);
        if (Build.VERSION.SDK_INT >= 26) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
        if (showToast) {
            Toast.makeText(this, "Audit monitor started", Toast.LENGTH_SHORT).show();
        }
    }

    private void lockNowIfAdminActive() {
        DevicePolicyManager manager = (DevicePolicyManager) getSystemService(DEVICE_POLICY_SERVICE);
        if (manager != null && manager.isAdminActive(adminComponent())) {
            manager.lockNow();
        }
    }

    private void scrubRecentPhotos() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.READ_MEDIA_IMAGES) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.READ_MEDIA_IMAGES}, REQ_MEDIA_SCRUB);
            return;
        }
        runJson("Metadata scrub", () -> new MetadataScrubber().scrubRecent(20));
    }

    private void showAddTrustedNetworkDialog() {
        EditText input = new EditText(this);
        input.setHint("WiFi network name");
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT);
        new AlertDialog.Builder(this)
                .setTitle("Add trusted network")
                .setView(input)
                .setPositiveButton("Add", (dialog, which) -> {
                    String ssid = input.getText().toString().trim();
                    if (ssid.isEmpty()) {
                        Toast.makeText(this, "Enter a network name", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    new WifiThreatDetector(this).addKnownNetwork(ssid);
                    Toast.makeText(this, "Network added to trusted list", Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showBeforeTravel() {
        clear("Before travel");
        LinearLayout hero = hero("Before travel", "Prepare the phone in a few plain steps before crossing.");
        hero.addView(progressBar(72, GREEN, DIVIDER, dp(8)));
        content.addView(hero);
        content.addView(sectionLabel("Completed"));
        addCompletedStep("App lock enabled");
        addCompletedStep("Screen privacy enabled");
        content.addView(sectionLabel("To Do"));
        addFeatureCard("P", AMBER_DIM, "Suspend sensitive apps", String.join(", ", selectedPackages), "Not yet done", AMBER, "Suspend", v -> showSensitiveApps());
        addFeatureCard("M", PURPLE_DIM, "Photo metadata", "Remove GPS and device info from photos.", "Before share", BLUE, "Scrub", v -> confirm("Remove metadata from your 20 most recent photos? This cannot be undone.", this::scrubRecentPhotos));
        addFeatureCard("L", RED_DIM, "Location kill", "Disable GPS and revoke app location access.", "Travel step", RED, "Kill", v -> showLocationControls());
        addFeatureCard("S", AMBER_DIM, "Sensor lockdown", "Block mic, camera, and motion sensors.", "Travel step", AMBER, "Open", v -> {
            activeTab = 7;
            updateNavHighlight();
            showSettings();
        });
        addFeatureCard("N", CARD, "Notification privacy", "Hide lock-screen previews and controls.", "Recommended", AMBER, "Harden", v -> confirm("Hide lock-screen notifications and controls where supported?", () -> runArray("Notification privacy", () -> stateManager.hardenNotifications())));
        addFeatureCard("B", BLUE_DIM, "Take signed baseline", "Required for a useful custody report.", "Before crossing", BLUE, "Snapshot", v -> runProtectedJson("Baseline", true, crypto -> stateManager.createSignedBaseline(crypto)));
        addFeatureCard("R", RED_DIM, "Reboot to BFU state", "Run right before crossing for strongest file encryption state.", "Last step", RED, "Reboot", v -> confirm("This will disable USB/ADB and reboot the phone. Continue?", () -> runArray("Prepare BFU reboot", () -> stateManager.prepareForBfuReboot())));
    }

    private void showTapDetection() {
        clear("Surveillance scan");
        LinearLayout hero = hero("Surveillance scan", "Cannot detect every method. Run before crossing.");
        Button scan = plainButton("Run full scan");
        scan.setOnClickListener(v -> runTapScan());
        hero.addView(scan, new LinearLayout.LayoutParams(-1, dp(52)));
        content.addView(hero);
        addPillRow("All (0)", "Network", "Spy apps", "Physical");
        addFeatureCard("L", BLUE_DIM, "Last scan summary", "Shows the last saved surveillance scan result.", "Used in posture score", BLUE, "Show", v -> runJson("Last scan", () -> stateManager.lastTapDetectionSummary()));
    }

    private void runTapScan() {
        output("Surveillance Check", "Scanning...");
        bg.execute(() -> {
            try {
                TapDetectionResult network = new NetworkTapDetector(this).scan();
                TapDetectionResult wifi = new WifiThreatDetector(this).scan();
                TapDetectionResult spyware = new SpywareDetector(this).scan();
                TapDetectionResult physical = new PhysicalAccessDetector(this).scan();
                JSONArray groups = new JSONArray()
                        .put(network.toJson())
                        .put(wifi.toJson())
                        .put(spyware.toJson())
                        .put(physical.toJson());
                JSONObject result = new JSONObject()
                        .put("scanTimeMs", System.currentTimeMillis())
                        .put("groups", groups);
                stateManager.saveTapDetectionResult(result);
                safeUi(() -> showTapResults(result));
            } catch (Exception e) {
                safeUi(() -> output("Surveillance Check failed", e.toString()));
            }
        });
    }

    private void showTapResults(JSONObject result) {
        clear("Surveillance scan");
        LinearLayout hero = hero("Surveillance scan", "Latest result from the full device check.");
        Button scan = plainButton("Run full scan");
        scan.setOnClickListener(v -> runTapScan());
        hero.addView(scan, new LinearLayout.LayoutParams(-1, dp(52)));
        content.addView(hero);
        try {
            JSONArray groups = result.getJSONArray("groups");
            int total = 0;
            int network = 0;
            int spyware = 0;
            int physical = 0;
            for (int i = 0; i < groups.length(); i++) {
                JSONObject group = groups.getJSONObject(i);
                int count = group.optInt("high") + group.optInt("medium") + group.optInt("low");
                total += count;
                String category = group.optString("category", "");
                if (category.toLowerCase().contains("network")) {
                    network += count;
                } else if (category.toLowerCase().contains("spy")) {
                    spyware += count;
                } else {
                    physical += count;
                }
            }
            addPillRow("All (" + total + ")", "Network (" + network + ")", "Spy apps (" + spyware + ")", "Physical (" + physical + ")");
            for (int i = 0; i < groups.length(); i++) {
                JSONObject group = groups.getJSONObject(i);
                addTapGroup(group);
            }
            if (total == 0) {
                content.addView(findingCard(GREEN, GREEN_DIM, "No surveillance indicators found.", "No known indicators were detected in this scan. This is not a guarantee the device is clean."));
            }
            addButton("Export to custody report", v -> runJson("Redacted report", () -> stateManager.exportRedactedHtmlReport()));
        } catch (Exception e) {
            output("Scan result", e.toString());
        }
    }

    private void addTapGroup(JSONObject group) throws Exception {
        String label = "Clear";
        int color = GREEN;
        if (group.optInt("high") > 0) {
            label = "Threat detected";
            color = RED;
        } else if (group.optInt("medium") > 0) {
            label = "Attention needed";
            color = AMBER;
        } else if (group.optInt("low") > 0) {
            label = group.optInt("low") + " notice";
            color = 0xFF1976D2;
        }
        TextView section = label(group.optString("category") + " - " + label);
        section.setTextColor(color);
        content.addView(section);
        JSONArray findings = group.optJSONArray("findings");
        if (findings == null || findings.length() == 0) {
            paragraph("No known indicators found in this category.");
            return;
        }
        for (int i = 0; i < findings.length(); i++) {
            JSONObject finding = findings.getJSONObject(i);
            addFindingCard(finding);
        }
    }

    private void addFindingCard(JSONObject finding) {
        String severity = finding.optString("severity");
        int color = "HIGH".equals(severity) ? RED : "MEDIUM".equals(severity) ? AMBER : BLUE;
        int bg = "HIGH".equals(severity) ? 0xFF1D1010 : "MEDIUM".equals(severity) ? 0xFF1D1910 : 0xFF101520;
        LinearLayout card = findingCard(color, bg, severity + " - " + finding.optString("title"), finding.optString("description"));
        card.setOnClickListener(v -> output("Finding detail", finding.optString("detail")));
        content.addView(card);
    }

    private void showSensitiveApps() {
        clear("Sensitive Apps");
        paragraph("Keep this list short: email, cloud drives, messaging, social apps, source tools, and password managers.");
        addPackageEditor();
        addButton("Suspend selected apps", v -> {
            syncSelectedPackages();
            confirm("Suspend selected apps and lock USB/ADB?", () -> runArray("Suspend selected apps", () -> stateManager.applyTravelProfile(selectedPackages, false)));
        });
        addButton("Clear data and suspend selected apps", v -> {
            syncSelectedPackages();
            confirm("This clears selected app data. Continue only after backup.", () -> runArray("Clear and suspend", () -> stateManager.applyTravelProfile(selectedPackages, true)));
        });
        addButton("Unsuspend selected apps", v -> {
            syncSelectedPackages();
            confirm("Unsuspend selected apps?", () -> runArray("Unsuspend selected apps", () -> stateManager.restoreProfile(selectedPackages)));
        });
    }

    private void showReviewPhone() {
        clear("Review Phone");
        paragraph("Quick checks that explain what is exposed without burying you in raw device data.");
        addCard("Cleanliness Score", "Travel readiness in one number.", "Simple summary", "Show score", v -> runJson("Cleanliness score", () -> stateManager.deviceCleanlinessScore()));
        addCard("Account Exposure", "Shows account count and hashed account metadata.", "Names are not printed", "Scan accounts", v -> runJson("Account exposure", () -> stateManager.accountExposureReport()));
        addCard("USB Timeline", "Recent USB, screen, unlock, and airplane-mode events.", "Useful after custody", "Show timeline", v -> runJson("USB timeline", () -> stateManager.usbEventTimeline()));
        addCard("Root and Boot Risk", "Explains bootloader, verified boot, SELinux, root, and modules.", "Plain risk notes", "Review risk", v -> runJson("Root and boot risk", () -> stateManager.rootBootRiskReport()));
    }

    private void showAfterReturn() {
        clear("After Return");
        paragraph("Use this after the phone has been out of your hands or after a border crossing.");
        addCard("Compare Baseline", "Checks what changed since your pre-travel snapshot.", "Auth required if protected", "Compare", v -> runProtectedJson("Audit report", false, crypto -> stateManager.compareToBaseline(crypto)));
        addCard("Redacted Report", "Exports a local HTML report without printing account names.", "For counsel or notes", "Export report", v -> runJson("Redacted report", () -> stateManager.exportRedactedHtmlReport()));
        addCard("Restore Apps", "Unsuspend the sensitive apps in your list.", "After crossing", "Restore", v -> showRestore());
        addCard("Deactivate Protections", "Turns off reversible app controls after password confirmation.", "ADB stays off", "Deactivate", v -> passwordGateForDeactivate());
    }

    private void showEmergencyCard() {
        clear("Emergency Card");
        SharedPreferences prefs = getSharedPreferences("emergency_card", MODE_PRIVATE);
        EditText contact = textField("Counsel or editor contact", prefs.getString("contact", ""));
        EditText notes = textField("Notes", prefs.getString("notes", "I do not consent to a search of my electronic device. I want to speak with counsel or my editor before deciding whether to provide access."));
        content.addView(contact);
        content.addView(notes);
        addButton("Save emergency card", v -> {
            prefs.edit()
                    .putString("contact", contact.getText().toString())
                    .putString("notes", notes.getText().toString())
                    .apply();
            Toast.makeText(this, "Emergency card saved", Toast.LENGTH_SHORT).show();
        });
    }

    private void showPrepare() {
        clear("Prepare Travel Profile");
        paragraph("Choose apps to minimize before travel. This app only runs destructive actions after explicit confirmation.");
        addPackageEditor();
        addCard("Encrypted Baseline", "Create a Class A protected signed snapshot of device state.", "Auth required", "Create signed baseline", v -> runProtectedJson("Baseline", true, crypto -> stateManager.createSignedBaseline(crypto)));
        addButton("Export encrypted profile manifest", v -> {
            syncSelectedPackages();
            runJson("Encrypted manifest", () -> stateManager.exportEncryptedTravelManifest("default", selectedPackages));
        });
        addButton("Apply profile: suspend apps only", v -> {
            syncSelectedPackages();
            confirm("Suspend selected apps and disable ADB/USB data?", () -> runArray("Apply profile", () -> stateManager.applyTravelProfile(selectedPackages, false)));
        });
        addButton("Apply profile: clear app data and suspend", v -> {
            syncSelectedPackages();
            confirm("This clears selected app data, revokes ADB keys, disables ADB, and suspends apps. Continue only after backup/export.", () -> runArray("Apply destructive profile", () -> stateManager.applyTravelProfile(selectedPackages, true)));
        });
    }

    private void showLockdown() {
        clear("Seizure Mode");
        paragraph("Best protection comes from minimizing data, locking down ADB/USB, disabling biometric convenience unlock, then powering off or rebooting before inspection.");
        actionChecklist("Use long passcode", "Disable notification previews", "Use Android Lockdown", "Confirm accounts signed out", "Power off or reboot");
        CheckBox autoBlock = new CheckBox(this);
        autoBlock.setText("Auto-block USB data when a computer connection is detected");
        autoBlock.setTextColor(TEXT);
        autoBlock.setTextSize(15);
        SharedPreferences prefs = getSharedPreferences(AuditMonitorService.PREFS, MODE_PRIVATE);
        autoBlock.setChecked(prefs.getBoolean(AuditMonitorService.PREF_AUTO_BLOCK_USB_DATA, true));
        autoBlock.setOnCheckedChangeListener((buttonView, isChecked) ->
                prefs.edit().putBoolean(AuditMonitorService.PREF_AUTO_BLOCK_USB_DATA, isChecked).apply());
        content.addView(autoBlock);
        CheckBox instantLock = new CheckBox(this);
        instantLock.setText("Instant USB lock on screen-off");
        instantLock.setTextColor(TEXT);
        instantLock.setTextSize(15);
        instantLock.setChecked(prefs.getBoolean(AuditMonitorService.PREF_INSTANT_USB_LOCK, true));
        instantLock.setOnCheckedChangeListener((buttonView, isChecked) ->
                prefs.edit().putBoolean(AuditMonitorService.PREF_INSTANT_USB_LOCK, isChecked).apply());
        content.addView(instantLock);
        addButton("Start audit monitor", v -> startAuditMonitor());
        addButton("Disable ADB and USB data", v -> confirm("Disable ADB, revoke trusted ADB computers, and set USB functions to none where supported?", () -> runArray("USB/ADB lockdown", () -> stateManager.lockdownUsbAndAdb())));
        addButton("Block USB data now", v -> confirm("Set USB functions to none now. Charging should continue if the device supports charge-only behavior.", () -> runRootResult("USB data block", () -> stateManager.blockUsbDataNow("Manual user action"))));
        addButton("Open Android security settings", v -> startActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS)));
        addButton("Enable device admin for force-lock", v -> requestDeviceAdmin());
        addButton("Force lock now", v -> lockNow());
    }

    private void showRights() {
        clear("Rights & custody");
        paragraph("Not legal advice. For journalist and traveler reference.");
        addPostureGauge();
        addScriptCard();
        addFeatureCard("G", BLUE_DIM, "Border guide", "Built-in country reference for travel.", "Offline", BLUE, "Open", v -> showBorderGuide());
        addFeatureCard("K", GREEN_DIM, "Encryption keys", "StrongBox is preferred, TEE is acceptable, software is weak.", "Tap for full info", GREEN, "Details", v -> runJson("Hardware key info", () -> stateManager.hardwareKeyInfo()));
        addFeatureCard("C", PURPLE_DIM, "Custody report", "Signed report with protected baseline and event timeline.", "Fresh auth required", GREEN, "Export", v -> runProtectedJson("Custody report", true, crypto -> stateManager.exportCustodyReport(crypto)));
        addUpdateCard();
        addFeatureCard("N", CARD, "Fourth and Fifth amendment notes", "Practical travel implications in plain language.", "Reference", MUTED, "Read", v -> runArray("Rights notes", () -> stateManager.rightsNotes()));
    }

    private void showSettings() {
        clear("Settings");
        content.addView(sectionLabel("License"));
        String buyerName  = licenseManager.getBuyerName(this);
        String expiryStr  = licenseManager.getExpiry(this);
        addFeatureCard("L", GREEN_DIM, "License status",
                "Licensed to " + (buyerName  != null ? buyerName  : "—"),
                expiryStr != null ? expiryStr : "No expiry set",
                GREEN, "View", v -> runJson("License", () -> licenseManager.details(this)));
        addFeatureCard("I", BLUE_DIM, "App integrity", "Signature, APK hash, and Magisk module hash.", "Tamper check", BLUE, "Check", v -> runJson("Integrity", () -> stateManager.tamperReport()));

        content.addView(sectionLabel("Panic Profiles"));
        addFeatureCard("T", BLUE_DIM, "Travel profile", "USB/ADB lockdown, notifications, account surface.", "Reversible", BLUE, "Run", v -> confirm("Run Travel profile now?", () -> runArray("Travel profile", () -> stateManager.applyPanicProfile("travel"))));
        addFeatureCard("B", AMBER_DIM, "Border profile", "Travel profile plus secondary profile pause.", "High caution", AMBER, "Run", v -> confirm("Run Border profile now? This may disable ADB/USB and pause secondary users.", () -> runArray("Border profile", () -> stateManager.applyPanicProfile("border"))));
        addFeatureCard("L", RED_DIM, "Lost phone profile", "USB/ADB, sensors, notifications, and location lockdown.", "Aggressive", RED, "Run", v -> confirm("Run Lost Phone profile now? Some controls may need manual restore.", () -> runArray("Lost phone profile", () -> stateManager.applyPanicProfile("lost"))));
        addFeatureCard("C", RED_DIM, "Compromise profile", "Collect integrity/baseline evidence and harden surfaces.", "Evidence first", RED, "Run", v -> confirm("Run Suspected Compromise profile now?", () -> runArray("Compromise profile", () -> stateManager.applyPanicProfile("compromise"))));

        content.addView(sectionLabel("Device Locks"));
        addToggleCard("Instant USB lock on screen-off", "Block USB data the moment the screen turns off.", AuditMonitorService.PREF_INSTANT_USB_LOCK, true);
        addToggleCard("Auto-block USB data", "Block USB data when a computer connection is detected.", AuditMonitorService.PREF_AUTO_BLOCK_USB_DATA, true);
        addFeatureCard("L", RED_DIM, "Force lock now", "Locks the phone immediately if device admin is enabled.", "Manual action", RED, "Lock", v -> lockNow());
        addFeatureCard("D", CARD, "Enable device admin", "Allows the app to lock the phone when you tap Force lock.", "Optional", MUTED, "Enable", v -> requestDeviceAdmin());

        content.addView(sectionLabel("Sensor Controls"));
        addSensorCard("Microphone", "Block recording access", SensorLockManager.PREF_MIC, "Mic");
        addSensorCard("Camera", "Disable camera system-wide", SensorLockManager.PREF_CAMERA, "Cam");
        addSensorCard("Motion sensors", "Disable accelerometer and gyro", SensorLockManager.PREF_MOTION, "Move");

        content.addView(sectionLabel("Data Controls"));
        addFeatureCard("C", BLUE_DIM, "Clipboard guard", "Auto-clear clipboard after 60 seconds.", new ClipboardGuard(this).isEnabled() ? "Active" : "Off", new ClipboardGuard(this).isEnabled() ? GREEN : MUTED, "Clear", v -> new ClipboardGuard(this).clearNow());
        addFeatureCard("D", CARD, "Secure delete", "Vault deletes overwrite files before removal.", "Vault only", MUTED, "Info", v -> output("Secure delete", "Vault deletes overwrite encrypted files before removal. Flash storage wear leveling can still keep hidden copies, so encrypting first is the real protection."));

        content.addView(sectionLabel("Hardware Security"));
        addHardwareSecuritySettings();

        content.addView(sectionLabel("Audit Monitor"));
        addFeatureCard("M", GREEN_DIM, "Audit monitor", "Records USB, screen, airplane mode, and custody events.", "Foreground monitor", GREEN, "Start", v -> startAuditMonitor());
        addFeatureCard("A", CARD, "View audit log", "Review recorded local events.", "Local timeline", MUTED, "View", v -> showAudit());

        content.addView(sectionLabel("After Return"));
        addFeatureCard("B", BLUE_DIM, "Compare baseline", "Checks what changed since your pre-travel snapshot.", "Auth may be required", BLUE, "Compare", v -> runProtectedJson("Audit report", false, crypto -> stateManager.compareToBaseline(crypto)));
        addFeatureCard("R", CARD, "Restore settings", "Unsuspend apps and open notification settings.", "After crossing", MUTED, "Restore", v -> showRestore());

        content.addView(sectionLabel("App Lock"));
        addFeatureCard("P", GREEN_DIM, "App lock status", "PBKDF2 hardened passphrase lock with attempt throttling.", "Configured", GREEN, "Status", v -> runJson("App lock status", () -> passwordGate.status()));
        addFeatureCard("U", BLUE_DIM, "Trusted updates", "Check your trusted computer for signed app updates.", "Owner-signed only", BLUE, "Check", v -> checkForTrustedUpdate());
        content.addView(sectionLabel("Duress Protection"));
        boolean duressSet = duressPinManager.isConfigured();
        addFeatureCard("D", duressSet ? GREEN_DIM : AMBER_DIM,
                "Duress PIN (in-app)",
                duressSet ? "Set. Enter it at the Sentinel app unlock screen to switch to decoy user." : "Not set. Open Sentinel, enter duress PIN at the app screen to trigger.",
                duressSet ? "Active" : "Not configured",
                duressSet ? GREEN : AMBER,
                duressSet ? "Change" : "Set up",
                v -> showDuressPinSetup());
        addFeatureCard("Q", BLUE_DIM,
                "Quick Settings tile",
                "One-tap duress from the notification shade — works from locked screen. Pull down, tap Privacy tile.",
                "Add to notification shade",
                BLUE,
                "Add tile",
                v -> {
                    try {
                        android.service.quicksettings.TileService.requestListeningState(
                                this,
                                new android.content.ComponentName(this, DuressTileService.class));
                    } catch (Exception ignored) {}
                    // Open QS edit panel so user can drag tile in
                    try {
                        startActivity(new android.content.Intent("android.settings.ACTION_QS_PANEL_SETTINGS")
                                .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK));
                    } catch (Exception e) {
                        // Fallback: open display settings
                        try {
                            startActivity(new android.content.Intent(android.provider.Settings.ACTION_DISPLAY_SETTINGS));
                        } catch (Exception ignored2) {}
                        Toast.makeText(this,
                                "Go to Settings → Quick Settings → drag the Privacy tile into your panel.",
                                Toast.LENGTH_LONG).show();
                    }
                });
        // Volume button duress
        boolean volDuressEnabled = getSharedPreferences(AuditMonitorService.PREFS, MODE_PRIVATE)
                .getBoolean(VolumeButtonDuressService.PREF_VOLUME_DURESS_ENABLED, false);
        addFeatureCard("V", volDuressEnabled ? GREEN_DIM : AMBER_DIM,
                "Volume button duress",
                volDuressEnabled
                        ? "Active — hold both volume buttons for 3 seconds from any app to trigger lockdown."
                        : "Not active — hold both volume buttons 3s to trigger lockdown silently from any screen.",
                volDuressEnabled ? "Active" : "Disabled",
                volDuressEnabled ? GREEN : AMBER,
                volDuressEnabled ? "Disable" : "Enable",
                v -> toggleVolumeButtonDuress(!volDuressEnabled));
        // SMS remote command
        boolean smsEnabled = SmsCommandReceiver.isEnabled(this);
        addFeatureCard("S", smsEnabled ? GREEN_DIM : AMBER_DIM,
                "SMS remote command",
                smsEnabled
                        ? "Active — SMS the secret keyword to receive GPS location + activity log, even after lockdown."
                        : "Not configured — SMS the device a secret keyword to get location + logs remotely.",
                smsEnabled ? "Active" : "Not configured",
                smsEnabled ? GREEN : AMBER,
                smsEnabled ? "Manage" : "Set up",
                v -> showSmsCommandSetup());
        // Return to real user
        addFeatureCard("R", BLUE_DIM,
                "Return to real user",
                "Switch back to the owner profile (user 0) from the decoy profile.",
                "Use after duress",
                BLUE,
                "Switch back",
                v -> confirm("Switch back to user 0 (real owner profile)?",
                        () -> bg.execute(() -> new LockdownManager(this).returnToRealUser())));
        // User Switcher Hardener card
        UserSwitcherHardener switcher = new UserSwitcherHardener(this);
        boolean switcherHidden;
        try {
            switcherHidden = switcher.status().optBoolean("hidden", false);
        } catch (Exception e) { switcherHidden = false; }
        final boolean switcherCurrentlyHidden = switcherHidden;
        addFeatureCard("S", switcherHidden ? GREEN_DIM : AMBER_DIM,
                "Hide profile switcher",
                switcherHidden
                        ? "Active — attacker on decoy profile sees no user switcher, no QS tile, no lock screen avatar."
                        : "Not hidden — attacker could see Android's multi-user UI. Enable to wipe profile switcher from QS and lock screen.",
                switcherHidden ? "Hidden" : "Visible",
                switcherHidden ? GREEN : AMBER,
                switcherHidden ? "Restore" : "Hide now",
                v -> {
                    if (switcherCurrentlyHidden) {
                        confirm("Restore the user switcher? Do this only while on the REAL user — not from a decoy profile.", () ->
                            bg.execute(() -> {
                                try {
                                    switcher.restore();
                                    safeUi(() -> {
                                        Toast.makeText(this, "User switcher restored.", Toast.LENGTH_SHORT).show();
                                        showSettings();
                                    });
                                } catch (Exception e) {
                                    safeUi(() -> Toast.makeText(this, "Restore failed: " + e.getMessage(), Toast.LENGTH_LONG).show());
                                }
                            })
                        );
                    } else {
                        bg.execute(() -> {
                            try {
                                switcher.hide();
                                safeUi(() -> {
                                    Toast.makeText(this, "Profile switcher hidden.", Toast.LENGTH_SHORT).show();
                                    showSettings();
                                });
                            } catch (Exception e) {
                                safeUi(() -> Toast.makeText(this, "Hide failed: " + e.getMessage(), Toast.LENGTH_LONG).show());
                            }
                        });
                    }
                });
        content.addView(sectionLabel("Privacy Tools"));
        int noteCount = new EncryptedNotesManager(this).noteCount();
        addFeatureCard("N", PURPLE_DIM,
                "Encrypted notes",
                "AES-256-GCM notes stored in the vault — never in plain text on disk.",
                noteCount > 0 ? noteCount + " note" + (noteCount == 1 ? "" : "s") : "No notes yet",
                noteCount > 0 ? GREEN : MUTED,
                "Open",
                v -> showEncryptedNotes());
        content.addView(sectionLabel("Wipe Policy"));
        WipePolicy wipePolicy = new WipePolicy(this);
        boolean wpActive = wipePolicy.isAdminActive() && wipePolicy.getMaxFailures() > 0;
        addFeatureCard("W", wpActive ? GREEN_DIM : AMBER_DIM,
                "Auto-wipe on failed PIN",
                wpActive ? "Wipe after " + wipePolicy.getMaxFailures() + " wrong lock-screen PINs." : "Not enabled. Requires device admin.",
                wpActive ? "Armed" : "Disabled",
                wpActive ? GREEN : AMBER,
                "Configure",
                v -> showWipePolicyDialog(wipePolicy));
        addFeatureCard("K", RED_DIM,
                "Destroy vault keys now",
                "Permanently destroys all Keystore keys. Vault is unreadable forever. Use before handing device to adversary.",
                "Irreversible",
                RED,
                "Destroy",
                v -> confirm("PERMANENTLY destroy all Keystore encryption keys? The vault will be unreadable forever — this cannot be undone.", () -> {
                    boolean ok = new KeyDestroyer().destroyAll();
                    new AuditLog(this).append("KEYS_DESTROYED_MANUAL", "User manually destroyed all Keystore keys");
                    Toast.makeText(this, ok ? "All keys destroyed. Vault permanently sealed." : "Key destruction incomplete.", Toast.LENGTH_LONG).show();
                }));
        content.addView(sectionLabel("Developer Options"));
        addFeatureCard("V", BLUE_DIM,
                "Developer options status",
                "Check and harden ADB, developer options, and USB config.",
                "Tap to audit",
                BLUE,
                "Audit",
                v -> runJson("Dev options status", () -> new DeveloperOptionsHardener(this).status()));
        addFeatureCard("H", RED_DIM,
                "Harden developer options",
                "Disable ADB, hide developer options, wipe ADB keys, lock USB to charge-only.",
                "Recommended before travel",
                RED,
                "Harden",
                v -> confirm("Disable ADB, wipe authorized ADB keys, hide developer options, and lock USB? You will need to manually re-enable to use ADB again.", () ->
                        runJson("Dev hardening", () -> new DeveloperOptionsHardener(this).harden())));

        content.addView(sectionLabel("Decommission"));
        addFeatureCard("☠", 0xFF1A0000, "Decommission Sentinel",
                "Restore USB/ADB, unblock sensors, release uninstall lock, and permanently relinquish Device Owner. The app can then be uninstalled normally via Settings.",
                "Irreversible",
                RED,
                "Decommission",
                v -> showDecommissionDialog());
    }

    private void showDecommissionDialog() {
        // Stage 1: warn the user about consequences
        new AlertDialog.Builder(this)
                .setTitle("⚠ Decommission Sentinel?")
                .setMessage(
                        "This will permanently:\n\n" +
                        "• Restore USB + ADB access\n" +
                        "• Unblock microphone, camera, and motion sensors\n" +
                        "• Remove the uninstall block\n" +
                        "• Relinquish Device Owner status\n\n" +
                        "After this, the app can be uninstalled via Settings > Apps.\n\n" +
                        "This cannot be undone without re-running 'dpm set-device-owner'.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Continue →", (d, w) -> showDecommissionConfirmDialog())
                .show();
    }

    private void showDecommissionConfirmDialog() {
        // Stage 2: require typed confirmation "DECOMMISSION"
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int p = dp(20);
        layout.setPadding(p, p / 2, p, 0);

        TextView label = new TextView(this);
        label.setText("Type DECOMMISSION to confirm:");
        label.setTextColor(0xFFFFFFFF);
        label.setTextSize(13);
        layout.addView(label);

        EditText input = new EditText(this);
        input.setHint("DECOMMISSION");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
        input.setTextColor(0xFFFFFFFF);
        input.setHintTextColor(0x88FFFFFF);
        input.setBackground(roundRect(0xFF1E1E2A, dp(8)));
        input.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(8);
        layout.addView(input, lp);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Final Confirmation")
                .setView(layout)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("DECOMMISSION NOW", null) // set below to prevent auto-dismiss on bad input
                .create();

        dialog.setOnShowListener(d -> {
            Button btn = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            btn.setTextColor(0xFFFF1744);
            btn.setOnClickListener(bv -> {
                String typed = input.getText().toString().trim();
                if (!"DECOMMISSION".equals(typed)) {
                    Toast.makeText(this, "Type DECOMMISSION exactly to proceed.", Toast.LENGTH_SHORT).show();
                    return;
                }
                dialog.dismiss();
                bg.execute(() -> {
                    new LockdownManager(this).decommission();
                    safeUi(() -> {
                        Toast.makeText(this,
                                "Decommission complete. Sentinel can now be uninstalled.",
                                Toast.LENGTH_LONG).show();
                        showSettings();
                    });
                });
            });
        });
        dialog.show();
    }

    private void addHardwareSecuritySettings() {
        RebootGuard rebootGuard = new RebootGuard(this);
        int count = rebootGuard.getUnexpectedRebootCount();
        addFeatureCard("R", count > 0 ? AMBER_DIM : GREEN_DIM,
                "Unexpected reboots",
                count > 0 ? count + " unexpected reboot(s) recorded" : "None detected",
                count > 0 ? "Review" : "No reboots to clear",
                count > 0 ? AMBER : GREEN,
                count > 0 ? "Clear (" + count + ")" : "Clear",
                v -> runDebouncedSecurityAction(() -> {
                    if (rebootGuard.getUnexpectedRebootCount() == 0) {
                        Toast.makeText(this, "No unexpected reboots to clear", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    rebootGuard.resetCount();
                    UnexpectedRebootNotification.dismiss(this);
                    showSettings();
                }));

        addFeatureCard("P", passwordQualityColor() == GREEN ? GREEN_DIM : AMBER_DIM,
                "Screen lock type",
                passwordQualityLabel(),
                passwordQualityColor() == GREEN ? "Strong" : "Review",
                passwordQualityColor(),
                "Change",
                v -> runDebouncedSecurityAction(() -> startActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS))));
    }

    private void showDuressPinSetup() {
        android.app.AlertDialog.Builder builder = new android.app.AlertDialog.Builder(this);
        builder.setTitle(duressPinManager.isConfigured() ? "Change Duress PIN" : "Set Duress PIN");

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(24), dp(16), dp(24), dp(8));

        TextView info = new TextView(this);
        info.setText("When this PIN is entered at the unlock screen, Sentinel silently switches to a blank decoy user. The attacker sees an empty phone. Your real data stays encrypted and hidden.");
        info.setTextColor(MUTED);
        info.setTextSize(13);
        layout.addView(info);

        EditText pin1 = new EditText(this);
        pin1.setHint("Duress PIN");
        pin1.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        pin1.setTextColor(TEXT);
        pin1.setHintTextColor(TEXT_MUTED);
        pin1.setPadding(0, dp(16), 0, dp(4));
        layout.addView(pin1);

        EditText pin2 = new EditText(this);
        pin2.setHint("Confirm duress PIN");
        pin2.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        pin2.setTextColor(TEXT);
        pin2.setHintTextColor(TEXT_MUTED);
        pin2.setPadding(0, dp(8), 0, dp(4));
        layout.addView(pin2);

        TextView statusText = new TextView(this);
        statusText.setTextSize(12);
        statusText.setTextColor(0xFF00C853);
        statusText.setPadding(0, dp(8), 0, 0);
        layout.addView(statusText);

        if (duressPinManager.isConfigured()) {
            Button clear = ghostButton("Remove duress PIN");
            clear.setOnClickListener(v2 -> {
                duressPinManager.clear();
                Toast.makeText(this, "Duress PIN removed.", Toast.LENGTH_SHORT).show();
                showSettings();
            });
            layout.addView(clear);
        }

        builder.setView(layout);
        builder.setNegativeButton("Cancel", null);
        // Don't use setPositiveButton — we override it after show() so we can
        // block auto-dismiss on validation failure
        builder.setPositiveButton("Save", null);

        android.app.AlertDialog alertDialog = builder.show();

        // Override the positive button AFTER show() — this prevents auto-dismiss
        alertDialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener(v2 -> {
            String p1 = pin1.getText().toString().trim();
            String p2 = pin2.getText().toString().trim();

            if (p1.isEmpty()) {
                statusText.setTextColor(0xFFD32F2F);
                statusText.setText("PIN cannot be empty.");
                return; // dialog stays open
            }
            if (!p1.equals(p2)) {
                statusText.setTextColor(0xFFD32F2F);
                statusText.setText("PINs do not match — try again.");
                pin2.setText("");
                pin2.requestFocus();
                return; // dialog stays open
            }

            // Disable Save while crypto runs (PBKDF2 takes ~1s)
            alertDialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setEnabled(false);
            alertDialog.getButton(android.app.AlertDialog.BUTTON_NEGATIVE).setEnabled(false);
            statusText.setTextColor(0xFF9E9E9E);
            statusText.setText("Saving...");

            final char[] pin = p1.toCharArray();
            bg.execute(() -> {
                try {
                    duressPinManager.configure(pin);
                    safeUi(() -> {
                        alertDialog.dismiss();
                        Toast.makeText(this, "Duress PIN saved.", Toast.LENGTH_LONG).show();
                        showSettings();
                    });
                } catch (Exception e) {
                    safeUi(() -> {
                        alertDialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setEnabled(true);
                        alertDialog.getButton(android.app.AlertDialog.BUTTON_NEGATIVE).setEnabled(true);
                        statusText.setTextColor(0xFFD32F2F);
                        statusText.setText("Error: " + e.getMessage());
                    });
                }
            });
        });
    }

    private void toggleVolumeButtonDuress(boolean enable) {
        getSharedPreferences(AuditMonitorService.PREFS, MODE_PRIVATE).edit()
                .putBoolean(VolumeButtonDuressService.PREF_VOLUME_DURESS_ENABLED, enable)
                .apply();
        if (enable) {
            startService(new Intent(this, VolumeButtonDuressService.class));
        } else {
            stopService(new Intent(this, VolumeButtonDuressService.class));
        }
        Toast.makeText(this,
                enable ? "Volume button duress enabled." : "Volume button duress disabled.",
                Toast.LENGTH_SHORT).show();
        showSettings();
    }

    private void showSmsCommandSetup() {
        android.app.AlertDialog.Builder builder = new android.app.AlertDialog.Builder(this);
        builder.setTitle("SMS Remote Command");

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(24), dp(16), dp(24), dp(8));

        android.widget.TextView info = new android.widget.TextView(this);
        info.setTextColor(TEXT_MUTED);
        info.setTextSize(13);
        info.setPadding(0, 0, 0, dp(12));
        info.setText("Set a secret keyword. SMS it from any phone to get GPS location + activity log.\n\nThe keyword is stored as a one-way hash — it cannot be recovered from the device. The SMS is silently deleted.");
        layout.addView(info);

        EditText keywordField = new EditText(this);
        // Never pre-fill: the plaintext is not stored, only a hash.
        keywordField.setHint(SmsCommandReceiver.isConfigured(this) ? "Enter new keyword to replace" : "Secret keyword (min 6 chars)");
        keywordField.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        keywordField.setTextColor(TEXT);
        keywordField.setHintTextColor(TEXT_MUTED);
        keywordField.setPadding(0, dp(8), 0, dp(8));
        layout.addView(keywordField);

        android.widget.TextView status = new android.widget.TextView(this);
        status.setTextSize(12);
        status.setPadding(0, dp(4), 0, 0);
        layout.addView(status);

        if (SmsCommandReceiver.isEnabled(this)) {
            Button disable = ghostButton("Disable SMS command");
            disable.setOnClickListener(v2 -> {
                SmsCommandReceiver.disable(this);
                Toast.makeText(this, "SMS command disabled.", Toast.LENGTH_SHORT).show();
                showSettings();
            });
            layout.addView(disable);
        }

        android.app.AlertDialog dlg = builder.setView(layout)
                .setPositiveButton("Save & Enable", null)
                .setNegativeButton("Cancel", null)
                .show();

        dlg.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener(v2 -> {
            String kw = keywordField.getText().toString().trim();
            if (kw.length() < 6) {
                status.setTextColor(RED);
                status.setText("Keyword must be at least 6 characters.");
                return;
            }
            // Hash the keyword off the main thread (PBKDF2 takes ~150–300 ms).
            status.setTextColor(TEXT_MUTED);
            status.setText("Saving…");
            dlg.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setEnabled(false);
            bg.execute(() -> {
                try {
                    SmsCommandReceiver.configureKeyword(this, kw);
                    new AuditLog(this).append("sms_command_configured", "SMS remote command keyword updated");
                    safeUi(() -> {
                        dlg.dismiss();
                        Toast.makeText(this, "SMS command enabled.", Toast.LENGTH_SHORT).show();
                        showSettings();
                    });
                } catch (Exception e) {
                    safeUi(() -> {
                        dlg.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setEnabled(true);
                        status.setTextColor(RED);
                        status.setText("Failed to save: " + e.getMessage());
                    });
                }
            });
        });
    }

    private void showEncryptedNotes() {
        // Show list of notes with options to add/view/delete
        clear("Encrypted Notes");
        EncryptedNotesManager notes = new EncryptedNotesManager(this);
        org.json.JSONArray list = notes.listNotes();

        if (list.length() == 0) {
            TextView empty = new TextView(this);
            empty.setText("No encrypted notes yet.\nTap + to create your first note.");
            empty.setTextColor(MUTED);
            empty.setTextSize(14);
            empty.setPadding(dp(16), dp(24), dp(16), 0);
            content.addView(empty);
        } else {
            for (int i = 0; i < list.length(); i++) {
                try {
                    org.json.JSONObject meta = list.getJSONObject(i);
                    String id    = meta.optString("id");
                    String title = meta.optString("title", "(untitled)");
                    long   ts    = meta.optLong("updatedMs");
                    String date  = new java.text.SimpleDateFormat("MMM d, yyyy HH:mm",
                            java.util.Locale.getDefault()).format(new java.util.Date(ts));
                    addFeatureCard("N", PURPLE_DIM, title, "Updated " + date, "Encrypted", MUTED, "Open",
                            v -> promptNotePassword(id, title, notes, false));
                } catch (Exception ignored) {}
            }
        }

        Button addBtn = new Button(this);
        addBtn.setText("+ New Note");
        addBtn.setAllCaps(false);
        addBtn.setTextSize(14);
        addBtn.setTextColor(TEXT);
        addBtn.setBackground(roundRect(BLUE, dp(14)));
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, dp(48));
        p.setMargins(0, dp(12), 0, dp(8));
        addBtn.setOnClickListener(v -> promptNotePassword(null, null, notes, true));
        content.addView(addBtn, p);
    }

    private void promptNotePassword(String id, String existingTitle, EncryptedNotesManager notes, boolean isNew) {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(24), dp(16), dp(24), dp(8));

        EditText titleField = new EditText(this);
        titleField.setHint("Note title");
        titleField.setTextColor(TEXT);
        titleField.setHintTextColor(TEXT_MUTED);
        titleField.setPadding(0, dp(4), 0, dp(4));
        if (existingTitle != null) titleField.setText(existingTitle);
        layout.addView(titleField);

        EditText bodyField = new EditText(this);
        bodyField.setHint("Note content");
        bodyField.setTextColor(TEXT);
        bodyField.setHintTextColor(TEXT_MUTED);
        bodyField.setMinLines(3);
        bodyField.setPadding(0, dp(8), 0, dp(4));
        layout.addView(bodyField);

        EditText pwField = new EditText(this);
        pwField.setHint("Password to encrypt/decrypt");
        pwField.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        pwField.setTextColor(TEXT);
        pwField.setHintTextColor(TEXT_MUTED);
        pwField.setPadding(0, dp(8), 0, dp(4));
        layout.addView(pwField);

        android.widget.TextView status = new android.widget.TextView(this);
        status.setTextSize(12);
        status.setPadding(0, dp(4), 0, 0);
        layout.addView(status);

        android.app.AlertDialog dlg = new android.app.AlertDialog.Builder(this)
                .setTitle(isNew ? "New Encrypted Note" : "Open Note")
                .setView(layout)
                .setPositiveButton(isNew ? "Save" : "Decrypt", null)
                .setNegativeButton("Cancel", null)
                .show();

        dlg.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener(v2 -> {
            String pw = pwField.getText().toString();
            if (pw.isEmpty()) { status.setTextColor(RED); status.setText("Password required."); return; }
            dlg.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setEnabled(false);
            status.setTextColor(MUTED);
            status.setText(isNew ? "Encrypting…" : "Decrypting…");
            bg.execute(() -> {
                try {
                    if (isNew) {
                        String t = titleField.getText().toString().trim();
                        String b = bodyField.getText().toString();
                        notes.save(null, t.isEmpty() ? "Untitled" : t, b, pw.toCharArray());
                        safeUi(() -> { dlg.dismiss(); showEncryptedNotes(); });
                    } else {
                        String plaintext = notes.load(id, pw.toCharArray());
                        safeUi(() -> {
                            dlg.dismiss();
                            bodyField.setText(plaintext);
                            // Show read/edit dialog
                            new android.app.AlertDialog.Builder(this)
                                    .setTitle(existingTitle)
                                    .setMessage(plaintext)
                                    .setPositiveButton("Close", null)
                                    .setNegativeButton("Delete", (d, w) -> {
                                        notes.delete(id);
                                        showEncryptedNotes();
                                    })
                                    .show();
                        });
                    }
                } catch (Exception e) {
                    safeUi(() -> {
                        dlg.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setEnabled(true);
                        status.setTextColor(RED);
                        status.setText("Failed: " + e.getMessage());
                    });
                }
            });
        });
    }

    private void showWipePolicyDialog(WipePolicy policy) {
        if (!policy.isAdminActive()) {
            new android.app.AlertDialog.Builder(this)
                    .setTitle("Device admin required")
                    .setMessage("Enable device admin first (Settings → Device Locks → Enable device admin), then configure the wipe policy.")
                    .setPositiveButton("Go to settings", (d, w) -> showSettings())
                    .setNegativeButton("Cancel", null)
                    .show();
            return;
        }
        int current = policy.getMaxFailures();
        String[] options = {"Disabled (no wipe)", "5 attempts", "10 attempts (recommended)", "15 attempts", "20 attempts"};
        int[] values      = {0, 5, 10, 15, 20};
        int selected = 2; // default to 10
        for (int i = 0; i < values.length; i++) {
            if (values[i] == current) { selected = i; break; }
        }
        final int[] chosen = {selected};
        new android.app.AlertDialog.Builder(this)
                .setTitle("Auto-wipe after failed PINs")
                .setSingleChoiceItems(options, selected, (d, which) -> chosen[0] = which)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Save", (d, w) -> {
                    boolean ok = policy.setMaxFailures(values[chosen[0]]);
                    String msg = ok
                            ? (values[chosen[0]] == 0 ? "Wipe policy disabled." : "Wipe after " + values[chosen[0]] + " failed PINs.")
                            : "Could not set policy — check device admin.";
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
                    new AuditLog(this).append("WIPE_POLICY", "Set max failures to " + values[chosen[0]]);
                    showSettings();
                })
                .show();
    }

    private String passwordQualityLabel() {
        DevicePolicyManager manager = (DevicePolicyManager) getSystemService(DEVICE_POLICY_SERVICE);
        if (manager == null || !manager.isAdminActive(adminComponent())) {
            return "Enable device admin to inspect password quality; use an alphanumeric device password.";
        }
        int quality = manager.getPasswordQuality(adminComponent());
        if (quality >= DevicePolicyManager.PASSWORD_QUALITY_ALPHANUMERIC) {
            return "Alphanumeric password policy detected.";
        }
        if (quality >= DevicePolicyManager.PASSWORD_QUALITY_NUMERIC) {
            return "PIN or numeric password detected. Use alphanumeric for stronger protection.";
        }
        return "Pattern or unknown lock quality. Use alphanumeric for stronger protection.";
    }

    private int passwordQualityColor() {
        DevicePolicyManager manager = (DevicePolicyManager) getSystemService(DEVICE_POLICY_SERVICE);
        if (manager != null && manager.isAdminActive(adminComponent())
                && manager.getPasswordQuality(adminComponent()) >= DevicePolicyManager.PASSWORD_QUALITY_ALPHANUMERIC) {
            return GREEN;
        }
        return AMBER;
    }

    private void showAudit() {
        clear("Post-Crossing Audit");
        paragraph("Compare current device state against the signed pre-travel baseline and review recorded custody events.");
        addButton("Create new signed baseline", v -> runProtectedJson("Baseline", true, crypto -> stateManager.createSignedBaseline(crypto)));
        addButton("Compare to baseline", v -> runProtectedJson("Audit report", false, crypto -> stateManager.compareToBaseline(crypto)));
        addButton("Export signed custody report", v -> runProtectedJson("Custody report", true, crypto -> stateManager.exportCustodyReport(crypto)));
    }

    private void showRestore() {
        clear("Restore");
        paragraph("Unsuspend selected apps after crossing. Data cleared during profile application can only be recovered from the backups or cloud services you prepared.");
        addPackageEditor();
        addButton("Unsuspend selected apps", v -> {
            syncSelectedPackages();
            confirm("Unsuspend the selected packages?", () -> runArray("Restore profile", () -> stateManager.restoreProfile(selectedPackages)));
        });
        addButton("Open app notification settings", v -> startActivity(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName())));
    }

    private void showLocationControls() {
        clear("Location");
        paragraph("Disable GPS and revoke app location access before travel. Restore it here after travel.");
        runJson("Location exposure", () -> new JSONObject().put("apps", new PrivacyLocationManager(this).getLocationExposure()));
        addFeatureCard("K", RED_DIM, "Kill location", "Revoke location access and disable location services.", "Confirm", RED, "Kill", v -> confirm("This will disable GPS and revoke location from apps. Restore it after travel from this screen.", () -> runJson("Location kill", () -> new PrivacyLocationManager(this).killLocation())));
        addFeatureCard("R", GREEN_DIM, "Restore location", "Restore prior app location access and GPS mode.", "After travel", GREEN, "Restore", v -> runJson("Location restore", () -> new PrivacyLocationManager(this).restoreLocation()));
    }

    private void showVault() {
        clear("Encrypted vault");
        EncryptedVault vault = new EncryptedVault(this);
        if (vault.isLocked()) {
            paragraph("Vault is locked. Unlock Sentinel Privacy and authenticate when prompted to access protected files.");
            return;
        }
        JSONArray files;
        try {
            files = vault.listFiles();
        } catch (VaultAccessException e) {
            output("Encrypted vault", "Vault could not be opened. Your biometric enrollment may have changed.");
            return;
        }
        if (files.length() == 0) {
            paragraph("No files in vault. Add files to store them securely.");
        }
        for (int i = 0; i < files.length(); i++) {
            JSONObject entry = files.optJSONObject(i);
            if (entry == null) {
                continue;
            }
            String id = entry.optString("id");
            addFeatureCard("F", PURPLE_DIM, entry.optString("name", "Vault file"), entry.optLong("size") + " bytes", "Encrypted", GREEN, "Delete", v -> confirm("Securely delete this vault file?", () -> {
                boolean ok = new EncryptedVault(this).deleteFile(id);
                Toast.makeText(this, ok ? "Deleted" : "Delete failed", Toast.LENGTH_SHORT).show();
                showVault();
            }));
        }
        Button add = plainButton("Add file");
        add.setOnClickListener(v -> {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, REQ_VAULT_ADD);
        });
        content.addView(add, new LinearLayout.LayoutParams(-1, dp(52)));
    }

    private void showBorderGuide() {
        clear("Border guide");
        try {
            JSONArray countries = new BorderGuide().all();
            for (int i = 0; i < countries.length(); i++) {
                JSONObject country = countries.getJSONObject(i);
                addFeatureCard(country.optString("countryCode"), BLUE_DIM, country.optString("countryName"),
                        country.optString("riskLevel") + " risk", country.optString("canSeizeDevice"), AMBER,
                        "Read", v -> output(country.optString("countryName"), pretty(country)));
            }
        } catch (Exception e) {
            output("Border guide", e.toString());
        }
    }

    private void showBootloaderSecurityTips() {
        BootloaderStatusChecker checker = new BootloaderStatusChecker(this);
        StringBuilder body = new StringBuilder();
        body.append("Your Device\n");
        body.append(DeviceBootloaderProfile.getDisplayName()).append(" - Bootloader: ").append(checker.getStateLabel()).append("\n\n");
        body.append("What This Means\n");
        body.append("An unlocked bootloader can allow someone with physical access to boot unauthorized images. Full-device encryption still matters most when the phone is fully powered off.\n\n");
        body.append("What To Do\n");
        body.append("- Use Emergency Power Off when you need immediate BFU protection.\n");
        body.append("- Keep the phone physically secure.\n");
        body.append("- Store sensitive files in the encrypted vault.\n");
        body.append("- Avoid leaving the phone AFU and unattended.\n\n");
        body.append("Your Device Specifically\n");
        body.append(DeviceBootloaderProfile.getBootloaderNote());
        if (DeviceBootloaderProfile.supportsRelocking()) {
            body.append("\n\nThis device family may support bootloader re-locking after a compatible signed OS install. Confirm model-specific steps before attempting it.");
        }
        TextView text = new TextView(this);
        text.setText(body.toString());
        text.setTextColor(TEXT);
        text.setTextSize(14);
        text.setLineSpacing(0, 1.5f);
        text.setPadding(dp(18), dp(12), dp(18), dp(12));
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(CARD);
        scroll.addView(text);
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Bootloader Security")
                .setView(scroll)
                .setPositiveButton("Got It", null)
                .show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(GREEN);
    }

    private void addSensorCard(String title, String subtitle, String prefKey, String icon) {
        SharedPreferences prefs = getSharedPreferences(AuditMonitorService.PREFS, MODE_PRIVATE);
        boolean locked = prefs.getBoolean(prefKey, false);
        String action = locked ? "Allow" : "Block";
        addFeatureCard(icon, AMBER_DIM, title, subtitle, locked ? "Blocked" : "Active", locked ? GREEN : RED, action, v -> {
            runJson(title, () -> {
                SensorLockManager manager = new SensorLockManager(this);
                if (SensorLockManager.PREF_MIC.equals(prefKey)) {
                    return locked ? manager.unlockMicrophone() : manager.lockMicrophone();
                }
                if (SensorLockManager.PREF_CAMERA.equals(prefKey)) {
                    return locked ? manager.unlockCamera() : manager.lockCamera();
                }
                return locked ? manager.unlockMotionSensors() : manager.lockMotionSensors();
            });
        });
    }

    private void initTrustedUpdates() {
        try {
            updateManager = new TrustedUpdateManager(this);
        } catch (Exception e) {
            updateManager = null;
        }
    }

    private void maybeAutoCheckUpdates() {
        if (updateManager == null || !updateManager.shouldAutoCheck()) {
            return;
        }
        updateManager.checkAsync(result -> safeUi(() -> {
            if (result.optBoolean("updateAvailable", false)) {
                showUpdateAvailableDialog(result);
            }
        }));
    }

    private View tamperBanner() {
        TextView banner = new TextView(this);
        banner.setVisibility(View.GONE);
        banner.setText("System APK tamper detected. Reinstall from trusted computer.");
        banner.setTextColor(TEXT);
        banner.setTextSize(14);
        banner.setPadding(dp(14), dp(8), dp(14), dp(8));
        banner.setBackgroundColor(RED);
        bg.execute(() -> {
            RootShell.Result result = new RootShell().run("[ -s /data/adb/modules/PrivacyLock/tamper.log ] && cat /data/adb/modules/PrivacyLock/tamper.log || true");
            if (!result.stdout.trim().isEmpty()) {
                safeUi(() -> banner.setVisibility(View.VISIBLE));
            }
        });
        return banner;
    }

    private void addUpdateCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(12), dp(14), dp(12));
        card.setBackground(roundRect(CARD, dp(12)));

        TextView title = new TextView(this);
        title.setText("Trusted Updates");
        title.setTextColor(TEXT);
        title.setTextSize(17);
        card.addView(title);

        TextView status = new TextView(this);
        status.setText(updateManager == null
                ? "Trust key missing. Run tools/generate_trust_keys.py first."
                : "Last checked: " + timeAgo(updateManager.lastCheckMs()) + "\nInstalled: " + BuildConfig.VERSION_NAME + " (build " + BuildConfig.VERSION_CODE + ")");
        status.setTextColor(MUTED);
        status.setTextSize(13);
        status.setPadding(0, dp(6), 0, dp(8));
        card.addView(status);

        EditText server = new EditText(this);
        server.setHint("192.168.42.1 (USB tethering auto-detected)");
        server.setText(updateManager == null ? "" : updateManager.configuredServerIp());
        server.setTextColor(TEXT);
        server.setHintTextColor(MUTED);
        server.setSingleLine(true);
        card.addView(server);

        Button save = plainButton("Save server");
        save.setTextColor(TEXT);
        save.setBackground(roundRect(0xFF26332D, dp(8)));
        save.setOnClickListener(v -> {
            if (updateManager != null) {
                updateManager.setConfiguredServerIp(server.getText().toString());
                Toast.makeText(this, "Update server saved", Toast.LENGTH_SHORT).show();
            } else {
                Toast.makeText(this, "Update trust key not configured. Contact support.", Toast.LENGTH_LONG).show();
            }
        });
        card.addView(save);

        Button check = plainButton("Check for update");
        check.setTextColor(TEXT);
        check.setBackground(roundRect(0xFF164326, dp(8)));
        check.setOnClickListener(v -> checkForTrustedUpdate());
        card.addView(check);

        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.setMargins(0, dp(7), 0, dp(7));
        content.addView(card, params);
    }

    private void checkForTrustedUpdate() {
        if (updateManager == null) {
            output("Trusted Updates", "Trust public key is missing or invalid. Run tools/generate_trust_keys.py first.");
            return;
        }
        output("Trusted Updates", "Checking trusted computer...");
        updateManager.checkAsync(result -> safeUi(() -> {
            output("Trusted Updates", result.toString());
            JSONObject command = result.optJSONObject("commandEnvelope");
            if (command != null && command.optBoolean("verified", false)) {
                showTrustedCommandDialog(command.optJSONObject("command"));
            }
            if (result.optBoolean("updateAvailable", false)) {
                showUpdateAvailableDialog(result);
            } else if (result.has("error")) {
                showUpdateRejectedDialog(result.optString("detail", result.optString("error")));
            }
        }));
    }

    private void showUpdateAvailableDialog(JSONObject manifest) {
        new AlertDialog.Builder(this)
                .setTitle("Signed Update Available")
                .setMessage("Version " + manifest.optString("versionName", manifest.optString("version")) + " is available from your trusted computer. The package signature will be verified before install.")
                .setPositiveButton("Install Update", (dialog, which) -> installTrustedUpdate(manifest.optString("server")))
                .setNegativeButton("Later", null)
                .show();
    }

    private void installTrustedUpdate(String server) {
        if (updateManager == null) {
            return;
        }
        output("Trusted Updates", "Downloading and verifying signed update...");
        bg.execute(() -> {
            try {
                JSONObject result = updateManager.downloadVerifyAndInstall(server);
                safeUi(() -> {
                    output("Trusted Updates", result.toString());
                    if (result.optBoolean("installed", false)) {
                        Intent intent = getPackageManager().getLaunchIntentForPackage(getPackageName());
                        if (intent != null) {
                            intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_NEW_TASK);
                            startActivity(intent);
                        }
                        finish();
                    } else if (result.has("error")) {
                        showUpdateRejectedDialog(result.optString("detail", result.optString("error")));
                    }
                });
            } catch (Exception e) {
                safeUi(() -> showUpdateRejectedDialog(e.toString()));
            }
        });
    }

    private void showUpdateRejectedDialog(String detail) {
        new AlertDialog.Builder(this)
                .setTitle("Update Rejected")
                .setMessage("The update package signature could not be verified. This package was NOT signed by your trusted computer and has been deleted.\n\n" + detail)
                .setPositiveButton("OK", null)
                .show();
    }

    private void showTrustedCommandDialog(JSONObject command) {
        if (command == null) {
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("Trusted command received")
                .setMessage("Verified owner command: " + command.optString("command", "unknown") + "\n\nThis command was signed by the trusted owner key. Acknowledge it to record receipt in the audit log.")
                .setPositiveButton("Acknowledge", (dialog, which) -> new AuditLog(this).append("trusted_command_received", command.toString()))
                .setNegativeButton("Dismiss", null)
                .show();
    }

    private void addPackageEditor() {
        TextView label = label("Sensitive packages, comma-separated");
        content.addView(label);
        EditText input = new EditText(this);
        packageInput = input;
        input.setSingleLine(false);
        input.setMinLines(3);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        input.setText(String.join(", ", selectedPackages));
        input.setOnFocusChangeListener((v, hasFocus) -> {
            if (!hasFocus) {
                syncSelectedPackages();
            }
        });
        content.addView(input, new LinearLayout.LayoutParams(-1, -2));
    }

    private void syncSelectedPackages() {
        if (packageInput == null) {
            return;
        }
        selectedPackages.clear();
        for (String item : packageInput.getText().toString().split(",")) {
            String trimmed = item.trim();
            if (!trimmed.isEmpty()) {
                selectedPackages.add(trimmed);
            }
        }
    }

    private void checklist(String... items) {
        for (String item : items) {
            CheckBox box = new CheckBox(this);
            box.setText(item);
            box.setTextColor(TEXT);
            box.setTextSize(15);
            content.addView(box);
        }
    }

    private void actionChecklist(String... items) {
        SharedPreferences prefs = getSharedPreferences("travel_checklist", MODE_PRIVATE);
        for (String item : items) {
            String key = "checklist_done_" + Integer.toHexString(item.hashCode());
            boolean done = prefs.getBoolean(key, false);
            addCard("Done: " + item, "Tap when completed for this travel session.", done ? "Done" : "Pending", done ? "Done" : "Mark done", v -> {
                prefs.edit().putBoolean(key, true).apply();
                ((Button) v).setText("Done");
                v.setContentDescription("Checklist item completed: " + item);
            });
        }
    }

    private void requestDeviceAdmin() {
        Intent intent = new Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN);
        intent.putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, adminComponent());
        intent.putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, "Allows the app to lock the phone on explicit request.");
        startActivity(intent);
    }

    private void lockNow() {
        DevicePolicyManager manager = (DevicePolicyManager) getSystemService(DEVICE_POLICY_SERVICE);
        if (manager == null) {
            Toast.makeText(this, "Device policy service unavailable", Toast.LENGTH_SHORT).show();
            return;
        }
        if (manager.isAdminActive(adminComponent())) {
            manager.lockNow();
        } else {
            Toast.makeText(this, "Enable device admin first", Toast.LENGTH_SHORT).show();
        }
    }

    private ComponentName adminComponent() {
        return new ComponentName(this, BorderDeviceAdminReceiver.class);
    }

    private void runJson(String title, JsonTask task) {
        content.addView(label("Running " + title + "..."));
        bg.execute(() -> {
            try {
                JSONObject result = task.run();
                safeUi(() -> output(title, pretty(result)));
            } catch (Exception e) {
                safeUi(() -> output(title + " failed", e.toString()));
            }
        });
    }

    private void runProtectedJson(String title, boolean encryptOperation, ProtectedJsonTask task) {
        if (Build.VERSION.SDK_INT < 28) {
            output(title + " failed", "Protected Class A operations require Android 9/API 28 or later.");
            return;
        }
        try {
            if (!encryptOperation && !stateManager.baselineUsesClassAProtection()) {
                runJson(title, () -> task.run(null));
                return;
            }
            BiometricPrompt.CryptoObject cryptoObject = encryptOperation
                    ? stateManager.createClassAEncryptCryptoObject()
                    : stateManager.createBaselineDecryptCryptoObject();
            new AlertDialog.Builder(this)
                    .setTitle("Biometric or PIN required")
                    .setMessage("Biometric or PIN required to access protected files.")
                    .setPositiveButton("Continue", (dialog, which) -> authenticateProtected(title, cryptoObject, task))
                    .setNegativeButton("Cancel", null)
                    .show();
        } catch (Exception e) {
            output(title + " failed", e.toString());
        }
    }

    private void authenticateProtected(String title, BiometricPrompt.CryptoObject cryptoObject, ProtectedJsonTask task) {
        CancellationSignal signal = new CancellationSignal();
        BiometricPrompt prompt = new BiometricPrompt.Builder(this)
                .setTitle("Sentinel Privacy")
                .setSubtitle("Authenticate to access Class A protected files")
                .setDescription("Biometric or device credential is required before this protected operation.")
                .setNegativeButton("Cancel", getMainExecutor(), (dialog, which) -> output(title, "Authentication canceled"))
                .build();
        prompt.authenticate(cryptoObject, signal, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
            @Override
            public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                content.addView(label("Running " + title + "..."));
                bg.execute(() -> {
                    try {
                        JSONObject value = task.run(result.getCryptoObject());
                        safeUi(() -> output(title, pretty(value)));
                    } catch (Exception e) {
                        safeUi(() -> output(title + " failed", e.toString()));
                    }
                });
            }

            @Override
            public void onAuthenticationError(int errorCode, CharSequence errString) {
                output(title + " auth failed", errString.toString());
            }

            @Override
            public void onAuthenticationFailed() {
                output(title + " auth failed", "Authentication did not match.");
            }
        });
    }

    private void runArray(String title, ArrayTask task) {
        content.addView(label("Running " + title + "..."));
        bg.execute(() -> {
            try {
                JSONArray result = task.run();
                safeUi(() -> output(title, pretty(result)));
            } catch (Exception e) {
                safeUi(() -> output(title + " failed", e.toString()));
            }
        });
    }

    private void runRootResult(String title, RootTask task) {
        content.addView(label("Running " + title + "..."));
        bg.execute(() -> {
            RootShell.Result result = task.run();
            safeUi(() -> output(title, "ok=" + result.ok() + "\nexitCode=" + result.exitCode + "\nstdout=" + result.stdout + "\nstderr=" + result.stderr));
        });
    }

    private void confirm(String message, Runnable action) {
        new AlertDialog.Builder(this)
                .setTitle("Confirm explicit action")
                .setMessage(message)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Continue", (dialog, which) -> action.run())
                .show();
    }

    private void clear(String title) {
        content.removeAllViews();
        if (title == null) {
            return;
        }
        TextView view = label(title);
        view.setTextSize(18);
        view.setTextColor(TEXT);
        content.addView(view);
    }

    private void paragraph(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(MUTED);
        view.setTextSize(12);
        view.setLineSpacing(0, 1.5f);
        view.setPadding(0, dp(6), 0, dp(12));
        content.addView(view);
    }

    private TextView label(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(TEXT);
        view.setTextSize(14);
        view.setPadding(0, dp(8), 0, dp(6));
        return view;
    }

    private void output(String title, String value) {
        TextView view = label(title + "\n" + value);
        view.setTextSize(13);
        view.setTextIsSelectable(true);
        view.setTextColor(TEXT);
        view.setBackground(roundRectStroke(CARD, dp(1), CARD_BORDER, dp(12)));
        view.setPadding(dp(10), dp(10), dp(10), dp(10));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.setMargins(0, dp(8), 0, dp(8));
        content.addView(view, params);
    }

    private void addButton(String text, View.OnClickListener listener) {
        Button button = ghostButton(text);
        button.setOnClickListener(listener);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.setMargins(0, dp(5), 0, dp(5));
        content.addView(button, params);
    }

    private void runDebouncedSecurityAction(Runnable action) {
        long now = System.currentTimeMillis();
        if (now - lastSecurityTapMs < 800L) {
            return;
        }
        lastSecurityTapMs = now;
        action.run();
    }

    private void addTab(LinearLayout tabs, String text, View.OnClickListener listener) {
        Button button = new Button(this);
        button.setText(text);
        button.setAllCaps(false);
        button.setTextSize(12);
        button.setTextColor(TEXT);
        button.setBackground(roundRect(CARD, dp(8)));
        button.setOnClickListener(listener);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, -2, 1);
        params.setMargins(dp(2), 0, dp(2), 0);
        tabs.addView(button, params);
    }

    private void addCard(String title, String stateLine, String status, String action, View.OnClickListener listener) {
        addFeatureCard("*", CARD, title, stateLine, status, GREEN, action, listener);
    }

    private void addFeatureCard(String icon, int iconBg, String title, String subtitle, String status, int statusColor, String action, View.OnClickListener listener) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        card.setBackground(roundRectStroke(CARD, dp(1), CARD_BORDER, dp(14)));

        // ── Header row: icon + title/subtitle ─────────────────────────────────
        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.addView(cardIcon(iconBg, icon));

        LinearLayout copy = new LinearLayout(this);
        copy.setOrientation(LinearLayout.VERTICAL);

        TextView heading = new TextView(this);
        heading.setText(title);
        heading.setTextColor(TEXT);
        heading.setTextSize(14);
        heading.setTypeface(null, android.graphics.Typeface.BOLD);
        copy.addView(heading);

        TextView sub = new TextView(this);
        sub.setText(subtitle);
        sub.setTextColor(0xFF888888);
        sub.setTextSize(12);
        sub.setLineSpacing(0, 1.3f);
        sub.setPadding(0, dp(3), 0, 0);
        copy.addView(sub);

        head.addView(copy, new LinearLayout.LayoutParams(0, -2, 1));
        card.addView(head);

        // ── Footer row: status badge + action button ───────────────────────────
        LinearLayout foot = new LinearLayout(this);
        foot.setOrientation(LinearLayout.HORIZONTAL);
        foot.setGravity(Gravity.CENTER_VERTICAL);
        foot.setPadding(0, dp(10), 0, 0);

        foot.addView(statusBadge(status, statusColor));
        // Spacer
        foot.addView(new View(this), new LinearLayout.LayoutParams(0, 0, 1));

        Button button = actionButton(action, statusColor);
        button.setOnClickListener(listener);
        foot.addView(button);

        card.addView(foot);

        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.setMargins(0, 0, 0, dp(10));
        content.addView(card, params);
    }

    /** Colored pill badge showing current status. Replaces the old dot+text. */
    private TextView statusBadge(String text, int statusColor) {
        TextView badge = new TextView(this);
        badge.setText(text);
        badge.setTextSize(11);
        badge.setTypeface(null, android.graphics.Typeface.BOLD);
        badge.setPadding(dp(9), dp(4), dp(9), dp(4));

        // Pick a subtle tinted background derived from the status color
        int bgColor;
        int textColor;
        if (statusColor == GREEN) {
            bgColor   = 0xFF0D2D17; textColor = 0xFF4CAF50;
        } else if (statusColor == RED) {
            bgColor   = 0xFF2D0D0D; textColor = 0xFFEF5350;
        } else if (statusColor == AMBER) {
            bgColor   = 0xFF2D1F0D; textColor = 0xFFFFB300;
        } else if (statusColor == BLUE) {
            bgColor   = 0xFF0A1929; textColor = 0xFF4FC3F7;
        } else {
            bgColor   = 0xFF1A1A1A; textColor = 0xFF888888;
        }
        badge.setTextColor(textColor);
        badge.setBackground(roundRect(bgColor, dp(20)));
        return badge;
    }

    /** Solid-fill action button — prominent and easy to tap. */
    private Button actionButton(String text, int statusColor) {
        Button button = new Button(this);
        button.setText(text);
        button.setAllCaps(false);
        button.setTextSize(13);
        button.setMinHeight(0);
        button.setMinimumHeight(0);
        button.setPadding(dp(16), dp(7), dp(16), dp(7));

        int fillColor;
        int textColor;
        if (statusColor == GREEN) {
            fillColor = 0xFF1A4A2A; textColor = 0xFF4CAF50;
        } else if (statusColor == RED) {
            fillColor = 0xFF4A1A1A; textColor = 0xFFEF5350;
        } else if (statusColor == AMBER) {
            fillColor = 0xFF3D2800; textColor = 0xFFFFB300;
        } else if (statusColor == BLUE) {
            fillColor = 0xFF0A1929; textColor = 0xFF4FC3F7;
        } else {
            fillColor = 0xFF252525; textColor = 0xFF9E9E9E;
        }
        button.setTextColor(textColor);
        button.setTypeface(null, android.graphics.Typeface.BOLD);
        button.setBackground(roundRect(fillColor, dp(12)));
        return button;
    }

    private void addPostureGauge() {
        TextView gauge = new TextView(this);
        gauge.setText("Calculating posture...");
        gauge.setGravity(Gravity.CENTER);
        gauge.setTextSize(24);
        gauge.setTextColor(TEXT);
        gauge.setPadding(dp(16), dp(24), dp(16), dp(24));
        gauge.setBackground(roundRect(CARD, dp(16)));
        content.addView(gauge, new LinearLayout.LayoutParams(-1, -2));
        bg.execute(() -> {
            try {
                JSONObject posture = stateManager.privacyPostureReport();
                safeUi(() -> {
                    int score = posture.optInt("score");
                    gauge.setText(score + "\n" + posture.optString("rating") + "\n" + posture.optString("unlockStateMessage"));
                    gauge.setTextColor(score >= 85 ? GREEN : score >= 65 ? AMBER : RED);
                });
            } catch (Exception e) {
                safeUi(() -> gauge.setText("Posture unavailable"));
            }
        });
    }

    private TextView chip(String text, int color) {
        TextView chip = new TextView(this);
        chip.setText(text);
        chip.setTextColor(TEXT);
        chip.setTextSize(11);
        chip.setPadding(dp(7), dp(3), dp(7), dp(3));
        chip.setBackground(roundRect(color, dp(18)));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-2, -2);
        params.setMargins(0, 0, dp(6), 0);
        chip.setLayoutParams(params);
        return chip;
    }

    private TextView chip(String text, int textColor, int bgColor, int borderColor) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(textColor);
        tv.setTextSize(9);
        tv.setTypeface(null, android.graphics.Typeface.BOLD);
        tv.setPadding(dp(7), dp(3), dp(7), dp(3));
        tv.setBackground(roundRectStroke(bgColor, dp(1), borderColor, dp(20)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
        lp.setMargins(0, 0, dp(6), 0);
        tv.setLayoutParams(lp);
        return tv;
    }

    private Button ghostButton(String text) {
        Button button = new Button(this);
        button.setText(text);
        button.setAllCaps(false);
        button.setTextSize(13);
        button.setTextColor(0xFF9E9E9E);
        button.setTypeface(null, android.graphics.Typeface.BOLD);
        button.setMinHeight(0);
        button.setMinimumHeight(0);
        button.setPadding(dp(16), dp(7), dp(16), dp(7));
        button.setBackground(roundRect(0xFF252525, dp(12)));
        return button;
    }

    private Button outlineButton(String text, int color) {
        Button button = ghostButton(text);
        button.setTextColor(color);
        // Derive a dim fill from the color for a tinted-solid look
        int r = (color >> 16) & 0xFF;
        int g = (color >> 8) & 0xFF;
        int b = color & 0xFF;
        int fill = (0xFF << 24) | ((r / 5) << 16) | ((g / 5) << 8) | (b / 5);
        button.setBackground(roundRectStroke(fill, dp(1), color, dp(12)));
        return button;
    }

    private TextView scoreRing(String text) {
        TextView score = new TextView(this);
        score.setText(text + "\nSCORE");
        score.setTextColor(MUTED);
        score.setTextSize(12);
        score.setGravity(Gravity.CENTER);
        score.setLineSpacing(0, 0.9f);
        GradientDrawable ring = new GradientDrawable();
        ring.setShape(GradientDrawable.OVAL);
        ring.setColor(0x00000000);
        ring.setStroke(dp(5), MUTED);
        score.setBackground(ring);
        score.setPadding(dp(4), dp(4), dp(4), dp(4));
        score.setLayoutParams(new LinearLayout.LayoutParams(dp(56), dp(56)));
        return score;
    }

    private LinearLayout hero(String title, String subtitle) {
        LinearLayout hero = new LinearLayout(this);
        hero.setOrientation(LinearLayout.VERTICAL);
        hero.setPadding(dp(16), dp(16), dp(16), dp(16));
        hero.setBackground(roundRectStroke(SURFACE, dp(1), DIVIDER, dp(16)));
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextColor(TEXT);
        t.setTextSize(18);
        hero.addView(t);
        TextView s = new TextView(this);
        s.setText(subtitle);
        s.setTextColor(TEXT_MUTED);
        s.setTextSize(11);
        s.setPadding(0, dp(4), 0, dp(12));
        hero.addView(s);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, 0, 0, dp(10));
        hero.setLayoutParams(lp);
        return hero;
    }

    private View dot(int color) {
        View v = new View(this);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(7), dp(7));
        lp.setMargins(0, 0, dp(5), 0);
        v.setLayoutParams(lp);
        v.setBackground(roundRect(color, dp(4)));
        return v;
    }

    private TextView sectionLabel(String text) {
        TextView tv = new TextView(this);
        tv.setText(text.toUpperCase());
        tv.setTextColor(0xFF666666);
        tv.setTextSize(11);
        tv.setTypeface(null, android.graphics.Typeface.BOLD);
        tv.setLetterSpacing(0.10f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, dp(20), 0, dp(8));
        tv.setLayoutParams(lp);
        return tv;
    }

    private LinearLayout cardIcon(int bgColor, String label) {
        LinearLayout box = new LinearLayout(this);
        box.setGravity(Gravity.CENTER);
        box.setBackground(roundRect(bgColor, dp(10)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(40), dp(40));
        lp.setMargins(0, 0, dp(12), 0);
        box.setLayoutParams(lp);
        TextView tv = new TextView(this);
        tv.setText(label);
        tv.setTextColor(TEXT);
        tv.setTextSize(15);
        tv.setTypeface(null, android.graphics.Typeface.BOLD);
        box.addView(tv);
        return box;
    }

    private LinearLayout findingCard(int borderColor, int bgColor, String title, String desc) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setPadding(dp(14), dp(12), dp(14), dp(12));
        card.setBackground(roundRectStroke(CARD, dp(1), CARD_BORDER, dp(14)));
        // Left accent bar
        View bar = new View(this);
        bar.setBackground(roundRect(borderColor, dp(3)));
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(dp(3), -1);
        blp.setMargins(0, 0, dp(12), 0);
        card.addView(bar, blp);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextColor(TEXT);
        t.setTextSize(13);
        t.setTypeface(null, android.graphics.Typeface.BOLD);
        col.addView(t);
        TextView d = new TextView(this);
        d.setText(desc);
        d.setTextColor(0xFF888888);
        d.setTextSize(12);
        d.setLineSpacing(0, 1.4f);
        d.setPadding(0, dp(3), 0, 0);
        col.addView(d);
        card.addView(col, new LinearLayout.LayoutParams(0, -2, 1));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(-1, -2);
        clp.setMargins(0, 0, 0, dp(10));
        card.setLayoutParams(clp);
        return card;
    }

    private View progressBar(int percent, int fillColor, int trackColor, int height) {
        LinearLayout track = new LinearLayout(this);
        track.setOrientation(LinearLayout.HORIZONTAL);
        track.setBackground(roundRect(trackColor, height));
        LinearLayout fill = new LinearLayout(this);
        fill.setBackground(roundRect(fillColor, height));
        track.addView(fill, new LinearLayout.LayoutParams(0, height, Math.max(1, percent)));
        track.addView(new View(this), new LinearLayout.LayoutParams(0, height, Math.max(1, 100 - percent)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, height);
        lp.setMargins(0, dp(8), 0, dp(8));
        track.setLayoutParams(lp);
        return track;
    }

    private void addCompletedStep(String name) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(12), dp(10), dp(12), dp(10));
        row.setBackground(roundRectStroke(CARD, dp(1), CARD_BORDER, dp(12)));
        TextView mark = new TextView(this);
        mark.setText("OK");
        mark.setTextColor(GREEN);
        mark.setTextSize(12);
        mark.setTypeface(null, android.graphics.Typeface.BOLD);
        row.addView(mark, new LinearLayout.LayoutParams(dp(32), -2));
        TextView title = new TextView(this);
        title.setText(name);
        title.setTextColor(0xFFDDDDDD);
        title.setTextSize(13);
        row.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
        TextView done = new TextView(this);
        done.setText("Done");
        done.setTextColor(TEXT_MUTED);
        done.setTextSize(11);
        row.addView(done);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, 0, 0, dp(8));
        content.addView(row, lp);
    }

    private void addTravelReadinessCard() {
        boolean[] checks = travelReadinessChecks();
        int active = 0;
        for (boolean check : checks) {
            if (check) active++;
        }
        int percent = checks.length == 0 ? 0 : Math.round((active * 100f) / checks.length);
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(14), dp(14), dp(14));
        card.setBackground(roundRectStroke(CARD, dp(1), CARD_BORDER, dp(16)));
        LinearLayout head = new LinearLayout(this);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.addView(cardIcon(AMBER_DIM, "T"));
        LinearLayout copy = new LinearLayout(this);
        copy.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText("Before travel");
        title.setTextColor(TEXT);
        title.setTextSize(14);
        copy.addView(title);
        TextView sub = new TextView(this);
        sub.setText("Readiness: " + percent + "%");
        sub.setTextColor(TEXT_MUTED);
        sub.setTextSize(11);
        copy.addView(sub);
        head.addView(copy, new LinearLayout.LayoutParams(0, -2, 1));
        card.addView(head);
        card.addView(progressBar(percent, GREEN, DIVIDER, dp(6)));
        LinearLayout foot = new LinearLayout(this);
        foot.setGravity(Gravity.CENTER_VERTICAL);
        foot.addView(dot(AMBER));
        TextView remain = new TextView(this);
        remain.setText(active + " of " + checks.length + " protections active");
        remain.setTextColor(MUTED);
        remain.setTextSize(11);
        foot.addView(remain, new LinearLayout.LayoutParams(0, -2, 1));
        Button open = ghostButton("Open");
        open.setOnClickListener(v -> {
            activeTab = 2;
            updateNavHighlight();
            showBeforeTravel();
        });
        foot.addView(open);
        card.addView(foot);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, 0, 0, dp(10));
        content.addView(card, lp);
    }

    private boolean[] travelReadinessChecks() {
        SharedPreferences prefs = getSharedPreferences(AuditMonitorService.PREFS, MODE_PRIVATE);
        DevicePolicyManager manager = (DevicePolicyManager) getSystemService(DEVICE_POLICY_SERVICE);
        return new boolean[]{
                (getWindow().getAttributes().flags & WindowManager.LayoutParams.FLAG_SECURE) != 0,
                manager != null && manager.isAdminActive(adminComponent()),
                new ClipboardGuard(this).isEnabled(),
                prefs.getBoolean("audit_monitor_running", false),
                passwordGate != null && passwordGate.isConfigured(),
                getPackageManager().hasSystemFeature(PackageManager.FEATURE_WIFI)
        };
    }

    private void addPillRow(String... items) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, 0, 0, dp(10));
        for (int i = 0; i < items.length; i++) {
            TextView pill = chip(items[i], i == 0 ? 0xFF050505 : MUTED, i == 0 ? GREEN : CARD, i == 0 ? GREEN : CARD_BORDER);
            row.addView(pill);
        }
        content.addView(row);
    }

    private void addScriptCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(14), dp(14), dp(14));
        card.setBackground(roundRectStroke(CARD, dp(1), CARD_BORDER, dp(16)));
        TextView title = new TextView(this);
        title.setText("Your rights script");
        title.setTextColor(TEXT);
        title.setTextSize(14);
        card.addView(title);
        TextView quote = new TextView(this);
        quote.setText("\"I do not consent to a search of my device. I am invoking my right to counsel. I will not provide my passcode.\"");
        quote.setTextColor(0xFFAAAAAA);
        quote.setTextSize(11);
        quote.setTypeface(null, android.graphics.Typeface.ITALIC);
        quote.setPadding(dp(10), dp(10), dp(10), dp(10));
        quote.setBackground(roundRect(SURFACE, dp(10)));
        LinearLayout.LayoutParams qlp = new LinearLayout.LayoutParams(-1, -2);
        qlp.setMargins(0, dp(10), 0, dp(10));
        card.addView(quote, qlp);
        Button copy = ghostButton("Copy to clipboard");
        copy.setOnClickListener(v -> {
            android.content.ClipboardManager clipboard = (android.content.ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(android.content.ClipData.newPlainText("Sentinel Privacy rights script", quote.getText()));
            Toast.makeText(this, "Copied", Toast.LENGTH_SHORT).show();
        });
        card.addView(copy, new LinearLayout.LayoutParams(-1, dp(44)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, 0, 0, dp(10));
        content.addView(card, lp);
    }

    private void showBootRestoreBannerIfNeeded() {
        SharedPreferences prefs = getSharedPreferences(AuditMonitorService.PREFS, MODE_PRIVATE);
        if (!prefs.getBoolean("boot_restore_banner_pending", false)) {
            return;
        }
        LinearLayout card = findingCard(GREEN, GREEN_DIM, "Settings restored after reboot", "Your saved protections are active.");
        card.setOnClickListener(v -> {
            prefs.edit().putBoolean("boot_restore_banner_pending", false).apply();
            showHome();
        });
        content.addView(card);
    }

    private void addToggleCard(String title, String description, String key, boolean defaultValue) {
        SharedPreferences prefs = getSharedPreferences(AuditMonitorService.PREFS, MODE_PRIVATE);
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setPadding(dp(14), dp(12), dp(14), dp(12));
        card.setBackground(roundRectStroke(CARD, dp(1), CARD_BORDER, dp(16)));
        LinearLayout copy = new LinearLayout(this);
        copy.setOrientation(LinearLayout.VERTICAL);
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextColor(TEXT);
        t.setTextSize(14);
        copy.addView(t);
        TextView d = new TextView(this);
        d.setText(description);
        d.setTextColor(TEXT_MUTED);
        d.setTextSize(11);
        copy.addView(d);
        card.addView(copy, new LinearLayout.LayoutParams(0, -2, 1));
        Switch sw = new Switch(this);
        sw.setContentDescription("Toggle " + title);
        sw.setChecked(prefs.getBoolean(key, defaultValue));
        sw.setOnCheckedChangeListener((buttonView, isChecked) -> prefs.edit().putBoolean(key, isChecked).apply());
        card.addView(sw);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, 0, 0, dp(10));
        content.addView(card, lp);
    }

    // ── Utility helpers ───────────────────────────────────────────────────────

    private int dp(int val) {
        return Math.round(val * getResources().getDisplayMetrics().density);
    }

    private void safeUi(Runnable r) {
        if (!isFinishing() && !isDestroyed()) {
            runOnUiThread(r);
        }
    }

    private void updateNavHighlight() {
        if (navIcons == null || navLabels == null) return;
        for (int i = 0; i < navIcons.length; i++) {
            boolean active = i == activeTab;
            navIcons[i].setTextColor(active ? GREEN : MUTED);
            navLabels[i].setTextColor(active ? GREEN : MUTED);
        }
    }

    private String pretty(JSONObject obj) {
        try { return obj.toString(2); } catch (Exception e) { return String.valueOf(obj); }
    }

    private String pretty(JSONArray arr) {
        try { return arr.toString(2); } catch (Exception e) { return String.valueOf(arr); }
    }

    private int colorForKey(String level) {
        if ("STRONGBOX".equals(level)) return GREEN;
        if ("TEE".equals(level)) return AMBER;
        return MUTED;
    }

    private String displayName(android.net.Uri uri) {
        try {
            android.database.Cursor cursor = getContentResolver().query(uri, null, null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                int idx = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME);
                String name = idx >= 0 ? cursor.getString(idx) : null;
                cursor.close();
                if (name != null) return name;
            }
        } catch (Exception ignored) {}
        String last = uri.getLastPathSegment();
        return last != null ? last : uri.toString();
    }

    private GradientDrawable roundRect(int color, int radius) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(radius);
        return d;
    }

    private GradientDrawable roundRectStroke(int fillColor, int strokeWidth, int strokeColor, int radius) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fillColor);
        d.setStroke(strokeWidth, strokeColor);
        d.setCornerRadius(radius);
        return d;
    }

    private void applyBottomNavInsets(LinearLayout nav) {
        if (Build.VERSION.SDK_INT >= Build.VERS