package com.dewitt.cassidyshield;

import android.app.Activity;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Cassidy Shield v1.0 — AdGuard-style local VPN DNS blocker.
 * Crash-proof startup per Call Guard v1.2.2: every section is
 * guarded; one bad section degrades instead of crashing.
 */
public class MainActivity extends Activity {

    private static final int REQ_VPN = 10;
    private static final int REQ_EXPORT = 11;
    private static final int REQ_IMPORT = 12;

    private Lists lists;
    private String updateStatus = "";

    // The on/off control itself carries the state (Chris, Dec 30:
    // "when it goes on it should show that it's on where I clicked").
    private Switch shieldSwitch;
    private TextView shieldStatus;
    private TextView shieldDetail;
    private LinearLayout shieldControl;
    private boolean syncingSwitch;
    private Boolean pendingTarget;   // null = not transitioning
    private long pendingSince;
    private final Handler syncHandler =
            new Handler(Looper.getMainLooper());
    private final Runnable syncRunnable = new Runnable() {
        @Override public void run() {
            try { syncShieldControl(); } catch (Throwable ignored) { }
            syncHandler.postDelayed(this, 500);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            lists = ShieldVpnService.sharedLists(this);
            UpdateJob.schedule(this);
        } catch (Throwable t) {
            lists = null;
        }
        safeRender();
    }

    @Override
    protected void onResume() {
        super.onResume();
        safeRender();
        syncHandler.removeCallbacks(syncRunnable);
        syncHandler.post(syncRunnable);
    }

    @Override
    protected void onPause() {
        syncHandler.removeCallbacks(syncRunnable);
        super.onPause();
    }

    private void safeRender() {
        try {
            render();
        } catch (Throwable t) {
            try {
                LinearLayout root = new LinearLayout(this);
                root.setOrientation(LinearLayout.VERTICAL);
                root.setPadding(Ui.dp(this, 24), Ui.dp(this, 48),
                        Ui.dp(this, 24), Ui.dp(this, 24));
                root.addView(Ui.title(this, "Cassidy Shield"));
                root.addView(Ui.body(this,
                        "Something hiccuped drawing the screen. "
                                + "Tap Retry."));
                Button retry = Ui.primary(this, "Retry");
                retry.setLayoutParams(Ui.matchWrap(this, 16));
                retry.setOnClickListener(v -> safeRender());
                root.addView(retry);
                setContentView(root);
                Ui.applyInsets(this);
            } catch (Throwable ignored) {
            }
        }
    }

    private void render() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(Ui.dp(this, 20), Ui.dp(this, 20),
                Ui.dp(this, 20), Ui.dp(this, 28));
        scroll.addView(root);

        root.addView(Ui.title(this, "Cassidy Shield"));
        TextView sub = Ui.body(this,
                "Blocks ads, trackers and malware sites before they "
                        + "load — right on your phone. No ads in this "
                        + "app, no tracking, barely touches battery.");
        sub.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 8));
        root.addView(sub);

        section(root, this::renderSwitch);
        section(root, this::renderStats);
        section(root, this::renderLists);
        section(root, this::renderCustom);
        section(root, this::renderBypass);
        section(root, this::renderImportExport);
        section(root, this::renderHonest);

        TextView footer = Ui.centered(this,
                "Cassidy Shield v1.0 · DeWitt Digital & Creative Services\n"
                        + "Matching happens on your phone. Only allowed "
                        + "DNS questions leave it, to the resolver you pick.",
                Ui.MUTED, 13);
        footer.setPadding(0, Ui.dp(this, 28), 0, 0);
        root.addView(footer);

        setContentView(scroll);
        Ui.applyInsets(this);
    }

    private interface Section { void draw(LinearLayout root); }

    private void section(LinearLayout root, Section s) {
        try {
            s.draw(root);
        } catch (Throwable t) {
            root.addView(Ui.body(this,
                    "This section hiccuped — the rest still works."));
        }
    }

    // ---- On/off ----

    private void renderSwitch(LinearLayout root) {
        boolean on = ShieldVpnService.running;
        LinearLayout box = panel(root);
        shieldStatus = new TextView(this);
        shieldStatus.setTextSize(22);
        shieldStatus.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        box.addView(shieldStatus);
        shieldDetail = Ui.body(this, on
                ? "Ads, trackers and malware domains are being "
                        + "blocked at the DNS level."
                : "Tap the switch to turn Shield on. Android will "
                        + "ask your permission once — Shield uses "
                        + "Android's VPN feature locally on this "
                        + "phone only. Nothing is sent to a VPN "
                        + "company; there is no VPN company. The "
                        + "tunnel never leaves your phone except "
                        + "allowed DNS questions to your chosen "
                        + "resolver.");
        shieldDetail.setPadding(0, Ui.dp(this, 6), 0, 0);
        box.addView(shieldDetail);

        // Big switch row: the control Chris taps IS the status.
        // Green + "Shield is ON" + switch checked when running;
        // grey + "Shield is OFF" + switch unchecked when stopped;
        // blue "turning on/off" while transitioning.
        shieldControl = new LinearLayout(this);
        shieldControl.setOrientation(LinearLayout.HORIZONTAL);
        shieldControl.setGravity(Gravity.CENTER_VERTICAL);
        shieldControl.setPadding(Ui.dp(this, 18), Ui.dp(this, 14),
                Ui.dp(this, 18), Ui.dp(this, 14));
        shieldControl.setLayoutParams(Ui.matchWrap(this, 14));
        shieldControl.setClickable(true);
        shieldControl.setFocusable(true);

        shieldSwitch = new Switch(this);
        shieldSwitch.setTextSize(20);
        shieldSwitch.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        shieldSwitch.setShowText(true);
        shieldSwitch.setTextOn("ON");
        shieldSwitch.setTextOff("OFF");
        shieldSwitch.setSwitchPadding(Ui.dp(this, 18));
        shieldSwitch.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));
        shieldSwitch.setOnCheckedChangeListener((btn, checked) -> {
            if (syncingSwitch) return;
            if (checked) {
                pendingTarget = Boolean.TRUE;
                pendingSince = System.currentTimeMillis();
                applyShieldControl();
                requestVpn();
            } else {
                pendingTarget = Boolean.FALSE;
                pendingSince = System.currentTimeMillis();
                applyShieldControl();
                try {
                    Intent stop = new Intent(this,
                            ShieldVpnService.class);
                    stop.setAction(ShieldVpnService.ACTION_STOP);
                    startService(stop);
                } catch (Throwable ignored) { }
            }
        });
        shieldControl.addView(shieldSwitch);
        shieldControl.setOnClickListener(v -> {
            if (shieldSwitch != null) shieldSwitch.toggle();
        });
        box.addView(shieldControl);
        applyShieldControl();

        TextView warn = Ui.body(this,
                "Heads up: Android allows only ONE VPN at a time. "
                        + "Shield and Tailscale can't run together — "
                        + "turning Shield on pauses Tailscale, and "
                        + "the other way around.");
        warn.setTextColor(Ui.WARN);
        warn.setPadding(0, Ui.dp(this, 12), 0, 0);
        box.addView(warn);
    }

    /** Paint the switch + status from the service's real state. */
    private void applyShieldControl() {
        if (shieldSwitch == null) return;
        boolean on = ShieldVpnService.running;
        boolean pending = pendingTarget != null
                && pendingTarget.booleanValue() != on;
        boolean showChecked = pending
                ? pendingTarget.booleanValue() : on;
        syncingSwitch = true;
        try {
            if (shieldSwitch.isChecked() != showChecked) {
                shieldSwitch.setChecked(showChecked);
            }
        } finally {
            syncingSwitch = false;
        }
        String label;
        int bg;
        int fg;
        if (pending) {
            label = pendingTarget ? "Shield is turning on\u2026"
                    : "Shield is turning off\u2026";
            bg = 0xFF0369A1;          // blue while transitioning
            fg = 0xFFFFFFFF;
        } else if (on) {
            label = "Shield is ON";
            bg = 0xFF16A34A;          // green = on, at the control
            fg = 0xFFFFFFFF;
        } else {
            label = "Shield is OFF";
            bg = 0xFF334155;          // grey = off
            fg = 0xFFCBD5E1;
        }
        shieldSwitch.setText(label);
        shieldSwitch.setTextColor(fg);
        shieldSwitch.setThumbTintList(
                ColorStateList.valueOf(0xFFFFFFFF));
        shieldSwitch.setTrackTintList(ColorStateList.valueOf(
                on || pending ? 0xFF22C55E : 0xFF64748B));
        if (shieldControl != null) {
            GradientDrawable d = new GradientDrawable();
            d.setCornerRadius(Ui.dp(this, 16));
            d.setColor(bg);
            shieldControl.setBackground(d);
        }
        if (shieldDetail != null && !pending) {
            shieldDetail.setText(on
                    ? "Ads, trackers and malware domains are "
                            + "being blocked at the DNS level. "
                            + "Tap the switch to turn Shield off."
                    : "Tap the switch to turn Shield on. "
                            + "Android will ask your permission "
                            + "once \u2014 Shield uses Android's VPN "
                            + "feature locally on this phone only. "
                            + "Nothing is sent to a VPN company; "
                            + "there is no VPN company.");
        }
        if (shieldStatus != null) {
            shieldStatus.setText(label);
            shieldStatus.setTextColor(pending ? Ui.ACCENT
                    : on ? 0xFF4ADE80 : Ui.WARN);
        }
    }

    /** Poll the service flag so the control can never lie. */
    private void syncShieldControl() {
        if (shieldSwitch == null) return;
        boolean on = ShieldVpnService.running;
        if (pendingTarget != null) {
            if (pendingTarget.booleanValue() == on) {
                pendingTarget = null;
                applyShieldControl();
                Ui.toast(this, on ? "Shield is ON"
                        : "Shield is OFF");
            } else if (System.currentTimeMillis() - pendingSince
                    > 8000) {
                boolean wantedOn = pendingTarget;
                pendingTarget = null;
                applyShieldControl();
                if (wantedOn && !on) {
                    Ui.toast(this, "Shield didn't turn on — "
                            + "another VPN (Tailscale?) may "
                            + "still be holding the slot.");
                }
            } else {
                applyShieldControl();
            }
        } else {
            // External change (revoke, other VPN took over, etc.)
            applyShieldControl();
        }
    }

    private void requestVpn() {
        try {
            Intent consent = VpnService.prepare(this);
            if (consent != null) {
                startActivityForResult(consent, REQ_VPN);
            } else {
                startShieldService();
            }
        } catch (Throwable t) {
            pendingTarget = null;
            applyShieldControl();
            Ui.toast(this, "Couldn't start Shield just now.");
        }
    }

    private void startShieldService() {
        try {
            Intent start = new Intent(this, ShieldVpnService.class);
            start.setAction(ShieldVpnService.ACTION_START);
            if (pendingTarget == null) {
                pendingTarget = Boolean.TRUE;
                pendingSince = System.currentTimeMillis();
            }
            startForegroundService(start);
            applyShieldControl();
        } catch (Throwable t) {
            pendingTarget = null;
            applyShieldControl();
            Ui.toast(this, "Couldn't start Shield just now.");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode,
                                    Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        try {
            if (requestCode == REQ_VPN) {
                if (resultCode == RESULT_OK) {
                    startShieldService();
                } else {
                    // Consent denied: switch returns to OFF.
                    pendingTarget = null;
                    applyShieldControl();
                    Ui.toast(this, "Shield needs that one Android "
                            + "permission to block anything.");
                }
            } else if (requestCode == REQ_EXPORT
                    && resultCode == RESULT_OK && data != null
                    && data.getData() != null) {
                exportTo(data.getData());
            } else if (requestCode == REQ_IMPORT
                    && resultCode == RESULT_OK && data != null
                    && data.getData() != null) {
                importFrom(data.getData());
            }
        } catch (Throwable ignored) {
        }
        safeRender();
    }

    // ---- Stats ----

    private void renderStats(LinearLayout root) {
        root.addView(Ui.heading(this, "Blocked so far"));
        LinearLayout box = panel(root);
        long today = lists == null ? 0 : lists.blockedToday();
        long total = lists == null ? 0 : lists.blockedTotal();
        TextView counts = Ui.body(this,
                "Today: " + today + "   ·   All time: " + total);
        counts.setTextSize(17);
        counts.setTextColor(Ui.TEXT);
        box.addView(counts);

        if (lists != null) {
            List<Map.Entry<String, Integer>> top = lists.topBlocked(5);
            if (!top.isEmpty()) {
                TextView h = Ui.body(this, "Top blocked this session:");
                h.setPadding(0, Ui.dp(this, 10), 0, 0);
                box.addView(h);
                for (Map.Entry<String, Integer> e : top) {
                    box.addView(Ui.body(this,
                            "• " + e.getKey() + "  ×" + e.getValue()));
                }
            }
            List<String[]> recent = lists.recentLog();
            if (!recent.isEmpty()) {
                TextView h = Ui.body(this, "Recently blocked:");
                h.setPadding(0, Ui.dp(this, 10), 0, 0);
                box.addView(h);
                int shown = 0;
                for (String[] e : recent) {
                    if (shown++ >= 8) break;
                    box.addView(Ui.body(this, "• " + e[1] + "  ·  "
                            + formatTime(parseLong(e[0]))));
                }
            }
        }
    }

    // ---- Lists ----

    private void renderLists(LinearLayout root) {
        root.addView(Ui.heading(this, "Pre-made blocklists"));
        root.addView(Ui.body(this,
                "Built in and ready: a starter list inside the app, "
                        + "plus these public lists that download and "
                        + "update themselves daily. Matching is "
                        + "always local."));

        for (String cat : Lists.CATEGORIES) {
            LinearLayout box = panel(root);
            LinearLayout top = new LinearLayout(this);
            top.setOrientation(LinearLayout.HORIZONTAL);
            top.setGravity(Gravity.CENTER_VERTICAL);
            CheckBox cb = new CheckBox(this);
            cb.setChecked(lists != null && lists.categoryOn(cat));
            cb.setOnCheckedChangeListener((b, checked) -> {
                try {
                    if (lists != null) {
                        lists.setCategoryOn(cat, checked);
                        lists.reload();
                    }
                } catch (Throwable ignored) { }
                safeRender();
            });
            top.addView(cb);
            TextView name = new TextView(this);
            name.setText(Lists.categoryLabel(cat));
            name.setTextSize(17);
            name.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
            name.setTextColor(Ui.TEXT);
            top.addView(name);
            box.addView(top);
            for (Lists.Source s : Lists.SOURCES) {
                if (!s.category.equals(cat)) continue;
                int n = lists == null ? -1 : lists.sourceCount(s);
                TextView line = Ui.body(this, "• " + s.name + " — "
                        + (n < 0 ? "not downloaded yet"
                                : n + " domains"));
                line.setPadding(Ui.dp(this, 8), Ui.dp(this, 2), 0, 0);
                box.addView(line);
            }
        }

        int total = lists == null ? 0 : lists.blockedCount();
        TextView totalLine = Ui.body(this,
                "Total domains Shield blocks right now: " + total
                        + " (starter list included).");
        totalLine.setTextColor(Ui.ACCENT);
        totalLine.setPadding(0, Ui.dp(this, 10), 0, 0);
        root.addView(totalLine);

        long updated = lists == null ? 0
                : lists.store().getLong("lists_updated_at", 0);
        TextView upd = Ui.body(this, updated > 0
                ? "Lists last updated: " + formatTime(updated)
                        + ". Auto-update is ON (daily)."
                : "Lists not downloaded yet — the starter list is "
                        + "already protecting you. Auto-update is "
                        + "ON (daily).");
        upd.setPadding(0, Ui.dp(this, 4), 0, 0);
        root.addView(upd);

        Button update = Ui.secondary(this, "Update lists now");
        update.setLayoutParams(Ui.matchWrap(this, 10));
        update.setOnClickListener(v -> {
            update.setEnabled(false);
            update.setText("Updating…");
            new Thread(() -> {
                StringBuilder sb = new StringBuilder();
                try {
                    if (lists != null) {
                        for (String line : lists.updateAll(null)) {
                            sb.append(line).append('\n');
                        }
                    }
                } catch (Throwable t) {
                    sb.append("Update hiccuped — old lists kept.");
                }
                updateStatus = sb.toString().trim();
                runOnUiThread(this::safeRender);
            }, "shield-manual-update").start();
        });
        root.addView(update);

        if (!updateStatus.isEmpty()) {
            TextView res = Ui.body(this, updateStatus);
            res.setPadding(0, Ui.dp(this, 8), 0, 0);
            root.addView(res);
        }

        // Upstream resolver picker.
        root.addView(Ui.heading(this, "DNS resolver"));
        root.addView(Ui.body(this,
                "Allowed questions go to this resolver. Pick your "
                        + "favorite; takes effect right away."));
        String current = lists == null ? "1.1.1.1"
                : lists.store().getString("upstream", "1.1.1.1");
        String[][] resolvers = {
                {"1.1.1.1", "Cloudflare 1.1.1.1"},
                {"8.8.8.8", "Google 8.8.8.8"},
                {"9.9.9.9", "Quad9 9.9.9.9"},
        };
        for (String[] r : resolvers) {
            Button b = Ui.secondary(this,
                    (r[0].equals(current) ? "● " : "○ ") + r[1]);
            b.setLayoutParams(Ui.matchWrap(this, 8));
            b.setOnClickListener(v -> {
                try {
                    if (lists != null) {
                        lists.store().putString("upstream", r[0]);
                    }
                } catch (Throwable ignored) { }
                safeRender();
            });
            root.addView(b);
        }
    }

    // ---- Custom lists ----

    private void renderCustom(LinearLayout root) {
        root.addView(Ui.heading(this, "Your own lists"));
        root.addView(Ui.body(this,
                "Add any domain to always block, or always allow "
                        + "(allow wins over every list — use it if a "
                        + "site you need breaks)."));

        domainEditor(root, "Always block", true);
        domainEditor(root, "Always allow", false);
    }

    private void domainEditor(LinearLayout root, String label,
                              boolean block) {
        LinearLayout box = panel(root);
        TextView h = new TextView(this);
        h.setText(label);
        h.setTextSize(16);
        h.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        h.setTextColor(Ui.TEXT);
        box.addView(h);

        EditText input = new EditText(this);
        input.setHint("example.com");
        input.setTextColor(Ui.TEXT);
        input.setHintTextColor(Ui.MUTED);
        input.setSingleLine(true);
        box.addView(input);

        Button add = Ui.secondary(this, "Add to " + label.toLowerCase());
        add.setLayoutParams(Ui.matchWrap(this, 8));
        add.setOnClickListener(v -> {
            String d = Lists.cleanUserDomain(
                    String.valueOf(input.getText()));
            if (d == null || lists == null) {
                Ui.toast(this, "That doesn't look like a domain.");
                return;
            }
            Set<String> set = block
                    ? lists.customBlock() : lists.customAllow();
            set.add(d);
            if (block) lists.saveCustomBlock(set);
            else lists.saveCustomAllow(set);
            lists.reload();
            Ui.toast(this, d + " added.");
            safeRender();
        });
        box.addView(add);

        Set<String> set = lists == null ? new TreeSet<>()
                : new TreeSet<>(block
                        ? lists.customBlock() : lists.customAllow());
        if (set.isEmpty()) {
            TextView none = Ui.body(this, "Nothing here yet.");
            none.setPadding(0, Ui.dp(this, 8), 0, 0);
            box.addView(none);
        }
        for (String d : set) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setLayoutParams(Ui.matchWrap(this, 6));
            TextView name = Ui.body(this, d);
            name.setLayoutParams(new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            row.addView(name);
            Button remove = Ui.secondary(this, "Remove");
            remove.setMinHeight(Ui.dp(this, 44));
            remove.setOnClickListener(v -> {
                if (lists == null) return;
                Set<String> s = block
                        ? lists.customBlock() : lists.customAllow();
                s.remove(d);
                if (block) lists.saveCustomBlock(s);
                else lists.saveCustomAllow(s);
                lists.reload();
                safeRender();
            });
            row.addView(remove);
            box.addView(row);
        }
    }

    // ---- Per-app bypass ----

    private void renderBypass(LinearLayout root) {
        root.addView(Ui.heading(this, "Apps that bypass Shield"));
        root.addView(Ui.body(this,
                "Apps listed here skip the shield completely "
                        + "(their DNS goes direct). Add by package "
                        + "name, e.g. com.spotify.music. Changes "
                        + "apply next time Shield turns on."));

        LinearLayout box = panel(root);
        EditText input = new EditText(this);
        input.setHint("com.example.app");
        input.setTextColor(Ui.TEXT);
        input.setHintTextColor(Ui.MUTED);
        input.setSingleLine(true);
        box.addView(input);

        Button add = Ui.secondary(this, "Add bypass app");
        add.setLayoutParams(Ui.matchWrap(this, 8));
        add.setOnClickListener(v -> {
            String pkg = String.valueOf(input.getText()).trim()
                    .toLowerCase();
            if (lists == null || !pkg.contains(".")
                    || pkg.contains(" ")) {
                Ui.toast(this, "That doesn't look like a package name.");
                return;
            }
            Set<String> set = lists.bypassApps();
            set.add(pkg);
            lists.saveBypassApps(set);
            Ui.toast(this, pkg + " will bypass Shield.");
            safeRender();
        });
        box.addView(add);

        Set<String> set = lists == null ? new TreeSet<>()
                : new TreeSet<>(lists.bypassApps());
        if (set.isEmpty()) {
            TextView none = Ui.body(this,
                    "No bypass apps — Shield covers everything.");
            none.setPadding(0, Ui.dp(this, 8), 0, 0);
            box.addView(none);
        }
        for (String pkg : set) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setLayoutParams(Ui.matchWrap(this, 6));
            TextView name = Ui.body(this, pkg);
            name.setLayoutParams(new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            row.addView(name);
            Button remove = Ui.secondary(this, "Remove");
            remove.setMinHeight(Ui.dp(this, 44));
            remove.setOnClickListener(v -> {
                if (lists == null) return;
                Set<String> s = lists.bypassApps();
                s.remove(pkg);
                lists.saveBypassApps(s);
                safeRender();
            });
            row.addView(remove);
            box.addView(row);
        }
    }

    // ---- Import / export ----

    private void renderImportExport(LinearLayout root) {
        root.addView(Ui.heading(this, "Backup your lists"));
        root.addView(Ui.body(this,
                "Export your custom block/allow lists and bypass "
                        + "apps to a file; import them back anytime, "
                        + "or share them like a photo."));

        Button export = Ui.secondary(this, "Export my lists");
        export.setLayoutParams(Ui.matchWrap(this, 10));
        export.setOnClickListener(v -> {
            try {
                Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("text/plain");
                i.putExtra(Intent.EXTRA_TITLE, "cassidy-shield-lists.txt");
                startActivityForResult(i, REQ_EXPORT);
            } catch (Throwable t) {
                Ui.toast(this, "Couldn't open the file picker.");
            }
        });
        root.addView(export);

        Button imp = Ui.secondary(this, "Import lists");
        imp.setLayoutParams(Ui.matchWrap(this, 8));
        imp.setOnClickListener(v -> {
            try {
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("text/plain");
                startActivityForResult(i, REQ_IMPORT);
            } catch (Throwable t) {
                Ui.toast(this, "Couldn't open the file picker.");
            }
        });
        root.addView(imp);
    }

    private void exportTo(Uri uri) {
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("# Cassidy Shield lists export\n");
            if (lists != null) {
                for (String d : new TreeSet<>(lists.customBlock())) {
                    sb.append("block:").append(d).append('\n');
                }
                for (String d : new TreeSet<>(lists.customAllow())) {
                    sb.append("allow:").append(d).append('\n');
                }
                for (String p : new TreeSet<>(lists.bypassApps())) {
                    sb.append("bypass:").append(p).append('\n');
                }
            }
            try (OutputStream out = getContentResolver()
                    .openOutputStream(uri)) {
                if (out != null) {
                    out.write(sb.toString()
                            .getBytes(StandardCharsets.UTF_8));
                }
            }
            Ui.toast(this, "Lists exported.");
        } catch (Throwable t) {
            Ui.toast(this, "Export hiccuped.");
        }
    }

    private void importFrom(Uri uri) {
        try {
            if (lists == null) return;
            Set<String> block = lists.customBlock();
            Set<String> allow = lists.customAllow();
            Set<String> bypass = lists.bypassApps();
            int added = 0;
            try (InputStream in = getContentResolver()
                    .openInputStream(uri);
                 BufferedReader r = new BufferedReader(
                         new InputStreamReader(in,
                                 StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    String t = line.trim();
                    if (t.isEmpty() || t.startsWith("#")) continue;
                    if (t.startsWith("block:")) {
                        String d = Lists.cleanUserDomain(t.substring(6));
                        if (d != null && block.add(d)) added++;
                    } else if (t.startsWith("allow:")) {
                        String d = Lists.cleanUserDomain(t.substring(6));
                        if (d != null && allow.add(d)) added++;
                    } else if (t.startsWith("bypass:")) {
                        String p = t.substring(7).trim().toLowerCase();
                        if (p.contains(".") && bypass.add(p)) added++;
                    } else {
                        String d = Lists.parseLine(t);
                        if (d != null && block.add(d)) added++;
                    }
                }
            }
            lists.saveCustomBlock(block);
            lists.saveCustomAllow(allow);
            lists.saveBypassApps(bypass);
            lists.reload();
            Ui.toast(this, "Imported " + added + " entries.");
        } catch (Throwable t) {
            Ui.toast(this, "Import hiccuped.");
        }
    }

    // ---- Honest notes ----

    private void renderHonest(LinearLayout root) {
        root.addView(Ui.heading(this, "Straight talk"));
        List<String> notes = new ArrayList<>();
        notes.add("• Shield blocks at the DNS level: known ad, "
                + "tracker and malware domains never load. Ads "
                + "served from the same domain as the content "
                + "(like some in-app and video ads) can't be "
                + "separated this way — no DNS blocker can.");
        notes.add("• No HTTPS filtering and no traffic "
                + "inspection. Shield only sees DNS questions "
                + "(domain names), matches them on your phone, "
                + "and forwards the allowed ones to your chosen "
                + "resolver.");
        notes.add("• Android allows one VPN at a time: Shield "
                + "and Tailscale take turns.");
        notes.add("• Battery: Shield wakes only for DNS "
                + "questions and one small list download a day. "
                + "Very minimal drain.");
        notes.add("• If a site or app breaks, add its domain "
                + "to Always allow above.");
        for (String n : notes) {
            TextView t = Ui.body(this, n);
            t.setPadding(0, Ui.dp(this, 4), 0, 0);
            root.addView(t);
        }
    }

    private LinearLayout panel(LinearLayout root) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackgroundResource(R.drawable.bg_panel);
        box.setPadding(Ui.dp(this, 16), Ui.dp(this, 14),
                Ui.dp(this, 16), Ui.dp(this, 14));
        box.setLayoutParams(Ui.matchWrap(this, 10));
        root.addView(box);
        return box;
    }

    private static long parseLong(String s) {
        try { return Long.parseLong(s); } catch (Throwable t) { return 0; }
    }

    private static String formatTime(long millis) {
        if (millis <= 0) return "unknown";
        try {
            return new SimpleDateFormat("MMM d, h:mm a", Locale.US)
                    .format(new Date(millis));
        } catch (Throwable t) {
            return "unknown";
        }
    }
}
