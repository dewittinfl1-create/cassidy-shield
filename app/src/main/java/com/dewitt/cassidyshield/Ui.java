package com.dewitt.cassidyshield;

import android.app.Activity;
import android.content.Context;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Small shared UI builders (framework views only, fleet dark theme). */
final class Ui {

    private Ui() {
    }

    static final int TEXT = 0xFFF2F7FC;
    static final int MUTED = 0xFF9FB4C8;
    static final int ACCENT = 0xFF38BDF8;
    static final int DARK_ON_ACCENT = 0xFF0D1520;
    static final int WARN = 0xFFFFB454;

    static int dp(Context ctx, int value) {
        return Math.round(value * ctx.getResources().getDisplayMetrics().density);
    }

    /**
     * targetSdk 35 draws edge-to-edge under the status and navigation
     * bars. Pad the root view by the system-bar / cutout insets on top
     * of its designed padding so every screen clears both bars
     * (fleet convention, learned on Chris's S25 Ultra Dec 30, 2026).
     */
    static void applyInsets(Activity activity) {
        ViewGroup content = activity.findViewById(android.R.id.content);
        if (content == null || content.getChildCount() == 0) return;
        final View root = content.getChildAt(0);
        final int baseL = root.getPaddingLeft();
        final int baseT = root.getPaddingTop();
        final int baseR = root.getPaddingRight();
        final int baseB = root.getPaddingBottom();
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            Insets bars = insets.getInsets(
                    WindowInsets.Type.systemBars()
                            | WindowInsets.Type.displayCutout());
            v.setPadding(baseL + bars.left, baseT + bars.top,
                    baseR + bars.right, baseB + bars.bottom);
            return WindowInsets.CONSUMED;
        });
        root.requestApplyInsets();
    }

    static TextView title(Context ctx, String text) {
        TextView t = new TextView(ctx);
        t.setText(text);
        t.setTextColor(TEXT);
        t.setTextSize(24);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    static TextView heading(Context ctx, String text) {
        TextView t = new TextView(ctx);
        t.setText(text);
        t.setTextColor(TEXT);
        t.setTextSize(18);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, dp(ctx, 18), 0, dp(ctx, 6));
        return t;
    }

    static TextView body(Context ctx, String text) {
        TextView t = new TextView(ctx);
        t.setText(text);
        t.setTextColor(MUTED);
        t.setTextSize(15);
        t.setLineSpacing(0, 1.25f);
        return t;
    }

    static Button primary(Context ctx, String text) {
        Button b = new Button(ctx);
        b.setText(text);
        b.setTextSize(17);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setTextColor(DARK_ON_ACCENT);
        b.setBackgroundResource(R.drawable.bg_button_primary);
        b.setMinHeight(dp(ctx, 56));
        b.setPadding(dp(ctx, 16), dp(ctx, 12), dp(ctx, 16), dp(ctx, 12));
        return b;
    }

    static Button secondary(Context ctx, String text) {
        Button b = new Button(ctx);
        b.setText(text);
        b.setTextSize(16);
        b.setTextColor(TEXT);
        b.setBackgroundResource(R.drawable.bg_button_secondary);
        b.setMinHeight(dp(ctx, 52));
        b.setPadding(dp(ctx, 16), dp(ctx, 10), dp(ctx, 16), dp(ctx, 10));
        return b;
    }

    /** Full-width tappable row: bold label left, muted detail under it. */
    static LinearLayout row(Context ctx, String label, String detail) {
        LinearLayout box = new LinearLayout(ctx);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackgroundResource(R.drawable.bg_panel);
        box.setPadding(dp(ctx, 16), dp(ctx, 14), dp(ctx, 16), dp(ctx, 14));
        box.setClickable(true);
        box.setFocusable(true);
        TextView l = new TextView(ctx);
        l.setText(label);
        l.setTextColor(TEXT);
        l.setTextSize(17);
        l.setTypeface(Typeface.DEFAULT_BOLD);
        box.addView(l);
        if (detail != null && !detail.isEmpty()) {
            TextView d = new TextView(ctx);
            d.setText(detail);
            d.setTextColor(MUTED);
            d.setTextSize(14);
            d.setPadding(0, dp(ctx, 2), 0, 0);
            box.addView(d);
        }
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(ctx, 8);
        box.setLayoutParams(lp);
        return box;
    }

    static LinearLayout.LayoutParams matchWrap(Context ctx, int topMarginDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(ctx, topMarginDp);
        return lp;
    }

    static TextView centered(Context ctx, String text, int color, float size) {
        TextView t = new TextView(ctx);
        t.setText(text);
        t.setTextColor(color);
        t.setTextSize(size);
        t.setGravity(Gravity.CENTER);
        return t;
    }

    static void toast(Context ctx, String text) {
        try {
            android.widget.Toast.makeText(ctx, text,
                    android.widget.Toast.LENGTH_LONG).show();
        } catch (Throwable ignored) {
        }
    }
}
