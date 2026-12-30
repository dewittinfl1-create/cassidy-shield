package com.dewitt.cassidyshield;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.HashSet;
import java.util.Set;

/** Crash-proof prefs wrapper (Call Guard v1.2.2 lesson). */
final class Store {
    private final SharedPreferences prefs;

    Store(Context ctx) {
        SharedPreferences p = null;
        try {
            p = ctx.getSharedPreferences("shield", Context.MODE_PRIVATE);
        } catch (Throwable ignored) {
        }
        prefs = p;
    }

    boolean getBool(String k, boolean def) {
        try { return prefs == null ? def : prefs.getBoolean(k, def); }
        catch (Throwable t) { return def; }
    }

    void putBool(String k, boolean v) {
        try { if (prefs != null) prefs.edit().putBoolean(k, v).apply(); }
        catch (Throwable ignored) { }
    }

    long getLong(String k, long def) {
        try { return prefs == null ? def : prefs.getLong(k, def); }
        catch (Throwable t) { return def; }
    }

    void putLong(String k, long v) {
        try { if (prefs != null) prefs.edit().putLong(k, v).apply(); }
        catch (Throwable ignored) { }
    }

    String getString(String k, String def) {
        try {
            String s = prefs == null ? null : prefs.getString(k, def);
            return s == null ? def : s;
        } catch (Throwable t) { return def; }
    }

    void putString(String k, String v) {
        try { if (prefs != null) prefs.edit().putString(k, v).apply(); }
        catch (Throwable ignored) { }
    }

    Set<String> getSet(String k) {
        try {
            Set<String> s = prefs == null ? null : prefs.getStringSet(k, null);
            return s == null ? new HashSet<>() : new HashSet<>(s);
        } catch (Throwable t) { return new HashSet<>(); }
    }

    void putSet(String k, Set<String> v) {
        try {
            if (prefs != null) {
                prefs.edit().putStringSet(k, new HashSet<>(v)).apply();
            }
        } catch (Throwable ignored) { }
    }
}
