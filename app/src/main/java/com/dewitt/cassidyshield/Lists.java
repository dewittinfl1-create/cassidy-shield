package com.dewitt.cassidyshield;

import android.content.Context;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Blocklists for Cassidy Shield.
 *
 * Pre-made lists (verified by fetch Dec 30, 2026):
 *  - Ads: AdGuard DNS filter (HostlistsRegistry filter_1,
 *    ~212k domains) — DNS-level ad blocking list.
 *  - Trackers: EasyPrivacy third-party (~3.2k) + Peter Lowe's
 *    blocklist (filter_3, ~3.6k).
 *  - Malware: The Big List of Hacked Malware Web Sites
 *    (filter_9, ~13.5k) + URLhaus malicious list (filter_11,
 *    ~3.1k).
 * Plus a curated starter list embedded in the app so blocking
 * works before any download, Chris's own custom blocklist, and
 * an allowlist that always wins. Matching is local; downloaded
 * lists are stored as plain domain files in private storage.
 * Sanity gate: a download parsing to under 100 domains never
 * replaces a good list.
 */
final class Lists {

    static final class Source {
        final String category; // ads / trackers / malware
        final String name;
        final String url;
        Source(String category, String name, String url) {
            this.category = category;
            this.name = name;
            this.url = url;
        }
        String fileName() {
            return "list-" + category + "-" + name.replaceAll(
                    "[^A-Za-z0-9]+", "-").toLowerCase() + ".txt";
        }
    }

    static final Source[] SOURCES = {
            new Source("ads", "AdGuard DNS filter",
                    "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"),
            new Source("trackers", "EasyPrivacy third-party",
                    "https://raw.githubusercontent.com/easylist/easylist/master/easyprivacy/easyprivacy_thirdparty.txt"),
            new Source("trackers", "Peter Lowe's blocklist",
                    "https://adguardteam.github.io/HostlistsRegistry/assets/filter_3.txt"),
            new Source("malware", "Hacked malware sites",
                    "https://adguardteam.github.io/HostlistsRegistry/assets/filter_9.txt"),
            new Source("malware", "URLhaus malicious",
                    "https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt"),
    };

    static final String[] CATEGORIES = {"ads", "trackers", "malware"};

    static String categoryLabel(String c) {
        switch (c) {
            case "ads": return "Ads";
            case "trackers": return "Trackers";
            case "malware": return "Malware & scam sites";
            default: return c;
        }
    }

    /** Curated starter list, embedded: big ad/tracker networks. */
    static final String[] STARTER = {
            "doubleclick.net", "googlesyndication.com",
            "googleadservices.com", "google-analytics.com",
            "googletagmanager.com", "googletagservices.com",
            "adservice.google.com", "pagead2.googlesyndication.com",
            "connect.facebook.net", "graph.facebook.com",
            "analytics.twitter.com", "ads.twitter.com",
            "ads.linkedin.com", "snap.licdn.com",
            "ads.pinterest.com", "ct.pinterest.com",
            "ads.tiktok.com", "analytics.tiktok.com",
            "ads.amazon.com", "aax.amazon-adsystem.com",
            "amazon-adsystem.com", "assoc-amazon.com",
            "ads.yahoo.com", "analytics.yahoo.com",
            "ad.doubleclick.net", "static.doubleclick.net",
            "scorecardresearch.com", "quantserve.com",
            "chartbeat.com", "parsely.com", "hotjar.com",
            "fullstory.com", "mouseflow.com", "crazyegg.com",
            "mixpanel.com", "api.mixpanel.com", "amplitude.com",
            "api.amplitude.com", "segment.io", "segment.com",
            "cdn.segment.com", "branch.io", "app.link",
            "adjust.com", "appsflyer.com", "kochava.com",
            "criteo.com", "criteo.net", "taboola.com",
            "outbrain.com", "revcontent.com", "mgid.com",
            "adnxs.com", "adsrvr.org", "rubiconproject.com",
            "pubmatic.com", "openx.net", "casalemedia.com",
            "smartadserver.com", "teads.tv", "sharethrough.com",
            "moatads.com", "adsafeprotected.com",
            "doubleverify.com", "ias.com", "integralads.com",
            "amazonaws-ads.com", "adroll.com", "bidswitch.net",
            "contextweb.com", "gumgum.com", "indexexchange.com",
            "lijit.com", "media.net", "sovrn.com", "spotxchange.com",
            "stickyadstv.com", "tribalfusion.com", "undertone.com",
            "yieldmo.com", "zedo.com", "zemanta.com",
            "adcolony.com", "applovin.com", "chartboost.com",
            "inmobi.com", "ironsrc.com", "mopub.com",
            "unityads.unity3d.com", "vungle.com", "tapjoy.com",
            "fyber.com", "smaato.net", "startappservice.com",
            "onesignal.com", "pushwoosh.com", "leanplum.com",
            "braze.com", "iterable.com", "customer.io",
            "hubspot.com", "hs-analytics.net", "marketo.net",
            "pardot.com", "eloqua.com", "krxd.net",
            "bluekai.com", "exelator.com", "demdex.net",
            "omtrdc.net", "2o7.net", "everesttech.net",
            "adsymptotic.com", "adform.net", "adtech.de",
            "advertising.com", "atdmt.com", "fastclick.net",
            "specificclick.net", "serving-sys.com",
            "flashtalking.com", "sizmek.com", "eyeota.net",
            "lotame.com", "nielsen.com", "imrworldwide.com",
            "comscore.com", "statcounter.com", "histats.com",
            "clicky.com", "getclicky.com", "woopra.com",
            "kissmetrics.com", "gosquared.com", "inspectlet.com",
            "loggly.com", "newrelic.com", "nr-data.net",
            "sentry.io", "bugsnag.com", "rollbar.com",
    };

    private final Context ctx;
    private final Store store;
    private volatile Set<String> blocked = new HashSet<>();
    private volatile Set<String> allowed = new HashSet<>();
    private final Map<String, Integer> sourceCounts =
            new ConcurrentHashMap<>();

    Lists(Context ctx) {
        this.ctx = ctx.getApplicationContext();
        this.store = new Store(this.ctx);
    }

    Store store() { return store; }

    boolean categoryOn(String c) {
        return store.getBool("cat_" + c, true);
    }

    void setCategoryOn(String c, boolean on) {
        store.putBool("cat_" + c, on);
    }

    Set<String> customBlock() { return store.getSet("custom_block"); }
    Set<String> customAllow() { return store.getSet("custom_allow"); }
    Set<String> bypassApps() { return store.getSet("bypass_apps"); }

    void saveCustomBlock(Set<String> s) { store.putSet("custom_block", s); }
    void saveCustomAllow(Set<String> s) { store.putSet("custom_allow", s); }
    void saveBypassApps(Set<String> s) { store.putSet("bypass_apps", s); }

    int blockedCount() { return blocked.size(); }
    int sourceCount(Source s) {
        Integer n = sourceCounts.get(s.fileName());
        return n == null ? -1 : n;
    }

    /** Rebuild the in-memory merged set. Safe to call anytime. */
    synchronized void reload() {
        try {
            Set<String> set = new HashSet<>();
            for (String d : STARTER) set.add(d);
            for (Source s : SOURCES) {
                if (!categoryOn(s.category)) {
                    sourceCounts.put(s.fileName(), countFile(s));
                    continue;
                }
                Set<String> fromFile = readFile(s);
                sourceCounts.put(s.fileName(), fromFile.size());
                set.addAll(fromFile);
            }
            set.addAll(customBlock());
            allowed = customAllow();
            set.removeAll(allowed);
            blocked = set;
        } catch (Throwable t) {
            // Keep whatever set we had; never crash the shield.
        }
    }

    /** True if domain or any parent domain is blocked (allow wins). */
    boolean isBlocked(String domain) {
        try {
            if (domain == null || domain.isEmpty()) return false;
            String d = domain.toLowerCase();
            if (matches(allowed, d)) return false;
            return matches(blocked, d);
        } catch (Throwable t) {
            return false;
        }
    }

    private static boolean matches(Set<String> set, String d) {
        String cur = d;
        while (true) {
            if (set.contains(cur)) return true;
            int dot = cur.indexOf('.');
            if (dot < 0) return false;
            cur = cur.substring(dot + 1);
            if (!cur.contains(".")) {
                return set.contains(cur);
            }
        }
    }

    private File fileFor(Source s) {
        return new File(ctx.getFilesDir(), s.fileName());
    }

    private int countFile(Source s) {
        try {
            File f = fileFor(s);
            if (!f.exists()) return -1;
            int n = 0;
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(new FileInputStream(f),
                            StandardCharsets.UTF_8))) {
                while (r.readLine() != null) n++;
            }
            return n;
        } catch (Throwable t) {
            return -1;
        }
    }

    private Set<String> readFile(Source s) {
        Set<String> out = new HashSet<>();
        try {
            File f = fileFor(s);
            if (!f.exists()) return out;
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(new FileInputStream(f),
                            StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    String d = line.trim().toLowerCase();
                    if (!d.isEmpty()) out.add(d);
                }
            }
        } catch (Throwable t) {
            // Partial read is fine.
        }
        return out;
    }

    interface Progress { void onLine(String line); }

    /**
     * Download every enabled-category source, parse, sanity-gate,
     * store. Returns human-readable result lines. Blocking; call
     * off the UI thread.
     */
    List<String> updateAll(Progress progress) {
        List<String> results = new ArrayList<>();
        for (Source s : SOURCES) {
            String line;
            try {
                Set<String> domains = download(s.url);
                if (domains.size() < 100) {
                    line = s.name + ": download looked wrong ("
                            + domains.size() + " domains) — kept the "
                            + "old list.";
                } else {
                    writeFile(s, domains);
                    sourceCounts.put(s.fileName(), domains.size());
                    line = s.name + ": " + domains.size() + " domains.";
                }
            } catch (Throwable t) {
                line = s.name + ": couldn't download ("
                        + t.getClass().getSimpleName()
                        + ") — kept the old list.";
            }
            results.add(line);
            if (progress != null) {
                try { progress.onLine(line); } catch (Throwable ignored) { }
            }
        }
        store.putLong("lists_updated_at", System.currentTimeMillis());
        reload();
        return results;
    }

    private void writeFile(Source s, Set<String> domains) throws Exception {
        File tmp = new File(ctx.getFilesDir(), s.fileName() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            StringBuilder sb = new StringBuilder();
            for (String d : domains) sb.append(d).append('\n');
            out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
        }
        File dest = fileFor(s);
        if (dest.exists() && !dest.delete()) {
            throw new IllegalStateException("replace failed");
        }
        if (!tmp.renameTo(dest)) {
            throw new IllegalStateException("rename failed");
        }
    }

    private Set<String> download(String url) throws Exception {
        HttpURLConnection conn = (HttpURLConnection)
                new URL(url).openConnection();
        conn.setConnectTimeout(20000);
        conn.setReadTimeout(60000);
        conn.setRequestProperty("User-Agent", "CassidyShield/1.0");
        try (InputStream in = conn.getInputStream();
             BufferedReader r = new BufferedReader(
                     new InputStreamReader(in, StandardCharsets.UTF_8))) {
            Set<String> out = new HashSet<>();
            String line;
            while ((line = r.readLine()) != null) {
                String d = parseLine(line);
                if (d != null) out.add(d);
            }
            return out;
        } finally {
            conn.disconnect();
        }
    }

    /**
     * Parse one line from hosts format (0.0.0.0 domain),
     * AdGuard/EasyList format (||domain^), or a bare domain.
     * Returns null for comments, rules with paths/wildcards,
     * and exception (@@) rules.
     */
    static String parseLine(String raw) {
        if (raw == null) return null;
        String t = raw.trim();
        if (t.isEmpty()) return null;
        char c = t.charAt(0);
        if (c == '#' || c == '!' || c == '[') return null;
        if (t.startsWith("@@")) return null;
        if (t.startsWith("||")) {
            String d = t.substring(2);
            int cut = d.length();
            for (char sep : new char[]{'^', '$', '/', ':', '*'}) {
                int i = d.indexOf(sep);
                if (i >= 0 && i < cut) cut = i;
            }
            d = d.substring(0, cut).trim().toLowerCase();
            return validDomain(d) ? d : null;
        }
        String[] parts = t.split("\\s+");
        if (parts.length >= 2
                && (parts[0].equals("0.0.0.0")
                        || parts[0].equals("127.0.0.1"))) {
            String d = parts[1].trim().toLowerCase();
            return validDomain(d) ? d : null;
        }
        if (parts.length == 1) {
            String d = t.toLowerCase();
            return validDomain(d) ? d : null;
        }
        return null;
    }

    static boolean validDomain(String d) {
        if (d == null || d.length() < 4 || d.length() > 253) return false;
        if (!d.contains(".")) return false;
        if (d.startsWith(".") || d.endsWith(".")
                || d.startsWith("-")) return false;
        for (int i = 0; i < d.length(); i++) {
            char ch = d.charAt(i);
            boolean ok = (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '-' || ch == '.' || ch == '_';
            if (!ok) return false;
        }
        // Reject bare IP addresses.
        String[] labels = d.split("\\.");
        boolean allNumeric = true;
        for (String l : labels) {
            for (int i = 0; i < l.length(); i++) {
                if (!Character.isDigit(l.charAt(i))) {
                    allNumeric = false;
                    break;
                }
            }
        }
        return !allNumeric;
    }

    /** Normalize user-typed domain input, or null if invalid. */
    static String cleanUserDomain(String raw) {
        if (raw == null) return null;
        String d = raw.trim().toLowerCase();
        d = d.replaceFirst("^https?://", "");
        int slash = d.indexOf('/');
        if (slash >= 0) d = d.substring(0, slash);
        if (d.startsWith("*.")) d = d.substring(2);
        if (d.startsWith("www.")) d = d.substring(4);
        return validDomain(d) ? d : null;
    }

    // ---- Stats ----

    private final Map<String, Integer> topBlocked =
            new ConcurrentHashMap<>();

    synchronized void recordBlocked(String domain) {
        try {
            long now = System.currentTimeMillis();
            long todayStart = startOfDay(now);
            long dayMark = store.getLong("stats_day", 0);
            if (dayMark != todayStart) {
                store.putLong("stats_day", todayStart);
                store.putLong("blocked_today", 0);
            }
            store.putLong("blocked_today",
                    store.getLong("blocked_today", 0) + 1);
            store.putLong("blocked_total",
                    store.getLong("blocked_total", 0) + 1);
            Integer n = topBlocked.get(domain);
            topBlocked.put(domain, n == null ? 1 : n + 1);
            String log = store.getString("recent_log", "");
            String entry = now + "\t" + domain;
            String[] lines = log.isEmpty()
                    ? new String[0] : log.split("\n");
            StringBuilder sb = new StringBuilder(entry);
            int keep = Math.min(lines.length, 49);
            for (int i = 0; i < keep; i++) {
                sb.append('\n').append(lines[i]);
            }
            store.putString("recent_log", sb.toString());
        } catch (Throwable ignored) {
        }
    }

    static long startOfDay(long now) {
        java.util.Calendar cal = java.util.Calendar.getInstance();
        cal.setTimeInMillis(now);
        cal.set(java.util.Calendar.HOUR_OF_DAY, 0);
        cal.set(java.util.Calendar.MINUTE, 0);
        cal.set(java.util.Calendar.SECOND, 0);
        cal.set(java.util.Calendar.MILLISECOND, 0);
        return cal.getTimeInMillis();
    }

    long blockedToday() {
        long todayStart = startOfDay(System.currentTimeMillis());
        if (store.getLong("stats_day", 0) != todayStart) return 0;
        return store.getLong("blocked_today", 0);
    }

    long blockedTotal() { return store.getLong("blocked_total", 0); }

    List<Map.Entry<String, Integer>> topBlocked(int limit) {
        List<Map.Entry<String, Integer>> list =
                new ArrayList<>(topBlocked.entrySet());
        list.sort((a, b) -> b.getValue().compareTo(a.getValue()));
        if (list.size() > limit) list = list.subList(0, limit);
        return list;
    }

    /** Recent log entries: [epochMillis, domain] newest first. */
    List<String[]> recentLog() {
        List<String[]> out = new ArrayList<>();
        try {
            String log = store.getString("recent_log", "");
            if (log.isEmpty()) return out;
            for (String line : log.split("\n")) {
                String[] p = line.split("\t", 2);
                if (p.length == 2) out.add(p);
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    Map<String, Integer> debugCounts() {
        return new HashMap<>(sourceCounts);
    }
}
