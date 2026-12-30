# Cassidy Shield

**An ad and tracker blocker that keeps your browsing on your phone.**
Cassidy Shield stops ads, trackers, and malware domains before they load,
using pre-made blocklists that download to your device and match locally.
No account, no ads, no tracking, no analytics — and very minimal battery
drain, because it only ever looks at DNS questions.

Built by [DeWitt Digital & Creative Services](https://github.com/dewittinfl1-create).

## Features

- **Pre-made lists, ready on install** — a curated starter list is built
  in, and three downloadable categories keep it fresh:
  - **Ads** — the AdGuard DNS filter (about 212,000 domains).
  - **Trackers** — EasyPrivacy third-party + Peter Lowe's blocklist
    (about 6,700 domains).
  - **Malware** — Big List of Hacked Malware Sites + URLhaus
    (about 16,600 domains).
- **Category toggles** — turn ads, trackers, and malware blocking on or
  off independently.
- **Your own lists** — add your own blocked domains, and an allowlist for
  sites you trust (allowlist always wins). Parent-domain matching included.
- **Import / export** — back up or share your lists as a plain-text file.
- **Per-app bypass** — exempt specific apps from filtering.
- **Stats** — blocked today and all-time, top blocked domains, and a
  recent-activity log, all on-device.
- **Automatic updates** — lists refresh daily in the background (survives
  reboot), with visible results and a last-updated stamp. A failed or
  suspiciously small download never replaces a good list.
- **Selectable DNS upstream** — Cloudflare 1.1.1.1 (default), Google
  8.8.8.8, or Quad9 9.9.9.9 for the questions that are allowed through.
- **Big, honest on/off switch** — the switch shows the real state, with a
  plain-language explanation before Android's VPN consent dialog.

## How it works (honestly)

Cassidy Shield uses Android's official `VpnService` to create a **local**
VPN that routes *only* DNS questions — all other traffic flows untouched.
Blocked domains get an NXDOMAIN answer ("that site doesn't exist") before
anything loads; allowed questions are forwarded to your chosen upstream.
Nothing is sent to a Cassidy server, because there isn't one: matching
happens entirely on your phone.

Honest limits, stated plainly:

- **Android allows ONE VPN at a time.** Cassidy Shield cannot run at the
  same time as another VPN app (for example Tailscale) — they take turns.
  Pausing one and starting the other is all it takes; nothing uninstalls.
- **The blocklists download from the internet** (that's how they stay
  fresh). Your browsing, DNS questions, and stats never leave the device
  except the allowed DNS questions sent to the upstream you selected.
- **No HTTPS filtering.** Shield filters at the DNS level only, so ads
  served from the same domain as the content itself can't be separated.
- Permissions: **INTERNET** (list downloads + DNS forwarding),
  **FOREGROUND_SERVICE** and **POST_NOTIFICATIONS** (the running shield),
  **RECEIVE_BOOT_COMPLETED** (daily list updates survive a restart).

## Requirements

- Android 12 (API 31) or newer.
- You approve one system dialog to grant the VPN permission. No root.

## Building

Framework-only Java — no Gradle, no AndroidX, no third-party dependencies.
`manual-build/build.sh` builds and signs with your own keystore supplied
through environment variables (`ANDROID_SDK`, `KS_FILE`, `KS_PASS`,
`KS_ALIAS`).

## License

Apache License 2.0 — see [LICENSE](LICENSE). Blocklist data remains under
its original publishers' licenses.
