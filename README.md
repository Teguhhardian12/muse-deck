# Muse Deck — per-account proxy fork

**Many Muse accounts in one lightweight window — each with its own HTTP/SOCKS5 proxy.**

This is a fork of [moccalatte/muse-deck](https://github.com/moccalatte/muse-deck)
(MIT, credit for the original work unchanged). This fork **removed the global
WireGuard VPN route entirely** and replaced it with **one proxy per account**,
because when you already run proxies (residential/ISP, rotating pools, …) one
app-wide VPN exit shared by every account is the wrong shape.

> Original project: https://github.com/moccalatte/muse-deck · MIT.
> Fork changes are MIT too.

## What changed vs upstream

| | upstream muse-deck | this fork |
|---|---|---|
| Internet route | One global route for the whole app: WireGuard VPN (wireproxy), VLESS/VMess (xray), SSH tunnel, one manual proxy | **Per account: none (direct), HTTP or SOCKS5** — every account has its own upstream |
| Exit IP | One exit IP shared by every account | **Each account can exit on its own IP** (shown per account as `exitIp`) |
| Proof / fail-closed | Global: `Connected` only after the IP is proven changed | **Per account**: that account's local forwarder stays `Blocked` until its proxy answers **and** its public IP is proven different from your real IP. Other accounts are unaffected |
| Monitor | Global tunnel health + exit-IP reverify | **Per-account exit-IP reverify** (~60 s): a direct-IP result is re-probed before dropping; repeated failures block that account, auto-reconnect with backoff (2 s / 4 s / 8 s, 3 attempts), then an honest `Failed` state |
| Isolation (timezone / language / geolocation / WebRTC) | Auto follows the selected VPN profile | **Auto follows that account's proxy hostname** (`sg.…`, `sin-17.…`, `hnd-287.…` …); unknown → neutral UTC + en-US; Custom / System modes unchanged |
| VPN profiles, `.conf` import, provider guides, VLESS/VMess links, SSH tunnel, VPN toggle + hotkey, wireproxy/xray sidecars | ✅ | **Removed** (code, sidecar binaries, UI, docs, tests) |
| Everything else | accounts hub, sleep/wake, pins, agent radar, decision inbox, activity log, media permissions, per-account cookies, e-mail autofill, downloads, app lock, encrypted backup, update checker (SHA-256 + SHA256SUMS), leak test | **Unchanged** |

## How the per-account proxy works

1. Every account always talks through its **own** local SOCKS5 forwarder
   (`127.0.0.1:<random>`) — the webviews are created once with that fixed
   proxy and never recreated for a route change.
2. The forwarder starts **Blocked** (fail-closed). When you save a proxy for an
   account, Muse Deck dials that proxy directly, reads the **exit IP**, and
   compares it with your real (direct) IP. Only when the two differ does that
   account's forwarder flip its upstream to the proxy and its webview appear.
3. The check re-runs ~every 60 s per proxied account. If the exit IP turns back
   into your real IP (re-probed before believing it) or the proxy stops
   answering, that account is blocked, its page hidden, and it auto-reconnects
   with backoff — then stays blocked with a plain-language message.
4. **Direct accounts** (no proxy) need no verification: their forwarder runs in
   Direct mode.
5. On Windows every account now has its own WebView2 **data directory** (not
   just a named profile) so each account can have its own `--proxy-server`
   without hitting WebView2's `ERROR_INVALID_STATE (0x8007139F)`.

### Where to set it

Accounts column → open an account's sheet (its **…** menu / settings) →
**Proxy**: type `SOCKS5` or `HTTP`, host, port, username (optional), password
(optional, stored in the encrypted vault — never in `state.json`), **Test**
(shows `Exit IP … · … ms`), **Save**, **Clear proxy**. The sheet also shows
that account's route status (`off` / `connecting` / `connected` + exit IP /
`failed` + message) with a **Retry** button.

The bottom status strip and top-bar chip show the **active account's** route
state and exit IP.

## Android

The native Android app (`android/`, Kotlin) is based on the released
v0.3.7 drawer UI (the upstream `main` branch had replaced it with an
unreleased 5-tab shell). It follows the same proxy model: every
account can have its own proxy. Because Android's WebView proxy override
(`ProxyController`) is process-wide and cannot carry credentials, each
proxied account gets a loopback forwarder (`LocalProxyServer`, HTTP CONNECT
to the account's HTTP/SOCKS5 proxy with auth) and the WebView is pointed at
it; only the active account's page stays alive while a proxy is set. The
exit IP is verified through the proxy (fail-closed) before the page loads
and re-checked every ~60 s. The VPN code (`TunnelManager`, `WgConf`,
`VpnState`, the WireGuard dependency and its service) was removed.

## Download

Builds come from this fork's own
[releases](https://github.com/Teguhhardian12/muse-deck/releases) once published
(same installers as upstream: Windows `…_x64-setup.exe`, macOS `.dmg`, Linux
`.deb`/`.AppImage`, Android APK). Installers are unsigned — verify the SHA-256
against `SHA256SUMS.txt` in the release, or build from source.

## Build from source

Prerequisites: Node 20+, Rust stable, plus the Tauri Linux deps
(`libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev
libsoup-3.0-dev libjavascriptcoregtk-4.1-dev patchelf`).

```bash
npm install
npm run typecheck        # tsc --noEmit
npm run build            # vite build
npx tauri build          # or: npx tauri dev
```

CI (`.github/workflows/ci.yml`) runs `typecheck`, `vite build`,
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and
`cargo test` on Ubuntu, then bundles for Windows, macOS (arm64 + x64) and Linux.
Android: `cd android && ./gradlew assembleDebug` (JDK 17 + Android SDK 35);
release signing only from CI secrets.

## Privacy & security notes

- Proxy passwords and imported session cookies live in the **encrypted vault**
  (AES-256-GCM, key in the OS keychain). If no keychain is available the vault
  falls back to a plaintext `plain1:` entry and the app warns about it.
- `state.json` never contains passwords (`proxy` holds type/host/port/username only).
- Account webviews have **no Tauri IPC access** (capabilities are limited to the
  local `shell` webview), same as upstream.
- No telemetry, no analytics, no servers of ours. Outbound calls are muse.ai
  itself, the proxies you configure, and a public-IP check.
- Not affiliated with Meta / muse.ai. Check muse.ai's terms before running
  several accounts.

## License

MIT — original work © moccalatte, fork changes by the fork author.
