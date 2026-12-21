mod autofill;
mod backup;
mod cookie;
mod diag;
mod download;
mod extlink;
mod forwarder;
mod ip;
mod isolation;
mod leak;
mod lock;
mod media;
mod memory;
mod proxy;
mod radar;
mod route;
mod store;
mod update;

use forwarder::{Forwarder, Upstream};
use route::{Event, HealthAction, Phase, ProbeOutcome, ReverifyTracker, RouteMachine};
use serde::Serialize;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use store::{Account, AccountProxy, Store};
use tauri::webview::{
    DownloadEvent, NewWindowResponse, PageLoadEvent, PermissionKind, PermissionResponse,
    WebviewBuilder,
};
use tauri::{
    AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, Url, WebviewUrl, WindowBuilder,
};
use tauri_plugin_dialog::DialogExt;

const HOME_URL: &str = "https://muse.ai/";
/// Ultra-compact shell chrome the account webview must never
/// cover: 44px icon rail + 200px panel column, 36px top bar,
/// 22px status strip (src/styles.css grid). Keep in sync.
const SIDEBAR_WIDTH: f64 = 244.0;
const TOPBAR_HEIGHT: f64 = 36.0;
const STATUS_STRIP_HEIGHT: f64 = 22.0;
/// Browser arguments for every webview on Windows. They must be identical
/// for the shell, account, and auth webviews: WebView2 rejects a webview
/// whose environment options differ from the browser process serving the
/// shared user data folder (ERROR_INVALID_STATE, 0x8007139F). The first
/// flags repeat wry's defaults (setting additional args replaces them);
/// `--disable-quic` keeps account traffic on TCP through the SOCKS5
/// forwarder instead of UDP/QUIC, which cannot use the route.
/// Base browser arguments for every webview on Windows. They must be
/// identical for the shell, account, and auth webviews: WebView2
/// rejects a webview whose environment options differ from the browser
/// process serving the shared user data folder (ERROR_INVALID_STATE,
/// 0x8007139F). The first flags repeat wry's defaults (setting
/// additional args replaces them); `--disable-quic` keeps account
/// traffic on TCP through the SOCKS5 forwarder instead of UDP/QUIC,
/// which cannot use the route. `--accept-lang` is appended at startup
/// from the effective isolation language, so the Accept-Language
/// header matches the spoofed navigator.language; changing the
/// language setting therefore needs an app restart to update the
/// header (the JS-visible language updates immediately).
#[cfg(target_os = "windows")]
const WINDOWS_BROWSER_ARGS_BASE: &str =
    "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --disable-quic --webrtc-ip-handling-policy=disable_non_proxied_udp";

#[cfg(target_os = "windows")]
fn windows_browser_args(language: Option<&str>) -> String {
    match language {
        Some(lang) => {
            let base = lang.split('-').next().unwrap_or(lang);
            if base == lang {
                format!("{WINDOWS_BROWSER_ARGS_BASE} --accept-lang={lang}")
            } else {
                format!("{WINDOWS_BROWSER_ARGS_BASE} --accept-lang={lang},{base}")
            }
        }
        None => WINDOWS_BROWSER_ARGS_BASE.to_string(),
    }
}

/// Home URL for account pages. `MUSE_DECK_HOME_URL` may override it
/// for local smoke tests, but only to a loopback http URL — never to
/// an arbitrary site, so a stray environment variable cannot point
/// signed-in account webviews somewhere else.
fn home_url() -> String {
    if let Ok(raw) = std::env::var("MUSE_DECK_HOME_URL") {
        if let Ok(url) = Url::parse(&raw) {
            let loopback = matches!(url.host_str(), Some("127.0.0.1") | Some("localhost"));
            if url.scheme() == "http" && loopback {
                return raw;
            }
        }
    }
    HOME_URL.to_string()
}

fn test_home_active() -> bool {
    home_url() != HOME_URL
}

#[derive(Clone, Copy)]
struct Bounds {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

impl Default for Bounds {
    fn default() -> Self {
        Bounds {
            x: SIDEBAR_WIDTH,
            y: TOPBAR_HEIGHT,
            width: 1036.0,
            height: 742.0,
        }
    }
}

struct AccountRoute {
    /// Local SOCKS5 forwarder bound to 127.0.0.1 for this account's
    /// webviews (account + its sign-in popups). Switching upstream is
    /// the route change; webviews are never recreated for it.
    forwarder: Arc<Forwarder>,
    machine: RouteMachine,
    exit_ip: Option<String>,
    message: Option<String>,
    generation: u64,
    reconnect_attempts: u32,
    reverify: ReverifyTracker,
}

struct AppState {
    store: Mutex<Store>,
    /// Per-account route state, keyed by account id. An entry exists
    /// for every account (created by `sync_route_entries`).
    routes: Mutex<std::collections::HashMap<String, AccountRoute>>,
    bounds: Mutex<Bounds>,
    /// Last direct (no proxy) public IP, used as the leak reference.
    direct_ip: Mutex<Option<String>>,
    /// Serializes route transitions across accounts (probes are
    /// blocking network calls; one at a time keeps them bounded).
    route_lock: Arc<Mutex<()>>,
    /// True while a shell modal is open. Account webviews are native and
    /// layered above the shell, so they must stay hidden then or they
    /// cover the modal and swallow its clicks.
    modal_open: Mutex<bool>,
    leak_port: Mutex<u16>,
    locked: Mutex<bool>,
    lock_attempts: Mutex<u32>,
    lockout_until: Mutex<Option<std::time::Instant>>,
    last_activity: Mutex<std::time::Instant>,
    /// "Allow once" microphone/camera grants, keyed by
    /// (account, host, kind) with an expiry. Memory only: a once
    /// grant must never survive an app restart.
    media_once: Mutex<std::collections::HashMap<(String, String, String), std::time::Instant>>,
    /// Last prompt emission per (account, host, kind), so a page
    /// retrying in a loop cannot stack permission dialogs.
    media_prompted: Mutex<std::collections::HashMap<(String, String, String), std::time::Instant>>,
    /// Live per-account agent status from page signals (memory
    /// only; unknown after restart until pages report again).
    agent_radar: Mutex<radar::Tracker>,
    /// Identical Windows browser args for every webview, built once
    /// at startup (includes --accept-lang from isolation settings).
    #[cfg(target_os = "windows")]
    browser_args: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountSnapshot {
    #[serde(flatten)]
    account: Account,
    has_stored_cookie: bool,
    /// "active" | "may-need-sign-in" | "never-opened" — derived from
    /// the last page seen. Honest session signal; no quota numbers
    /// exist to show (no stable supported source).
    session_status: String,
    /// Heuristic agent status from page signals: "idle" |
    /// "working" | "done" | "stuck" | "waiting-approval" |
    /// "unknown" (sleeping or not yet reported). Stuck is a
    /// derivation (working, no page change > 10 min), so the
    /// shell labels the radar as an estimate.
    agent_status: radar::AgentStatus,
    /// Unix seconds when the current agent status began; null
    /// while unknown.
    status_since: Option<u64>,
    /// Per-account upstream proxy as configured (no password; the
    /// password's presence is `has_proxy_password`).
    proxy: Option<store::AccountProxy>,
    has_proxy_password: bool,
    /// Route status for this account: "off" (direct, no proxy set),
    /// "connecting", "connected" (proxy verified) or "failed"
    /// (fail-closed: its traffic is blocked).
    route_phase: Phase,
    exit_ip: Option<String>,
    route_message: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    accounts: Vec<AccountSnapshot>,
    active_account_id: Option<String>,
    encryption_available: bool,
    warnings: Vec<String>,
    theme: String,
    version: String,
    isolation: isolation::IsolationSettings,
    effective_isolation: isolation::EffectiveIsolation,
    zoom: f64,
    check_updates: bool,
    close_to_tray: bool,
    lock_enabled: bool,
    auto_lock_minutes: u32,
    locked: bool,
    media_permissions: Vec<media::MediaPermission>,
    ui_language: Option<String>,
    tour_done: bool,
    whats_new_seen_version: Option<String>,
    needs_onboarding: bool,
    skipped_update_version: Option<String>,
    /// Path of startup-error.txt when a previous startup failure
    /// left one, so the UI can point at the file.
    startup_error_file: Option<String>,
    download_dir: Option<String>,
    notifications_enabled: bool,
    notification_sound: bool,
    sidebar_open: bool,
    /// Recent app events, oldest first, capped at 200. Machine
    /// labels only in detail — never names/e-mails/paths/hosts.
    activity: Vec<store::ActivityEntry>,
}

/// Effective isolation for the current store state (route + selected
/// profile decide what Auto presents).
/// Page-visible isolation values, ignoring the human source label.
/// Reloading account pages when nothing page-visible changed loses
/// composer drafts for no benefit (e.g. renaming a profile whose
/// name does not change Auto detection).
/// Repair a loaded state file that is valid JSON but internally
/// inconsistent (hand-edited, partially written by an old version,
/// restored from a damaged backup). Backup import already
/// validates; the normal load path did not, so e.g. lock_enabled
/// without a hash stranded the user: Lock now did nothing and
/// changing the password demanded a current password that could
/// never verify. Route preference is deliberately NOT rewritten:
/// a missing alt profile must fail closed, never fall to Direct.
fn sanitize_loaded_state(state: &mut store::State) {
    if state.lock_enabled
        && state
            .lock_hash
            .as_deref()
            .map(str::trim)
            .filter(|hash| !hash.is_empty())
            .is_none()
    {
        state.lock_enabled = false;
        state.lock_hash = None;
        state.auto_lock_minutes = 0;
    }
    if !matches!(state.auto_lock_minutes, 0 | 1 | 5 | 15 | 30 | 60) {
        state.auto_lock_minutes = 0;
    }
    state.zoom = if state.zoom.is_finite() {
        state.zoom.clamp(0.5, 1.5)
    } else {
        1.0
    };
    if !matches!(state.theme.as_str(), "auto" | "light" | "dark") {
        state.theme = "auto".to_string();
    }
    state.sanitize_activity();
    // A hand-edited/imported proxy that could never be dialed is
    // dropped (the account falls back to Direct) instead of failing
    // its route forever.
    for account in &mut state.accounts {
        if let Some(proxy) = &account.proxy {
            if proxy::validate(&proxy.kind, &proxy.host, proxy.port, &proxy.username).is_err() {
                account.proxy = None;
            }
        }
    }
    if let Some(lang) = &state.ui_language {
        if !matches!(lang.as_str(), "en" | "id") {
            state.ui_language = None;
        }
    }
    state.isolation = state.isolation.clone().sanitized();
    if !state
        .active_account_id
        .as_ref()
        .is_some_and(|id| state.accounts.iter().any(|a| &a.id == id))
    {
        state.active_account_id = state.accounts.first().map(|a| a.id.clone());
    }
    let account_ids: Vec<String> = state.accounts.iter().map(|a| a.id.clone()).collect();
    state.media_permissions.retain(|permission| {
        account_ids.contains(&permission.account_id)
            && matches!(permission.decision.as_str(), "allow" | "block")
            && media::valid_kind(&permission.kind)
            && media::sanitize_host(&permission.host).is_some()
    });
}

fn current_effective(store: &Store) -> isolation::EffectiveIsolation {
    isolation::effective(&store.state.isolation, None)
}

/// Effective isolation for one account: Auto follows that account's
/// own proxy hostname, plus its microphone/camera decision state.
fn current_effective_for(store: &Store, account_id: &str) -> isolation::EffectiveIsolation {
    let host = store
        .state
        .accounts
        .iter()
        .find(|a| a.id == account_id)
        .and_then(|a| a.proxy.as_ref())
        .map(|p| p.host.clone());
    let mut eff = isolation::effective(&store.state.isolation, host.as_deref());
    eff.microphone = media::script_state(
        &store.state.media_permissions,
        account_id,
        "microphone",
        test_home_active(),
    )
    .to_string();
    eff.camera = media::script_state(
        &store.state.media_permissions,
        account_id,
        "camera",
        test_home_active(),
    )
    .to_string();
    eff
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Append one activity-log entry and persist it. Best effort: the
/// in-memory entry still reaches the next snapshot/save if this
/// write fails. Callers pass machine labels only as detail —
/// never account names, e-mails, file names/paths, hosts, or IPs.
fn record_activity(app: &AppHandle, kind: &str, account_id: Option<&str>, detail: &str) {
    let state = app.state::<AppState>();
    let mut store = state.store.lock().unwrap();
    if store
        .state
        .record_activity(kind, account_id, detail, now_secs())
    {
        let _ = store.save_state();
    }
}

/// Apply one agent-status signal from an account page. The account
/// id comes from the webview's own Rust closure — the signal
/// itself carries no id, so a page cannot report for another
/// account. Unknown/deleted/sleeping accounts are ignored.
fn apply_agent_signal(app: &AppHandle, account_id: &str, signal: radar::PageSignal) {
    let state = app.state::<AppState>();
    let known_awake = {
        let store = state.store.lock().unwrap();
        store
            .state
            .accounts
            .iter()
            .any(|a| a.id == account_id && !a.sleeping)
    };
    if !known_awake {
        return;
    }
    let changed = state
        .agent_radar
        .lock()
        .unwrap()
        .apply(account_id, signal, now_secs());
    if changed {
        emit_state(app);
    }
}

fn snapshot(app: &AppHandle) -> Snapshot {
    let state = app.state::<AppState>();
    let locked = *state.locked.lock().unwrap();
    let radar = state.agent_radar.lock().unwrap();
    let now = now_secs();
    let store = state.store.lock().unwrap();
    let routes = state.routes.lock().unwrap();
    let active_effective = match &store.state.active_account_id {
        Some(id) => current_effective_for(&store, id),
        None => current_effective(&store),
    };
    Snapshot {
        accounts: store
            .state
            .accounts
            .iter()
            .map(|account| {
                // Sleeping accounts have no page to report: unknown,
                // whatever the tracker last heard before the sleep.
                let (agent_status, status_since) = if account.sleeping {
                    (radar::AgentStatus::Unknown, None)
                } else {
                    radar.view(&account.id, now)
                };
                let route = routes.get(&account.id);
                AccountSnapshot {
                    has_stored_cookie: store.vault_entry_status(&cookie::vault_key(&account.id))
                        == store::VaultEntryStatus::Ok,
                    session_status: match &account.last_url {
                        None => "never-opened".to_string(),
                        Some(url) if looks_like_sign_in_url(url) => "may-need-sign-in".to_string(),
                        Some(_) => "active".to_string(),
                    },
                    agent_status,
                    status_since,
                    proxy: account.proxy.clone(),
                    has_proxy_password: store
                        .vault_entry_status(&store::proxy_password_key(&account.id))
                        == store::VaultEntryStatus::Ok,
                    route_phase: route.map(|r| r.machine.phase).unwrap_or(Phase::Failed),
                    exit_ip: route.and_then(|r| r.exit_ip.clone()),
                    route_message: route.and_then(|r| r.message.clone()),
                    account: account.clone(),
                }
            })
            .collect(),
        active_account_id: store.state.active_account_id.clone(),
        encryption_available: store.encryption_available(),
        warnings: store.warnings.clone(),
        theme: store.state.theme.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        isolation: store.state.isolation.clone(),
        effective_isolation: active_effective,
        zoom: store.state.zoom,
        check_updates: store.state.check_updates,
        close_to_tray: store.state.close_to_tray,
        lock_enabled: store.state.lock_enabled,
        auto_lock_minutes: store.state.auto_lock_minutes,
        locked,
        media_permissions: store.state.media_permissions.clone(),
        ui_language: store.state.ui_language.clone(),
        tour_done: store.state.tour_done,
        whats_new_seen_version: store.state.whats_new_seen_version.clone(),
        needs_onboarding: store.fresh_install || store.state.onboarded == Some(false),
        skipped_update_version: store.state.skipped_update_version.clone(),
        startup_error_file: diag::existing_startup_error(store.data_dir())
            .map(|p| p.to_string_lossy().to_string()),
        download_dir: store.state.download_dir.clone(),
        notifications_enabled: store.state.notifications_enabled,
        notification_sound: store.state.notification_sound,
        sidebar_open: store.state.sidebar_open,
        activity: store.state.activity.clone(),
    }
}

fn emit_state(app: &AppHandle) {
    let snap = snapshot(app);
    if let Some(tray) = app.tray_by_id("main") {
        let status = if snap.locked {
            "Muse Deck — locked".to_string()
        } else {
            let failed = snap
                .accounts
                .iter()
                .filter(|a| a.route_phase == Phase::Failed)
                .count();
            let proxied = snap.accounts.iter().filter(|a| a.proxy.is_some()).count();
            if failed > 0 {
                format!("Muse Deck — {failed} account(s) blocked (proxy failed)")
            } else if proxied > 0 {
                format!("Muse Deck — {proxied} proxied account(s)")
            } else {
                "Muse Deck".to_string()
            }
        };
        let _ = tray.set_tooltip(Some(status));
    }
    let _ = app.emit("state-changed", snap);
}

fn toast(app: &AppHandle, text: &str) {
    let _ = app.emit("toast", text.to_string());
}

/// Hand an external http/https link to the system browser. Failures
/// are surfaced as a toast instead of dying silently — a click that
/// does nothing is the bug this replaces.
fn open_external_system(app: &AppHandle, url: &Url) {
    let Some(target) = extlink::external_target(url) else {
        return;
    };
    if let Err(error) = tauri_plugin_opener::open_url(&target, None::<&str>) {
        toast(
            app,
            &format!("Could not open the link in your browser: {error}"),
        );
    }
}

/// System notification for app events only (route drop/reconnect,
/// update available, download finished) — never chat content.
/// Respects the user's toggle; the optional sound is played by the
/// shell on the emitted event.
fn notify(app: &AppHandle, title: &str, body: &str) {
    use tauri_plugin_notification::NotificationExt;
    let (enabled, sound) = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        (
            store.state.notifications_enabled,
            store.state.notification_sound,
        )
    };
    if !enabled {
        return;
    }
    let _ = app.notification().builder().title(title).body(body).show();
    if sound {
        let _ = app.emit("notification-sound", ());
    }
}

fn user_agent() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
    #[cfg(target_os = "macos")]
    {
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
}

/// Hosts allowed to navigate inside an account webview: Muse itself and
/// the identity providers its sign-in flow redirects through.
fn navigation_allowed(url: &Url) -> bool {
    match url.scheme() {
        "about" | "data" | "blob" => return true,
        "https" => {}
        // Local smoke-test home page (see home_url()) and the
        // built-in leak-test page on loopback.
        "http"
            if matches!(url.host_str(), Some("127.0.0.1") | Some("localhost"))
                && (test_home_active() || url.path() == "/leak") =>
        {
            return true
        }
        _ => return false,
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    const ALLOWED: &[&str] = &[
        "muse.ai",
        "accounts.google.com",
        "facebook.com",
        "appleid.apple.com",
        "login.microsoftonline.com",
        "meta.com",
        "instagram.com",
    ];
    ALLOWED
        .iter()
        .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
}

/// A page worth remembering as the account's last_url and reopening
/// on wake/restart: muse.ai itself (or the loopback smoke home).
/// Identity-provider URLs must never be persisted here — they carry
/// OAuth query parameters into state.json and reopening one on
/// restart lands on a stale sign-in page instead of Muse. The leak
/// page is excluded for the same reopen reason.
fn is_account_page_url(url: &Url) -> bool {
    if test_home_active()
        && url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1") | Some("localhost"))
    {
        return true;
    }
    url.scheme() == "https"
        && url
            .host_str()
            .map(|host| {
                let host = host.to_ascii_lowercase();
                host == "muse.ai" || host.ends_with(".muse.ai")
            })
            .unwrap_or(false)
}

/// Last URL looks like a sign-in page: an exact path segment, so
/// /author or ?next=/login does not flag a healthy session.
fn looks_like_sign_in_url(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    url.path_segments()
        .map(|mut segments| {
            segments.any(|segment| {
                matches!(
                    segment.to_ascii_lowercase().as_str(),
                    "login" | "signin" | "sign-in" | "auth"
                )
            })
        })
        .unwrap_or(false)
}

fn account_label(account_id: &str) -> String {
    format!("account-{account_id}")
}

#[allow(dead_code)] // used on Windows/macOS profile removal
fn profile_bytes(account: &Account) -> [u8; 16] {
    uuid::Uuid::parse_str(&account.profile_id)
        .map(|u| *u.as_bytes())
        .unwrap_or([0u8; 16])
}

fn apply_profile(
    builder: WebviewBuilder<tauri::Wry>,
    store: &Store,
    account: &Account,
) -> WebviewBuilder<tauri::Wry> {
    // Every account has its own browser profile AND its own proxy, so
    // on Windows account webviews must live in separate WebView2 user
    // data folders: environment options such as --proxy-server cannot
    // differ inside one folder (ERROR_INVALID_STATE 0x8007139F).
    // macOS has no data_directory; it keeps WKWebsiteDataStore ids.
    #[cfg(target_os = "macos")]
    {
        let _ = store;
        builder.profile_identifier(profile_bytes(account))
    }
    #[cfg(not(target_os = "macos"))]
    {
        builder.data_directory(store.account_data_dir(&account.id))
    }
}

/// Native permission policy for account/auth webviews.
///
/// Microphone and camera are decided per account+host from the stored
/// decisions (`media.rs`); an unknown request is denied immediately —
/// the handler is synchronous on the UI thread, so it cannot wait for
/// a dialog — while the shell shows an Allow once / Always / Block
/// prompt. After allowing, the user taps the mic again and the stored
/// (or once) grant answers Allow. Only muse.ai hosts may prompt;
/// identity-provider pages in the same profile are denied silently.
/// Geolocation follows the isolation setting (native allow only for
/// System; Block/Fake are answered by the isolation script).
/// Everything else stays denied.
fn handle_permission_request(
    app: &AppHandle,
    account_id: &str,
    host: Option<&str>,
    kind: PermissionKind,
) -> PermissionResponse {
    let media_kind = match kind {
        PermissionKind::Microphone => Some("microphone"),
        PermissionKind::Camera => Some("camera"),
        PermissionKind::Geolocation => {
            let state = app.state::<AppState>();
            let store = state.store.lock().unwrap();
            return if store.state.isolation.geolocation == "system" {
                PermissionResponse::Allow
            } else {
                PermissionResponse::Deny
            };
        }
        _ => None,
    };
    let Some(media_kind) = media_kind else {
        return PermissionResponse::Deny;
    };
    // Locked: no capture at all, not even a stored Always grant.
    // The page is hidden and traffic blocked, but its JS keeps
    // running and could record now and upload after unlock.
    if *app.state::<AppState>().locked.lock().unwrap() {
        return PermissionResponse::Deny;
    }
    let Some(host) = host.and_then(media::sanitize_host) else {
        return PermissionResponse::Deny;
    };
    // Loopback may prompt only under the local smoke-test home page
    // (MUSE_DECK_HOME_URL), never in production.
    let test_loopback = test_home_active() && matches!(host.as_str(), "127.0.0.1" | "localhost");
    if !media::host_may_prompt(&host) && !test_loopback {
        return PermissionResponse::Deny;
    }
    let state = app.state::<AppState>();
    let stored = {
        let store = state.store.lock().unwrap();
        media::lookup(
            &store.state.media_permissions,
            account_id,
            &host,
            media_kind,
        )
        .map(str::to_string)
    };
    match stored.as_deref() {
        Some("allow") => return PermissionResponse::Allow,
        Some("block") => return PermissionResponse::Deny,
        _ => {}
    }
    let key = (account_id.to_string(), host.clone(), media_kind.to_string());
    let now = std::time::Instant::now();
    {
        let mut once = state.media_once.lock().unwrap();
        once.retain(|_, expiry| *expiry > now);
        if once.contains_key(&key) {
            return PermissionResponse::Allow;
        }
    }
    // Unknown: deny this attempt and ask in the shell (throttled so a
    // retrying page cannot stack dialogs).
    let should_prompt = {
        let mut prompted = state.media_prompted.lock().unwrap();
        let recent = prompted
            .get(&key)
            .is_some_and(|at| now.duration_since(*at) < std::time::Duration::from_secs(30));
        if !recent {
            prompted.insert(key, now);
        }
        !recent
    };
    if should_prompt {
        let account_name = {
            let store = state.store.lock().unwrap();
            store
                .state
                .accounts
                .iter()
                .find(|a| a.id == account_id)
                .map(|a| a.name.clone())
                .unwrap_or_else(|| "Account".to_string())
        };
        let _ = app.emit(
            "media-permission-request",
            serde_json::json!({
                "accountId": account_id,
                "accountName": account_name,
                "host": host,
                "kind": media_kind,
            }),
        );
    }
    PermissionResponse::Deny
}

/// One download policy for account views and sign-in popups alike.
///
/// The engine proposes a destination whose filename comes from the
/// page (`download` attribute / `Content-Disposition`); keep that name
/// when it means something instead of naming files after the last URL
/// segment — Muse's CDN URLs end in `/download`, which used to turn
/// every image and video into `download.bin`. On finish, the file is
/// renamed to match its actual contents (see `download::finalize`).
fn handle_download_event(
    app: &AppHandle,
    event: DownloadEvent<'_>,
    account_id: Option<&str>,
) -> bool {
    match event {
        DownloadEvent::Requested { url, destination } => {
            let custom = {
                let state = app.state::<AppState>();
                let store = state.store.lock().unwrap();
                store.state.download_dir.clone()
            };
            let custom_dir = custom.map(std::path::PathBuf::from);
            let custom_usable = custom_dir
                .as_ref()
                .map(|dir| std::fs::create_dir_all(dir).is_ok() && dir.is_dir())
                .unwrap_or(false);
            if custom_dir.is_some() && !custom_usable {
                // Never silently download somewhere else than the
                // folder the settings note still names.
                toast(
                    app,
                    "Your chosen download folder is unavailable, so this file goes to the default Downloads folder.",
                );
            }
            let dir = custom_dir
                .filter(|_| custom_usable)
                .or_else(|| app.path().download_dir().ok())
                .unwrap_or_else(std::env::temp_dir);
            let suggested = destination
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string);
            *destination = download::destination(&dir, &url, suggested.as_deref());
            true
        }
        DownloadEvent::Finished { path, success, .. } => {
            if let Some(path) = &path {
                download::release_destination(path);
            }
            match (success, path) {
                (true, Some(path)) => {
                    let final_path = download::finalize(&path);
                    // Activity detail is the extension only: file
                    // names can carry chat titles and stay out.
                    let extension = final_path
                        .extension()
                        .map(|e| e.to_string_lossy().to_ascii_lowercase())
                        .filter(|e| {
                            !e.is_empty()
                                && e.len() <= 10
                                && e.chars().all(|c| c.is_ascii_alphanumeric())
                        })
                        .unwrap_or_default();
                    record_activity(app, "download-done", account_id, &extension);
                    emit_state(app);
                    toast(app, &format!("Downloaded to {}", final_path.display()));
                    notify(
                        app,
                        "Muse Deck — download finished",
                        &final_path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "File".to_string()),
                    );
                }
                (false, Some(path)) if download::discard_partial(&path) => {
                    toast(app, "Download failed — partial file removed.");
                }
                _ => toast(app, "Download failed."),
            }
            true
        }
        _ => true,
    }
}

/// Build one account webview. Created exactly once per account with the
/// fixed local forwarder as its proxy; route changes flip the
/// forwarder's upstream instead of recreating webviews (recreating with
/// a different proxy is what made WebView2 fail with 0x8007139F).
fn create_account_webview(app: &AppHandle, account: &Account) -> Result<(), String> {
    // Sleeping accounts have no webview by design. Callers that mean
    // to wake one clear the flag first (switch_account); incidental
    // callers (clear data, cookie import, nav) must not silently
    // resurrect a slept account and its renderer memory.
    if account.sleeping {
        return Ok(());
    }
    let state = app.state::<AppState>();
    let window = app
        .get_window("main")
        .ok_or_else(|| "Main window is gone.".to_string())?;
    let label = account_label(&account.id);
    if app.get_webview(&label).is_some() {
        return Ok(());
    }
    let start_url = account
        .last_url
        .as_deref()
        .and_then(|u| Url::parse(u).ok())
        .filter(is_account_page_url)
        .unwrap_or_else(|| Url::parse(&home_url()).unwrap());

    let account_id = account.id.clone();
    let nav_account_id = account.id.clone();
    let app_nav = app.clone();
    let app_popup = app.clone();
    let app_download = app.clone();
    let app_load = app.clone();
    let popup_account = account.clone();

    let (init_script, zoom) = {
        let store = state.store.lock().unwrap();
        (
            format!(
                "{}{}{}{}",
                isolation::init_script(&current_effective_for(&store, &account.id)),
                autofill::init_script(
                    account.email.as_deref(),
                    account.email_autofill,
                    test_home_active(),
                ),
                extlink::init_script(),
                radar::init_script()
            ),
            store.state.zoom,
        )
    };
    let mut builder = WebviewBuilder::new(&label, WebviewUrl::External(start_url))
        .user_agent(user_agent())
        .initialization_script(init_script)
        .zoom_hotkeys_enabled(true)
        .on_navigation(move |url| {
            // Agent-status signal from the radar init script. The
            // token is whitelisted and the account id comes from
            // this closure, never from the page, so one account's
            // page cannot forge another account's status. Only
            // muse.ai hosts may report; the navigation is always
            // denied and nothing loads.
            if radar::is_signal(url) {
                if radar::signal_host_allowed(url, test_home_active()) {
                    if let Some(signal) = radar::parse_signal(url) {
                        apply_agent_signal(&app_nav, &nav_account_id, signal);
                    }
                }
                return false;
            }
            // External-link signal from the init script: open in the
            // system browser, never navigate the account page away.
            if extlink::is_signal(url) {
                if let Some(target) = extlink::parse_signal(url) {
                    if let Ok(parsed) = Url::parse(&target) {
                        open_external_system(&app_nav, &parsed);
                    }
                }
                return false;
            }
            // Account-switch signal from the init script
            // (Ctrl+1..9 / Ctrl+Tab inside the page): intercept,
            // deny the navigation, switch in the shell instead.
            if let Some(target) = url.path().strip_prefix("/__muse-deck-switch/") {
                // Only the exact signals the init script sends; any
                // other path under the prefix is not a switch.
                if !matches!(
                    target,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "prev" | "next"
                ) {
                    return false;
                }
                let target = target.to_string();
                let app_switch = app_nav.clone();
                tauri::async_runtime::spawn(async move {
                    let next_id = {
                        let state = app_switch.state::<AppState>();
                        let store = state.store.lock().unwrap();
                        let accounts = &store.state.accounts;
                        if accounts.is_empty() {
                            None
                        } else if let Ok(n) = target.parse::<usize>() {
                            accounts.get(n.saturating_sub(1)).map(|a| a.id.clone())
                        } else {
                            let current = store
                                .state
                                .active_account_id
                                .as_ref()
                                .and_then(|id| accounts.iter().position(|a| &a.id == id))
                                .unwrap_or(0);
                            let len = accounts.len();
                            let index = if target == "prev" {
                                (current + len - 1) % len
                            } else {
                                (current + 1) % len
                            };
                            accounts.get(index).map(|a| a.id.clone())
                        }
                    };
                    if let Some(next_id) = next_id {
                        let _ = switch_account(app_switch, next_id).await;
                    }
                });
                return false;
            }
            if navigation_allowed(url) {
                true
            } else {
                open_external_system(&app_nav, url);
                false
            }
        })
        .on_new_window(move |url, features| {
            // A popup is a separate window: it must not appear over
            // the lock screen or a shell modal, where the account
            // page behind it is hidden on purpose.
            {
                let state = app_popup.state::<AppState>();
                if *state.locked.lock().unwrap() || *state.modal_open.lock().unwrap() {
                    return NewWindowResponse::Deny;
                }
            }
            if !navigation_allowed(&url) {
                open_external_system(&app_popup, &url);
                return NewWindowResponse::Deny;
            }
            // Auth popup: same isolated profile and same proxy as the account.
            let auth_label = format!("auth-{}", uuid::Uuid::new_v4());
            let app_close = app_popup.clone();
            let account_label_for_reload = account_label(&popup_account.id);
            let auth_label_for_close = auth_label.clone();
            // Clamp the popup to the main window so it cannot open
            // taller/wider than the screen on small displays.
            let (popup_w, popup_h) = app_popup
                .get_window("main")
                .and_then(|w| {
                    let size = w.inner_size().ok()?;
                    let scale = w.scale_factor().unwrap_or(1.0);
                    Some((
                        (size.width as f64 / scale * 0.9).min(520.0),
                        (size.height as f64 / scale * 0.9).min(720.0),
                    ))
                })
                .unwrap_or((520.0, 720.0));
            let popup_init = {
                let state = app_popup.state::<AppState>();
                let store = state.store.lock().unwrap();
                format!(
                    "{}{}{}",
                    isolation::init_script(&current_effective_for(&store, &popup_account.id)),
                    autofill::init_script(
                        popup_account.email.as_deref(),
                        popup_account.email_autofill,
                        test_home_active(),
                    ),
                    extlink::init_script()
                )
            };
            let mut window_builder = tauri::WebviewWindowBuilder::new(
                &app_popup,
                &auth_label,
                WebviewUrl::External(url),
            )
            .title("Sign in")
            .inner_size(popup_w.max(320.0), popup_h.max(420.0))
            .user_agent(user_agent())
            .initialization_script(popup_init)
            .window_features(features)
            .on_navigation(move |url| {
                if radar::is_signal(url) {
                    return false;
                }
                if extlink::is_signal(url) {
                    if let Some(target) = extlink::parse_signal(url) {
                        if let Ok(parsed) = Url::parse(&target) {
                            open_external_system(&app_close, &parsed);
                        }
                    }
                    return false;
                }
                if url
                    .host_str()
                    .map(|h| h == "muse.ai" || h.ends_with(".muse.ai"))
                    .unwrap_or(false)
                {
                    if let Some(win) = app_close.get_webview_window(&auth_label_for_close) {
                        let _ = win.close();
                    }
                    if let Some(webview) = app_close.get_webview(&account_label_for_reload) {
                        let _ = webview.reload();
                    }
                    return false;
                }
                if navigation_allowed(url) {
                    true
                } else {
                    open_external_system(&app_close, url);
                    false
                }
            });
            #[cfg(target_os = "macos")]
            {
                window_builder = window_builder.profile_identifier(profile_bytes(&popup_account));
            }
            #[cfg(not(target_os = "macos"))]
            {
                let state = app_popup.state::<AppState>();
                let store = state.store.lock().unwrap();
                window_builder =
                    window_builder.data_directory(store.account_data_dir(&popup_account.id));
            }
            // The popup talks through the same per-account forwarder as
            // its account webview.
            let popup_forwarder = {
                let state = app_popup.state::<AppState>();
                forwarder_url_for(&state, &popup_account.id)
            };
            if let Some(forwarder_url) = popup_forwarder {
                if let Ok(proxy_url) = Url::parse(&forwarder_url) {
                    window_builder = window_builder.proxy_url(proxy_url);
                }
            }
            #[cfg(target_os = "windows")]
            {
                let args = app_popup.state::<AppState>().browser_args.clone();
                window_builder = window_builder.additional_browser_args(&args);
            }
            // Downloads from the popup follow the same naming policy
            // as account views instead of the engine default.
            let app_popup_download = app_popup.clone();
            let popup_download_account = popup_account.id.clone();
            window_builder = window_builder.on_download(move |_webview, event| {
                handle_download_event(&app_popup_download, event, Some(&popup_download_account))
            });
            let app_popup_permission = app_popup.clone();
            let popup_permission_account = popup_account.id.clone();
            window_builder = window_builder.on_permission_request(move |webview, kind| {
                let host = webview
                    .url()
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_string));
                handle_permission_request(
                    &app_popup_permission,
                    &popup_permission_account,
                    host.as_deref(),
                    kind,
                )
            });
            match window_builder.build() {
                Ok(window) => NewWindowResponse::Create { window },
                Err(_) => NewWindowResponse::Deny,
            }
        })
        .on_download({
            let download_account = account.id.clone();
            move |_webview, event| {
                handle_download_event(&app_download, event, Some(&download_account))
            }
        })
        .on_permission_request({
            let app_permission = app.clone();
            let account_permission = account.id.clone();
            move |webview, kind| {
                let host = webview
                    .url()
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_string));
                handle_permission_request(
                    &app_permission,
                    &account_permission,
                    host.as_deref(),
                    kind,
                )
            }
        })
        .on_page_load(move |webview, payload| {
            if matches!(payload.event(), PageLoadEvent::Finished) {
                // Self-heal isolation: a page that booted on a stale
                // stored config (previous VPN profile) gets the
                // current config + one controlled reload, instead of
                // reporting the old timezone for the whole session.
                {
                    let state = app_load.state::<AppState>();
                    let store = state.store.lock().unwrap();
                    let eff = current_effective_for(&store, &account_id);
                    drop(store);
                    let _ = webview.eval(isolation::reassert_script(&eff));
                }
                // Only muse.ai pages become last_url (see
                // is_account_page_url): auth-provider URLs carry
                // OAuth parameters and must not persist or reopen.
                if is_account_page_url(payload.url()) {
                    let url = payload.url().to_string();
                    let state = app_load.state::<AppState>();
                    let mut store = state.store.lock().unwrap();
                    if let Some(account) =
                        store.state.accounts.iter_mut().find(|a| a.id == account_id)
                    {
                        if account.last_url.as_deref() != Some(url.as_str()) {
                            account.last_url = Some(url);
                            let _ = store.save_state();
                        }
                    }
                }
                // Re-assert the live autofill value after every
                // load: the init script's baked seed can be stale
                // (webviews outlive e-mail changes), and this eval
                // is what makes save -> reload -> filled reliable.
                refresh_autofill(&app_load);
                emit_state(&app_load);
            }
        });

    {
        let store = state.store.lock().unwrap();
        builder = apply_profile(builder, &store, account);
    }
    if let Some(forwarder_url) = forwarder_url_for(&state, &account.id) {
        if let Ok(proxy_url) = Url::parse(&forwarder_url) {
            builder = builder.proxy_url(proxy_url);
        }
    }
    #[cfg(target_os = "windows")]
    {
        builder = builder.additional_browser_args(&state.browser_args);
    }

    let bounds = *state.bounds.lock().unwrap();
    let webview = match window.add_child(
        builder,
        LogicalPosition::new(bounds.x, bounds.y),
        LogicalSize::new(bounds.width, bounds.height),
    ) {
        Ok(webview) => webview,
        Err(e) => {
            // Concurrent creators (switch + route-apply ensure) can
            // both pass the existence check; the loser must not
            // report failure for a webview that now exists.
            if app.get_webview(&label).is_some() {
                return Ok(());
            }
            return Err(format!("Could not create the account view: {e}"));
        }
    };

    let _ = webview.set_zoom(zoom.clamp(0.5, 1.5));
    let active_id = {
        let store = state.store.lock().unwrap();
        store.state.active_account_id.clone()
    };
    let modal_open = *state.modal_open.lock().unwrap();
    let locked = *state.locked.lock().unwrap();
    let traffic_allowed = account_traffic_allowed(&state, &account.id) && !locked;
    if modal_open || !traffic_allowed || active_id.as_deref() != Some(account.id.as_str()) {
        let _ = webview.hide();
    } else {
        let _ = webview.set_focus();
    }
    Ok(())
}

/// Hide every account webview. Combined with the forwarder in Blocked
/// mode this is the fail-closed state: pages neither show nor load.
/// Close every sign-in popup window. Popups are separate windows:
/// hiding account webviews left them visible and interactive over
/// the lock screen / a modal / a blocked route.
fn close_auth_popups(app: &AppHandle) {
    for (label, window) in app.webview_windows() {
        if label.starts_with("auth-") {
            let _ = window.close();
        }
    }
}

fn hide_account_webviews(app: &AppHandle) {
    let accounts = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store.state.accounts.clone()
    };
    for account in &accounts {
        if let Some(webview) = app.get_webview(&account_label(&account.id)) {
            if let Ok(url) = webview.url() {
                if is_account_page_url(&url) {
                    let state = app.state::<AppState>();
                    let mut store = state.store.lock().unwrap();
                    if let Some(stored) =
                        store.state.accounts.iter_mut().find(|a| a.id == account.id)
                    {
                        stored.last_url = Some(url.to_string());
                    }
                    let _ = store.save_state();
                }
            }
            let _ = webview.hide();
        }
    }
}

/// Show the active account webview if traffic is allowed and no modal is
/// open; hide all others.
fn show_active_account_webview(app: &AppHandle) {
    let state = app.state::<AppState>();
    let modal_open = *state.modal_open.lock().unwrap();
    let locked = *state.locked.lock().unwrap();
    let bounds = *state.bounds.lock().unwrap();
    let (accounts, active_id) = {
        let store = state.store.lock().unwrap();
        (
            store.state.accounts.clone(),
            store.state.active_account_id.clone(),
        )
    };
    for account in &accounts {
        if let Some(webview) = app.get_webview(&account_label(&account.id)) {
            let traffic_allowed = account_traffic_allowed(&state, &account.id) && !locked;
            if traffic_allowed && !modal_open && active_id.as_deref() == Some(account.id.as_str()) {
                let _ = webview.set_position(LogicalPosition::new(bounds.x, bounds.y));
                let _ = webview.set_size(LogicalSize::new(bounds.width, bounds.height));
                let _ = webview.show();
                let _ = webview.set_focus();
            } else {
                let _ = webview.hide();
            }
        }
    }
}

/// Push the current effective isolation config into every existing
/// account page and (optionally) reload them so the new timezone /
/// language / geolocation values apply. Webviews are never recreated
/// for this; the init script reads the updated config from
/// localStorage on reload.
fn refresh_isolation(app: &AppHandle, reload: bool) {
    refresh_isolation_for(app, reload, None);
}

/// `only_labels` restricts the push to webviews that already existed
/// before a route change; freshly created ones already embed the
/// current config and must not be reloaded mid-first-load.
fn refresh_isolation_for(app: &AppHandle, reload: bool, only_labels: Option<&[String]>) {
    // Per account: microphone/camera state in the config differs by
    // account, so each page gets its own script.
    let scripts: Vec<(String, String)> = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store
            .state
            .accounts
            .iter()
            .filter(|account| {
                only_labels
                    .map(|labels| labels.contains(&account_label(&account.id)))
                    .unwrap_or(true)
            })
            .map(|account| {
                let eff = current_effective_for(&store, &account.id);
                let allowed = account_traffic_allowed(&state, &account.id);
                (
                    account.id.clone(),
                    // Reload rides inside the same eval as the config
                    // write; a separate native reload races it and
                    // the page can reboot on the previous profile's
                    // timezone (v0.3.6 field bug).
                    if reload && allowed {
                        isolation::update_and_reload_script(&eff)
                    } else {
                        isolation::update_script(&eff)
                    },
                )
            })
            .collect()
    };
    for (account_id, script) in &scripts {
        if let Some(webview) = app.get_webview(&account_label(account_id)) {
            let _ = webview.eval(script);
        }
    }
}

/// Push the current per-account e-mail autofill value into loaded
/// pages. Same delivery as isolation: eval + the init script reads
/// localStorage on reload; webviews are never recreated.
fn refresh_autofill(app: &AppHandle) {
    let scripts: Vec<(String, String)> = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store
            .state
            .accounts
            .iter()
            .map(|account| {
                (
                    account.id.clone(),
                    autofill::update_script(
                        account.email.as_deref(),
                        account.email_autofill,
                        test_home_active(),
                    ),
                )
            })
            .collect()
    };
    for (account_id, script) in &scripts {
        if let Some(webview) = app.get_webview(&account_label(account_id)) {
            let _ = webview.eval(script);
        }
    }
}

fn account_traffic_allowed(state: &AppState, account_id: &str) -> bool {
    state
        .routes
        .lock()
        .unwrap()
        .get(account_id)
        .map(|route| route.machine.traffic_allowed())
        .unwrap_or(false)
}

fn forwarder_url_for(state: &AppState, account_id: &str) -> Option<String> {
    state
        .routes
        .lock()
        .unwrap()
        .get(account_id)
        .map(|route| route.forwarder.proxy_url())
}

/// Make sure every account has a route entry (a local forwarder
/// bound to 127.0.0.1, starting Blocked) and drop entries of accounts
/// that no longer exist. Forwarder listener threads end with the
/// process; a deleted account's forwarder is simply unreachable.
fn sync_route_entries(state: &AppState) -> Result<(), String> {
    let ids: Vec<String> = state
        .store
        .lock()
        .unwrap()
        .state
        .accounts
        .iter()
        .map(|a| a.id.clone())
        .collect();
    let mut routes = state.routes.lock().unwrap();
    routes.retain(|id, _| ids.contains(id));
    for id in ids {
        if routes.contains_key(&id) {
            continue;
        }
        let forwarder = Forwarder::start()?;
        let mut machine = RouteMachine::default();
        machine.apply(Event::BeginConnect);
        routes.insert(
            id,
            AccountRoute {
                forwarder,
                machine,
                exit_ip: None,
                message: None,
                generation: 0,
                reconnect_attempts: 0,
                reverify: ReverifyTracker::default(),
            },
        );
    }
    Ok(())
}

fn hide_account_webview(app: &AppHandle, account_id: &str) {
    if let Some(webview) = app.get_webview(&account_label(account_id)) {
        if let Ok(url) = webview.url() {
            if is_account_page_url(&url) {
                let state = app.state::<AppState>();
                let mut store = state.store.lock().unwrap();
                if let Some(stored) = store.state.accounts.iter_mut().find(|a| a.id == account_id) {
                    stored.last_url = Some(url.to_string());
                }
                let _ = store.save_state();
            }
        }
        let _ = webview.hide();
    }
}

/// App UI language for backend messages that follow it ("en" | "id").
fn ui_lang(store: &Store) -> &'static str {
    match store.state.ui_language.as_deref() {
        Some("id") => "id",
        _ => "en",
    }
}

/// Apply one account's proxy route end to end. Runs on a blocking
/// thread, serialized by `route_lock`, with a per-account generation
/// check so a superseded attempt never unblocks traffic.
fn apply_account_route(app: &AppHandle, account_id: &str, generation: u64) {
    let state = app.state::<AppState>();
    let superseded = |state: &AppState| {
        state
            .routes
            .lock()
            .unwrap()
            .get(account_id)
            .map(|route| route.generation != generation)
            .unwrap_or(true)
    };
    if superseded(&state) {
        return;
    }
    let account = {
        let store = state.store.lock().unwrap();
        store
            .state
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
    };
    let Some(account) = account else {
        return;
    };
    let result: Result<(Upstream, Option<String>), String> = (|| match &account.proxy {
        None => {
            // No proxy: Direct. The forwarder still carries the
            // webview (it is created once with this fixed local
            // proxy), so its upstream becomes Direct.
            let direct = ip::probe_public_ip(None).ok();
            if let Some(ip) = &direct {
                *state.direct_ip.lock().unwrap() = Some(ip.clone());
            }
            Ok((Upstream::Direct, direct))
        }
        Some(proxy_spec) => {
            let password = if proxy_spec.username.is_empty() {
                String::new()
            } else {
                let store = state.store.lock().unwrap();
                match store.vault_get(&store::proxy_password_key(account_id)) {
                    Ok(password) => password.unwrap_or_default(),
                    Err(_) => {
                        return Err(
                            "The saved proxy password can no longer be decrypted. Enter it again in this account's proxy settings."
                                .to_string(),
                        );
                    }
                }
            };
            // Refresh the direct baseline: a stale one (network
            // changed) makes a leaking route look "changed" forever.
            if let Ok(direct) = ip::probe_public_ip_quick(None) {
                *state.direct_ip.lock().unwrap() = Some(direct);
            }
            let url = proxy::proxy_url(
                &proxy_spec.kind,
                &proxy_spec.host,
                proxy_spec.port,
                &proxy_spec.username,
                &password,
            );
            let exit_ip = ip::probe_public_ip(Some(&url))
                .map_err(|e| format!("The proxy did not answer. {e}"))?;
            let direct_ip = state.direct_ip.lock().unwrap().clone();
            if !route::ip_proves_route_change(direct_ip.as_deref(), &exit_ip) {
                return Err(format!(
                    "The public IP did not change ({exit_ip}) through this proxy. This account's traffic stays blocked."
                ));
            }
            let host = proxy::bare_host(&proxy_spec.host).to_string();
            let upstream = if proxy_spec.kind == "http" {
                Upstream::Http {
                    host,
                    port: proxy_spec.port,
                    username: proxy_spec.username.clone(),
                    password,
                }
            } else {
                Upstream::Socks5 {
                    host,
                    port: proxy_spec.port,
                    username: proxy_spec.username.clone(),
                    password,
                }
            };
            Ok((upstream, Some(exit_ip)))
        }
    })();

    if superseded(&state) {
        return;
    }
    if *state.locked.lock().unwrap() {
        // Locked: traffic stays blocked whatever the probe said.
        {
            let mut routes = state.routes.lock().unwrap();
            if let Some(route) = routes.get_mut(account_id) {
                route.forwarder.set_mode(Upstream::Blocked);
                route.machine.apply(Event::BeginConnect);
                route.message =
                    Some("Locked. Unlock Muse Deck to restore account traffic.".to_string());
            }
        }
        hide_account_webview(app, account_id);
        emit_state(app);
        return;
    }
    match result {
        Ok((upstream, exit_ip)) => {
            let allowed = {
                let mut routes = state.routes.lock().unwrap();
                let Some(route) = routes.get_mut(account_id) else {
                    return;
                };
                if account.proxy.is_some() {
                    route.machine.apply(Event::Verified);
                } else {
                    route.machine.apply(Event::BeginDirect);
                    route.machine.apply(Event::DirectReady);
                }
                route.forwarder.set_mode(upstream);
                route.exit_ip = exit_ip;
                route.message = None;
                route.reconnect_attempts = 0;
                route.reverify.reset();
                route.machine.traffic_allowed()
            };
            if allowed && !*state.locked.lock().unwrap() {
                if let Err(e) = create_account_webview(app, &account) {
                    // Never leave a half-open state: block again.
                    {
                        let mut routes = state.routes.lock().unwrap();
                        if let Some(route) = routes.get_mut(account_id) {
                            route.forwarder.set_mode(Upstream::Blocked);
                            route.machine.apply(Event::Failed);
                            route.exit_ip = None;
                            route.message = Some(e);
                        }
                    }
                    hide_account_webview(app, account_id);
                    emit_state(app);
                    return;
                }
                let labels = vec![account_label(account_id)];
                show_active_account_webview(app);
                refresh_isolation_for(app, true, Some(&labels));
            } else {
                hide_account_webview(app, account_id);
            }
            emit_state(app);
        }
        Err(message) => {
            {
                let mut routes = state.routes.lock().unwrap();
                if let Some(route) = routes.get_mut(account_id) {
                    route.forwarder.set_mode(Upstream::Blocked);
                    route.machine.apply(Event::Failed);
                    route.exit_ip = None;
                    route.message = Some(message);
                }
            }
            hide_account_webview(app, account_id);
            emit_state(app);
        }
    }
}

/// Block this account immediately (fail-closed), then verify its
/// proxy on a blocking thread.
fn request_account_route(app: &AppHandle, account_id: &str) {
    let state = app.state::<AppState>();
    let generation = {
        let mut routes = state.routes.lock().unwrap();
        let Some(route) = routes.get_mut(account_id) else {
            return;
        };
        route.generation += 1;
        route.machine.apply(Event::BeginConnect);
        route.message = None;
        route.forwarder.set_mode(Upstream::Blocked);
        route.generation
    };
    hide_account_webview(app, account_id);
    emit_state(app);
    let app = app.clone();
    let account_id = account_id.to_string();
    let lock = state.route_lock.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = lock.lock().unwrap();
        apply_account_route(&app, &account_id, generation);
    });
}

// ---------------------------------------------------------------- commands

#[tauri::command]
fn get_snapshot(app: AppHandle) -> Snapshot {
    snapshot(&app)
}

#[tauri::command]
async fn set_account_proxy(
    app: AppHandle,
    account_id: String,
    kind: String,
    host: String,
    port: u16,
    username: String,
    password: Option<String>,
) -> Result<Snapshot, String> {
    let kind = kind.trim().to_ascii_lowercase();
    let host = host.trim().to_string();
    let username = username.trim().to_string();
    proxy::validate(&kind, &host, port, &username)?;
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        if !store.state.accounts.iter().any(|a| a.id == account_id) {
            return Err("That account no longer exists.".to_string());
        }
        let key = store::proxy_password_key(&account_id);
        // None = keep the saved password (frontend leaves the field
        // empty when the user does not want to retype it).
        if let Some(new_password) = &password {
            if username.is_empty() || new_password.is_empty() {
                let _ = store.vault_remove(&key);
            } else {
                store.vault_put(&key, new_password)?;
            }
        }
        if !username.is_empty()
            && password.is_none()
            && store.vault_entry_status(&key) != store::VaultEntryStatus::Ok
        {
            return Err("Enter the proxy password for that username.".to_string());
        }
        if let Some(account) = store.state.accounts.iter_mut().find(|a| a.id == account_id) {
            account.proxy = Some(AccountProxy {
                kind,
                host,
                port,
                username,
            });
        }
        store.save_state()?;
    }
    request_account_route(&app, &account_id);
    Ok(snapshot(&app))
}

#[tauri::command]
async fn clear_account_proxy(app: AppHandle, account_id: String) -> Result<Snapshot, String> {
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        let Some(account) = store.state.accounts.iter_mut().find(|a| a.id == account_id) else {
            return Err("That account no longer exists.".to_string());
        };
        account.proxy = None;
        let _ = store.vault_remove(&store::proxy_password_key(&account_id));
        store.save_state()?;
    }
    request_account_route(&app, &account_id);
    Ok(snapshot(&app))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProxyTestResult {
    ok: bool,
    exit_ip: Option<String>,
    latency_ms: Option<u64>,
    error: Option<String>,
}

/// Stateless "Test" in the proxy form: dial the proxy exactly the way
/// the route layer will and report the exit IP and latency.
#[tauri::command]
async fn test_account_proxy(
    kind: String,
    host: String,
    port: u16,
    username: String,
    password: Option<String>,
) -> Result<ProxyTestResult, String> {
    let kind = kind.trim().to_ascii_lowercase();
    let host = host.trim().to_string();
    let username = username.trim().to_string();
    proxy::validate(&kind, &host, port, &username)?;
    let url = proxy::proxy_url(&kind, &host, port, &username, &password.unwrap_or_default());
    let started = std::time::Instant::now();
    let result = tauri::async_runtime::spawn_blocking(move || ip::probe_public_ip(Some(&url)))
        .await
        .map_err(|e| e.to_string())?;
    Ok(match result {
        Ok(exit_ip) => ProxyTestResult {
            ok: true,
            exit_ip: Some(exit_ip),
            latency_ms: Some(started.elapsed().as_millis() as u64),
            error: None,
        },
        Err(e) => ProxyTestResult {
            ok: false,
            exit_ip: None,
            latency_ms: None,
            error: Some(e),
        },
    })
}

#[tauri::command]
async fn retry_account_route(app: AppHandle, account_id: String) -> Result<Snapshot, String> {
    {
        let state = app.state::<AppState>();
        let mut routes = state.routes.lock().unwrap();
        let Some(route) = routes.get_mut(&account_id) else {
            return Err("That account no longer exists.".to_string());
        };
        route.reconnect_attempts = 0;
    }
    request_account_route(&app, &account_id);
    Ok(snapshot(&app))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PoolEntryView {
    index: usize,
    label: String,
    kind: String,
    host: String,
    port: u16,
    username: String,
    has_password: bool,
}

fn pool_views(entries: &[proxy::PoolEntry]) -> Vec<PoolEntryView> {
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| PoolEntryView {
            index,
            label: if entry.label.is_empty() {
                format!("{}://{}:{}", entry.kind, entry.host, entry.port)
            } else {
                entry.label.clone()
            },
            kind: entry.kind.clone(),
            host: entry.host.clone(),
            port: entry.port,
            username: entry.username.clone(),
            has_password: !entry.password.is_empty(),
        })
        .collect()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PoolImportResult {
    added: usize,
    total: usize,
}

#[tauri::command]
async fn proxy_pool(app: AppHandle) -> Vec<PoolEntryView> {
    let state = app.state::<AppState>();
    let store = state.store.lock().unwrap();
    pool_views(&store.state.proxy_pool)
}

/// Import pool text (URL lines, base64 list, or a Clash `proxies:` block).
#[tauri::command]
async fn import_proxy_pool(app: AppHandle, text: String) -> Result<PoolImportResult, String> {
    let parsed = proxy::parse_pool_text(&text)?;
    let state = app.state::<AppState>();
    let mut store = state.store.lock().unwrap();
    let mut added = 0usize;
    for entry in parsed {
        let key = entry.dedupe_key();
        if store.state.proxy_pool.iter().any(|e| e.dedupe_key() == key) {
            continue;
        }
        store.state.proxy_pool.push(entry);
        added += 1;
    }
    if added > 0 {
        store.save_state()?;
    }
    Ok(PoolImportResult {
        added,
        total: store.state.proxy_pool.len(),
    })
}

#[tauri::command]
async fn clear_proxy_pool(app: AppHandle) -> Result<usize, String> {
    let state = app.state::<AppState>();
    let mut store = state.store.lock().unwrap();
    let removed = store.state.proxy_pool.len();
    store.state.proxy_pool.clear();
    for account in store.state.accounts.iter_mut() {
        account.pool_index = None;
    }
    store.save_state()?;
    Ok(removed)
}

#[tauri::command]
async fn remove_pool_entry(app: AppHandle, index: usize) -> Result<Vec<PoolEntryView>, String> {
    let state = app.state::<AppState>();
    let mut store = state.store.lock().unwrap();
    if index >= store.state.proxy_pool.len() {
        return Err("That pool entry no longer exists.".to_string());
    }
    store.state.proxy_pool.remove(index);
    for account in store.state.accounts.iter_mut() {
        if let Some(current) = account.pool_index {
            if current == index {
                account.pool_index = None;
            } else if current > index {
                account.pool_index = Some(current - 1);
            }
        }
    }
    store.save_state()?;
    Ok(pool_views(&store.state.proxy_pool))
}

/// Copy pool entry `index` into the account, expanding `{session}` /
/// `{rand}` placeholders (sticky per account unless rotated).
#[tauri::command]
async fn apply_pool_entry(
    app: AppHandle,
    account_id: String,
    index: usize,
) -> Result<Snapshot, String> {
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        let Some(entry) = store.state.proxy_pool.get(index).cloned() else {
            return Err("That pool entry no longer exists.".to_string());
        };
        let session = proxy::session_token(&account_id);
        let host = proxy::expand_placeholders(&entry.host, &session);
        let username = proxy::expand_placeholders(&entry.username, &session);
        let password = proxy::expand_placeholders(&entry.password, &session);
        proxy::validate(&entry.kind, &host, entry.port, &username)?;
        let key = store::proxy_password_key(&account_id);
        if username.is_empty() || password.is_empty() {
            let _ = store.vault_remove(&key);
        } else {
            store.vault_put(&key, &password)?;
        }
        if !store.state.accounts.iter().any(|a| a.id == account_id) {
            return Err("That account no longer exists.".to_string());
        }
        if let Some(account) = store.state.accounts.iter_mut().find(|a| a.id == account_id) {
            account.proxy = Some(AccountProxy {
                kind: entry.kind.clone(),
                host,
                port: entry.port,
                username,
            });
            account.pool_index = Some(index);
        }
        store.save_state()?;
    }
    request_account_route(&app, &account_id);
    Ok(snapshot(&app))
}

/// Rotate to the next pool entry (wraps), re-expanding `{rand}` so the
/// provider hands out a fresh session/exit IP.
#[tauri::command]
async fn rotate_account_proxy(app: AppHandle, account_id: String) -> Result<Snapshot, String> {
    let next_index = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        let total = store.state.proxy_pool.len();
        if total == 0 {
            return Err("The proxy pool is empty. Import a proxy list first.".to_string());
        }
        let current = store
            .state
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .ok_or_else(|| "That account no longer exists.".to_string())?
            .pool_index;
        match current {
            Some(index) => (index + 1) % total,
            None => 0,
        }
    };
    apply_pool_entry(app, account_id, next_index).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PoolTestResult {
    index: usize,
    label: String,
    ok: bool,
    exit_ip: Option<String>,
    latency_ms: Option<u64>,
    error: Option<String>,
}

/// Latency/exit-IP test for every pool entry (max 32 entries, one
/// blocking thread each — pools are small and the probes are IO-bound).
#[tauri::command]
async fn test_proxy_pool(app: AppHandle) -> Result<Vec<PoolTestResult>, String> {
    let entries = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store
            .state
            .proxy_pool
            .iter()
            .take(32)
            .enumerate()
            .map(|(index, entry)| {
                let label = if entry.label.is_empty() {
                    format!("{}://{}:{}", entry.kind, entry.host, entry.port)
                } else {
                    entry.label.clone()
                };
                let url = proxy::proxy_url(
                    &entry.kind,
                    &entry.host,
                    entry.port,
                    &entry.username,
                    &entry.password,
                );
                (index, label, url)
            })
            .collect::<Vec<_>>()
    };
    let handles: Vec<_> = entries
        .into_iter()
        .map(|(index, label, url)| {
            std::thread::spawn(move || {
                let started = std::time::Instant::now();
                let result = ip::probe_public_ip_quick(Some(&url));
                PoolTestResult {
                    index,
                    label,
                    ok: result.is_ok(),
                    exit_ip: result.as_ref().ok().cloned(),
                    latency_ms: result.is_ok().then(|| started.elapsed().as_millis() as u64),
                    error: result.err(),
                }
            })
        })
        .collect();
    let mut out = Vec::new();
    for handle in handles {
        if let Ok(result) = handle.join() {
            out.push(result);
        }
    }
    out.sort_by_key(|r| r.index);
    Ok(out)
}

#[tauri::command]
async fn add_account(app: AppHandle, name: String) -> Result<Snapshot, String> {
    let account = {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        let account = Account {
            id: uuid::Uuid::new_v4().to_string(),
            name: store::sanitize_name(&name, "Account"),
            profile_id: uuid::Uuid::new_v4().to_string(),
            last_url: None,
            email: None,
            email_autofill: true,
            last_active_at: None,
            sleeping: false,
            pinned: false,
            proxy: None,
            pool_index: None,
        };
        store.state.accounts.push(account.clone());
        store.state.active_account_id = Some(account.id.clone());
        store.save_state()?;
        account
    };
    // Create its route entry (a fresh forwarder, Blocked), hide the
    // other accounts, and verify the route: a new account starts with
    // no proxy, so Direct verifies at once and its webview is created
    // (hidden behind the modal/active account rules) right after.
    {
        let accounts = {
            let state = app.state::<AppState>();
            let store = state.store.lock().unwrap();
            store.state.accounts.clone()
        };
        for other in &accounts {
            if other.id != account.id {
                if let Some(webview) = app.get_webview(&account_label(&other.id)) {
                    let _ = webview.hide();
                }
            }
        }
        let state = app.state::<AppState>();
        if let Err(e) = sync_route_entries(&state) {
            toast(
                &app,
                &format!("Account added, but its route could not start: {e}"),
            );
        }
    }
    request_account_route(&app, &account.id);
    record_activity(&app, "account-added", Some(&account.id), "");
    emit_state(&app);
    Ok(snapshot(&app))
}

#[tauri::command]
async fn switch_account(app: AppHandle, account_id: String) -> Result<Snapshot, String> {
    if *app.state::<AppState>().locked.lock().unwrap() {
        return Err("Muse Deck is locked.".to_string());
    }
    let (accounts, was_sleeping) = {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        if !store.state.accounts.iter().any(|a| a.id == account_id) {
            return Err("That account no longer exists.".to_string());
        }
        let was_sleeping = store
            .state
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .map(|a| a.sleeping)
            .unwrap_or(false);
        store.state.active_account_id = Some(account_id.clone());
        if let Some(account) = store.state.accounts.iter_mut().find(|a| a.id == account_id) {
            account.sleeping = false; // switching to it wakes it
            account.last_active_at = Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            );
        }
        store.save_state()?;
        (store.state.accounts.clone(), was_sleeping)
    };
    // The permanent webview should already exist; create it if an
    // earlier attempt failed, so switching doubles as a retry. If the
    // account's own route is not verified (e.g. it just woke up after
    // a restart while its proxy failed), (re)apply it instead.
    if let Some(account) = accounts.iter().find(|a| a.id == account_id) {
        let state = app.state::<AppState>();
        let allowed = account_traffic_allowed(&state, &account_id);
        if allowed {
            if app.get_webview(&account_label(&account_id)).is_none() {
                create_account_webview(&app, account)?;
            }
        } else if app.get_webview(&account_label(&account_id)).is_none()
            && !*state.locked.lock().unwrap()
        {
            request_account_route(&app, &account_id);
        }
    }
    {
        // Opening the account clears its done badge; waking starts
        // from unknown until the fresh page reports.
        let state = app.state::<AppState>();
        let mut radar = state.agent_radar.lock().unwrap();
        if was_sleeping {
            radar.forget(&account_id);
        } else {
            radar.mark_viewed(&account_id, now_secs());
        }
    }
    if was_sleeping {
        record_activity(&app, "account-wake", Some(&account_id), "");
    }
    show_active_account_webview(&app);
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Sleep/wake one account. Sleeping closes its webview so the OS
/// reclaims the memory; the isolated profile with the login session
/// stays on disk, so waking needs no sign-in again. Waking goes
/// through create_account_webview, i.e. the same forwarder route,
/// isolation init script, and fail-closed visibility as any account.
/// Sleeping the active account moves the view to the next awake
/// account when one exists.
#[tauri::command]
async fn set_account_sleeping(
    app: AppHandle,
    account_id: String,
    sleeping: bool,
) -> Result<Snapshot, String> {
    let (account, next_active) = {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        let Some(account) = store.state.accounts.iter_mut().find(|a| a.id == account_id) else {
            return Err("That account no longer exists.".to_string());
        };
        account.sleeping = sleeping;
        let account = account.clone();
        let mut next_active = None;
        if sleeping && store.state.active_account_id.as_deref() == Some(account_id.as_str()) {
            let next = store.state.accounts.iter().find(|a| !a.sleeping).cloned();
            if let Some(next) = next {
                store.state.active_account_id = Some(next.id.clone());
                next_active = Some(next);
            }
        }
        store.save_state()?;
        (account, next_active)
    };
    if sleeping {
        app.state::<AppState>()
            .agent_radar
            .lock()
            .unwrap()
            .forget(&account_id);
        record_activity(&app, "account-sleep", Some(&account_id), "");
        if let Some(webview) = app.get_webview(&account_label(&account_id)) {
            let _ = webview.close();
        }
        if let Some(next) = &next_active {
            if app.get_webview(&account_label(&next.id)).is_none() {
                create_account_webview(&app, next)?;
            }
        }
    } else {
        // Wake = open it: same path as switching to the account.
        return switch_account(app, account_id).await;
    }
    let _ = account;
    show_active_account_webview(&app);
    emit_state(&app);
    Ok(snapshot(&app))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CleanupReport {
    before_mb: Option<u64>,
    after_mb: Option<u64>,
    slept_accounts: usize,
}

/// Clear Cache Storage on every awake account page. Cookies, local
/// storage and the login session are deliberately untouched.
fn clear_page_caches(app: &AppHandle) {
    let accounts = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store.state.accounts.clone()
    };
    for account in accounts.iter().filter(|a| !a.sleeping) {
        if let Some(webview) = app.get_webview(&account_label(&account.id)) {
            let _ = webview.eval(
                "if (window.caches) { caches.keys().then(function (ks) {                  ks.forEach(function (k) { caches.delete(k); }); }); }",
            );
        }
    }
}

/// Clean up: sleep every non-active awake account (closing its
/// webview frees the renderer), clear page caches, and report the
/// process-tree RSS before/after honestly. The active account and
/// every login session stay exactly as they were.
#[tauri::command]
async fn clean_up(app: AppHandle) -> Result<CleanupReport, String> {
    let before = memory::process_tree_rss_bytes();
    let slept_ids: Vec<String> = {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        let active = store.state.active_account_id.clone();
        let mut slept = Vec::new();
        for account in store.state.accounts.iter_mut() {
            if !account.sleeping && Some(&account.id) != active.as_ref() {
                account.sleeping = true;
                slept.push(account.id.clone());
            }
        }
        if !slept.is_empty() {
            store.save_state()?;
        }
        slept
    };
    for id in &slept_ids {
        app.state::<AppState>()
            .agent_radar
            .lock()
            .unwrap()
            .forget(id);
        record_activity(&app, "account-sleep", Some(id), "");
        if let Some(webview) = app.get_webview(&account_label(id)) {
            let _ = webview.close();
        }
    }
    clear_page_caches(&app);
    show_active_account_webview(&app);
    emit_state(&app);
    // Give the OS a moment to reclaim renderer processes before
    // measuring, or the after number is meaningless. (Off the
    // async executor: a blocking sleep here stalls other commands.)
    let after = tauri::async_runtime::spawn_blocking(|| {
        std::thread::sleep(std::time::Duration::from_millis(900));
        memory::process_tree_rss_bytes()
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(CleanupReport {
        before_mb: before.map(|b| b / (1024 * 1024)),
        after_mb: after.map(|b| b / (1024 * 1024)),
        slept_accounts: slept_ids.len(),
    })
}

#[tauri::command]
async fn rename_account(
    app: AppHandle,
    account_id: String,
    name: String,
) -> Result<Snapshot, String> {
    let state = app.state::<AppState>();
    let mut store = state.store.lock().unwrap();
    let Some(account) = store.state.accounts.iter_mut().find(|a| a.id == account_id) else {
        return Err("That account no longer exists.".to_string());
    };
    account.name = store::sanitize_name(&name, "Account");
    store.save_state()?;
    drop(store);
    emit_state(&app);
    Ok(snapshot(&app))
}

#[tauri::command]
async fn delete_account(app: AppHandle, account_id: String) -> Result<Snapshot, String> {
    let (removed, next_active) = {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        let Some(index) = store.state.accounts.iter().position(|a| a.id == account_id) else {
            return Err("That account no longer exists.".to_string());
        };
        let removed = store.state.accounts.remove(index);
        store
            .state
            .media_permissions
            .retain(|p| p.account_id != account_id);
        let _ = store.vault_remove(&cookie::vault_key(&account_id));
        let _ = store.vault_remove(&store::proxy_password_key(&account_id));
        let was_active = store.state.active_account_id.as_deref() == Some(account_id.as_str());
        if was_active {
            // Prefer an awake account; deleting one account must
            // not wake a sleeping one (renderer + page reload the
            // user deliberately avoided).
            store.state.active_account_id = store
                .state
                .accounts
                .iter()
                .find(|a| !a.sleeping)
                .or_else(|| store.state.accounts.first())
                .map(|a| a.id.clone());
        }
        // Only switch when the deleted account was active: switching
        // to the (possibly sleeping) active account woke it.
        let next = if was_active {
            store.state.active_account_id.clone()
        } else {
            None
        };
        store.save_state()?;
        (removed, next)
    };
    if let Some(webview) = app.get_webview(&account_label(&account_id)) {
        let _ = webview.close();
    }
    #[cfg(not(target_os = "macos"))]
    let _ = &removed;
    // Delete the isolated browser profile data. macOS uses
    // WKWebsiteDataStore identifiers; Windows/Linux use per-account
    // data directories (Windows too, since each account has its own
    // proxy and therefore its own WebView2 environment).
    #[cfg(target_os = "macos")]
    {
        let _ = app.remove_profile(profile_bytes(&removed)).await;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let state = app.state::<AppState>();
        let dir = {
            let store = state.store.lock().unwrap();
            store.account_data_dir(&account_id)
        };
        let _ = std::fs::remove_dir_all(dir);
    }
    {
        let state = app.state::<AppState>();
        if let Err(e) = sync_route_entries(&state) {
            toast(&app, &format!("Route cleanup failed: {e}"));
        }
    }
    close_auth_popups(&app);
    app.state::<AppState>()
        .agent_radar
        .lock()
        .unwrap()
        .forget(&account_id);
    record_activity(&app, "account-deleted", Some(&account_id), "");
    if let Some(next) = next_active {
        let sleeping = {
            let state = app.state::<AppState>();
            let store = state.store.lock().unwrap();
            store
                .state
                .accounts
                .iter()
                .find(|a| a.id == next)
                .map(|a| a.sleeping)
                .unwrap_or(false)
        };
        if sleeping {
            hide_account_webviews(&app);
        } else {
            let _ = switch_account(app.clone(), next).await;
        }
    }
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Hide account webviews while a shell modal is open (they are native
/// views layered above the shell and would cover the modal), restore the
/// active account when it closes.
#[tauri::command]
async fn set_modal_open(app: AppHandle, open: bool) -> Result<(), String> {
    {
        let state = app.state::<AppState>();
        *state.modal_open.lock().unwrap() = open;
    }
    // show_active respects both modal state and route phase.
    show_active_account_webview(&app);
    Ok(())
}

// ------------------------------------------------- account e-mail /
// layout / profile-data cleanup

/// Set, pause, or delete an account's sign-in e-mail. Only the
/// e-mail field is ever autofilled; no Muse password is stored.
#[tauri::command]
async fn set_account_email(
    app: AppHandle,
    account_id: String,
    email: Option<String>,
    autofill: bool,
) -> Result<Snapshot, String> {
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        let lang = ui_lang(&store);
        let cleaned = email
            .map(|e| e.trim().to_string())
            .filter(|e| !e.is_empty());
        if let Some(email) = &cleaned {
            if !autofill::valid_email(email) {
                return Err(if lang == "id" {
                    "Alamat email itu sepertinya belum benar. Cek lagi, contoh: nama@example.com."
                        .to_string()
                } else {
                    "That e-mail address does not look right. Check it, e.g. name@example.com."
                        .to_string()
                });
            }
        }
        let Some(account) = store.state.accounts.iter_mut().find(|a| a.id == account_id) else {
            return Err("That account no longer exists.".to_string());
        };
        account.email = cleaned;
        account.email_autofill = autofill;
        store.save_state()?;
    }
    refresh_autofill(&app);
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Delete one account's isolated browser profile data (cookies,
/// storage, cache) while keeping the account itself. The account
/// will need to sign in again. Confirmation is the caller's job and
/// must say exactly that.
#[tauri::command]
async fn clear_account_data(app: AppHandle, account_id: String) -> Result<Snapshot, String> {
    let account = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store
            .state
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| "That account no longer exists.".to_string())?
    };
    if let Some(webview) = app.get_webview(&account_label(&account_id)) {
        let _ = webview.close();
    }
    close_auth_popups(&app);
    #[cfg(target_os = "macos")]
    {
        let _ = app.remove_profile(profile_bytes(&account)).await;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let dir = {
            let state = app.state::<AppState>();
            let store = state.store.lock().unwrap();
            store.account_data_dir(&account_id)
        };
        let _ = std::fs::remove_dir_all(dir);
    }
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        if let Some(stored) = store.state.accounts.iter_mut().find(|a| a.id == account_id) {
            stored.last_url = None;
        }
        store.save_state()?;
    }
    // Recreate the permanent webview with a clean profile. It stays
    // hidden while its own route is blocked or a modal is open.
    {
        let state = app.state::<AppState>();
        if account_traffic_allowed(&state, &account.id) {
            create_account_webview(&app, &account)?;
        }
    }
    show_active_account_webview(&app);
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Remember "Skip this version" for the update card. The next newer
/// release is offered again; a manual check always shows its result.
#[tauri::command]
async fn skip_update_version(app: AppHandle, version: String) -> Result<Snapshot, String> {
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        store.state.skipped_update_version = update::parse_version(&version)
            .map(|_| version.trim().trim_start_matches('v').to_string());
        store.save_state()?;
    }
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Frontend-reported startup/panel failure: persist it to
/// startup-error.txt so the user has a file to attach to a report.
#[tauri::command]
async fn report_startup_error(app: AppHandle, stage: String, error: String) -> Result<(), String> {
    let state = app.state::<AppState>();
    let store = state.store.lock().unwrap();
    let stage: String = stage.chars().take(80).collect();
    let error: String = error.chars().take(500).collect();
    diag::write_startup_error(store.data_dir(), env!("CARGO_PKG_VERSION"), &stage, &error);
    Ok(())
}

// ------------------------------------------------- session cookie
// import (user's own cookie, encrypted, per account)

/// Cookie operations need the account's webview; a sleeping account
/// has none by design. Fail before touching the vault, with the
/// remedy named, instead of storing/removing and then erroring (or
/// claiming removal while the profile cookie survives).
fn ensure_account_awake(app: &AppHandle, account_id: &str) -> Result<(), String> {
    let state = app.state::<AppState>();
    let store = state.store.lock().unwrap();
    match store.state.accounts.iter().find(|a| a.id == account_id) {
        None => Err("That account no longer exists.".to_string()),
        Some(account) if account.sleeping => Err(
            "That account is asleep. Wake it first (click it in the sidebar), then try again."
                .to_string(),
        ),
        Some(_) => Ok(()),
    }
}

fn apply_cookies_to_webview(
    app: &AppHandle,
    account_id: &str,
    cookies: &[cookie::StoredCookie],
) -> Result<(), String> {
    // Re-validate at injection time: stored cookies can arrive via
    // backup import, bypassing the paste parser's muse.ai guard.
    cookie::validate_stored(cookies)?;
    let webview = app.get_webview(&account_label(account_id)).ok_or_else(|| {
        "That account view is not ready yet. Open the account once, then try again.".to_string()
    })?;
    for stored in cookies {
        let cookie =
            tauri::webview::cookie::Cookie::build((stored.name.clone(), stored.value.clone()))
                .domain(stored.domain.clone())
                .path(stored.path.clone())
                .secure(true)
                .http_only(true)
                .same_site(tauri::webview::cookie::SameSite::Lax)
                .build();
        webview
            .set_cookie(cookie)
            .map_err(|e| format!("Could not set the cookie in that account: {e}"))?;
    }
    Ok(())
}

/// Import a pasted Muse session cookie for one account: stored
/// encrypted in the vault, injected into that account's webview
/// only, then the page reloads so the session takes effect.
#[tauri::command]
async fn import_cookie(
    app: AppHandle,
    account_id: String,
    paste: String,
) -> Result<Snapshot, String> {
    ensure_account_awake(&app, &account_id)?;
    let (cookies, lang) = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        (
            cookie::parse_cookie_paste(&paste, ui_lang(&store))?,
            ui_lang(&store),
        )
    };
    let _ = lang;
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        let text = serde_json::to_string(&cookies).map_err(|e| e.to_string())?;
        store.vault_put(&cookie::vault_key(&account_id), &text)?;
    }
    // Make sure the permanent webview exists before injecting.
    let account = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store
            .state
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
    };
    if let Some(account) = account {
        create_account_webview(&app, &account)?;
    }
    apply_cookies_to_webview(&app, &account_id, &cookies)?;
    if account_traffic_allowed(&app.state::<AppState>(), &account_id) {
        if let Some(webview) = app.get_webview(&account_label(&account_id)) {
            let _ = webview.navigate(Url::parse(&home_url()).unwrap());
        }
    }
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Re-apply the stored cookie (e.g. after clearing profile data).
/// Never happens automatically: signing out in the page must stick
/// until the user explicitly re-applies.
#[tauri::command]
async fn apply_stored_cookie(app: AppHandle, account_id: String) -> Result<Snapshot, String> {
    ensure_account_awake(&app, &account_id)?;
    let cookies: Vec<cookie::StoredCookie> = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        match store.vault_get(&cookie::vault_key(&account_id)) {
            Ok(Some(text)) => serde_json::from_str(&text).map_err(|_| {
                "The stored cookie is damaged. Remove it and import again.".to_string()
            })?,
            _ => return Err("No cookie is stored for this account.".to_string()),
        }
    };
    apply_cookies_to_webview(&app, &account_id, &cookies)?;
    if account_traffic_allowed(&app.state::<AppState>(), &account_id) {
        if let Some(webview) = app.get_webview(&account_label(&account_id)) {
            let _ = webview.navigate(Url::parse(&home_url()).unwrap());
        }
    }
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Delete the stored cookie copy and the cookies themselves from
/// that account's webview.
#[tauri::command]
async fn remove_stored_cookie(app: AppHandle, account_id: String) -> Result<Snapshot, String> {
    ensure_account_awake(&app, &account_id)?;
    let cookies: Vec<cookie::StoredCookie> = {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        let cookies = match store.vault_get(&cookie::vault_key(&account_id)) {
            Ok(Some(text)) => serde_json::from_str(&text).unwrap_or_default(),
            _ => Vec::new(),
        };
        store.vault_remove(&cookie::vault_key(&account_id))?;
        cookies
    };
    if let Some(webview) = app.get_webview(&account_label(&account_id)) {
        for stored in &cookies {
            let cookie = tauri::webview::cookie::Cookie::build((stored.name.clone(), ""))
                .domain(stored.domain.clone())
                .path(stored.path.clone())
                .build();
            let _ = webview.delete_cookie(cookie);
        }
    }
    emit_state(&app);
    Ok(snapshot(&app))
}

// ------------------------------------------------- download folder /
// notifications

#[tauri::command]
async fn pick_download_dir(app: AppHandle) -> Result<Option<String>, String> {
    let (tx, rx) = std::sync::mpsc::channel::<Option<String>>();
    let mut builder = app.dialog().file().set_title("Choose the download folder");
    if let Some(window) = app.get_window("main") {
        builder = builder.set_parent(&window);
    }
    builder.pick_folder(move |folder| {
        let path = folder
            .and_then(|f| f.into_path().ok())
            .map(|p| p.to_string_lossy().to_string());
        let _ = tx.send(path);
    });
    tauri::async_runtime::spawn_blocking(move || rx.recv().unwrap_or(None))
        .await
        .map_err(|e| format!("Folder picker failed: {e}"))
}

#[tauri::command]
async fn set_download_dir(app: AppHandle, path: Option<String>) -> Result<Snapshot, String> {
    // Validate now, not at download time: an unusable folder used
    // to be accepted, shown in settings, then silently bypassed.
    if let Some(path) = path.as_deref().filter(|p| !p.trim().is_empty()) {
        let dir = std::path::Path::new(path);
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("That folder cannot be used for downloads: {e}"))?;
        if !dir.is_dir() {
            return Err("That path is not a folder.".to_string());
        }
    }
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        store.state.download_dir = path.filter(|p| !p.trim().is_empty());
        store.save_state()?;
    }
    emit_state(&app);
    Ok(snapshot(&app))
}

#[tauri::command]
async fn set_notification_settings(
    app: AppHandle,
    enabled: bool,
    sound: bool,
) -> Result<Snapshot, String> {
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        store.state.notifications_enabled = enabled;
        store.state.notification_sound = sound;
        store.save_state()?;
    }
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Frontend-originated app-event notification (update available).
/// Title/body are app strings, never chat content.
#[tauri::command]
async fn send_notification(app: AppHandle, title: String, body: String) -> Result<(), String> {
    let title: String = title.chars().take(80).collect();
    let body: String = body.chars().take(200).collect();
    notify(&app, &title, &body);
    Ok(())
}

#[tauri::command]
async fn set_theme(app: AppHandle, theme: String) -> Result<Snapshot, String> {
    let state = app.state::<AppState>();
    let mut store = state.store.lock().unwrap();
    store.state.theme = match theme.as_str() {
        "light" | "dark" => theme,
        _ => "auto".to_string(),
    };
    store.save_state()?;
    drop(store);
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Clamp account-webview bounds inside the window and below/right of
/// the shell chrome. The frontend reports the placeholder rect in CSS
/// pixels; if the shell viewport ever disagrees with the visible
/// window (DPI change, maximize/restore race), an unclamped rect
/// makes the native account view cover the toolbar — nav buttons
/// look dead because clicks land on the page — or extend past the
/// window edge, clipping the Muse composer. Clamping in Rust makes
/// both impossible regardless of what the frontend measured.
fn clamp_bounds(x: f64, y: f64, width: f64, height: f64, inner_w: f64, inner_h: f64) -> Bounds {
    // Non-finite input (a frontend measuring bug) must not poison
    // the stored bounds with NaN for every later show/create.
    let finite = |value: f64, fallback: f64| {
        if value.is_finite() {
            value
        } else {
            fallback
        }
    };
    let (x, y, width, height) = (
        finite(x, SIDEBAR_WIDTH),
        finite(y, TOPBAR_HEIGHT),
        finite(width, 960.0),
        finite(height, 747.0),
    );
    let inner_w = finite(inner_w, 1280.0);
    let inner_h = finite(inner_h, 800.0);
    // x may legitimately be the rail width alone: a collapsed
    // column (wide) or a closed drawer (narrow) leaves only the
    // 44px rail beside the page. The top bar (y) and the status
    // strip (bottom) stay protected, plus the window edges.
    let x = x.clamp(0.0, (inner_w - 50.0).max(0.0));
    let y = y.clamp(TOPBAR_HEIGHT, (inner_h - 50.0).max(TOPBAR_HEIGHT));
    Bounds {
        x,
        y,
        width: width.clamp(50.0, (inner_w - x).max(50.0)),
        height: height.clamp(50.0, (inner_h - y - STATUS_STRIP_HEIGHT).max(50.0)),
    }
}

#[tauri::command]
async fn set_ui_language(app: AppHandle, language: String) -> Result<Snapshot, String> {
    let state = app.state::<AppState>();
    let mut store = state.store.lock().unwrap();
    store.state.ui_language = Some(match language.as_str() {
        "id" => "id".to_string(),
        _ => "en".to_string(),
    });
    store.save_state()?;
    drop(store);
    emit_state(&app);
    Ok(snapshot(&app))
}

#[tauri::command]
async fn set_sidebar_open(app: AppHandle, open: bool) -> Result<Snapshot, String> {
    let state = app.state::<AppState>();
    let mut store = state.store.lock().unwrap();
    store.state.sidebar_open = open;
    store.save_state()?;
    drop(store);
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Pin/unpin one account (pinned accounts sort first in the
/// shell; stored order is untouched).
#[tauri::command]
async fn set_account_pinned(
    app: AppHandle,
    account_id: String,
    pinned: bool,
) -> Result<Snapshot, String> {
    let state = app.state::<AppState>();
    let mut store = state.store.lock().unwrap();
    store.state.set_account_pinned(&account_id, pinned)?;
    store.save_state()?;
    drop(store);
    emit_state(&app);
    Ok(snapshot(&app))
}

#[tauri::command]
async fn complete_onboarding(app: AppHandle, tour_done: bool) -> Result<Snapshot, String> {
    let state = app.state::<AppState>();
    let mut store = state.store.lock().unwrap();
    store.state.onboarded = Some(true);
    store.state.tour_done = tour_done;
    store.save_state()?;
    drop(store);
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Record that the "What's new" tour for `version` was dismissed
/// (Skip or Done), so it never shows again for that version. Only
/// plain dotted versions are accepted; anything else is ignored
/// rather than stored.
#[tauri::command]
async fn mark_whats_new_seen(app: AppHandle, version: String) -> Result<Snapshot, String> {
    let valid = !version.is_empty()
        && version.len() <= 16
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    if valid {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        store.state.whats_new_seen_version = Some(version);
        store.save_state()?;
        drop(store);
        emit_state(&app);
    }
    Ok(snapshot(&app))
}

#[tauri::command]
async fn set_view_bounds(
    app: AppHandle,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
) -> Result<(), String> {
    let (inner_w, inner_h) = app
        .get_window("main")
        .and_then(|w| {
            let size = w.inner_size().ok()?;
            let scale = w.scale_factor().unwrap_or(1.0);
            Some((size.width as f64 / scale, size.height as f64 / scale))
        })
        .unwrap_or((1280.0, 800.0));
    let bounds = clamp_bounds(x, y, width, height, inner_w, inner_h);
    {
        let state = app.state::<AppState>();
        *state.bounds.lock().unwrap() = bounds;
    }
    let active_id = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store.state.active_account_id.clone()
    };
    if let Some(active_id) = active_id {
        if let Some(webview) = app.get_webview(&account_label(&active_id)) {
            let _ = webview.set_position(LogicalPosition::new(bounds.x, bounds.y));
            let _ = webview.set_size(LogicalSize::new(bounds.width, bounds.height));
        }
    }
    Ok(())
}

#[tauri::command]
async fn nav_action(app: AppHandle, action: String) -> Result<(), String> {
    let (active_account, traffic_allowed) = {
        let state = app.state::<AppState>();
        let locked = *state.locked.lock().unwrap();
        let store = state.store.lock().unwrap();
        let active = store
            .state
            .active_account_id
            .as_ref()
            .and_then(|id| store.state.accounts.iter().find(|a| &a.id == id).cloned());
        let traffic_allowed = active
            .as_ref()
            .map(|a| account_traffic_allowed(&state, &a.id) && !locked)
            .unwrap_or(false);
        (active, traffic_allowed)
    };
    let Some(account) = active_account else {
        return Err("No account is selected yet.".to_string());
    };
    if !traffic_allowed {
        return Err(
            "Account pages are blocked until the route is verified. Use Try again or Use Direct."
                .to_string(),
        );
    }
    // Retry creation if the permanent webview is missing, and surface
    // the real error instead of silently doing nothing.
    create_account_webview(&app, &account)?;
    show_active_account_webview(&app);
    let webview = app
        .get_webview(&account_label(&account.id))
        .ok_or_else(|| "The account view is not ready yet. Try again in a moment.".to_string())?;
    match action.as_str() {
        "back" => {
            webview
                .eval("history.back()")
                .map_err(|e| format!("Could not go back: {e}"))?;
        }
        "forward" => {
            webview
                .eval("history.forward()")
                .map_err(|e| format!("Could not go forward: {e}"))?;
        }
        "reload" => {
            // Native reload first. If the webview reports an error,
            // fall back to a JS reload; if that also fails, navigate
            // to the current URL. A reload click must never silently
            // do nothing (field report, Windows v0.1.3) — and the
            // toast makes the action visible even when the SPA
            // restores the same-looking page.
            if webview.reload().is_err() && webview.eval("location.reload()").is_err() {
                let url = webview
                    .url()
                    .unwrap_or_else(|_| Url::parse(&home_url()).unwrap());
                webview
                    .navigate(url)
                    .map_err(|e| format!("Could not reload the account page: {e}"))?;
            }
            toast(&app, "Reloading the account page…");
        }
        "home" => {
            webview
                .navigate(Url::parse(&home_url()).unwrap())
                .map_err(|e| format!("Could not open muse.ai: {e}"))?;
        }
        _ => {}
    }
    Ok(())
}

#[tauri::command]
async fn set_isolation(
    app: AppHandle,
    settings: isolation::IsolationSettings,
) -> Result<Snapshot, String> {
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        store.state.isolation = settings.sanitized();
        store.save_state()?;
    }
    // Apply immediately: push the new config into loaded pages and
    // reload so Intl/Date/navigator present the new values.
    refresh_isolation(&app, true);
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Record the user's answer to a microphone/camera prompt.
/// `decision`: "once" (memory-only grant for a few minutes, so the
/// retried voice click works), "always", or "block" (both stored).
#[tauri::command]
async fn set_media_permission(
    app: AppHandle,
    account_id: String,
    host: String,
    kind: String,
    decision: String,
) -> Result<Snapshot, String> {
    let host = media::sanitize_host(&host).ok_or("Invalid site host.")?;
    let test_loopback = test_home_active() && matches!(host.as_str(), "127.0.0.1" | "localhost");
    if !media::valid_kind(&kind) || (!media::host_may_prompt(&host) && !test_loopback) {
        return Err("That permission cannot be granted here.".to_string());
    }
    {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        if !store.state.accounts.iter().any(|a| a.id == account_id) {
            return Err("That account no longer exists.".to_string());
        }
    }
    match decision.as_str() {
        "once" => {
            let state = app.state::<AppState>();
            state.media_once.lock().unwrap().insert(
                (account_id.clone(), host.clone(), kind.clone()),
                std::time::Instant::now() + std::time::Duration::from_secs(300),
            );
            // A once grant overrides a stored block for its window;
            // remove the block so the script state matches.
            let mut store = state.store.lock().unwrap();
            if media::lookup(&store.state.media_permissions, &account_id, &host, &kind)
                == Some("block")
            {
                media::remove(
                    &mut store.state.media_permissions,
                    &account_id,
                    &host,
                    &kind,
                );
                store.save_state()?;
            }
        }
        "always" | "block" => {
            let state = app.state::<AppState>();
            let mut store = state.store.lock().unwrap();
            let stored = if decision == "always" {
                "allow"
            } else {
                "block"
            };
            if !media::upsert(
                &mut store.state.media_permissions,
                &account_id,
                &host,
                &kind,
                stored,
            ) {
                return Err("Could not store that permission.".to_string());
            }
            store.save_state()?;
        }
        _ => return Err("Unknown permission decision.".to_string()),
    }
    // Push the new script state (granted/denied/prompt) into pages
    // without reloading: the isolation script reads it live.
    refresh_isolation(&app, false);
    emit_state(&app);
    Ok(snapshot(&app))
}

/// Revoke a stored microphone/camera decision. The account page is
/// reloaded so a live capture track cannot outlive the revocation.
#[tauri::command]
async fn revoke_media_permission(
    app: AppHandle,
    account_id: String,
    host: String,
    kind: String,
) -> Result<Snapshot, String> {
    {
        let state = app.state::<AppState>();
        state
            .media_once
            .lock()
            .unwrap()
            .remove(&(account_id.clone(), host.clone(), kind.clone()));
        let mut store = state.store.lock().unwrap();
        media::remove(
            &mut store.state.media_permissions,
            &account_id,
            &host,
            &kind,
        );
        store.save_state()?;
    }
    refresh_isolation(&app, false);
    if let Some(webview) = app.get_webview(&account_label(&account_id)) {
        let _ = webview.reload();
    }
    emit_state(&app);
    Ok(snapshot(&app))
}

#[tauri::command]
async fn set_zoom(app: AppHandle, zoom: f64) -> Result<Snapshot, String> {
    // NaN survives clamp() and serializes as null, poisoning state.
    let zoom = if zoom.is_finite() {
        zoom.clamp(0.5, 1.5)
    } else {
        1.0
    };
    let accounts = {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        store.state.zoom = zoom;
        store.save_state()?;
        store.state.accounts.clone()
    };
    for account in &accounts {
        if let Some(webview) = app.get_webview(&account_label(&account.id)) {
            let _ = webview.set_zoom(zoom);
        }
    }
    emit_state(&app);
    Ok(snapshot(&app))
}

// ------------------------------------------------- app settings / lock /
// backup / update / leak test commands

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn lock_app(app: &AppHandle) {
    let state = app.state::<AppState>();
    let enabled = {
        let store = state.store.lock().unwrap();
        // Enabled without a hash (damaged/imported state) can never
        // be unlocked; do not strand the app in that state.
        store.state.lock_enabled && store.state.lock_hash.is_some()
    };
    if !enabled {
        return;
    }
    *state.locked.lock().unwrap() = true;
    // Every account's traffic is blocked while locked; unlock
    // re-verifies each account's own route before anything flows.
    for route in state.routes.lock().unwrap().values() {
        route.forwarder.set_mode(Upstream::Blocked);
    }
    hide_account_webviews(app);
    close_auth_popups(app);
    emit_state(app);
}

#[tauri::command]
async fn set_app_settings(
    app: AppHandle,
    check_updates: bool,
    close_to_tray: bool,
    auto_lock_minutes: u32,
) -> Result<Snapshot, String> {
    let auto_lock_minutes = match auto_lock_minutes {
        0 | 1 | 5 | 15 | 30 | 60 => auto_lock_minutes,
        _ => return Err("Unknown auto-lock interval.".to_string()),
    };
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        store.state.check_updates = check_updates;
        store.state.close_to_tray = close_to_tray;
        store.state.auto_lock_minutes = auto_lock_minutes;
        store.save_state()?;
    }
    emit_state(&app);
    Ok(snapshot(&app))
}

/// The lock hotkey (Ctrl+Alt+L) is the only global shortcut now that
/// the VPN toggle is gone.
fn register_hotkeys(app: &AppHandle) -> Result<(), String> {
    use tauri_plugin_global_shortcut::GlobalShortcutExt;
    let manager = app.global_shortcut();
    let _ = manager.unregister_all();
    manager
        .register("ctrl+alt+l")
        .map_err(|e| format!("Could not register the lock hotkey ctrl+alt+l: {e}"))
}

#[tauri::command]
async fn set_lock_password(
    app: AppHandle,
    new_password: Option<String>,
    current_password: Option<String>,
) -> Result<Snapshot, String> {
    let state = app.state::<AppState>();
    let mut store = state.store.lock().unwrap();
    if store.state.lock_enabled {
        let current = current_password.unwrap_or_default();
        let hash = store.state.lock_hash.clone().unwrap_or_default();
        if !lock::verify_password(&current, &hash) {
            return Err("Current lock password is wrong.".to_string());
        }
    }
    let disabling = new_password.is_none();
    match new_password {
        Some(password) => {
            store.state.lock_hash = Some(lock::hash_password(&password)?);
            store.state.lock_enabled = true;
        }
        None => {
            store.state.lock_enabled = false;
            store.state.lock_hash = None;
            store.state.auto_lock_minutes = 0;
        }
    }
    store.save_state()?;
    let account_ids: Vec<String> = store.state.accounts.iter().map(|a| a.id.clone()).collect();
    drop(store);
    if disabling && *state.locked.lock().unwrap() {
        // Disabling required the current password above, so it is
        // an authenticated unlock too. Without this the app stayed
        // locked with no hash left to verify against — permanently.
        *state.locked.lock().unwrap() = false;
        *state.last_activity.lock().unwrap() = std::time::Instant::now();
        emit_state(&app);
        for id in account_ids {
            request_account_route(&app, &id);
        }
        return Ok(snapshot(&app));
    }
    emit_state(&app);
    Ok(snapshot(&app))
}

#[tauri::command]
async fn unlock_app(app: AppHandle, password: String) -> Result<Snapshot, String> {
    // One unlock attempt at a time: concurrent calls used to all
    // pass the lockout check before any of them recorded a failure,
    // defeating the escalating delay (and stacking Argon2 work).
    static UNLOCK_IN_PROGRESS: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    if UNLOCK_IN_PROGRESS
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("An unlock attempt is already in progress. Wait a moment.".to_string());
    }
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            UNLOCK_IN_PROGRESS.store(false, Ordering::SeqCst);
        }
    }
    let _guard = Guard;

    let state = app.state::<AppState>();
    if !*state.locked.lock().unwrap() {
        // Already unlocked (double submit): do not churn the route.
        return Ok(snapshot(&app));
    }
    if let Some(until) = *state.lockout_until.lock().unwrap() {
        if std::time::Instant::now() < until {
            let secs = until.duration_since(std::time::Instant::now()).as_secs() + 1;
            return Err(format!(
                "Too many wrong attempts. Wait {secs}s and try again."
            ));
        }
    }
    let hash = {
        let store = state.store.lock().unwrap();
        store.state.lock_hash.clone().unwrap_or_default()
    };
    // Argon2 is deliberately expensive; keep it off the async
    // executor threads.
    let verified =
        tauri::async_runtime::spawn_blocking(move || lock::verify_password(&password, &hash))
            .await
            .map_err(|e| e.to_string())?;
    if !verified {
        let attempts = {
            let mut guard = state.lock_attempts.lock().unwrap();
            *guard += 1;
            *guard
        };
        let delay = lock::lockout_delay_secs(attempts);
        *state.lockout_until.lock().unwrap() =
            Some(std::time::Instant::now() + std::time::Duration::from_secs(delay));
        return Err(format!("Wrong password. Next try in {delay}s."));
    }
    *state.lock_attempts.lock().unwrap() = 0;
    *state.lockout_until.lock().unwrap() = None;
    *state.locked.lock().unwrap() = false;
    *state.last_activity.lock().unwrap() = std::time::Instant::now();
    emit_state(&app);
    // Re-verify every account's own route before any traffic flows.
    let account_ids: Vec<String> = {
        let store = state.store.lock().unwrap();
        store.state.accounts.iter().map(|a| a.id.clone()).collect()
    };
    for id in account_ids {
        request_account_route(&app, &id);
    }
    Ok(snapshot(&app))
}

#[tauri::command]
async fn lock_now(app: AppHandle) -> Result<Snapshot, String> {
    lock_app(&app);
    Ok(snapshot(&app))
}

#[tauri::command]
async fn note_activity(app: AppHandle) -> Result<(), String> {
    let state = app.state::<AppState>();
    *state.last_activity.lock().unwrap() = std::time::Instant::now();
    Ok(())
}

/// Forgot the lock password: wipe app data. There is no recovery —
/// VPN profiles and accounts are forgotten and must be re-imported /
/// signed in again. The UI warns loudly before calling this.
#[tauri::command]
async fn reset_app_data(app: AppHandle) -> Result<Snapshot, String> {
    let old_accounts = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store.state.accounts.clone()
    };
    for account in &old_accounts {
        if let Some(webview) = app.get_webview(&account_label(&account.id)) {
            let _ = webview.close();
        }
        #[cfg(target_os = "macos")]
        {
            let _ = app.remove_profile(profile_bytes(account)).await;
        }
        #[cfg(not(target_os = "macos"))]
        {
            let state = app.state::<AppState>();
            let dir = {
                let store = state.store.lock().unwrap();
                store.account_data_dir(&account.id)
            };
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        store.reset()?;
        let account = Account {
            id: uuid::Uuid::new_v4().to_string(),
            name: "Account 1".to_string(),
            profile_id: uuid::Uuid::new_v4().to_string(),
            last_url: None,
            email: None,
            email_autofill: true,
            last_active_at: None,
            sleeping: false,
            pinned: false,
            proxy: None,
            pool_index: None,
        };
        store.state.active_account_id = Some(account.id.clone());
        store.state.accounts.push(account);
        store.save_state()?;
    }
    *app.state::<AppState>().locked.lock().unwrap() = false;
    app.state::<AppState>().agent_radar.lock().unwrap().clear();
    close_auth_popups(&app);
    emit_state(&app);
    // Fresh state: prune the old route entries, create the fresh
    // account's route, then verify it (Direct, no proxy) — the webview
    // is created by the route apply once traffic is allowed.
    let new_id = {
        let state = app.state::<AppState>();
        if let Err(e) = sync_route_entries(&state) {
            toast(&app, &format!("Route start failed: {e}"));
        }
        let store = state.store.lock().unwrap();
        store.state.active_account_id.clone()
    };
    if let Some(id) = new_id {
        request_account_route(&app, &id);
    }
    Ok(snapshot(&app))
}

/// Download & install the newest release in-app: verified against
/// the release SHA256SUMS.txt before anything runs, then the
/// platform installer takes over and the app exits so it can be
/// replaced (the helper relaunches Muse Deck afterwards).
#[tauri::command]
async fn install_update(app: AppHandle) -> Result<(), String> {
    // One install at a time: concurrent clicks used to race two
    // downloads into the same temp file and launch two installers.
    static INSTALL_IN_PROGRESS: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    if INSTALL_IN_PROGRESS
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("An update install is already in progress.".to_string());
    }
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            INSTALL_IN_PROGRESS.store(false, Ordering::SeqCst);
        }
    }
    let _guard = Guard;
    let package = tauri::async_runtime::spawn_blocking(|| {
        update::download_verified_update(env!("CARGO_PKG_VERSION"))
    })
    .await
    .map_err(|e| e.to_string())??;
    update::launch_installer(&package)?;
    app.exit(0);
    Ok(())
}

#[tauri::command]
async fn check_update(app: AppHandle, manual: bool) -> Result<Option<update::UpdateInfo>, String> {
    let (enabled, skipped) = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        (
            store.state.check_updates,
            store.state.skipped_update_version.clone(),
        )
    };
    if !manual && !enabled {
        return Ok(None);
    }
    let result = tauri::async_runtime::spawn_blocking(|| {
        update::check_for_update(env!("CARGO_PKG_VERSION"))
    })
    .await
    .map_err(|e| e.to_string())?;
    match result {
        Ok(info) => {
            // "Skip this version": automatic checks stay quiet for
            // exactly that release; a manual check still shows it,
            // and any newer release is offered again.
            if let Some(info) = &info {
                if !update::should_offer(&info.latest_version, skipped.as_deref(), manual) {
                    return Ok(None);
                }
                // Log each found version once, not on every
                // startup check. Detail is the version only.
                let already_logged = {
                    let state = app.state::<AppState>();
                    let store = state.store.lock().unwrap();
                    store
                        .state
                        .activity
                        .iter()
                        .rev()
                        .find(|entry| entry.kind == "update-found")
                        .map(|entry| entry.detail == info.latest_version)
                        .unwrap_or(false)
                };
                if !already_logged {
                    record_activity(&app, "update-found", None, &info.latest_version);
                    emit_state(&app);
                }
            }
            Ok(info)
        }
        Err(e) => {
            if manual {
                Err(e)
            } else {
                Ok(None) // silent on startup
            }
        }
    }
}

#[tauri::command]
async fn open_leak_test(app: AppHandle) -> Result<Snapshot, String> {
    let state = app.state::<AppState>();
    if *state.locked.lock().unwrap() {
        return Err("Unlock Muse Deck first.".to_string());
    }
    let active_id = {
        let store = state.store.lock().unwrap();
        store.state.active_account_id.clone()
    };
    let Some(active_id) = active_id else {
        return Err("No account is selected yet.".to_string());
    };
    if !account_traffic_allowed(&state, &active_id) {
        return Err(
            "This account's route is blocked right now, so the leak test page cannot load either (fail-closed). Fix its proxy or clear the proxy first."
                .to_string(),
        );
    }
    // The leak test runs through this account's own forwarder, so the
    // loopback test server is (re)started for its proxy URL each time.
    let forwarder_url = forwarder_url_for(&state, &active_id)
        .ok_or_else(|| "This account has no route yet.".to_string())?;
    let port = leak::start_server(forwarder_url)?;
    *state.leak_port.lock().unwrap() = port;
    let (route_kind, direct_ip, expected_tz) = {
        let store = state.store.lock().unwrap();
        let eff = current_effective_for(&store, &active_id);
        let kind = store
            .state
            .accounts
            .iter()
            .find(|a| a.id == active_id)
            .map(|a| if a.proxy.is_some() { "proxy" } else { "direct" })
            .unwrap_or("direct");
        (
            kind,
            state.direct_ip.lock().unwrap().clone().unwrap_or_default(),
            eff.timezone.unwrap_or_default(),
        )
    };
    let account = {
        let store = state.store.lock().unwrap();
        store
            .state
            .accounts
            .iter()
            .find(|a| a.id == active_id)
            .cloned()
    };
    if let Some(account) = account {
        if account.sleeping {
            // The leak test runs in the active account page; wake
            // it explicitly instead of failing on a missing webview.
            switch_account(app.clone(), account.id.clone()).await?;
        } else if app.get_webview(&account_label(&active_id)).is_none()
            && account_traffic_allowed(&state, &active_id)
        {
            create_account_webview(&app, &account)?;
        }
    }
    show_active_account_webview(&app);
    let url = format!(
        "http://127.0.0.1:{}/leak?route={}&directIp={}&expectedTz={}",
        port,
        proxy::percent_encode(route_kind),
        proxy::percent_encode(&direct_ip),
        proxy::percent_encode(&expected_tz)
    );
    let webview = app
        .get_webview(&account_label(&active_id))
        .ok_or_else(|| "The account view is not ready yet.".to_string())?;
    webview
        .navigate(Url::parse(&url).map_err(|e| e.to_string())?)
        .map_err(|e| format!("Could not open the leak test: {e}"))?;
    // The isolation config lives in per-origin localStorage, and the
    // leak page is a fresh loopback origin that has never received it.
    // Push the current config into the page and reload once so the
    // values it measures are the ones muse.ai would see.
    {
        let app_thread = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(1200));
            let state = app_thread.state::<AppState>();
            if *state.locked.lock().unwrap() {
                return;
            }
            let script = {
                let store = state.store.lock().unwrap();
                isolation::update_script(&current_effective_for(&store, &active_id))
            };
            if let Some(webview) = app_thread.get_webview(&account_label(&active_id)) {
                let on_leak_page = webview.url().map(|u| u.path() == "/leak").unwrap_or(false);
                if on_leak_page {
                    let _ = webview.eval(&script);
                    let _ = webview.reload();
                }
            }
        });
    }
    toast(
        &app,
        "Leak test opened in the account pane. Use Back to return to Muse.",
    );
    Ok(snapshot(&app))
}

#[tauri::command]
async fn export_backup(app: AppHandle, password: String) -> Result<Snapshot, String> {
    let (payload, skipped) = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        let (entries, skipped) = store.export_vault_entries();
        let mut state_copy = store.state.clone();
        // Never export the lock hash: a backup must not become a way
        // to carry (or crack offline) the app-lock credential.
        state_copy.lock_enabled = false;
        state_copy.lock_hash = None;
        (
            backup::BackupPayload {
                state: state_copy,
                vault_entries: entries,
            },
            skipped,
        )
    };
    let text = backup::encrypt_backup(&payload, &password)?;
    let (tx, rx) = std::sync::mpsc::channel::<Option<String>>();
    let mut builder = app
        .dialog()
        .file()
        .set_title("Save encrypted Muse Deck backup")
        .set_file_name("muse-deck-backup.json")
        .add_filter("Muse Deck backup", &["json"]);
    if let Some(window) = app.get_window("main") {
        builder = builder.set_parent(&window);
    }
    builder.save_file(move |file| {
        let path = file
            .and_then(|f| f.into_path().ok())
            .map(|p| p.to_string_lossy().to_string());
        let _ = tx.send(path);
    });
    let path = tauri::async_runtime::spawn_blocking(move || rx.recv().unwrap_or(None))
        .await
        .map_err(|e| e.to_string())?;
    let Some(path) = path else {
        return Err("Export cancelled.".to_string());
    };
    std::fs::write(&path, text).map_err(|e| format!("Could not write the backup: {e}"))?;
    if skipped > 0 {
        toast(
            &app,
            &format!("Backup saved. Note: {skipped} stored item(s) could not be decrypted and were left out (re-import them first)."),
        );
    } else {
        toast(
            &app,
            "Encrypted backup saved. Muse sign-in sessions are not included.",
        );
    }
    Ok(snapshot(&app))
}

#[tauri::command]
async fn import_backup(app: AppHandle, password: String) -> Result<Snapshot, String> {
    let (tx, rx) = std::sync::mpsc::channel::<Option<String>>();
    let mut builder = app
        .dialog()
        .file()
        .set_title("Choose a Muse Deck backup")
        .add_filter("Muse Deck backup", &["json"]);
    if let Some(window) = app.get_window("main") {
        builder = builder.set_parent(&window);
    }
    builder.pick_file(move |file| {
        let path = file
            .and_then(|f| f.into_path().ok())
            .map(|p| p.to_string_lossy().to_string());
        let _ = tx.send(path);
    });
    let path = tauri::async_runtime::spawn_blocking(move || rx.recv().unwrap_or(None))
        .await
        .map_err(|e| e.to_string())?;
    let Some(path) = path else {
        return Err("Import cancelled.".to_string());
    };
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 16 * 1024 * 1024 {
            return Err("That file is too large to be a Muse Deck backup.".to_string());
        }
    }
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("Could not read that file: {e}"))?;
    let mut payload = backup::decrypt_backup(&text, &password)?;
    backup::validate_payload(&mut payload)?;
    let old_accounts = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store.state.accounts.clone()
    };
    {
        let state = app.state::<AppState>();
        let mut store = state.store.lock().unwrap();
        // Keep this machine's lock settings; the backup carries none.
        let lock_enabled = store.state.lock_enabled;
        let lock_hash = store.state.lock_hash.clone();
        let auto_lock = store.state.auto_lock_minutes;
        store.state = payload.state;
        if store.state.accounts.is_empty() {
            // Same as first run / reset: never land on a zero-account
            // app with a permanent "Preparing…" placeholder.
            let account = Account {
                id: uuid::Uuid::new_v4().to_string(),
                name: "Account 1".to_string(),
                profile_id: uuid::Uuid::new_v4().to_string(),
                last_url: None,
                email: None,
                email_autofill: true,
                last_active_at: None,
                sleeping: false,
                pinned: false,
                proxy: None,
                pool_index: None,
            };
            store.state.active_account_id = Some(account.id.clone());
            store.state.accounts.push(account);
        }
        store.state.lock_enabled = lock_enabled;
        store.state.lock_hash = lock_hash;
        store.state.auto_lock_minutes = auto_lock;
        store.replace_vault_entries(&payload.vault_entries)?;
        store.save_state()?;
    }
    app.state::<AppState>().agent_radar.lock().unwrap().clear();
    // Every imported account may carry a different proxy, and the
    // imported zoom applies to webviews: close them all, prune/create
    // route entries, then verify each account's own route (which
    // recreates its webview once traffic is allowed).
    let new_ids: Vec<String> = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store.state.accounts.iter().map(|a| a.id.clone()).collect()
    };
    let zoom = {
        let state = app.state::<AppState>();
        let store = state.store.lock().unwrap();
        store.state.zoom
    };
    for account in &old_accounts {
        if let Some(webview) = app.get_webview(&account_label(&account.id)) {
            let _ = webview.close();
        }
    }
    close_auth_popups(&app);
    {
        let state = app.state::<AppState>();
        if let Err(e) = sync_route_entries(&state) {
            toast(&app, &format!("Route start failed: {e}"));
        }
    }
    let _ = zoom;
    emit_state(&app);
    toast(
        &app,
        "Backup imported. Muse sign-in sessions are not part of a backup, so sign in again on each account.",
    );
    for id in &new_ids {
        request_account_route(&app, id);
    }
    Ok(snapshot(&app))
}

#[tauri::command]
async fn open_external(url: String) -> Result<(), String> {
    let parsed = Url::parse(&url).map_err(|e| e.to_string())?;
    if parsed.scheme() != "https" {
        return Err("Only https links can be opened.".to_string());
    }
    tauri_plugin_opener::open_url(url, None::<&str>).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------- setup

const MAX_AUTO_RECONNECTS: u32 = 3;

/// A confirmed drop of ONE account's proxy route: block that account
/// first (fail-closed), notify, then either auto-reconnect with
/// backoff or land in an honest Failed state once the attempt budget
/// is spent. Other accounts are untouched. Nothing ever falls back to
/// the real IP: the forwarder stays Blocked until a probe proves the
/// exit IP changed again.
fn handle_account_route_drop(app: &AppHandle, account_id: &str, reason: &str) {
    let state = app.state::<AppState>();
    let attempt = {
        let mut routes = state.routes.lock().unwrap();
        let Some(route) = routes.get_mut(account_id) else {
            return;
        };
        route.forwarder.set_mode(Upstream::Blocked);
        route.machine.apply(Event::Failed);
        route.exit_ip = None;
        route.reconnect_attempts += 1;
        route.reconnect_attempts
    };
    hide_account_webview(app, account_id);
    notify(
        app,
        "Muse Deck — proxy dropped",
        "This account's traffic is blocked (fail-closed) while Muse Deck reconnects.",
    );
    if attempt > MAX_AUTO_RECONNECTS {
        if let Some(route) = state.routes.lock().unwrap().get_mut(account_id) {
            route.message = Some(format!(
                "{reason} Automatic reconnect gave up after {MAX_AUTO_RECONNECTS} attempts. This account's traffic stays blocked so nothing leaks on your real IP. Retry, edit its proxy, or clear the proxy."
            ));
        }
        emit_state(app);
        return;
    }
    if let Some(route) = state.routes.lock().unwrap().get_mut(account_id) {
        route.message = Some(format!(
            "Reconnecting automatically (attempt {attempt} of {MAX_AUTO_RECONNECTS})… {reason} Traffic stays blocked until the new exit IP is verified."
        ));
    }
    emit_state(app);
    let app_clone = app.clone();
    let account_id = account_id.to_string();
    std::thread::spawn(move || {
        // Backoff: 2s, 4s, 8s. If the user edited this account's proxy
        // in the meantime the new route request supersedes this
        // attempt (its phase is no longer Failed).
        std::thread::sleep(std::time::Duration::from_secs(1u64 << attempt));
        let state = app_clone.state::<AppState>();
        if *state.locked.lock().unwrap() {
            return;
        }
        let still_failed = state
            .routes
            .lock()
            .unwrap()
            .get(&account_id)
            .map(|r| r.machine.phase == Phase::Failed)
            .unwrap_or(false);
        if still_failed {
            request_account_route(&app_clone, &account_id);
        }
    });
}

/// Periodic re-verification of every proxied account (~every 60 s):
/// probe the exit IP through that account's own forwarder. One failed
/// probe is never a drop (echo services rate-limit and time out); a
/// Direct result must be confirmed by a second probe; repeated failed
/// probes drop the route. Direct (no-proxy) accounts are not
/// monitored: there is no proxy route to lose.
fn verify_connected_routes(app: &AppHandle) {
    let state = app.state::<AppState>();
    let ids: Vec<String> = state
        .routes
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, r)| r.machine.phase == Phase::Connected)
        .map(|(id, _)| id.clone())
        .collect();
    if ids.is_empty() {
        return;
    }
    // Refresh the direct baseline once for all accounts.
    if let Ok(direct) = ip::probe_public_ip_quick(None) {
        *state.direct_ip.lock().unwrap() = Some(direct);
    }
    let direct_ip = state.direct_ip.lock().unwrap().clone();
    for id in ids {
        let (proxy, generation) = match state.routes.lock().unwrap().get(&id) {
            Some(r) => (r.forwarder.proxy_url(), r.generation),
            None => continue,
        };
        let probe = |url: &str| match ip::probe_public_ip_quick(Some(url)) {
            Ok(ip) => {
                if direct_ip
                    .as_deref()
                    .is_some_and(|direct| route::same_ip(direct, &ip))
                {
                    ProbeOutcome::Direct
                } else {
                    ProbeOutcome::Changed
                }
            }
            Err(_) => ProbeOutcome::Failed,
        };
        let outcome = probe(&proxy);
        // The route may have changed while probing.
        let still_same = state
            .routes
            .lock()
            .unwrap()
            .get(&id)
            .map(|r| r.generation == generation)
            .unwrap_or(false);
        if !still_same {
            continue;
        }
        let action = {
            let mut routes = state.routes.lock().unwrap();
            let Some(route) = routes.get_mut(&id) else {
                continue;
            };
            if outcome == ProbeOutcome::Changed {
                if let Ok(ip) = ip::probe_public_ip_quick(Some(&proxy)) {
                    route.exit_ip = Some(ip);
                }
            }
            route.reverify.observe(outcome)
        };
        match action {
            HealthAction::Keep => {}
            HealthAction::Drop => {
                handle_account_route_drop(
                    app,
                    &id,
                    "The public IP is back on your real connection, so the proxy route is no longer carrying traffic.",
                );
            }
            HealthAction::CrossCheck => {
                if outcome == ProbeOutcome::Direct {
                    // Confirm immediately with a second probe before
                    // believing a leak.
                    if probe(&proxy) == ProbeOutcome::Direct {
                        handle_account_route_drop(
                            app,
                            &id,
                            "The public IP is back on your real connection, so the proxy route is no longer carrying traffic.",
                        );
                    }
                } else if probe(&proxy) == ProbeOutcome::Failed {
                    // Repeated probe failures: one more probe before
                    // believing the proxy died (echo services fail
                    // sometimes). Traffic fails closed at the proxy
                    // itself meanwhile.
                    handle_account_route_drop(
                        app,
                        &id,
                        "The proxy stopped answering (exit-IP checks keep failing).",
                    );
                }
            }
        }
    }
}

fn monitor_loop(app: AppHandle) {
    std::thread::spawn(move || {
        let mut tick = 0u64;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            tick += 1;
            // Every ~30 minutes, drop Cache Storage on awake pages so a
            // long-lived account page does not grow without bound.
            // Sessions/cookies are untouched.
            if tick.is_multiple_of(900) {
                clear_page_caches(&app);
            }
            let state = app.state::<AppState>();
            // Radar: derived stuck appears with time alone, so push a
            // snapshot at the crossing instead of waiting for an
            // unrelated event.
            if state
                .agent_radar
                .lock()
                .unwrap()
                .take_newly_stuck(now_secs())
            {
                emit_state(&app);
            }
            // Auto-lock after idle minutes (shell activity, or account
            // page traffic through any account's forwarder).
            {
                let (enabled, minutes) = {
                    let store = state.store.lock().unwrap();
                    (store.state.lock_enabled, store.state.auto_lock_minutes)
                };
                if enabled && minutes > 0 && !*state.locked.lock().unwrap() {
                    let shell_idle = state.last_activity.lock().unwrap().elapsed().as_secs();
                    let now_epoch = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let last_traffic = state
                        .routes
                        .lock()
                        .unwrap()
                        .values()
                        .map(|r| r.forwarder.last_activity_epoch())
                        .max()
                        .unwrap_or(0);
                    let traffic_idle = now_epoch.saturating_sub(last_traffic);
                    let idle = shell_idle.min(if last_traffic == 0 {
                        u64::MAX
                    } else {
                        traffic_idle
                    });
                    if idle >= u64::from(minutes) * 60 {
                        lock_app(&app);
                    }
                }
            }
            // ~every 60 s: re-verify every proxied account's route.
            if tick.is_multiple_of(30) {
                verify_connected_routes(&app);
            }
            // Keep the URL pill and last_url fresh for SPA navigations.
            if tick.is_multiple_of(2) {
                let active_id = {
                    let store = state.store.lock().unwrap();
                    store.state.active_account_id.clone()
                };
                if let Some(active_id) = active_id {
                    if account_traffic_allowed(&state, &active_id) {
                        if let Some(webview) = app.get_webview(&account_label(&active_id)) {
                            if let Ok(url) = webview.url() {
                                if is_account_page_url(&url) {
                                    let url = url.to_string();
                                    let mut changed = false;
                                    {
                                        let mut store = state.store.lock().unwrap();
                                        if let Some(account) = store
                                            .state
                                            .accounts
                                            .iter_mut()
                                            .find(|a| a.id == active_id)
                                        {
                                            if account.last_url.as_deref() != Some(url.as_str()) {
                                                account.last_url = Some(url);
                                                changed = true;
                                            }
                                        }
                                        if changed {
                                            let _ = store.save_state();
                                        }
                                    }
                                    if changed {
                                        emit_state(&app);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    });
}

/// Keep the shell webview exactly the window's client size. Do not rely
/// on auto_resize alone: if the shell viewport stays at its initial
/// 1280x800 while the window is smaller, CSS viewport units and fixed
/// overlays are computed against a taller viewport than the one
/// visible, and modal footers render below the window (field bug,
/// Windows v0.1.2). Explicitly refit on every resize/scale change.
fn fit_shell(app: &AppHandle, window: &tauri::window::Window) {
    // Physical pixels, no scale-factor arithmetic: converting through
    // LogicalSize shrank the shell below the window on Linux when the
    // reported scale factor disagreed with the webview's.
    if let Ok(size) = window.inner_size() {
        if let Some(shell) = app.get_webview("shell") {
            let _ = shell.set_position(tauri::PhysicalPosition::new(0, 0));
            let _ = shell.set_size(size);
        }
    }
    // The account pane rect changed with the window; ask the shell to
    // re-measure and resend bounds (ResizeObserver alone can miss
    // maximize/restore and DPI transitions).
    let _ = app.emit("refit-bounds", ());
}

pub fn run() {
    tauri::Builder::default()
        // Single instance: a second launch focuses the running app
        // instead of opening a rival copy that would clobber
        // state.json/vault.json on its next save.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, shortcut, event| {
                    use tauri_plugin_global_shortcut::ShortcutState;
                    if event.state() != ShortcutState::Pressed {
                        return;
                    }
                    if shortcut.key == tauri_plugin_global_shortcut::Code::KeyL {
                        lock_app(app);
                    }
                })
                .build(),
        )
        .setup(|app| {
            // Startup diagnostics: any panel/webview failure below is
            // written to startup-error.txt in the data folder and the
            // UI points at that file instead of dying silently.
            let data_dir = match app.path().app_data_dir() {
                Ok(dir) => dir,
                Err(e) => {
                    let fallback = std::env::temp_dir().join("muse-deck");
                    diag::write_startup_error(
                        &fallback,
                        env!("CARGO_PKG_VERSION"),
                        "app data dir",
                        &e.to_string(),
                    );
                    return Err(Box::new(e));
                }
            };
            let diag_dir = data_dir.clone();
            let mut store = Store::load(data_dir);
            sanitize_loaded_state(&mut store.state);
            if store.state.accounts.is_empty() {
                let account = Account {
                    id: uuid::Uuid::new_v4().to_string(),
                    name: "Account 1".to_string(),
                    profile_id: uuid::Uuid::new_v4().to_string(),
                    last_url: None,
                    email: None,
                    email_autofill: true,
                    last_active_at: None,
                    sleeping: false,
                    pinned: false,
                    proxy: None,
                    pool_index: None,
                };
                store.state.active_account_id = Some(account.id.clone());
                store.state.accounts.push(account);
                let _ = store.save_state();
            }
            let start_locked = store.state.lock_enabled && store.state.lock_hash.is_some();
            // Windows browser args for the shell only; account webviews
            // get their own data directory and their own proxy, so the
            // accept-lang seed follows the global (neutral) isolation
            // settings rather than a per-account choice.
            #[cfg(target_os = "windows")]
            let browser_args = {
                let eff = isolation::effective(&store.state.isolation, None);
                windows_browser_args(eff.language.as_deref())
            };
            app.manage(AppState {
                store: Mutex::new(store),
                routes: Mutex::new(std::collections::HashMap::new()),
                bounds: Mutex::new(Bounds::default()),
                direct_ip: Mutex::new(None),
                route_lock: Arc::new(Mutex::new(())),
                modal_open: Mutex::new(false),
                leak_port: Mutex::new(0),
                locked: Mutex::new(start_locked),
                lock_attempts: Mutex::new(0),
                lockout_until: Mutex::new(None),
                last_activity: Mutex::new(std::time::Instant::now()),
                media_once: Mutex::new(std::collections::HashMap::new()),
                media_prompted: Mutex::new(std::collections::HashMap::new()),
                agent_radar: Mutex::new(radar::Tracker::default()),
                #[cfg(target_os = "windows")]
                browser_args: browser_args.clone(),
            });

            let window = match WindowBuilder::new(app, "main")
                .title("Muse Deck")
                .inner_size(1280.0, 800.0)
                .min_inner_size(380.0, 520.0)
                .build()
            {
                Ok(window) => window,
                Err(e) => {
                    diag::write_startup_error(
                        &diag_dir,
                        env!("CARGO_PKG_VERSION"),
                        "main window",
                        &e.to_string(),
                    );
                    return Err(Box::new(e));
                }
            };
            // On Windows the shell must use the exact same proxy +
            // browser args as the account webviews: WebView2 rejects
            // webviews whose environment options differ within the
            // shared user data folder (0x8007139F) — that mismatch was
            // the v0.1.1 "VPN connected but account page never appears"
            // bug. Chromium bypasses the proxy for *.localhost, so the
            // local shell UI and Tauri IPC are unaffected there.
            // On macOS/Linux each account has its own data store, there
            // is no shared-environment conflict, and WebKitGTK would
            // route the local shell page itself through the proxy — so
            // the shell stays proxy-free off Windows.
            // No auto_resize: it scales the shell by the window resize
            // ratio, which fights the explicit fit_shell below and can
            // leave the shell viewport smaller than the window (modal
            // backdrop ending mid-window). fit_shell owns the size.
            // The shell is the local UI only (CSP forbids remote
            // content) and stays proxy-free: every account webview has
            // its own data directory and its own proxy forwarder, so
            // there is no shared WebView2 environment to match.
            #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
            let mut shell = WebviewBuilder::new("shell", WebviewUrl::App("index.html".into()));
            #[cfg(target_os = "windows")]
            {
                shell = shell.additional_browser_args(&browser_args);
            }
            if let Err(e) = window.add_child(
                shell,
                LogicalPosition::new(0.0, 0.0),
                LogicalSize::new(1280.0, 800.0),
            ) {
                // Most often a missing/broken WebView2 runtime on
                // Windows. The installer ships the bootstrapper;
                // this file is what support asks for first.
                diag::write_startup_error(
                    &diag_dir,
                    env!("CARGO_PKG_VERSION"),
                    "shell webview",
                    &e.to_string(),
                );
                return Err(Box::new(e));
            }
            // The shell viewport must always equal the visible window:
            // refit explicitly on resize and DPI change instead of
            // trusting auto_resize proportions (see fit_shell).
            fit_shell(app.handle(), &window);
            {
                let app_handle = app.handle().clone();
                let window_clone = window.clone();
                window.on_window_event(move |event| {
                    match event {
                        tauri::WindowEvent::Resized(_)
                        | tauri::WindowEvent::ScaleFactorChanged { .. } => {
                            fit_shell(&app_handle, &window_clone);
                        }
                        tauri::WindowEvent::CloseRequested { api, .. } => {
                            // Close-to-tray is opt-in (default off):
                            // only hide instead of quitting when the
                            // user enabled it and a tray icon exists.
                            let state = app_handle.state::<AppState>();
                            let close_to_tray = {
                                let store = state.store.lock().unwrap();
                                store.state.close_to_tray
                            };
                            if close_to_tray && app_handle.tray_by_id("main").is_some() {
                                api.prevent_close();
                                let _ = window_clone.hide();
                            }
                        }
                        _ => {}
                    }
                });
            }

            // Route entries for every account (each with its own
            // Blocked forwarder). Account webviews are created by the
            // route apply below, only after that account's route is
            // verified (fail-closed startup).
            {
                let state_handle = app.handle().state::<AppState>();
                if let Err(e) = sync_route_entries(&state_handle) {
                    diag::write_startup_error(
                        &diag_dir,
                        env!("CARGO_PKG_VERSION"),
                        "route forwarder",
                        &e,
                    );
                    return Err(e.into());
                }
            }

            // Tray icon: best-effort. On Linux it may be unavailable
            // (no StatusNotifier host) — degrade honestly, never crash.
            {
                use tauri::menu::{Menu, MenuItem};
                use tauri::tray::TrayIconBuilder;
                let show = MenuItem::with_id(app, "show", "Show Muse Deck", true, None::<&str>);
                let lock = MenuItem::with_id(app, "lock", "Lock now", true, None::<&str>);
                let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>);
                if let (Ok(show), Ok(lock), Ok(quit)) = (show, lock, quit) {
                    if let Ok(menu) = Menu::with_items(app, &[&show, &lock, &quit]) {
                        let mut tray = TrayIconBuilder::with_id("main")
                            .menu(&menu)
                            .tooltip("Muse Deck")
                            .on_menu_event(|app, event| match event.id().as_ref() {
                                "show" => show_main_window(app),
                                "lock" => lock_app(app),
                                "quit" => app.exit(0),
                                _ => {}
                            });
                        if let Some(icon) = app.default_window_icon().cloned() {
                            tray = tray.icon(icon);
                        }
                        if let Err(e) = tray.build(app) {
                            eprintln!("tray icon unavailable: {e}");
                        }
                    }
                }
            }
            if let Err(e) = register_hotkeys(app.handle()) {
                toast(app.handle(), &e);
            }

            monitor_loop(app.handle().clone());
            // Fail-closed start: every account's own route is applied
            // (Direct accounts verify at once; proxied accounts stay
            // blocked until their exit IP is proven changed).
            if !start_locked {
                let ids: Vec<String> = {
                    let state_handle = app.handle().state::<AppState>();
                    let store = state_handle.store.lock().unwrap();
                    store.state.accounts.iter().map(|a| a.id.clone()).collect()
                };
                for id in ids {
                    request_account_route(app.handle(), &id);
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            set_account_proxy,
            clear_account_proxy,
            test_account_proxy,
            retry_account_route,
            proxy_pool,
            import_proxy_pool,
            clear_proxy_pool,
            remove_pool_entry,
            apply_pool_entry,
            rotate_account_proxy,
            test_proxy_pool,
            add_account,
            switch_account,
            set_account_sleeping,
            clean_up,
            rename_account,
            delete_account,
            set_modal_open,
            set_account_email,
            clear_account_data,
            skip_update_version,
            report_startup_error,
            import_cookie,
            apply_stored_cookie,
            remove_stored_cookie,
            pick_download_dir,
            set_download_dir,
            set_notification_settings,
            send_notification,
            set_theme,
            set_ui_language,
            set_sidebar_open,
            set_account_pinned,
            complete_onboarding,
            mark_whats_new_seen,
            set_view_bounds,
            nav_action,
            set_isolation,
            set_media_permission,
            revoke_media_permission,
            set_zoom,
            open_external,
            set_app_settings,
            set_lock_password,
            unlock_app,
            lock_now,
            note_activity,
            reset_app_data,
            check_update,
            install_update,
            open_leak_test,
            export_backup,
            import_backup,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Muse Deck")
        .run(|app, event| {
            // Every graceful exit path lands here: last window
            // closed, tray Quit (app.exit), OS shutdown. Stop the
            // wireproxy sidecar explicitly instead of relying on
            // destructors running during process teardown — an
            // orphaned sidecar locks wireproxy.exe and breaks the
            // next installer (v0.1.6 field bug). On Windows the
            // kill-on-close job object covers ungraceful exits.
            if matches!(
                event,
                tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit
            ) {
                // Fail-closed on the way out: block every account's
                // forwarder so a lingering helper process cannot use
                // any route after the app is gone.
                if let Some(state) = app.try_state::<AppState>() {
                    for route in state.routes.lock().unwrap().values() {
                        route.forwarder.set_mode(Upstream::Blocked);
                    }
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_never_cover_chrome_or_leave_window() {
        // A rect measured against a taller viewport than the window
        // (the clipped-composer / dead-toolbar class of bug).
        let b = clamp_bounds(0.0, 0.0, 4000.0, 4000.0, 1280.0, 800.0);
        assert_eq!(b.x, 0.0);
        assert_eq!(b.y, TOPBAR_HEIGHT);
        assert_eq!(b.x + b.width, 1280.0);
        assert_eq!(b.y + b.height, 800.0 - STATUS_STRIP_HEIGHT);
        // A correct rect passes through unchanged.
        let b = clamp_bounds(244.0, 36.0, 1036.0, 742.0, 1280.0, 800.0);
        assert_eq!((b.x, b.y, b.width, b.height), (244.0, 36.0, 1036.0, 742.0));
        // Minimum window.
        let b = clamp_bounds(244.0, 36.0, 656.0, 542.0, 900.0, 600.0);
        assert_eq!(b.x + b.width, 900.0);
        assert_eq!(b.y + b.height, 600.0 - STATUS_STRIP_HEIGHT);
        // Narrow phone-like window, drawer closed: rail + page.
        let b = clamp_bounds(44.0, 36.0, 376.0, 695.0, 420.0, 753.0);
        assert_eq!((b.x, b.width), (44.0, 376.0));
        assert_eq!(b.y + b.height, 753.0 - STATUS_STRIP_HEIGHT);
    }

    #[test]
    fn bounds_survive_non_finite_input() {
        let b = clamp_bounds(f64::NAN, f64::INFINITY, f64::NAN, -1.0, 1280.0, 800.0);
        assert!(b.x.is_finite() && b.y.is_finite());
        assert!(b.width.is_finite() && b.height.is_finite());
        assert!(b.x >= 0.0 && b.y >= TOPBAR_HEIGHT);
    }

    #[test]
    fn account_page_url_excludes_auth_and_leak_pages() {
        assert!(is_account_page_url(
            &Url::parse("https://muse.ai/chat/1").unwrap()
        ));
        assert!(!is_account_page_url(
            &Url::parse("https://accounts.google.com/o/oauth2?code=secret").unwrap()
        ));
        assert!(!is_account_page_url(
            &Url::parse("http://127.0.0.1:1234/leak?directIp=1.2.3.4").unwrap()
        ));
    }

    #[test]
    fn sign_in_url_detection_uses_path_segments() {
        assert!(looks_like_sign_in_url("https://muse.ai/login"));
        assert!(looks_like_sign_in_url("https://muse.ai/auth/callback?x=1"));
        assert!(looks_like_sign_in_url("https://muse.ai/sign-in/"));
        // Substring lookalikes must not flag a healthy session.
        assert!(!looks_like_sign_in_url("https://muse.ai/author/jane"));
        assert!(!looks_like_sign_in_url("https://muse.ai/login-help"));
        assert!(!looks_like_sign_in_url(
            "https://muse.ai/chat/1?next=/login"
        ));
        assert!(!looks_like_sign_in_url("not a url"));
    }

    #[test]
    fn damaged_loaded_state_is_repaired() {
        let mut state = store::State {
            lock_enabled: true,
            lock_hash: None,
            auto_lock_minutes: 7,
            zoom: f64::NAN,
            theme: "neon".into(),
            ui_language: Some("fr".into()),
            active_account_id: Some("ghost".into()),
            ..Default::default()
        };
        sanitize_loaded_state(&mut state);
        assert!(!state.lock_enabled);
        assert_eq!(state.auto_lock_minutes, 0);
        assert_eq!(state.zoom, 1.0);
        assert_eq!(state.theme, "auto");
        assert!(state.ui_language.is_none());
        assert!(state.active_account_id.is_none());
    }

    #[test]
    fn invalid_stored_proxy_is_dropped_on_load() {
        let account = |proxy| Account {
            id: "a1".into(),
            name: "A".into(),
            profile_id: "11111111-1111-4111-8111-111111111111".into(),
            last_url: None,
            email: None,
            email_autofill: true,
            last_active_at: None,
            sleeping: false,
            pinned: false,
            proxy,
            pool_index: None,
        };
        let mut state = store::State::default();
        state.accounts.push(account(Some(AccountProxy {
            kind: "ftp".into(),
            host: "x".into(),
            port: 0,
            username: String::new(),
        })));
        sanitize_loaded_state(&mut state);
        assert!(state.accounts[0].proxy.is_none());

        let mut state = store::State::default();
        state.accounts.push(account(Some(AccountProxy {
            kind: "socks5".into(),
            host: "proxy.example.com".into(),
            port: 1080,
            username: String::new(),
        })));
        sanitize_loaded_state(&mut state);
        assert!(state.accounts[0].proxy.is_some());
    }
}
