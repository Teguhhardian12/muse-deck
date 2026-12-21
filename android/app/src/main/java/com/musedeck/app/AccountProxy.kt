package com.musedeck.app

/**
 * Per-account upstream proxy as the user configured it. The password is
 * never stored here: it lives in the encrypted per-account secret file
 * (see Store.loadAccountProxyPassword).
 *
 * Pure data + validation, unit-tested; no Android imports.
 */
data class AccountProxy(
    val kind: String, // "socks5" | "http"
    val host: String,
    val port: Int,
    val username: String = ""
) {
    val hasAuth: Boolean get() = username.isNotEmpty()
}

/** Validation reasons, mapped to localized text by the UI. */
enum class ProxyField { KIND, HOST, PORT, USERNAME }

object ProxyRules {
    fun validKind(kind: String): Boolean =
        kind == "socks5" || kind == "http" || kind == "https"

    fun validHost(host: String): Boolean {
        val h = host.trim()
        if (h.isEmpty() || h.length > 253) return false
        return h.all { c ->
            c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' ||
                c == '.' || c == '-' || c == '_' || c == ':' || c == '[' || c == ']'
        }
    }

    fun validUsername(username: String): Boolean =
        username.length <= 128 && username.none { it.isISOControl() }

    /** Null = valid; otherwise the first offending field. */
    fun validate(kind: String, host: String, port: Int, username: String): ProxyField? = when {
        !validKind(kind.trim().lowercase()) -> ProxyField.KIND
        !validHost(host) -> ProxyField.HOST
        port !in 1..65535 -> ProxyField.PORT
        !validUsername(username) -> ProxyField.USERNAME
        else -> null
    }

    /** Bare host for dialing: IPv6 literals lose their URL brackets. */
    fun bareHost(host: String): String = host.trim().removeSurrounding("[", "]")

    /** Host as it must appear inside a URL authority (IPv6 keeps brackets). */
    fun urlHost(host: String): String = bareHost(host).let {
        if (it.contains(':')) "[$it]" else it
    }

    /** Canonical proxy descriptor for UI ("socks5://host:port"), never the password. */
    fun label(proxy: AccountProxy): String = "${proxy.kind}://${urlHost(proxy.host)}:${proxy.port}"
}

/**
 * Route state machine for the ACTIVE account's proxy. On Android the
 * WebView proxy override is process-wide (ProxyController), so only one
 * proxied account can be live at a time; state is therefore kept for the
 * active account only.
 *
 * - [ProxyStatus.DIRECT]     : active account has no proxy (or none set).
 * - [ProxyStatus.CONNECTING] : the proxy is being validated; account
 *                              traffic is BLOCKED (fail-closed).
 * - [ProxyStatus.CONNECTED]  : the proxy answered and the exit IP is
 *                              proven different from the real IP.
 * - [ProxyStatus.FAILED]     : blocked until the user retries or clears
 *                              the proxy. Never silently falls back.
 */
enum class ProxyStatus { DIRECT, CONNECTING, CONNECTED, FAILED }

data class ProxyRouteState(
    val status: ProxyStatus = ProxyStatus.DIRECT,
    val accountId: String? = null,
    val ipBefore: String? = null,
    val exitIp: String? = null,
    val message: String = "",
    val generation: Long = 0
) {
    /** True while account loading is not allowed (fail-closed). */
    val blocked: Boolean
        get() = status == ProxyStatus.CONNECTING || status == ProxyStatus.FAILED
}

sealed interface ProxyRouteEvent {
    data class Start(val accountId: String, val ipBefore: String?) : ProxyRouteEvent
    data class Ok(val exitIp: String) : ProxyRouteEvent
    data class Fail(val message: String) : ProxyRouteEvent
    data class Direct(val accountId: String?) : ProxyRouteEvent
    data class Refresh(val exitIp: String?) : ProxyRouteEvent
}

/** Pure transitions. Every Start/Direct bumps generation so stale async
 * results are ignored by the caller (see isCurrent). */
fun transition(state: ProxyRouteState, event: ProxyRouteEvent): ProxyRouteState = when (event) {
    is ProxyRouteEvent.Start -> state.copy(
        status = ProxyStatus.CONNECTING,
        accountId = event.accountId,
        ipBefore = event.ipBefore ?: state.ipBefore,
        exitIp = null,
        message = "",
        generation = state.generation + 1
    )
    is ProxyRouteEvent.Ok ->
        if (state.status != ProxyStatus.CONNECTING) state else state.copy(
            status = ProxyStatus.CONNECTED,
            exitIp = event.exitIp,
            message = ""
        )
    is ProxyRouteEvent.Fail ->
        if (state.status != ProxyStatus.CONNECTING && state.status != ProxyStatus.CONNECTED) state
        else state.copy(status = ProxyStatus.FAILED, exitIp = null, message = event.message)
    is ProxyRouteEvent.Direct -> state.copy(
        status = ProxyStatus.DIRECT,
        accountId = event.accountId,
        ipBefore = null,
        exitIp = null,
        message = "",
        generation = state.generation + 1
    )
    is ProxyRouteEvent.Refresh ->
        if (state.status == ProxyStatus.CONNECTED) {
            state.copy(exitIp = event.exitIp ?: state.exitIp)
        } else state
}

/**
 * Proof that the IP really changed through the proxy: a baseline must be
 * known, the new IP must differ, and both must be the same address family
 * (an IPv4 baseline vs an IPv6 exit proves nothing by itself).
 */
fun ipChangeProven(ipBefore: String?, ipNow: String?): Boolean {
    if (ipBefore.isNullOrBlank() || ipNow.isNullOrBlank()) return false
    if (ipBefore == ipNow) return false
    return ipBefore.contains(':') == ipNow.contains(':')
}

fun isCurrent(state: ProxyRouteState, generation: Long): Boolean = state.generation == generation


/** Thrown when an encrypted secret blob cannot be read (wrong key, corrupt). */
class SecretException(message: String) : Exception(message)

/** Trim and bound a user-visible account name; never empty. */
fun sanitizeName(name: String?, fallback: String = "Tanpa nama"): String {
    var s = (name ?: "")
        .replace(Regex("[\\u0000-\\u001f\\u007f]"), " ")
        .replace(Regex("[/\\\\:*?\"<>|]"), " ")
        .replace(Regex("\\.\\.+"), " ")
        .replace(Regex("\\s+"), " ")
        .trim()
        .take(40)
        .trim()
    // Jangan belah pasangan surrogate emoji di batas 40 karakter.
    if (s.isNotEmpty() && s.last().isHighSurrogate()) s = s.dropLast(1).trim()
    if (s.isEmpty()) s = fallback
    return s
}
