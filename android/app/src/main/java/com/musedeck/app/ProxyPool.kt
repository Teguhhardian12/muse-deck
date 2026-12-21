package com.musedeck.app

import java.util.Base64

/**
 * Satu node di pool proxy lokal (hasil impor daftar/Clash/base64).
 * Password tetap di sini hanya selama dipakai; kalau node dipasang ke akun,
 * password dipindah ke file terenkripsi akun (Store.saveAccountProxyPassword).
 */
data class PoolNode(
    var kind: String, // "http" | "socks5"
    var host: String,
    var port: Int,
    var username: String = "",
    var password: String = "",
    var label: String = ""
) {
    val dedupeKey: String get() = "$kind|${host.lowercase()}|$port|$username"

    fun displayLabel(): String =
        if (label.isNotEmpty()) label else "${kind}://${ProxyRules.bareHost(host)}:$port"
}

/**
 * Parser pool proxy — sama dengan desktop (Rust `proxy::parse_pool_text`):
 * - baris `host:port`, `http://user:pass@host:port`, `socks5://host:port`
 * - daftar yang dibungkus base64
 * - blok `proxies:` Clash/Mihomo (hanya type http/socks5; tipe lain dilewati)
 * Node duplikat dibuang.
 */
object ProxyPoolParser {
    fun parse(text: String): java.util.ArrayList<PoolNode> {
        var body = text.trim()
        if (body.isEmpty()) return arrayListOf()
        if (!body.contains(':') || body.lines().size <= 1) {
            tryBase64(body)?.let { body = it }
        }
        val out = java.util.ArrayList<PoolNode>()
        var yaml: PoolNode? = null
        var inYaml = false
        fun flush() {
            val node = yaml ?: return
            yaml = null
            push(out, node)
        }
        for (raw in body.lines()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//") ||
                line.startsWith(";")
            ) {
                continue
            }
            if (line.startsWith("proxies:")) {
                inYaml = true
                continue
            }
            if (inYaml) {
                if (line.startsWith("-")) {
                    flush()
                    yaml = PoolNode(kind = "", host = "", port = 0)
                    val rest = line.removePrefix("-").trim()
                    if (rest.isNotEmpty()) applyYaml(yaml!!, rest)
                } else {
                    yaml?.let { applyYaml(it, line) }
                }
                continue
            }
            parseLine(line)?.let { push(out, it) }
        }
        flush()
        return out
    }

    internal fun push(out: MutableList<PoolNode>, node: PoolNode) {
        // Tipe tak dikenal (vmess/vless/trojan/...) -> kind kosong: dilewati
        // supaya tidak masuk node yang tidak bisa didial.
        if (node.host.isBlank() || node.port <= 0 || !ProxyRules.validKind(node.kind)) return
        val key = node.dedupeKey
        if (out.any { it.dedupeKey == key }) return
        out.add(node)
    }

    private fun applyYaml(node: PoolNode, line: String) {
        val idx = line.indexOf(':')
        if (idx <= 0) return
        val key = line.substring(0, idx).trim().lowercase()
        val value = line.substring(idx + 1).trim().trim('"', '\'')
        when (key) {
            "type" -> {
                val kind = value.lowercase()
                node.kind = when (kind) {
                    "http" -> "http"
                    "https" -> "https"
                    "socks5", "socks" -> "socks5"
                    else -> ""
                }
            }
            "server" -> node.host = value
            "port" -> node.port = value.toIntOrNull() ?: 0
            "username", "user" -> node.username = value
            "password", "pass" -> node.password = value
            "name" -> node.label = value
        }
    }

    private fun parseLine(line: String): PoolNode? {
        val (kind, afterScheme) = when {
            line.startsWith("http://") -> "http" to line.removePrefix("http://")
            line.startsWith("https://") -> "https" to line.removePrefix("https://")
            line.startsWith("socks5h://") -> "socks5" to line.removePrefix("socks5h://")
            line.startsWith("socks5://") -> "socks5" to line.removePrefix("socks5://")
            line.startsWith("socks://") -> "socks5" to line.removePrefix("socks://")
            else -> "socks5" to line
        }
        val rest = afterScheme.substringBefore('/')
        val at = rest.lastIndexOf('@')
        val creds = if (at >= 0) rest.substring(0, at) else null
        val hostPort = if (at >= 0) rest.substring(at + 1) else rest
        val host: String
        val port: Int
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close < 0) return null
            host = hostPort.substring(0, close + 1)
            port = hostPort.substring(close + 1).removePrefix(":").toIntOrNull() ?: return null
        } else {
            val colon = hostPort.lastIndexOf(':')
            if (colon <= 0) return null
            host = hostPort.substring(0, colon)
            port = hostPort.substring(colon + 1).toIntOrNull() ?: return null
        }
        var username = ""
        var password = ""
        if (creds != null) {
            val sep = creds.indexOf(':')
            if (sep >= 0) {
                username = percentDecode(creds.substring(0, sep))
                password = percentDecode(creds.substring(sep + 1))
            } else {
                username = percentDecode(creds)
            }
        }
        if (ProxyRules.validate(kind, host, port, username) != null) return null
        return PoolNode(kind, host, port, username, password)
    }

    private fun percentDecode(value: String): String {
        val out = StringBuilder()
        var i = 0
        while (i < value.length) {
            val c = value[i]
            if (c == '%' && i + 2 < value.length) {
                val hex = value.substring(i + 1, i + 3)
                val code = hex.toIntOrNull(16)
                if (code != null) {
                    out.append(code.toChar())
                    i += 3
                    continue
                }
            }
            out.append(c)
            i++
        }
        return out.toString()
    }

    private fun tryBase64(text: String): String? {
        val compact = text.filterNot { it.isWhitespace() }
        if (compact.length < 8) return null
        if (!compact.all { it.isLetterOrDigit() || it in "+/=-_" }) return null
        return try {
            val decoded = String(Base64.getMimeDecoder().decode(compact))
            if (decoded.contains(':')) decoded else null
        } catch (e: Exception) {
            null
        }
    }
}

/** Rotasi: `{session}` menempel per akun, `{rand}` berubah tiap putar. */
object ProxyTemplates {
    fun expand(value: String, sessionToken: String): String {
        if (!value.contains('{')) return value
        return value
            .replace("{session}", sessionToken)
            .replace("{rand}", randToken(6))
    }

    fun sessionToken(accountId: String): String {
        val out = accountId.filter { it.isLetterOrDigit() }.take(8)
        return out.ifEmpty { randToken(8) }
    }

    fun randToken(length: Int): String {
        val alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        val raw = java.util.UUID.randomUUID().toString().replace("-", "")
        val out = StringBuilder()
        for (c in raw) {
            if (out.length >= length) break
            out.append(alphabet[(c.code) % alphabet.length])
        }
        return out.toString()
    }
}