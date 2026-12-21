package com.musedeck.app

import java.net.HttpURLConnection
import java.net.URL

/**
 * Probe IP publik dari dalam aplikasi — langsung, atau lewat proxy
 * tertentu ([proxy], mis. forwarder loopback akun). Dipakai sebagai
 * bukti sebelum akun boleh dimuat: IP keluar lewat proxy harus beda
 * dari IP asli.
 *
 * Layanan cek IP melihat IP yang sedang dipakai, tidak melihat akun Muse.
 */
object IpProbe {
    private val ENDPOINTS = listOf(
        "https://api.ipify.org",
        "https://api64.ipify.org",
        "https://icanhazip.com"
    )
    private val IP_RE = Regex("^[0-9a-fA-F:.]{3,45}$")

    /** Panggil dari thread latar. Null bila semua endpoint gagal. */
    fun fetchPublicIp(
        timeoutMs: Int = 8_000,
        proxy: java.net.Proxy? = null,
        shouldContinue: () -> Boolean = { true }
    ): String? {
        for (endpoint in ENDPOINTS) {
            if (!shouldContinue()) return null
            try {
                val conn = (if (proxy != null) {
                    URL(endpoint).openConnection(proxy)
                } else {
                    URL(endpoint).openConnection()
                }) as HttpURLConnection
                conn.connectTimeout = timeoutMs
                conn.readTimeout = timeoutMs
                conn.instanceFollowRedirects = true
                conn.setRequestProperty("User-Agent", "MuseDeck")
                conn.inputStream.bufferedReader().use { reader ->
                    val body = reader.readText().trim()
                    if (IP_RE.matches(body)) return body
                }
            } catch (e: Exception) {
                // Coba endpoint cadangan berikutnya.
            }
        }
        return null
    }
}
