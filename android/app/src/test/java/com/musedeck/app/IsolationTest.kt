package com.musedeck.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class IsolationTest {

    @Test
    fun `deteksi SG dari nama dan endpoint`() {
        assertEquals(
            "Asia/Singapore" to "en-SG",
            detectLocation("SG - Laksa", "sin-170.example.com:443")
        )
        assertEquals(
            "Asia/Singapore" to "en-SG",
            detectLocation(null, "node-sg.example.com:443")
        )
        assertEquals(
            "Asia/Singapore" to "en-SG",
            detectLocation("Singapore", null)
        )
    }

    @Test
    fun `auto mengikuti hostname proxy akun`() {
        val s = IsolationSettings()
        val sg = effectiveIsolation(s, "sin-1.example.com")
        assertEquals("Asia/Singapore", sg.timeZone)
        assertEquals("en-SG", sg.language)
        val tokyo = effectiveIsolation(s, "hnd-287.example.com")
        assertEquals("Asia/Tokyo", tokyo.timeZone)
        assertEquals("ja-JP", tokyo.language)
        // Tanpa proxy: netral UTC/en-US, tidak pernah nilai sistem asli.
        val none = effectiveIsolation(s, null)
        assertEquals("UTC", none.timeZone)
        assertEquals("en-US", none.language)
        // Proxy ada tapi lokasi tak terdeteksi: UTC, bukan sistem.
        val unknown = effectiveIsolation(s, "proxy.example.org")
        assertEquals("UTC", unknown.timeZone)
        assertEquals("en-US", unknown.language)
    }

    @Test
    fun `custom dan system dihormati, nilai rusak disanitasi`() {
        val custom = IsolationSettings(
            tzMode = IsolationMode.CUSTOM, tzCustom = "America/New_York",
            langMode = IsolationMode.CUSTOM, langCustom = "en-US"
        )
        assertEquals("America/New_York", effectiveIsolation(custom, null).timeZone)
        val system = IsolationSettings(
            tzMode = IsolationMode.SYSTEM, langMode = IsolationMode.SYSTEM
        )
        assertNull(effectiveIsolation(system, "sg.example.com").timeZone)
        assertEquals("UTC", sanitizeZone("'; alert(1); //"))
        assertEquals("en-US", sanitizeLanguage("x';evil"))
    }

    @Test
    fun `token pendek di dalam kata lain bukan lokasi`() {
        // "per" di Super/Personal, "sea" di Ocean, "den" di garden:
        // bukan Perth/Los Angeles/Denver.
        assertNull(detectLocation("Super VPN", null))
        assertNull(detectLocation("Personal", null))
        assertNull(detectLocation("Ocean", null))
        assertNull(detectLocation("garden", null))
        // Kode yang berdiri sendiri tetap terbaca.
        assertEquals(
            "Australia/Perth" to "en-AU",
            detectLocation("PER - Perth node", null)
        )
        assertEquals(
            "Australia/Sydney" to "en-AU",
            detectLocation(null, "au-syd.example.com:443")
        )
        assertEquals(
            "Asia/Singapore" to "en-SG",
            detectLocation("SG - Laksa", "sin-170.example.com:443")
        )
    }

    @Test
    fun `script memuat zona bahasa dan blokir geo webrtc`() {
        val script = isolationScript(EffectiveIsolation("Asia/Singapore", "en-SG"))
        assertTrue(script.contains("'Asia/Singapore'"))
        assertTrue(script.contains("'en-SG'"))
        assertTrue(script.contains("getCurrentPosition"))
        assertTrue(script.contains("RTCPeerConnection"))
        assertTrue(script.contains("getTimezoneOffset"))
        // Mic/kamera: prompt (dialog native memutuskan), bukan denied
        // palsu; geolocation tetap denied; RTC tetap diblokir walau
        // mikrofon diizinkan (tidak ada IP leak lewat WebRTC).
        assertTrue(script.contains("'camera', 'microphone'"))
        assertTrue(script.contains("state: 'prompt'"))
        assertTrue(script.contains("'geolocation', 'notifications'"))
        assertTrue(script.contains("window.RTCPeerConnection = BlockedRTC"))
    }

    @Test
    fun `script offset per tanggal dan toString tidak bocor zona sistem`() {
        val script = isolationScript(
            EffectiveIsolation("America/New_York", "en-US")
        )
        // Offset dihitung dari tanggal yang ditanya (DST), bukan
        // dibekukan saat halaman dimuat.
        assertTrue(script.contains("offsetFor(this)"))
        assertTrue(script.contains("formatToParts(date)"))
        // Date.toString/toTimeString/toDateString bawaan memuat
        // zona sistem; ketiganya harus diganti versi zona target.
        assertTrue(script.contains("Date.prototype.toString"))
        assertTrue(script.contains("Date.prototype.toTimeString"))
        assertTrue(script.contains("Date.prototype.toDateString"))
        assertTrue(script.contains("Date.prototype.toLocaleString"))
    }

    @Test
    fun `kode negara rute dari zona lalu bahasa`() {
        assertEquals(
            "SG", countryCodeForRoute("Asia/Singapore", "en-SG")
        )
        assertEquals(
            "ID", countryCodeForRoute("Asia/Jakarta", "id-ID")
        )
        // Zona tak dikenal: region bahasa yang dipakai.
        assertEquals(
            "SG", countryCodeForRoute("Custom/Zone", "en-SG")
        )
        assertEquals("US", countryCodeForRoute("UTC", "en-US"))
        // Mode System: tidak mengarang negara dari nilai HP.
        assertEquals(null, countryCodeForRoute(null, null))
        assertEquals(null, countryCodeForRoute(null, "en"))
    }
}
