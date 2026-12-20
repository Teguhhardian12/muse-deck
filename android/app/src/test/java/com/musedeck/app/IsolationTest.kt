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
}
