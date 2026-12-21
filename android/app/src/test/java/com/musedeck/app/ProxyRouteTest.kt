package com.musedeck.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxyRouteTest {
    @Test
    fun `alur direct connecting connected direct`() {
        var s = ProxyRouteState()
        assertEquals(ProxyStatus.DIRECT, s.status)
        assertFalse(s.blocked)

        s = transition(s, ProxyRouteEvent.Start("a1", "1.2.3.4"))
        assertEquals(ProxyStatus.CONNECTING, s.status)
        assertTrue("memeriksa harus fail-closed", s.blocked)
        assertEquals("a1", s.accountId)

        s = transition(s, ProxyRouteEvent.Ok("5.6.7.8"))
        assertEquals(ProxyStatus.CONNECTED, s.status)
        assertFalse(s.blocked)
        assertEquals("5.6.7.8", s.exitIp)

        s = transition(s, ProxyRouteEvent.Direct("a1"))
        assertEquals(ProxyStatus.DIRECT, s.status)
        assertFalse(s.blocked)
        assertEquals(null, s.exitIp)
    }

    @Test
    fun `gagal saat memeriksa tetap terblokir`() {
        var s = transition(ProxyRouteState(), ProxyRouteEvent.Start("a1", "1.2.3.4"))
        s = transition(s, ProxyRouteEvent.Fail("proxy tidak menjawab"))
        assertEquals(ProxyStatus.FAILED, s.status)
        assertTrue("gagal harus fail-closed, bukan bocor direct", s.blocked)
        assertEquals("proxy tidak menjawab", s.message)
    }

    @Test
    fun `fail saat terhubung jadi gagal terblokir`() {
        var s = transition(ProxyRouteState(), ProxyRouteEvent.Start("a1", "1.2.3.4"))
        s = transition(s, ProxyRouteEvent.Ok("5.6.7.8"))
        s = transition(s, ProxyRouteEvent.Fail("proxy putus"))
        assertEquals(ProxyStatus.FAILED, s.status)
        assertTrue(s.blocked)
    }

    @Test
    fun `ok basi di luar connecting diabaikan`() {
        val s = transition(ProxyRouteState(), ProxyRouteEvent.Ok("5.6.7.8"))
        assertEquals(ProxyStatus.DIRECT, s.status)
    }

    @Test
    fun `generation naik supaya hasil async lama bisa diabaikan`() {
        var s = ProxyRouteState()
        s = transition(s, ProxyRouteEvent.Start("a1", null))
        val gen1 = s.generation
        s = transition(s, ProxyRouteEvent.Direct(null))
        assertFalse(isCurrent(s, gen1))
        assertTrue(isCurrent(s, s.generation))
    }

    @Test
    fun `bukti perubahan IP wajib beda keluarga sama`() {
        assertFalse(ipChangeProven(null, "5.6.7.8"))
        assertFalse(ipChangeProven("1.2.3.4", "1.2.3.4"))
        assertFalse(ipChangeProven("1.2.3.4", "2001:db8::1"))
        assertTrue(ipChangeProven("1.2.3.4", "5.6.7.8"))
        assertTrue(ipChangeProven("2001:db8::1", "2001:db8::2"))
    }

    @Test
    fun `refresh hanya berlaku saat terhubung`() {
        val s = transition(ProxyRouteState(), ProxyRouteEvent.Refresh("5.6.7.8"))
        assertEquals(null, s.exitIp)
        var c = transition(ProxyRouteState(), ProxyRouteEvent.Start("a1", null))
        c = transition(c, ProxyRouteEvent.Ok("5.6.7.8"))
        c = transition(c, ProxyRouteEvent.Refresh("9.9.9.9"))
        assertEquals("9.9.9.9", c.exitIp)
    }
}
