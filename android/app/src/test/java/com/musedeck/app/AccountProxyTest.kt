package com.musedeck.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AccountProxyTest {
    @Test
    fun `validasi jenis host port username`() {
        assertNull(ProxyRules.validate("socks5", "proxy.example.com", 1080, ""))
        assertNull(ProxyRules.validate("http", "10.0.0.2", 8080, "user"))
        // HTTPS proxy (TLS ke proxy, lalu CONNECT) juga diterima.
        assertNull(ProxyRules.validate("https", "proxy.example.com", 8443, "u"))
        assertEquals("https://proxy.example.com:8443", ProxyRules.label(AccountProxy("https", "proxy.example.com", 8443)))
        assertNull(ProxyRules.validate("socks5", "[2001:db8::1]", 1080, ""))
        assertEquals(ProxyField.KIND, ProxyRules.validate("ftp", "h", 1, ""))
        assertEquals(ProxyField.HOST, ProxyRules.validate("http", "", 1, ""))
        assertEquals(ProxyField.HOST, ProxyRules.validate("http", "http://p.example", 1, ""))
        assertEquals(ProxyField.HOST, ProxyRules.validate("http", "bad host", 1, ""))
        assertEquals(ProxyField.PORT, ProxyRules.validate("http", "h", 0, ""))
        assertEquals(ProxyField.PORT, ProxyRules.validate("http", "h", 70000, ""))
        assertEquals(ProxyField.USERNAME, ProxyRules.validate("http", "h", 1, "a\u0007b"))
    }

    @Test
    fun `label tanpa password dan bracket ipv6`() {
        val p = AccountProxy("socks5", "proxy.example.com", 1080, "user")
        assertEquals("socks5://proxy.example.com:1080", ProxyRules.label(p))
        val v6 = AccountProxy("http", "[2001:db8::1]", 8080)
        assertEquals("2001:db8::1", ProxyRules.bareHost(v6.host))
        assertEquals("http://[2001:db8::1]:8080", ProxyRules.label(v6))
    }

    @Test
    fun `forwarder loopback menolak target lokal dan memecah authority`() {
        assertEquals("example.com" to 443, LocalProxyServer.splitAuthority("example.com:443"))
        assertEquals("2001:db8::1" to 443, LocalProxyServer.splitAuthority("[2001:db8::1]:443"))
        assertNull(LocalProxyServer.splitAuthority("example.com"))
        assertNull(LocalProxyServer.splitAuthority("example.com:0"))
        assertTrue(LocalProxyServer.isLoopbackOrLocal("127.0.0.1"))
        assertTrue(LocalProxyServer.isLoopbackOrLocal("localhost"))
        assertTrue(LocalProxyServer.isLoopbackOrLocal("192.168.1.5"))
        assertTrue(LocalProxyServer.isLoopbackOrLocal("::1"))
        assertFalse(LocalProxyServer.isLoopbackOrLocal("example.com"))
        assertFalse(LocalProxyServer.isLoopbackOrLocal("8.8.8.8"))
        assertEquals("dXNlcjpwYXNz", LocalProxyServer.base64("user:pass"))
    }
}
