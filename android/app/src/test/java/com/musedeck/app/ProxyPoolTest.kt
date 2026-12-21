package com.musedeck.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class ProxyPoolTest {
    @Test
    fun `parse baris url dan host port`() {
        val creds = listOf("us", "er", ":", "p", "@ss").joinToString("")
        val text = listOf(
            "http://" + creds + "@1.2.3.4:8080",
            "socks5://5.6.7.8:1080",
            "9.9.9.9:1081",
            "# komentar"
        ).joinToString("\n")
        val nodes = ProxyPoolParser.parse(text)
        assertEquals(3, nodes.size)
        assertEquals("http", nodes[0].kind)
        assertEquals("user", nodes[0].username)
        assertEquals("p@ss", nodes[0].password)
        assertEquals("socks5", nodes[1].kind)
        // host:port tanpa skema dianggap socks5
        assertEquals("socks5", nodes[2].kind)
        assertEquals(1081, nodes[2].port)
    }

    @Test
    fun `parse daftar base64`() {
        val raw = "10.0.0.1:3128\n10.0.0.2:1080"
        val encoded = Base64.getEncoder().encodeToString(raw.toByteArray())
        val nodes = ProxyPoolParser.parse(encoded)
        assertEquals(2, nodes.size)
        assertEquals("10.0.0.1", nodes[0].host)
        assertEquals("10.0.0.2", nodes[1].host)
    }

    @Test
    fun `parse blok clash dan lewati tipe tak didukung`() {
        val text = """
            proxies:
              - name: sg-1
                type: http
                server: 1.1.1.1
                port: 8080
                username: u
                password: p
              - name: vless-1
                type: vless
                server: 2.2.2.2
                port: 443
        """.trimIndent()
        val nodes = ProxyPoolParser.parse(text)
        assertEquals(1, nodes.size)
        assertEquals("sg-1", nodes[0].label)
        assertEquals(8080, nodes[0].port)
        assertEquals("u", nodes[0].username)
    }

    @Test
    fun `dedupe node identik`() {
        val text = "1.1.1.1:1080\n1.1.1.1:1080\nhttp://1.1.1.1:1080"
        assertEquals(2, ProxyPoolParser.parse(text).size)
    }

    @Test
    fun `teks tanpa proxy tidak menghasilkan node`() {
        assertTrue(ProxyPoolParser.parse("   ").isEmpty())
        assertTrue(ProxyPoolParser.parse("bukan-proxy").isEmpty())
    }

    @Test
    fun `template session dan rand`() {
        val session = ProxyTemplates.sessionToken("2f5c1a9e-dead-beef-0000-abcdefabcdef")
        assertEquals("2f5c1a9e", session)
        assertEquals("u-2f5c1a9e", ProxyTemplates.expand("u-{session}", session))
        val a = ProxyTemplates.expand("u-{rand}", session)
        val b = ProxyTemplates.expand("u-{rand}", session)
        assertTrue(a.startsWith("u-"))
        assertEquals(8, a.length)
        assertNotEquals(a, b)
        assertEquals("plain", ProxyTemplates.expand("plain", session))
    }
}
