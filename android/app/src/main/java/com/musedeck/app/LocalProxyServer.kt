package com.musedeck.app

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Loopback HTTP-CONNECT forwarder that chains to one account's upstream
 * proxy (HTTP CONNECT or SOCKS5, optional username/password).
 *
 * Why it exists: Android's WebView proxy override (ProxyController) is
 * process-wide and cannot carry credentials (Chromium rejects proxy rules
 * with userinfo). So the WebView is pointed at `http://127.0.0.1:<port>`
 * (no auth, loopback) and this forwarder adds the account's credentials
 * when dialing the real proxy. The same forwarder is used for the
 * exit-IP probe, so one code path covers both.
 *
 * Only CONNECT is served (Muse is HTTPS). Loopback/private targets are
 * refused: a page must not be able to use this forwarder to reach local
 * services.
 */
class LocalProxyServer(
    private val upstream: AccountProxy,
    private val password: String
) {
    private var server: ServerSocket? = null
    private val pool: ExecutorService = Executors.newCachedThreadPool()
    @Volatile
    private var closed = false

    val port: Int
        get() = server?.localPort ?: 0

    val url: String
        get() = "http://127.0.0.1:$port"

    /** Binds 127.0.0.1 on an ephemeral port and starts accepting. */
    fun start(): Int {
        val socket = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
        server = socket
        Thread({
            while (!closed) {
                val client = try {
                    socket.accept()
                } catch (e: IOException) {
                    break
                }
                pool.execute { handle(client) }
            }
        }, "account-proxy-accept").apply { isDaemon = true }.start()
        return socket.localPort
    }

    fun close() {
        closed = true
        try {
            server?.close()
        } catch (_: IOException) {
        }
        pool.shutdownNow()
    }

    private fun handle(client: Socket) {
        var tunnel: Tunnel? = null
        try {
            client.soTimeout = CONNECT_TIMEOUT_MS
            val clientIn = BufferedInputStream(client.getInputStream())
            val clientOut = BufferedOutputStream(client.getOutputStream())
            val head = readHeader(clientIn)
            if (head == null) {
                writeStatus(clientOut, "400 Bad Request")
                return
            }
            val parts = head.substringBefore("\r\n").split(" ")
            if (parts.size < 3 || !parts[0].equals("CONNECT", ignoreCase = true)) {
                writeStatus(clientOut, "405 Method Not Allowed")
                return
            }
            val (host, port) = splitAuthority(parts[1]) ?: run {
                writeStatus(clientOut, "400 Bad Request")
                return
            }
            if (isLoopbackOrLocal(host)) {
                writeStatus(clientOut, "403 Forbidden")
                return
            }
            tunnel = dialUpstream(host, port)
            if (tunnel == null) {
                writeStatus(clientOut, "502 Bad Gateway")
                return
            }
            clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
            clientOut.flush()
            client.soTimeout = 0
            tunnel.socket.soTimeout = 0
            relay(client, clientIn, clientOut, tunnel)
        } catch (_: IOException) {
        } finally {
            try {
                client.close()
            } catch (_: IOException) {
            }
            try {
                tunnel?.socket?.close()
            } catch (_: IOException) {
            }
        }
    }

    private class Tunnel(
        val socket: Socket,
        val input: BufferedInputStream,
        val output: OutputStream
    )

    private fun relay(client: Socket, clientIn: InputStream, clientOut: OutputStream, tunnel: Tunnel) {
        val up = Thread({
            pipe(clientIn, tunnel.output)
            try {
                tunnel.socket.shutdownOutput()
            } catch (_: IOException) {
            }
        }, "account-proxy-up").apply { isDaemon = true }
        up.start()
        pipe(tunnel.input, clientOut)
        try {
            client.shutdownOutput()
        } catch (_: IOException) {
        }
    }

    private fun pipe(input: InputStream, output: OutputStream) {
        val buf = ByteArray(16 * 1024)
        try {
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                output.write(buf, 0, n)
                output.flush()
            }
        } catch (_: IOException) {
        }
    }

    /** Opens a tunnel to [host]:[port] through the upstream proxy. */
    private fun dialUpstream(host: String, port: Int): Tunnel? {
        var socket = Socket()
        try {
            socket.connect(
                InetSocketAddress(bareHost(upstream.host), upstream.port),
                CONNECT_TIMEOUT_MS
            )
            socket.soTimeout = CONNECT_TIMEOUT_MS
            // Proxy HTTPS: TLS diselesaikan dulu ke proxy, lalu CONNECT
            // dikirim di dalam tunnel itu.
            if (upstream.kind == "https") {
                val factory = javax.net.ssl.SSLSocketFactory.getDefault()
                    as javax.net.ssl.SSLSocketFactory
                val tls = factory.createSocket(
                    socket, bareHost(upstream.host), upstream.port, true
                ) as javax.net.ssl.SSLSocket
                tls.soTimeout = CONNECT_TIMEOUT_MS
                tls.startHandshake()
                socket = tls
            }
            val input = BufferedInputStream(socket.getInputStream())
            val output = BufferedOutputStream(socket.getOutputStream())
            val ok = if (upstream.kind == "http" || upstream.kind == "https") {
                httpConnect(socket, input, output, host, port)
            } else {
                socks5Connect(input, output, host, port)
            }
            if (!ok) {
                socket.close()
                return null
            }
            return Tunnel(socket, input, output)
        } catch (_: IOException) {
            try {
                socket.close()
            } catch (_: IOException) {
            }
            return null
        }
    }

    private fun httpConnect(
        socket: Socket,
        input: BufferedInputStream,
        output: OutputStream,
        host: String,
        port: Int
    ): Boolean {
        val authority = "${bracketIfIpv6(host)}:$port"
        val sb = StringBuilder()
        sb.append("CONNECT ").append(authority).append(" HTTP/1.1\r\n")
        sb.append("Host: ").append(authority).append("\r\n")
        if (upstream.hasAuth) {
            sb.append("Proxy-Authorization: Basic ")
                .append(base64("${upstream.username}:$password"))
                .append("\r\n")
        }
        sb.append("\r\n")
        output.write(sb.toString().toByteArray())
        output.flush()
        val head = readHeader(input) ?: return false
        val statusLine = head.substringBefore("\r\n")
        val parts = statusLine.split(" ")
        return parts.size >= 2 && parts[1] == "200"
    }

    private fun socks5Connect(
        input: BufferedInputStream,
        output: OutputStream,
        host: String,
        port: Int
    ): Boolean {
        if (upstream.hasAuth) {
            output.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
        } else {
            output.write(byteArrayOf(0x05, 0x01, 0x00))
        }
        output.flush()
        val choice = readExact(input, 2) ?: return false
        if (choice[0] != 0x05.toByte()) return false
        when (choice[1].toInt() and 0xff) {
            0x00 -> {}
            0x02 -> {
                if (!upstream.hasAuth) return false
                val user = upstream.username.toByteArray(Charsets.UTF_8)
                val pass = password.toByteArray(Charsets.UTF_8)
                if (user.isEmpty() || user.size > 255 || pass.size > 255) return false
                val msg = ByteArray(3 + user.size + pass.size)
                msg[0] = 0x01
                msg[1] = user.size.toByte()
                System.arraycopy(user, 0, msg, 2, user.size)
                msg[2 + user.size] = pass.size.toByte()
                System.arraycopy(pass, 0, msg, 3 + user.size, pass.size)
                output.write(msg)
                output.flush()
                val auth = readExact(input, 2) ?: return false
                if (auth[0] != 0x01.toByte() || auth[1].toInt() != 0) return false
            }
            else -> return false
        }
        val hostBytes = host.toByteArray(Charsets.UTF_8)
        val req = ByteArrayOutputStream()
        req.write(byteArrayOf(0x05, 0x01, 0x00))
        val ipv4 = parseIpv4(host)
        val ipv6 = if (ipv4 == null) parseIpv6(host) else null
        when {
            ipv4 != null -> {
                req.write(0x01)
                req.write(ipv4)
            }
            ipv6 != null -> {
                req.write(0x04)
                req.write(ipv6)
            }
            else -> {
                if (hostBytes.isEmpty() || hostBytes.size > 255) return false
                req.write(0x03)
                req.write(hostBytes.size)
                req.write(hostBytes)
            }
        }
        req.write((port shr 8) and 0xff)
        req.write(port and 0xff)
        output.write(req.toByteArray())
        output.flush()
        val head = readExact(input, 4) ?: return false
        if (head[0] != 0x05.toByte() || head[1].toInt() != 0) return false
        val addrLen = when (head[3].toInt() and 0xff) {
            0x01 -> 4
            0x04 -> 16
            0x03 -> (readExact(input, 1) ?: return false)[0].toInt() and 0xff
            else -> return false
        }
        readExact(input, addrLen + 2) ?: return false
        return true
    }

    private fun writeStatus(output: OutputStream, status: String) {
        try {
            output.write("HTTP/1.1 $status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
            output.flush()
        } catch (_: IOException) {
        }
    }

    private fun readHeader(input: InputStream): String? {
        val buf = ByteArrayOutputStream()
        val marker = "\r\n\r\n".toByteArray()
        var matched = 0
        while (buf.size() < MAX_HEADER_BYTES) {
            val b = input.read()
            if (b < 0) return null
            buf.write(b)
            if (b.toByte() == marker[matched]) {
                matched++
                if (matched == marker.size) return buf.toString("ISO-8859-1")
            } else {
                matched = if (b.toByte() == marker[0]) 1 else 0
            }
        }
        return null
    }

    private fun readExact(input: InputStream, n: Int): ByteArray? {
        val out = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(out, off, n - off)
            if (r < 0) return null
            off += r
        }
        return out
    }

    companion object {
        const val CONNECT_TIMEOUT_MS = 15_000
        const val MAX_HEADER_BYTES = 16 * 1024

        fun bareHost(host: String): String = host.trim().removeSurrounding("[", "]")

        fun bracketIfIpv6(host: String): String {
            val h = bareHost(host)
            return if (h.contains(':')) "[$h]" else h
        }

        fun base64(text: String): String =
            Base64.getEncoder().encodeToString(text.toByteArray(Charsets.UTF_8))

        fun splitAuthority(authority: String): Pair<String, Int>? {
            if (authority.startsWith("[")) {
                val end = authority.indexOf(']')
                if (end < 0) return null
                val host = authority.substring(1, end)
                val rest = authority.substring(end + 1)
                if (!rest.startsWith(":")) return null
                val port = rest.substring(1).toIntOrNull() ?: return null
                if (port !in 1..65535) return null
                return host to port
            }
            val colon = authority.lastIndexOf(':')
            if (colon <= 0) return null
            val host = authority.substring(0, colon)
            val port = authority.substring(colon + 1).toIntOrNull() ?: return null
            if (port !in 1..65535) return null
            return host to port
        }

        fun isLoopbackOrLocal(host: String): Boolean {
            val h = bareHost(host).lowercase()
            if (h == "localhost" || h.endsWith(".localhost")) return true
            if (h.contains(':')) {
                return h == "::1" || h == "::" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")
            }
            val v4 = parseIpv4(h) ?: return false
            val a = v4[0].toInt() and 0xff
            val b = v4[1].toInt() and 0xff
            return a == 127 || a == 0 || a == 10 || (a == 192 && b == 168) ||
                (a == 172 && b in 16..31) || (a == 169 && b == 254)
        }

        fun parseIpv4(host: String): ByteArray? {
            val parts = host.split(".")
            if (parts.size != 4) return null
            val out = ByteArray(4)
            for ((i, p) in parts.withIndex()) {
                if (p.isEmpty() || p.length > 3 || !p.all { it.isDigit() }) return null
                val v = p.toIntOrNull() ?: return null
                if (v !in 0..255) return null
                out[i] = v.toByte()
            }
            return out
        }

        fun parseIpv6(host: String): ByteArray? {
            if (!host.contains(':')) return null
            val halves = host.split("::")
            if (halves.size > 2) return null
            fun groups(part: String): List<Int>? {
                if (part.isEmpty()) return emptyList()
                return part.split(":").map { g ->
                    if (g.length !in 1..4) return null
                    g.toIntOrNull(16) ?: return null
                }
            }
            val left = groups(halves[0]) ?: return null
            val right = if (halves.size == 2) groups(halves[1]) ?: return null else emptyList()
            val zeros = if (halves.size == 2) 8 - left.size - right.size else 0
            if (halves.size == 2 && zeros < 1) return null
            if (halves.size == 1 && left.size != 8) return null
            val all = left + List(zeros) { 0 } + right
            if (all.size != 8) return null
            val out = ByteArray(16)
            for ((i, g) in all.withIndex()) {
                out[i * 2] = ((g shr 8) and 0xff).toByte()
                out[i * 2 + 1] = (g and 0xff).toByte()
            }
            return out
        }
    }
}
