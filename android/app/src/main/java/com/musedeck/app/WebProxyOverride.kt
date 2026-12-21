package com.musedeck.app

import android.os.Handler
import android.os.Looper
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import java.util.concurrent.Executor

/**
 * Process-wide WebView proxy override (AndroidX WebKit ProxyController).
 *
 * The override applies to every WebView in the app and cannot carry
 * credentials, so the WebView is pointed at the per-account loopback
 * forwarder (LocalProxyServer, no auth) which adds the real proxy's
 * credentials. Only ONE account can be proxied at a time: the caller
 * closes every other account's webview before a proxy is applied.
 * Loopback is bypassed so local test pages and IPC-like localhost
 * traffic do not loop through the proxy.
 */
object WebProxyOverride {
    private val mainExecutor = Executor { command -> Handler(Looper.getMainLooper()).post(command) }

    fun supported(): Boolean = WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)

    /** Point every WebView at the loopback forwarder on [port]. */
    fun applyLoopback(port: Int, onDone: (Boolean) -> Unit) {
        if (port <= 0) {
            onDone(false)
            return
        }
        if (WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            try {
                val config = ProxyConfig.Builder()
                    .addProxyRule("http://127.0.0.1:$port")
                    .addBypassRule("localhost")
                    .addBypassRule("127.0.0.1")
                    .addBypassRule("[::1]")
                    .addBypassRule("*.localhost")
                    .build()
                ProxyController.getInstance().setProxyOverride(config, mainExecutor) { onDone(true) }
            } catch (_: Throwable) {
                onDone(false)
            }
        } else {
            onDone(false)
        }
    }

    fun clear(onDone: () -> Unit) {
        if (WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            try {
                ProxyController.getInstance().clearProxyOverride(mainExecutor) { onDone() }
            } catch (_: Throwable) {
                onDone()
            }
        } else {
            onDone()
        }
    }
}
