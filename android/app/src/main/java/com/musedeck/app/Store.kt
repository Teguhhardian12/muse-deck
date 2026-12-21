package com.musedeck.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.util.UUID
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Akun Muse di aplikasi ini. [email] hanya untuk autofill field email
 * login muse.ai (boleh kosong, bisa dimatikan/dihapus pengguna).
 * Password tidak pernah disimpan di mana pun.
 */
data class Account(
    val id: String,
    var name: String,
    var email: String = "",
    var emailAutofill: Boolean = true,
    var lastActiveMs: Long = 0L,
    var sessionStatus: SessionStatus = SessionStatus.NOT_OPENED,
    /** WebView dimatikan hemat RAM; sesi profil tetap tersimpan. */
    var sleeping: Boolean = false,
    /** Proxy upstream akun ini. null = langsung (tanpa proxy). */
    var proxy: AccountProxy? = null,
    /** Node pool asal proxy ini (kursor rotasi). */
    var poolIndex: Int? = null
)

/**
 * Penyimpanan lokal Muse Deck Android.
 *
 * - Daftar akun + keadaan terakhir: SharedPreferences (tanpa rahasia;
 *   proxy hanya jenis/host/port/username).
 * - Password proxy + cookie sesi impor: file terenkripsi AES-GCM di
 *   filesDir/proxies/ dan filesDir/cookies/, kunci di Android Keystore.
 * - Password tidak pernah masuk SharedPreferences, log, atau UI.
 */
class Store(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences("musedeck", Context.MODE_PRIVATE)
    private val proxiesDir = File(appContext.filesDir, "proxies").apply { mkdirs() }
    private val cookiesDir = File(appContext.filesDir, "cookies").apply { mkdirs() }

    // ---------- akun ----------
    fun loadAccounts(): MutableList<Account> {
        val raw = prefs.getString(KEY_ACCOUNTS, null) ?: return mutableListOf()
        return try {
            val arr = JSONArray(raw)
            MutableList(arr.length()) { i ->
                val o = arr.getJSONObject(i)
                Account(
                    o.getString("id"),
                    sanitizeName(o.optString("name"), "Akun"),
                    // Email rusak/tidak dikenal dibuang, bukan ditebak.
                    normalizeEmail(o.optString("email", "")) ?: "",
                    o.optBoolean("emailAutofill", true),
                    o.optLong("lastActiveMs", 0L),
                    SessionStatus.entries.firstOrNull {
                        it.name == o.optString("sessionStatus", "")
                    } ?: SessionStatus.NOT_OPENED,
                    o.optBoolean("sleeping", false),
                    parseAccountProxy(o),
                    if (o.has("poolIndex") && !o.isNull("poolIndex")) {
                        o.optInt("poolIndex", -1).takeIf { it >= 0 }
                    } else {
                        null
                    }
                )
            }
        } catch (e: Exception) {
            mutableListOf()
        }
    }

    private fun parseAccountProxy(o: JSONObject): AccountProxy? {
        val kind = o.optString("proxyKind", "")
        val host = o.optString("proxyHost", "")
        val port = o.optInt("proxyPort", 0)
        val username = o.optString("proxyUsername", "")
        if (ProxyRules.validate(kind, host, port, username) != null) return null
        return AccountProxy(kind.trim().lowercase(), host.trim(), port, username)
    }

    fun saveAccounts(accounts: List<Account>) {
        val arr = JSONArray()
        for (a in accounts) {
            arr.put(
                JSONObject()
                    .put("id", a.id)
                    .put("name", a.name)
                    .put("email", a.email)
                    .put("emailAutofill", a.emailAutofill)
                    .put("lastActiveMs", a.lastActiveMs)
                    .put("sessionStatus", a.sessionStatus.name)
                    .put("sleeping", a.sleeping)
                    .apply {
                        val px = a.proxy
                        if (px != null) {
                            put("proxyKind", px.kind)
                            put("proxyHost", px.host)
                            put("proxyPort", px.port)
                            put("proxyUsername", px.username)
                        }
                        a.poolIndex?.let { put("poolIndex", it) }
                    }
            )
        }
        prefs.edit().putString(KEY_ACCOUNTS, arr.toString()).apply()
    }

    var activeAccountId: String?
        get() = prefs.getString(KEY_ACTIVE_ACCOUNT, null)
        set(value) = prefs.edit().putString(KEY_ACTIVE_ACCOUNT, value).apply()

    // ---------- cookie sesi impor (terenkripsi per akun) ----------
    // Nilai cookie tidak pernah ke SharedPreferences/log/UI. File
    // terenkripsi AES-GCM kunci Keystore, sama seperti .conf.

    private fun cookieFile(accountId: String): File {
        val safe = accountId.replace(Regex("[^A-Za-z0-9-]"), "")
        return File(cookiesDir, "$safe.enc")
    }

    fun saveAccountCookies(accountId: String, cookies: List<ImportedCookie>) {
        val blob = Crypto.encrypt(keystoreKey(), serializeCookies(cookies))
        val file = cookieFile(accountId)
        file.writeText(blob)
        file.setReadable(false, false)
        file.setReadable(true, true)
        file.setWritable(false, false)
        file.setWritable(true, true)
    }

    /** Cookie tersimpan akun ini; kosong bila tidak ada/rusak. */
    fun loadAccountCookies(accountId: String): List<ImportedCookie> {
        val file = cookieFile(accountId)
        if (!file.exists()) return emptyList()
        return try {
            deserializeCookies(Crypto.decrypt(keystoreKey(), file.readText()))
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun hasAccountCookies(accountId: String): Boolean =
        cookieFile(accountId).exists()

    fun deleteAccountCookies(accountId: String) {
        cookieFile(accountId).delete()
    }

    // ---------- pool proxy (P2) ----------
    /** Node pool tersimpan; password ikut di sini (prefs) sampai dipasang
     *  ke akun — saat dipakai, password pindah ke file terenkripsi akun. */
    fun loadProxyPool(): MutableList<PoolNode> {
        val raw = prefs.getString(KEY_PROXY_POOL, null) ?: return mutableListOf()
        return try {
            val arr = JSONArray(raw)
            MutableList(arr.length()) { i ->
                val o = arr.getJSONObject(i)
                PoolNode(
                    o.optString("kind", "socks5"),
                    o.optString("host", ""),
                    o.optInt("port", 0),
                    o.optString("username", ""),
                    o.optString("password", ""),
                    o.optString("label", "")
                )
            }
        } catch (e: Exception) {
            mutableListOf()
        }
    }

    fun saveProxyPool(nodes: List<PoolNode>) {
        val arr = JSONArray()
        for (n in nodes) {
            arr.put(
                JSONObject()
                    .put("kind", n.kind)
                    .put("host", n.host)
                    .put("port", n.port)
                    .put("username", n.username)
                    .put("password", n.password)
                    .put("label", n.label)
            )
        }
        prefs.edit().putString(KEY_PROXY_POOL, arr.toString()).apply()
    }

    // ---------- password proxy per akun (terenkripsi) ----------
    private fun proxyFile(accountId: String): File {
        val safe = accountId.replace(Regex("[^A-Za-z0-9-]"), "")
        return File(proxiesDir, "$safe.enc")
    }

    fun saveAccountProxyPassword(accountId: String, password: String) {
        val blob = Crypto.encrypt(keystoreKey(), password)
        val file = proxyFile(accountId)
        file.writeText(blob)
        file.setReadable(false, false)
        file.setReadable(true, true)
        file.setWritable(false, false)
        file.setWritable(true, true)
    }

    /** Password proxy akun ini; null bila tidak ada / tidak bisa dibuka. */
    fun loadAccountProxyPassword(accountId: String): String? {
        val file = proxyFile(accountId)
        if (!file.exists()) return null
        return try {
            Crypto.decrypt(keystoreKey(), file.readText())
        } catch (e: Exception) {
            null
        }
    }

    fun hasAccountProxyPassword(accountId: String): Boolean = proxyFile(accountId).exists()

    fun deleteAccountProxyPassword(accountId: String) {
        proxyFile(accountId).delete()
    }

    // ---------- privacy isolation ----------
    var isolation: IsolationSettings
        get() = IsolationSettings(
            tzMode = parseMode(prefs.getString(KEY_TZ_MODE, null)),
            tzCustom = prefs.getString(KEY_TZ_CUSTOM, null) ?: "Asia/Singapore",
            langMode = parseMode(prefs.getString(KEY_LANG_MODE, null)),
            langCustom = prefs.getString(KEY_LANG_CUSTOM, null) ?: "en-SG"
        )
        set(value) = prefs.edit()
            .putString(KEY_TZ_MODE, value.tzMode.name)
            .putString(KEY_TZ_CUSTOM, value.tzCustom)
            .putString(KEY_LANG_MODE, value.langMode.name)
            .putString(KEY_LANG_CUSTOM, value.langCustom)
            .apply()

    private fun parseMode(raw: String?): IsolationMode =
        IsolationMode.entries.firstOrNull { it.name == raw } ?: IsolationMode.AUTO

    // ---------- izin mikrofon/kamera (per akun + host + jenis) ----------
    fun mediaDecision(
        accountId: String,
        host: String,
        kind: MediaKind
    ): StoredMediaDecision? =
        parseMediaPermissionEntry(
            mediaPermissionKey(accountId, host, kind),
            prefs.getString(mediaPermissionKey(accountId, host, kind), null)
        )?.decision

    fun saveMediaDecision(
        accountId: String,
        host: String,
        kind: MediaKind,
        decision: StoredMediaDecision
    ) {
        prefs.edit()
            .putString(mediaPermissionKey(accountId, host, kind), decision.name)
            .apply()
    }

    /** Cabut keputusan tersimpan: request berikutnya ditanya lagi. */
    fun clearMediaDecision(accountId: String, host: String, kind: MediaKind) {
        prefs.edit().remove(mediaPermissionKey(accountId, host, kind)).apply()
    }

    fun listMediaDecisions(): List<MediaPermissionEntry> =
        prefs.all.entries
            .mapNotNull { (key, value) ->
                parseMediaPermissionEntry(key, value as? String)
            }
            .sortedWith(compareBy({ it.accountId }, { it.host }, { it.kind.name }))

    fun clearMediaDecisionsForAccount(accountId: String) {
        val editor = prefs.edit()
        for (entry in listMediaDecisions()) {
            if (entry.accountId == accountId) {
                editor.remove(mediaPermissionKey(entry.accountId, entry.host, entry.kind))
            }
        }
        editor.apply()
    }

    // ---------- bahasa UI + onboarding ----------
    // Bahasa tampilan aplikasi saja; TERPISAH dari bahasa halaman
    // privacy isolation di atas. Null = belum memilih (default sistem).
    var uiLanguageRaw: String?
        get() = prefs.getString(KEY_UI_LANGUAGE, null)
        set(value) = prefs.edit().putString(KEY_UI_LANGUAGE, value).apply()

    /** Tour selesai atau dilewati; tidak ditampilkan paksa lagi. */
    var onboardingTourDone: Boolean
        get() = prefs.getBoolean(KEY_ONBOARDING_DONE, false)
        set(value) = prefs.edit().putBoolean(KEY_ONBOARDING_DONE, value).apply()

    /**
     * True bila sudah ada data dari pemakaian sebelumnya (pengguna lama
     * hasil update). Harus dicek SEBELUM akun bawaan pertama dibuat,
     * supaya pengguna baru tidak terdeteksi sebagai pengguna lama.
     */
    fun hasExistingData(): Boolean =
        prefs.contains(KEY_ACCOUNTS) || prefs.contains(KEY_PROFILES) ||
            prefs.contains(KEY_VPN_DESIRED) || prefs.contains(KEY_TZ_MODE) ||
            prefs.contains(KEY_LANG_MODE) ||
            prefs.all.keys.any { isMediaPermissionKey(it) }

    // ---------- pembaruan ----------
    /** Cek pembaruan saat aplikasi dibuka (dibatasi 24 jam). Bawaan nyala. */
    var updateAutoCheck: Boolean
        get() = prefs.getBoolean(KEY_UPDATE_AUTO, true)
        set(value) = prefs.edit().putBoolean(KEY_UPDATE_AUTO, value).apply()

    /**
     * Notifikasi pembaruan berkala (WorkManager). Bawaan MATI: hanya
     * nyala atas pilihan pengguna + izin notifikasi Android.
     */
    var updateNotifyEnabled: Boolean
        get() = prefs.getBoolean(KEY_UPDATE_NOTIFY, false)
        set(value) = prefs.edit().putBoolean(KEY_UPDATE_NOTIFY, value).apply()

    /** Versi yang dipilih pengguna untuk dilewati ("Lewati versi ini"). */
    var skippedUpdateVersion: String?
        get() = prefs.getString(KEY_UPDATE_SKIPPED, null)
        set(value) = prefs.edit().putString(KEY_UPDATE_SKIPPED, value).apply()

    var lastKnownUpdateVersion: String?
        get() = prefs.getString(KEY_UPDATE_KNOWN, null)
        set(value) = prefs.edit().putString(KEY_UPDATE_KNOWN, value).apply()

    var lastUpdateCheckMs: Long
        get() = prefs.getLong(KEY_UPDATE_LAST_CHECK, 0L)
        set(value) = prefs.edit().putLong(KEY_UPDATE_LAST_CHECK, value).apply()

    // ---------- folder download + notifikasi peristiwa ----------
    /** URI tree SAF folder download pilihan pengguna; null = Downloads. */
    var downloadTreeUri: String?
        get() = prefs.getString(KEY_DOWNLOAD_TREE, null)
        set(value) = prefs.edit().putString(KEY_DOWNLOAD_TREE, value).apply()

    /** Notifikasi proxy putus/terhubung kembali. Bawaan nyala (tetap
     *  butuh izin notifikasi Android dari pengguna). */
    var notifyProxyEvents: Boolean
        get() = prefs.getBoolean(KEY_NOTIFY_PROXY, true)
        set(value) = prefs.edit().putBoolean(KEY_NOTIFY_PROXY, value).apply()

    data class RecentDownload(
        val fileName: String, val location: String,
        val uri: String?, val mime: String?, val atMs: Long
    )

    /** Unduhan terakhir (maks 50) supaya bisa dibuka/dibagikan lagi
     *  dari menu Unduhan tanpa berburu folder. */
    fun recentDownloads(): List<RecentDownload> {
        val raw = prefs.getString(KEY_RECENT_DOWNLOADS, null)
            ?: return emptyList()
        return try {
            val arr = org.json.JSONArray(raw)
            (0 until arr.length()).map { i ->
                val o = arr.getJSONObject(i)
                RecentDownload(
                    o.optString("name"), o.optString("loc"),
                    o.optString("uri").ifEmpty { null },
                    o.optString("mime").ifEmpty { null },
                    o.optLong("at")
                )
            }
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun recordRecentDownload(
        fileName: String, location: String,
        uri: String?, mime: String?
    ) {
        val next = (listOf(
            RecentDownload(fileName, location, uri, mime,
                System.currentTimeMillis())
        ) + recentDownloads()).take(50)
        val arr = org.json.JSONArray()
        for (item in next) {
            arr.put(org.json.JSONObject().apply {
                put("name", item.fileName)
                put("loc", item.location)
                put("uri", item.uri ?: "")
                put("mime", item.mime ?: "")
                put("at", item.atMs)
            })
        }
        prefs.edit().putString(KEY_RECENT_DOWNLOADS, arr.toString())
            .apply()
    }

    var notifyDownloads: Boolean
        get() = prefs.getBoolean(KEY_NOTIFY_DOWNLOAD, true)
        set(value) = prefs.edit().putBoolean(KEY_NOTIFY_DOWNLOAD, value).apply()

    /** Suara notifikasi peristiwa. Bawaan mati (senyap). */
    var notifySound: Boolean
        get() = prefs.getBoolean(KEY_NOTIFY_SOUND, false)
        set(value) = prefs.edit().putBoolean(KEY_NOTIFY_SOUND, value).apply()

    private fun keystoreKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }

    companion object {
        private const val KEY_ALIAS = "musedeck-conf-key"
        private const val KEY_ACCOUNTS = "accounts"
        private const val KEY_ACTIVE_ACCOUNT = "activeAccountId"
        private const val KEY_PROFILES = "profiles"
        private const val KEY_SELECTED_PROFILE = "selectedProfileId"
        private const val KEY_VPN_DESIRED = "vpnDesiredOn"
        private const val KEY_TZ_MODE = "isolationTzMode"
        private const val KEY_TZ_CUSTOM = "isolationTzCustom"
        private const val KEY_LANG_MODE = "isolationLangMode"
        private const val KEY_LANG_CUSTOM = "isolationLangCustom"
        private const val KEY_UI_LANGUAGE = "uiLanguage"
        private const val KEY_ONBOARDING_DONE = "onboardingTourDone"
        private const val KEY_UPDATE_AUTO = "updateAutoCheck"
        private const val KEY_UPDATE_NOTIFY = "updateNotifyEnabled"
        private const val KEY_UPDATE_SKIPPED = "skippedUpdateVersion"
        private const val KEY_UPDATE_KNOWN = "lastKnownUpdateVersion"
        private const val KEY_UPDATE_LAST_CHECK = "lastUpdateCheckMs"
        private const val KEY_DOWNLOAD_TREE = "downloadTreeUri"
        private const val KEY_PROXY_POOL = "proxyPool"
        private const val KEY_NOTIFY_PROXY = "notifyProxyEvents"
        // Kunci lama era VPN: dibiarkan supaya deteksi data lama tetap jalan.
        private const val KEY_NOTIFY_VPN = "notifyVpnEvents"
        private const val KEY_NOTIFY_DOWNLOAD = "notifyDownloads"
        private const val KEY_NOTIFY_SOUND = "notifySound"
        private const val KEY_RECENT_DOWNLOADS = "recentDownloads"
    }
}
