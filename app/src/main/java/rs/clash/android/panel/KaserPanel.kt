package rs.clash.android.panel

import android.content.SharedPreferences
import android.util.Base64
import androidx.core.content.edit
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLDecoder
import java.security.SecureRandom

/** Same panel flow as the stable Kaser VPN: device id + token, approval in /admin, /sub list. */
object KaserPanel {
	const val BASE = "https://kaser-vpn.www-zozoatya.workers.dev"
	const val PROFILE_NAME = "Kaser"

	sealed interface Result {
		data class Links(
			val lines: List<String>,
		) : Result

		data object Pending : Result

		data class Failure(
			val message: String,
		) : Result
	}

	private fun randomHex(bytes: Int): String {
		val b = ByteArray(bytes)
		SecureRandom().nextBytes(b)
		return b.joinToString("") { "%02x".format(it) }
	}

	fun credentials(prefs: SharedPreferences): Pair<String, String> {
		var id = prefs.getString("panel_id", null)
		var token = prefs.getString("panel_token", null)
		if (id == null || token == null) {
			id = randomHex(12)
			token = randomHex(24)
			prefs.edit {
				putString("panel_id", id)
				putString("panel_token", token)
			}
		}
		return id to token
	}

	private fun open(
		url: String,
		method: String,
	): HttpURLConnection =
		(URL(url).openConnection() as HttpURLConnection).apply {
			requestMethod = method
			connectTimeout = 15000
			readTimeout = 20000
			// A refresh must hit the panel, never a cached copy or a 304 of the old list.
			useCaches = false
			setRequestProperty("User-Agent", "KaserLab/0.2")
			setRequestProperty("Cache-Control", "no-cache, no-store, max-age=0")
			setRequestProperty("Pragma", "no-cache")
		}

	private fun describe(e: Exception): String {
		val chain = generateSequence<Throwable>(e) { it.cause }.map { it.javaClass.simpleName + (it.message?.let { m -> ": $m" } ?: "") }
		return chain.joinToString(" <- ").take(300)
	}

	/** Blocking. Call off the main thread. */
	fun sync(creds: Pair<String, String>): Result {
		val (id, token) = creds
		return try {
			val reg = open("$BASE/register", "POST")
			reg.doOutput = true
			reg.setRequestProperty("content-type", "application/json")
			reg.outputStream.use { it.write("""{"id":"$id","token":"$token"}""".toByteArray()) }
			val regCode = reg.responseCode
			if (regCode !in 200..299) return Result.Failure("Register failed (HTTP $regCode)")
			val approved = runCatching { JSONObject(reg.inputStream.bufferedReader().readText()).optBoolean("approved", false) }.getOrDefault(false)
			reg.disconnect()
			val sub = open("$BASE/sub?id=$id&token=$token&t=${System.currentTimeMillis()}", "GET")
			val code = sub.responseCode
			if (code == 403) {
				sub.disconnect()
				return Result.Pending
			}
			if (code !in 200..299) return Result.Failure("Sync failed (HTTP $code)")
			val body = sub.inputStream.bufferedReader().readText()
			sub.disconnect()
			if (!approved && body.isBlank()) return Result.Pending
			val lines = body.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
			Result.Links(lines)
		} catch (e: Exception) {
			Result.Failure("Network error: " + describe(e))
		}
	}

	// ---------- family protection (same levels as the stable Kaser VPN) ----------

	enum class Level(
		val label: String,
	) {
		OFF("Off"),
		LOW("Low"),
		MEDIUM("Medium"),
		HIGH("High"),
	}

	private const val LISTS = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite"

	fun level(prefs: SharedPreferences): Level = Level.entries.firstOrNull { it.name == prefs.getString("panel_level", null) } ?: Level.MEDIUM

	fun setLevel(
		prefs: SharedPreferences,
		level: Level,
	) = prefs.edit { putString("panel_level", level.name) }

	/** Blocking. Fresh copy when online, cached copy otherwise. */
	private fun fetchList(
		name: String,
		cacheDir: File,
	): List<String> {
		val cache = File(cacheDir, "kaser-list-$name.txt")
		val text =
			try {
				val c = open("$LISTS/$name.list", "GET")
				if (c.responseCode !in 200..299) throw java.io.IOException("HTTP ${c.responseCode}")
				val body = c.inputStream.bufferedReader().readText()
				c.disconnect()
				if (body.length > 2_000_000) throw java.io.IOException("too large")
				cache.writeText(body)
				body
			} catch (e: Exception) {
				if (cache.isFile) cache.readText() else ""
			}
		val ok = Regex("[A-Za-z0-9.+*_-]+")
		return text
			.lineSequence()
			.map { it.trim() }
			.filter { it.isNotEmpty() && !it.startsWith("#") && ok.matches(it) }
			.take(40000)
			.toList()
	}

	/** Domain lists for a level: (ads, adult). Blocking. */
	fun blocklists(
		level: Level,
		cacheDir: File,
	): Pair<List<String>, List<String>> {
		val adult = if (level == Level.OFF) emptyList() else fetchList("category-porn", cacheDir)
		val ads =
			when (level) {
				Level.MEDIUM -> fetchList("category-ads", cacheDir)
				Level.HIGH -> fetchList("category-ads-all", cacheDir)
				else -> emptyList()
			}
		return ads to adult
	}

	// ---------- links to Clash YAML ----------

	private fun b64(s: String): String {
		val bytes = Base64.decode(s.replace('-', '+').replace('_', '/').trimEnd('='), Base64.DEFAULT or Base64.NO_PADDING)
		return String(bytes, Charsets.UTF_8)
	}

	private fun dec(s: String): String = runCatching { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") }.getOrDefault(s)

	private class Parsed(
		val user: String,
		val password: String,
		val host: String,
		val port: Int,
		val query: Map<String, String>,
		val name: String,
	)

	private fun parse(link: String): Parsed? {
		val rest0 = link.substringAfter("://")
		val name = dec(rest0.substringAfter('#', ""))
		val noFrag = rest0.substringBefore('#')
		val query =
			noFrag
				.substringAfter('?', "")
				.split('&')
				.filter { it.contains('=') }
				.associate { dec(it.substringBefore('=')) to dec(it.substringAfter('=')) }
		val auth = noFrag.substringBefore('?').substringBefore('/')
		val userInfo = if (auth.contains('@')) auth.substringBeforeLast('@') else ""
		val hostPort = auth.substringAfterLast('@')
		val host: String
		val port: Int
		if (hostPort.startsWith("[")) {
			host = hostPort.substringAfter('[').substringBefore(']')
			port = hostPort.substringAfter("]:", "443").toIntOrNull() ?: 443
		} else {
			host = hostPort.substringBeforeLast(':')
			port = hostPort.substringAfterLast(':', "443").toIntOrNull() ?: 443
		}
		if (host.isEmpty()) return null
		return Parsed(dec(userInfo.substringBefore(':')), dec(userInfo.substringAfter(':', "")), host, port, query, name)
	}

	private fun linkToProxy(
		link: String,
		index: Int,
	): LinkedHashMap<String, Any>? {
		val scheme = link.substringBefore("://", "").lowercase()
		val p = LinkedHashMap<String, Any>()
		var name = ""
		try {
			when (scheme) {
				"vmess" -> {
					val j = JSONObject(b64(link.substring(8)))
					name = j.optString("ps")
					p["type"] = "vmess"
					p["server"] = j.getString("add")
					p["port"] = j.get("port").toString().toInt()
					p["uuid"] = j.getString("id")
					p["alterId"] = j.optString("aid", "0").toIntOrNull() ?: 0
					p["cipher"] = j.optString("scy", "auto").ifEmpty { "auto" }
					p["udp"] = true
					val net = j.optString("net", "tcp")
					val host = j.optString("host")
					val path = j.optString("path")
					if (j.optString("tls") == "tls") {
						p["tls"] = true
						val sni = j.optString("sni").ifEmpty { host }
						if (sni.isNotEmpty()) p["servername"] = sni
					}
					when (net) {
						"ws" -> {
							p["network"] = "ws"
							p["ws-opts"] = linkedMapOf("path" to path.ifEmpty { "/" }, "headers" to (if (host.isNotEmpty()) linkedMapOf("Host" to host) else linkedMapOf<String, Any>()))
						}
						"grpc" -> {
							p["network"] = "grpc"
							p["grpc-opts"] = linkedMapOf("grpc-service-name" to path)
						}
						"h2" -> {
							p["network"] = "h2"
							p["h2-opts"] = linkedMapOf("host" to (if (host.isNotEmpty()) listOf(host) else emptyList<String>()), "path" to path.ifEmpty { "/" })
						}
					}
				}
				"ss" -> {
					var rest = link.substring(5)
					if (rest.contains('#')) {
						name = dec(rest.substringAfter('#'))
						rest = rest.substringBefore('#')
					}
					val queryStr = rest.substringAfter('?', "")
					rest = rest.substringBefore('?')
					val userinfo: String
					val hostport: String
					if (rest.contains('@')) {
						val ui = rest.substringBeforeLast('@')
						hostport = rest.substringAfterLast('@')
						userinfo = if (ui.contains(':')) dec(ui) else b64(ui)
					} else {
						val d = b64(rest)
						userinfo = d.substringBeforeLast('@')
						hostport = d.substringAfterLast('@')
					}
					p["type"] = "ss"
					p["server"] = hostport.substringBeforeLast(':').trim('[', ']')
					p["port"] = hostport.trimEnd('/').substringAfterLast(':').toInt()
					p["cipher"] = userinfo.substringBefore(':')
					p["password"] = userinfo.substringAfter(':')
					p["udp"] = true
					val plugin = queryStr.split('&').firstOrNull { it.startsWith("plugin=") }?.substringAfter('=')?.let { dec(it) }
					if (plugin != null) {
						val parts = plugin.split(';')
						val opts = parts.drop(1).filter { it.contains('=') }.associate { it.substringBefore('=') to it.substringAfter('=') }
						if (parts[0].contains("obfs")) {
							p["plugin"] = "obfs"
							p["plugin-opts"] = linkedMapOf("mode" to (opts["obfs"] ?: "http"), "host" to (opts["obfs-host"] ?: ""))
						} else if (parts[0].contains("v2ray")) {
							p["plugin"] = "v2ray-plugin"
							p["plugin-opts"] = linkedMapOf("mode" to "websocket", "tls" to parts.contains("tls"), "host" to (opts["host"] ?: ""), "path" to (opts["path"] ?: "/"))
						}
					}
				}
				"vless", "trojan", "hysteria2", "hy2", "tuic" -> {
					val u = parse(link) ?: return null
					val q = u.query
					name = u.name
					val sec = q["security"] ?: ""
					val net = q["type"] ?: "tcp"
					val sni = q["sni"] ?: q["peer"] ?: ""
					val insecure = q["allowInsecure"] == "1" || q["insecure"] == "1"
					val alpn = q["alpn"]?.split(',')
					fun transport() {
						when (net) {
							"ws" -> {
								p["network"] = "ws"
								val h = q["host"]
								p["ws-opts"] = linkedMapOf("path" to (q["path"] ?: "/"), "headers" to (if (!h.isNullOrEmpty()) linkedMapOf("Host" to h) else linkedMapOf<String, Any>()))
							}
							"grpc" -> {
								p["network"] = "grpc"
								p["grpc-opts"] = linkedMapOf("grpc-service-name" to (q["serviceName"] ?: ""))
							}
							"h2", "http" -> {
								p["network"] = "h2"
								p["h2-opts"] = linkedMapOf("host" to (q["host"]?.let { listOf(it) } ?: emptyList<String>()), "path" to (q["path"] ?: "/"))
							}
						}
					}
					fun tlsBits(key: String) {
						if (sni.isNotEmpty()) p[key] = sni
						if (insecure) p["skip-cert-verify"] = true
						if (alpn != null) p["alpn"] = alpn
					}
					p["type"] = if (scheme == "hy2") "hysteria2" else scheme
					p["server"] = u.host
					p["port"] = u.port
					when (scheme) {
						"vless" -> {
							p["uuid"] = u.user
							p["udp"] = true
							q["flow"]?.takeIf { it.isNotEmpty() }?.let { p["flow"] = it }
							if (sec == "tls" || sec == "reality") {
								p["tls"] = true
								tlsBits("servername")
							}
							q["fp"]?.takeIf { it.isNotEmpty() }?.let { p["client-fingerprint"] = it }
							if (sec == "reality") p["reality-opts"] = linkedMapOf("public-key" to (q["pbk"] ?: ""), "short-id" to (q["sid"] ?: ""))
							transport()
						}
						"trojan" -> {
							p["password"] = u.user
							p["udp"] = true
							tlsBits("sni")
							transport()
						}
						"hysteria2", "hy2" -> {
							p["password"] = if (u.password.isNotEmpty()) "${u.user}:${u.password}" else u.user
							tlsBits("sni")
							q["obfs"]?.takeIf { it.isNotEmpty() }?.let {
								p["obfs"] = it
								p["obfs-password"] = q["obfs-password"] ?: ""
							}
						}
						"tuic" -> {
							p["uuid"] = u.user
							p["password"] = u.password
							p["udp"] = true
							tlsBits("sni")
							q["congestion_control"]?.let { p["congestion-controller"] = it }
							q["udp_relay_mode"]?.let { p["udp-relay-mode"] = it }
						}
					}
				}
				else -> return null
			}
			Unit
		} catch (e: Exception) {
			return null
		}
		p["name"] = name.ifEmpty { "${p["type"]}-${index + 1}" }
		return p
	}

	private fun quote(v: Any): String = JSONObject.quote(v.toString()).replace("\\/", "/")

	private fun emit(
		map: Map<String, Any>,
		indent: Int,
		sb: StringBuilder,
		firstPrefix: String? = null,
	) {
		val pad = "  ".repeat(indent)
		var first = true
		for ((k, v) in map) {
			val prefix = if (first && firstPrefix != null) firstPrefix else pad
			first = false
			when (v) {
				is Map<*, *> -> {
					@Suppress("UNCHECKED_CAST")
					val m = v as Map<String, Any>
					if (m.isEmpty()) {
						sb.append("$prefix$k: {}\n")
					} else {
						sb.append("$prefix$k:\n")
						emit(m, indent + 1, sb)
					}
				}
				is List<*> -> sb.append("$prefix$k: [${v.joinToString(", ") { quote(it ?: "") }}]\n")
				is Boolean, is Int, is Long -> sb.append("$prefix$k: $v\n")
				else -> sb.append("$prefix$k: ${quote(v)}\n")
			}
		}
	}

	/** Returns YAML and number of proxies converted. */
	fun toClashYaml(
		lines: List<String>,
		ads: List<String> = emptyList(),
		adult: List<String> = emptyList(),
	): Pair<String, Int> {
		val proxies = ArrayList<LinkedHashMap<String, Any>>()
		val seen = HashSet<String>()
		lines.forEachIndexed { i, l ->
			val p = linkToProxy(l.trim(), i) ?: return@forEachIndexed
			val base = p["name"] as String
			var n = base
			var c = 2
			while (!seen.add(n)) n = "$base ${c++}"
			p["name"] = n
			proxies.add(p)
		}
		val sb = StringBuilder()
		sb.append("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nipv6: false\n")
		sb.append("dns:\n  enable: true\n  ipv6: false\n  nameserver:\n    - 1.1.1.1\n    - 8.8.8.8\n")
		if (ads.isNotEmpty() || adult.isNotEmpty()) {
			sb.append("rule-providers:\n")
			for ((n, list) in listOf("kaser-ads" to ads, "kaser-adult" to adult)) {
				if (list.isEmpty()) continue
				sb.append("  $n:\n    type: inline\n    behavior: domain\n    payload:\n")
				for (d in list) sb.append("      - \"$d\"\n")
			}
		}
		sb.append("proxies:\n")
		for (p in proxies) emit(p, 2, sb, firstPrefix = "  - ")
		sb.append("proxy-groups:\n  - name: \"Kaser\"\n    type: select\n    proxies:\n")
		for (p in proxies) sb.append("      - ${quote(p["name"]!!)}\n")
		sb.append("rules:\n")
		if (ads.isNotEmpty()) sb.append("  - RULE-SET,kaser-ads,REJECT\n")
		if (adult.isNotEmpty()) sb.append("  - RULE-SET,kaser-adult,REJECT\n")
		sb.append("  - MATCH,Kaser\n")
		return sb.toString() to proxies.size
	}
}
