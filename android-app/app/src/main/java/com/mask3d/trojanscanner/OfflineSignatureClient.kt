package com.mask3d.trojanscanner
import android.content.Context
import org.json.JSONObject
enum class OfflineStatus { FOUND, NOT_FOUND, UNAUTHORIZED, RATE_LIMITED, ERROR }
data class OfflineLookupResult(val status: OfflineStatus, val malicious: Int = 0, val suspicious: Int = 0, val harmless: Int = 0, val undetected: Int = 0, val totalEngines: Int = 0, val httpCode: Int = 0, val fileType: String? = null, val flaggedVendors: List<String> = emptyList(), val message: String? = null)
object OfflineSignatureClient {
 @Volatile private var hashes: Map<String,String>? = null
 private fun load(context: Context): Map<String,String> { hashes?.let { return it }; val map = mutableMapOf<String,String>(); try { val txt = context.assets.open("virus_signatures.json").bufferedReader().use { it.readText() }; val obj = JSONObject(txt).optJSONObject("sha256"); if (obj != null) { val keys = obj.keys(); while (keys.hasNext()) { val k = keys.next(); map[k.lowercase()] = obj.optString(k) } } } catch (_: Exception) {}; hashes = map; return map }
 fun lookupSha256(context: Context, sha256: String?): OfflineLookupResult { val name = load(context)[sha256?.lowercase()]; return if (name != null) OfflineLookupResult(OfflineStatus.FOUND, httpCode = 200, malicious = 1, totalEngines = 1, flaggedVendors = listOf(name), message = name) else OfflineLookupResult(OfflineStatus.NOT_FOUND, httpCode = 404, totalEngines = 1) }
}
