package com.mask3d.trojanscanner
import android.content.Context
import org.json.JSONObject
enum class آفلاینStatus { CLEAN, MALICIOUS, NOT_FOUND, RATE_LIMITED, ERROR }
data class آفلاینLookupنتیجه(val status: آفلاینStatus, val malicious: Int = 0, val suspicious: Int = 0, val harmless: Int = 0, val undetected: Int = 0, val totalموتورها: Int = 0, val threatName: String? = null, val errorMessage: String? = null)
object آفلاینامضاClient {
 @Volatile private var hashes: Map<String,String>? = null
 private fun load(context: Context): Map<String,String> { hashes?.let { return it }; val map = mutableMapOf<String,String>(); try { val txt = context.assets.open("virus_signatures.json").bufferedReader().use { it.readText() }; val obj = JSONObject(txt).optJSONObject("sha256"); if (obj != null) { val keys = obj.keys(); while (keys.hasبعدی()) { val k = keys.next(); map[k.lowercase()] = obj.optString(k) } } } catch (_: Exception) {}; hashes = map; return map }
 fun lookupSha256(context: Context, sha256: String): آفلاینLookupنتیجه { val name = load(context)[sha256.lowercase()]; return if (name != null) آفلاینLookupنتیجه(آفلاینStatus.MALICIOUS, malicious = 1, totalموتورها = 1, threatName = name) else آفلاینLookupنتیجه(آفلاینStatus.NOT_FOUND, totalموتورها = 1) }
}
