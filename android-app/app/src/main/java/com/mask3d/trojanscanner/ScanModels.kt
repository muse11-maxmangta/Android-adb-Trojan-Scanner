package com.mask3d.trojanscanner

enum class خطرLevel {
    CRITICAL,
    HIGH,
    SAFE
}

enum class برنامهBadgeType {
    TROJAN_RISK,
    SUSPICIOUS,
    TRUSTED_MOD,
    SIDELOADED,
    ACCESSIBILITY_ACTIVE,
    DEVICE_ADMIN_ACTIVE,
    APK_FILE
}

data class VtCheckRecord(
    val appName: String,
    val packageName: String,
    val sha256: String,
    val httpCode: Int,
    val statusLabel: String,
    val malicious: Int,
    val suspicious: Int,
    val harmless: Int,
    val undetected: Int,
    val totalموتورها: Int,
    val flaggedارائه‌دهندهs: List<String>,
    val detailMessage: String
)

data class دستگاهPosture(
    val securityPatch: String,
    val patchOutdated: Boolean,
    val adbفعال: Boolean,
    val wifiAdbفعال: Boolean,
    val virtualDisplays: List<String>
)

data class برنامهFinding(
    val appName: String,
    val packageName: String,
    val installerLabel: String,
    val isنصب‌شده از منبع خارجی: Boolean,
    val isWhitelisted: Boolean,
    val hasفعالدسترسی‌پذیری: Boolean,
    val hasفعالدستگاهAdmin: Boolean = false,
    val declaresدستگاهAdmin: Boolean = false,
    val isStandaloneApk: Boolean = false,
    val riskامتیاز: Int,
    val riskLevel: خطرLevel,
    val badgeType: برنامهBadgeType,
    val reasons: List<String>,
    val sha256: String,
    val vtخلاصه: String? = null
)

data class اسکنخلاصه(
    val isStandaloneApkاسکن: Boolean = false,
    val totalکاربربرنامه‌ها: Int,
    val sideloadedتعداد: Int,
    val oemSkippedتعداد: Int,
    val whitelistedتعداد: Int,
    val activeدسترسی‌پذیریتعداد: Int,
    val activeدستگاهAdminتعداد: Int,
    val vpnفعال: Boolean,
    val posture: دستگاهPosture,
    val criticalتعداد: Int,
    val highتعداد: Int,
    val overallVerdict: خطرLevel,
    val findings: List<برنامهFinding>,
    val sideloadedبرنامه‌ها: List<برنامهFinding>,
    val accessibilityبرنامه‌ها: List<برنامهFinding>,
    val scannedکاربربرنامهNames: List<String>,
    val scanDurationSec: Double,
    val vtModeفعال: Boolean,
    val vtConnectionStatus: String,
    val vtCheckedتعداد: Int,
    val vtRecords: List<VtCheckRecord>
)
