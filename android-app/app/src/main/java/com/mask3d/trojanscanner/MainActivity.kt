package com.mask3d.trojanscanner

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.hardware.display.DisplayManager
import android.os.Handler
import android.os.Looper
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.تنظیمات
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.LayoutInflater
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnبازگشتPressedCallback
import androidx.activity.result.contract.ActivityنتیجهContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.برنامهCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import kotlinx.coroutines.لغوlationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isفعال
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : برنامهCompatActivity() {

    companion object {
        private const val PREFS_NAME = "trojan_scanner_prefs"
        private const val KEY_VT_API = "vt_api_key"
        private const val VT_API_URL = "https://www.virustotal.com/gui/my-apikey"
        private const val PRIVACY_POLICY_URL =
            "https://github.com/hunter-pkg/Android-adb-تروجان-اسکنner/blob/main/PRIVACY_POLICY.md"
        private const val GITHUB_RELEASES_URL =
            "https://github.com/hunter-pkg/Android-adb-تروجان-اسکنner/releases/latest"
    }

    private enum class نتیجهTab {
        SIDELOAD,
        ACCESSIBILITY,
        THREATS
    }

    private lateinit var rootContainer: View
    private lateinit var rootScroll: ScrollView
    private lateinit var rootContent: LinearLayout

    private lateinit var tvنسخهBadge: TextView
    private lateinit var layoutبه‌روزرسانیBanner: LinearLayout
    private lateinit var tvبه‌روزرسانیBannerنسخه: TextView
    private lateinit var tvبه‌روزرسانیBannerSubtitle: TextView
    private lateinit var btnبه‌روزرسانیاطلاعات: ImageView
    private lateinit var btnبه‌روزرسانیAction: MaterialButton
    private lateinit var btnبه‌روزرسانیDismiss: ImageView

    private lateinit var cardSetup: View
    private lateinit var layoutVtBox: View
    private lateinit var cardTerminal: View
    private lateinit var layoutنتایج: View

    private lateinit var btnاسکنApk: MaterialButton
    private lateinit var btnآفلایناسکن: MaterialButton
    private lateinit var btnپایگاه امضای آفلایناسکن: MaterialButton

    private lateinit var etVtKey: EditText
    private lateinit var tvSavedKeyHint: TextView
    private lateinit var btnGetKeyHome: MaterialButton
    private lateinit var btnچسباندنKey: MaterialButton
    private lateinit var btnشروعVtاسکن: MaterialButton

    private lateinit var tvامنیتPosture: TextView
    private lateinit var btnامنModeHome: MaterialButton
    private lateinit var btnCheckبه‌روزرسانی‌ها: MaterialButton

    private lateinit var progressاسکن: ProgressBar
    private lateinit var tvاسکنPhase: TextView
    private lateinit var btnSkipVtWait: MaterialButton
    private lateinit var scrollTerminal: ScrollView
    private lateinit var tvTerminal: TextView

    private lateinit var cardVerdict: View
    private lateinit var tvVerdictTitle: TextView
    private lateinit var tvVerdictSubtitle: TextView
    private lateinit var cardVtخلاصه: LinearLayout
    private lateinit var tvVtخلاصهTitle: TextView
    private lateinit var tvVtخلاصهBody: TextView

    private lateinit var layoutStatRow: LinearLayout
    private lateinit var tvStatHint: TextView
    private lateinit var boxStatبرنامه‌ها: LinearLayout
    private lateinit var boxStatSideload: LinearLayout
    private lateinit var boxStatAcc: LinearLayout
    private lateinit var boxStatتهدیدها: LinearLayout

    private lateinit var tvStatبرنامه‌ها: TextView
    private lateinit var tvStatSideload: TextView
    private lateinit var tvStatAcc: TextView
    private lateinit var tvStatتهدیدها: TextView

    private lateinit var tvFindingsHeader: TextView
    private lateinit var containerFindings: LinearLayout
    private lateinit var btnToggleLog: MaterialButton
    private lateinit var btnکپیگزارش: MaterialButton
    private lateinit var btnاشتراک‌گذاریگزارش: MaterialButton
    private lateinit var btnامنModeنتایج: MaterialButton
    private lateinit var btnاسکنAgain: MaterialButton

    private val terminalBuilder = SpannableStringBuilder()
    private val plainLogLines = mutableListOf<String>()
    private val skipVtFlag = AtomicBoolean(false)
    private var lastخلاصه: اسکنخلاصه? = null
    private var activeTab: نتیجهTab = نتیجهTab.THREATS
    private var latestReleaseUrl: String = GITHUB_RELEASES_URL
    private var userScrolledLogUp: Boolean = false
    private var lastPosture: دستگاهPosture? = null
    private var displayListenerRegistered: Boolean = false
    private var activeاسکنJob: Job? = null
    private var isدر حال اسکن: Boolean = false
    private var scanSessionId: Int = 0
    private var cancelاسکنDialog: AlertDialog? = null
    private var latestبه‌روزرسانینتیجه: GitHubبه‌روزرسانینتیجه? = null
    private var updateBannerDismissed: Boolean = false
    private var isدر حال بررسیبه‌روزرسانی‌ها: Boolean = false
    private val mainHandler = Handler(Looper.getMainLooper())

    private val displayListener = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(displayId: Int) {
            runOnUiThread { loadنسخهAndPosture() }
        }
        override fun onDisplayحذفd(displayId: Int) {
            runOnUiThread { loadنسخهAndPosture() }
        }
        override fun onDisplayChanged(displayId: Int) {
            runOnUiThread { loadنسخهAndPosture() }
        }
    }

    private val apkپروندهPicker = registerForActivityنتیجه(
        ActivityنتیجهContracts.باز کردنDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            startStandaloneApkاسکن(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        findViewById<View>(R.id.cardپایگاه امضای آفلاین).visibility = View.GONE
        findViewById<View>(R.id.btnCheckبه‌روزرسانی‌ها).visibility = View.GONE

        setupEdgeToEdgeInsets()
        bindViews()
        setupTerminalNestedScrolling()
        loadنسخهAndPosture()
        loadSavedApiKey()
        setupClickListeners()
        setupبازگشتNavigation()
        showSetupScreen()
    }

    override fun onDestroy() {
        mainHandler.removeCallbacksAndMessages(null)
        cancelاسکنDialog?.dismiss()
        cancelاسکنDialog = null
        activeاسکنJob?.cancel()
        activeاسکنJob = null
        super.onDestroy()
    }

    override fun onResume() {
        super.onResume()
        loadنسخهAndPosture()
        refreshنتایجForحذف نصبedبرنامه‌ها()
        if (layoutنتایج.visibility == View.VISIBLE && lastخلاصه != null) {
            mainHandler.postDelayed({ refreshنتایجForحذف نصبedبرنامه‌ها() }, 350L)
        }
        try {
            if (!displayListenerRegistered) {
                val dm = getسیستمService(Context.DISPLAY_SERVICE) as? DisplayManager
                dm?.registerDisplayListener(displayListener, Handler(Looper.getMainLooper()))
                displayListenerRegistered = true
            }
        } catch (_: Exception) {
            // امن fallback
        }
    }

    override fun onPause() {
        super.onPause()
        try {
            if (displayListenerRegistered) {
                val dm = getسیستمService(Context.DISPLAY_SERVICE) as? DisplayManager
                dm?.unregisterDisplayListener(displayListener)
                displayListenerRegistered = false
            }
        } catch (_: Exception) {
            // امن fallback
        }
    }

    private fun setupEdgeToEdgeInsets() {
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isبرنامهearanceLightStatusBars = false
            isبرنامهearanceLightNavigationBars = false
        }

        val outer = findViewById<View>(R.id.rootContainer)
        val extraTop = (8 * resources.displayMetrics.density).toInt()
        val extraBottom = (12 * resources.displayMetrics.density).toInt()

        ViewCompat.setOnبرنامهlyWindowInsetsListener(outer) { v, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime()
            )
            v.setPadding(bars.left, bars.top + extraTop, bars.right, bars.bottom + extraBottom)
            insets
        }
    }

    private fun bindViews() {
        rootContainer = findViewById(R.id.rootContainer)
        rootScroll = findViewById(R.id.rootScroll)
        rootContent = findViewById(R.id.rootContent)

        tvنسخهBadge = findViewById(R.id.tvنسخهBadge)
        layoutبه‌روزرسانیBanner = findViewById(R.id.layoutبه‌روزرسانیBanner)
        tvبه‌روزرسانیBannerنسخه = findViewById(R.id.tvبه‌روزرسانیBannerنسخه)
        tvبه‌روزرسانیBannerSubtitle = findViewById(R.id.tvبه‌روزرسانیBannerSubtitle)
        btnبه‌روزرسانیاطلاعات = findViewById(R.id.btnبه‌روزرسانیاطلاعات)
        btnبه‌روزرسانیAction = findViewById(R.id.btnبه‌روزرسانیAction)
        btnبه‌روزرسانیDismiss = findViewById(R.id.btnبه‌روزرسانیDismiss)

        cardSetup = findViewById(R.id.cardSetup)
        layoutVtBox = findViewById(R.id.layoutVtBox)
        cardTerminal = findViewById(R.id.cardTerminal)
        layoutنتایج = findViewById(R.id.layoutنتایج)

        btnاسکنApk = findViewById(R.id.btnاسکنApk)
        btnآفلایناسکن = findViewById(R.id.btnآفلایناسکن)
        btnپایگاه امضای آفلایناسکن = findViewById(R.id.btnپایگاه امضای آفلایناسکن)

        etVtKey = findViewById(R.id.etVtKey)
        tvSavedKeyHint = findViewById(R.id.tvSavedKeyHint)
        btnGetKeyHome = findViewById(R.id.btnGetKeyHome)
        btnچسباندنKey = findViewById(R.id.btnچسباندنKey)
        btnشروعVtاسکن = findViewById(R.id.btnشروعVtاسکن)

        tvامنیتPosture = findViewById(R.id.tvامنیتPosture)
        btnامنModeHome = findViewById(R.id.btnامنModeHome)
        btnCheckبه‌روزرسانی‌ها = findViewById(R.id.btnCheckبه‌روزرسانی‌ها)

        progressاسکن = findViewById(R.id.progressاسکن)
        tvاسکنPhase = findViewById(R.id.tvاسکنPhase)
        btnSkipVtWait = findViewById(R.id.btnSkipVtWait)
        scrollTerminal = findViewById(R.id.scrollTerminal)
        tvTerminal = findViewById(R.id.tvTerminal)

        cardVerdict = findViewById(R.id.cardVerdict)
        tvVerdictTitle = findViewById(R.id.tvVerdictTitle)
        tvVerdictSubtitle = findViewById(R.id.tvVerdictSubtitle)
        cardVtخلاصه = findViewById(R.id.cardVtخلاصه)
        tvVtخلاصهTitle = findViewById(R.id.tvVtخلاصهTitle)
        tvVtخلاصهBody = findViewById(R.id.tvVtخلاصهBody)

        layoutStatRow = findViewById(R.id.layoutStatRow)
        tvStatHint = findViewById(R.id.tvStatHint)
        boxStatبرنامه‌ها = findViewById(R.id.boxStatبرنامه‌ها)
        boxStatSideload = findViewById(R.id.boxStatSideload)
        boxStatAcc = findViewById(R.id.boxStatAcc)
        boxStatتهدیدها = findViewById(R.id.boxStatتهدیدها)

        tvStatبرنامه‌ها = findViewById(R.id.tvStatبرنامه‌ها)
        tvStatSideload = findViewById(R.id.tvStatSideload)
        tvStatAcc = findViewById(R.id.tvStatAcc)
        tvStatتهدیدها = findViewById(R.id.tvStatتهدیدها)

        tvFindingsHeader = findViewById(R.id.tvFindingsHeader)
        containerFindings = findViewById(R.id.containerFindings)
        btnToggleLog = findViewById(R.id.btnToggleLog)
        btnکپیگزارش = findViewById(R.id.btnکپیگزارش)
        btnاشتراک‌گذاریگزارش = findViewById(R.id.btnاشتراک‌گذاریگزارش)
        btnامنModeنتایج = findViewById(R.id.btnامنModeنتایج)
        btnاسکنAgain = findViewById(R.id.btnاسکنAgain)
    }

    @SuppressLint("ClickableViewدسترسی‌پذیری")
    private fun setupTerminalNestedScrolling() {
        scrollTerminal.setOnTouchListener { v, event ->
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN, MotionEvent.ACTION_MOVE -> {
                    v.parent?.requestDisallowInterceptTouchEvent(true)
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    v.parent?.requestDisallowInterceptTouchEvent(false)
                }
            }
            false
        }

        scrollTerminal.setOnScrollChangeListener { _, _, scrollY, _, _ ->
            val child = scrollTerminal.getChildAt(0) ?: return@setOnScrollChangeListener
            val distanceFromBottom = (child.bottom - (scrollTerminal.height + scrollY))
            userScrolledLogUp = distanceFromBottom > 60
        }
    }

    private fun getنصب‌شدهنسخهName(): String {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageاطلاعات(
                    packageName,
                    android.content.pm.PackageManager.PackageاطلاعاتFlags.of(0L)
                ).versionName ?: "1.4.4"
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageاطلاعات(packageName, 0).versionName ?: "1.4.4"
            }
        } catch (_: Exception) {
            "1.4.4"
        }
    }

    private fun loadنسخهAndPosture() {
        val ver = getنصب‌شدهنسخهName()
        tvنسخهBadge.text = "v$ver (نصب‌شده)"

        val posture = اسکنnerموتور(this).collectدستگاهPosture()
        lastPosture = posture
        val adbText = when {
            posture.adbفعال && posture.wifiAdbفعال -> "USB+WiFi On"
            posture.adbفعال -> "On"
            posture.wifiAdbفعال -> "WiFi On"
            else -> "Off"
        }
        val dispText = if (posture.virtualDisplays.isخالی()) {
            "هیچ‌کدام"
        } else {
            "${posture.virtualDisplays.size} فعال"
        }
        tvامنیتPosture.text =
            "Patch: ${posture.securityPatch} • USB Debug: $adbText • Virtual Displays: $dispText"

        val hasAlert = posture.adbفعال || posture.wifiAdbفعال || posture.virtualDisplays.isخیرtخالی()
        tvامنیتPosture.setTextColor(
            if (hasAlert) Color.parseColor("#FFAB00")
            else ContextCompat.getColor(this, R.color.text_secondary)
        )
    }

    private fun loadSavedApiKey() {
        val prefs = getاشتراک‌گذاریdPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val saved = prefs.getString(KEY_VT_API, "").orخالی()
        if (saved.isخیرtBlank()) {
            etVtKey.setText(saved)
            tvSavedKeyHint.visibility = View.VISIBLE
            tvSavedKeyHint.text = "Saved پایگاه امضای آفلاین کلید API loaded. Tap Save & اسکن to run."
        } else {
            tvSavedKeyHint.visibility = View.GONE
        }
    }

    private fun setupClickListeners() {
        btnبه‌روزرسانیAction.setOnClickListener {
            val targetUrl = latestبه‌روزرسانینتیجه?.apkدانلودUrl?.ifBlank { latestReleaseUrl } ?: latestReleaseUrl
            openUrlInBrowser(targetUrl)
        }

        btnبه‌روزرسانیاطلاعات.setOnClickListener {
            showبه‌روزرسانیاطلاعاتDialog()
        }

        btnبه‌روزرسانیDismiss.setOnClickListener {
            updateBannerDismissed = true
            layoutبه‌روزرسانیBanner.visibility = View.GONE
        }

        btnاسکنApk.setOnClickListener {
            try {
                apkپروندهPicker.launch(
                    arrayOf("application/vnd.android.package-archive", "application/octet-stream", "*/*")
                )
            } catch (_: Exception) {
                Toast.makeText(this, "Could not open file picker.", Toast.LENGTH_SHORT).show()
            }
        }

        btnآفلایناسکن.setOnClickListener {
            startدستگاهاسکن(vtApiKey = null)
        }

        

        findViewById<android.view.View>(R.id.btnحریم خصوصیPolicy).setOnClickListener {
            openUrlInBrowser(PRIVACY_POLICY_URL)
        }

        btnGetKeyHome.setOnClickListener {
            openUrlInBrowser(VT_API_URL)
        }

        

        btnشروعVtاسکن.setOnClickListener {
            val key = etVtKey.text.toString().trim()
            if (key.length < 20) {
                Toast.makeText(this, "چسباندن a valid پایگاه امضای آفلاین کلید API first.", Toast.LENGTH_LONG).show()
                return@setOnClickListener
            }
            getاشتراک‌گذاریdPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_VT_API, key)
                .apply()
            startدستگاهاسکن(vtApiKey = key)
        }

        tvامنیتPosture.setOnClickListener {
            showLivePostureDialog()
        }

        btnامنModeHome.setOnClickListener {
            showامنModeGuideDialog()
        }

        btnامنModeنتایج.setOnClickListener {
            showامنModeGuideDialog()
        }

        

        btnSkipVtWait.setOnClickListener {
            skipVtFlag.set(true)
            btnSkipVtWait.isفعال = false
            btnSkipVtWait.text = "SKIPPING..."
        }

        cardVtخلاصه.setOnClickListener {
            if (cardTerminal.visibility != View.VISIBLE) {
                cardTerminal.visibility = View.VISIBLE
                btnToggleLog.text = "HIDE CMD LOG"
            }
        }

        boxStatبرنامه‌ها.setOnClickListener {
            openAndroidهمهبرنامه‌هاتنظیمات()
        }

        boxStatSideload.setOnClickListener {
            val summary = lastخلاصه ?: return@setOnClickListener
            selectنتیجهTab(summary, نتیجهTab.SIDELOAD)
        }

        boxStatAcc.setOnClickListener {
            val summary = lastخلاصه ?: return@setOnClickListener
            selectنتیجهTab(summary, نتیجهTab.ACCESSIBILITY)
        }

        boxStatتهدیدها.setOnClickListener {
            val summary = lastخلاصه ?: return@setOnClickListener
            selectنتیجهTab(summary, نتیجهTab.THREATS)
        }

        btnToggleLog.setOnClickListener {
            if (cardTerminal.visibility == View.VISIBLE) {
                cardTerminal.visibility = View.GONE
                btnToggleLog.text = "SHOW CMD LOG"
            } else {
                cardTerminal.visibility = View.VISIBLE
                btnToggleLog.text = "HIDE CMD LOG"
            }
        }

        btnکپیگزارش.setOnClickListener {
            copyخلاصهToClipboard()
        }

        btnاشتراک‌گذاریگزارش.setOnClickListener {
            shareخلاصهگزارش()
        }

        btnاسکنAgain.setOnClickListener {
            showSetupScreen()
        }
    }

    

    private fun showبه‌روزرسانیاطلاعاتDialog() {
        val res = latestبه‌روزرسانینتیجه ?: return
        val titleText = if (res.apkاندازهLabel.isخیرtBlank()) {
            "به‌روزرسانی ${res.latestنسخه} (${res.apkاندازهLabel})"
        } else {
            "به‌روزرسانی ${res.latestنسخه}"
        }
        val notesپاک = res.releaseخیرtes
            .replace(Regex("""(?m)^#+\s*"""), "")
            .replace("**", "")
            .trim()
            .ifBlank {
                "A newer version of علی‌گارد (${res.latestنسخه}) is ready to download from GitHub Releases."
            }

        AlertDialog.Builder(this)
            .setTitle(titleText)
            .setMessage(notesپاک)
            .setPositiveButton("UPDATE") { _, _ ->
                val targetUrl = res.apkدانلودUrl.ifBlank { res.releaseUrl }
                openUrlInBrowser(targetUrl)
            }
            .setNeutralButton("RELEASE PAGE") { _, _ ->
                openUrlInBrowser(res.releaseUrl)
            }
            .setNegativeButton("CLOSE", null)
            .show()
    }

    private fun isPackageنصب‌شده(pkgName: String): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageاطلاعات(
                    pkgName,
                    android.content.pm.PackageManager.PackageاطلاعاتFlags.of(0L)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageاطلاعات(pkgName, 0)
            }
            true
        } catch (_: android.content.pm.PackageManager.Nameخیرtیافت شدException) {
            false
        } catch (_: Exception) {
            true
        }
    }

    private fun refreshنتایجForحذف نصبedبرنامه‌ها() {
        val summary = lastخلاصه ?: return
        if (summary.isStandaloneApkاسکن || layoutنتایج.visibility != View.VISIBLE) return

        val trackedPackages = linkedSetOf<String>()
        summary.findings.forEach { trackedPackages.add(it.packageName) }
        summary.sideloadedبرنامه‌ها.forEach { trackedPackages.add(it.packageName) }
        summary.accessibilityبرنامه‌ها.forEach { trackedPackages.add(it.packageName) }

        val removedPackages = trackedPackages.filterخیرt { isPackageنصب‌شده(it) }.toSet()
        if (removedPackages.isخالی()) return

        val newFindings = summary.findings.filterخیرt { removedPackages.contains(it.packageName) }
        val newنصب‌شده از منبع خارجی = summary.sideloadedبرنامه‌ها.filterخیرt { removedPackages.contains(it.packageName) }
        val newدسترسی‌پذیری = summary.accessibilityبرنامه‌ها.filterخیرt { removedPackages.contains(it.packageName) }
        val newاسکنnedNames = summary.scannedکاربربرنامهNames.filterخیرt { entry ->
            removedPackages.any { pkg -> entry.contains("($pkg)") }
        }

        val removedAdminتعداد = (summary.findings + summary.sideloadedبرنامه‌ها + summary.accessibilityبرنامه‌ها)
            .distinctBy { it.packageName }
            .count { removedPackages.contains(it.packageName) && it.hasفعالدستگاهAdmin }

        val newبحرانی = newFindings.count { it.riskLevel == خطرLevel.CRITICAL }
        val newبالا = newFindings.count { it.riskLevel == خطرLevel.HIGH }
        val newOverall = when {
            newبحرانی > 0 -> خطرLevel.CRITICAL
            newبالا > 0 -> خطرLevel.HIGH
            else -> خطرLevel.SAFE
        }
        val newمجموعبرنامه‌ها = (summary.totalکاربربرنامه‌ها - removedPackages.size)
            .coerceAtLeast(newنصب‌شده از منبع خارجی.size)

        val updatedخلاصه = summary.copy(
            totalکاربربرنامه‌ها = newمجموعبرنامه‌ها,
            sideloadedتعداد = newنصب‌شده از منبع خارجی.size,
            activeدسترسی‌پذیریتعداد = newدسترسی‌پذیری.size,
            activeدستگاهAdminتعداد = (summary.activeدستگاهAdminتعداد - removedAdminتعداد).coerceAtLeast(0),
            criticalتعداد = newبحرانی,
            highتعداد = newبالا,
            overallVerdict = newOverall,
            findings = newFindings,
            sideloadedبرنامه‌ها = newنصب‌شده از منبع خارجی,
            accessibilityبرنامه‌ها = newدسترسی‌پذیری,
            scannedکاربربرنامهNames = newاسکنnedNames
        )

        lastخلاصه = updatedخلاصه
        val savedTab = activeTab
        val savedLogVisible = cardTerminal.visibility == View.VISIBLE
        renderنتایج(
            summary = updatedخلاصه,
            targetTab = savedTab,
            scrollToTop = false,
            keepLogVisibility = savedLogVisible
        )

        val label = if (removedPackages.size == 1) {
            "حذف نصبed app removed from results."
        } else {
            "${removedPackages.size} uninstalled apps removed from results."
        }
        Toast.makeText(this, label, Toast.LENGTH_SHORT).show()
    }

    private fun showLivePostureDialog() {
        loadنسخهAndPosture()
        val p = lastPosture ?: اسکنnerموتور(this).collectدستگاهPosture()
        val patchStatus = if (p.patchOutdated) "Older than 6 months" else "Up to date"
        val usbStatus = if (p.adbفعال) "ON (Turn off in Developer Options if not in use)" else "OFF"
        val wifiStatus = if (p.wifiAdbفعال) "ON (Turn off in Developer Options if not in use)" else "OFF"
        val displayStatus = if (p.virtualDisplays.isخالی()) {
            "هیچ‌کدام detected"
        } else {
            p.virtualDisplays.joinToString("\n  • ", prefix = "\n  • ")
        }
        val msg = """
Live readings directly from your device:

• Android امنیت Patch: ${p.securityPatch} ($patchStatus)
• USB Debugging (ADB): $usbStatus
• Wireless Debugging: $wifiStatus
• فعال Virtual / Cast Displays: $displayStatus
        """.trimIndent()

        AlertDialog.Builder(this)
            .setTitle("Live دستگاه امنیت Posture")
            .setMessage(msg)
            .setPositiveButton("تأیید", null)
            .setNeutralButton("DEVELOPER OPTIONS") { _, _ ->
                try {
                    startActivity(Intent(تنظیمات.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))
                } catch (_: Exception) {
                    openAndroidهمهبرنامه‌هاتنظیمات()
                }
            }
            .show()
    }

    private fun showامنModeGuideDialog() {
        val message = """
If a banking trojan blocks you from tapping حذف نصب or closes تنظیمات automatically, restart into Android امن Mode:

1. Hold the Power button (or Power + Volume Up on newer phones) until the power menu appears.
2. Press and hold "Power off" or "Restart" on screen until "Reboot to safe mode" pops up, then tap تأیید.
3. Wait for your phone to boot with "امن mode" shown in the bottom corner (all third party trojans are disabled here).
4. باز کردن تنظیمات > امنیت > دستگاه Admin برنامه‌ها and turn OFF any suspicious app.
5. باز کردن تنظیمات > برنامه‌ها, find the suspicious app, and tap حذف نصب.
6. Restart your phone normally to exit امن Mode.
        """.trimIndent()

        AlertDialog.Builder(this)
            .setTitle("امن Mode تروجان Removal Guide")
            .setMessage(message)
            .setPositiveButton("GOT IT", null)
            .setNeutralButton("OPEN DEVICE ADMIN") { _, _ ->
                openدستگاهAdminتنظیمات()
            }
            .show()
    }

    private fun openUrlInBrowser(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: Exception) {
            Toast.makeText(this, "خیر browser found to open link.", Toast.LENGTH_SHORT).show()
        }
    }

    private fun openAndroidهمهبرنامه‌هاتنظیمات() {
        val candidates = listOf(
            Intent(تنظیمات.ACTION_APPLICATION_SETTINGS),
            Intent(تنظیمات.ACTION_MANAGE_ALL_APPLICATIONS_SETTINGS),
            Intent(تنظیمات.ACTION_SETTINGS)
        )
        for (intent in candidates) {
            try {
                startActivity(intent)
                return
            } catch (_: Exception) {
                // Try next fallback
            }
        }
    }

    private fun openدستگاهAdminتنظیمات() {
        val candidates = listOf(
            Intent().setClassName("com.android.settings", "com.android.settings.دستگاهAdminتنظیمات"),
            Intent(تنظیمات.ACTION_SECURITY_SETTINGS),
            Intent(تنظیمات.ACTION_SETTINGS)
        )
        for (intent in candidates) {
            try {
                startActivity(intent)
                return
            } catch (_: Exception) {
                // Try next fallback
            }
        }
    }

    private fun openبرنامهاطلاعاتPage(packageName: String) {
        try {
            val intent = Intent(تنظیمات.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.parse("package:$packageName")
            }
            startActivity(intent)
        } catch (_: Exception) {
            openAndroidهمهبرنامه‌هاتنظیمات()
        }
    }

    private fun setupبازگشتNavigation() {
        onبازگشتPressedDispatcher.addCallback(
            this,
            object : OnبازگشتPressedCallback(true) {
                override fun handleOnبازگشتPressed() {
                    when {
                        isدر حال اسکن -> showلغواسکنDialog()
                        layoutنتایج.visibility == View.VISIBLE -> showSetupScreen()
                        cardTerminal.visibility == View.VISIBLE -> showSetupScreen()
                        layoutVtBox.visibility == View.VISIBLE -> {
                            layoutVtBox.visibility = View.GONE
                        }
                        else -> finish()
                    }
                }
            }
        )
    }

    private fun showلغواسکنDialog() {
        if (cancelاسکنDialog?.isنمایشing == true) return
        val dialog = AlertDialog.Builder(this)
            .setTitle("لغو اسکن?")
            .setMessage("A scan is currently in progress. Do you want to cancel the scan and return to the home screen, or continue scanning?")
            .setPositiveButton("CANCEL SCAN") { _, _ ->
                cancelفعالاسکنAndGoHome()
            }
            .setNegativeButton("CONTINUE SCANNING", null)
            .create()
        dialog.setOnDismissListener {
            if (cancelاسکنDialog === dialog) {
                cancelاسکنDialog = null
            }
        }
        cancelاسکنDialog = dialog
        dialog.show()
    }

    private fun cancelفعالاسکنAndGoHome() {
        scanSessionId++
        isدر حال اسکن = false
        skipVtFlag.set(true)
        activeاسکنJob?.cancel()
        activeاسکنJob = null
        cancelاسکنDialog?.dismiss()
        cancelاسکنDialog = null
        window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        btnSkipVtWait.visibility = View.GONE
        showSetupScreen()
    }

    private fun showSetupScreen() {
        cancelاسکنDialog?.dismiss()
        cancelاسکنDialog = null
        rootContent.gravity = Gravity.TOP
        cardSetup.visibility = View.VISIBLE
        layoutVtBox.visibility = View.GONE
        cardTerminal.visibility = View.GONE
        layoutنتایج.visibility = View.GONE
        loadنسخهAndPosture()
        loadSavedApiKey()
        rootScroll.post { rootScroll.scrollTo(0, 0) }
    }

    private fun prepareTerminalForاسکن(): Int {
        activeاسکنJob?.cancel()
        activeاسکنJob = null
        cancelاسکنDialog?.dismiss()
        cancelاسکنDialog = null
        val mySession = ++scanSessionId
        isدر حال اسکن = true

        terminalBuilder.clear()
        plainLogLines.clear()
        userScrolledLogUp = false
        skipVtFlag.set(false)
        tvTerminal.text = ""
        progressاسکن.progress = 0
        tvاسکنPhase.text = "Initializing scanner..."
        btnSkipVtWait.visibility = View.GONE
        btnSkipVtWait.isفعال = true
        btnSkipVtWait.text = "SKIP VT WAIT & SHOW RESULTS"

        rootContent.gravity = Gravity.TOP
        cardSetup.visibility = View.GONE
        layoutنتایج.visibility = View.GONE
        cardTerminal.visibility = View.VISIBLE
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        return mySession
    }

    private fun startدستگاهاسکن(vtApiKey: String?) {
        val mySession = prepareTerminalForاسکن()

        activeاسکنJob = lifecycleScope.launch {
            try {
                val engine = اسکنnerموتور(this@MainActivity)
                val summary = withContext(Dispatchers.IO) {
                    engine.runFullاسکن(
                        vtApiKey = vtApiKey,
                        skipVtFlag = skipVtFlag,
                        onLog = { line, colorHex ->
                            withContext(Dispatchers.Main) {
                                if (scanSessionId == mySession && isدر حال اسکن) {
                                    appendTerminalLine(line, colorHex)
                                }
                            }
                        },
                        onProgress = { pct, phase ->
                            withContext(Dispatchers.Main) {
                                if (scanSessionId == mySession && isدر حال اسکن) {
                                    progressاسکن.progress = pct
                                    tvاسکنPhase.text = phase
                                }
                            }
                        },
                        onVtWaitVisible = { visible ->
                            withContext(Dispatchers.Main) {
                                if (scanSessionId == mySession && isدر حال اسکن) {
                                    btnSkipVtWait.visibility = if (visible) View.VISIBLE else View.GONE
                                }
                            }
                        }
                    )
                }
                if (isفعال && scanSessionId == mySession && isدر حال اسکن) {
                    isدر حال اسکن = false
                    cancelاسکنDialog?.dismiss()
                    cancelاسکنDialog = null
                    lastخلاصه = summary
                    renderنتایج(summary)
                }
            } catch (_: لغوlationException) {
                // اسکن cancelled by user via بازگشت button
            } finally {
                if (scanSessionId == mySession) {
                    isدر حال اسکن = false
                    activeاسکنJob = null
                    cancelاسکنDialog?.dismiss()
                    cancelاسکنDialog = null
                    window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    btnSkipVtWait.visibility = View.GONE
                }
            }
        }
    }

    private fun startStandaloneApkاسکن(apkUri: Uri) {
        val mySession = prepareTerminalForاسکن()
        val savedKey = getاشتراک‌گذاریdPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_VT_API, "")
            .orخالی()
            .takeIf { it.length >= 20 }

        activeاسکنJob = lifecycleScope.launch {
            try {
                val engine = اسکنnerموتور(this@MainActivity)
                val summary = withContext(Dispatchers.IO) {
                    engine.scanStandaloneApk(
                        apkUri = apkUri,
                        vtApiKey = savedKey,
                        onLog = { line, colorHex ->
                            withContext(Dispatchers.Main) {
                                if (scanSessionId == mySession && isدر حال اسکن) {
                                    appendTerminalLine(line, colorHex)
                                }
                            }
                        },
                        onProgress = { pct, phase ->
                            withContext(Dispatchers.Main) {
                                if (scanSessionId == mySession && isدر حال اسکن) {
                                    progressاسکن.progress = pct
                                    tvاسکنPhase.text = phase
                                }
                            }
                        }
                    )
                }
                if (isفعال && scanSessionId == mySession && isدر حال اسکن) {
                    isدر حال اسکن = false
                    cancelاسکنDialog?.dismiss()
                    cancelاسکنDialog = null
                    lastخلاصه = summary
                    renderنتایج(summary)
                }
            } catch (_: لغوlationException) {
                // اسکن cancelled by user via بازگشت button
            } finally {
                if (scanSessionId == mySession) {
                    isدر حال اسکن = false
                    activeاسکنJob = null
                    cancelاسکنDialog?.dismiss()
                    cancelاسکنDialog = null
                    window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                }
            }
        }
    }

    private fun appendTerminalLine(line: String, colorHex: String) {
        plainLogLines.add(line)
        val start = terminalBuilder.length
        terminalBuilder.append(line).append("\n")
        val parsedColor = try {
            Color.parseColor(colorHex)
        } catch (_: Exception) {
            Color.WHITE
        }
        terminalBuilder.setSpan(
            ForegroundColorSpan(parsedColor),
            start,
            terminalBuilder.length,
            Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
        )
        tvTerminal.text = terminalBuilder
        if (!userScrolledLogUp) {
            scrollTerminal.post {
                scrollTerminal.fullScroll(View.FOCUS_DOWN)
            }
        }
    }

    private fun renderنتایج(
        summary: اسکنخلاصه,
        targetTab: نتیجهTab = نتیجهTab.THREATS,
        scrollToTop: Boolean = true,
        keepLogVisibility: Boolean = false
    ) {
        if (!keepLogVisibility) {
            cardTerminal.visibility = View.GONE
            btnToggleLog.text = "SHOW CMD LOG"
        }
        layoutنتایج.visibility = View.VISIBLE

        if (summary.isStandaloneApkاسکن) {
            layoutStatRow.visibility = View.GONE
            tvStatHint.visibility = View.GONE
            when (summary.overallVerdict) {
                خطرLevel.CRITICAL -> {
                    cardVerdict.setبازگشتgroundResource(R.drawable.bg_badge_critical)
                    tvVerdictTitle.text = "HIGH RISK: TROJAN APK DETECTED!"
                    tvVerdictSubtitle.text =
                        "Do NOT install this APK file. Strong banking trojan or dropper indicators were found."
                }
                خطرLevel.HIGH -> {
                    cardVerdict.setبازگشتgroundResource(R.drawable.bg_badge_high)
                    tvVerdictTitle.text = "WARNING: SUSPICIOUS APK FILE"
                    tvVerdictSubtitle.text =
                        "مشکوک permissions or payload traits found. Only install if you fully trust the source."
                }
                خطرLevel.SAFE -> {
                    cardVerdict.setبازگشتgroundResource(R.drawable.bg_badge_safe)
                    tvVerdictTitle.text = "APK LOتأییدS SAFE"
                    tvVerdictSubtitle.text =
                        "خیر banking trojan markers, malformed manifests, or hidden dropper payloads detected in this APK."
                }
            }
        } else {
            layoutStatRow.visibility = View.VISIBLE
            tvStatHint.visibility = View.VISIBLE
            when (summary.overallVerdict) {
                خطرLevel.CRITICAL -> {
                    cardVerdict.setبازگشتgroundResource(R.drawable.bg_badge_critical)
                    tvVerdictTitle.text = "HIGH RISK: TROJAN DETECTED!"
                    tvVerdictSubtitle.text =
                        "Strong banking trojan or dropper signs found (${summary.criticalتعداد} critical). Inspect and uninstall flagged apps below."
                }
                خطرLevel.HIGH -> {
                    cardVerdict.setبازگشتgroundResource(R.drawable.bg_badge_high)
                    tvVerdictTitle.text = "WARNING: SUSPICIOUS APP FOUND"
                    tvVerdictSubtitle.text =
                        "مشکوک permissions or dropper traits detected. Check the flagged apps below and uninstall any you do not recognize."
                }
                خطرLevel.SAFE -> {
                    cardVerdict.setبازگشتgroundResource(R.drawable.bg_badge_safe)
                    tvVerdictTitle.text = "PHONE LOتأییدS SAFE"
                    tvVerdictSubtitle.text =
                        "خیر banking trojans, active دسترسی‌پذیری spyware hooks, or hidden dropper payloads found across ${summary.totalکاربربرنامه‌ها} user apps."
                }
            }
        }

        // Compact پایگاه امضای آفلاین خلاصه Card
        if (summary.vtModeفعال) {
            cardVtخلاصه.visibility = View.VISIBLE
            val cleanCnt = summary.vtRecords.count { it.httpCode == 200 && it.malicious == 0 }
            val flaggedCnt = summary.vtRecords.count { it.httpCode == 200 && it.malicious > 0 }
            val notDbCnt = summary.vtRecords.count { it.httpCode == 404 }
            tvVtخلاصهTitle.text = "پایگاه امضای آفلاین API v3 • ${summary.vtCheckedتعداد} Checked"
            tvVtخلاصهBody.text =
                "${summary.vtConnectionStatus}\nپاک: $cleanCnt • Flagged: $flaggedCnt • خیرt in DB: $notDbCnt (tap to view CMD log)"
        } else {
            cardVtخلاصه.visibility = View.GONE
        }

        tvStatبرنامه‌ها.text = summary.totalکاربربرنامه‌ها.toString()
        tvStatSideload.text = summary.sideloadedتعداد.toString()
        tvStatAcc.text = summary.activeدسترسی‌پذیریتعداد.toString()
        tvStatتهدیدها.text = (summary.criticalتعداد + summary.highتعداد).toString()

        selectنتیجهTab(summary, targetTab)
        if (scrollToTop) {
            rootScroll.post { rootScroll.scrollTo(0, 0) }
        }
    }

    private fun selectنتیجهTab(summary: اسکنخلاصه, tab: نتیجهTab) {
        activeTab = tab

        boxStatبرنامه‌ها.setبازگشتgroundResource(R.drawable.bg_card)
        boxStatSideload.setبازگشتgroundResource(
            if (tab == نتیجهTab.SIDELOAD) R.drawable.bg_card_selected else R.drawable.bg_card
        )
        boxStatAcc.setبازگشتgroundResource(
            if (tab == نتیجهTab.ACCESSIBILITY) R.drawable.bg_card_selected else R.drawable.bg_card
        )
        boxStatتهدیدها.setبازگشتgroundResource(
            if (tab == نتیجهTab.THREATS) R.drawable.bg_card_selected else R.drawable.bg_card
        )

        val itemsToDisplay: List<برنامهFinding> = if (summary.isStandaloneApkاسکن) {
            tvFindingsHeader.text = "APK Forensic جزئیات"
            summary.findings
        } else {
            when (tab) {
                نتیجهTab.SIDELOAD -> {
                    tvFindingsHeader.text = "نصب‌شده از منبع خارجی برنامه‌ها (${summary.sideloadedبرنامه‌ها.size})"
                    summary.sideloadedبرنامه‌ها
                }
                نتیجهTab.ACCESSIBILITY -> {
                    tvFindingsHeader.text = "فعال دسترسی‌پذیری برنامه‌ها (${summary.accessibilityبرنامه‌ها.size})"
                    summary.accessibilityبرنامه‌ها
                }
                نتیجهTab.THREATS -> {
                    if (summary.findings.isخالی()) {
                        tvFindingsHeader.text = "0 threats found. Tap any box above to inspect apps."
                    } else {
                        tvFindingsHeader.text = "شناسایی شد تهدیدها (${summary.findings.size})"
                    }
                    summary.findings
                }
            }
        }

        containerFindings.removeهمهViews()

        if (itemsToDisplay.isخالی()) {
            if (tab == نتیجهTab.SIDELOAD) {
                tvFindingsHeader.text = "0 sideloaded apps found. همه user apps came from official stores."
            } else if (tab == نتیجهTab.ACCESSIBILITY) {
                tvFindingsHeader.text = "0 apps have دسترسی‌پذیری Service turned ON."
            }
            return
        }

        val inflater = LayoutInflater.from(this)
        for (appItem in itemsToDisplay) {
            val card = inflater.inflate(R.layout.item_app_finding, containerFindings, false)
            bindFindingCard(card, appItem)
            containerFindings.addView(card)
        }
    }

    private fun bindFindingCard(card: View, finding: برنامهFinding) {
        val tvBadge = card.findViewById<TextView>(R.id.tvخطرBadge)
        val tvName = card.findViewById<TextView>(R.id.tvبرنامهName)
        val tvPkg = card.findViewById<TextView>(R.id.tvPackageName)
        val tvInstaller = card.findViewById<TextView>(R.id.tvInstaller)
        val tvدلایل = card.findViewById<TextView>(R.id.tvدلایل)
        val tvVt = card.findViewById<TextView>(R.id.tvVtنتیجه)
        val btnحذف نصب = card.findViewById<MaterialButton>(R.id.btnحذف نصب)
        val btnدسترسی‌پذیری = card.findViewById<MaterialButton>(R.id.btnدسترسی‌پذیری)
        val btnدستگاهAdmin = card.findViewById<MaterialButton>(R.id.btnدستگاهAdmin)
        val btnViewVt = card.findViewById<MaterialButton>(R.id.btnViewVt)
        val btnکپیهش = card.findViewById<MaterialButton>(R.id.btnکپیهش)

        tvName.text = finding.appName
        tvPkg.text = finding.packageName
        tvInstaller.text = "Source: ${finding.installerLabel}"

        when (finding.badgeType) {
            برنامهBadgeType.TROJAN_RISK -> {
                tvBadge.text = "TROJAN RISK"
                tvBadge.setبازگشتgroundResource(R.drawable.bg_badge_critical)
            }
            برنامهBadgeType.SUSPICIOUS -> {
                tvBadge.text = "SUSPICIOUS"
                tvBadge.setبازگشتgroundResource(R.drawable.bg_badge_high)
            }
            برنامهBadgeType.TRUSTED_MOD -> {
                tvBadge.text = "TRUSTED"
                tvBadge.setبازگشتgroundResource(R.drawable.bg_badge_safe)
            }
            برنامهBadgeType.SIDELOADED -> {
                tvBadge.text = "SIDELOADED"
                tvBadge.setبازگشتgroundResource(R.drawable.bg_badge_neutral)
            }
            برنامهBadgeType.ACCESSIBILITY_ACTIVE -> {
                tvBadge.text = "ACCESS. ON"
                tvBadge.setبازگشتgroundResource(R.drawable.bg_badge_high)
            }
            برنامهBadgeType.DEVICE_ADMIN_ACTIVE -> {
                tvBadge.text = "ADMIN ON"
                tvBadge.setبازگشتgroundResource(R.drawable.bg_badge_high)
            }
            برنامهBadgeType.APK_FILE -> {
                tvBadge.text = "APK SAFE"
                tvBadge.setبازگشتgroundResource(R.drawable.bg_badge_safe)
            }
        }

        tvدلایل.text = finding.reasons.joinToString("\n") { "• $it" }

        if (!finding.vtخلاصه.isNullOrBlank()) {
            tvVt.visibility = View.VISIBLE
            tvVt.text = "پایگاه امضای آفلاین: ${finding.vtخلاصه}"
            val colorRes = if (finding.vtخلاصه.startsWith("MALICIOUS")) {
                R.color.risk_critical
            } else {
                R.color.accent_cyan
            }
            tvVt.setTextColor(ContextCompat.getColor(this, colorRes))
        } else {
            tvVt.visibility = View.GONE
        }

        if (finding.isStandaloneApk) {
            btnحذف نصب.visibility = View.GONE
        } else {
            btnحذف نصب.visibility = View.VISIBLE
            btnحذف نصب.setOnClickListener {
                openبرنامهاطلاعاتPage(finding.packageName)
            }
        }

        if (finding.hasفعالدسترسی‌پذیری) {
            btnدسترسی‌پذیری.visibility = View.VISIBLE
            btnدسترسی‌پذیری.setOnClickListener {
                startActivity(Intent(تنظیمات.ACTION_ACCESSIBILITY_SETTINGS))
            }
        } else {
            btnدسترسی‌پذیری.visibility = View.GONE
        }

        if (finding.hasفعالدستگاهAdmin || (finding.declaresدستگاهAdmin && finding.riskLevel != خطرLevel.SAFE)) {
            btnدستگاهAdmin.visibility = View.VISIBLE
            btnدستگاهAdmin.setOnClickListener {
                openدستگاهAdminتنظیمات()
            }
        } else {
            btnدستگاهAdmin.visibility = View.GONE
        }

        if (finding.sha256.isخیرtBlank()) {
            btnViewVt.visibility = View.VISIBLE
            btnکپیهش.visibility = View.VISIBLE
            btnViewVt.setOnClickListener {
                openUrlInBrowser("https://www.virustotal.com/gui/file/${finding.sha256}")
            }
            btnکپیهش.setOnClickListener {
                val cb = getسیستمService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cb?.setPrimaryClip(ClipData.newPlainText("APK SHA256", finding.sha256))
                Toast.makeText(this, "SHA256 copied!", Toast.LENGTH_SHORT).show()
            }
        } else {
            btnViewVt.visibility = View.GONE
            btnکپیهش.visibility = View.GONE
        }
    }

    private fun buildFullگزارشText(summary: اسکنخلاصه): String {
        val ver = getنصب‌شدهنسخهName()
        return buildString {
            appendLine("=== علی‌گارد v$ver Full گزارش ===")
            appendLine("دستگاه: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE})")
            appendLine("امنیت Patch: ${summary.posture.securityPatch} | USB Debug: ${if (summary.posture.adbفعال) "ON" else "OFF"} | WiFi Debug: ${if (summary.posture.wifiAdbفعال) "ON" else "OFF"}")
            appendLine("Virtual Displays / Mirroring: ${if (summary.posture.virtualDisplays.isخالی()) "NONE" else summary.posture.virtualDisplays.joinToString(", ")}")
            appendLine("Verdict: ${summary.overallVerdict.name} | Duration: ${String.format(Locale.US, "%.1f", summary.scanDurationSec)}s")
            if (!summary.isStandaloneApkاسکن) {
                appendLine("کاربر برنامه‌ها: ${summary.totalکاربربرنامه‌ها} | OEM Preloads Skipped: ${summary.oemSkippedتعداد} | نصب‌شده از منبع خارجی: ${summary.sideloadedتعداد} | تهدیدها: ${summary.findings.size}")
                appendLine("فعال دسترسی‌پذیری: ${summary.activeدسترسی‌پذیریتعداد} | فعال کاربر Admins: ${summary.activeدستگاهAdminتعداد} | وی‌پی‌ان فعال: ${if (summary.vpnفعال) "YES" else "NO"}")
            }
            appendLine("پایگاه امضای آفلاین API: ${summary.vtConnectionStatus}")
            appendLine()

            if (summary.vtModeفعال) {
                appendLine("=== پایگاه امضای آفلاین API v3 Lookup جزئیات ===")
                if (summary.vtRecords.isخالی()) {
                    appendLine("خیر lookups performed.")
                } else {
                    for (rec in summary.vtRecords) {
                        appendLine("* ${rec.appName} (${rec.packageName})")
                        appendLine("  Status : ${rec.statusLabel}")
                        appendLine("  SHA256 : ${rec.sha256}")
                        appendLine("  جزئیات: ${rec.detailMessage}")
                        if (rec.flaggedارائه‌دهندهs.isخیرtخالی()) {
                            appendLine("  ارائه‌دهندهs: ${rec.flaggedارائه‌دهندهs.joinToString(", ")}")
                        }
                    }
                }
                appendLine()
            }

            appendLine("=== شناسایی شد تهدیدها (${summary.findings.size}) ===")
            if (summary.findings.isخالی()) {
                appendLine("خیر trojans or droppers found.")
            } else {
                for (f in summary.findings) {
                    appendLine("[${f.riskLevel.name}] ${f.appName} (${f.packageName}) | امتیاز: ${f.riskامتیاز}")
                    appendLine("  Source: ${f.installerLabel}")
                    if (f.sha256.isخیرtBlank()) appendLine("  SHA256: ${f.sha256}")
                    f.reasons.forEach { appendLine("  * $it") }
                    if (!f.vtخلاصه.isNullOrBlank()) appendLine("  * پایگاه امضای آفلاین: ${f.vtخلاصه}")
                }
            }
            appendLine()

            if (!summary.isStandaloneApkاسکن) {
                appendLine("=== نصب‌شده از منبع خارجی برنامه‌ها Inspected (${summary.sideloadedبرنامه‌ها.size}) ===")
                if (summary.sideloadedبرنامه‌ها.isخالی()) {
                    appendLine("هیچ‌کدام.")
                } else {
                    for (s in summary.sideloadedبرنامه‌ها) {
                        val vtPart = if (!s.vtخلاصه.isNullOrBlank()) " | VT: ${s.vtخلاصه}" else ""
                        appendLine("* ${s.appName} (${s.packageName}) | ${s.installerLabel} | ${s.badgeType.name}$vtPart")
                    }
                }
                appendLine()

                appendLine("=== همه کاربر برنامه‌ها Audited (${summary.scannedکاربربرنامهNames.size}) ===")
                for (u in summary.scannedکاربربرنامهNames) {
                    appendLine("* $u")
                }
                appendLine()
            }

            appendLine("=== Live Forensic Console Log ===")
            for (line in plainLogLines) {
                appendLine(line)
            }
        }
    }

    private fun copyخلاصهToClipboard() {
        val summary = lastخلاصه ?: return
        val report = buildFullگزارشText(summary)
        val clipboard = getسیستمService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        clipboard?.setPrimaryClip(ClipData.newPlainText("تروجان اسکن گزارش", report))
        Toast.makeText(this, "Full scan report copied to clipboard!", Toast.LENGTH_SHORT).show()
    }

    private fun shareخلاصهگزارش() {
        val summary = lastخلاصه ?: return
        val report = buildFullگزارشText(summary)
        val shareIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "علی‌گارد گزارش")
            putExtra(Intent.EXTRA_TEXT, report)
        }
        startActivity(Intent.createChooser(shareIntent, "اشتراک‌گذاری اسکن گزارش"))
    }
}
