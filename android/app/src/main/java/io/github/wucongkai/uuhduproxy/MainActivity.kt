package io.github.wucongkai.uuhduproxy

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.text.method.ScrollingMovementMethod
import android.view.View
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import io.github.wucongkai.uuhduproxy.nativecore.uucore.Uucore
import org.json.JSONObject
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity(), AppState.Listener {

    private lateinit var statusDot: View
    private lateinit var statusText: TextView
    private lateinit var versionText: TextView
    private lateinit var statsText: TextView
    private lateinit var toggleButton: MaterialButton
    private lateinit var openUuButton: MaterialButton
    private lateinit var probeButton: MaterialButton
    private lateinit var probeResultText: TextView
    private lateinit var targetAppNameText: TextView
    private lateinit var targetAppPkgText: TextView
    private lateinit var selectAppButton: MaterialButton
    private lateinit var bypassLanSwitch: MaterialSwitch
    private lateinit var copyLogsButton: MaterialButton
    private lateinit var clearLogsButton: MaterialButton
    private lateinit var logTextView: TextView

    private val probeExecutor = Executors.newSingleThreadExecutor()

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            UuVpnService.start(this)
        } else {
            AppState.appendLog("WARN", "用户取消了系统 VPN 授权")
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        proceedStartVpn()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val rootView = findViewById<View>(R.id.rootScrollView)
        ViewCompat.setOnApplyWindowInsetsListener(rootView) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        ViewCompat.requestApplyInsets(rootView)

        bindViews()
        ensureDefaultTargetApp()
        renderTargetApp()
        renderOptions()
        wireActions()
    }

    override fun onStart() {
        super.onStart()
        AppState.addListener(this)
    }

    override fun onStop() {
        AppState.removeListener(this)
        super.onStop()
    }

    override fun onDestroy() {
        probeExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun bindViews() {
        statusDot = findViewById(R.id.statusDot)
        statusText = findViewById(R.id.statusText)
        versionText = findViewById(R.id.versionText)
        statsText = findViewById(R.id.statsText)
        toggleButton = findViewById(R.id.toggleButton)
        openUuButton = findViewById(R.id.openUuButton)
        probeButton = findViewById(R.id.probeButton)
        probeResultText = findViewById(R.id.probeResultText)
        targetAppNameText = findViewById(R.id.targetAppNameText)
        targetAppPkgText = findViewById(R.id.targetAppPkgText)
        selectAppButton = findViewById(R.id.selectAppButton)
        bypassLanSwitch = findViewById(R.id.bypassLanSwitch)
        copyLogsButton = findViewById(R.id.copyLogsButton)
        clearLogsButton = findViewById(R.id.clearLogsButton)
        logTextView = findViewById(R.id.logTextView)

        logTextView.movementMethod = ScrollingMovementMethod()
        val coreVer = runCatching { Uucore.version() }.getOrDefault("0.1.10")
        versionText.text = "v$coreVer"
    }

    private fun ensureDefaultTargetApp() {
        val saved = AppState.getTargetPackage(this)
        if (saved.isNotBlank() && UuPackageDetector.isInstalled(this, saved)) {
            return
        }
        val detected = UuPackageDetector.autoDetect(this)
        if (detected != null) {
            AppState.setTargetPackage(this, detected.packageName)
            AppState.appendLog("INFO", "已自动识别目标应用：${detected.label} (${detected.packageName})")
        }
    }

    private fun renderTargetApp() {
        val pkg = AppState.getTargetPackage(this)
        if (pkg.isBlank() || !UuPackageDetector.isInstalled(this, pkg)) {
            targetAppNameText.text = getString(R.string.hint_no_uu_found)
            targetAppPkgText.text = ""
            openUuButton.isEnabled = false
        } else {
            targetAppNameText.text = UuPackageDetector.resolveAppLabel(this, pkg)
            targetAppPkgText.text = pkg
            openUuButton.isEnabled = true
        }
    }

    private fun renderOptions() {
        bypassLanSwitch.isChecked = AppState.isBypassLanEnabled(this)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            bypassLanSwitch.isEnabled = false
        }
    }

    private fun wireActions() {
        toggleButton.setOnClickListener {
            if (AppState.snapshot.running) {
                UuVpnService.stop(this)
            } else {
                startWithChecks()
            }
        }

        selectAppButton.setOnClickListener {
            showAppPickerDialog()
        }

        openUuButton.setOnClickListener {
            val pkg = AppState.getTargetPackage(this)
            val launch = packageManager.getLaunchIntentForPackage(pkg)
            if (launch != null) {
                startActivity(launch)
            } else {
                Toast.makeText(this, "无法启动所选应用", Toast.LENGTH_SHORT).show()
            }
        }

        probeButton.setOnClickListener {
            runConnectivityProbe()
        }

        bypassLanSwitch.setOnCheckedChangeListener { _, checked ->
            AppState.setBypassLanEnabled(this, checked)
            if (AppState.snapshot.running) {
                Toast.makeText(this, "配置已保存，重启修复服务后生效", Toast.LENGTH_SHORT).show()
            }
        }

        copyLogsButton.setOnClickListener {
            val text = AppState.getLogs().joinToString("\n")
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("UU HDU Proxy Logs", text))
            Toast.makeText(this, "已复制运行日志", Toast.LENGTH_SHORT).show()
        }

        clearLogsButton.setOnClickListener {
            AppState.clearLogs()
        }
    }

    private fun startWithChecks() {
        val pkg = AppState.getTargetPackage(this)
        if (pkg.isBlank() || !UuPackageDetector.isInstalled(this, pkg)) {
            Toast.makeText(this, "请先选择 UU 远程应用", Toast.LENGTH_SHORT).show()
            showAppPickerDialog()
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        proceedStartVpn()
    }

    private fun proceedStartVpn() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnConsentLauncher.launch(prepareIntent)
        } else {
            UuVpnService.start(this)
        }
    }

    private fun showAppPickerDialog() {
        val apps = UuPackageDetector.listLaunchableApps(this)
        if (apps.isEmpty()) {
            Toast.makeText(this, "未读取到可启动的应用列表", Toast.LENGTH_SHORT).show()
            return
        }

        val currentPkg = AppState.getTargetPackage(this)
        val items = apps.map { app ->
            val tag = if (app.likelyUuRemote) " [推荐]" else ""
            "${app.label}$tag\n${app.packageName}"
        }.toTypedArray()
        val checkedIdx = apps.indexOfFirst { it.packageName == currentPkg }

        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.action_select_app)
            .setSingleChoiceItems(items, checkedIdx) { dialog, which ->
                val chosen = apps[which]
                AppState.setTargetPackage(this, chosen.packageName)
                renderTargetApp()
                AppState.appendLog("INFO", "已选择接管应用：${chosen.label} (${chosen.packageName})")
                if (AppState.snapshot.running) {
                    Toast.makeText(this, "已切换应用，请重新启动修复服务使其生效", Toast.LENGTH_SHORT).show()
                }
                dialog.dismiss()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun runConnectivityProbe() {
        probeButton.isEnabled = false
        probeResultText.visibility = View.VISIBLE
        probeResultText.setTextColor(ContextCompat.getColor(this, R.color.text_secondary))
        probeResultText.text = "正在通过 TCP DNS + 首包 TLS 拆包探测 api.nrd.nie.163.com ..."

        probeExecutor.execute {
            val rawJson = runCatching { Uucore.probeConnectivity(null) }
                .getOrElse { """{"ok":false,"message":"探测异常: ${it.message}"}""" }
            val (ok, msg) = runCatching {
                val obj = JSONObject(rawJson)
                obj.optBoolean("ok", false) to obj.optString("message", rawJson)
            }.getOrElse { false to rawJson }

            runOnUiThread {
                probeButton.isEnabled = true
                probeResultText.visibility = View.VISIBLE
                val color = if (ok) R.color.status_running else R.color.danger
                probeResultText.setTextColor(ContextCompat.getColor(this, color))
                probeResultText.text = msg
                AppState.appendLog(if (ok) "INFO" else "WARN", "连通性探测：$msg")
            }
        }
    }

    override fun onStateChanged(snapshot: TunnelSnapshot) {
        val running = snapshot.running
        statusText.text = getString(if (running) R.string.status_running else R.string.status_stopped)
        statusDot.setBackgroundColor(
            ContextCompat.getColor(this, if (running) R.color.status_running else R.color.status_stopped)
        )
        toggleButton.text = getString(if (running) R.string.action_stop else R.string.action_start)
        toggleButton.backgroundTintList = ColorStateList.valueOf(
            ContextCompat.getColor(this, if (running) R.color.danger else R.color.brand_primary)
        )
        statsText.text = getString(
            R.string.label_stats_template,
            snapshot.activeConns,
            snapshot.totalConns,
            snapshot.dnsQueries
        )
        selectAppButton.isEnabled = !running
        if (snapshot.lastError.isNotBlank() && !running) {
            probeResultText.visibility = View.VISIBLE
            probeResultText.setTextColor(ContextCompat.getColor(this, R.color.danger))
            probeResultText.text = snapshot.lastError
        }
    }

    override fun onLogsChanged(lines: List<String>) {
        logTextView.text = if (lines.isEmpty()) "暂无日志" else lines.joinToString("\n")
    }
}
