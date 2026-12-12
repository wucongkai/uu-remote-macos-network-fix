package io.github.wucongkai.uuhduproxy

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build

data class AppOption(
    val label: String,
    val packageName: String,
    val likelyUuRemote: Boolean
)

object UuPackageDetector {
    // Known or commonly used NetEase UU Remote / GameViewer Android package identifiers.
    private val knownPackages = listOf(
        "com.netease.gameviewer",
        "com.netease.uu.remote",
        "com.netease.uuremote",
        "com.netease.uu.gameviewer"
    )

    fun listLaunchableApps(context: Context): List<AppOption> {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val mainIntent = Intent(Intent.ACTION_MAIN, null).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(mainIntent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(mainIntent, 0)
        }

        val seen = HashSet<String>()
        val result = ArrayList<AppOption>()
        for (info in resolved) {
            val pkg = info.activityInfo?.packageName ?: continue
            if (pkg == selfPkg || !seen.add(pkg)) continue
            val label = info.loadLabel(pm)?.toString()?.trim().orEmpty().ifEmpty { pkg }
            result.add(AppOption(label, pkg, isLikelyUuRemote(pkg, label)))
        }

        result.sortWith(
            compareByDescending<AppOption> { it.likelyUuRemote }
                .thenBy { it.label.lowercase() }
        )
        return result
    }

    fun autoDetect(context: Context): AppOption? {
        val apps = listLaunchableApps(context)
        for (known in knownPackages) {
            apps.firstOrNull { it.packageName.equals(known, ignoreCase = true) }?.let { return it }
        }
        return apps.firstOrNull { it.likelyUuRemote }
    }

    fun resolveAppLabel(context: Context, packageName: String): String {
        if (packageName.isBlank()) return ""
        return try {
            val pm = context.packageManager
            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, 0)
            }
            pm.getApplicationLabel(appInfo)?.toString()?.trim().orEmpty().ifEmpty { packageName }
        } catch (_: Exception) {
            packageName
        }
    }

    fun isInstalled(context: Context, packageName: String): Boolean {
        if (packageName.isBlank()) return false
        return try {
            val pm = context.packageManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, 0)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun isLikelyUuRemote(pkg: String, label: String): Boolean {
        val lowerPkg = pkg.lowercase()
        val lowerLabel = label.lowercase()
        if (knownPackages.any { it.equals(lowerPkg, ignoreCase = true) }) return true
        if (lowerPkg.contains("gameviewer")) return true
        if (lowerPkg.contains("netease") && (lowerPkg.contains("remote") || lowerPkg.contains("uu"))) return true
        if (lowerLabel.contains("uu远程") || lowerLabel.contains("uu 远程") || lowerLabel.contains("gameviewer")) return true
        return false
    }
}
