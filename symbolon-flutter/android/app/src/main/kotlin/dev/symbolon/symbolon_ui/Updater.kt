package dev.symbolon.symbolon_ui

import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File

// Installing an update (SPEC 30.7). The app has already downloaded the APK
// and checked it against the release's signed checksums (the agent checks
// the signature; the app the file's SHA-256). This hands it to Android's
// package installer, which asks the person before it installs anything, and
// installs only an APK signed with the same key as this app.
object Updater {
    private const val ACTION = "dev.symbolon.symbolon_ui.INSTALL_STATUS"

    fun handle(a: Activity, call: MethodCall, result: MethodChannel.Result): Boolean {
        when (call.method) {
            "canInstallPackages" -> result.success(Build.VERSION.SDK_INT < 26 || a.packageManager.canRequestPackageInstalls())
            "openInstallSettings" -> {
                if (Build.VERSION.SDK_INT >= 26) {
                    a.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + a.packageName)))
                }
                result.success(true)
            }
            "installApk" -> install(a, call.arguments as String, result)
            else -> return false
        }
        return true
    }

    private fun install(a: Activity, path: String, result: MethodChannel.Result) {
        try {
            val apk = File(path)
            val pi = a.packageManager.packageInstaller
            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            params.setAppPackageName(a.packageName)
            if (Build.VERSION.SDK_INT >= 31) params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
            val id = pi.createSession(params)
            pi.openSession(id).use { s ->
                apk.inputStream().use { input ->
                    s.openWrite("symbolon.apk", 0, apk.length()).use { out ->
                        input.copyTo(out)
                        s.fsync(out)
                    }
                }
                val intent = Intent(a, InstallReceiver::class.java).setAction(ACTION)
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
                s.commit(PendingIntent.getBroadcast(a, id, intent, flags).intentSender)
            }
            result.success(true)
        } catch (e: Exception) {
            result.error("install", e.message ?: e.toString(), null)
        }
    }
}

// The installer's answer: its confirmation screen to show, or how it ended.
class InstallReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        when (i.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirm = if (Build.VERSION.SDK_INT >= 33) i.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                    else @Suppress("DEPRECATION") i.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                confirm?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (confirm != null) c.startActivity(confirm)
            }
            PackageInstaller.STATUS_SUCCESS -> {}
            PackageInstaller.STATUS_FAILURE_ABORTED -> Toast.makeText(c, "Update not installed", Toast.LENGTH_SHORT).show()
            else -> Toast.makeText(c, "Update not installed: " + (i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "the installer refused it"), Toast.LENGTH_LONG).show()
        }
    }
}
