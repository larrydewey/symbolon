package dev.symbolon.symbolon_ui

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import java.io.File
import java.util.concurrent.TimeUnit

// The household's key refresh (SPEC 30.3): while this device's security
// update or refresh is still to run, about every 15 minutes the agent asks
// the relay, without the PIN (`device waiting DIR`), whether another of the
// household's devices is waiting on this one. Each such device becomes a
// notification that opens the app, so nobody has to know to go and look.
class RefreshWorker(context: Context, params: WorkerParameters) : Worker(context, params) {
    override fun doWork(): Result {
        val dir = inputData.getString("dir") ?: return Result.failure()
        check(applicationContext, dir)
        return Result.success()
    }

    companion object {
        private const val CHANNEL = "household-refresh"
        private const val WORK = "symbolon-household-refresh"

        /** Starts the periodic check (kept across restarts by WorkManager). */
        fun watch(c: Context, dir: String) {
            val req = PeriodicWorkRequestBuilder<RefreshWorker>(15, TimeUnit.MINUTES)
                .setInputData(workDataOf("dir" to dir))
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            WorkManager.getInstance(c).enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.UPDATE, req)
        }

        /** Stops it once nothing is due here any more. */
        fun stop(c: Context) = WorkManager.getInstance(c).cancelUniqueWork(WORK)

        /** Runs the agent once and shows a notification per waiting device. */
        fun check(c: Context, dir: String) {
            val out = run(c, dir) ?: return
            // Nothing is due here any more (finished on this device, or
            // not set up): the periodic check ends itself.
            if (out.lines().any { it.trim() == "nothing-due" }) { stop(c); return }
            out.lines().filter { it.startsWith("waiting ") }.forEach { line ->
                runCatching {
                    val p = line.trim().split(" ")
                    if (p.size == 3 && Regex("^[0-9a-f]{16}$").matches(p[1])) show(c, p[1], unhex(p[2]))
                }
            }
        }

        // The agent's output, or null when it failed or took over 2
        // minutes. Standard error goes to the same pipe, read on its own
        // thread, so neither a full pipe nor a hung agent holds the worker.
        private fun run(c: Context, dir: String): String? {
            val bin = File(c.applicationInfo.nativeLibraryDir, "libsymbolon.so").absolutePath
            return try {
                val p = ProcessBuilder(bin, "device", "waiting", dir).redirectErrorStream(true).start()
                p.outputStream.close()
                val buf = StringBuilder()
                val reader = Thread { runCatching { p.inputStream.bufferedReader().forEachLine { synchronized(buf) { buf.append(it).append('\n') } } } }
                reader.start()
                if (!p.waitFor(120, TimeUnit.SECONDS)) { p.destroyForcibly(); return null }
                reader.join(5000)
                if (p.exitValue() != 0) null else synchronized(buf) { buf.toString() }
            } catch (e: Exception) {
                null
            }
        }

        private fun unhex(h: String): String =
            if (h == "-" || h.length % 2 != 0 || !Regex("^[0-9a-f]*$").matches(h)) "" else String(ByteArray(h.length / 2) { h.substring(it * 2, it * 2 + 2).toInt(16).toByte() }, Charsets.UTF_8)

        private fun show(c: Context, id: String, name: String) {
            val nm = c.getSystemService(NotificationManager::class.java)
            if (Build.VERSION.SDK_INT >= 26 && nm.getNotificationChannel(CHANNEL) == null) {
                nm.createNotificationChannel(NotificationChannel(CHANNEL, "Household key refresh", NotificationManager.IMPORTANCE_HIGH).apply {
                    description = "When another of your devices is waiting for this one to finish a security update"
                })
            }
            if (Build.VERSION.SDK_INT >= 33 && c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
            val who = if (name.isNotBlank()) name else "Another of your devices"
            val open = PendingIntent.getActivity(c, 1, Intent(c, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val text = "Open Symbolon and tap \"Finish the update\" to refresh your household's keys together."
            val n = NotificationCompat.Builder(c, CHANNEL)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentTitle("$who is waiting for this device")
                .setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setContentIntent(open)
                .setAutoCancel(true)
                .build()
            try {
                // One per waiting device: a later check replaces it.
                NotificationManagerCompat.from(c).notify(("refresh-$id").hashCode(), n)
            } catch (e: SecurityException) {
                // notifications turned off
            }
        }
    }
}
