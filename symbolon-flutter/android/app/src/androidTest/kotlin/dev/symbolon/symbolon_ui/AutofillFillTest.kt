package dev.symbolon.symbolon_ui

import android.content.Intent
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

// Android autofill end to end (SPEC 22.6), through the system itself: another
// app's sign-in screen, Symbolon's locked entry, the fill screen opened with
// the PIN, and the chosen login's values back in that app's fields. The
// widget tests (test/autofill_test.dart) play Android's side and could not
// see the system drop a fill: a Dataset sent back for a locked response.
//
// It needs a device set up in the app with a login saved for this test app
// (dev.symbolon.app.test, its signing key); integration_test/
// phone_demo_test.dart leaves one. tools/autofill_e2e.sh runs both.
class AutofillFillTest {
    companion object {
        // As phone_demo_test.dart saves them.
        const val USER = "autofill-user"
        const val PASSWORD = "autofill-Pass-7q2x"
        const val PIN = "246813"
        const val SERVICE = "dev.symbolon.app/dev.symbolon.symbolon_ui.SymbolonAutofillService"
    }

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(instrumentation)

    @Test
    fun aLoginSavedForAnAppFillsItsFields() {
        device.executeShellCommand("settings put secure autofill_service $SERVICE")
        // Another app: the test package, in a process of its own.
        instrumentation.context.startActivity(Intent(instrumentation.context, LoginActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        try {
            device.wait(Until.findObject(By.desc("login-user")), 10_000).click()

            // The locked entry: it names nothing, and opens the fill screen.
            val entry = device.wait(Until.findObject(By.text("Fill with Symbolon")), 20_000)
            assertNotNull("no \"Fill with Symbolon\" entry", entry)
            entry.click()

            // No fingerprint on the emulator: the PIN.
            val unlock = device.wait(Until.findObject(By.desc("Unlock")), 60_000)
            assertNotNull("the fill screen did not open", unlock)
            device.findObject(By.clazz("android.widget.EditText")).click()
            device.executeShellCommand("input text $PIN")
            device.wait(Until.findObject(By.desc("Unlock")), 5_000).click()

            // The only login saved for this app is chosen; Fill hands it back.
            val fill = device.wait(Until.findObject(By.desc("Fill")), 300_000)
            assertNotNull("no login offered to fill", fill)
            fill.click()

            // Both fields, as the login holds them.
            var state: String? = null
            val end = System.currentTimeMillis() + 30_000
            while (System.currentTimeMillis() < end && state != "$USER\n$PASSWORD") {
                state = device.findObject(By.desc("login-state"))?.text
                Thread.sleep(500)
            }
            assertEquals("$USER\n$PASSWORD", state)
        } finally {
            device.executeShellCommand("am force-stop ${instrumentation.context.packageName}")
        }
    }
}
