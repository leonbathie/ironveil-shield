package security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Debug
import android.os.Looper
import android.view.Window
import android.view.WindowManager.LayoutParams
import java.io.File

/**
 * IronVeil Android Runtime Guard (Kotlin).
 * Protects sensitive windows and detects attached debuggers.
 */
object IronVeilAndroidGuard {

    /**
     * Excludes this window from Android screenshots and non-secure screen sharing.
     * Call on the main thread before showing sensitive content. Apply separately
     * to each new Activity or Dialog window that contains sensitive content.
     */
    @JvmStatic
    @JvmOverloads
    fun setScreenCaptureProtection(window: Window, enabled: Boolean = true) {
        check(Looper.myLooper() == Looper.getMainLooper()) {
            "Screen capture protection must be set on the Android main thread."
        }
        val flag = LayoutParams.FLAG_SECURE
        window.setFlags(if (enabled) flag else 0, flag)
    }

    fun isDebuggerAttached(context: Context): Boolean {
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) {
            return true
        }
        val isDebuggable = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (isDebuggable) {
            return true
        }
        return hasSuspiciousTracer()
    }

    private fun hasSuspiciousTracer(): Boolean {
        return try {
            val status = File("/proc/self/status").readText()
            val line = status.lineSequence().firstOrNull { it.startsWith("TracerPid:") } ?: return false
            val pid = line.substringAfter(":").trim().toIntOrNull() ?: 0
            pid != 0
        } catch (_: Exception) {
            false
        }
    }

    fun enforce(context: Context, onTamper: () -> Unit) {
        if (isDebuggerAttached(context)) {
            onTamper()
        }
    }
}
