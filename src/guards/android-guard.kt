package security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Debug
import java.io.File

/**
 * IronVeil Android Runtime Guard (Kotlin).
 * Detects attached debuggers, debuggable manifest flags, and common instrumentation traces.
 */
object IronVeilAndroidGuard {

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
