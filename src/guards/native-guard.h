#ifndef ANTI_REA_NATIVE_GUARD_H
#define ANTI_REA_NATIVE_GUARD_H

#include <stdint.h>
#include <stdbool.h>

#if defined(_WIN32)
  #include <windows.h>
#elif defined(__linux__)
  #include <sys/ptrace.h>
  #include <stdio.h>
  #include <string.h>
#elif defined(__APPLE__)
  #include <sys/types.h>
  #include <sys/sysctl.h>
  #include <unistd.h>
#endif

/*
 * Recommended Release Compiler Flags (Anti-REA):
 *   GCC/Clang: -O3 -s -fvisibility=hidden -fno-rtti -fno-unwind-tables
 *   MSVC:      /O2 /GL /DNDEBUG (do NOT ship .pdb files)
 */

static inline bool anti_rea_is_debugger_attached(void) {
#if defined(_WIN32)
  if (IsDebuggerPresent()) {
    return true;
  }
  BOOL remote = FALSE;
  if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) {
    return true;
  }
  return false;

#elif defined(__linux__)
  FILE* f = fopen("/proc/self/status", "r");
  if (f) {
    char line[256];
    while (fgets(line, sizeof(line), f)) {
      if (strncmp(line, "TracerPid:", 10) == 0) {
        int pid = 0;
        sscanf(line + 10, "%d", &pid);
        fclose(f);
        if (pid != 0) return true;
        break;
      }
    }
    if (f) fclose(f);
  }
  return false;

#elif defined(__APPLE__)
  struct kinfo_proc info;
  size_t size = sizeof(info);
  int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
  memset(&info, 0, sizeof(info));
  if (sysctl(mib, 4, &info, &size, NULL, 0) == 0) {
    return (info.kp_proc.p_flag & P_TRACED) != 0;
  }
  return false;

#else
  return false;
#endif
}

static inline void anti_rea_deobfuscate(char* buf, size_t len, uint8_t key) {
  for (size_t i = 0; i < len; ++i) {
    buf[i] ^= (char)(key + (uint8_t)(i & 0xFF));
  }
}

static inline void anti_rea_enforce(void (*on_tamper)(void)) {
  if (anti_rea_is_debugger_attached()) {
    if (on_tamper) {
      on_tamper();
    }
  }
}

#endif /* ANTI_REA_NATIVE_GUARD_H */
