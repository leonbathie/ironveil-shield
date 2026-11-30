#ifndef IRONVEIL_WINDOWS_CAPTURE_GUARD_H
#define IRONVEIL_WINDOWS_CAPTURE_GUARD_H

#if defined(_WIN32)

#include <windows.h>

/* Apply to a top-level window owned by this process. Link with User32.
 * On failure, call GetLastError() before other Win32 calls. */
static inline BOOL ironveil_set_window_capture_protection(HWND window, BOOL enabled) {
#if defined(WDA_EXCLUDEFROMCAPTURE)
  const DWORD exclude_from_capture = WDA_EXCLUDEFROMCAPTURE;
#else
  /* The Win32 value is also accepted by earlier Windows versions. */
  const DWORD exclude_from_capture = 0x00000011u;
#endif
  return SetWindowDisplayAffinity(window, enabled ? exclude_from_capture : WDA_NONE);
}

#endif /* _WIN32 */

#endif /* IRONVEIL_WINDOWS_CAPTURE_GUARD_H */
