"""IronVeil Python Runtime Guard — Anti-Debug & Anti-Tamper for Python Scripts."""

import os
import sys
import time
from typing import Callable, Optional


def is_debugger_attached() -> bool:
    """Detect Python trace hooks (pdb, pydevd, debugpy) and Linux TracerPid."""
    if sys.gettrace() is not None:
        return True

    for env_key in ("PYDEVD_LOAD_VALUES_ASYNC", "DEBUGPY_LOG_DIR", "PYTHONBREAKPOINT"):
        if env_key in os.environ and os.environ[env_key]:
            return True

    status_path = "/proc/self/status"
    if os.path.exists(status_path):
        try:
            with open(status_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("TracerPid:"):
                        pid = int(line.split(":", 1)[1].strip())
                        if pid != 0:
                            return True
                        break
        except OSError:
            pass

    return False


def enforce_guard(on_tamper: Optional[Callable[[str], None]] = None) -> None:
    """Invoke callback or exit immediately if debugging/tracing is detected."""
    t0 = time.monotonic()
    attached = is_debugger_attached()
    elapsed = time.monotonic() - t0

    reason = None
    if attached:
        reason = "PYTHON_DEBUGGER_DETECTED"
    elif elapsed > 0.25:
        reason = "STEP_TIMING_ANOMALY"

    if reason:
        if on_tamper:
            on_tamper(reason)
        else:
            sys.exit(1)
