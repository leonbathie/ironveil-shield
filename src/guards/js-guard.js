'use strict';

/**
 * Runtime JavaScript Anti-Reverse-Engineering Guard.
 * Detects debugger/DevTools timing anomalies, native function tampering,
 * and neutralizes console output in production environments.
 */
(function initAntiReaGuard(globalScope) {
  function isFunctionTampered(fn) {
    try {
      const str = Function.prototype.toString.call(fn);
      return !/\[native code\]/.test(str);
    } catch {
      return true;
    }
  }

  function startAntiDebugLoop(onDetected, intervalMs = 2000) {
    if (typeof setInterval !== 'function') return null;
    return setInterval(() => {
      const t0 = Date.now();
      // eslint-disable-next-line no-debugger
      debugger;
      const elapsed = Date.now() - t0;
      if (elapsed > 120) {
        onDetected('DEBUGGER_TIMING_ANOMALY');
      }
    }, intervalMs);
  }

  function neuterConsole() {
    if (typeof console === 'undefined') return;
    const noop = function () {};
    for (const method of ['log', 'debug', 'info', 'warn', 'table', 'trace']) {
      try {
        console[method] = noop;
      } catch {
        // Ignore non-writable properties
      }
    }
  }

  function verifyEnvironment(onDetected) {
    if (typeof fetch === 'function' && isFunctionTampered(fetch)) {
      onDetected('HOOKED_FETCH_DETECTED');
    }
    if (typeof JSON !== 'undefined' && isFunctionTampered(JSON.stringify)) {
      onDetected('HOOKED_JSON_DETECTED');
    }
  }

  const api = {
    isFunctionTampered,
    startAntiDebugLoop,
    neuterConsole,
    verifyEnvironment
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else if (globalScope) {
    globalScope.AntiReaGuard = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
