'use strict';

/**
 * Requests capture protection for an Electron window from the main process.
 * A true return value confirms the request, independent of capture tool behavior.
 */
function setCaptureProtection(window, enabled = true) {
  if (typeof enabled !== 'boolean') {
    throw new TypeError('enabled must be a boolean');
  }

  if (process.platform !== 'win32' && process.platform !== 'darwin') {
    return false;
  }
  if (!window || typeof window.setContentProtection !== 'function') {
    return false;
  }
  if (typeof window.isDestroyed === 'function' && window.isDestroyed()) {
    return false;
  }

  window.setContentProtection(enabled);
  return typeof window.isContentProtected !== 'function' || window.isContentProtected() === enabled;
}

module.exports = { setCaptureProtection };
