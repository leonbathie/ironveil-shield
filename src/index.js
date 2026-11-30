'use strict';

const { auditDirectory } = require('./auditor');
const { hardenDirectory, hardenJavaScript, hardenMarkupOrCss, hardenScript } = require('./hardener');
const { setCaptureProtection: setElectronCaptureProtection } = require('./guards/electron-capture-guard');
const { checkRelease } = require('./check-release');

module.exports = {
  auditDirectory,
  checkRelease,
  hardenDirectory,
  hardenJavaScript,
  hardenMarkupOrCss,
  hardenScript,
  setElectronCaptureProtection
};
