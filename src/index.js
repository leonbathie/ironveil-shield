'use strict';

const { auditDirectory } = require('./auditor');
const { hardenDirectory, hardenJavaScript, hardenMarkupOrCss, hardenScript } = require('./hardener');

module.exports = {
  auditDirectory,
  hardenDirectory,
  hardenJavaScript,
  hardenMarkupOrCss,
  hardenScript
};
