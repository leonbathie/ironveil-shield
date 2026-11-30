'use strict';

const { auditDirectory } = require('./auditor');
const { hardenDirectory, hardenJavaScript } = require('./hardener');

module.exports = {
  auditDirectory,
  hardenDirectory,
  hardenJavaScript
};
