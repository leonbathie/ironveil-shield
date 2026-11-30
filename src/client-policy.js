'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { TextDecoder } = require('node:util');

const POLICY_KEYS = new Set(['privateSourceDirs', 'forbiddenPaths', 'forbiddenText']);
const MAX_POLICY_BYTES = 256 * 1024;
const MAX_RULES = 64;
const MAX_RULE_BYTES = 4096;
const MAX_PRIVATE_ENTRIES = 100_000;
const MAX_PRIVATE_BYTES = 128 * 1024 * 1024;

class ClientPolicyError extends Error {}

function readBoundedFile(filename, byteLimit) {
  const entry = fs.lstatSync(filename);
  if (!entry.isFile()) throw new ClientPolicyError('Expected a regular file, not a symbolic link or special file.');

  const { O_RDONLY, O_NOFOLLOW = 0, O_NONBLOCK = 0 } = fs.constants;
  const handle = fs.openSync(filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  try {
    const stat = fs.fstatSync(handle);
    if (!stat.isFile() || stat.dev !== entry.dev || stat.ino !== entry.ino) {
      throw new ClientPolicyError('File changed while being opened.');
    }
    if (stat.size > byteLimit) throw new ClientPolicyError('File exceeds the remaining byte limit.');

    const bytes = Buffer.allocUnsafe(stat.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const length = fs.readSync(handle, bytes, offset, bytes.length - offset, null);
      if (length === 0) break;
      offset += length;
    }
    if (offset !== stat.size || fs.fstatSync(handle).mtimeMs !== stat.mtimeMs) {
      throw new ClientPolicyError('File changed while being read.');
    }
    return bytes.subarray(0, offset);
  } finally {
    fs.closeSync(handle);
  }
}

function getRules(config, name) {
  const rules = Object.hasOwn(config, name) ? config[name] : [];
  if (!Array.isArray(rules) || rules.length > MAX_RULES || rules.some((rule) =>
    typeof rule !== 'string' || !rule.trim() || Buffer.byteLength(rule) > MAX_RULE_BYTES)) {
    throw new ClientPolicyError(`Client policy ${name} must be an array of up to ${MAX_RULES} non-empty strings of at most ${MAX_RULE_BYTES} bytes each.`);
  }
  return rules;
}

function getPathSegments(value, field) {
  const withoutDot = value.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/$/, '');
  const segments = withoutDot.split('/');
  if (segments.some((segment) => !segment || segment === '.' || segment === '..' ||
    segment.trimEnd() !== segment || segment.endsWith('.') || /[:*?"<>|\u0000-\u001f]/.test(segment))) {
    throw new ClientPolicyError(`Client policy ${field} must contain literal relative paths inside the project.`);
  }
  return segments;
}

function addPrivateRoot(baseDir, segments, index, fingerprints, budget) {
  const field = `privateSourceDirs[${index}]`;
  try {
    let directory = baseDir;
    for (const segment of segments) {
      directory = path.join(directory, segment);
      if (!fs.lstatSync(directory).isDirectory()) {
        throw new ClientPolicyError('Expected a directory without symbolic links in its path.');
      }
    }

    let nonempty = false;
    const directories = [directory];
    while (directories.length > 0) {
      const current = directories.pop();
      if (!fs.lstatSync(current).isDirectory()) throw new ClientPolicyError('Directory changed while being scanned.');
      const entries = fs.opendirSync(current);
      try {
        for (let entry = entries.readSync(); entry; entry = entries.readSync()) {
          if (++budget.entries > MAX_PRIVATE_ENTRIES) throw new ClientPolicyError('Private source entry limit exceeded.');
          const filename = path.join(current, entry.name);
          if (entry.isDirectory()) {
            directories.push(filename);
            continue;
          }
          if (!entry.isFile()) throw new ClientPolicyError('Private sources contain a symbolic link or special file.');
          const bytes = readBoundedFile(filename, Math.min(budget.maxFileBytes, budget.remaining));
          if (bytes.length === 0) continue;
          nonempty = true;
          budget.remaining -= bytes.length;
          if (!fingerprints.has(bytes.length)) fingerprints.set(bytes.length, new Set());
          fingerprints.get(bytes.length).add(createHash('sha256').update(bytes).digest('hex'));
        }
      } finally {
        entries.closeSync();
      }
    }
    if (!nonempty) throw new ClientPolicyError('Private source directory must contain a non-empty regular file.');
    return directory;
  } catch (error) {
    const reason = error instanceof ClientPolicyError ? error.message : 'Unable to read private sources.';
    throw new ClientPolicyError(`Unable to fingerprint ${field} in the client policy. ${reason}`);
  }
}

function normalizePath(filename) {
  return filename.replace(/\\/g, '/').normalize('NFC').toLowerCase();
}

function containsPath(directory, filename) {
  const relative = path.relative(directory, filename);
  return relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

/** Load a CI-side policy and fingerprint the current private source files. */
function loadClientPolicy(policyPath, { maxFileBytes }) {
  if (!Number.isSafeInteger(maxFileBytes) || maxFileBytes < 1) throw new RangeError('maxFileBytes must be a positive integer.');

  let baseDir;
  let bytes;
  try {
    const absolutePolicy = path.resolve(policyPath);
    baseDir = fs.realpathSync(path.dirname(absolutePolicy));
    bytes = readBoundedFile(path.join(baseDir, path.basename(absolutePolicy)), MAX_POLICY_BYTES);
  } catch {
    throw new ClientPolicyError('Unable to read client policy as a regular file of at most 256 KiB.');
  }

  let config;
  try {
    config = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new ClientPolicyError('Client policy must be valid UTF-8 JSON.');
  }
  if (!config || typeof config !== 'object' || Array.isArray(config) || Object.keys(config).some((key) => !POLICY_KEYS.has(key))) {
    throw new ClientPolicyError('Client policy must be an object with only privateSourceDirs, forbiddenPaths and forbiddenText fields.');
  }

  const privateRoots = getRules(config, 'privateSourceDirs').map((rule) => getPathSegments(rule, 'privateSourceDirs'));
  const forbiddenPaths = getRules(config, 'forbiddenPaths').map((rule) => `/${normalizePath(getPathSegments(rule, 'forbiddenPaths').join('/'))}/`);
  const markers = getRules(config, 'forbiddenText');
  if (privateRoots.length + forbiddenPaths.length + markers.length === 0) {
    throw new ClientPolicyError('Client policy must contain at least one private source directory, forbidden path or forbidden text marker.');
  }

  const fingerprints = new Map();
  const budget = { remaining: MAX_PRIVATE_BYTES, entries: 0, maxFileBytes };
  const sourceDirectories = privateRoots.map((segments, index) => addPrivateRoot(baseDir, segments, index, fingerprints, budget));

  return {
    hasPrivateSources: fingerprints.size > 0,
    matchesSourcePath(filename) {
      return sourceDirectories.some((directory) => containsPath(directory, filename));
    },
    matchesPath(relativePath) {
      const normalized = `/${normalizePath(relativePath)}/`;
      return forbiddenPaths.some((rule) => normalized.includes(rule));
    },
    needsFingerprint(size) {
      return fingerprints.has(size);
    },
    matchesFingerprint(bytes) {
      const candidates = fingerprints.get(bytes.length);
      return candidates ? candidates.has(createHash('sha256').update(bytes).digest('hex')) : false;
    },
    matchesMarker(text) {
      return markers.some((marker) => text.includes(marker));
    }
  };
}

module.exports = { loadClientPolicy, readBoundedFile };
