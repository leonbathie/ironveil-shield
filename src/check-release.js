'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { TextDecoder } = require('node:util');
const {
  DEFAULT_MAX_TEXT_BYTES, walkFiles, shouldScanText, inspectPath, inspectText, summarizeAudit
} = require('./auditor');
const { isZipArchive, scanZipArchive } = require('./release-archive');
const { inspectProductionPath, isProductionText, inspectProductionText } = require('./release-rules');
const { loadClientPolicy } = require('./client-policy');
const { inspectClientBuild } = require('./client-build');

const MIB = 1024 * 1024;
const MAX_TEXT_BYTES = 64 * MIB;
const DIRECTORY_TEXT_BUDGET = 128 * MIB;
const BINARY_PLIST_MAGIC = Buffer.from('bplist00');
const OPAQUE_PACKAGES = new Set([
  '.asar', '.tar', '.gz', '.tgz', '.xz', '.bz2', '.tbz', '.tbz2', '.txz', '.zst',
  '.7z', '.rar', '.dmg', '.pkg', '.deb', '.rpm', '.msi', '.img', '.iso', '.appimage', '.snap', '.br'
]);

function decodeReleaseText(bytes, file) {
  if (path.extname(file).toLowerCase() === '.plist' && bytes.subarray(0, 8).equals(BINARY_PLIST_MAGIC)) {
    return undefined;
  }
  let encoding = 'utf-8';
  if (bytes[0] === 0xff && bytes[1] === 0xfe) encoding = 'utf-16le';
  if (bytes[0] === 0xfe && bytes[1] === 0xff) encoding = 'utf-16be';
  const text = new TextDecoder(encoding, { fatal: true }).decode(bytes);
  if (text.includes('\0')) throw new Error('Unexpected NUL in text file.');
  return text;
}

function fileLabel(root, file) {
  return path.relative(root, file).split(path.sep).join('/') || '.';
}

function scanEntryPath(file, audit, isDirectory = false) {
  const before = audit.findings.length;
  inspectPath(file, audit, isDirectory);
  audit.findings.push(...inspectProductionPath(file));
  if (audit.clientPolicy?.matchesPath(file)) {
    audit.findings.push({ severity: 'CRITICAL', rule: 'FORBIDDEN_CLIENT_PATH', file,
      detail: 'The client policy forbids shipping this path.' });
  }
  return audit.findings.length > before;
}

function needsText(file) {
  return shouldScanText(file) || isProductionText(file);
}

function scanEntryText(file, content, audit) {
  audit.textFilesScanned++;
  const first = audit.findings.length;
  inspectText(file, content, audit);
  const baseFindings = audit.findings.slice(first);
  for (const finding of inspectProductionText(file, content)) {
    if (!baseFindings.some(({ rule, detail }) => rule === finding.rule && detail === finding.detail)) {
      audit.findings.push(finding);
    }
  }
  if (audit.clientPolicy?.matchesMarker(content)) {
    audit.findings.push({ severity: 'CRITICAL', rule: 'PRIVATE_CODE_MARKER', file,
      detail: 'Release text contains a marker reserved for private code.' });
  }
}

function scanFingerprint(file, bytes, audit) {
  if (audit.clientPolicy.matchesFingerprint(bytes)) {
    audit.findings.push({ severity: 'CRITICAL', rule: 'PRIVATE_SOURCE_COPY', file,
      detail: 'File contents match a private source file.' });
  }
}

function skip(audit, file, reason) {
  audit.skippedFiles.push({ file, reason });
}

function scanFile(absolute, file, audit, budget, scanText = false) {
  const { clientPolicy } = audit;
  if (!scanText && !clientPolicy?.hasPrivateSources) return;

  let handle;
  try {
    if (!scanText) {
      const candidate = fs.lstatSync(absolute);
      if (!candidate.isFile()) return skip(audit, file, 'Path no longer points to a regular file.');
      if (!clientPolicy.needsFingerprint(candidate.size)) return;
    }
    // Avoid following a replaced symlink where supported. The build tree should be immutable during the check.
    const { O_RDONLY, O_NOFOLLOW = 0, O_NONBLOCK = 0 } = fs.constants;
    handle = fs.openSync(absolute, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    const stat = fs.fstatSync(handle);
    if (!stat.isFile()) return skip(audit, file, 'Path no longer points to a regular file.');
    const checkFingerprint = clientPolicy?.needsFingerprint(stat.size);
    if (!scanText && !checkFingerprint) return;
    if (stat.size > budget.maxTextBytes) {
      return skip(audit, file, `${scanText ? 'Text file' : 'Fingerprint candidate'} exceeds ${budget.maxTextBytes / MIB} MiB.`);
    }
    if (stat.size > budget.remaining) return skip(audit, file, 'Directory content scan budget exceeded.');

    budget.remaining -= stat.size;
    const bytes = Buffer.allocUnsafe(stat.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const length = fs.readSync(handle, bytes, offset, bytes.length - offset, null);
      if (length === 0) break;
      offset += length;
    }
    if (offset !== stat.size || fs.fstatSync(handle).mtimeMs !== stat.mtimeMs) {
      return skip(audit, file, 'File changed during the check.');
    }
    const contents = bytes.subarray(0, offset);
    if (checkFingerprint) scanFingerprint(file, contents, audit);
    if (scanText) {
      const text = decodeReleaseText(contents, file);
      if (text !== undefined) scanEntryText(file, text, audit);
    }
  } catch (error) {
    if (error instanceof TypeError && error.code !== 'ERR_ENCODING_INVALID_ENCODED_DATA') throw error;
    skip(audit, file, scanText ? 'Unable to read file as UTF-8 or BOM-marked UTF-16 text.' : 'Unable to check file fingerprint.');
  } finally {
    if (handle !== undefined) fs.closeSync(handle);
  }
}

function isBundleXml(bytes) {
  // AAPT's XmlNode starts with a length-delimited element field (tag 0x0a).
  if (bytes[0] !== 0x0a) return false;
  let length = 0;
  for (let i = 1; i < Math.min(bytes.length, 6); i++) {
    const byte = bytes[i];
    length += (byte & 0x7f) * 2 ** (7 * (i - 1));
    if (byte < 0x80) return length > 0 && length <= bytes.length - i - 1;
  }
  return false;
}

function decodeArchiveText(bytes, filename, archiveExtension) {
  const file = filename.toLowerCase();
  if (archiveExtension === '.apk' && file.endsWith('.xml') && bytes.length >= 8 &&
      bytes.readUInt16LE(0) === 3 && bytes.readUInt16LE(2) === 8 && bytes.readUInt32LE(4) === bytes.length) {
    return undefined;
  }
  if (archiveExtension === '.aab' && /^[^/]+\/(?:manifest\/androidmanifest\.xml|res\/.*\.xml)$/.test(file) &&
      isBundleXml(bytes) && !/^\s*</.test(bytes.toString('utf8'))) {
    return undefined;
  }
  return decodeReleaseText(bytes, filename);
}

async function scanArchive(absolute, label, audit, maxTextBytes) {
  const scope = { findings: [], stacks: audit.stacks, textFilesScanned: 0, clientPolicy: audit.clientPolicy };
  const dirNames = new Set();
  const archiveExtension = path.extname(absolute).toLowerCase();
  const memberLabel = (file) => `${label}!/${file}`;
  let filesVisited = 0;

  function inspectDirectory(file) {
    if (!dirNames.has(file)) {
      dirNames.add(file);
      scanEntryPath(file, scope, true);
    }
  }

  try {
    const result = await scanZipArchive(absolute, {
      maxTextBytes,
      decodeText: (bytes, file) => decodeArchiveText(bytes, file, archiveExtension),
      needsText,
      needsBytes: (_file, size) => scope.clientPolicy?.needsFingerprint(size),
      inspectBytes: (file, bytes) => scanFingerprint(file, bytes, scope),
      inspectDirectory,
      inspect(file, content) {
        filesVisited++;
        // Central directories may omit explicit records for parent directories.
        for (const match of file.matchAll(/\//g)) {
          const directory = file.slice(0, match.index);
          if (directory.toLowerCase().endsWith('.dsym')) inspectDirectory(directory);
        }
        scanEntryPath(file, scope);
        if (content !== undefined) scanEntryText(file, content, scope);
        if (isZipArchive(file) || OPAQUE_PACKAGES.has(path.extname(file).toLowerCase())) {
          skip(audit, memberLabel(file), 'Nested package contents require a separate check of the staged files.');
        }
      }
    });
    for (const { file, reason } of result.skippedFiles) skip(audit, memberLabel(file), reason);
    if (filesVisited === 0) skip(audit, label, 'Archive contains no regular files.');
  } catch (error) {
    skip(audit, label, `Archive could not be checked: ${error.message}`);
  }

  audit.scannedFiles += filesVisited;
  audit.textFilesScanned += scope.textFilesScanned;
  for (const finding of scope.findings) audit.findings.push({ ...finding, file: memberLabel(finding.file) });
}

async function scanDirectory(root, audit, maxTextBytes, esbuildMetafilePath) {
  const files = walkFiles(root, {
    includeIgnored: true,
    onDirectory(directory) {
      // A forbidden directory already blocks release. Skip scanning the data it contains.
      return !scanEntryPath(fileLabel(root, directory), audit, true);
    },
    onUnreadableDirectory(directory) {
      skip(audit, fileLabel(root, directory), 'Unable to list directory.');
    },
    onUnsupported(file, entry) {
      skip(audit, fileLabel(root, file), entry.isSymbolicLink() ? 'Symbolic link was not followed.' : 'Unsupported filesystem entry.');
    }
  });

  if (esbuildMetafilePath !== undefined) {
    for (const finding of inspectClientBuild(esbuildMetafilePath, root, files, audit.clientPolicy)) {
      audit.findings.push(finding);
    }
  }

  if (files.length === 0) skip(audit, '.', 'Directory contains no regular files to check.');
  audit.scannedFiles += files.length;
  const budget = { maxTextBytes, remaining: DIRECTORY_TEXT_BUDGET };
  for (const absolute of files) {
    const file = fileLabel(root, absolute);
    const archive = isZipArchive(file);
    const opaque = OPAQUE_PACKAGES.has(path.extname(file).toLowerCase());
    scanEntryPath(file, audit);
    scanFile(absolute, file, audit, budget, !archive && !opaque && needsText(file));
    if (archive) {
      await scanArchive(absolute, file, audit, maxTextBytes);
    } else if (opaque) {
      skip(audit, file, 'Package format requires a separate check of the staged files.');
    }
  }
}

/** Check a staged release tree or ZIP-based package. Never writes to the release. */
async function checkRelease(target, { maxTextBytes = DEFAULT_MAX_TEXT_BYTES, clientPolicyPath, esbuildMetafilePath } = {}) {
  if (!Number.isSafeInteger(maxTextBytes) || maxTextBytes < 1 || maxTextBytes > MAX_TEXT_BYTES) {
    throw new RangeError('maxTextBytes must be an integer from 1 byte to 64 MiB.');
  }
  const targetPath = path.resolve(target);
  const stat = fs.lstatSync(targetPath, { throwIfNoEntry: false });
  if (!stat) throw new Error(`Release target does not exist: ${targetPath}`);

  const clientPolicy = clientPolicyPath === undefined ? undefined : loadClientPolicy(clientPolicyPath, { maxFileBytes: maxTextBytes });
  if (esbuildMetafilePath !== undefined && (!clientPolicy?.hasPrivateSources || !stat.isDirectory())) {
    throw new Error('Checking an esbuild metafile requires a release directory and privateSourceDirs in the client policy.');
  }
  const audit = { findings: [], stacks: new Set(), scannedFiles: 0, textFilesScanned: 0, skippedFiles: [], clientPolicy };
  let targetKind = 'unsupported';
  if (stat.isDirectory()) {
    targetKind = 'directory';
    await scanDirectory(targetPath, audit, maxTextBytes, esbuildMetafilePath);
  } else if (stat.isFile() && isZipArchive(targetPath)) {
    targetKind = 'zip';
    const file = path.basename(targetPath);
    scanEntryPath(file, audit);
    scanFile(targetPath, file, audit, { maxTextBytes, remaining: DIRECTORY_TEXT_BUDGET });
    await scanArchive(targetPath, file, audit, maxTextBytes);
  } else {
    skip(audit, path.basename(targetPath), 'Provide a release directory or a supported ZIP-based package.');
  }

  const report = summarizeAudit(audit);
  return {
    targetPath,
    targetKind,
    ...(clientPolicy && { clientPolicyApplied: true }),
    ...(esbuildMetafilePath !== undefined && { esbuildMetafileChecked: true }),
    ...report,
    textFilesScanned: audit.textFilesScanned,
    passed: report.skippedFiles.length === 0 && report.findings.every(({ severity }) => severity !== 'HIGH' && severity !== 'CRITICAL')
  };
}

module.exports = { checkRelease };
