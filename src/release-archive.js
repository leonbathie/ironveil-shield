'use strict';

const { extname } = require('node:path');
const yauzl = require('yauzl');

const ZIP_EXTENSIONS = new Set([
  '.zip', '.apk', '.aab', '.apks', '.ipa', '.aar', '.jar', '.war', '.ear',
  '.vsix', '.whl', '.nupkg', '.snupkg', '.xpi', '.msix', '.msixbundle',
  '.appx', '.appxbundle', '.pyz'
]);
const MAX_ENTRIES = 100_000;
const MAX_MEMBER_PATH_BYTES = 4096;
const MAX_PATH_DEPTH = 64;
const MAX_INDEX_BYTES = 16 * 1024 * 1024;
const MAX_READ_BUDGET = 128 * 1024 * 1024;

function isZipArchive(filename) {
  return ZIP_EXTENSIONS.has(extname(filename).toLowerCase());
}

function validateMember(entry) {
  const directory = entry.fileName.endsWith('/');
  const name = directory ? entry.fileName.slice(0, -1) : entry.fileName;
  const parts = name.split('/');
  if (entry.fileNameLength > MAX_MEMBER_PATH_BYTES || Buffer.byteLength(name) > MAX_MEMBER_PATH_BYTES || parts.length > MAX_PATH_DEPTH) {
    throw new Error('ZIP package contains a member path exceeding the length or depth limit.');
  }
  if (parts.some((part) => part === '' || part === '.' || part === '..') ||
      /[:\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(name)) {
    throw new Error('ZIP package contains an unsafe member name.');
  }

  const mode = (entry.externalFileAttributes >>> 16) & 0o170000;
  if (mode !== 0 && mode !== (directory ? 0o040000 : 0o100000)) {
    throw new Error('ZIP package contains a symbolic link, special file, or inconsistent directory entry.');
  }
  if (directory && (entry.uncompressedSize !== 0 || entry.isEncrypted())) {
    throw new Error('ZIP package contains a directory entry with file data.');
  }
  return { name, directory };
}

async function openZipArchive(filename) {
  try {
    return await yauzl.openPromise(filename, { autoClose: false, strictFileNames: true, validateEntrySizes: true });
  } catch {
    throw new Error('Could not read the ZIP package.');
  }
}

async function* archiveMembers(archive) {
  try {
    yield* archive.eachEntry();
  } catch {
    throw new Error('ZIP package has an invalid member index.');
  }
}

async function verifyMemberHeader(archive, entry) {
  let header;
  try {
    header = await archive.readLocalFileHeaderPromise(entry);
  } catch {
    throw new Error('ZIP package has an unreadable member header.');
  }
  if (!entry.fileNameRaw.equals(header.fileName) || entry.compressionMethod !== header.compressionMethod ||
      entry.generalPurposeBitFlag !== header.generalPurposeBitFlag) {
    throw new Error('ZIP package contains inconsistent member headers.');
  }
  return header.extraFieldLength;
}

async function readMember(archive, entry) {
  const stream = await archive.openReadStreamPromise(entry);
  const chunks = [];
  // yauzl bounds the inflated stream by the declared uncompressed size.
  for await (const chunk of stream) chunks.push(chunk);
  return Buffer.concat(chunks, entry.uncompressedSize);
}

/**
 * Inspects entry names and selected text or binary members without extracting the package.
 * Callbacks receive slash-delimited, archive-relative paths.
 */
async function scanZipArchive(filename, {
  needsText,
  inspect,
  needsBytes,
  inspectBytes,
  inspectDirectory,
  decodeText = (buffer) => buffer.toString('utf8'),
  maxTextBytes = 5 * 1024 * 1024
}) {
  if (!Number.isSafeInteger(maxTextBytes) || maxTextBytes < 1) {
    throw new Error('maxTextBytes must be a positive integer.');
  }
  const archive = await openZipArchive(filename);
  const members = new Map();
  const skippedFiles = [];
  let indexBytes = 0;
  let readBudget = 0;
  let scannedFiles = 0;

  try {
    if (archive.entryCount > MAX_ENTRIES) throw new Error('ZIP package exceeds the member count limit.');

    for await (const entry of archiveMembers(archive)) {
      const { name, directory } = validateMember(entry);
      const key = name.normalize('NFC').toLowerCase();
      indexBytes += Math.max(entry.fileNameLength, Buffer.byteLength(key)) + entry.extraFieldLength + entry.fileCommentLength;
      if (indexBytes > MAX_INDEX_BYTES) throw new Error('ZIP package exceeds the member index limit.');
      if (members.has(key)) throw new Error('ZIP package contains duplicate member paths.');
      members.set(key, directory);
      indexBytes += await verifyMemberHeader(archive, entry);
      if (indexBytes > MAX_INDEX_BYTES) throw new Error('ZIP package exceeds the member index limit.');

      if (directory) {
        inspectDirectory?.(name);
        continue;
      }

      scannedFiles++;
      let text;
      let reason;
      const canRead = entry.canDecodeFileData();
      const readText = canRead && needsText(name);
      const readBytes = canRead && inspectBytes && needsBytes?.(name, entry.uncompressedSize);
      if (!canRead) {
        reason = 'Archive member is encrypted or uses an unsupported compression method.';
      } else if (readText || readBytes) {
        const size = Math.max(entry.uncompressedSize, entry.compressedSize);
        const scanType = readText ? 'text' : 'fingerprint';
        if (size > maxTextBytes) {
          reason = `Archive member exceeds the ${maxTextBytes}-byte ${scanType} scan limit.`;
        } else if (readBudget + size > MAX_READ_BUDGET) {
          reason = `ZIP package exceeds the total ${scanType} scan budget.`;
        } else {
          readBudget += size;
          const bytes = await readMember(archive, entry).catch(() => undefined);
          if (bytes === undefined) {
            reason = readText ? 'Could not read or decode archive member as text.' : 'Could not read archive member for fingerprint matching.';
          } else if (readText) {
            try {
              text = await decodeText(bytes, name);
            } catch {
              reason = 'Could not read or decode archive member as text.';
            }
          }
          if (bytes && readBytes) inspectBytes(name, bytes);
        }
      }
      if (reason) skippedFiles.push({ file: name, reason });
      inspect(name, text);
    }

    for (const name of members.keys()) {
      let separator = name.lastIndexOf('/');
      while (separator !== -1) {
        if (members.get(name.slice(0, separator)) === false) {
          throw new Error('ZIP package uses a file as a directory.');
        }
        separator = name.lastIndexOf('/', separator - 1);
      }
    }
    return { scannedFiles, skippedFiles };
  } finally {
    archive.close();
  }
}

module.exports = { isZipArchive, scanZipArchive };
