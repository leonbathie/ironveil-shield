'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { isZipArchive, scanZipArchive } = require('../src/release-archive');
const { checkRelease } = require('../src');

// Minimal fixtures generated with Python's zipfile, with no app or proprietary content.
const appPackage = 'UEsDBBQAAAAIANZyfl0AAAAAAgAAAAAAAAAFAAAALmdpdC8DAFBLAwQUAAAACADWcn5dr4WVKAcAAAAFAAAABgAAAGFwcC5qcytKTUypBABQSwMEFAAAAAgA1nJ+XWab6WQGAAAAZAAAAAkAAABsYXJnZS50eHSLiKA9AABQSwMEFAAAAAgA1nJ+XX1VdvgGAAAABAAAAAoAAABiaW5hcnkuYmluK87OLAAAUEsBAhQAFAAAAAgA1nJ+XQAAAAACAAAAAAAAAAUAAAAAAAAAAAAQAP1BAAAAAC5naXQvUEsBAhQAFAAAAAgA1nJ+Xa+FlSgHAAAABQAAAAYAAAAAAAAAAAAAAIABJQAAAGFwcC5qc1BLAQIUABQAAAAIANZyfl1mm+lkBgAAAGQAAAAJAAAAAAAAAAAAAACAAVAAAABsYXJnZS50eHRQSwECFAAUAAAACADWcn5dfVV2+AYAAAAEAAAACgAAAAAAAAAAAAAAgAF9AAAAYmluYXJ5LmJpblBLBQYAAAAABAAEANYAAACrAAAAAAA=';
const duplicatePaths = 'UEsDBBQAAAAIANZyfl1X7nGSBwAAAAUAAAAGAAAAYXBwLmpzS8ssKi4BAFBLAwQUAAAACADWcn5daREftggAAAAGAAAABgAAAEFwcC5qcytOTc7PSwEAUEsBAhQAFAAAAAgA1nJ+XVfucZIHAAAABQAAAAYAAAAAAAAAAAAAAIABAAAAAGFwcC5qc1BLAQIUABQAAAAIANZyfl1pER+2CAAAAAYAAAAGAAAAAAAAAAAAAACAASsAAABBcHAuanNQSwUGAAAAAAIAAgBoAAAAVwAAAAAA';
const parentFile = 'UEsDBBQAAAAIANZyfl0QNp+MBgAAAAQAAAABAAAAYUvLzEkFAFBLAwQUAAAACADWcn5dKVSzIgcAAAAFAAAABgAAAGEvYi5qc0vOyMxJAQBQSwECFAAUAAAACADWcn5dEDafjAYAAAAEAAAAAQAAAAAAAAAAAAAAgAEAAAAAYVBLAQIUABQAAAAIANZyfl0pVLMiBwAAAAUAAAAGAAAAAAAAAAAAAACAASUAAABhL2IuanNQSwUGAAAAAAIAAgBjAAAAUAAAAAAA';
const symlink = 'UEsDBBQAAAAAAAAAIQAa13vOCwAAAAsAAAAIAAAAbGluay50eHRleGFtcGxlLnR4dFBLAQIUAxQAAAAAAAAAIQAa13vOCwAAAAsAAAAIAAAAAAAAAAAAAAD/oQAAAABsaW5rLnR4dFBLBQYAAAAAAQABADYAAAAxAAAAAAA=';
const bzip2Package = 'UEsDBC4AAAAMAA9zfl2fm+xuKwAAAAcAAAAKAAAAYmluYXJ5LmJpbkJaaDkxQVkmU1noLcJcAAABAYAiBkBAIAAiDanoMAQfSi7kinChIdBbhLhQSwECLgAuAAAADAAPc35dn5vsbisAAAAHAAAACgAAAAAAAAAAAAAAgAEAAAAAYmluYXJ5LmJpblBLBQYAAAAAAQABADgAAABTAAAAAAA=';
const textAndBinaryMetadata = 'UEsDBBQAAAAIAJtzfl1+LYVMOAAAAD0AAAATAAAAQW5kcm9pZE1hbmlmZXN0LnhtbLPJTczLTEstLrGzSSwoyMlMTizJzM9TSMxLKcrPTLFKSU0qTU9PTMpJtVUqKSpNVdK3s9GHawEAUEsDBBQAAAAIAJtzfl0IckrCCAAAAAgAAAAUAAAAcmVzL3htbC9jb21waWxlZC54bWxjZuAAQgYGAFBLAwQUAAAACACbc35d2jFFCS4AAAA7AAAAGgAAAFBheWxvYWQvQXBwLmFwcC9JbmZvLnBsaXN0synIySwusbMpLinKzEu30wUBJ1d3Tz+FgCDPMMcQVwVv10iwqI0+VI2NPkQPAFBLAwQUAAAACACbc35dqCoj+gsAAAAJAAAAHAAAAFBheWxvYWQvQXBwLmFwcC9CaW5hcnkucGxpc3RLKsjJLC4xMGAAAFBLAwQUAAAACACbc35dDOi4zSgAAAAvAAAADwAAAGFzc2V0cy9pY29uLnN2Z7MpLku3s1HU1VXQBQEnV3dPP4WAIM8wxxBXBW/XSLAoUM7ORh+kEgBQSwECFAAUAAAACACbc35dfi2FTDgAAAA9AAAAEwAAAAAAAAAAAAAAgAEAAAAAQW5kcm9pZE1hbmlmZXN0LnhtbFBLAQIUABQAAAAIAJtzfl0IckrCCAAAAAgAAAAUAAAAAAAAAAAAAACAAWkAAAByZXMveG1sL2NvbXBpbGVkLnhtbFBLAQIUABQAAAAIAJtzfl3aMUUJLgAAADsAAAAaAAAAAAAAAAAAAACAAaMAAABQYXlsb2FkL0FwcC5hcHAvSW5mby5wbGlzdFBLAQIUABQAAAAIAJtzfl2oKiP6CwAAAAkAAAAcAAAAAAAAAAAAAACAAQkBAABQYXlsb2FkL0FwcC5hcHAvQmluYXJ5LnBsaXN0UEsBAhQAFAAAAAgAm3N+XQzouM0oAAAALwAAAA8AAAAAAAAAAAAAAIABTgEAAGFzc2V0cy9pY29uLnN2Z1BLBQYAAAAABQAFAFIBAACjAQAAAAA=';

function tempPackage(t, contents) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ironveil-zip-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const filename = path.join(directory, 'app.APK');
  fs.writeFileSync(filename, Buffer.from(contents, 'base64'));
  return filename;
}

test('ZIP audit visits members and reads only selected text within its scan limit', async (t) => {
  const filename = tempPackage(t, appPackage);
  const inspected = [];
  const directories = [];
  assert.equal(isZipArchive(filename), true);
  assert.equal(isZipArchive('app.asar'), false);
  const result = await scanZipArchive(filename, {
    maxTextBytes: 20,
    needsText: (name) => /\.(?:js|txt)$/.test(name),
    inspect: (name, content) => inspected.push([name, content]),
    inspectDirectory: (name) => directories.push(name),
    decodeText: (buffer) => buffer.toString('utf8').toUpperCase()
  });
  assert.deepEqual(directories, ['.git']);
  assert.deepEqual(inspected, [['app.js', 'READY'], ['large.txt', undefined], ['binary.bin', undefined]]);
  assert.equal(result.scannedFiles, 3);
  assert.deepEqual(result.skippedFiles, [{ file: 'large.txt', reason: 'Archive member exceeds the 20-byte text scan limit.' }]);
  assert.deepEqual(fs.readdirSync(path.dirname(filename)), ['app.APK']);
});

test('ZIP audit fails closed for unreadable, ambiguous, and symbolic-link packages', async (t) => {
  const options = { needsText: () => false, inspect: () => {} };
  await assert.rejects(scanZipArchive(tempPackage(t, ''), options), /Could not read the ZIP package/);
  await assert.rejects(scanZipArchive(tempPackage(t, duplicatePaths), options), /duplicate member paths/);
  await assert.rejects(scanZipArchive(tempPackage(t, parentFile), options), /uses a file as a directory/);
  await assert.rejects(scanZipArchive(tempPackage(t, symlink), options), /symbolic link/);

  const inconsistentHeaders = Buffer.from(appPackage, 'base64');
  inconsistentHeaders.write('bad.js', inconsistentHeaders.indexOf('app.js'));
  await assert.rejects(scanZipArchive(tempPackage(t, inconsistentHeaders.toString('base64')), options), /inconsistent member headers/);
});

test('ZIP audit reports opaque members even when their paths need no text inspection', async (t) => {
  const filename = tempPackage(t, bzip2Package);
  const result = await scanZipArchive(filename, {
    needsText: () => false,
    inspect: () => {}
  });
  assert.deepEqual(result, {
    scannedFiles: 1,
    skippedFiles: [{ file: 'binary.bin', reason: 'Archive member is encrypted or uses an unsupported compression method.' }]
  });
});

test('ZIP audit reads fingerprint candidates as bytes within the shared limit', async (t) => {
  const filename = tempPackage(t, appPackage);
  const candidates = [];
  const decoded = [];
  const inspected = [];
  const result = await scanZipArchive(filename, {
    maxTextBytes: 20,
    needsText: (name) => name === 'app.js',
    inspect: () => {},
    decodeText(bytes, name) {
      decoded.push(name);
      throw new Error('Unsupported text encoding');
    },
    needsBytes(name, size) {
      candidates.push([name, size]);
      return true;
    },
    inspectBytes(name, bytes) {
      inspected.push([name, bytes.toString('ascii')]);
    }
  });
  assert.deepEqual(candidates, [['app.js', 5], ['large.txt', 100], ['binary.bin', 4]]);
  assert.deepEqual(decoded, ['app.js']);
  assert.deepEqual(inspected, [['app.js', 'ready'], ['binary.bin', 'skip']]);
  assert.deepEqual(result.skippedFiles, [
    { file: 'app.js', reason: 'Could not read or decode archive member as text.' },
    { file: 'large.txt', reason: 'Archive member exceeds the 20-byte fingerprint scan limit.' }
  ]);
});

test('production check prefixes package findings and reports an incomplete package as blocked', async (t) => {
  const file = tempPackage(t, appPackage);
  const report = await checkRelease(file, { maxTextBytes: 20 });
  assert.equal(report.targetKind, 'zip');
  assert.equal(report.passed, false);
  assert.equal(report.scannedFiles, 3);
  assert.equal(report.textFilesScanned, 1);
  assert.ok(report.findings.some(({ file, rule }) => file === 'app.APK!/.git' && rule === 'VERSION_CONTROL_METADATA'));
  assert.deepEqual(report.skippedFiles.map(({ file }) => file), ['app.APK!/large.txt']);

  const directoryReport = await checkRelease(path.dirname(file), { maxTextBytes: 20 });
  assert.equal(directoryReport.targetKind, 'directory');
  assert.equal(directoryReport.passed, false);
  assert.deepEqual(directoryReport.skippedFiles.map(({ file }) => file), ['app.APK!/large.txt']);

  const malformed = await checkRelease(tempPackage(t, ''));
  assert.equal(malformed.passed, false);
  assert.match(malformed.skippedFiles[0].reason, /Could not read the ZIP package/);
});

test('production checks plaintext Android XML, Apple plists and SVG alongside compiled metadata', async (t) => {
  const report = await checkRelease(tempPackage(t, textAndBinaryMetadata));
  assert.equal(report.passed, false);
  assert.equal(report.scannedFiles, 5);
  assert.equal(report.textFilesScanned, 3);
  assert.deepEqual(report.skippedFiles, []);
  assert.deepEqual(report.findings.map(({ file, rule }) => [file, rule]), [
    ['app.APK!/AndroidManifest.xml', 'ANDROID_DEBUGGABLE_TRUE'],
    ['app.APK!/Payload/App.app/Info.plist', 'HARDCODED_SECRET'],
    ['app.APK!/assets/icon.svg', 'HARDCODED_SECRET']
  ]);
});
