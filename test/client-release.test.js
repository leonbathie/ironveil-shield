'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { checkRelease } = require('../src');

const privateBytes = Buffer.from([0, 255, 128, 42, 13]);
const privateMarker = 'example-private-pricing-revision';
// ZIP with a renamed binary, a JS bundle, and a nested Server path.
const zipFixture = 'UEsDBBQAAAAIAN10fl35WsjoBwAAAAUAAAAQAAAAYXNzZXRzL2RhdGEuYmxvYmP436DFCwBQSwMEFAAAAAgA3XR+XZl+m/UzAAAANQAAAA0AAABhc3NldHMvYXBwLmpzS8/JT0rMCcnILNZLzs9Ly0y3VUqtSMwtyEnVLSjKLEssAdPJmXnpukWpZZnFmfl5StYAUEsDBBQAAAAIAN10fl3XpeKlDwAAAA0AAAAXAAAAUGF5bG9hZC9TZXJ2ZXIvc2V0dGluZ3NLzs9Ly0wvLUosyczPAwBQSwECFAAUAAAACADddH5d+VrI6AcAAAAFAAAAEAAAAAAAAAAAAAAAgAEAAAAAYXNzZXRzL2RhdGEuYmxvYlBLAQIUABQAAAAIAN10fl2Zfpv1MwAAADUAAAANAAAAAAAAAAAAAACAATUAAABhc3NldHMvYXBwLmpzUEsBAhQAFAAAAAgA3XR+Xdel4qUPAAAADQAAABcAAAAAAAAAAAAAAIABkwAAAFBheWxvYWQvU2VydmVyL3NldHRpbmdzUEsFBgAAAAADAAMAvgAAANcAAAAAAA==';

function project(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ironveil-client-release-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'backend'));
  fs.writeFileSync(path.join(root, 'backend', 'engine.bin'), privateBytes);
  const policyPath = path.join(root, 'ironveil.client-policy.json');
  fs.writeFileSync(policyPath, JSON.stringify({
    privateSourceDirs: ['backend'], forbiddenPaths: ['server'], forbiddenText: [privateMarker]
  }));
  return { root, policyPath };
}

function checkWithCli(root, target) {
  const cli = path.join(__dirname, '../bin/anti-rea.js');
  return spawnSync(process.execPath, [cli, 'check-release', target, '--client-policy', 'ironveil.client-policy.json', '--json'], {
    cwd: root, encoding: 'utf8'
  });
}

test('client policy accepts public builds but blocks renamed copies, private paths, and bundled markers', (t) => {
  const { root } = project(t);
  const dist = path.join(root, 'dist');
  fs.mkdirSync(dist);
  fs.writeFileSync(path.join(dist, 'app.js'), 'console.log("client");');
  fs.writeFileSync(path.join(dist, 'public.blob'), Buffer.from([0, 255, 128, 42, 14]));

  const clean = checkWithCli(root, 'dist');
  assert.equal(clean.status, 0, clean.stderr);
  assert.equal(JSON.parse(clean.stdout).clientPolicyApplied, true);

  fs.writeFileSync(path.join(dist, 'renamed.data'), privateBytes);
  fs.writeFileSync(path.join(dist, 'app.js'), `globalThis.config="${privateMarker}";`);
  fs.mkdirSync(path.join(dist, 'site', 'SERVER'), { recursive: true });
  const blocked = checkWithCli(root, 'dist');
  assert.equal(blocked.status, 1, blocked.stderr);
  assert.equal(blocked.stdout.includes(privateMarker), false);
  assert.deepEqual(new Map(JSON.parse(blocked.stdout).findings.map(({ rule, file }) => [rule, file])), new Map([
    ['PRIVATE_SOURCE_COPY', 'renamed.data'],
    ['PRIVATE_CODE_MARKER', 'app.js'],
    ['FORBIDDEN_CLIENT_PATH', 'site/SERVER']
  ]));
});

test('client policy checks ZIP member paths, selected text, and renamed binary copies', async (t) => {
  const { root, policyPath } = project(t);
  const zipName = path.join(root, 'release.zip');
  fs.writeFileSync(zipName, Buffer.from(zipFixture, 'base64'));

  assert.equal((await checkRelease(zipName)).passed, true);
  const report = await checkRelease(zipName, { clientPolicyPath: policyPath });
  assert.equal(report.passed, false);
  assert.deepEqual(report.skippedFiles, []);
  assert.deepEqual(new Map(report.findings.map(({ rule, file }) => [rule, file])), new Map([
    ['PRIVATE_SOURCE_COPY', 'release.zip!/assets/data.blob'],
    ['PRIVATE_CODE_MARKER', 'release.zip!/assets/app.js'],
    ['FORBIDDEN_CLIENT_PATH', 'release.zip!/Payload/Server/settings']
  ]));
});

test('client release cannot pass when the policy rules or private source paths are invalid', (t) => {
  const { root, policyPath } = project(t);
  fs.mkdirSync(path.join(root, 'dist'));
  fs.writeFileSync(path.join(root, 'dist', 'app.js'), 'console.log("client");');
  fs.writeFileSync(policyPath, JSON.stringify({ privateSourceDirs: ['does-not-exist'] }));
  const missingRoot = checkWithCli(root, 'dist');
  assert.equal(missingRoot.status, 1);
  assert.match(missingRoot.stderr, /private source/i);

  fs.writeFileSync(policyPath, JSON.stringify({ privateSourceDir: ['backend'] }));
  const invalidRule = checkWithCli(root, 'dist');
  assert.equal(invalidRule.status, 1);
  assert.match(invalidRule.stderr, /only privateSourceDirs, forbiddenPaths and forbiddenText fields/i);
});
