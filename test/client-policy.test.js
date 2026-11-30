'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const { loadClientPolicy } = require('../src/client-policy');

function project(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ironveil-client-policy-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const policy = path.join(root, 'release.json');
  return { root, policy, write: (config) => fs.writeFileSync(policy, JSON.stringify(config)) };
}

test('client policy matches private bytes, literal path segments and case-sensitive text', (t) => {
  const { root, policy, write } = project(t);
  const reference = Buffer.from('export const internalPrice = 12;');
  fs.mkdirSync(path.join(root, 'server', 'pricing'), { recursive: true });
  fs.writeFileSync(path.join(root, 'server', 'pricing', 'quote.js'), reference);
  write({ privateSourceDirs: ['./server/'], forbiddenPaths: ['app\\server'], forbiddenText: ['internalPrice'] });

  const rules = loadClientPolicy(policy, { maxFileBytes: 1024 });
  assert.equal(rules.hasPrivateSources, true);
  assert.equal(rules.needsFingerprint(reference.length), true);
  assert.equal(rules.needsFingerprint(reference.length + 1), false);
  assert.equal(rules.matchesFingerprint(reference), true);
  const changed = Buffer.from(reference);
  changed[0] = 'E'.charCodeAt(0);
  assert.equal(rules.matchesFingerprint(changed), false);
  assert.equal(rules.matchesPath('Payload/APP/server/server.js'), true);
  assert.equal(rules.matchesPath('Payload/app/serverless'), false);
  assert.equal(rules.matchesPath('Payload/myapp/server'), false);
  assert.equal(rules.matchesMarker('const second = "internalPrice";'), true);
  assert.equal(rules.matchesMarker('const second = "InternalPrice";'), false);
});

test('client policy validates configuration and does not disclose invalid values', (t) => {
  const { policy, write } = project(t);
  const hidden = 'sample-value-for-redaction';
  const maxFileBytes = 1024;

  fs.writeFileSync(policy, `${hidden} is not JSON`);
  assert.throws(() => loadClientPolicy(policy, { maxFileBytes }), (error) => {
    assert.match(error.message, /valid UTF-8 JSON/);
    assert.equal(error.message.includes(hidden), false);
    return true;
  });
  write({ forbiddenPaths: ['../outside'] });
  assert.throws(() => loadClientPolicy(policy, { maxFileBytes }), /literal relative paths/);
  write({ privateSourceDirs: ['C:/Server'] });
  assert.throws(() => loadClientPolicy(policy, { maxFileBytes }), /literal relative paths/);
  write({ forbiddenText: [], forbiddenPaths: [] });
  assert.throws(() => loadClientPolicy(policy, { maxFileBytes }), /at least one/);
  write({ forbiddenText: [hidden] });
  assert.equal(loadClientPolicy(policy, { maxFileBytes }).hasPrivateSources, false);
});

test('client policy fails closed for oversized, empty, missing or linked private sources', (t) => {
  const { root, policy, write } = project(t);
  fs.mkdirSync(path.join(root, 'server'));
  fs.mkdirSync(path.join(root, 'empty'));
  fs.writeFileSync(path.join(root, 'server', 'model.js'), 'Private code');
  write({ privateSourceDirs: ['server'] });
  assert.throws(() => loadClientPolicy(policy, { maxFileBytes: 8 }), /byte limit/);

  write({ privateSourceDirs: ['empty'] });
  assert.throws(() => loadClientPolicy(policy, { maxFileBytes: 1024 }), /non-empty regular file/);
  write({ privateSourceDirs: ['missing'] });
  assert.throws(() => loadClientPolicy(policy, { maxFileBytes: 1024 }), /Unable to read private sources/);

  fs.symlinkSync(path.join(root, 'empty'), path.join(root, 'server', 'nested-link'), process.platform === 'win32' ? 'junction' : 'dir');
  write({ privateSourceDirs: ['server'] });
  assert.throws(() => loadClientPolicy(policy, { maxFileBytes: 1024 }), /symbolic link/);
  write({ privateSourceDirs: ['server/nested-link'] });
  assert.throws(() => loadClientPolicy(policy, { maxFileBytes: 1024 }), /symbolic link/);
});
