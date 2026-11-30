'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { auditDirectory, hardenDirectory, hardenJavaScript } = require('../src');
const jsGuard = require('../src/guards/js-guard');

test('auditDirectory detects source maps, pdb, env, and debugger', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'anti-rea-audit-'));
  try {
    fs.writeFileSync(path.join(tmp, 'app.js'), 'debugger;\nconsole.log("hi");\n//# sourceMappingURL=app.js.map');
    fs.writeFileSync(path.join(tmp, 'app.js.map'), '{}');
    fs.writeFileSync(path.join(tmp, 'native.pdb'), 'pdb');
    fs.writeFileSync(path.join(tmp, '.env'), 'SECRET=123');

    const report = auditDirectory(tmp);
    const rules = new Set(report.findings.map((f) => f.rule));

    assert.equal(rules.has('EXPOSED_SOURCE_MAP'), true);
    assert.equal(rules.has('DEBUG_SYMBOLS_PRESENT'), true);
    assert.equal(rules.has('ENV_FILE_IN_BUNDLE'), true);
    assert.equal(rules.has('SOURCE_MAPPING_URL'), true);
    assert.equal(rules.has('DEBUGGER_STATEMENT'), true);
    assert.ok(report.score < 50);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('hardenDirectory strips maps/pdb/env and hardens JS', () => {
  const srcDir = fs.mkdtempSync(path.join(os.tmpdir(), 'anti-rea-in-'));
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'anti-rea-out-'));
  try {
    fs.writeFileSync(
      path.join(srcDir, 'main.js'),
      '// secret comment\nconst endpoint = "https://api.example.com";\ndebugger;\n//# sourceMappingURL=main.js.map'
    );
    fs.writeFileSync(path.join(srcDir, 'main.js.map'), '{}');
    fs.writeFileSync(path.join(srcDir, 'app.pdb'), 'debug');
    fs.writeFileSync(path.join(srcDir, '.env'), 'KEY=abc');

    const res = hardenDirectory(srcDir, outDir);
    assert.equal(res.stripped.length, 3);
    assert.equal(res.hardenedJs.length, 1);

    const hardenedCode = fs.readFileSync(path.join(outDir, 'main.js'), 'utf8');
    assert.equal(hardenedCode.includes('sourceMappingURL'), false);
    assert.equal(hardenedCode.includes('debugger'), false);
    assert.equal(hardenedCode.includes('secret comment'), false);
    assert.equal(hardenedCode.includes('https://api.example.com'), false);

    const postAudit = auditDirectory(outDir);
    assert.equal(postAudit.findings.length, 0);
    assert.equal(postAudit.score, 100);
  } finally {
    fs.rmSync(srcDir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('hardenJavaScript preserves valid syntax', () => {
  const out = hardenJavaScript('/* comment */\nconst x = "hello_world";\n');
  assert.ok(out.includes('const x ='));
  assert.equal(out.includes('hello_world'), false);
});

test('js-guard detects tampered vs native functions', () => {
  assert.equal(jsGuard.isFunctionTampered(JSON.stringify), false);
  const fakeFn = () => {};
  assert.equal(jsGuard.isFunctionTampered(fakeFn), true);
});
