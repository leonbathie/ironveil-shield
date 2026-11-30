'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const vm = require('node:vm');
const { auditDirectory, hardenDirectory, hardenJavaScript, hardenMarkupOrCss, hardenScript } = require('../src');
const jsGuard = require('../src/guards/js-guard');

test('auditDirectory detects Web, Android, Python, and .NET leaks', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ironveil-audit-'));
  try {
    fs.writeFileSync(path.join(tmp, 'app.js'), 'debugger;\n//# sourceMappingURL=app.js.map');
    fs.writeFileSync(path.join(tmp, 'app.js.map'), '{}');
    fs.writeFileSync(path.join(tmp, 'native.pdb'), 'pdb');
    fs.writeFileSync(path.join(tmp, '.env'), 'SECRET=123');
    fs.writeFileSync(path.join(tmp, 'AndroidManifest.xml'), '<application android:debuggable="true" />');
    fs.writeFileSync(path.join(tmp, 'build.gradle'), 'buildTypes { release { minifyEnabled false } }');
    fs.writeFileSync(path.join(tmp, 'bot.py'), '# comment\nprint("hello")');

    const report = auditDirectory(tmp);
    const rules = new Set(report.findings.map((f) => f.rule));

    assert.equal(rules.has('EXPOSED_SOURCE_MAP'), true);
    assert.equal(rules.has('DEBUG_SYMBOLS_PRESENT'), true);
    assert.equal(rules.has('ENV_FILE_IN_BUNDLE'), true);
    assert.equal(rules.has('ANDROID_DEBUGGABLE_TRUE'), true);
    assert.equal(rules.has('ANDROID_MINIFY_DISABLED'), true);
    assert.equal(rules.has('PLAINTEXT_PYTHON_SOURCE'), true);
    assert.ok(report.detectedStacks.includes('Web/JS'));
    assert.ok(report.detectedStacks.includes('Android'));
    assert.ok(report.detectedStacks.includes('Python'));
    assert.ok(report.score < 30);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('hardenDirectory strips maps/pdb/env and hardens JS, HTML, CSS, Python', () => {
  const srcDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ironveil-in-'));
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ironveil-out-'));
  try {
    fs.writeFileSync(
      path.join(srcDir, 'main.js'),
      '// secret comment\nconst endpoint = "https://api.example.com";\ndebugger;\n//# sourceMappingURL=main.js.map'
    );
    fs.writeFileSync(path.join(srcDir, 'index.html'), '<!-- internal note -->\n<div>  Hi  </div>');
    fs.writeFileSync(path.join(srcDir, 'style.css'), '/* dev */ body { color: red; }');
    fs.writeFileSync(path.join(srcDir, 'script.py'), '#!/usr/bin/env python3\n# internal note\nprint("ok")');
    fs.writeFileSync(path.join(srcDir, 'main.js.map'), '{}');
    fs.writeFileSync(path.join(srcDir, 'app.pdb'), 'debug');
    fs.writeFileSync(path.join(srcDir, '.env'), 'KEY=abc');

    const res = hardenDirectory(srcDir, outDir);
    assert.equal(res.stripped.length, 3);
    assert.equal(res.hardenedFiles.length, 4);

    assert.equal(fs.readFileSync(path.join(outDir, 'main.js'), 'utf8').includes('https://api.example.com'), false);
    assert.equal(fs.readFileSync(path.join(outDir, 'index.html'), 'utf8').includes('internal note'), false);
    assert.equal(fs.readFileSync(path.join(outDir, 'style.css'), 'utf8').includes('dev'), false);
    const pyOut = fs.readFileSync(path.join(outDir, 'script.py'), 'utf8');
    assert.ok(pyOut.startsWith('#!/usr/bin/env python3'));
    assert.equal(pyOut.includes('internal note'), false);
  } finally {
    fs.rmSync(srcDir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('hardenJavaScript, hardenMarkupOrCss, hardenScript work standalone and execute validly', () => {
  const hardened = hardenJavaScript('/* c */\nconst x = "hello_world";\nreturn x;');
  assert.equal(hardened.includes('hello_world'), false);
  const decoded = vm.runInNewContext(`(function(){ ${hardened} })()`);
  assert.equal(decoded, 'hello_world');

  assert.equal(hardenMarkupOrCss('<!-- x --><p>a</p>', '.html'), '<p>a</p>');
  assert.equal(hardenScript('# drop\necho 1'), 'echo 1');
});

test('js-guard detects tampered vs native functions', () => {
  assert.equal(jsGuard.isFunctionTampered(JSON.stringify), false);
  assert.equal(jsGuard.isFunctionTampered(() => {}), true);
});
