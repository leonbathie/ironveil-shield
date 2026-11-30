'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const vm = require('node:vm');
const { auditDirectory, hardenDirectory, hardenJavaScript, hardenMarkupOrCss, hardenScript, setElectronCaptureProtection } = require('../src');
const jsGuard = require('../src/guards/js-guard');

function tempDirectory(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ironveil-shield-test-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

function runCli(cwd, ...args) {
  return spawnSync(process.execPath, [path.join(__dirname, '../bin/anti-rea.js'), ...args], { cwd, encoding: 'utf8' });
}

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

test('auditDirectory reports symbol bundles, inline source maps, and omitted text', (t) => {
  const root = tempDirectory(t);
  fs.mkdirSync(path.join(root, 'App.dSYM'));
  fs.writeFileSync(path.join(root, 'App.dSYM', '.env'), 'SKIP=1');
  fs.writeFileSync(path.join(root, 'site.CSS'), 'body{}/*# sourceMappingURL=data:application/json;base64,e30= */');
  fs.writeFileSync(path.join(root, 'app.mjs'), 'const x = 1; //# sourceMappingURL=app.mjs.map');
  fs.writeFileSync(path.join(root, 'app.csproj'), '<Project><PublishAot>false</PublishAot></Project>');
  const largeFile = path.join(root, 'large.js');
  fs.writeFileSync(largeFile, '');
  fs.truncateSync(largeFile, 5 * 1024 * 1024 + 1);

  const report = auditDirectory(root);
  assert.equal(report.scannedFiles, 4);
  assert.ok(report.detectedStacks.includes('iOS'));
  assert.ok(report.findings.some(({ file, rule }) => file === 'App.dSYM' && rule === 'DEBUG_SYMBOLS_PRESENT'));
  assert.ok(report.findings.some(({ file, rule }) => file === 'app.csproj' && rule === 'DOTNET_NO_AOT_OR_STRIP'));
  assert.deepEqual(report.findings.filter(({ rule }) => rule === 'SOURCE_MAPPING_URL').map(({ file }) => file), ['app.mjs', 'site.CSS']);
  assert.equal(report.findings.some(({ rule }) => rule === 'ENV_FILE_IN_BUNDLE'), false);
  assert.deepEqual(report.skippedFiles, [{ file: 'large.js', reason: 'Text file exceeds 5 MiB.' }]);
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

    const res = hardenDirectory(srcDir, outDir, { rewriteSources: true });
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

test('Electron capture helper forwards the requested state and reports unsupported windows', () => {
  const file = path.join(__dirname, '../src/guards/electron-capture-guard.js');
  const source = fs.readFileSync(file, 'utf8');
  const loadGuard = (platform) => {
    const module = { exports: {} };
    vm.runInNewContext(source, { module, process: { platform } }, { filename: file });
    return module.exports.setCaptureProtection;
  };
  const requested = [];
  const window = {
    setContentProtection(enabled) { requested.push(enabled); },
    isContentProtected() { return requested.at(-1); }
  };
  const windowsGuard = loadGuard('win32');
  assert.equal(windowsGuard(window), true);
  assert.equal(windowsGuard(window, false), true);
  assert.equal(loadGuard('darwin')(window), true);
  assert.equal(loadGuard('linux')(window), false);
  assert.equal(windowsGuard({}), false);
  assert.equal(windowsGuard({ ...window, isDestroyed: () => true }), false);
  assert.equal(windowsGuard({ ...window, isContentProtected: () => false }), false);
  assert.throws(() => windowsGuard(window, 'true'), /must be a boolean/);
  assert.deepEqual(requested, [true, false, true, true]);
  assert.equal(setElectronCaptureProtection, require(file).setCaptureProtection);
});

test('CLI installs capture guards by platform and protects customized files', (t) => {
  const root = tempDirectory(t);
  const installed = runCli(root, 'init-guard', '--platform', 'electron', 'security');
  assert.equal(installed.status, 0, installed.stderr);
  const dest = path.join(root, 'security');
  assert.deepEqual(fs.readdirSync(dest), ['electron-capture-guard.js']);

  const all = runCli(root, 'init-guard', 'security');
  assert.equal(all.status, 0, all.stderr);
  assert.ok(fs.readdirSync(dest).includes('windows-capture-guard.h'));
  assert.ok(fs.readdirSync(dest).includes('android-guard.kt'));
  assert.ok(fs.readdirSync(dest).includes('js-guard.js'));
  assert.match(runCli(root, 'init-guard', 'security').stdout, /Copied 0 of 7/);

  const customized = path.join(dest, 'electron-capture-guard.js');
  fs.writeFileSync(customized, '// customized by the application');
  const conflict = runCli(root, 'init-guard', 'security');
  assert.equal(conflict.status, 1);
  assert.match(conflict.stderr, /Guard already exists with different contents/);
  assert.equal(fs.readFileSync(customized, 'utf8'), '// customized by the application');
});

test('CLI handles flags without a directory and keeps release code intact by default', (t) => {
  const root = tempDirectory(t);
  const src = path.join(root, 'dist');
  fs.mkdirSync(src);
  const source = 'import { data } from "./data.mjs";\nexport const template = `  ${data}\n line`\n';
  fs.writeFileSync(path.join(src, 'app.mjs'), source);
  fs.writeFileSync(path.join(src, 'app.mjs.map'), '{}');

  const before = runCli(src, 'audit', '--json', '--strict');
  assert.equal(before.status, 1, before.stderr);
  assert.ok(JSON.parse(before.stdout).findings.some(({ rule }) => rule === 'EXPOSED_SOURCE_MAP'));

  const hardened = runCli(root, 'harden', 'dist', '--out', 'dist-hardened');
  assert.equal(hardened.status, 0, hardened.stderr);
  const out = path.join(root, 'dist-hardened');
  assert.equal(fs.readFileSync(path.join(out, 'app.mjs'), 'utf8'), source);
  assert.equal(fs.existsSync(path.join(out, 'app.mjs.map')), false);

  const after = runCli(out, 'audit', '--json', '--strict');
  assert.equal(after.status, 0, after.stderr);
  assert.deepEqual(JSON.parse(after.stdout).findings, []);
  assert.match(runCli(root, 'harden', 'dist', '--out', '--no-encode-strings').stderr, /Missing value for --out/);
  assert.match(runCli(root, 'audit', '--strcit').stderr, /Unknown option: --strcit/);
});

test('check-release blocks shipped metadata and credentials without printing credential values', (t) => {
  const root = tempDirectory(t);
  const healthy = path.join(root, 'release');
  fs.mkdirSync(healthy);
  fs.writeFileSync(path.join(healthy, 'app.js'), 'console.log("ready");');
  const clean = runCli(root, 'check-release', 'release', '--json');
  assert.equal(clean.status, 0, clean.stderr);
  assert.equal(JSON.parse(clean.stdout).passed, true);

  const shippedDependency = path.join(healthy, 'node_modules', 'client');
  fs.mkdirSync(path.join(shippedDependency, '.git'), { recursive: true });
  const credential = `github_pat_${'TEST0'.repeat(9)}`;
  fs.writeFileSync(path.join(shippedDependency, 'app.json'), Buffer.from(`\uFEFF{"value":"${credential}"}`, 'utf16le'));

  const blocked = runCli(root, 'check-release', 'release', '--json');
  assert.equal(blocked.status, 1, blocked.stderr);
  assert.equal(blocked.stdout.includes(credential), false);
  const { findings, passed, textFilesScanned } = JSON.parse(blocked.stdout);
  assert.equal(passed, false);
  assert.equal(textFilesScanned, 2);
  assert.ok(findings.some(({ rule, file }) => rule === 'VERSION_CONTROL_METADATA' && file === 'node_modules/client/.git'));
  assert.ok(findings.some(({ rule, file }) => rule === 'HARDCODED_SECRET' && file === 'node_modules/client/app.json'));
});

test('check-release refuses to pass when packaged or text content cannot be checked', (t) => {
  const root = tempDirectory(t);
  const outside = path.join(root, 'outside');
  const release = path.join(root, 'release');
  fs.mkdirSync(outside);
  fs.mkdirSync(release);
  const empty = runCli(root, 'check-release', 'release', '--json');
  assert.equal(empty.status, 1, empty.stderr);
  assert.match(JSON.parse(empty.stdout).skippedFiles[0].reason, /no regular files/);

  fs.symlinkSync(outside, path.join(release, 'linked'), process.platform === 'win32' ? 'junction' : 'dir');
  fs.writeFileSync(path.join(release, 'invalid.txt'), Buffer.from([0xff, 0x00]));
  fs.writeFileSync(path.join(release, 'app.asar'), 'opaque');
  fs.writeFileSync(path.join(release, 'big.js'), '');
  fs.truncateSync(path.join(release, 'big.js'), 1024 * 1024 + 1);
  const blocked = runCli(root, 'check-release', 'release', '--max-text-mib', '1', '--json');
  assert.equal(blocked.status, 1, blocked.stderr);
  const skips = new Map(JSON.parse(blocked.stdout).skippedFiles.map(({ file, reason }) => [file, reason]));
  assert.match(skips.get('linked'), /Symbolic link/);
  assert.match(skips.get('invalid.txt'), /UTF-8/);
  assert.match(skips.get('app.asar'), /Package format/);
  assert.match(skips.get('big.js'), /exceeds 1 MiB/);
  assert.match(runCli(root, 'check-release', 'release', '--max-text-mib', '65').stderr, /integer from 1 to 64/);
});
