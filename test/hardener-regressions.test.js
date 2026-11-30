'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { hardenDirectory } = require('../src');

function withBuild(run) {
  const tempDir = fs.realpathSync.native(os.tmpdir());
  const root = fs.mkdtempSync(path.join(tempDir, 'ironveil-harden-'));
  assert.equal(path.dirname(fs.realpathSync.native(root)), tempDir);
  try {
    const input = path.join(root, 'input');
    fs.mkdirSync(input);
    run({ root, input, output: path.join(root, 'output') });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

test('hardenDirectory preserves source bytes and strips a complete dSYM bundle by default', () => {
  withBuild(({ input, output }) => {
    const files = {
      'app.mjs': 'import "./theme.mjs";\r\nexport default `\r\n  debugger // both are text\r\n`;\r\n',
      'theme.mjs': 'export const theme = "light";\n',
      'app.html': '<pre>\n  <!-- keep markup bytes -->\n  text  \n</pre>\n',
      'style.css': '.icon::before { content: "/* literal */"; }\n',
      'app.py': 'text = """\n# keep literal\n"""\n',
      'run.sh': '#!/bin/sh\ncat <<EOF\n# keep heredoc\nEOF\n',
      'data.bin': Buffer.from([1, 255, 3]),
    };
    for (const [name, content] of Object.entries(files)) {
      fs.writeFileSync(path.join(input, name), content);
    }
    const symbols = path.join(input, 'app.dSYM', 'Contents', 'Resources', 'DWARF');
    fs.mkdirSync(symbols, { recursive: true });
    fs.writeFileSync(path.join(symbols, 'app'), 'debug data');
    fs.writeFileSync(path.join(input, 'app.mjs.map'), '{}');

    const result = hardenDirectory(input, output);

    assert.deepEqual(result.stripped.sort(), ['app.dSYM', 'app.mjs.map']);
    assert.equal(result.copied, Object.keys(files).length);
    assert.deepEqual(result.hardenedFiles, []);
    assert.equal(fs.existsSync(path.join(output, 'app.dSYM')), false);
    for (const [name, content] of Object.entries(files)) {
      assert.deepEqual(fs.readFileSync(path.join(output, name)), Buffer.from(content));
    }
  });
});

test('hardenDirectory refuses overlapping paths, including paths through a directory link', () => {
  withBuild(({ root, input }) => {
    const alias = path.join(root, 'alias');
    const nested = path.join(input, 'nested');
    fs.symlinkSync(input, alias, 'junction');

    assert.throws(() => hardenDirectory(input, input), /must not overlap/);
    assert.throws(() => hardenDirectory(input, root), /must not overlap/);
    assert.throws(() => hardenDirectory(input, path.join(alias, 'nested')), /must not overlap/);
    assert.throws(() => hardenDirectory(input, alias), /cannot be a symbolic link/);
    assert.equal(fs.existsSync(nested), false);
  });
});

test('hardenDirectory leaves a previous result intact and refuses stale artifacts', () => {
  withBuild(({ input, output }) => {
    fs.mkdirSync(output);
    const source = path.join(input, 'app.js');
    const destination = path.join(output, 'app.js');
    fs.writeFileSync(source, 'v1');
    hardenDirectory(input, output);
    fs.writeFileSync(source, 'v2');
    const staleMap = path.join(output, 'stale.js.map');
    fs.writeFileSync(staleMap, '{}');

    assert.throws(() => hardenDirectory(input, output), /must be empty/);
    assert.equal(fs.readFileSync(destination, 'utf8'), 'v1');
    assert.equal(fs.readFileSync(staleMap, 'utf8'), '{}');
  });
});

test('hardenDirectory keeps partial output private and removes staging on write failure', () => {
  withBuild(({ root, input, output }) => {
    fs.mkdirSync(output);
    fs.writeFileSync(path.join(input, 'first.txt'), 'first');
    fs.writeFileSync(path.join(input, 'second.txt'), 'second');
    const copyFile = fs.copyFileSync;
    let calls = 0;
    fs.copyFileSync = (...args) => {
      if (++calls === 2) throw new Error('simulated copy failure');
      copyFile(...args);
    };
    try {
      assert.throws(() => hardenDirectory(input, output), /simulated copy failure/);
    } finally {
      fs.copyFileSync = copyFile;
    }

    assert.deepEqual(fs.readdirSync(output), []);
    assert.deepEqual(fs.readdirSync(root).sort(), ['input', 'output']);
  });
});

test('hardenDirectory retains explicit legacy rewriting options', () => {
  withBuild(({ input, output }) => {
    const source = path.join(input, 'run.sh');
    fs.writeFileSync(path.join(input, 'app.js'), '// comment\nconsole.log("text");\n');
    fs.writeFileSync(source, '#!/bin/sh\n# comment\necho text\n');
    fs.chmodSync(source, 0o751);

    const result = hardenDirectory(input, output, { encodeStrings: false });

    assert.deepEqual(result.hardenedJs, ['app.js']);
    assert.equal(fs.readFileSync(path.join(output, 'app.js'), 'utf8'), 'console.log("text");');
    const script = path.join(output, 'run.sh');
    assert.equal(fs.readFileSync(script, 'utf8'), '#!/bin/sh\necho text');
    assert.equal(fs.statSync(script).mode & 0o777, fs.statSync(source).mode & 0o777);
  });
});
