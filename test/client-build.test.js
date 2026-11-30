'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { checkRelease } = require('../src');

function buildFixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ironveil-client-build-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const release = path.join(root, 'dist');
  const privateFile = path.join(root, 'server', 'pricing.js');
  const policyPath = path.join(root, 'policy.json');
  const metafilePath = path.join(root, 'esbuild-meta.json');
  const entry = path.join(root, 'entry.js');
  const output = path.join(release, 'client.js');
  fs.mkdirSync(release);
  fs.mkdirSync(path.dirname(privateFile));
  const original = 'export function price(quantity) {\n  return quantity * 43;\n}\n';
  const bundled = 'let e=43*Date.now();console.log(e);';
  fs.writeFileSync(privateFile, original);
  fs.writeFileSync(entry, 'import { price } from "./server/pricing.js"; console.log(price(Date.now()));');
  fs.writeFileSync(output, bundled);
  fs.writeFileSync(policyPath, JSON.stringify({ privateSourceDirs: ['server'] }));

  const fromWorkingDirectory = (filename) => path.relative(process.cwd(), filename).split(path.sep).join('/');
  const privateInput = fromWorkingDirectory(privateFile);
  const publicInput = fromWorkingDirectory(entry);
  const outputKey = fromWorkingDirectory(output);
  const metadata = {
    inputs: {
      [privateInput]: { bytes: Buffer.byteLength(original), imports: [] },
      [publicInput]: { bytes: fs.statSync(entry).size, imports: [] }
    },
    outputs: {
      [outputKey]: {
        bytes: Buffer.byteLength(bundled),
        inputs: { [privateInput]: { bytesInOutput: 12 }, [publicInput]: { bytesInOutput: 18 } }
      }
    }
  };
  const writeMeta = () => fs.writeFileSync(metafilePath, JSON.stringify(metadata));
  writeMeta();
  const options = { clientPolicyPath: policyPath, esbuildMetafilePath: metafilePath };
  return { release, output, metadata, writeMeta, outputKey, privateInput, options };
}

test('esbuild metadata reports private contributions even when source bytes or markers are absent', async (t) => {
  const { release, options } = buildFixture(t);
  assert.equal((await checkRelease(release, { clientPolicyPath: options.clientPolicyPath })).passed, true);

  const report = await checkRelease(release, options);
  assert.equal(report.passed, false);
  assert.equal(report.esbuildMetafileChecked, true);
  assert.deepEqual(report.findings.map(({ file, rule }) => ({ file, rule })), [
    { file: 'client.js', rule: 'PRIVATE_SOURCE_IN_BUNDLE' }
  ]);
  assert.equal(JSON.stringify(report).includes('server/pricing.js'), false);
});

test('esbuild metadata permits tree-shaken private inputs and requires coverage of staged JS and CSS', async (t) => {
  const { release, output, metadata, writeMeta, outputKey, privateInput, options } = buildFixture(t);
  fs.writeFileSync(output, 'console.log(Date.now());');
  metadata.outputs[outputKey].bytes = fs.statSync(output).size;
  metadata.outputs[outputKey].inputs[privateInput].bytesInOutput = 0;
  writeMeta();
  assert.equal((await checkRelease(release, options)).passed, true);

  fs.writeFileSync(path.join(release, 'extra.css'), 'body { color: red; }');
  const incomplete = await checkRelease(release, options);
  assert.equal(incomplete.passed, false);
  assert.ok(incomplete.findings.some(({ file, rule }) => file === 'extra.css' && rule === 'ESBUILD_OUTPUT_NOT_IN_METAFILE'));
});

test('esbuild checks reject invalid metadata, stale outputs and checks without private source directories', async (t) => {
  const { release, metadata, writeMeta, outputKey, options } = buildFixture(t);
  await assert.rejects(checkRelease(release, { esbuildMetafilePath: options.esbuildMetafilePath }), /privateSourceDirs/);

  metadata.outputs[outputKey].bytes++;
  writeMeta();
  await assert.rejects(checkRelease(release, options), /size differs/);

  metadata.outputs[outputKey].bytes--;
  metadata.outputs[outputKey].inputs['nonexistent.js'] = { bytesInOutput: 1 };
  writeMeta();
  await assert.rejects(checkRelease(release, options), /invalid input contribution/);
});
