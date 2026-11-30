'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { inspectProductionPath, isProductionText, inspectProductionText } = require('../src/release-rules');

test('production paths catch internal artifacts without flagging public assets or package files', () => {
  const flagged = new Map([
    ['embedded\\.GIT\\objects', 'VERSION_CONTROL_METADATA'],
    ['source/.svn/', 'VERSION_CONTROL_METADATA'],
    ['.aws/credentials', 'PRIVATE_CREDENTIAL_ARTIFACT'],
    ['certs/Release.p12', 'PRIVATE_CREDENTIAL_ARTIFACT'],
    ['ssh/id_ed25519', 'PRIVATE_CREDENTIAL_ARTIFACT'],
    ['test-results/job/trace.zip', 'DIAGNOSTIC_CAPTURE'],
    ['records/trace.network', 'DIAGNOSTIC_CAPTURE'],
    ['playwright-report/index.html', 'DIAGNOSTIC_CAPTURE'],
    ['playwright\\.auth\\user.json', 'BROWSER_AUTH_STATE'],
    ['runtime/test.pcapng', 'DIAGNOSTIC_CAPTURE'],
    ['runtime/dump.heapsnapshot', 'DIAGNOSTIC_CAPTURE'],
    ['runtime/native.dwo', 'RELEASE_DEBUG_SYMBOLS'],
    ['public/app.js.MAP.br', 'COMPRESSED_SOURCE_MAP']
  ]);

  for (const [file, rule] of flagged) {
    assert.ok(inspectProductionPath(file).some((finding) => finding.rule === rule && finding.file === file), file);
  }
  for (const file of ['package.json', 'package/worker.py', 'public/assets/banner.png', '.github/workflows/build.yml',
    'ssh/id_ed25519.pub', 'certs/public.pem', 'ios/embedded.mobileprovision', 'trace-icons.zip', 'src/trace.js']) {
    assert.deepEqual(inspectProductionPath(file), [], file);
  }
});

test('production scans expected key and config files without treating public certificates as private keys', () => {
  for (const file of ['tls/server.PEM', 'tmp/secret.key', 'app/config.toml', 'build\\.npmrc']) {
    assert.equal(isProductionText(file), true, file);
  }
  assert.equal(isProductionText('app/image.png'), false);
  assert.deepEqual(inspectProductionText('tls/public.pem', '-----BEGIN CERTIFICATE-----'), []);
  const findings = inspectProductionText('tls/private.pem', ['-----BEGIN', 'ENCRYPTED', 'PRIVATE', 'KEY-----'].join(' '));
  assert.equal(findings[0].rule, 'HARDCODED_SECRET');
  assert.equal(findings[0].severity, 'CRITICAL');
});

test('production flags literal registry credentials while allowing package configuration and placeholders', () => {
  const literal = 'test-value-that-should-never-appear-in-the-report';
  const cases = new Map([
    ['package/.npmrc', `//registry.example.invalid/:_authToken="${literal}"`],
    ['package/.yarnrc.yml', `npmRegistries:\n  "//registry.example.invalid":\n    npmAuthToken: '${literal}'`],
    ['container\\.Docker\\config.json', JSON.stringify({ auths: { 'registry.example.invalid': { auth: literal } } })]
  ]);

  for (const [file, content] of cases) {
    const findings = inspectProductionText(file, content);
    assert.ok(findings.some(({ rule }) => rule === 'REGISTRY_CREDENTIAL'), file);
    assert.equal(JSON.stringify(findings).includes(literal), false, file);
  }

  assert.deepEqual(inspectProductionText('.npmrc', '//registry.example.invalid/:_authToken=${NPM_TOKEN} # CI'), []);
  assert.deepEqual(inspectProductionText('.yarnrc.yml', 'npmAuthToken: "${NPM_TOKEN:-}"'), []);
  assert.deepEqual(inspectProductionText('.docker/config.json', '{"auths": {"registry.example.invalid": {}}}'), []);
  assert.deepEqual(inspectProductionText('config.json', '{"auths": {"registry.example.invalid": {"auth":"sample"}}}'), []);
  assert.deepEqual(inspectProductionText('package.json', '{"publishConfig":{"registry":"https://registry.example.invalid"}}'), []);
});

test('production reports potential credential types without copying their values', () => {
  const token = ['github', 'pat', 'X'.repeat(50)].join('_');
  const findings = inspectProductionText('dist/main.js', `const configuredToken = ${JSON.stringify(token)};`);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].rule, 'HARDCODED_SECRET');
  assert.equal(findings[0].severity, 'CRITICAL');
  assert.equal(JSON.stringify(findings).includes(token), false);
});
