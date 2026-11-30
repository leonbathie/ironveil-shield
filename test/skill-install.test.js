'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { installSkill } = require('../src/skill-install');

const bundledSkill = path.resolve(__dirname, '../.agents/skills/ironveil-shield/SKILL.md');

function temporaryProject(t) {
  const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'ironveil-skill-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

test('installSkill copies one shared template into each agent’s project skill directory', (t) => {
  const project = temporaryProject(t);
  const nativeLocations = [
    [undefined, '.agents'],
    ['claude-code', '.claude'],
    ['cursor', '.cursor'],
    ['copilot', '.github'],
    ['gemini', '.gemini'],
    ['opencode', '.opencode']
  ];
  for (const [agent, directory] of nativeLocations) {
    const destination = path.join(project, directory, 'skills', 'ironveil-shield', 'SKILL.md');
    assert.deepEqual(installSkill(project, agent), { destination, installed: true });
    assert.deepEqual(fs.readFileSync(destination), fs.readFileSync(bundledSkill));
    assert.deepEqual(installSkill(project, agent), { destination, installed: false });
  }
  assert.equal(installSkill(project, 'codex').installed, false);
  assert.equal(installSkill(project, 'antigravity').installed, false);
  assert.equal(installSkill(project, 'claude').installed, false);
});

test('installSkill accepts equivalent line endings and leaves a customized skill intact', (t) => {
  const project = temporaryProject(t);
  const { destination } = installSkill(project);
  const sameContents = fs.readFileSync(destination, 'utf8').replace(/\r?\n/g, '\r\n');
  fs.writeFileSync(destination, sameContents);
  assert.deepEqual(installSkill(project), { destination, installed: false });

  fs.writeFileSync(destination, '# Local customization\n');
  assert.throws(() => installSkill(project), /different skill already exists/);
  assert.equal(fs.readFileSync(destination, 'utf8'), '# Local customization\n');
});

test('installSkill rejects unknown agents, missing projects and linked destinations', (t) => {
  const project = temporaryProject(t);
  assert.throws(() => installSkill(project, 'unknown'), /Unsupported agent/);
  assert.throws(() => installSkill(path.join(project, 'missing')), /does not exist/);
  assert.deepEqual(fs.readdirSync(project), []);

  const elsewhere = temporaryProject(t);
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  fs.mkdirSync(path.join(elsewhere, 'nested'));
  fs.symlinkSync(elsewhere, path.join(project, 'linked'), linkType);
  assert.throws(() => installSkill(path.join(project, 'linked')), /without a symbolic link/);
  assert.equal(installSkill(path.join(project, 'linked', 'nested'), 'gemini').destination,
    path.join(elsewhere, 'nested', '.gemini', 'skills', 'ironveil-shield', 'SKILL.md'));

  fs.symlinkSync(elsewhere, path.join(project, '.agents'), linkType);
  assert.throws(() => installSkill(project), /without a symbolic link/);
  assert.deepEqual(fs.readdirSync(elsewhere), ['nested']);

  const cursorSkill = path.join(project, '.cursor', 'skills', 'ironveil-shield');
  fs.mkdirSync(cursorSkill, { recursive: true });
  fs.symlinkSync(path.join(elsewhere, 'nested'), path.join(cursorSkill, 'SKILL.md'), linkType);
  assert.throws(() => installSkill(project, 'cursor'), /must be a regular file/);
  assert.deepEqual(fs.readdirSync(path.join(elsewhere, 'nested')), ['.gemini']);
});
