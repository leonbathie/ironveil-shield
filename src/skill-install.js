'use strict';

const fs = require('node:fs');
const path = require('node:path');

const SKILL_NAME = 'ironveil-shield';
const sourceFile = path.join(__dirname, '..', '.agents', 'skills', SKILL_NAME, 'SKILL.md');
const agentDirectories = new Map([
  ['agents', '.agents'],
  ['codex', '.agents'],
  ['antigravity', '.agents'],
  ['claude', '.claude'],
  ['claude-code', '.claude'],
  ['cursor', '.cursor'],
  ['copilot', '.github'],
  ['gemini', '.gemini'],
  ['opencode', '.opencode']
]);

function requireDirectory(directory) {
  const entry = fs.lstatSync(directory, { throwIfNoEntry: false });
  if (!entry) throw new Error(`Project directory does not exist: ${directory}`);
  if (!entry.isDirectory()) throw new Error(`Expected a real directory without a symbolic link: ${directory}`);
}

function requireProjectDirectory(projectDir) {
  if (typeof projectDir !== 'string' || projectDir.trim() === '') {
    throw new Error('Provide an existing project directory.');
  }
  const absolute = path.resolve(projectDir);
  requireDirectory(absolute);
  return fs.realpathSync(absolute);
}

function ensureSkillDirectory(projectDir, agentDirectory) {
  let current = projectDir;
  for (const part of [agentDirectory, 'skills', SKILL_NAME]) {
    current = path.join(current, part);
    try {
      fs.mkdirSync(current);
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
    requireDirectory(current);
  }
  return current;
}

function readTemplate(filename) {
  return fs.readFileSync(filename, 'utf8').replace(/\r\n/g, '\n');
}

/** Install the bundled Agent Skill into an existing project. */
function installSkill(projectDir, agent = 'agents') {
  const agentDirectory = agentDirectories.get(agent);
  if (!agentDirectory) {
    throw new Error(`Unsupported agent. Choose one of ${Array.from(agentDirectories.keys()).join(', ')}.`);
  }

  const project = requireProjectDirectory(projectDir);
  const skillDirectory = ensureSkillDirectory(project, agentDirectory);
  const destination = path.join(skillDirectory, 'SKILL.md');
  let existing = fs.lstatSync(destination, { throwIfNoEntry: false });
  if (!existing) {
    try {
      fs.copyFileSync(sourceFile, destination, fs.constants.COPYFILE_EXCL);
      return { destination, installed: true };
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      existing = fs.lstatSync(destination);
    }
  }

  if (!existing.isFile()) {
    throw new Error(`Existing skill path must be a regular file: ${destination}`);
  }
  if (existing.size > fs.statSync(sourceFile).size * 2 || readTemplate(destination) !== readTemplate(sourceFile)) {
    throw new Error(`A different skill already exists at ${destination}. Review it before replacing it.`);
  }
  return { destination, installed: false };
}

module.exports = { installSkill };
