#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { version } = require('../package.json');
const { auditDirectory, checkRelease, hardenDirectory } = require('../src');
const { installSkill } = require('../src/skill-install');

const NAME = 'IronVeil Shield';
const PLATFORM_GUARDS = new Map([
  ['android', 'android-guard.kt'],
  ['electron', 'electron-capture-guard.js'],
  ['windows', 'windows-capture-guard.h']
]);
const GUARD_FILES = [
  'js-guard.js',
  'native-guard.h',
  'python-guard.py',
  'ironveil-proguard.pro',
  ...PLATFORM_GUARDS.values()
];

function printHelp() {
  console.log(`${NAME} v${version}
Capture protection and release artifact tools

Usage:
  ironveil-shield audit [dir] [--strict] [--json]
  ironveil-shield check-release <dir-or-package> [--client-policy <file.json>] [--esbuild-metafile <file.json>] [--json] [--max-text-mib <1-64>]
  ironveil-shield harden <dir> --out <outDir> [--rewrite-sources] [--no-encode-strings]
  ironveil-shield init-guard [destDir] [--platform android|electron|windows]
  ironveil-shield init-skill [projectDir] [--agent agents|codex|claude-code|antigravity|cursor|copilot|gemini|opencode]
  ironveil-shield --version

The ironveil and anti-rea command names are also supported.`);
}

function parseCommandArgs(args, options) {
  const flags = Object.create(null);
  let target;
  let positionalOnly = false;

  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === '--' && !positionalOnly) {
      positionalOnly = true;
    } else if (arg.startsWith('-') && !positionalOnly) {
      if (!Object.hasOwn(options, arg)) throw new Error(`Unknown option: ${arg}`);
      if (Object.hasOwn(flags, arg)) throw new Error(`Duplicate option: ${arg}`);
      if (options[arg] === 'value') {
        const value = args[++index];
        if (!value || value.startsWith('-')) throw new Error(`Missing value for ${arg}.`);
        flags[arg] = value;
      } else {
        flags[arg] = true;
      }
    } else {
      if (target !== undefined) throw new Error(`Unexpected argument: ${arg}`);
      if (!arg) throw new Error('Directory path cannot be empty.');
      target = arg;
    }
  }

  return { target, flags };
}

function installGuards(destDir, guardFiles) {
  const guardsSrc = path.join(__dirname, '..', 'src', 'guards');
  const pending = [];

  for (const file of guardFiles) {
    const source = path.join(guardsSrc, file);
    const destination = path.join(destDir, file);
    const existing = fs.lstatSync(destination, { throwIfNoEntry: false });
    if (!existing) {
      pending.push({ source, destination });
    } else if (!existing.isFile() || !fs.readFileSync(source).equals(fs.readFileSync(destination))) {
      throw new Error(`Guard already exists with different contents: ${destination}. Choose a separate directory to review the new template.`);
    }
  }

  fs.mkdirSync(destDir, { recursive: true });
  for (const { source, destination } of pending) {
    fs.copyFileSync(source, destination, fs.constants.COPYFILE_EXCL);
  }
  return pending.length;
}

function printReleaseReport(report) {
  console.log(`[${NAME}] Release ${report.passed ? 'passed' : 'blocked'}: ${JSON.stringify(report.targetPath)}`);
  console.log(`Files inventoried: ${report.scannedFiles} | Text files checked: ${report.textFilesScanned}`);
  if (report.clientPolicyApplied) console.log('Client policy applied.');
  if (report.esbuildMetafileChecked) console.log('esbuild output metadata checked.');
  for (const { severity, rule, file, detail } of report.findings) {
    console.log(`  [${severity}] ${rule} -> ${JSON.stringify(file)}: ${detail}`);
  }
  for (const { file, reason } of report.skippedFiles) {
    console.log(`  [NOT SCANNED] ${JSON.stringify(file)}: ${reason}`);
  }
}

async function main([command, ...args]) {
  if (!command || command === '--help' || command === '-h' ||
      (args.length === 1 && ['--help', '-h'].includes(args[0]) && ['audit', 'check-release', 'harden', 'init-guard', 'init-skill'].includes(command))) {
    printHelp();
    return 0;
  }

  if (command === '--version' && args.length === 0) {
    console.log(version);
    return 0;
  }

  if (command === 'audit') {
    const { target = '.', flags } = parseCommandArgs(args, { '--strict': true, '--json': true });
    const report = auditDirectory(target);

    if (flags['--json']) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`[${NAME}] Audit: ${report.targetDir}`);
      console.log(`Detected stacks: ${report.detectedStacks.join(', ') || 'Generic'}`);
      console.log(`Files visited: ${report.scannedFiles} | Audit score: ${report.score}/100`);
      if (report.findings.length === 0) console.log('No findings in the files checked.');
      for (const finding of report.findings) {
        console.log(`  [${finding.severity}] ${finding.rule} -> ${finding.file}: ${finding.detail}`);
      }
      for (const skipped of report.skippedFiles) {
        console.log(`  [NOT SCANNED] ${skipped.file}: ${skipped.reason}`);
      }
    }

    const hasBlocking = report.findings.some(({ severity }) => severity === 'CRITICAL' || severity === 'HIGH');
    return flags['--strict'] && hasBlocking ? 1 : 0;
  }

  if (command === 'check-release') {
    const { target, flags } = parseCommandArgs(args, {
      '--json': true, '--max-text-mib': 'value', '--client-policy': 'value', '--esbuild-metafile': 'value'
    });
    if (!target) throw new Error('check-release requires <dir-or-package>.');
    const size = flags['--max-text-mib'];
    if (size !== undefined && (!/^[1-9][0-9]?$/.test(size) || Number(size) > 64)) {
      throw new Error('--max-text-mib must be an integer from 1 to 64.');
    }
    const report = await checkRelease(target, {
      maxTextBytes: size === undefined ? undefined : Number(size) * 1024 * 1024,
      clientPolicyPath: flags['--client-policy'],
      esbuildMetafilePath: flags['--esbuild-metafile']
    });
    if (flags['--json']) console.log(JSON.stringify(report, null, 2));
    else printReleaseReport(report);
    return report.passed ? 0 : 1;
  }

  if (command === 'harden') {
    const { target, flags } = parseCommandArgs(args, {
      '--out': 'value',
      '--rewrite-sources': true,
      '--no-encode-strings': true
    });
    const outDir = flags['--out'];
    if (!target || !outDir) throw new Error('harden requires <dir> and --out <outDir>.');
    const omitEncoding = Boolean(flags['--no-encode-strings']);
    const result = hardenDirectory(target, outDir, {
      rewriteSources: Boolean(flags['--rewrite-sources']) || omitEncoding,
      encodeStrings: !omitEncoding
    });
    console.log(`[${NAME}] Copied ${result.copied} files to ${result.outDir}`);
    console.log(`  Excluded sensitive artifacts: ${result.stripped.length}`);
    console.log(`  Rewritten source files: ${result.hardenedFiles.length}`);
    return 0;
  }

  if (command === 'init-guard') {
    const { target = './security', flags } = parseCommandArgs(args, { '--platform': 'value' });
    const platform = flags['--platform'];
    const platformFile = PLATFORM_GUARDS.get(platform);
    if (platform && !platformFile) throw new Error(`Unsupported guard platform: ${platform}. Use android, electron or windows.`);
    const files = platformFile ? [platformFile] : GUARD_FILES;
    const destDir = path.resolve(target);
    const copied = installGuards(destDir, files);
    console.log(`[${NAME}] Copied ${copied} of ${files.length} guard templates to ${destDir}`);
    return 0;
  }

  if (command === 'init-skill') {
    const { target = '.', flags } = parseCommandArgs(args, { '--agent': 'value' });
    const { destination, installed } = installSkill(target, flags['--agent']);
    console.log(`[${NAME}] Skill ${installed ? 'installed' : 'already installed'} at ${destination}`);
    return 0;
  }

  throw new Error(`Unknown command: ${command}. Run ironveil-shield --help for usage.`);
}

main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
}).catch((error) => {
  console.error(`[${NAME}] ${error.message}`);
  process.exitCode = 1;
});
