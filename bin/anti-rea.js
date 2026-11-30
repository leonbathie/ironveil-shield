#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { auditDirectory, hardenDirectory } = require('../src');

const GUARD_FILES = [
  'js-guard.js',
  'native-guard.h',
  'python-guard.py',
  'android-guard.kt',
  'ironveil-proguard.pro'
];

function printHelp() {
  console.log(`IronVeil (anti-rea) v1.0.0 — Universal Anti-Reverse-Engineering Toolkit
Supports: Web/JS/Electron, Mobile (Android/iOS), Desktop (.NET/C/C++/Rust), Scripts (Python/Shell)

Usage:
  ironveil audit <dir> [--strict] [--json]
  ironveil harden <dir> --out <outDir> [--no-encode-strings]
  ironveil init-guard <destDir>
`);
}

function getFlagValue(args, flag) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return null;
}

function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    process.exit(0);
  }

  if (cmd === 'audit') {
    const targetDir = args[1] || '.';
    const strict = args.includes('--strict');
    const asJson = args.includes('--json');

    const report = auditDirectory(targetDir);

    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`\n[IronVeil] Audit: ${report.targetDir}`);
      console.log(`Detected Stacks: ${report.detectedStacks.length ? report.detectedStacks.join(', ') : 'Generic'}`);
      console.log(`Scanned files: ${report.scannedFiles} | Resistance Score: ${report.score}/100`);
      if (report.findings.length === 0) {
        console.log('No obvious REA/reverse-engineering leaks found.');
      } else {
        for (const f of report.findings) {
          console.log(`  [${f.severity}] ${f.rule} -> ${f.file}: ${f.detail}`);
        }
      }
    }

    const hasBlocking = report.findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
    if (strict && hasBlocking) {
      process.exit(1);
    }
    process.exit(0);
  }

  if (cmd === 'harden') {
    const inputDir = args[1];
    const outDir = getFlagValue(args, '--out');
    if (!inputDir || !outDir) {
      console.error('Error: harden requires <dir> and --out <outDir>.');
      process.exit(1);
    }
    const encodeStrings = !args.includes('--no-encode-strings');
    const result = hardenDirectory(inputDir, outDir, { encodeStrings });
    console.log(`[IronVeil] Hardened ${result.copied} files -> ${result.outDir}`);
    console.log(`  Stripped sensitive artifacts: ${result.stripped.length}`);
    console.log(`  Hardened source/asset files: ${result.hardenedFiles.length}`);
    process.exit(0);
  }

  if (cmd === 'init-guard') {
    const destDir = path.resolve(args[1] || './security');
    fs.mkdirSync(destDir, { recursive: true });
    const guardsSrc = path.join(__dirname, '..', 'src', 'guards');
    for (const file of GUARD_FILES) {
      fs.copyFileSync(path.join(guardsSrc, file), path.join(destDir, file));
    }
    console.log(`[IronVeil] Copied ${GUARD_FILES.length} universal runtime guards to ${destDir}`);
    process.exit(0);
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main();
