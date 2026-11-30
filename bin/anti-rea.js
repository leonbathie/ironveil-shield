#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { auditDirectory, hardenDirectory } = require('../src');

function printHelp() {
  console.log(`anti-rea v1.0.0 — Anti-Reverse-Engineering & Anti-AI-Agent Toolkit

Usage:
  anti-rea audit <dir> [--strict] [--json]
  anti-rea harden <dir> --out <outDir> [--no-encode-strings]
  anti-rea init-guard <destDir>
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
      console.log(`\n[anti-rea] Audit: ${report.targetDir}`);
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
    console.log(`[anti-rea] Hardened ${result.copied} files -> ${result.outDir}`);
    console.log(`  Stripped sensitive artifacts: ${result.stripped.length}`);
    console.log(`  Hardened JS files: ${result.hardenedJs.length}`);
    process.exit(0);
  }

  if (cmd === 'init-guard') {
    const destDir = path.resolve(args[1] || './security');
    fs.mkdirSync(destDir, { recursive: true });
    const guardsSrc = path.join(__dirname, '..', 'src', 'guards');
    for (const file of ['js-guard.js', 'native-guard.h']) {
      fs.copyFileSync(path.join(guardsSrc, file), path.join(destDir, file));
    }
    console.log(`[anti-rea] Runtime guards copied to ${destDir}`);
    process.exit(0);
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main();
