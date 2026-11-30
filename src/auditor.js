'use strict';

const fs = require('node:fs');
const path = require('node:path');

const IGNORED_DIRS = new Set(['node_modules', '.git', '.svn', '.hg']);

const SECRET_PATTERNS = [
  { name: 'OpenAI API Key', regex: /sk-[A-Za-z0-9]{20,}/ },
  { name: 'AWS Access Key', regex: /AKIA[0-9A-Z]{16}/ },
  { name: 'GitHub Token', regex: /gh[pousr]_[A-Za-z0-9]{30,}/ },
  { name: 'Stripe Live Key', regex: /sk_live_[0-9a-zA-Z]{24,}/ },
  { name: 'Private Key Block', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ }
];

const TEXT_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.jsx', '.tsx', '.json', '.html', '.css', '.env', '.txt', '.xml', '.yml', '.yaml'
]);

/**
 * Recursively walk a directory and return all file paths.
 * @param {string} rootDir
 * @returns {string[]}
 */
function walkFiles(rootDir) {
  const results = [];
  if (!fs.existsSync(rootDir)) {
    throw new Error(`Target directory does not exist: ${rootDir}`);
  }
  const stack = [rootDir];
  while (stack.length > 0) {
    const current = stack.pop();
    const entries = fs.readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        stack.push(fullPath);
      } else if (entry.isFile()) {
        results.push(fullPath);
      }
    }
  }
  return results;
}

/**
 * Audit a build or project directory for artifacts that make reverse engineering
 * trivial for AI agents (such as REA) and static/dynamic analyzers.
 * @param {string} targetDir
 * @returns {{ targetDir: string, scannedFiles: number, findings: Array<{ severity: string, rule: string, file: string, detail: string }>, score: number }}
 */
function auditDirectory(targetDir) {
  const absRoot = path.resolve(targetDir);
  const files = walkFiles(absRoot);
  const findings = [];

  for (const filePath of files) {
    const relPath = path.relative(absRoot, filePath);
    const ext = path.extname(filePath).toLowerCase();
    const baseName = path.basename(filePath);

    if (ext === '.map') {
      findings.push({
        severity: 'CRITICAL',
        rule: 'EXPOSED_SOURCE_MAP',
        file: relPath,
        detail: 'Source map exposes original unminified source code.'
      });
    }

    if (ext === '.pdb' || ext === '.dsym' || ext === '.debug' || baseName.endsWith('.dSYM')) {
      findings.push({
        severity: 'HIGH',
        rule: 'DEBUG_SYMBOLS_PRESENT',
        file: relPath,
        detail: 'Debug symbols expose function names, types, and file paths to Ghidra/IDA/LLM.'
      });
    }

    if (ext === '.asar') {
      findings.push({
        severity: 'HIGH',
        rule: 'UNPROTECTED_ASAR',
        file: relPath,
        detail: 'Electron ASAR archive can be extracted with a single command unless integrity/bytecode is enforced.'
      });
    }

    if (baseName === '.env' || baseName.startsWith('.env.')) {
      findings.push({
        severity: 'CRITICAL',
        rule: 'ENV_FILE_IN_BUNDLE',
        file: relPath,
        detail: 'Environment file bundled in target directory may leak secrets and endpoints.'
      });
    }

    if (TEXT_EXTENSIONS.has(ext) || baseName.startsWith('.env')) {
      let content = '';
      try {
        const stat = fs.statSync(filePath);
        if (stat.size <= 5 * 1024 * 1024) {
          content = fs.readFileSync(filePath, 'utf8');
        }
      } catch {
        continue;
      }

      if (!content) continue;

      for (const pattern of SECRET_PATTERNS) {
        if (pattern.regex.test(content)) {
          findings.push({
            severity: 'CRITICAL',
            rule: 'HARDCODED_SECRET',
            file: relPath,
            detail: `Potential ${pattern.name} detected in client artifact.`
          });
        }
      }

      if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
        if (/\/\/#\s*sourceMappingURL=/.test(content)) {
          findings.push({
            severity: 'HIGH',
            rule: 'SOURCE_MAPPING_URL',
            file: relPath,
            detail: 'Contains sourceMappingURL directive pointing to source map.'
          });
        }
        if (/\bdebugger\b/.test(content)) {
          findings.push({
            severity: 'MEDIUM',
            rule: 'DEBUGGER_STATEMENT',
            file: relPath,
            detail: 'Contains raw debugger statement.'
          });
        }
        const lines = content.split('\n');
        const avgLineLen = content.length / Math.max(lines.length, 1);
        if (lines.length > 25 && avgLineLen < 120) {
          findings.push({
            severity: 'LOW',
            rule: 'UNMINIFIED_JS',
            file: relPath,
            detail: 'JavaScript appears unminified/formatted, making LLM comprehension easy.'
          });
        }
      }
    }
  }

  const penalty = findings.reduce((acc, item) => {
    if (item.severity === 'CRITICAL') return acc + 25;
    if (item.severity === 'HIGH') return acc + 15;
    if (item.severity === 'MEDIUM') return acc + 5;
    return acc + 2;
  }, 0);

  return {
    targetDir: absRoot,
    scannedFiles: files.length,
    findings,
    score: Math.max(0, 100 - penalty)
  };
}

module.exports = {
  auditDirectory,
  walkFiles
};
