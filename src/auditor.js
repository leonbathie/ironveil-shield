'use strict';

const fs = require('node:fs');
const path = require('node:path');

const IGNORED_DIRS = new Set(['node_modules', '.git', '.svn', '.hg', '__pycache__']);

const SECRET_PATTERNS = [
  { name: 'OpenAI API Key', regex: /sk-[A-Za-z0-9]{20,}/ },
  { name: 'AWS Access Key', regex: /AKIA[0-9A-Z]{16}/ },
  { name: 'GitHub Token', regex: /gh[pousr]_[A-Za-z0-9]{30,}/ },
  { name: 'Stripe Live Key', regex: /sk_live_[0-9a-zA-Z]{24,}/ },
  { name: 'Private Key Block', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ }
];

const TEXT_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.jsx', '.tsx', '.json', '.html', '.css',
  '.env', '.txt', '.xml', '.yml', '.yaml', '.py', '.sh', '.ps1', '.gradle', '.kts', '.csproj'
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
 * Detect stacks and audit any Web, Mobile (Android/iOS/Flutter), Desktop/Native,
 * or Script (Python/Shell/PowerShell) directory for reverse-engineering leaks.
 * @param {string} targetDir
 */
function auditDirectory(targetDir) {
  const absRoot = path.resolve(targetDir);
  const files = walkFiles(absRoot);
  const findings = [];
  const detectedStacks = new Set();

  for (const filePath of files) {
    const relPath = path.relative(absRoot, filePath);
    const ext = path.extname(filePath).toLowerCase();
    const baseName = path.basename(filePath);

    // Stack detection
    if (ext === '.js' || ext === '.html' || ext === '.css' || ext === '.wasm') detectedStacks.add('Web/JS');
    if (ext === '.asar') detectedStacks.add('Electron');
    if (baseName === 'AndroidManifest.xml' || ext === '.apk' || ext === '.aab' || ext === '.gradle' || ext === '.kts') detectedStacks.add('Android');
    if (ext === '.ipa' || ext === '.dsym' || baseName === 'Info.plist') detectedStacks.add('iOS');
    if (ext === '.py' || ext === '.pyc') detectedStacks.add('Python');
    if (ext === '.sh' || ext === '.ps1') detectedStacks.add('Scripts');
    if (ext === '.exe' || ext === '.dll' || ext === '.so' || ext === '.dylib' || ext === '.pdb') detectedStacks.add('Native/.NET');
    if (ext === '.csproj') detectedStacks.add('.NET');

    // Universal artifact checks
    if (ext === '.map') {
      findings.push({
        severity: 'CRITICAL',
        rule: 'EXPOSED_SOURCE_MAP',
        file: relPath,
        detail: 'Source map exposes original unminified source code.'
      });
    }

    if (ext === '.har' || ext === '.log') {
      findings.push({
        severity: 'HIGH',
        rule: 'TRAFFIC_OR_LOG_ARTIFACT',
        file: relPath,
        detail: 'HAR network capture or log file exposes endpoints, headers, and internal behavior to REA v7.0+.'
      });
    }

    if (baseName === 'tsconfig.json' || ext === '.ts' || ext === '.tsx') {
      if (!relPath.endsWith('.d.ts')) {
        findings.push({
          severity: 'MEDIUM',
          rule: 'RAW_TYPESCRIPT_IN_BUILD',
          file: relPath,
          detail: 'Raw TypeScript or tsconfig.json leaks types and architecture to static JS/TS indexers.'
        });
      }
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
        detail: 'Electron ASAR archive can be extracted easily unless bytecode (bytenode) or integrity checks are used.'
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

    if (ext === '.py') {
      findings.push({
        severity: 'MEDIUM',
        rule: 'PLAINTEXT_PYTHON_SOURCE',
        file: relPath,
        detail: 'Plaintext .py script is directly readable; consider Nuitka/Cython compilation or bytecode hardening.'
      });
    }

    if (!TEXT_EXTENSIONS.has(ext) && !baseName.startsWith('.env')) {
      continue;
    }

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
          detail: `Potential ${pattern.name} detected in artifact.`
        });
      }
    }

    // Web / JS checks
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

    // Android checks
    if (baseName === 'AndroidManifest.xml' && /android:debuggable\s*=\s*["']true["']/.test(content)) {
      findings.push({
        severity: 'CRITICAL',
        rule: 'ANDROID_DEBUGGABLE_TRUE',
        file: relPath,
        detail: 'AndroidManifest.xml has android:debuggable="true", allowing trivial runtime inspection.'
      });
    }

    if ((baseName === 'build.gradle' || baseName === 'build.gradle.kts') && /minifyEnabled\s+false|isMinifyEnabled\s*=\s*false/.test(content)) {
      findings.push({
        severity: 'HIGH',
        rule: 'ANDROID_MINIFY_DISABLED',
        file: relPath,
        detail: 'R8/ProGuard minification is disabled; JADX + AI agents can decompile readable Kotlin/Java.'
      });
    }

    // .NET checks
    if (ext === '.csproj' && !/PublishAot|DebugType\s*>\s*none/i.test(content)) {
      findings.push({
        severity: 'LOW',
        rule: 'DOTNET_NO_AOT_OR_STRIP',
        file: relPath,
        detail: '.csproj does not enable PublishAot or DebugType=none; IL bytecode is easy to decompile.'
      });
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
    detectedStacks: Array.from(detectedStacks),
    scannedFiles: files.length,
    findings,
    score: Math.max(0, 100 - penalty)
  };
}

module.exports = {
  auditDirectory,
  walkFiles
};
