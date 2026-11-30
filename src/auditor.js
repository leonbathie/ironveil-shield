'use strict';

const fs = require('node:fs');
const path = require('node:path');

const IGNORED_DIRS = new Set(['node_modules', '.git', '.svn', '.hg', '__pycache__']);
const DEFAULT_MAX_TEXT_BYTES = 5 * 1024 * 1024;
const SEVERITY_PENALTIES = { CRITICAL: 25, HIGH: 15, MEDIUM: 5, LOW: 2 };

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
const WEB_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.html', '.css', '.wasm']);

function walkFiles(rootDir, { onDirectory, onUnreadableDirectory, onUnsupported, includeIgnored = false } = {}) {
  const stat = fs.statSync(rootDir, { throwIfNoEntry: false });
  if (!stat?.isDirectory()) throw new Error(`Target must be an existing directory: ${rootDir}`);

  const files = [];
  const directories = [rootDir];
  while (directories.length > 0) {
    const current = directories.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      if (!onUnreadableDirectory || !error.code) throw error;
      onUnreadableDirectory(current, error);
      continue;
    }
    for (const entry of entries) {
      if (!includeIgnored && IGNORED_DIRS.has(entry.name.toLowerCase())) continue;
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (onDirectory?.(fullPath) !== false) directories.push(fullPath);
      } else if (entry.isFile()) {
        files.push(fullPath);
      } else {
        onUnsupported?.(fullPath, entry);
      }
    }
  }
  return files.sort();
}

function shouldScanText(file) {
  const name = path.basename(file).toLowerCase();
  return TEXT_EXTENSIONS.has(path.extname(name)) || name === '.env' || name.startsWith('.env.');
}

function inspectPath(file, { findings, stacks }, isDirectory = false) {
  const ext = path.extname(file).toLowerCase();
  const name = path.basename(file).toLowerCase();
  const symbolBundle = name.endsWith('.dsym');
  const add = (severity, rule, detail) => findings.push({ severity, rule, file, detail });

  if (symbolBundle || (!isDirectory && (ext === '.pdb' || ext === '.debug'))) {
    add('HIGH', 'DEBUG_SYMBOLS_PRESENT', 'Debug symbols may expose function names, types, and file paths.');
  }
  if (symbolBundle) stacks.add('iOS');
  if (isDirectory) return;

  if (WEB_EXTENSIONS.has(ext)) stacks.add('Web/JS');
  if (ext === '.asar') stacks.add('Electron');
  if (name === 'androidmanifest.xml' || ['.apk', '.aab', '.gradle', '.kts'].includes(ext)) stacks.add('Android');
  if (ext === '.ipa' || name === 'info.plist') stacks.add('iOS');
  if (ext === '.py' || ext === '.pyc') stacks.add('Python');
  if (ext === '.sh' || ext === '.ps1') stacks.add('Scripts');
  if (['.exe', '.dll', '.so', '.dylib', '.pdb'].includes(ext)) stacks.add('Native/.NET');
  if (ext === '.csproj') stacks.add('.NET');

  if (ext === '.map') {
    add('CRITICAL', 'EXPOSED_SOURCE_MAP', 'Source map may expose original unminified source code.');
  }
  if (ext === '.har' || ext === '.log') {
    add('HIGH', 'TRAFFIC_OR_LOG_ARTIFACT', 'A HAR capture or log file may expose endpoints, headers, and internal behavior.');
  }
  if (name === 'tsconfig.json' || ext === '.tsx' || (ext === '.ts' && !name.endsWith('.d.ts'))) {
    add('MEDIUM', 'RAW_TYPESCRIPT_IN_BUILD', 'Source files or TypeScript configuration may expose implementation details.');
  }
  if (ext === '.asar') {
    add('HIGH', 'UNPROTECTED_ASAR', 'Electron ASAR archives package application files in an extractable format.');
  }
  if (name === '.env' || name.startsWith('.env.')) {
    add('CRITICAL', 'ENV_FILE_IN_BUNDLE', 'Bundled environment file may expose secrets and internal endpoints.');
  }
  if (ext === '.py') {
    add('MEDIUM', 'PLAINTEXT_PYTHON_SOURCE', 'The release includes readable Python source.');
  }
}

function inspectText(file, content, { findings }) {
  const ext = path.extname(file).toLowerCase();
  const name = path.basename(file).toLowerCase();
  const add = (severity, rule, detail) => findings.push({ severity, rule, file, detail });

  for (const { name, regex } of SECRET_PATTERNS) {
    if (regex.test(content)) add('CRITICAL', 'HARDCODED_SECRET', `Potential ${name} detected in artifact.`);
  }

  if (WEB_EXTENSIONS.has(ext) && /(?:\/\/|\/\*)[#@][^\S\r\n]*sourceMappingURL\s*=/.test(content)) {
    add('HIGH', 'SOURCE_MAPPING_URL', 'Contains a sourceMappingURL directive.');
  }
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
    if (/(?:^|[;{}])[^\S\r\n]*debugger(?=[^\S\r\n]*(?:;|\r?$|\/\/|\/\*))/m.test(content)) {
      add('MEDIUM', 'DEBUGGER_STATEMENT', 'Possible debugger statement in JavaScript.');
    }
    const lines = content.split('\n').length;
    if (lines > 25 && content.length / lines < 120) {
      add('LOW', 'UNMINIFIED_JS', 'JavaScript appears to be formatted rather than minified.');
    }
  }
  if (name === 'androidmanifest.xml' && /android:debuggable\s*=\s*["']true["']/.test(content)) {
    add('CRITICAL', 'ANDROID_DEBUGGABLE_TRUE', 'AndroidManifest.xml enables debugging.');
  }
  if ((name === 'build.gradle' || name === 'build.gradle.kts') && /minifyEnabled\s+false|isMinifyEnabled\s*=\s*false/.test(content)) {
    add('HIGH', 'ANDROID_MINIFY_DISABLED', 'Build configuration mentions disabled R8/ProGuard minification.');
  }
  if (ext === '.csproj' && !/<PublishAot>\s*true\s*<\/PublishAot>|<DebugType>\s*none\s*<\/DebugType>/i.test(content)) {
    add('LOW', 'DOTNET_NO_AOT_OR_STRIP', '.csproj does not explicitly enable PublishAot or set DebugType to none.');
  }
}

function summarizeAudit({ findings, stacks, scannedFiles, skippedFiles }) {
  const penalty = findings.reduce((sum, { severity }) => sum + SEVERITY_PENALTIES[severity], 0);
  return {
    detectedStacks: Array.from(stacks).sort(),
    scannedFiles,
    skippedFiles,
    findings,
    score: Math.max(0, 100 - penalty)
  };
}

function auditDirectory(targetDir) {
  const absRoot = path.resolve(targetDir);
  const audit = { findings: [], stacks: new Set(), skippedFiles: [] };
  const files = walkFiles(absRoot, {
    onDirectory(directory) {
      if (path.basename(directory).toLowerCase().endsWith('.dsym')) {
        inspectPath(path.relative(absRoot, directory), audit, true);
        return false;
      }
    }
  });

  for (const filePath of files) {
    const file = path.relative(absRoot, filePath);
    inspectPath(file, audit);
    if (!shouldScanText(file)) continue;

    try {
      if (fs.statSync(filePath).size > DEFAULT_MAX_TEXT_BYTES) {
        audit.skippedFiles.push({ file, reason: 'Text file exceeds 5 MiB.' });
        continue;
      }
      inspectText(file, fs.readFileSync(filePath, 'utf8'), audit);
    } catch (error) {
      if (!error.code) throw error;
      audit.skippedFiles.push({ file, reason: `Unable to read file (${error.code}).` });
    }
  }

  return { targetDir: absRoot, ...summarizeAudit({ ...audit, scannedFiles: files.length }) };
}

module.exports = {
  DEFAULT_MAX_TEXT_BYTES, auditDirectory, walkFiles, shouldScanText, inspectPath, inspectText, summarizeAudit
};
