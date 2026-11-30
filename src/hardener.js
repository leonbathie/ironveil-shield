'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { walkFiles } = require('./auditor');

const STRIP_EXTENSIONS = new Set(['.map', '.pdb', '.debug', '.dsym', '.har', '.log']);
const STRIP_FILENAMES = new Set(['tsconfig.json']);
const JS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs']);

/**
 * Encode ASCII string literals using a runtime XOR char-code decoder so
 * multi-pass AST/JS indexers (e.g. REA v7.0+) cannot statically extract plain strings.
 * @param {string} code
 * @returns {string}
 */
function encodeStringsStrong(code) {
  let used = false;
  const key = 0x5A;
  const transformed = code.replace(/(["'])(?:(?=(\\?))\2.)*?\1/g, (match) => {
    if (match.length <= 4 || match.includes('\\')) return match;
    const inner = match.slice(1, -1);
    if (/[^ -~]/.test(inner)) return match;
    used = true;
    const bytes = Array.from(inner).map((ch) => ch.charCodeAt(0) ^ key);
    return `_ivd([${bytes.join(',')}],${key})`;
  });

  if (!used) return transformed;
  const decoder = 'function _ivd(a,k){return a.map(function(c){return String.fromCharCode(c^k)}).join("");}\n';
  return decoder + transformed;
}

/**
 * Harden JavaScript: strip comments, sourceMappingURL, debugger,
 * and optionally hex-encode string literals.
 * @param {string} source
 * @param {{ encodeStrings?: boolean }} [options]
 * @returns {string}
 */
function hardenJavaScript(source, options = {}) {
  let out = source
    .replace(/\/\/#\s*sourceMappingURL=.*$/gm, '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^\S\r\n])\/\/.*$/gm, '$1')
    .replace(/\bdebugger\b;?/g, '');

  if (options.encodeStrings !== false) {
    out = encodeStringsStrong(out);
  }

  return out
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .join('\n');
}

/**
 * Harden CSS or HTML by removing comments and extra whitespace.
 * @param {string} source
 * @param {string} ext
 * @returns {string}
 */
function hardenMarkupOrCss(source, ext) {
  if (ext === '.css') {
    return source
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\*#\s*sourceMappingURL=.*?\*\//g, '')
      .replace(/\s+/g, ' ')
      .trim();
  }
  return source
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/>\s+</g, '><')
    .trim();
}

/**
 * Harden Python or Shell scripts by stripping non-shebang comments
 * (preserving indentation for Python).
 * @param {string} source
 * @returns {string}
 */
function hardenScript(source) {
  return source
    .split(/\r?\n/)
    .filter((line, idx) => {
      const trimmed = line.trim();
      if (idx === 0 && trimmed.startsWith('#!')) return true;
      if (!trimmed || trimmed.startsWith('#')) return false;
      return true;
    })
    .join('\n');
}

/**
 * Copy and harden a build/project directory into outDir across Web, Scripts, and Native artifacts.
 * @param {string} inputDir
 * @param {string} outDir
 * @param {{ encodeStrings?: boolean }} [options]
 */
function hardenDirectory(inputDir, outDir, options = {}) {
  const absIn = path.resolve(inputDir);
  const absOut = path.resolve(outDir);

  if (absIn === absOut) {
    throw new Error('Output directory must be different from input directory.');
  }

  fs.mkdirSync(absOut, { recursive: true });
  const files = walkFiles(absIn);

  const stripped = [];
  const hardenedFiles = [];
  let copied = 0;

  for (const filePath of files) {
    const rel = path.relative(absIn, filePath);
    const ext = path.extname(filePath).toLowerCase();
    const base = path.basename(filePath);

    if (STRIP_EXTENSIONS.has(ext) || STRIP_FILENAMES.has(base) || base === '.env' || base.startsWith('.env.')) {
      stripped.push(rel);
      continue;
    }

    const destPath = path.join(absOut, rel);
    fs.mkdirSync(path.dirname(destPath), { recursive: true });

    if (JS_EXTENSIONS.has(ext)) {
      const raw = fs.readFileSync(filePath, 'utf8');
      fs.writeFileSync(destPath, hardenJavaScript(raw, options), 'utf8');
      hardenedFiles.push(rel);
      copied++;
    } else if (ext === '.css' || ext === '.html') {
      const raw = fs.readFileSync(filePath, 'utf8');
      fs.writeFileSync(destPath, hardenMarkupOrCss(raw, ext), 'utf8');
      hardenedFiles.push(rel);
      copied++;
    } else if (ext === '.py' || ext === '.sh') {
      const raw = fs.readFileSync(filePath, 'utf8');
      fs.writeFileSync(destPath, hardenScript(raw), 'utf8');
      hardenedFiles.push(rel);
      copied++;
    } else {
      fs.copyFileSync(filePath, destPath);
      copied++;
    }
  }

  return {
    inputDir: absIn,
    outDir: absOut,
    copied,
    stripped,
    hardenedFiles,
    hardenedJs: hardenedFiles.filter((f) => JS_EXTENSIONS.has(path.extname(f).toLowerCase()))
  };
}

module.exports = {
  hardenDirectory,
  hardenJavaScript,
  hardenMarkupOrCss,
  hardenScript
};
