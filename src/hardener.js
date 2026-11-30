'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { walkFiles } = require('./auditor');

const STRIP_EXTENSIONS = new Set(['.map', '.pdb', '.debug']);
const JS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs']);

/**
 * Encode ASCII string literals into hex-escaped equivalents to hinder naive
 * string extraction and LLM semantic scanning when no external obfuscator is used.
 * @param {string} code
 * @returns {string}
 */
function encodeStringsLight(code) {
  return code.replace(/(["'])(?:(?=(\\?))\2.)*?\1/g, (match) => {
    if (match.length <= 4 || match.includes('\\')) return match;
    const quote = match[0];
    const inner = match.slice(1, -1);
    if (/[^ -~]/.test(inner)) return match;
    const hexed = Array.from(inner)
      .map((ch) => '\\x' + ch.charCodeAt(0).toString(16).padStart(2, '0'))
      .join('');
    return `${quote}${hexed}${quote}`;
  });
}

/**
 * Apply lightweight JS hardening: strip comments, sourceMappingURL, debugger,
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
    out = encodeStringsLight(out);
  }

  // Collapse redundant blank lines and leading indentation
  out = out
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .join('\n');

  return out;
}

/**
 * Copy and harden a build directory into outDir.
 * @param {string} inputDir
 * @param {string} outDir
 * @param {{ encodeStrings?: boolean }} [options]
 * @returns {{ inputDir: string, outDir: string, copied: number, stripped: string[], hardenedJs: string[] }}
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
  const hardenedJs = [];
  let copied = 0;

  for (const filePath of files) {
    const rel = path.relative(absIn, filePath);
    const ext = path.extname(filePath).toLowerCase();
    const base = path.basename(filePath);

    if (STRIP_EXTENSIONS.has(ext) || base === '.env' || base.startsWith('.env.')) {
      stripped.push(rel);
      continue;
    }

    const destPath = path.join(absOut, rel);
    fs.mkdirSync(path.dirname(destPath), { recursive: true });

    if (JS_EXTENSIONS.has(ext)) {
      const raw = fs.readFileSync(filePath, 'utf8');
      const hardened = hardenJavaScript(raw, options);
      fs.writeFileSync(destPath, hardened, 'utf8');
      hardenedJs.push(rel);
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
    hardenedJs
  };
}

module.exports = {
  hardenDirectory,
  hardenJavaScript
};
