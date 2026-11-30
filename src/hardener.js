'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { walkFiles } = require('./auditor');

const STRIP_EXTENSIONS = new Set(['.map', '.pdb', '.debug', '.dsym', '.har', '.log']);
const STRIP_FILENAMES = new Set(['tsconfig.json']);
const JS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs']);
const REWRITE_EXTENSIONS = new Set([...JS_EXTENSIONS, '.css', '.html', '.py', '.sh']);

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

function resolveOutputPath(target) {
  const missing = [];
  let current = target;
  while (!fs.lstatSync(current, { throwIfNoEntry: false })) {
    const parent = path.dirname(current);
    if (parent === current) throw new Error(`Cannot resolve output directory: ${target}`);
    missing.unshift(path.basename(current));
    current = parent;
  }
  return path.join(fs.realpathSync.native(current), ...missing);
}

function containsPath(directory, candidate) {
  const relative = path.relative(directory, candidate);
  return relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

function rewriteSource(source, ext, options) {
  if (JS_EXTENSIONS.has(ext)) return hardenJavaScript(source, options);
  if (ext === '.css' || ext === '.html') return hardenMarkupOrCss(source, ext);
  return hardenScript(source);
}

/**
 * Publish a clean copy of a build directory with release artifacts removed.
 * @param {string} inputDir
 * @param {string} outDir
 * @param {{ rewriteSources?: boolean, encodeStrings?: boolean }} [options]
 */
function hardenDirectory(inputDir, outDir, options = {}) {
  const absIn = path.resolve(inputDir);
  const absOut = path.resolve(outDir);
  const sourceDir = fs.realpathSync.native(absIn);
  const existingOutput = fs.lstatSync(absOut, { throwIfNoEntry: false });
  if (existingOutput && !existingOutput.isDirectory()) {
    throw new Error('Output path must be a directory and cannot be a symbolic link.');
  }

  const outputDir = resolveOutputPath(absOut);
  if (containsPath(sourceDir, outputDir) || containsPath(outputDir, sourceDir)) {
    throw new Error('Input and output directories must not overlap.');
  }
  if (existingOutput && fs.readdirSync(outputDir).length > 0) {
    throw new Error(`Output directory must be empty: ${absOut}`);
  }

  const stripped = [];
  const files = walkFiles(sourceDir, {
    onDirectory(directory) {
      if (!path.basename(directory).toLowerCase().endsWith('.dsym')) return true;
      stripped.push(path.relative(sourceDir, directory));
      return false;
    }
  });
  const hardenedFiles = [];
  const rewriteSources = options.rewriteSources ?? (typeof options.encodeStrings === 'boolean');
  let copied = 0;

  const outputParent = path.dirname(outputDir);
  fs.mkdirSync(outputParent, { recursive: true });
  const stagingDir = fs.mkdtempSync(path.join(outputParent, '.ironveil-'));
  let published = false;
  try {
    for (const filePath of files) {
      const rel = path.relative(sourceDir, filePath);
      const ext = path.extname(filePath).toLowerCase();
      const base = path.basename(filePath).toLowerCase();

      if (STRIP_EXTENSIONS.has(ext) || STRIP_FILENAMES.has(base) || base === '.env' || base.startsWith('.env.')) {
        stripped.push(rel);
        continue;
      }

      const destPath = path.join(stagingDir, rel);
      fs.mkdirSync(path.dirname(destPath), { recursive: true });
      if (rewriteSources && REWRITE_EXTENSIONS.has(ext)) {
        const source = fs.readFileSync(filePath, 'utf8');
        fs.writeFileSync(destPath, rewriteSource(source, ext, options), 'utf8');
        fs.chmodSync(destPath, fs.statSync(filePath).mode & 0o777);
        hardenedFiles.push(rel);
      } else {
        fs.copyFileSync(filePath, destPath);
      }
      copied++;
    }

    fs.chmodSync(stagingDir, existingOutput ? existingOutput.mode & 0o777 : 0o777 & ~process.umask());
    // Windows cannot rename a directory over an existing directory, even if it is empty.
    if (existingOutput) fs.rmdirSync(outputDir);
    try {
      fs.renameSync(stagingDir, outputDir);
      published = true;
    } catch (error) {
      if (existingOutput) {
        try {
          fs.mkdirSync(outputDir, { mode: existingOutput.mode & 0o777 });
        } catch {
          // Keep the original publication error if the output cannot be restored.
        }
      }
      throw error;
    }
  } finally {
    if (!published) {
      fs.chmodSync(stagingDir, 0o700);
      fs.rmSync(stagingDir, { recursive: true, force: true });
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
