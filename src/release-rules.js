'use strict';

const path = require('node:path');

const VERSION_CONTROL = new Set(['.git', '.hg', '.svn', '.bzr', '_darcs']);
const CREDENTIAL_FILES = new Set(['.netrc', '_netrc', '.pypirc', 'application_default_credentials.json']);
const CREDENTIAL_EXTENSIONS = new Set(['.jks', '.kdbx', '.keychain', '.keychain-db', '.keystore', '.p12', '.pfx', '.ppk']);
const CAPTURE_EXTENSIONS = new Set(['.cpuprofile', '.heapsnapshot', '.pcap', '.pcapng']);
const SYMBOL_EXTENSIONS = new Set(['.dbg', '.dwo', '.dwp', '.debuginfo']);
const EXTRA_TEXT_EXTENSIONS = new Set([
  '.cfg', '.conf', '.config', '.ini', '.properties', '.toml', '.key', '.pem',
  '.bash', '.dart', '.go', '.java', '.kt', '.lua', '.php', '.rb', '.rs', '.swift',
  '.c', '.cpp', '.cs', '.fs', '.h', '.hpp', '.md', '.mts', '.cts', '.psm1', '.vb',
  '.htm', '.jsonc', '.plist', '.svelte', '.svg', '.vue', '.webmanifest'
]);
const SECRET_PATTERNS = [
  { label: 'GitHub fine-grained access token', pattern: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { label: 'GitHub App installation token', pattern: /\bghs_\d+_[\w-]+\.[\w-]+\.[\w-]+/ },
  { label: 'OpenAI project or service-account key', pattern: /\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}/ },
  { label: 'Slack OAuth token', pattern: /\bxox[bp]-(?:\d+-){2,3}[A-Za-z0-9]{12,}\b/ },
  { label: 'encrypted or PGP private key block', pattern: /-----BEGIN (?:ENCRYPTED PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/ },
  // The basic audit recognizes these forms too. The production audit may also
  // check extensions intended for private key files such as .key and .pem.
  { label: 'Private Key Block', pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ }
];

function normalizedPath(relativePath) {
  return relativePath.replace(/\\/g, '/').toLowerCase();
}

function inspectProductionPath(relativePath) {
  const normalized = normalizedPath(relativePath);
  const parts = normalized.split('/').filter(Boolean);
  const basename = parts.at(-1) ?? '';
  const ext = path.posix.extname(basename);
  const findings = [];
  const add = (severity, rule, detail) => findings.push({ severity, rule, file: relativePath, detail });

  if (parts.some((part) => VERSION_CONTROL.has(part))) {
    add('HIGH', 'VERSION_CONTROL_METADATA', 'Version control metadata may contain history, source and repository configuration.');
  }
  if (CREDENTIAL_FILES.has(basename) || CREDENTIAL_EXTENSIONS.has(ext) ||
      /^id_(?:rsa|ecdsa(?:_sk)?|ed25519(?:_sk)?|dsa|xmss)$/.test(basename) ||
      (basename === 'credentials' && parts.at(-2) === '.aws')) {
    add('CRITICAL', 'PRIVATE_CREDENTIAL_ARTIFACT', 'This file name indicates a private credential, keychain, or signing keystore.');
  }
  if (/(?:^|\/)playwright\/\.auth(?:\/|$)/.test(normalized)) {
    add('CRITICAL', 'BROWSER_AUTH_STATE', 'Playwright authentication state may contain active session credentials.');
  }
  if (basename === 'trace.zip' || /^(?:\d+-trace|trace|test)\.(?:trace|network|stacks)$/.test(basename) ||
      parts.includes('playwright-report') || parts.includes('blob-report') || CAPTURE_EXTENSIONS.has(ext)) {
    add('HIGH', 'DIAGNOSTIC_CAPTURE', 'Recorded test or diagnostic data may expose application state, network traffic, or source.');
  }
  if (SYMBOL_EXTENSIONS.has(ext) || /\.(?:exe|dll)\.mdb$/.test(basename)) {
    add('HIGH', 'RELEASE_DEBUG_SYMBOLS', 'A debug symbol file may expose names, types, and source locations.');
  }
  if (/\.map\.(?:br|bz2|gz|xz|zst)$/.test(basename)) {
    add('CRITICAL', 'COMPRESSED_SOURCE_MAP', 'The bundled compressed source map can expose original source code.');
  }

  return findings;
}

function isProductionText(relativePath) {
  const normalized = normalizedPath(relativePath);
  const basename = path.posix.basename(normalized);
  return basename === '.npmrc' || basename === '.yarnrc.yml' ||
    EXTRA_TEXT_EXTENSIONS.has(path.posix.extname(basename));
}

function isLiteralCredential(value) {
  if (typeof value !== 'string') return false;
  const scalar = value.trim().replace(/^("|')([\s\S]*)\1$/, '$2').trim();
  return Boolean(scalar) && !/^(?:\$\{[A-Za-z_]\w*(?:\?|:?-)?\}|<[A-Za-z_][\w-]*>)$/.test(scalar);
}

function hasRegistryCredential(normalized, content) {
  const basename = path.posix.basename(normalized);
  if (basename === '.npmrc' || basename === '.yarnrc.yml') {
    const assignments = basename === '.npmrc'
      ? /^[^\S\r\n]*(?:\/\/[^=\r\n]+:)?_(?:authToken|auth|password)[^\S\r\n]*=([^\r\n]*)/gim
      : /^[^\S\r\n]*(?:['"])?npmAuth(?:Token|Ident)(?:['"])?[^\S\r\n]*:([^\r\n]*)/gm;
    for (const [, value] of content.matchAll(assignments)) {
      if (isLiteralCredential(value.replace(/(?:^|[^\S\r\n])[;#].*$/, ''))) return true;
    }
  }
  if (/(?:^|\/)\.docker\/config\.json$/.test(normalized)) {
    // Bad JSON is not a valid Docker CLI configuration.
    try {
      const config = JSON.parse(content.replace(/^\uFEFF/, ''));
      return Object.values(config?.auths ?? {}).some((entry) => [
        entry?.auth, entry?.password, entry?.identitytoken, entry?.registrytoken
      ].some(isLiteralCredential));
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
    }
  }
  return false;
}

function inspectProductionText(relativePath, content) {
  const findings = [];
  const add = (rule, detail) => findings.push({ severity: 'CRITICAL', rule, file: relativePath, detail });
  for (const { label, pattern } of SECRET_PATTERNS) {
    if (pattern.test(content)) add('HARDCODED_SECRET', `Potential ${label} detected in artifact.`);
  }
  if (hasRegistryCredential(normalizedPath(relativePath), content)) {
    add('REGISTRY_CREDENTIAL', 'Registry configuration contains a literal authentication value.');
  }
  return findings;
}

module.exports = { inspectProductionPath, isProductionText, inspectProductionText };
