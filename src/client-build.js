'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { TextDecoder } = require('node:util');
const { readBoundedFile } = require('./client-policy');

const MAX_METAFILE_BYTES = 16 * 1024 * 1024;
const BUNDLE_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.css']);

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isByteCount(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function pathKey(filename) {
  return process.platform === 'win32' ? filename.toLowerCase() : filename;
}

function label(root, filename) {
  return path.relative(root, filename).split(path.sep).join('/');
}

function resolveBuildFile(filename, kind, workingDirectory) {
  const nativePath = process.platform === 'win32' ? filename.replaceAll('\\', '/') : filename;
  const withoutDrive = process.platform === 'win32' ? nativePath.replace(/^[a-z]:\//i, '/') : nativePath;
  if (!filename || /[:\\<>\u0000-\u001f]/.test(withoutDrive)) {
    throw new Error(`esbuild metafile ${kind} paths must identify real filesystem files on this runner.`);
  }
  try {
    const physicalPath = fs.realpathSync(path.resolve(workingDirectory, nativePath));
    const stat = fs.lstatSync(physicalPath);
    if (!stat.isFile()) throw new Error('Expected a regular file.');
    return { physicalPath, stat };
  } catch {
    throw new Error(`An esbuild metafile ${kind} is missing or unreadable. Check from the same working directory as the build.`);
  }
}

function readMetafile(filename, releaseRoot) {
  let metadata;
  let physicalPath;
  try {
    const absolutePath = path.resolve(filename);
    const bytes = readBoundedFile(absolutePath, MAX_METAFILE_BYTES);
    metadata = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    physicalPath = fs.realpathSync(absolutePath);
  } catch {
    throw new Error('The esbuild metafile must be a readable regular UTF-8 JSON file of at most 16 MiB.');
  }

  const relative = path.relative(releaseRoot, physicalPath);
  if (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative)) {
    throw new Error('Keep the esbuild metafile outside the release directory.');
  }
  if (!isRecord(metadata) || !isRecord(metadata.inputs) || !isRecord(metadata.outputs) || !Object.keys(metadata.outputs).length) {
    throw new Error('The esbuild metafile requires inputs and a non-empty outputs object.');
  }
  return metadata;
}

/** Check private input contributions recorded for the exact build directory being scanned. */
function inspectClientBuild(metafilePath, root, files, clientPolicy) {
  const physicalRoot = fs.realpathSync(root);
  const metadata = readMetafile(metafilePath, physicalRoot);
  const workingDirectory = process.cwd();
  const releaseFiles = new Map(files.map((file) => [pathKey(path.resolve(physicalRoot, label(root, file))), file]));
  const coveredFiles = new Set();
  const privateInputs = new Map();
  const findings = [];

  for (const [outputName, output] of Object.entries(metadata.outputs)) {
    if (!isRecord(output) || !isByteCount(output.bytes) || !isRecord(output.inputs)) {
      throw new Error('The esbuild metafile contains an invalid output record.');
    }
    const { physicalPath, stat } = resolveBuildFile(outputName, 'output', workingDirectory);
    const key = pathKey(physicalPath);
    const file = releaseFiles.get(key);
    if (!file || coveredFiles.has(key)) {
      throw new Error('The esbuild metafile outputs must map to distinct files in the release directory.');
    }
    if (stat.size !== output.bytes) {
      throw new Error('An esbuild output size differs from the metafile. Run the check on the unchanged output of the same build.');
    }
    coveredFiles.add(key);

    let privateContributions = 0;
    for (const [inputName, contribution] of Object.entries(output.inputs)) {
      const input = Object.hasOwn(metadata.inputs, inputName) && metadata.inputs[inputName];
      if (!isRecord(input) || !isByteCount(input.bytes) || !isRecord(contribution) ||
          !isByteCount(contribution.bytesInOutput) || contribution.bytesInOutput > output.bytes) {
        throw new Error('The esbuild metafile contains an invalid input contribution.');
      }
      if (contribution.bytesInOutput === 0) continue;
      if (!privateInputs.has(inputName)) {
        const inputFile = resolveBuildFile(inputName, 'input', workingDirectory).physicalPath;
        privateInputs.set(inputName, clientPolicy.matchesSourcePath(inputFile));
      }
      if (privateInputs.get(inputName)) privateContributions++;
    }

    if (privateContributions > 0) {
      findings.push({ severity: 'CRITICAL', rule: 'PRIVATE_SOURCE_IN_BUNDLE', file: label(root, file),
        detail: `esbuild metadata attributes bytes in this output to ${privateContributions} private source input(s).` });
    }
  }

  for (const [key, file] of releaseFiles) {
    if (BUNDLE_EXTENSIONS.has(path.extname(file).toLowerCase()) && !coveredFiles.has(key)) {
      findings.push({ severity: 'HIGH', rule: 'ESBUILD_OUTPUT_NOT_IN_METAFILE', file: label(root, file),
        detail: 'This staged JavaScript or CSS file has no output record in the supplied esbuild metafile.' });
    }
  }
  return findings;
}

module.exports = { inspectClientBuild };
