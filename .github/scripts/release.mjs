import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const pluginName = 'kubewaf';
export const installDirectory = 'kubewaf';

const readJSON = (filename) => JSON.parse(fs.readFileSync(filename, 'utf8'));

function output(values) {
  const lines = [];
  for (const [key, value] of Object.entries(values)) {
    lines.push(key + '=' + value);
  }
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, lines.join('\n') + '\n');
  }
  return lines.join('\n');
}

// Tags are vMAJOR.MINOR.PATCH with an optional prerelease, matching the
// Headlamp publisher: exact SemVer, optional v, no +build metadata.
export function releaseVersion(tag) {
  const id = '(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)';
  const match = tag?.match(
    new RegExp(
      '^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(?:-' +
        id +
        '(?:\\.' +
        id +
        ')*)?$'
    )
  );
  assert.ok(
    match && match[0] === tag && tag.length <= 120,
    'Expected vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-rc.1'
  );
  return tag.slice(1);
}

export function releaseImage({ repository, tag, sha }) {
  const version = releaseVersion(tag);
  assert.match(
    repository || '',
    /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/,
    'Invalid GitHub repository'
  );
  assert.match(sha || '', /^[0-9a-f]{40}$/, 'Invalid commit SHA');
  const image =
    'ghcr.io/' + repository.toLowerCase() + '/' + pluginName;
  const tags = [version, tag, 'sha-' + sha];
  if (!version.includes('-')) tags.push('latest');
  return {
    image,
    version,
    tags: tags.map((item) => image + ':' + item),
  };
}

function writeJSON(filename, data) {
  const indent = fs.readFileSync(filename, 'utf8').includes('\n\t') ? '\t' : 2;
  fs.writeFileSync(filename, JSON.stringify(data, null, indent) + '\n');
}

// Stamp the tag version into this checkout only. Nothing is committed back.
export function prepareRelease(root, tag) {
  const version = releaseVersion(tag);
  const pkgPath = path.join(root, 'package.json');
  const lockPath = path.join(root, 'package-lock.json');
  const pkg = readJSON(pkgPath);
  const lock = readJSON(lockPath);
  assert.equal(pkg.name, pluginName, 'package.json name must be kubewaf');
  assert.equal(lock.name, pluginName, 'package-lock.json name must be kubewaf');
  pkg.version = version;
  lock.version = version;
  if (lock.packages?.['']) {
    assert.equal(lock.packages[''].name, pluginName);
    lock.packages[''].version = version;
  }
  writeJSON(pkgPath, pkg);
  writeJSON(lockPath, lock);
  const templatePath = path.join(root, 'artifacthub.template.yml');
  const template = fs.readFileSync(templatePath, 'utf8');
  assert.match(template, /^prerelease:.*$/m, 'artifacthub.template.yml must set prerelease');
  assert.match(template, /^name: kubewaf$/m);
  fs.writeFileSync(
    templatePath,
    template.replace(/^prerelease:.*$/m, 'prerelease: ' + version.includes('-'))
  );
  return version;
}

// headlamp-plugin names the archive from package.json and the directory inside
// the archive from the folder basename. Stage a kubewaf symlink so both the
// tarball and the container image install into plugins/kubewaf.
export function packageRelease(root, destination) {
  const outputDirectory = path.resolve(destination);
  const imagePlugins = path.join(outputDirectory, 'context', 'plugins');
  fs.mkdirSync(imagePlugins, { recursive: true });
  const cli = path.join(
    root,
    'node_modules/@kinvolk/headlamp-plugin/bin/headlamp-plugin.js'
  );
  assert.ok(fs.existsSync(cli), 'Run npm ci before packaging');
  const stagingParent = fs.mkdtempSync(path.join(os.tmpdir(), 'kubewaf-stage-'));
  const staging = path.join(stagingParent, installDirectory);
  fs.symlinkSync(root, staging, 'dir');
  try {
    for (const args of [
      ['package', staging, outputDirectory],
      ['extract', staging, imagePlugins],
    ]) {
      execFileSync(process.execPath, [cli, ...args], {
        cwd: root,
        stdio: 'inherit',
      });
    }
  } finally {
    fs.rmSync(stagingParent, { recursive: true, force: true });
  }
  const archives = fs
    .readdirSync(outputDirectory)
    .filter((file) => file.endsWith('.tar.gz'));
  assert.equal(archives.length, 1, 'Packaging must produce one tarball');
  assert.ok(
    fs.existsSync(path.join(imagePlugins, installDirectory, 'main.js')),
    'Container context must contain plugins/kubewaf/main.js'
  );
  return path.join(outputDirectory, archives[0]);
}

function main() {
  const [command, argument, destination] = process.argv.slice(2);
  const root = process.cwd();
  if (command === 'version') {
    const version = argument ? releaseVersion(argument) : '';
    const text = output({
      version,
      prerelease: version.includes('-'),
    });
    console.log(text);
  } else if (command === 'prepare') {
    console.log(prepareRelease(root, argument));
  } else if (command === 'package') {
    assert.ok(argument, 'package requires an output directory');
    console.log(packageRelease(root, argument));
  } else if (command === 'image') {
    const result = releaseImage({
      repository: process.env.GITHUB_REPOSITORY,
      tag: process.env.GITHUB_REF_NAME,
      sha: process.env.GITHUB_SHA,
    });
    const text = output({
      image: result.image,
      tags: result.tags.join(','),
    });
    console.log(text);
  } else {
    throw new Error('Unknown command: ' + command);
  }
}

if (
  process.argv[1] &&
  fileURLToPath(import.meta.url) === path.resolve(process.argv[1])
) {
  main();
}
