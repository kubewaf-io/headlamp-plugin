import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  pluginName,
  prepareRelease,
  releaseImage,
  releaseVersion,
} from './release.mjs';

test('release tags are vMAJOR.MINOR.PATCH with an optional prerelease', () => {
  assert.equal(releaseVersion('v0.1.0'), '0.1.0');
  assert.equal(releaseVersion('v1.2.3'), '1.2.3');
  assert.equal(releaseVersion('v1.2.3-rc.1'), '1.2.3-rc.1');
  assert.equal(releaseVersion('v10.0.0-beta.2'), '10.0.0-beta.2');
  for (const tag of [
    '',
    '0.1.0',
    'v1.2',
    'v01.2.3',
    'v1.2.3+build',
    'v1.2.3-01',
    'V1.2.3',
  ]) {
    assert.throws(() => releaseVersion(tag), /vMAJOR\.MINOR\.PATCH/);
  }
});

test('stable tags publish latest and prereleases do not', () => {
  const sha = 'a'.repeat(40);
  const stable = releaseImage({
    repository: 'kubewaf-io/headlamp-plugin',
    tag: 'v0.1.0',
    sha,
  });
  assert.equal(stable.image, 'ghcr.io/kubewaf-io/headlamp-plugin/kubewaf');
  assert.deepEqual(stable.tags, [
    'ghcr.io/kubewaf-io/headlamp-plugin/kubewaf:0.1.0',
    'ghcr.io/kubewaf-io/headlamp-plugin/kubewaf:v0.1.0',
    'ghcr.io/kubewaf-io/headlamp-plugin/kubewaf:sha-' + sha,
    'ghcr.io/kubewaf-io/headlamp-plugin/kubewaf:latest',
  ]);
  const pre = releaseImage({
    repository: 'KubeWAF-io/headlamp-plugin',
    tag: 'v0.1.0-rc.1',
    sha,
  });
  assert.equal(pre.image, 'ghcr.io/kubewaf-io/headlamp-plugin/kubewaf');
  assert.equal(
    pre.tags.includes('ghcr.io/kubewaf-io/headlamp-plugin/kubewaf:latest'),
    false
  );
  assert.throws(
    () =>
      releaseImage({
        repository: 'not a repo',
        tag: 'v0.1.0',
        sha,
      }),
    /repository/
  );
});

test('prepare stamps only this checkout', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kubewaf-prepare-'));
  const pkg = {
    name: pluginName,
    version: '0.0.0',
    description: 'unchanged',
  };
  const lock = {
    name: pluginName,
    version: '0.0.0',
    lockfileVersion: 3,
    packages: {
      '': { name: pluginName, version: '0.0.0' },
    },
  };
  fs.writeFileSync(
    path.join(root, 'package.json'),
    JSON.stringify(pkg, null, 2) + '\n'
  );
  fs.writeFileSync(
    path.join(root, 'package-lock.json'),
    JSON.stringify(lock, null, 2) + '\n'
  );
  fs.writeFileSync(
    path.join(root, 'artifacthub.template.yml'),
    'version: 0.0.0\nname: kubewaf\nprerelease: false\n'
  );
  assert.equal(prepareRelease(root, 'v1.4.0-rc.2'), '1.4.0-rc.2');
  assert.equal(JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version, '1.4.0-rc.2');
  const stamped = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
  assert.equal(stamped.version, '1.4.0-rc.2');
  assert.equal(stamped.packages[''].version, '1.4.0-rc.2');
  assert.match(
    fs.readFileSync(path.join(root, 'artifacthub.template.yml'), 'utf8'),
    /^prerelease: true$/m
  );
  fs.writeFileSync(
    path.join(root, 'package.json'),
    JSON.stringify({ name: 'other', version: '0.0.0' }) + '\n'
  );
  assert.throws(() => prepareRelease(root, 'v1.4.0'), /kubewaf/);
});
