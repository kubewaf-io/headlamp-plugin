# Releasing the kubeWAF Headlamp plugin

Pushing a tag publishes one plugin. Pull requests, pushes to `main`, and manual workflow runs only check and package it. They do not publish.

The tag is the version. `package.json` on `main` is not updated by the workflow. On a tag, `.github/workflows/release.yml` rewrites `package.json`, `package-lock.json`, and the `prerelease` field of `artifacthub.template.yml` in the runner checkout, then installs, tests, and builds. Those edits are not committed.

There is no `CHANGELOG.md`. The GitHub release notes are generated from commits since the previous release. The workflow prepends an HTML comment marking the source commit so a draft retry can recognize its own release.

Nothing is signed. There is no Cosign signature, GitHub artifact attestation, or GPG signature on the Artifact Hub commit. Integrity is the `SHA256SUMS` file on the GitHub release and the `headlamp/plugin/archive-checksum` annotation (`sha256:<hex>`) in the Artifact Hub metadata.

## What a tag publishes

| Destination | Result |
| --- | --- |
| GitHub release | `kubewaf-<version>.tar.gz` and `SHA256SUMS` |
| GHCR | `ghcr.io/kubewaf-io/headlamp-plugin/kubewaf` |
| `artifacthub` branch | `kubewaf/<version>/artifacthub-pkg.yml` and a copy of `README.md` |

The tarball and the image both install the plugin as `kubewaf` (`package.json` and `main.js`). Image tags are the version (`0.1.0`), the git tag (`v0.1.0`), and `sha-<commit>`. A stable tag also moves `latest`. A prerelease tag such as `v0.1.0-rc.1` is a GitHub prerelease, sets Artifact Hub `prerelease: true`, and does not move `latest`.

Images are `linux/amd64` and `linux/arm64`. The image copies that same checked build to `/plugins/kubewaf`. The plugin is not compiled again for the image.

## Cut a release

Configure the settings below before the first tag. Commit the plugin and this workflow to `main` first. The tag must point at the commit you want to release.

```sh
git checkout main
git pull origin main
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```

Accepted tags are `vMAJOR.MINOR.PATCH` and a prerelease suffix such as `v0.1.0-rc.1`. `v1.2.3+build` is rejected. Use a new version to change a plugin that was already published. Do not move an existing tag.

Watch the Release workflow on that tag. Jobs run in order:

1. **Check and package.** Validates the tag, stamps the version, then runs the Capsule [`headlamp-test`](https://github.com/projectcapsule/github-actions/tree/main/headlamp-test) action (npm ci, lint, `format --check`, typecheck, test, build) on Node.js 22. It packages `kubewaf-<version>.tar.gz` and a container context.
2. **Publish container image.** Pushes the GHCR tags above. Uses `GITHUB_TOKEN` with `packages: write`.
3. **Publish GitHub release.** Confirms the tag points at this commit, creates a draft with generated notes, uploads the tarball and `SHA256SUMS`, then publishes the draft. Prerelease tags pass `--prerelease --latest=false`.
4. **Publish Artifact Hub metadata.** Capsule [`headlamp-publish`](https://github.com/projectcapsule/github-actions/tree/main/headlamp-publish) checks the uploaded archive's SHA-256, then commits `kubewaf/<version>/artifacthub-pkg.yml` on the `artifacthub` branch. If that branch has no `artifacthub-repo.yml`, the job copies the file from this checkout unchanged, including `repositoryID`. Later runs leave an existing `artifacthub-repo.yml` alone.

`workflow_dispatch` runs the checks only. It does not publish. Publishing happens on a push of a `v*` tag.

The existing [CI workflow](.github/workflows/ci.yml) is unchanged. It still lints, typechecks, tests, and builds on Node.js 22. The release workflow repeats those checks and adds the format check before it packages.

## Try packaging without publishing

```sh
npm ci
npm test
npm run lint
npm run tsc
npm run build
node --test .github/scripts/release.self-check.mjs
node .github/scripts/release.mjs package /tmp/kubewaf-plugin
tar -tzf /tmp/kubewaf-plugin/kubewaf-*.tar.gz
```

The archive should list `kubewaf/package.json` and `kubewaf/main.js`. `/tmp/kubewaf-plugin/context/plugins/kubewaf/` is what the image copies to `/plugins/kubewaf`.

To see the version a tag would stamp, without editing the checkout:

```sh
node .github/scripts/release.mjs version v0.1.0
node .github/scripts/release.mjs version v0.1.0-rc.1
```

`prepare` rewrites `package.json` and `package-lock.json`. Use it only in a throwaway checkout.

## If a publish fails

Rerun failed jobs on the same tag workflow. Do not delete the tag.

- The release is still a **draft**, and its body contains `<!-- kubewaf headlamp-plugin source: <sha> -->`: rerun the failed jobs. The release job uploads the archives again and then publishes the draft.
- The release is **already published** and only Artifact Hub failed: rerun the **Publish Artifact Hub metadata** job. It reuses the archive from that workflow run and checks it against the release asset. Do not rerun the image or release jobs for that tag.
- The published archive needs different bytes: push a new tag. The metadata publisher rejects a different checksum for an existing version.

A published release is not replaced. The release job stops when the release exists and is not a draft carrying this commit's marker.

## Install from a release

In-cluster, copy the plugin out of the image:

```yaml
initContainers:
  - name: kubewaf-headlamp-plugin
    image: ghcr.io/kubewaf-io/headlamp-plugin/kubewaf:0.1.0
    command: ["/bin/sh", "-c", "cp -r /plugins/* /build/plugins/"]
    volumeMounts:
      - name: headlamp-plugins
        mountPath: /build/plugins
volumes:
  - name: headlamp-plugins
    emptyDir: {}
volumeMounts:
  - name: headlamp-plugins
    mountPath: /build/plugins
config:
  pluginsDir: /build/plugins
```

Headlamp then loads `/build/plugins/kubewaf`. Desktop users can install from the Plugin Catalog after Artifact Hub lists the package. The catalog hides plugins that are not official or allow-listed until **Only official plugins** is turned off.

## Settings to configure

No extra Actions secrets are required. Image push, release upload, and the `artifacthub` branch push all use the workflow's `GITHUB_TOKEN`.

Set these before the first tag:

1. **Workflow token permissions.** The workflow asks for `contents: write` on the release and metadata jobs, and `packages: write` on the image job. Under **Settings → Actions → General → Workflow permissions**, this repository must be allowed to grant that write access. If the organization locks Actions to read-only and ignores the `permissions` key, the tag workflow cannot publish. Fork pull requests stay read-only; they only run the check job.
2. **`artifacthub` branch rules.** The metadata job pushes `artifacthub` as `github-actions[bot]` (`41898282+github-actions[bot]@users.noreply.github.com`) with `commit.gpgsign=false`. Do not require a pull request or a signed commit for that branch. If a ruleset covers every branch, exclude `artifacthub`, or let GitHub Actions bypass it. The branch does not exist until the first successful metadata job.
3. **Leave immutable releases off.** **Settings → General → Immutable releases** (wording can vary) must stay disabled. The workflow replaces assets while the release is a draft (`gh release upload --clobber`), then publishes it. Immutable releases block that replacement. After you publish, ship changes as a new version either way.
4. **Owner email.** [`artifacthub-repo.yml`](artifacthub-repo.yml) lists kubeWAF at `hello@kubewaf.io`. Change that if Artifact Hub should show a different owner. Do this on `main` before the first tag, because the first metadata run copies the file and later runs do not overwrite it.

After the first tag succeeds:

5. **GHCR visibility.** Open `ghcr.io/kubewaf-io/headlamp-plugin/kubewaf` and confirm the package is public and linked to `kubewaf-io/headlamp-plugin`. Organization packages are sometimes created private. **Package settings → Change visibility** if it is private.
6. **Artifact Hub.** The repository is registered. [`artifacthub-repo.yml`](artifacthub-repo.yml) sets `repositoryID` to `9e1bb371-672c-44c1-8a17-2e9c07cd2b38` with owner kubeWAF at `hello@kubewaf.io`. A release copies that file onto the `artifacthub` branch only when the branch does not already have one, and the copy keeps `repositoryID`. A later release does not replace an existing copy, so change the id or owner on `main` and on the `artifacthub` branch together.

   Catalog text (display name, description, Headlamp compatibility) lives in [`artifacthub.template.yml`](artifacthub.template.yml). The publisher fills `version`, `createdAt`, `headlamp/plugin/archive-url`, and `headlamp/plugin/archive-checksum`.

Headlamp's publishing guide: <https://headlamp.dev/docs/latest/development/plugins/publishing/>.
