# kubeWAF Headlamp plugin

Browse [kubeWAF](https://github.com/kubewaf-io/kubewaf) custom resources in [Headlamp](https://headlamp.dev). The plugin targets stock Headlamp v0.46 and the kubeWAF v0.3.0-beta.5 APIs (`waf.kubewaf.io/v1alpha1` and `seclang.kubewaf.io/v1alpha1`).

The sidebar section **kubeWAF** lists every kind the operator installs:

- WAFPolicy, RuleSet, CRS, Include, Exclusion, CrowdSecCollection
- SecRule, SecAction

Detail pages show status conditions, related objects, and Kubernetes Events. A WAFPolicy page shows the operator posture score (`status.score`: value 0–100 and grade A–F), each scoring rule against its maximum, and the findings that explain the points. It also lists `spec.requestBodyAccessExceptions`: each entry names a reason and a path or method match. Those exceptions apply while request body access is on. When request body access is off, the list is shown as a no-op. A finding `request body access exception {i} disables request body` is a deduction on the policy, capped so the list together cannot take more than the request body weight. The page shows `spec.logging.audit` (`Off`, `RelevantOnly`, or `On`, plus `parts` when set) and `spec.metrics` (`ruleMatches`, `matchedRulesMetadata`). Unset audit and metrics stay off. `RelevantOnly` or `On`, and either metrics flag, need composer 0.18 or newer. The attachment diagram marks a node when a failing rule names it. The page also draws the flow from the policy through rule sets to CRS, includes, exclusions, CrowdSec collections, and rules, and tails data-plane logs.

A CrowdSecCollection page shows the hub name, description, author, tags, the Ready condition, inlined appsec rules and seclang rules, labels and data, and `status.secLang`. It lists RuleSets that reference the collection. A RuleSet page links to those collections. A reference that is missing or that the collection's `allowedNamespaces` does not permit is shown on that page. The collection does not change the posture score. When a finding names a collection, the score breakdown groups it and keeps a 0-point rule-count finding visible.

The exclusion wizard does not call `POST /v1/score`. That listener is off unless the chart enables it, and it requires a bearer token. The plugin does not estimate a new score on the client. Block lines use the operator's JSON summary (`kubewaf.block` / `kubewaf.detect`, schema v1 or v2). Composer `waf-audit` records from `SecAuditLogType envoy` stay in the raw proxy log and are not parsed as block summaries. From a parsed line you can create an Exclusion with the real CRD shape.

If the CRDs are not installed, the pages say so instead of failing. Installation is detected from API group discovery (`/apis/waf.kubewaf.io/v1alpha1` and `/apis/seclang.kubewaf.io/v1alpha1`), so a tenant account that cannot list CustomResourceDefinitions still sees namespaced kubeWAF resources. A discovery error other than HTTP 404 leaves installation unknown, and the missing-CRD banner stays hidden.

## Requirements

- Node.js 22 or newer
- Headlamp v0.46
- A cluster with the kubeWAF CRDs, when you want to see resources

## Develop

```sh
npm ci
npm run lint
npm test
npm run tsc
npm run build
```

Type-checking uses TypeScript 7 (`tsc` reports 7.1.2). Headlamp lint still loads the classic compiler API through `require("typescript")`, and TypeScript 7.1 does not provide that API on the default export. The project therefore installs the official compatibility package as `typescript` (`@typescript/typescript6`, which re-exports the TypeScript 6.0 API) and TypeScript 7.1.2 as `@typescript/native`, which supplies the `tsc` binary.

`npm start` runs the plugin development server against a Headlamp process.

## Install into Headlamp

Build the plugin, then copy `package.json` and `dist/` into Headlamp's plugin directory:

```sh
npm ci
npm run build
mkdir -p "${HOME}/.config/Headlamp/plugins/kubewaf"
cp package.json "${HOME}/.config/Headlamp/plugins/kubewaf/package.json"
cp dist/main.js "${HOME}/.config/Headlamp/plugins/kubewaf/main.js"
```

Restart Headlamp. It loads `main.js` from the plugin directory.

A published release also ships `kubewaf-<version>.tar.gz`. The archive contains a `kubewaf/` directory with `package.json` and `main.js`. The same payload is in `ghcr.io/kubewaf-io/headlamp-plugin/kubewaf` at `/plugins/kubewaf`. See [RELEASING.md](RELEASING.md) for the tag, checksums, and in-cluster install.

To run stock Headlamp v0.46 with only this plugin, point `-plugins-dir` at a directory whose only plugin subdirectory is `kubewaf`, and point the static and user plugin directories at empty directories:

```sh
headlamp \
  -kubeconfig "${HOME}/.kube/config" \
  -plugins-dir /path/to/plugins \
  -user-plugins-dir /path/to/empty \
  -listen-addr 0.0.0.0
```

`/path/to/plugins/kubewaf` must contain `package.json` and `main.js`. The container image `ghcr.io/headlamp-k8s/headlamp:v0.46.0` accepts the same flags. Mount an empty directory on `/headlamp/static-plugins` when using that image, because the image also ships a Prometheus plugin there.

## Release

Pushing an annotated tag `vMAJOR.MINOR.PATCH` (or a prerelease such as `v0.1.0-rc.1`) publishes this plugin. The tag is the version. The workflow does not commit a version bump back to `main`. Release notes are generated from commits since the previous tag.

```sh
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```

Do not create that tag until the repository settings in [RELEASING.md](RELEASING.md) are in place. That document lists the GitHub token permissions, the GHCR package, and the Artifact Hub repository registration. Nothing in this process is signed.

## License

Apache License 2.0. See [LICENSE](LICENSE).
