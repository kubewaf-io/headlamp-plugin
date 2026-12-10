# kubeWAF Headlamp plugin

Browse [kubeWAF](https://github.com/kubewaf-io/kubewaf) custom resources in [Headlamp](https://headlamp.dev). The plugin targets stock Headlamp v0.46 and the kubeWAF v0.2.0-beta.2 APIs (`waf.kubewaf.io/v1alpha1` and `seclang.kubewaf.io/v1alpha1`).

The sidebar section **kubeWAF** lists every kind the operator installs:

- WAFPolicy, RuleSet, CRS, Include, Exclusion
- SecRule, SecAction

Detail pages show status conditions, related objects, and Kubernetes Events. A WAFPolicy page draws the attachment flow (targets, policy, rule sets, and the CRS, includes, exclusions, and rules those sets expand to) and tails data-plane logs. Block lines use the operator's JSON summary (`kubewaf.block` / `kubewaf.detect`, schema v1 or v2). From a parsed line you can create an Exclusion with the real CRD shape.

If the CRDs are not installed, the pages say so instead of failing.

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

`npm start` runs the plugin development server against a Headlamp process.

## Install into Headlamp

Build the plugin, then copy `package.json` and `dist/` into Headlamp's plugin directory:

```sh
npm ci
npm run build
mkdir -p "${HOME}/.config/Headlamp/plugins/kubewaf"
cp package.json "${HOME}/.config/Headlamp/plugins/kubewaf/package.json"
cp -a dist "${HOME}/.config/Headlamp/plugins/kubewaf/dist"
```

Restart Headlamp. The `main` field points at `dist/main.js`.

To run stock Headlamp with only this plugin, point `-plugins-dir` at a directory whose only subdirectory is `kubewaf`:

```sh
headlamp -plugins-dir /path/to/plugins -kubeconfig "${HOME}/.kube/config"
```

`/path/to/plugins/kubewaf` must contain `package.json` and `dist/main.js`. The container image `ghcr.io/headlamp-k8s/headlamp:v0.46.0` accepts the same flags.

## License

Apache License 2.0. See [LICENSE](LICENSE).
