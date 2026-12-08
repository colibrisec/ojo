# Scanner: License

Checks the licenses of your dependencies against a policy. Off by default; enable it with `--scanners license` on `ojo fs`, `ojo image`, `ojo vm`, or `ojo sbom`. Without a policy in `.ojo.yaml`, the [default policy](#default-policy) reports copyleft licenses.

```yaml
# .ojo.yaml
license:
  deny: [AGPL-*, GPL-3.0-only, SSPL-1.0]
  exceptions: [internal-tool]
  unknown: warn
```

```console
$ ojo fs --scanners vuln,license .
$ ojo image --scanners license nginx:1.27
$ ojo sbom --scanners license bom.cdx.json
```

Licenses come from the same sources as [SBOM output](../sbom.md#licenses): lockfiles, image package databases, and SBOMs that record them, plus [deps.dev](https://deps.dev) and the CocoaPods spec CDN. `--no-license-lookup` skips the online lookups, which leaves most packages without a known license.

## Policy

| Key | Meaning |
|---|---|
| `allow` | Only these licenses pass. Anything else is a `license-not-allowed` finding. |
| `deny` | These licenses fail with `license-denied`; everything else passes. |
| `exceptions` | Package names (`lodash`) or name and version (`lodash@4.17.21`) the policy doesn't apply to. |
| `unknown` | What to do with a package that has no known license: `warn` (default; prints a warning to stderr), `fail` (a `license-unknown` finding), or `ignore`. |

Set `allow` or `deny`, not both. With neither, the default policy applies.

Entries are SPDX identifiers, free-form license names (matched case-insensitively), or one of the categories below (`forbidden`, `copyleft`, `weak-copyleft`). A trailing `*` matches a prefix, so `GPL-*` covers every GPL version. The deprecated GNU identifiers are treated as their current names (`GPL-2.0` is `GPL-2.0-only`, `GPL-2.0+` is `GPL-2.0-or-later`), so a policy written either way matches both.

Package licenses are converted to SPDX identifiers before they're matched: `Apache License, Version 2.0`, PyPI classifiers, Debian's `GPL-2+` and RPM's `GPLv2+ and LGPLv2+` all match the SPDX entries you'd expect. A finding shows both the license as recorded and its SPDX form.

## Default policy

With no `allow` or `deny` list, ojo reports every copyleft license among your application dependencies, by category. Packages installed by a distribution's package manager in an image (`dpkg`, `apk`, `rpm`) aren't checked by the default policy: almost every base image is mostly GPL, and the distribution provides the source. Set an explicit `allow` or `deny` list to check them too.

| Category | Licenses | Rule | Severity |
|---|---|---|---|
| `forbidden` | Network copyleft (`AGPL-*`, `SSPL-*`), non-commercial (`CC-BY-NC-*`), source-available (`BUSL-*`, `Elastic-2.0`, Commons Clause) | `license-forbidden` | CRITICAL |
| `copyleft` | `GPL-*`, `LGPL-*`, `GFDL-*`, `EUPL-*`, `OSL-*`, `CC-BY-SA-*`, `CC-BY-ND-*`, `Sleepycat`, `QPL-*`, `RPL-*`, `CPAL-*` | `license-copyleft` | HIGH |
| `weak-copyleft` | `MPL-*`, `EPL-*`, `CDDL-*`, `CPL-*`, `MS-RL`, `APSL-*`, `IPL-*` | `license-weak-copyleft` | MEDIUM |

GPL with a runtime-library exception (`GCC-exception-*`, `Autoconf-exception-3.0`, `Bison-exception-2.2`, `Libtool-exception`, `Font-exception-2.0`, `Linux-syscall-note`) isn't reported; with `Classpath-exception-2.0` it counts as weak copyleft. An `OR` expression is judged by its most permissive choice and an `AND` by its strictest part, so `MIT OR GPL-3.0-only` passes. A finding names the licenses that triggered it, not the package's whole license expression.

Use `--fail-on high` to fail only on copyleft and forbidden licenses, or write your own list, for example `deny: [forbidden, copyleft]`.

## License expressions

A package licensed under an SPDX expression is judged by what the expression lets you choose:

- `MIT OR GPL-3.0-only` passes if either license is acceptable, since you can take it under that one.
- `MIT AND GPL-3.0-only` passes only if both are.
- `GPL-2.0-only WITH Classpath-exception-2.0` matches a policy entry for either the full text or the base license.

A license that isn't a valid expression (such as `Apache License 2.0`) is matched as one name.

## Rules

| Rule | Severity | Detects |
|---|---|---|
| `license-forbidden` | CRITICAL | A forbidden license, under the default policy |
| `license-copyleft` | HIGH | A copyleft license, under the default policy |
| `license-weak-copyleft` | MEDIUM | A weak copyleft license, under the default policy |
| `license-denied` | HIGH | A license on the `deny` list |
| `license-not-allowed` | HIGH | A license missing from the `allow` list |
| `license-unknown` | LOW | No known license, with `unknown: fail` |

Findings point at where the package came from: its manifest, the image's package manager (`dpkg`, `apk`, `rpm`), or the SBOM file. Like any other finding, they make ojo exit 1 and can be suppressed with [`.ojoignore`](../configuration.md#risk-acceptance-ojoignore) by rule ID and path. To exempt one package, use `exceptions`.

## Limitations

- Only a common subset of SPDX identifiers and free-form names is recognized; see [SBOM: Licenses](../sbom.md#licenses). An unrecognized name isn't categorized, so the default policy doesn't report it.
- The categories are a starting point, not legal advice: whether a license's obligations apply depends on how you use and distribute the package.
- Pub and SwiftURL packages never get a license, so they always count as unknown.
