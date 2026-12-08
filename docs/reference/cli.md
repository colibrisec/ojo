# CLI Reference

```console
$ ojo --help
ojo is a security scanner for dependencies, secrets, misconfig, and code.

Scanners (--scanners, comma-separated; ojo image takes vuln, license, secret and signature, ojo vm vuln, license and secret, ojo sbom vuln and license):
  vuln       known CVEs in dependency manifests (default)
  secret     hardcoded credentials, API keys, tokens
  misconfig  Dockerfile / Kubernetes / Terraform / CloudFormation / MCP / skill / APK misconfiguration
  sast       source-level issues (Go, Python, JS/TS, PHP, Ruby, Java)
  quality    maintainability smells: complexity, length, nesting, params, duplication
  license    dependency licenses against the policy in .ojo.yaml

Output formats (-f/--format, every command):
  table      human-readable box-drawn table (default)
  json       machine-readable
  sbom       CycloneDX SBOM of discovered packages and their licenses, skips vulnerability scanning
  spdx       SPDX 2.3 JSON SBOM, as sbom
  sarif      SARIF 2.1.0, for GitHub code scanning and similar tooling
  vex        OpenVEX document for the vulnerability findings

Usage:
  ojo [command]

Examples:
  ojo fs .
  ojo fs --scanners vuln,secret,misconfig,sast,quality .
  ojo fs -f sarif . > results.sarif
  ojo fs -g .
  ojo image python:3.14-slim
  ojo vm ubuntu-24.04-server-cloudimg-amd64.img
  ojo sbom bom.cdx.json

Available Commands:
  completion  Generate the autocompletion script for the specified shell
  db          Manage the local vulnerability database used by --offline
  fs          Scan a filesystem path for vulnerabilities, secrets, and misconfiguration
  help        Help about any command
  image       Scan a container image for vulnerable packages, secrets, and signatures
  review      Record decisions about findings in .ojo/reviews.yaml
  sbom        Scan the packages listed in a CycloneDX or SPDX SBOM for vulnerabilities
  vm          Scan a virtual machine disk image, AMI or EBS snapshot for vulnerable packages and secrets

Flags:
  -h, --help      help for ojo
  -v, --version   version for ojo

Use "ojo [command] --help" for more information about a command.
```

## `ojo --version`

```console
$ ojo --version
ojo version v0.2.2
```

Set at build time via `-ldflags -X .../internal/cli.Version=...` — every published binary/package/image reports the release tag it was built from. Building from source without that flag reports `dev`.

## `ojo fs`

```
Usage:
  ojo fs [path] [flags]

Flags:
      --config string              path to a .ojo.yaml config file (default: .ojo.yaml in the current directory, if present)
      --cyclonedx-version string   CycloneDX spec version for -f sbom output, e.g. 1.4 (default: latest)
      --db-dir string              local vulnerability database directory for --offline (default: $OJO_DB_DIR, or ojo's cache directory)
      --fail-on string             exit 1 only if a finding is at or above this severity: any (default), info, low, medium, high, critical, or none to always exit 0; findings with no severity count only at any (default "any")
  -f, --format string              output format: table, json, sbom, spdx, sarif, vex (default "table")
  -g, --gitlab                     write GitLab-compatible security reports (gl-dependency-scanning-report.json, gl-sast-report.json, gl-secret-detection-report.json, gl-sbom-report.cdx.json) instead of -f/--format output; runs the vuln, secret, misconfig, and sast scanners, plus quality (and gl-code-quality-report.json) when --scanners or .ojo.yaml includes it
  -h, --help                       help for fs
      --hotspots                   with --scanners sast, also report security hotspots: code a person should review (weak random numbers, clear-text URLs, debug mode, world-writable files, disabled CSRF protection); also hotspots: true in .ojo.yaml
      --ignore-file string         path to a .ojoignore file (default: .ojoignore in the current directory, if present)
      --kev                        flag findings whose CVE is in CISA's Known Exploited Vulnerabilities catalog (confirmed real-world exploitation); annotation only, doesn't affect exit code
      --no-license-lookup          don't look up package licenses online (deps.dev, CocoaPods); only licenses found locally are used
      --offline                    match against the local database written by 'ojo db update' and make no network requests (license, CocoaPods and KEV lookups use local data only)
      --respect-gitignore          skip untracked files that git ignores (e.g. build output, coverage reports); no effect outside a git repository
      --reviews-file string        path to the reviews file (default: .ojo/reviews.yaml, or reviews: in .ojo.yaml); see ojo review
      --rules-dir string           directory of custom *.yaml SAST rules (default: <path>/.ojo/rules, if present); runs alongside --scanners sast
      --sarif-omit-suppressed      omit results suppressed by .ojoignore or a VEX file from -f sarif output instead of marking them suppressed; for consumers such as GitHub code scanning that ignore SARIF suppressions
      --scanners string            comma-separated scanners to run: vuln, secret, misconfig, sast, quality, license (default "vuln")
      --secret-git-history         also scan git commit history (current branch) for secrets that were committed and later removed; requires root to be a git repository
      --secret-rules-file string   path to a YAML file of additional secret rules (same shape as the built-in rules), run alongside --scanners secret
      --severity string            only report findings with these severities, comma-separated: critical, high, medium, low, info, unknown (default: all); also severity: in .ojo.yaml
      --vex-file string            path to an OpenVEX document; suppresses findings its not_affected/fixed statements cover (matched by product purl and CVE/alias)
      --write-baseline             record every current finding in the quality gate's baseline (gate.baseline in .ojo.yaml, default .ojo/baseline.json), so the gate counts only new ones
```

`path` defaults to `.` (the current directory) if omitted.

### `--fail-on`

Sets the lowest severity that makes ojo exit `1`: `any` (default, the old behavior), `info`, `low`, `medium`, `high`, `critical`, or `none` to always exit `0`. Findings below the threshold are still reported in every output format; they just don't fail the run. A vulnerability with several advisories counts at its worst severity, and `MODERATE` counts as `medium`. A finding with no severity at all (some OSV advisories have none) counts only at `any`. Works on `ojo fs`, `ojo image` and `ojo sbom`, and can be set as `fail-on` in `.ojo.yaml`. See [Exit Codes](exit-codes.md).

```console
$ ojo fs --scanners vuln,secret --fail-on high .
```

### `--offline`

Matches packages against the local vulnerability database written by [`ojo db update`](#ojo-db-update) instead of querying OSV.dev, and makes no other network requests: licenses come only from local files (as `--no-license-lookup`), CocoaPods pods aren't resolved, and `--kev` uses the cached catalog whatever its age. `--db-dir` (or `$OJO_DB_DIR`) points at a database elsewhere. ojo warns when the data for an ecosystem it used is more than a week old, and fails if an ecosystem the scan needs was never downloaded. Works on `ojo fs`, `ojo image`, `ojo vm` and `ojo sbom`; `offline` and `db-dir` can also be set in `.ojo.yaml`.

```console
$ ojo db update
$ ojo fs --offline .
```

`ojo image --offline` still pulls the image from its registry, skips Amazon Linux packages (Amazon's advisories aren't in OSV's data), and `--scanners signature` still needs Sigstore's trust root. `ojo vm --offline` still reads AMIs and snapshots from AWS, and skips Amazon Linux packages the same way.

### `--cyclonedx-version`

Selects the CycloneDX spec version for `-f sbom` output (and `-g`'s `gl-sbom-report.cdx.json`): `1.2` through `1.7`, default `1.7`. Anything else is an error. Works on both `ojo fs` and `ojo image`. See [SBOM](../guide/sbom.md).

### `--scanners quality`

Maintainability smells (complexity, length, nesting, parameter count, duplicate code) — not security findings. Off by default, opt in with `--scanners quality` (combine with others, e.g. `--scanners vuln,quality`). See [Code Quality scanner](../guide/scanner/quality.md) for the full rule list and thresholds, which `.ojo.yaml` can override. With `-g/--gitlab`, its findings go to `gl-code-quality-report.json`.

### `--scanners license`

Checks dependency licenses against the `license` policy in `.ojo.yaml` (an allow or deny list), or by default reports copyleft licenses. Off by default. See [License scanner](../guide/scanner/license.md).

### `--no-license-lookup`

`-f sbom` (and `-g`'s SBOM), and the license scanner, look up package licenses online: [deps.dev](https://deps.dev) for Go, npm, PyPI, Maven, NuGet, crates.io, and RubyGems packages, and the CocoaPods spec CDN for pods. This flag skips those lookups, so the SBOM contains only licenses recorded locally and needs no network access. Works on both `ojo fs` and `ojo image`. See [SBOM: Licenses](../guide/sbom.md#licenses).

### `--rules-dir`

Loads user-authored SAST rules from `--rules-dir` (default `<path>/.ojo/rules`) and runs them alongside the built-in rules whenever `sast` is in `--scanners`. See [SAST scanner: Custom rules](../guide/scanner/sast.md#custom-rules) for the YAML format.

### `--kev`

Cross-references `vuln` scanner findings against [CISA's Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) — a CVE being in KEV means confirmed real-world exploitation, a stronger signal than CVSS severity alone. Matched findings get a `[KEV: exploited in the wild]` marker in `table` output, `kev`/`kevDateAdded` fields in `json`, and a `kev`/`kevDateAdded` SARIF result property. Annotation only — doesn't change severity, doesn't affect exit code.

The catalog is cached at `~/.cache/ojo/kev.json` (refreshed once a day); if CISA's feed is briefly unreachable, a stale cache is used instead of failing the scan (a warning is printed). Works on both `ojo fs` and `ojo image`.

### `--secret-rules-file`

Loads additional secret rules from a YAML file — the same `rules: [...]` shape as the built-in rules (`id`/`description`/`regex`/`keywords`/`minEntropy`/`severity`) — and runs them alongside the built-in rules whenever `secret` is in `--scanners`. A custom rule `id` colliding with a built-in one is a load error.

### `--sarif-omit-suppressed`

With `-f sarif`, suppressed results are normally kept in the output as native SARIF `suppressions`. GitHub code scanning doesn't use that property, so those results stay open as alerts. This flag leaves suppressed results (and rules only they used) out of the SARIF entirely, so their alerts close on the next scan. Applies to `ojo fs` and `ojo image`; the exit code and other formats are unaffected.

### `--respect-gitignore`

Skips untracked files that git ignores (build output, coverage reports, local `.env` files), so a scan of a working copy matches what CI sees in a fresh checkout. Off by default, because an ignored file such as a real `.env` on disk is otherwise still scanned. Tracked files are always scanned, even if they match an ignore pattern. No effect outside a git repository or without `git` on `PATH`.

### `--secret-git-history`

Also scans `git log -p` on the current branch for secrets, so one that was committed and later deleted from the working tree is still caught. Requires `path` to be a git repository. Off by default (can be slow on a repo with a long history); one finding per commit a secret was added in, not deduplicated.

### VEX (`-f vex`, `--vex-file`)

[OpenVEX](https://openvex.dev) support, in both directions:

- **`-f vex`** emits an OpenVEX document for the current `vuln` scan's findings. Every statement asserts `status: affected` — ojo has no reachability analysis, so that's the only status it can honestly claim on its own; the value is a standard structure for a human or another tool to annotate further, not a judgment ojo is making.
- **`--vex-file path`** reads an existing OpenVEX document and suppresses any finding covered by a `not_affected` or `fixed` statement (an `affected`/`under_investigation` statement changes nothing). Matched by CVE ID/alias plus the product's `@id`/`identifiers.purl` against ojo's own package-url for that dependency — same purl format as `-f sbom`. Suppressed findings show up in `Report.SuppressedFindings` the same as `.ojoignore` suppressions (native SARIF `suppressions`, omitted elsewhere); applied after `.ojoignore`.

No default path (unlike `.ojoignore`) — only active when `--vex-file` is explicitly passed, and a missing explicit path is an error. Works on both `ojo fs` and `ojo image`.

### `--ignore-file`

Suppresses findings/issues matched by a `--ignore-file` (default `.ojoignore` in the current directory). Applies to every scanner and every output format — see [Configuration: Risk acceptance](../guide/configuration.md#risk-acceptance-ojoignore) for the file format and SARIF's native-suppression behavior.

### `-g/--gitlab`

Writes four report files (five with `quality`) to the current directory instead of printing `-f/--format` output, for GitLab CI's [Security Dashboard](https://docs.gitlab.com/ee/user/application_security/security_dashboard/):

- `gl-dependency-scanning-report.json` — `vuln` scanner findings
- `gl-sast-report.json` — `sast` and `misconfig` scanner issues (GitLab's own IaC analyzers report under the `sast` category too)
- `gl-secret-detection-report.json` — `secret` scanner issues
- `gl-sbom-report.cdx.json` — CycloneDX SBOM of discovered packages
- `gl-code-quality-report.json` — `quality` scanner issues, only when `quality` is in `--scanners` or `.ojo.yaml`

`-g` runs the `vuln`, `secret`, `misconfig`, and `sast` scanners regardless of `--scanners`, adding `quality` only if `--scanners` (or `.ojo.yaml`) asks for it, so existing pipelines don't start failing on code-quality findings. `.ojoignore` and `--vex-file` suppressions apply to the reports, and `--cyclonedx-version` to the SBOM. Wire the files up as `artifacts:reports:` entries in `.gitlab-ci.yml` (`dependency_scanning`, `sast`, `secret_detection`, `cyclonedx`, and `codequality`) so GitLab ingests them into the Security Dashboard.

## `ojo image`

```
Usage:
  ojo image [ref] [flags]

Flags:
      --certificate-identity string             with --scanners signature: required signer identity (certificate SAN, e.g. an email or workflow URL), as cosign verify
      --certificate-identity-regexp string      with --scanners signature: regular expression the signer identity must match
      --certificate-oidc-issuer string          with --scanners signature: required OIDC issuer of the signer, e.g. https://token.actions.githubusercontent.com
      --certificate-oidc-issuer-regexp string   with --scanners signature: regular expression the OIDC issuer must match
      --config string                           path to a .ojo.yaml config file (default: .ojo.yaml in the current directory, if present)
      --cyclonedx-version string                CycloneDX spec version for -f sbom output, e.g. 1.4 (default: latest)
      --db-dir string                           local vulnerability database directory for --offline (default: $OJO_DB_DIR, or ojo's cache directory)
      --fail-on string                          exit 1 only if a finding is at or above this severity: any (default), info, low, medium, high, critical, or none to always exit 0; findings with no severity count only at any (default "any")
  -f, --format string                           output format: table, json, sbom, spdx, sarif, vex (default "table")
  -h, --help                                    help for image
      --ignore-file string                      path to a .ojoignore file (default: .ojoignore in the current directory, if present)
      --kev                                     flag findings whose CVE is in CISA's Known Exploited Vulnerabilities catalog (confirmed real-world exploitation); annotation only, doesn't affect exit code
      --no-license-lookup                       don't look up package licenses online (deps.dev, CocoaPods); only licenses found locally are used
      --offline                                 match against the local database written by 'ojo db update' and make no network requests (license, CocoaPods and KEV lookups use local data only)
      --platform string                         image platform to pull as os/arch, e.g. linux/arm64 (default: linux/amd64)
      --reviews-file string                     path to the reviews file (default: .ojo/reviews.yaml, or reviews: in .ojo.yaml); see ojo review
      --sarif-omit-suppressed                   omit results suppressed by .ojoignore or a VEX file from -f sarif output instead of marking them suppressed; for consumers such as GitHub code scanning that ignore SARIF suppressions
      --scanners string                         comma-separated scanners to run: vuln, license, secret, signature (default "vuln")
      --secret-rules-file string                path to a YAML file of additional secret rules (same shape as the built-in set), run alongside --scanners secret
      --severity string                         only report findings with these severities, comma-separated: critical, high, medium, low, info, unknown (default: all); also severity: in .ojo.yaml
      --signature-key string                    with --scanners signature: path to a PEM public key the image must be signed with (cosign sign --key); default is keyless Sigstore verification
      --vex-file string                         path to an OpenVEX document; suppresses findings its not_affected/fixed statements cover (matched by product purl and CVE/alias)
      --write-baseline                          record every current finding in the quality gate's baseline (gate.baseline in .ojo.yaml, default .ojo/baseline.json), so the gate counts only new ones
```

`ref` is required — any reference `docker pull` would accept (`nginx:1.25`, `myregistry.example.com/app:latest`, `python@sha256:...`).

`--fail-on`, `--offline`, `--kev`, `--vex-file`/`-f vex`, `--ignore-file`, `--cyclonedx-version`, `--no-license-lookup`, and `--sarif-omit-suppressed` behave as described under [`ojo fs`](#ojo-fs). `--scanners` takes `vuln` (default), `license`, `secret` and `signature`; see [License scanner](../guide/scanner/license.md), [Container Image: Secrets](../guide/target/container-image.md#secrets) and [Container Image: Signatures and provenance](../guide/target/container-image.md#signatures-and-provenance). `--secret-rules-file` adds secret rules, as on `ojo fs`; `--signature-key` and the `--certificate-*` flags set the signature policy.

### `--platform`

Pulls the given `os/arch` platform of a multi-arch image, e.g. `--platform linux/arm64`. Default: `linux/amd64`.

## `ojo vm`

```
Usage:
  ojo vm [disk image | ami-ID | snap-ID]... [flags]

Examples:
  ojo vm ubuntu-24.04-server-cloudimg-amd64.img
  ojo vm app-server.ova -f sbom
  ojo vm ami-0abcdef1234567890 --region us-east-1 --scanners vuln,secret
  ojo vm snap-0123456789abcdef0 -f json

Flags:
      --config string              path to a .ojo.yaml config file (default: .ojo.yaml in the current directory, if present)
      --cyclonedx-version string   CycloneDX spec version for -f sbom output, e.g. 1.4 (default: latest)
      --db-dir string              local vulnerability database directory for --offline (default: $OJO_DB_DIR, or ojo's cache directory)
      --fail-on string             exit 1 only if a finding is at or above this severity: any (default), info, low, medium, high, critical, or none to always exit 0; findings with no severity count only at any (default "any")
  -f, --format string              output format: table, json, sbom, spdx, sarif, vex (default "table")
  -h, --help                       help for vm
      --ignore-file string         path to a .ojoignore file (default: .ojoignore in the current directory, if present)
      --kev                        flag findings whose CVE is in CISA's Known Exploited Vulnerabilities catalog (confirmed real-world exploitation); annotation only, doesn't affect exit code
      --no-license-lookup          don't look up package licenses online (deps.dev, CocoaPods); only licenses found locally are used
      --offline                    match against the local database written by 'ojo db update' and make no network requests (license, CocoaPods and KEV lookups use local data only)
      --profile string             AWS shared config profile for AMIs and snapshots (default: AWS_PROFILE, else the default profile)
      --region string              AWS region of the AMI or snapshot (default: AWS_REGION or the profile's region)
      --reviews-file string        path to the reviews file (default: .ojo/reviews.yaml, or reviews: in .ojo.yaml); see ojo review
      --sarif-omit-suppressed      omit results suppressed by .ojoignore or a VEX file from -f sarif output instead of marking them suppressed; for consumers such as GitHub code scanning that ignore SARIF suppressions
      --scanners string            comma-separated scanners to run: vuln, license, secret (default "vuln")
      --secret-rules-file string   path to a YAML file of additional secret rules (same shape as the built-in set), run alongside --scanners secret
      --severity string            only report findings with these severities, comma-separated: critical, high, medium, low, info, unknown (default: all); also severity: in .ojo.yaml
      --vex-file string            path to an OpenVEX document; suppresses findings its not_affected/fixed statements cover (matched by product purl and CVE/alias)
      --write-baseline             record every current finding in the quality gate's baseline (gate.baseline in .ojo.yaml, default .ojo/baseline.json), so the gate counts only new ones
```

Each target is a VM disk image file (raw, VMDK, OVA, QCOW2, VHD, VHDX or VDI, detected from its contents), an AMI ID (`ami-…`) or an EBS snapshot ID (`snap-…`). Several targets are scanned as the disks of one machine. AMIs and snapshots are read through the EBS direct APIs; see [Virtual Machine](../guide/target/virtual-machine.md) for the formats, filesystems and AWS permissions.

`--fail-on`, `--offline`, `--kev`, `--vex-file`/`-f vex`, `--ignore-file`, `--cyclonedx-version`, `--no-license-lookup`, and `--sarif-omit-suppressed` behave as described under [`ojo fs`](#ojo-fs). `--scanners` takes `vuln` (default), `license` and `secret`. Volumes ojo can't read (btrfs, LUKS, LVM thin volumes) and fstab entries whose filesystem isn't on the scanned disks are reported as warnings on stderr.

### `--region`, `--profile`

The AWS region and shared config profile for AMI and snapshot targets. Default: the usual AWS environment variables (`AWS_REGION`, `AWS_PROFILE`) and `~/.aws/config`.

## `ojo sbom`

```
Usage:
  ojo sbom [file] [flags]

Flags:
      --config string              path to a .ojo.yaml config file (default: .ojo.yaml in the current directory, if present)
      --cyclonedx-version string   CycloneDX spec version for -f sbom output, e.g. 1.4 (default: latest)
      --db-dir string              local vulnerability database directory for --offline (default: $OJO_DB_DIR, or ojo's cache directory)
      --fail-on string             exit 1 only if a finding is at or above this severity: any (default), info, low, medium, high, critical, or none to always exit 0; findings with no severity count only at any (default "any")
  -f, --format string              output format: table, json, sbom, spdx, sarif, vex (sbom and spdx convert the input) (default "table")
  -h, --help                       help for sbom
      --ignore-file string         path to a .ojoignore file (default: .ojoignore in the current directory, if present)
      --kev                        flag findings whose CVE is in CISA's Known Exploited Vulnerabilities catalog (confirmed real-world exploitation); annotation only, doesn't affect exit code
      --no-license-lookup          don't look up package licenses online (deps.dev, CocoaPods); only licenses found locally are used
      --offline                    match against the local database written by 'ojo db update' and make no network requests (license, CocoaPods and KEV lookups use local data only)
      --reviews-file string        path to the reviews file (default: .ojo/reviews.yaml, or reviews: in .ojo.yaml); see ojo review
      --sarif-omit-suppressed      omit results suppressed by .ojoignore or a VEX file from -f sarif output instead of marking them suppressed; for consumers such as GitHub code scanning that ignore SARIF suppressions
      --scanners string            comma-separated scanners to run: vuln, license (default "vuln")
      --severity string            only report findings with these severities, comma-separated: critical, high, medium, low, info, unknown (default: all); also severity: in .ojo.yaml
      --vex-file string            path to an OpenVEX document; suppresses findings its not_affected/fixed statements cover (matched by product purl and CVE/alias)
      --write-baseline             record every current finding in the quality gate's baseline (gate.baseline in .ojo.yaml, default .ojo/baseline.json), so the gate counts only new ones
```

Reads a CycloneDX (JSON or XML) or SPDX 2.x JSON SBOM and checks the packages it lists, the same way `ojo image` checks an image's packages. See [SBOM target](../guide/target/sbom.md) for how entries are matched and what gets skipped. With `-f sbom` or `-f spdx` it converts the SBOM instead of scanning it.

`--fail-on`, `--offline`, `--kev`, `--vex-file`/`-f vex`, `--ignore-file`, `--cyclonedx-version`, `--no-license-lookup`, and `--sarif-omit-suppressed` behave as described under [`ojo fs`](#ojo-fs). `--scanners` takes `vuln` (default) and `license`; see [License scanner](../guide/scanner/license.md).

## `ojo db update`

```
Usage:
  ojo db update [flags]

Examples:
  ojo db update
  ojo db update --ecosystems npm,PyPI,Debian
  ojo db update --mirror https://osv-mirror.internal.example
  ojo db update --mirror /mnt/osv-dumps --db-dir /opt/ojo-db

Flags:
      --db-dir string       database directory (default: $OJO_DB_DIR, or ojo's cache directory, e.g. ~/.cache/ojo/osv)
      --ecosystems string   comma-separated ecosystems to download, "language" or "os" for each group, "all" for both (default: language)
  -h, --help                help for update
      --mirror string       where to download <ecosystem>/all.zip from: a URL or a local directory (default "https://osv-vulnerabilities.storage.googleapis.com")
```

Downloads OSV's advisories (one `all.zip` per ecosystem) and indexes them into the local database `--offline` scans use. With no `--ecosystems` it downloads the language ecosystems (npm, PyPI, Go, Maven, Packagist, RubyGems, NuGet, crates.io, Pub, SwiftURL), about 310 MB, most of it npm. `--ecosystems` takes names, `language`, `os` (Debian, Ubuntu, Alpine, Red Hat, Rocky Linux, AlmaLinux) or `all`; Ubuntu alone is about 900 MB. Each run re-downloads the ecosystems it's given and keeps the others.

`--mirror` reads `<ecosystem>/all.zip` from an internal mirror instead, either a URL or a local directory, for networks that can't reach Google Cloud Storage.

## `ojo db status`

```
Usage:
  ojo db status [flags]

Flags:
      --db-dir string   database directory (default: $OJO_DB_DIR, or ojo's cache directory, e.g. ~/.cache/ojo/osv)
  -h, --help            help for status
```

Lists each downloaded ecosystem and when it was last updated, marking data older than a week as stale.

## `ojo review set`

```
Usage:
  ojo review set <fingerprint> [flags]

Examples:
  ojo review set 3f9a1c2e7b5d0a44 --status safe --comment "token only seeds a UI animation"
  ojo review set 8c2e01d94fa3b6e7 --status accepted --comment "fixed in the 2.0 rewrite" --expires 2027-03-01

Flags:
      --comment string    why (required)
      --expires string    YYYY-MM-DD after which the review stops applying
      --file string       reviews file (default .ojo/reviews.yaml)
  -h, --help              help for set
      --path string       the finding's file, for readers of the file
      --reviewer string   who decided (default: git config user.name, or $USER)
      --rule string       the finding's rule or vulnerability ID, for readers of the file
      --status string     safe, false-positive, accepted or acknowledged
```

Records a decision about a finding in `.ojo/reviews.yaml`. See [Reviews and Quality Gate](../guide/review.md).

## `ojo review list`

```
Usage:
  ojo review list [flags]

Flags:
      --file string   reviews file (default .ojo/reviews.yaml)
  -h, --help          help for list
```

## Config file

See [Configuration](../guide/configuration.md#config-file-ojoyaml).

## Risk acceptance (`.ojoignore`)

See [Configuration](../guide/configuration.md#risk-acceptance-ojoignore).

## Exit codes

See [Exit Codes](exit-codes.md).
