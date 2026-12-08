# Roadmap & Limitations

ojo is young. This page is the honest, unvarnished list of what it doesn't do yet — read it before assuming feature parity with more mature scanners.

## Targets

- **rpm-based images**: RHEL/UBI, Rocky Linux, AlmaLinux, and Amazon Linux 2/2023 are scanned (Amazon Linux from Amazon's own advisories, core repository only — not AL2 extras). Fedora, CentOS, Oracle Linux, SUSE, and Amazon Linux 1 packages are read (so `-f sbom` works) but can't be checked for vulnerabilities — ojo has no advisories it can match for them, and `ojo image` refuses rather than report zero. On RHEL 7–9 only the BaseOS/AppStream (RHEL 7: Server) repositories are covered, and modular streams aren't distinguished. See [Container Image](guide/target/container-image.md#rpm-specifics).
- **No Kubernetes cluster scanning.** The misconfiguration scanner reads static YAML manifests on disk; there's no `ojo image` equivalent that talks to a live cluster.
- **Image scanning covers OS packages, language packages (npm, PyPI, Go binaries, Maven JARs, RubyGems, Packagist, NuGet) and secrets** — no Rust binaries, and no misconfiguration/SAST scanning of image contents. One platform per scan (`--platform os/arch`, default `linux/amd64`).
- **VM scanning (`ojo vm`) reads ext2/3/4 and XFS on GPT/MBR partitions and LVM linear volumes.** No btrfs, LUKS-encrypted volumes, LVM thin/RAID volumes, or Windows guests; differencing VHD/VHDX/VDI and VMDK snapshot deltas must be merged first. Filesystems mounted only by systemd units or scripts (not `/etc/fstab`) aren't found. AMIs are read through the EBS direct APIs, so Marketplace AMIs and public AMIs owned by other accounts can't be scanned directly. See [Virtual Machine](guide/target/virtual-machine.md).
- **One target per invocation.** No combined multi-artifact report (e.g. scanning an image *and* its app manifests together in one summary). The exception is `ojo vm`, which takes several disks of the same machine.

## Ecosystems

- See [Coverage](reference/coverage.md) for the current, authoritative list of supported dependency ecosystems, OS package managers, IaC formats, and SAST languages — it changes often enough that duplicating it here just goes stale.
- Requirements files are checked only where a requirement pins an exact version; ranges, URL/VCS and editable requirements are listed in a warning, not resolved. Environment markers aren't evaluated.
- **CocoaPods** (`Podfile.lock`) is matched through each pod's git repository, so private pods and pods without a git source can't be checked (ojo reports how many).
- No unlocked-manifest support anywhere (`package.json` without a lockfile, `build.gradle`/`build.gradle.kts` DSL parsing) — ojo only reads already-resolved dependency data.

## Scanners

- **Secret scanner**: `--secret-git-history` scans `git log -p` on the current branch (current-branch history only, one finding per commit a secret was added in, not deduplicated); `--secret-rules-file` loads additional rules (same YAML shape as the built-in set). `.ojoignore` suppression already works — secret findings are `model.Issue`s like any other scanner's, and flow through the same suppression pass.
- **Misconfiguration scanner**: no data-driven policy language (Rego/OPA) — checks are hand-written Go, not a pluggable policy format. Terraform checks cover AWS/Azure/GCP providers, resolve `local.x`/`var.x` (literal defaults only), and correlate resources within one directory, including one level into a local module subdirectory (`module "x" { source = "./..." }`) for the specific "attachment resource passed a parent resource's id via a variable" pattern (S3 bucket protections, VPC flow logs) — not general module input/output resolution, and a nested module's own `module` blocks aren't followed. CloudFormation (YAML or JSON) is covered too, literal values only — unresolved intrinsic functions are skipped. GitHub Actions workflows and composite actions are checked for script injection, unpinned actions, privileged checkouts of pull request code and token permissions; values aren't traced through step outputs or job outputs, and called reusable workflows aren't fetched. Kubernetes checks render Helm charts (default values only) and build Kustomize overlays in process; remote Kustomize resources aren't fetched. No native Azure ARM templates or Ansible. MCP server config and skill-definition checks are static (phrase lists and config shape, no live `tools/list` inspection); Android checks read the APK's manifest only — no DEX/native-library analysis, no iOS.
- **SAST scanner**: covers Go, Python, JavaScript/TypeScript, PHP, Ruby, and Java with hand-written rules (tree-sitter queries and `go/ast` predicates), not a general pattern language; custom rules via `--rules-dir` are raw tree-sitter queries, for every language but Go (see [SAST scanner: Custom rules](guide/scanner/sast.md#custom-rules)). Taint tracking follows request and environment data through local variables, destructuring, compound assignment and properties, into the parameters of called functions (across files, resolved by name rather than type), and back out of functions that return request data (tree-sitter languages). It isn't a control-flow analysis: a branch's assignment taints every path, object fields and most callbacks and promises aren't followed, and sanitizers are recognized only for type conversions and common HTML/shell escapers. See [SAST scanner: Honest ceiling](guide/scanner/sast.md#honest-ceiling).
- **Security hotspots** (`--hotspots`) cover five SonarQube categories (weak cryptography, encrypt-data, insecure configuration, permissions, CSRF) with line-level patterns. SonarQube's other hotspot categories (hardcoded IPs, process signalling, archive extraction, subresource integrity, ...) aren't checked.
- **Code quality scanner** (`--scanners quality`): complexity, function length, nesting depth, parameter count, cross-file duplicate code, generic exceptions, duplicated string literals, unused local variables and TODO/FIXME comments, across the same six languages. Duplicate detection is textual (line-based), not semantic; no magic-number, unused-import or null-dereference checks. See [Code Quality scanner](guide/scanner/quality.md).
- **CWE mapping** covers `secret`, `misconfig`, and built-in `sast` rules; custom SAST rules and `quality` rules carry none.
- **Licenses** are identified in SBOM output (see [SBOM](guide/sbom.md#licenses)) and checked by the [license scanner](guide/scanner/license.md), against an allow/deny list or the default copyleft policy. Common non-SPDX license names are converted to SPDX identifiers. Pub and SwiftURL packages get no license at all, and only a common subset of SPDX identifiers is recognized as such — anything else is written as a free-form name.
- **VEX**: `-f vex` emits an [OpenVEX](https://openvex.dev) document (every statement asserts `affected` — ojo has no reachability analysis to justify anything else); `--vex-file` consumes one, suppressing findings its `not_affected`/`fixed` statements cover. Product matching is exact purl equality, no normalization.

## Vulnerability data

- **Local database** for offline and air-gapped scans: `ojo db update` downloads OSV's per-ecosystem data and `--offline` matches against it (see [`--offline`](reference/cli.md#-offline)). Amazon Linux advisories, CocoaPods resolution and Sigstore verification still need the network. Without `--offline`, scans query the live [OSV.dev](https://osv.dev) API. Updates are full re-downloads per ecosystem, not incremental.
- **Ubuntu LTS detection** is a release-history heuristic (even year, April release), not derived from an authoritative source.
- `--kev` cross-references findings against CISA's Known Exploited Vulnerabilities catalog (annotation only, doesn't affect exit code).

## Supply chain

- SBOM output is CycloneDX JSON (`--cyclonedx-version` selects the spec version) or SPDX 2.3 JSON — no SPDX 3.0 or tag-value. `ojo sbom` scans CycloneDX and SPDX 2.x JSON SBOMs, but only entries with a purl it can map to an ecosystem it checks; SBOM-specific metadata (dependency graph, hashes, VEX embedded in a CycloneDX document) is ignored.
- `ojo image --scanners signature` verifies cosign signatures (keyless through Sigstore's Fulcio and Rekor, or a public key) and SLSA provenance attestations. No Notary v2 / Docker Content Trust, and no signature checks for `ojo fs`, `ojo vm` or `ojo sbom` inputs.

## Operations

- **Config file (`.ojo.yaml`)** covers `scanners`, `format`, `fail-on`, `severity`, quality thresholds, the license policy, `hotspots`, `offline`/`db-dir`, the reviews file and the quality gate — see [Configuration](guide/configuration.md#config-file-ojoyaml). Everything else is a flag. No hierarchical/per-directory config resolution — one file, looked up in the current directory only.
- **One exit code for "findings" and "scan failed"** — both are `1`. `--fail-on` or a [quality gate](guide/review.md#quality-gate) controls what counts as failing.
- **[CI Setup](guide/ci.md)** covers GitHub Actions (ojo-action or a plain step), GitLab CI and other systems. ojo-action's `fail-on-findings` input fails on any finding; it doesn't take a severity threshold yet.

---

None of this is set in stone — it's a snapshot of what's built, not a promise about what won't be. If something here blocks you, that's useful signal.
