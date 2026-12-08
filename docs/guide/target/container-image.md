# Target: Container Image

```console
$ ojo image [ref]
```

Pulls an image reference (from any registry `docker pull` could reach — no Docker daemon required), reads its installed OS package database and the language packages installed in it, and checks those packages against [OSV.dev](https://osv.dev) — or, for Amazon Linux, against Amazon's own security advisories.

`--scanners` takes `vuln` (the default), `license`, which checks package licenses against your [license policy](../scanner/license.md), [`secret`](#secrets) and [`signature`](#signatures-and-provenance). `ojo image --scanners license` works even on distributions ojo has no advisories for. Misconfiguration and SAST scanning of image contents aren't supported (see [Roadmap](../../roadmap.md)). To scan a virtual machine disk, AMI or EBS snapshot the same way, use [`ojo vm`](virtual-machine.md).

## Supported package managers

| Package manager | Distros | Status |
|---|---|---|
| apk | Alpine | ✅ Supported (`lib/apk/db/installed`) |
| dpkg | Debian, Ubuntu | ✅ Supported (`var/lib/dpkg/status`) |
| rpm | RHEL / UBI, Rocky Linux, AlmaLinux | ✅ Supported (`var/lib/rpm` or `usr/lib/sysimage/rpm`; Berkeley DB, NDB, and SQLite backends, read with [go-rpmdb](https://github.com/knqyf263/go-rpmdb)) |
| rpm | Amazon Linux 2, Amazon Linux 2023 | ✅ Supported, checked against [Amazon Linux Security Center](https://alas.aws.amazon.com) advisories rather than OSV — see [Amazon Linux](#amazon-linux) |
| rpm | Fedora, CentOS, Oracle Linux, SUSE, Amazon Linux 1, others | ⚠️ Packages are read, so `-f sbom` works. A vulnerability scan is refused: ojo has no advisories it can match for these distributions, and reporting zero findings would look like a clean result. |

### rpm specifics

- Advisories are matched by **source package** (`openssl`, not `openssl-libs`), taken from each package's `SOURCERPM`, and reported against the installed binary package.
- **RHEL 7–9** advisories are filed per repository. An installed rpm doesn't record which repository it came from, so each package is checked against BaseOS and AppStream (RHEL 7: Server). Packages installed from other repositories (CRB, EPEL, third-party) aren't covered. **RHEL 10** is matched by minor version.
- **AlmaLinux** advisories carry no CVE alias or severity in OSV, so findings show the `ALSA-…` ID and `UNKNOWN` severity.
- Modular streams (`dnf module`) aren't distinguished: a package is matched by name and version only.

### Amazon Linux

OSV publishes nothing for Amazon Linux, so its packages are checked against the advisories Amazon ships with the distribution: the `updateinfo` of the release's core repository, the same data `dnf updateinfo` reads. It's downloaded from `cdn.amazonlinux.com` on every scan (about 2 MB), with no local database.

- A package is vulnerable when an advisory lists a newer version of it than the one installed, compared with rpm's own version ordering. Matching is by **binary package name**, which is how Amazon's advisories list packages.
- Each CVE an advisory covers is one finding, with the `ALAS…` advisory as an alias and the advisory page as its link. Severity is Amazon's advisory priority (`Important` is shown as `HIGH`), which applies to the advisory as a whole rather than to each CVE in it.
- Only the **core** repository is covered. Packages installed from Amazon Linux 2 *extras* topics or from third-party repositories aren't checked.
- An advisory only exists once Amazon has released a fix, so a CVE that is still unfixed in Amazon Linux isn't reported.
- **Amazon Linux 1** (2018.03) is end of life and isn't covered; a vulnerability scan of it is refused.

If the advisories can't be downloaded, the scan fails rather than report nothing.

## Language packages

Alongside OS packages, ojo reports language packages installed anywhere in the image, read from what each package manager leaves on disk. They're queried against the matching OSV ecosystem, whatever the image's OS.

| Ecosystem | Read from |
|---|---|
| npm | `node_modules/<package>/package.json`, scoped packages included (and the npm bundled with Node.js base images) |
| PyPI | `*.dist-info/METADATA` and `*.egg-info/PKG-INFO` under a `site-packages` or `dist-packages` directory (pip, Poetry, uv and Debian's `python3-*` packages all install there) |
| Go | Build info embedded in every Go executable (`go version -m`): its module dependencies, its main module if it has a release version, and the Go standard library as `stdlib` at the toolchain version it was built with |
| Maven | `META-INF/maven/<group>/<artifact>/pom.properties` inside every `.jar`/`.war`/`.ear`, including JARs nested two levels deep (Spring Boot's `BOOT-INF/lib`, a WAR's `WEB-INF/lib`) |
| RubyGems | `specifications/<name>-<version>.gemspec` (Bundler and default gems) |
| Packagist | `vendor/composer/installed.json` (Composer 1 and 2) |
| NuGet | `*.deps.json` next to a .NET application (`type: package` libraries) |

Not read: Rust binaries (no `cargo auditable` support yet), Java JARs without `pom.properties` (shaded JARs that dropped it), and source checkouts that were never installed (an `egg-info` outside `site-packages`, a `requirements.txt`). A JAR or Go binary over 256 MB is skipped.

## Secrets

`--scanners secret` (combine with others, e.g. `--scanners vuln,secret`) checks the image for secrets with the same rules as `ojo fs --scanners secret`, plus `--secret-rules-file`:

- **Every layer on its own**, not just the final filesystem. A secret one layer adds and a later layer deletes is still in the image (anyone can extract that layer), so it's still reported. Each finding names its layer (`image layer 2 of 7`).
- **Which files:** the config-shaped files `ojo fs` checks (`.env`, YAML, JSON, `.pem`, `.npmrc`, ...), shell scripts, shell history (`.bash_history`), SSH keys (`id_rsa`, `id_ed25519`, ...) and credential files (`.aws/credentials`, `.pgpass`, `.s3cfg`). OS and language package directories (`/usr/lib`, `/usr/share`, `node_modules`, `site-packages`, `vendor`, gem and Go module caches, ...) are skipped: they're full of test fixtures and sample keys.
- **The image config:** each `ENV` value is checked with the secret rules, and a secret-looking name with a value set (`DB_PASSWORD=...`) is reported as `image-env-secret`. Anyone who can pull the image can read it.
- **The build history:** `RUN` steps record the `--build-arg` values they used. A secret-looking build argument with a value is reported as `image-build-arg-secret`, and each history line is checked with the secret rules too.

Findings in the config and history report the file as `<image config: ENV>` or `<image history>` and the line as the entry's position. Values are never printed.

## Signatures and provenance

`--scanners signature` checks that the image is signed with [cosign](https://github.com/sigstore/cosign) and has SLSA build provenance, verifying both with [sigstore-go](https://github.com/sigstore/sigstore-go):

- **Where signatures are looked up:** cosign's `sha256-<digest>.sig` and `.att` tags, and Sigstore bundles attached as OCI referrers (cosign's newer bundle format). Both the reference's own digest and the platform manifest's are checked, since multi-arch images are usually signed at the index.
- **Keyless (default):** the certificate must chain to Sigstore's Fulcio, carry a signed certificate timestamp, and be in the Rekor transparency log. Sigstore's trust root is fetched over TUF and cached in `~/.sigstore`, or kept in memory if that isn't writable.
- **With a key:** `--signature-key cosign.pub` requires a signature from that key (`cosign sign --key`), with or without a Rekor entry.
- **Signer identity:** `--certificate-identity`/`--certificate-identity-regexp` and `--certificate-oidc-issuer`/`--certificate-oidc-issuer-regexp` pin who must have signed, as in `cosign verify`. Without them, any valid Sigstore signature passes, and the signer is printed on stderr so you can pin it.
- **Provenance:** an in-toto attestation with an `https://slsa.dev/provenance/` predicate, for this image's digest, verified the same way.

| Rule | Severity | When |
|---|---|---|
| `image-unsigned` | MEDIUM | No cosign signature found |
| `image-signature-invalid` | HIGH | Signatures found, none verifies (wrong key, broken chain, missing log entry, or signed for another digest) |
| `image-signer-mismatch` | HIGH | A signature verifies, but not from the pinned identity or issuer; the message names the actual signer |
| `image-no-provenance` | LOW | No SLSA provenance attestation that verifies |

```console
$ ojo image --scanners signature \
    --certificate-identity-regexp '^https://github.com/myorg/' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    ghcr.io/myorg/app:1.4.0
```

Notary v2 / Docker Content Trust signatures aren't checked.

## Platform

Images are pulled as `linux/amd64` by default. Pass `--platform os/arch` to pull a different platform of a multi-arch image:

```console
$ ojo image --platform linux/arm64 python:3.14-slim
```

## OS/version detection

ojo reads `/etc/os-release` to determine the ecosystem string it sends to OSV (`Alpine:v3.18`, `Debian:13`, `Ubuntu:22.04:LTS`, ...). On some images `/etc/os-release` is a symlink to `/usr/lib/os-release` — ojo follows that correctly. If the OS/version can't be determined, the scan is refused outright rather than sending OSV an unscoped query (an unscoped ecosystem causes OSV to loosely match package *names* across unrelated ecosystems — this was a real bug caught while building ojo, not a hypothetical).

The exception is an image with no `os-release` *and* no apk/dpkg/rpm database — a `scratch`-style image holding just a static binary. There are no OS packages to scope, so the scan proceeds (language packages are still reported) instead of being refused.

With `-f json`, `sarif`, `sbom`, or `vex`, an image with no packages still produces an empty, well-formed document rather than the plain-text `No packages found.` line.

## Flags

`ojo image` shares `-f`/`--format`, `--config`, `--ignore-file`, `--vex-file`, `--kev`, `--fail-on`, `--cyclonedx-version`, `--secret-rules-file`, and `--sarif-omit-suppressed` with `ojo fs` — see the [CLI Reference](../../reference/cli.md#ojo-image).

In a `.ojoignore` entry, the path an image finding is matched against is `apk`, `dpkg`, or `rpm` for OS packages (so `*` works as the glob), and the path of the file the package was read from for language packages (e.g. `usr/local/lib/node_modules/npm/package.json`, `app/server` for a Go binary, `opt/app/app.jar` — `*` doesn't cross `/`, so spell out the segments). Secrets match on their path in the image, with a leading `/` (`/app/.env`).

## Example

```console
$ ojo image nginx:1.25
$ ojo image -f sbom myregistry.example.com/app:latest
$ ojo image --kev -f sarif nginx:1.25 > image.sarif
$ ojo image --scanners vuln,secret --fail-on high myregistry.example.com/app:latest
$ ojo image --scanners vuln,signature --signature-key cosign.pub myregistry.example.com/app:latest
```

## See also

- [Vulnerability scanner](../scanner/vulnerability.md)
- [Coverage](../../reference/coverage.md)
