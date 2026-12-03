# CI Setup

ojo is a single binary with no daemon and no database, so wiring it into CI is one step: run it, keep the report, and let the exit code gate the job. This page covers what to fail on, then GitHub Actions, GitLab CI and everything else, and container images.

## Decide what fails the build

By default ojo exits `1` on any finding at all (see [Exit Codes](../reference/exit-codes.md)). In CI that's usually too strict for a first rollout. Pick a threshold with `--fail-on`, or `fail-on` in `.ojo.yaml`, and keep everything else as a report:

```yaml
# .ojo.yaml, at the repository root
scanners: vuln,secret,misconfig,sast
fail-on: high        # exit 1 only on HIGH or CRITICAL
```

| Setting | Effect |
|---|---|
| `--fail-on any` (default) | Any finding fails the job |
| `--fail-on high` | Only HIGH and CRITICAL fail it; lower ones are still reported |
| `--fail-on none` | Report only, never fail |
| `--severity critical,high` | Report only CRITICAL and HIGH; everything else is left out of the report and the exit code |

For per-finding decisions and a gate that counts only new findings, see [Reviews and Quality Gate](review.md). Accept reviewed findings in `.ojoignore` (rule ID, path glob, reason, optional `expires:` date) rather than lowering the threshold. Suppressed findings don't count toward the exit code. See [Configuration: `.ojoignore`](configuration.md).

A scan that can't run (bad flag, registry or OSV.dev unreachable) also exits `1`, so a broken scan fails the job rather than passing silently.

A common split is to gate pull requests on `--fail-on high` and run a full report-only scan on the default branch on a schedule.

## GitHub Actions

### With ojo-action

[`colibrisec/ojo-action`](https://github.com/colibrisec/ojo-action) runs ojo in its container image, uploads SARIF to code scanning, comments a summary on pull requests, and can open issues:

```yaml
name: security
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: '0 6 * * 1'
jobs:
  ojo:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write   # SARIF upload
      pull-requests: write     # PR comment
    steps:
      - uses: actions/checkout@v4
      - uses: colibrisec/ojo-action@v1
        with:
          sarif-omit-suppressed: 'true'
          fail-on-findings: 'true'
```

| Input | Default | Purpose |
|---|---|---|
| `vulnerabilities`, `secrets`, `iac`, `sast` | `true` | Scanners to run on the checkout |
| `quality` | `false` | Code quality scanner |
| `image` | empty | Also scan this image reference with `ojo image` |
| `path` | `.` | Path to scan |
| `sarif` | `true` | Upload results to code scanning |
| `sarif-omit-suppressed` | `false` | Leave `.ojoignore`d results out of the SARIF, so their alerts close. GitHub ignores SARIF suppressions, so set this to `true` |
| `pr-comment` | `true` | Keep a summary comment on the pull request |
| `create-issues` | `false` | Open one issue per finding (push and schedule events only) |
| `fail-on-findings` | `false` | Fail the job if anything was found |
| `ojo-version` | `latest` | Tag of the `ghcr.io/colibrisec/ojo` image to run |
| `sbom` | `false` | Publish a CycloneDX SBOM as a workflow artifact |

`fail-on-findings` counts every finding in the report. It doesn't apply `fail-on` from `.ojo.yaml`. For a severity gate, use the plain step below.

Pin the action to a release tag or commit SHA (`colibrisec/ojo-action@v1.1.2`) and `ojo-version` to a release (`v0.4.0`) if you want the scan to change only when you update it.

### With a plain step

Running ojo yourself gives full control over flags, including `--fail-on`:

```yaml
jobs:
  ojo:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - name: Scan
        run: |
          docker run --rm -v "$PWD:/src" -w /src ghcr.io/colibrisec/ojo:latest \
            fs --scanners vuln,secret,misconfig,sast -f sarif --sarif-omit-suppressed --fail-on high . > ojo.sarif
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ojo.sarif
          category: ojo
```

`if: always()` uploads the SARIF even when the scan step fails the job, so the findings show up in the Security tab. To install the binary instead of using the image, download a release asset and verify it against `checksums.txt` (see [Installation](../getting-started/installation.md)).

## GitLab CI

`-g` writes GitLab's report files instead of `-f` output. GitLab ingests them into merge request widgets and the Security Dashboard:

```yaml
ojo:
  image: alpine:3.20
  variables:
    OJO_VERSION: v0.4.0
  before_script:
    - apk add --no-cache curl
    - curl -fsSLO "https://github.com/colibrisec/ojo/releases/download/${OJO_VERSION}/ojo_${OJO_VERSION}_linux_amd64"
    - curl -fsSLO "https://github.com/colibrisec/ojo/releases/download/${OJO_VERSION}/checksums.txt"
    - grep " ojo_${OJO_VERSION}_linux_amd64$" checksums.txt | sha256sum -c -
    - install -m 0755 "ojo_${OJO_VERSION}_linux_amd64" /usr/local/bin/ojo
  script:
    - ojo fs -g --fail-on high .
  artifacts:
    when: always
    reports:
      dependency_scanning: gl-dependency-scanning-report.json
      sast: gl-sast-report.json
      secret_detection: gl-secret-detection-report.json
      cyclonedx: gl-sbom-report.cdx.json
```

ojo's own image is `scratch` with no shell, and GitLab runs `script` through one, so the job downloads the release binary into a small image instead (set `OJO_VERSION` to a [release](https://github.com/colibrisec/ojo/releases)). `-g` runs the vuln, secret, misconfig and SAST scanners. Add `--scanners ...,quality` and a `codequality: gl-code-quality-report.json` entry for code quality. `artifacts: when: always` keeps the reports when `--fail-on` fails the job. See [CLI Reference: `-g`](../reference/cli.md#-g-gitlab).

## Other CI systems

Jenkins, CircleCI, Bitbucket Pipelines, Azure Pipelines, Buildkite and the rest only need the container image or the binary, the exit code, and a place for the report:

```console
$ docker run --rm -v "$PWD:/src" -w /src ghcr.io/colibrisec/ojo:latest \
    fs --scanners vuln,secret,misconfig,sast -f json --fail-on high . > ojo.json
```

- `-f json` for your own tooling, `-f sarif` for anything that reads SARIF (Azure DevOps' SARIF viewer, SonarQube's external issues import, DefectDojo), `-f sbom`/`spdx` for an SBOM artifact.
- `-f table` (default) is readable in the job log.
- Keep the report as a build artifact even when the step fails.

The image runs as a non-root user (`65532`) with no shell. It only needs to read the mounted checkout. Reports go to stdout, so redirect them on the host as above. `-g` writes its files into the working directory, so run it with the binary rather than the image, or the non-root user may not be able to write into the checkout.

## Scanning container images

Scan the image you built before (or right after) pushing it:

```console
$ ojo image --scanners vuln,secret,signature --fail-on high registry.example.com/app:${GIT_SHA}
```

- **Packages:** OS packages plus language packages installed in the image (npm, PyPI, Go binaries, Maven JARs, RubyGems, Packagist, NuGet).
- **Secrets:** `--scanners secret` checks every layer, `ENV` values and build arguments recorded in the history.
- **Signatures:** `--scanners signature` verifies the cosign signature and SLSA provenance. Pin the signer to your CI identity so only images your pipeline signed pass:

  ```console
  $ ojo image --scanners signature \
      --certificate-identity-regexp '^https://github.com/myorg/app/.github/workflows/' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      registry.example.com/app@sha256:...
  ```

See [Container Image](target/container-image.md) for what each scanner covers.

**Registry access:** `ojo image` pulls through the registry API, with no Docker daemon. It uses the credentials `docker login` writes (`~/.docker/config.json`, or the directory in `DOCKER_CONFIG`). In a container, mount that directory and point `DOCKER_CONFIG` at it:

```console
$ docker run --rm -v "$HOME/.docker:/docker:ro" -e DOCKER_CONFIG=/docker \
    ghcr.io/colibrisec/ojo:latest image registry.example.com/app:1.0
```

Credential helpers (`credHelpers`/`credsStore`) need their helper binary, which the `scratch` image doesn't have. Use the ojo binary on the runner for those.

On GitHub Actions, `docker/login-action` before the scan step is enough when ojo runs as a binary on the runner.

## Network access and caching

A scan talks to:

| Host | When |
|---|---|
| `api.osv.dev` | Vulnerability lookups (`vuln`) |
| `api.deps.dev`, `cdn.cocoapods.org` | License lookups, unless `--no-license-lookup`; CocoaPods repository lookups |
| `www.cisa.gov` | `--kev`, cached in `~/.cache/ojo` for a day |
| The image's registry | `ojo image` |
| `tuf-repo-cdn.sigstore.dev` | `--scanners signature`, Sigstore's trust root, cached in `~/.sigstore` |
| `alas.aws.amazon.com`, `cdn.amazonlinux.com` | Amazon Linux images |

Everything else (secrets, misconfiguration, SAST, quality) runs offline. Caching `~/.cache/ojo` and `~/.sigstore` between jobs saves a few requests but isn't required.

### Offline and air-gapped runners

`ojo db update` downloads OSV's advisories into a local database, and `--offline` scans against it with no network requests, so no package names leave the network:

```console
$ ojo db update                         # language ecosystems, ~310 MB
$ ojo db update --ecosystems os         # add Debian, Ubuntu, Alpine, Red Hat, Rocky, Alma
$ ojo fs --offline --scanners vuln,secret .
```

On an air-gapped runner, run `ojo db update` on a connected machine and copy the database directory (`~/.cache/ojo/osv`, or `--db-dir`) over, or mirror OSV's `<ecosystem>/all.zip` files internally and run `ojo db update --mirror <url-or-directory>` on the runner. Set `offline: true` (and `db-dir:` if needed) in `.ojo.yaml` to make it the default. In CI, cache the database directory and refresh it on a schedule: ojo warns when data it used is more than a week old. See [`--offline`](../reference/cli.md#-offline).
