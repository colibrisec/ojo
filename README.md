# ojo

[![ojo-scanner](https://snapcraft.io/ojo-scanner/badge.svg)](https://snapcraft.io/ojo-scanner)
[![ojo-scanner](https://snapcraft.io/ojo-scanner/trending.svg?name=0)](https://snapcraft.io/ojo-scanner)
[![release](https://github.com/colibrisec/ojo/actions/workflows/release.yml/badge.svg)](https://github.com/colibrisec/ojo/actions/workflows/release.yml)
[![ci](https://github.com/colibrisec/ojo/actions/workflows/ci.yml/badge.svg)](https://github.com/colibrisec/ojo/actions/workflows/ci.yml)
[![security](https://github.com/colibrisec/ojo/actions/workflows/security.yml/badge.svg)](https://github.com/colibrisec/ojo/actions/workflows/security.yml)
[![Go Coverage](https://github.com/colibrisec/ojo/wiki/coverage.svg)](https://raw.githack.com/wiki/colibrisec/ojo/coverage.html)

ojo is an open source security scanner for dependencies, secrets, misconfiguration, and code — a single self-contained Go binary, no daemon, no local database to sync.

```console
$ ojo fs .                    # dependency vulnerabilities in a repo
$ ojo image python:3.14-slim  # OS and language package vulnerabilities in a container image
$ ojo vm ami-0abc1234def567890  # packages on a VM disk image, AMI or EBS snapshot
$ ojo sbom bom.cdx.json       # vulnerabilities in the packages a CycloneDX or SPDX SBOM lists
```

## Installation

```console
$ brew tap colibrisec/tap && brew install colibrisec/tap/ojo      # macOS
$ sudo apt install ./ojo_X.Y.Z_linux_amd64.deb                    # Debian/Ubuntu
$ sudo dnf install ojo_X.Y.Z_linux_amd64.rpm                      # Fedora/RHEL
$ sudo snap install ojo-scanner                                   # Linux (Snap; command is ojo-scanner)
$ yay -S ojo-bin                                                  # Arch Linux (AUR; or `ojo` to build from source)
$ winget install colibrisec.ojo                                   # Windows
$ docker run --rm ghcr.io/colibrisec/ojo:latest fs --help         # Container
$ go install github.com/colibrisec/ojo@latest                     # go install
```

Prebuilt binaries (Linux/macOS/Windows, amd64+arm64) and checksums are on the [Releases page](https://github.com/colibrisec/ojo/releases). Full install instructions, including MSI/deb/rpm download URLs, AUR packages, and Snap confinement caveats, are in [`docs/getting-started/installation.md`](docs/getting-started/installation.md).

## Documentation

Full docs (installation, per-scanner guides, CLI reference, coverage matrix, and an honest list of current limitations) live in **[`docs/`](docs/index.md)**, built with MkDocs Material — build and browse them locally:

```console
$ pip install -r docs-requirements.txt
$ mkdocs serve
```

## Scanners

| Scanner | What it finds | Runs by default |
|---|---|---|
| Vulnerability | Known CVEs in dependency manifests (eleven ecosystems, see [Coverage](docs/reference/coverage.md)) plus OS packages (Alpine, Debian, Ubuntu, RHEL/UBI, Rocky Linux, AlmaLinux, Amazon Linux) and language packages in container images and virtual machines, via [OSV.dev](https://osv.dev) and Amazon's advisories | ✅ |
| Secret | Hardcoded credentials, API keys, tokens, private keys | Opt-in (`--scanners secret`) |
| Misconfiguration | Security misconfigurations in Dockerfiles, Kubernetes manifests (including Helm charts and Kustomize overlays), Terraform (AWS/Azure/GCP), CloudFormation, GitHub Actions workflows, MCP server configs, Claude Code skill definitions, and Android APK manifests | Opt-in (`--scanners misconfig`) |
| SAST | Injection, XSS, weak crypto, and other source-level issues in Go (`go/ast`-based), Python, JavaScript/TypeScript, PHP, Ruby, and Java (tree-sitter-based), with cross-file taint tracking and optional security hotspots | Opt-in (`--scanners sast`) |
| Code quality | Maintainability smells: complexity, function length, nesting depth, parameter count, duplicate code, generic exceptions, duplicated literals, unused variables, TODO/FIXME comments | Opt-in (`--scanners quality`) |
| License | Dependency licenses checked against an allow or deny list in `.ojo.yaml` | Opt-in (`--scanners license`) |

Output is a table by default; `-f json`, `-f sarif`, `-f sbom` (CycloneDX, with package licenses), `-f spdx` (SPDX 2.3), and `-f vex` (OpenVEX) are available on every command, and `ojo fs -g` writes GitLab security reports. Findings can be suppressed with a `.ojoignore` file or an OpenVEX document (`--vex-file`), and flagged against CISA's Known Exploited Vulnerabilities catalog with `--kev`. Triage decisions and a pass/fail quality gate live in files you commit (`ojo review`, `gate:` in `.ojo.yaml`), and `ojo db update` plus `--offline` scan without network access.

## Building from source

Requires Go 1.26.5+.

```console
$ git clone https://github.com/colibrisec/ojo.git && cd ojo
$ go build -o ojo .
```

## Status

ojo is young — see [Roadmap & Limitations](docs/roadmap.md) for what isn't supported yet (Kubernetes cluster scanning, a custom policy language, and more).

## License

[GPL-2.0](LICENSE)
