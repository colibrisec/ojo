# Configuration

ojo is configured through CLI flags, with an optional `.ojo.yaml` file for repo-wide defaults.

## Config file (`.ojo.yaml`)

Drop a `.ojo.yaml` in the directory you run ojo from to set defaults without repeating flags every invocation:

```yaml
scanners: vuln,secret,misconfig,sast
format: sarif
fail-on: high
```

| Key | Mirrors | Applies to |
|---|---|---|
| `scanners` | `--scanners` | `ojo fs` only |
| `format` | `-f`/`--format` | every command |
| `fail-on` | `--fail-on` | every command |
| `severity` | `--severity` | every command; a list such as `[critical, high]`, see [Filtering by severity](#filtering-by-severity) |
| `quality` | — | `ojo fs`; the quality scanner's thresholds, see [Code Quality](scanner/quality.md#rules) |
| `license` | — | every command; the license scanner's policy, see [License](scanner/license.md#policy) |
| `reviews` | `--reviews-file` | every command; where review decisions are kept (default `.ojo/reviews.yaml`), see [Reviews and Quality Gate](review.md) |
| `gate` | — | every command; the quality gate that decides the exit code, see [Reviews and Quality Gate](review.md#quality-gate) |
| `hotspots` | `--hotspots` | `ojo fs`; also report [security hotspots](scanner/sast.md#security-hotspots) with `sast` |
| `offline` | `--offline` | every command; scan against the local database from `ojo db update` |
| `db-dir` | `--db-dir` | every command; where that database is |

**Precedence:** an explicit flag always wins, then the config file, then the built-in default (`vuln` / `table`).

ojo looks for `.ojo.yaml` in the current directory by default. Point it elsewhere with `--config`:

```console
$ ojo fs --config ci/.ojo.yaml .
```

A missing default `.ojo.yaml` is not an error — it just means no overrides. An explicit `--config path` that doesn't exist *is* an error (almost certainly a typo), and so is an unrecognized key in the file.

## Filtering by severity

`--severity` limits the report to the severities you list, comma-separated:

```console
$ ojo fs --scanners vuln,sast --severity critical .        # only CRITICAL
$ ojo image --severity critical,high ubuntu:24.04          # CRITICAL and HIGH
```

Accepted values are `critical`, `high`, `medium`, `low`, `info` and `unknown` (case doesn't matter; `moderate` counts as `medium`). `unknown` selects findings with no severity. In `.ojo.yaml`, use a list:

```yaml
severity: [critical, high]
```

Filtered-out findings are dropped before anything else runs, so they don't appear in any output format and don't count toward `--fail-on` or the [quality gate](review.md#quality-gate). To keep the full report but fail only on serious findings, use `--fail-on` instead.

## Risk acceptance (`.ojoignore`)

Drop a `.ojoignore` in the directory you run ojo from to suppress specific findings/issues — accepted risk, false positives, whatever the reason — without editing scanner code:

```
# <id> <path-glob>  # reason (expires: YYYY-MM-DD)
CVE-2022-28346  requirements.txt              # accepted risk, reviewed by security (expires: 2026-12-31)
go-sql-injection  internal/legacy/*.go        # false positive, parameterized via a wrapper
```

- **`id`** matches a vulnerability's ID or any alias (so a `GHSA-...`/`PYSEC-...` alias works too), or an Issue's rule ID (`go-sql-injection`, `aws-access-key-id`, etc.) — exactly.
- **`path-glob`** is matched against the finding/issue's path relative to the scan root (`*` spans one path segment, doesn't cross `/`).
- **`# reason`** is required — an entry with no reason is a load error, same policy as an unrecognized `.ojo.yaml` key.
- **`(expires: YYYY-MM-DD)`** at the end of the reason is optional. Past that date the entry just stops suppressing (the finding reappears) rather than erroring the scan.

ojo looks for `.ojoignore` in the current directory by default. Point it elsewhere with `--ignore-file`:

```console
$ ojo fs --ignore-file ci/.ojoignore .
```

A missing default `.ojoignore` is not an error. An explicit `--ignore-file path` that doesn't exist, or a malformed line, is.

**Suppressed results are omitted from `table`/`json`/`vex`/GitLab output entirely** — they don't count toward the exit code either. `-f sarif` is the exception: suppressed results stay in the output as native SARIF `suppressions` (`kind: external`, your reason as `justification`), so tools that understand SARIF suppressions can still show them as accepted rather than hiding the audit trail. GitHub code scanning does **not** use SARIF suppressions, so suppressed results stay open as alerts in the Security tab; pass `--sarif-omit-suppressed` when uploading to GitHub to leave them out of the SARIF (their alerts then close on the next scan).

## `--scanners`

`ojo fs` only. Comma-separated list of scanners to run.

```console
$ ojo fs --scanners vuln,secret,misconfig,sast,quality .
```

| Value | Scanner | Runs by default? |
|---|---|---|
| `vuln` | [Vulnerability](scanner/vulnerability.md) | ✅ |
| `secret` | [Secret](scanner/secret.md) | ❌ |
| `misconfig` | [Misconfiguration](scanner/misconfiguration.md) | ❌ |
| `sast` | [SAST](scanner/sast.md) | ❌ |
| `quality` | [Code Quality](scanner/quality.md) | ❌ |
| `license` | [License](scanner/license.md) | ❌ |

Default: `vuln`. An unknown value is an error. `-g`/`--gitlab` overrides this and runs `vuln,secret,misconfig,sast`, plus `quality` if you asked for it. `ojo image` takes `vuln`, `license`, `secret` and `signature`, `ojo vm` takes `vuln`, `license` and `secret`, and `ojo sbom` takes `vuln` and `license`; none of them read `scanners` from `.ojo.yaml`.

## `-f` / `--format`

Every command.

| Value | Output |
|---|---|
| `table` (default) | Box-drawn human-readable table |
| `json` | Machine-readable, for piping into other tools |
| `sbom` | CycloneDX SBOM, spec 1.7 unless `--cyclonedx-version` says otherwise (see [SBOM](sbom.md)), including package licenses — skips vulnerability scanning entirely |
| `spdx` | [SPDX](https://spdx.dev) 2.3 JSON SBOM of the same packages (validated against the official schema) — skips vulnerability scanning entirely |
| `sarif` | [SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/) 2.1.0, for `github/codeql-action/upload-sarif` and similar tooling (validated against the official schema) |
| `vex` | [OpenVEX](https://openvex.dev) document for the vulnerability findings (see [CLI Reference: VEX](../reference/cli.md#vex-f-vex-vex-file)) |

```console
$ ojo fs -f sarif . > results.sarif
```

A minimal example CI step to surface findings in GitHub's Security tab:

```yaml
- run: ojo fs -f sarif . > results.sarif || true  # ojo exits 1 on findings; capture the file first
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

`secret`, `misconfig`, and built-in `sast` issues carry their CWE IDs where one applies: appended to the rule in `table` output, a `cwes` array in `json`, a `cwe` result property (and the rule's help link) in `sarif`, and `cwe` identifiers in the GitLab reports. Custom SAST rules and `quality` issues have none.

Progress lines (`Running vuln scan...`, `Pulling and scanning image layers...`) go to stderr, so redirecting stdout to a file captures only the report.

## Color

Table output is colored automatically when stdout is an interactive terminal, and suppressed automatically when piped/redirected (so CI logs stay clean). Force it off explicitly by setting `NO_COLOR` to any non-empty value.

```console
$ NO_COLOR=1 ojo fs .
```

## Exit codes

See [Exit Codes](../reference/exit-codes.md) — this is what CI pipelines actually gate on.
