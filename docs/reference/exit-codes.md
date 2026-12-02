# Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan completed, and nothing was found at or above `--fail-on` (default `any`: nothing found at all) |
| `1` | Scan completed, and at least one vulnerability or issue was found at or above `--fail-on` — **or** the scan failed to run (bad flag, network error pulling an image, OSV.dev unreachable, etc.) |

ojo doesn't currently distinguish "found problems" from "scan itself failed" with different exit codes — both are `1`. This is the standard convention for wiring a scanner into CI as a gate (see [CI Setup](../guide/ci.md)):

```console
$ ojo fs . && echo "no findings, proceed"
$ ojo fs . || echo "findings (or a scan error) — check output"
```

Findings suppressed by `.ojoignore` or a `--vex-file` don't count toward the exit code, and neither does a `--kev` annotation. `-f sbom` never runs a scan, so it exits `0` unless something fails.

With a [quality gate](../guide/review.md#quality-gate) configured, the gate decides instead: `1` when any of its conditions fails, and also when an explicit `--fail-on` threshold is met.

## Failing only on serious findings

`--fail-on` (or `fail-on` in `.ojo.yaml`) sets the lowest severity that fails the run. Everything is still reported; only the exit code changes:

```console
$ ojo fs --scanners vuln,secret,misconfig --fail-on high .   # exit 1 only on HIGH or CRITICAL
$ ojo fs --fail-on none -f sarif . > ojo.sarif              # report only, never fail
```

Levels, from strictest to loosest: `any` (default), `info`, `low`, `medium`, `high`, `critical`, `none`. A vulnerability counts at its worst advisory's severity. One with no severity at all counts only at `any`, so `--fail-on low` and above let it through. See [`--fail-on`](cli.md#-fail-on).
