# Reviews and Quality Gate

ojo keeps triage decisions and the pass/fail policy in files you commit, so the whole team shares them and every change to them goes through code review.

- **`.ojo/reviews.yaml`** records what a person decided about each finding: it's safe here, a false positive, an accepted risk, or acknowledged.
- **`gate:` in `.ojo.yaml`** decides whether a scan passes: how many findings of each severity are allowed, whether hotspots must be reviewed, and whether only findings new since a baseline count.

## Fingerprints

Every finding has a stable `fingerprint`, shown in JSON output and as `partialFingerprints["ojo/v1"]` in SARIF:

- a code finding's is its rule, file and source line (whitespace folded), so it survives code being added above it or reformatted; identical lines in one file are told apart by order
- a vulnerability's is its ID, package and manifest, so a review survives a version bump that doesn't fix it

```console
$ ojo fs --scanners sast,secret -f json . | jq -r '.issues[] | "\(.fingerprint) \(.RuleID) \(.File):\(.Line)"'
8433aecc8d1571c7 php-hotspot-weak-random app/Color.php:12
```

## Recording reviews

```console
$ ojo review set 8433aecc8d1571c7 --status safe --comment "picks a UI color, not a secret"
$ ojo review set 1f0c92e4d8b3a516 --status accepted --comment "fixed by the 2.0 rewrite" --expires 2027-03-01
$ ojo review list
```

| Status | Meaning | Effect |
|---|---|---|
| `safe` | Reviewed; not a problem in this context (the usual outcome for a hotspot) | Suppressed |
| `false-positive` | The rule is wrong about this code | Suppressed |
| `accepted` | A real issue the team accepts for now; give it an `--expires` date | Suppressed |
| `acknowledged` | A real issue that stays reported, marked as reviewed | Kept, with a `review` field in JSON |

`--comment` is required. The reviewer defaults to `git config user.name`. Suppressed findings appear in SARIF as suppressions whose justification names the status, reviewer, date and comment, the same way `.ojoignore` and VEX suppressions do (pass `--sarif-omit-suppressed` for GitHub code scanning). A review past its `expires` date stops applying and ojo warns about it.

The file is plain YAML, so editing it by hand works too:

```yaml
reviews:
  - fingerprint: 8433aecc8d1571c7
    rule: php-hotspot-weak-random   # optional, for readers
    file: app/Color.php             # optional, for readers
    status: safe
    reviewer: Ana
    date: "2026-12-02"
    comment: picks a UI color, not a secret
```

Point at another file with `reviews:` in `.ojo.yaml` or `--reviews-file`.

## Quality gate

```yaml
# .ojo.yaml
gate:
  baseline: .ojo/baseline.json   # optional: only findings not in the baseline count
  max:                           # the most findings allowed per severity; a severity left out is unlimited
    critical: 0
    high: 0
    medium: 5
  categories: [vulnerability, bug, hotspot]   # optional: which categories count (default all)
  unreviewed-hotspots: 0         # hotspots without a review
```

With a gate configured, the gate decides the exit code: `1` when any condition fails, `0` otherwise. An explicit `--fail-on` (flag or `fail-on` in `.ojo.yaml`) still applies on top. The result is printed to stderr and included in JSON output as `gate`:

```console
$ ojo fs --scanners vuln,sast,secret --hotspots .
Quality gate failed (new findings only): high findings 1/0 FAILED, unreviewed hotspots 2/0 FAILED
```

Findings suppressed by `.ojoignore`, VEX or a review don't count. Categories are `vulnerability`, `bug`, `hotspot` and `code-smell` (see [SAST: Rule categories](scanner/sast.md#rule-categories)); vulnerability findings from `vuln` count as `vulnerability`.

### New code only

To adopt the gate on an existing codebase without fixing everything first, record what's there today and let the gate judge only what's new:

```console
$ ojo fs --scanners vuln,sast,secret --write-baseline .
Wrote 214 findings to the baseline .ojo/baseline.json
$ git add .ojo/baseline.json
```

From then on, with `gate.baseline` set, findings in the baseline are still reported but don't count toward the gate. Rewrite the baseline when you choose to accept the current state again.
