# Scanner: Secret

Scans configuration files, and source files for the precise rules, for hardcoded credentials using a regex + keyword + entropy rule engine.

Off by default — enable with `--scanners secret` (or combine: `--scanners vuln,secret`).

## How matching works

Each rule has:

- a **regex** the line must match
- optional **keywords** — if set, the line must contain one (case-insensitive) outside the matched value, keeping cheap generic rules fast and lower-noise. A keyword inside the value doesn't count: a base64 hash in a lockfile contains `aws` now and then, and a JSON key named completion_tokens isn't a credential
- an optional **minimum Shannon entropy** the matched text must clear, to filter out low-entropy false positives like `password = "changeme"`
- an optional **scope**: `all` runs the rule on source files too; the default, `config`, runs it on configuration files only

The heuristic rules (generic assignments, the AWS secret key, JSON Web Tokens) run on configuration files only. The rules that match a credential's own format (AWS access key IDs, GitHub, Slack, Google, Stripe and npm tokens, private keys, database URLs with a password, bcrypt hashes) have scope `all` and also check source files: `.php`, `.py`, `.js`/`.mjs`/`.cjs`/`.ts`/`.jsx`/`.tsx`, `.go`, `.java`, `.kt`, `.scala`, `.rb`, `.cs`, `.swift`, `.rs`, C/C++, `.sql`, shell scripts, Terraform/HCL, `.gradle`, `.vue`, `.html`, `.twig`, `.erb`, `.ipynb`, `.txt`, `.sample` and `.dist`. Minified `.min.js` files and test source files (by the naming conventions below) are skipped, since test code is full of fixture credentials.

Configuration files are matched by extension: `.env` (and `.env.*`), `.yaml`, `.yml`, `.json`, `.toml`, `.ini`, `.cfg`, `.conf`, `.properties`, `.xml`, `.pem`, `.key`, `.md`.

Matched by exact filename (case-insensitive): `Dockerfile`, `.npmrc`, `.pypirc`, `.netrc`, `.htpasswd`, `.git-credentials`, `.dockercfg`.

Files are also skipped if they're binary (null byte in the first 512 bytes) or larger than 5MB.

## Local development database URLs

`db-connection-string` skips a connection string whose password is a variable reference (`${DB_PASSWORD}`, `{{ .pw }}`, `%(pw)s`, `<password>`), and one that is plainly a local throwaway: the host is `localhost`, a loopback address or `host.docker.internal`, or a single-label service name such as `db` in a compose file, CI workflow, Markdown doc or `.example`/`.sample` file (in a Kubernetes or other deployment manifest that name is a production service, so it doesn't count), **and** the password equals the username or database name, or is a common default (`postgres`, `password`, `test`, `root`, `admin`, ...). Both conditions are required, so a strong password on `localhost`, or `root:root` on a routable host, is still reported. See `internal/secret/devdsn.go`.

## Placeholders, templates and documentation

The generic assignment rule (the noisiest, LOW severity) skips, in any file:

- placeholder values: the test-file markers below, plus `your`, `here`, `replace`, `xxx`, `todo`, `insert`, `enter`, a value that names itself (`password`, `secret`, `token`, `api_key`), and template references (`${VAR}`, `{{ .x }}`, Symfony's `%env(X)%`, `<value>`, `env(...)`, `process.env`)
- plain lowercase words with no digits, such as a JSON key named `completion_tokens` or `my-app-key`: names, not generated key material
- example and template files: `.example`, `.dist`, `.sample`, `.template`, `.tmpl` (`.env.example`, `config.yml.dist`)

`db-connection-string` and the generic rule also skip comment and docblock lines in source files, where connection strings are usually documentation examples. The rules for specific token formats still check comments: a real key that was commented out is still leaked.

## Test-file placeholder suppression

A match is suppressed (not reported) when **both** of these hold:

1. The file is recognizably a test file by naming/path convention — a `_test.go`, `.test.`, or `.spec.` basename, or a `test`, `tests`, `testdata`, `fixtures`, `__tests__`, or `mocks` path segment.
2. The matched text itself looks like a placeholder rather than a real credential — it contains a common marker word (`example`, `fake`, `dummy`, `changeme`, `sample`, `hunter2`, etc.), or has a run of 8+ identical or sequentially-ascending characters (like a hand-typed run of the alphabet, or eight zeros in a row) — the kind of pattern a human types by hand, which real generated secrets essentially never produce.

Both conditions are required. A real credential accidentally committed into a test file — one with no marker words and no hand-typed structure — is still reported. See `internal/secret/placeholder.go` for the exact rules.

The one exception that applies in any file: AWS's own documentation example credentials (`AKIAIOSFODNN7EXAMPLE` and its matching secret key) are never reported.

## Built-in rules (15)

| Rule | Severity |
|---|---|
| AWS Access Key ID | CRITICAL |
| AWS Secret Access Key (keyword+entropy gated) | CRITICAL |
| GitHub Personal Access Token | CRITICAL |
| GitHub Fine-Grained PAT | CRITICAL |
| Private Key (`-----BEGIN ... PRIVATE KEY-----`) | CRITICAL |
| Stripe Live API Key | CRITICAL |
| Slack Token | HIGH |
| Google API Key | HIGH |
| Twilio API Key | HIGH |
| npm Access Token | HIGH |
| Database connection string with embedded password | HIGH |
| Slack Webhook URL | MEDIUM |
| JSON Web Token | MEDIUM |
| Hardcoded bcrypt password hash (`$2a$`/`$2b$`/`$2y$`) | MEDIUM |
| Generic secret/password/token assignment (keyword+entropy gated, highest false-positive risk) | LOW |

Rules are embedded in the binary (`internal/secret/default_rules.yaml`) — nothing to download or sync. Issues carry CWE IDs (e.g. CWE-798) in every output format.

## Custom rules (`--secret-rules-file`)

Add your own rules in a YAML file with the same shape as the built-in set, and pass it with `--secret-rules-file`. They run alongside the built-in rules whenever `secret` is in `--scanners`:

```yaml
rules:
  - id: acme-internal-token
    description: ACME internal service token
    regex: 'acme_[a-z0-9]{32}'
    keywords: [acme_]     # optional
    minEntropy: 3.5       # optional
    severity: HIGH
    scope: all            # optional: also check source files (default: config files only)
```

```console
$ ojo fs --scanners secret --secret-rules-file ci/secret-rules.yaml .
```

A regex with a named group `(?P<secret>...)` reports that group as the secret, for rules that need context around it; the built-in AWS secret key rule uses one to match only a whole 40-character run, not a slice of a longer hash. A custom rule `id` that collides with a built-in one is a load error. Custom rules add to the built-in set; there's no way to disable a built-in rule other than suppressing its findings.

## Git history (`--secret-git-history`)

By default only the working tree is scanned. Add `--secret-git-history` to also scan `git log -p` on the current branch, so a secret that was committed and later removed is still caught:

```console
$ ojo fs --scanners secret --secret-git-history .
```

`path` must be a git repository and `git` must be on `PATH`. Only the checked-out branch's history is read (not every ref), and a secret is reported once per commit that added it, without deduplication — so it can be slow and noisy on a long history.

## Suppressing findings

Acknowledge a known false positive or accepted risk in [`.ojoignore`](../configuration.md#risk-acceptance-ojoignore), by rule ID and path glob, or record a decision about one finding with [`ojo review`](../review.md). A [quality gate baseline](../review.md#new-code-only) lets existing findings through while new ones fail the build.

## What it doesn't do (yet)

- **Source files get only the format-specific rules** (AWS key IDs, GitHub/Slack/Google/Stripe/npm tokens, private keys, database URLs, bcrypt hashes); the heuristic generic-assignment, AWS secret key and JWT rules run on configuration files only. The [SAST scanner](sast.md)'s `*-hardcoded-secret` rules cover literals assigned to secret-named variables in source.
- **Git history scanning is current-branch only**, with no deduplication across commits.
- **No live verification** of whether a matched credential is still valid.

See [Roadmap & Limitations](../../roadmap.md).
