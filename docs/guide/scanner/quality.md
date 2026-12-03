# Scanner: Code Quality

> Rule counts and behavior below reflect the current `main` branch, which moves faster than tagged releases. See [GitHub Releases](https://github.com/colibrisec/ojo/releases) for what's actually included in the version you're running.

Maintainability smells, not vulnerabilities: cyclomatic complexity, function length, nesting depth, parameter count, cross-file duplicate code, generic exceptions, duplicated string literals, unused local variables, and tracked TODO/FIXME comments. Covers Go, Python, JavaScript/TypeScript, PHP, Ruby, and Java. Every finding has category `code-smell`.

Generated and minified files are skipped: anything under `dist/`, `build/`, `coverage/`, `.next/`, `.nuxt/` or `bower_components/`, `*.min.*` and `*.bundle.*` files, and files with a line over 1,000 characters.

Off by default — enable with `--scanners quality`.

This is a genuinely different problem shape from the [SAST scanner](sast.md) and is architecturally independent of it — no shared taint-tracking or query infrastructure, just its own small per-language "what counts as a function" node-type sets.

## Rules

| Rule | Severity | Threshold | Detects |
|---|---|---|---|
| `quality-cyclomatic-complexity` | MEDIUM | 10 | McCabe complexity (1 + one per decision point) over threshold |
| `quality-function-length` | LOW | 100 lines | A function/method/lambda/closure spanning more lines than that |
| `quality-nesting-depth` | LOW | 4 | Nested control-flow blocks (if/for/while/switch/try) deeper than that |
| `quality-parameter-count` | LOW | 5 | A function/method taking more parameters than that |
| `quality-duplicate-code` | MEDIUM | 10 significant lines, ≥100 non-whitespace chars | A block of code that also appears elsewhere in the scanned tree, reported once at its first occurrence with the other locations listed |
| `quality-generic-exception` | LOW | n/a | Catching or throwing a generic exception: Java `catch (Exception/Throwable/RuntimeException/Error)`, `throw new Exception(...)`, `throws Exception`; PHP `catch (\Exception/\Throwable)`, `throw new \Exception`; Python bare `except:`, `except Exception/BaseException`, `raise Exception`; Ruby `rescue Exception`, `raise Exception` (SonarQube S112/S2221) |
| `quality-duplicated-literal` | LOW | 3 uses, 5+ chars (10+ in JS/TS) | The same string literal repeated in one file, reported once at its first use (S1192). Imports, annotations, docstrings, struct tags and JSX attribute values aren't counted |
| `quality-unused-variable` | LOW | n/a | A function's local variable that's assigned but never read (S1481), in Python, JS/TS, PHP, Ruby and Java (Go's compiler already rejects them). In PHP this includes `foreach` keys and values, `list()`/`[...]` destructuring and closure `use (...)` variables; `compact('a', 'b')` counts as reading `$a` and `$b`. Names starting with `_` are skipped, as are functions that read variables by name (`locals()`, `extract()`, `compact($dynamic)`, `$$`, `binding`, `eval`) |
| `quality-todo-comment` | INFO | n/a | A comment containing `TODO`/`FIXME`/`HACK`/`XXX` (SonarQube's own S1135/S1134, generalized to the four markers real codebases actually use), one finding per marked line, reported on that line rather than where a docblock starts |

The thresholds in the table are defaults. Override any of them in `.ojo.yaml` (a key you leave out keeps its default):

```yaml
quality:
  max-function-lines: 80
  max-parameters: 6
  max-nesting-depth: 4
  max-complexity: 15
  min-duplicate-lines: 10
```

A function is flagged when it goes over a `max-*` value; a duplicate block must span at least `min-duplicate-lines` significant lines. Values must be positive, and an unknown key is an error.

## The four AST metrics

For every function/method/lambda/closure found (the same "what counts as a function" boundary — Go's `*ast.FuncDecl`/`*ast.FuncLit`; Python's `function_definition`/`lambda`; JS/TS's `function_declaration`/`function_expression`/`arrow_function`/`method_definition`/generators; PHP's `function_definition`/`method_declaration`/`anonymous_function`/`arrow_function`; Ruby's `method`/`singleton_method`/`lambda`/`block`; Java's `method_declaration`/`constructor_declaration`/`lambda_expression`), ojo computes:

- **Length**: line span of the whole function node.
- **Parameter count**: `NamedChildCount()` of the parameter list — verified directly that tree-sitter's named/anonymous distinction already excludes punctuation (`(`, `,`, `)`) for all five tree-sitter-backed languages, so no per-language parameter-node-type enumeration was needed.
- **Nesting depth**: max depth of nested block-level control constructs (if/for/while/switch/try) — independent of complexity: ten sibling `if`s is high complexity but nesting depth 1; one `if` inside a `for` inside an `if` is depth 3 regardless of how many total branches exist.
- **Cyclomatic complexity**: McCabe's `1 + decision points`, counted per language against a verified node-type table (see "Honest ceiling" below for exactly what counts and what doesn't).

## Duplicate code detection

Deliberately **line-based, not token/AST-based** — a "least effort, still correct" choice specific to this one metric: duplication detection doesn't need language-aware parsing (both PMD's CPD and jscpd support plain lexical modes), and a line-based approach is language-agnostic for free, one algorithm for all six languages instead of six per-language token-stream extractors.

Algorithm: normalize each file to its non-blank, whitespace-trimmed lines (keeping a mapping back to real line numbers); slide a 10-line window (`min-duplicate-lines`) across every file, hashing each window; group by hash across the whole scanned tree. A hash with 2+ occurrences is a duplicate — each match is then *extended* forward line-by-line as far as every occurrence keeps matching in lock-step, so what's reported is the actual full duplicate block, not just the minimum window. Windows below 100 non-whitespace characters are skipped (filters trivial matches like runs of `}` and import lists). Groups are processed in source order, so a long duplicate is reported once from its first line at full length and its overlapping windows are skipped. Each duplicated block is one finding, at its first occurrence, naming every other copy.

## Tracked comments (TODO/FIXME/HACK/XXX)

Matched against real *comment* node text only, not a raw regex over the whole file — a string literal or identifier that happens to contain one of these words is never flagged, verified per language rather than assumed: Python/JS/TS/TSX/PHP/Ruby all use a single `comment` node type for both `//`-style and block comments; Java is the one language that splits this into two node types (`line_comment`/`block_comment`), confirmed by dumping a real parse tree before writing the check. Go uses `go/parser`'s own `ast.File.Comments`. Matching is case-insensitive (`// todo:` is exactly as common in real code as `// TODO:`) with a word boundary on both sides, so `hackathon` doesn't match `HACK`. Severity is INFO — this is a tracking rule, not a defect report, same as Sonar's own default severity for S1135/S1134.

## Honest ceiling

- **Cyclomatic complexity's decision-point table is the common/core branch constructs, not exhaustive.** Verified directly against each grammar (same discipline as every SAST rule) before writing any code, but scoped to what's common: `if`/`elif`/`for`/`while`/`switch`-`case`/`catch`/ternary/`&&`/`||` and their per-language equivalents. **Not counted**: Python `match` statements (3.10+), JS `for-in`/`for-of`/`do-while`, Java enhanced-`for`, Ruby `unless`/`until`, PHP `match` expressions. Code using these constructs will show a slightly lower complexity than it should — a real, documented gap, not a claim of exhaustive coverage. Add them if they turn out to matter in practice.
- **`&&`/`||` detection requires an operator-field check, not a type-name match**, in JS/PHP/Ruby/Java: all four grammars overload one node type (`binary_expression`/`binary`) for logical operators *and* arithmetic/comparison — `a + b`, `a > b`, and `a && b` all parse to the same node type. Only Python has a dedicated `boolean_operator` node type distinct from comparison/arithmetic, so it needed no such filter.
- **Java's `switch_label` needs a text check, not a type-name match**: unlike JS's distinct `switch_case`/`switch_default` node types, Java's grammar wraps both `case X:` and `default:` in the same `switch_label` node — disambiguated by checking whether the node's text starts with `case`.
- **A Ruby method with an empty body has no body node at all** — `def f(x)\nend` doesn't construct a `body_statement` node the way a non-empty body does. Handled by treating a missing body as zero decision points/nesting rather than crashing; the function's own span is still used for length. Verified directly (an early version of the fixture used to design this caught it).
- **Parameter counting is best-effort for single-argument lambdas without parentheses** (e.g. Ruby's `->(x) { x }` parses fine, but some grammars' single-unparenthesized-parameter forms may not expose the same `parameters` field shape) — low practical impact, since undercounting a 1-parameter lambda to 0 never crosses the 5-parameter threshold anyway.
- **Duplicate detection is textual, not semantic.** Renaming a variable, reordering independent statements, or reformatting breaks the match — this finds copy-paste duplicates, not refactoring opportunities a human reviewer would recognize as "the same logic." That's the deliberate tradeoff for staying language-agnostic and dependency-free; a genuine semantic-clone detector is a different, much larger feature.
- **GitLab Code Quality** needs opting in: `-g/--gitlab` only runs this scanner and writes `gl-code-quality-report.json` when `quality` is in `--scanners` or `.ojo.yaml` (see [CLI Reference](../../reference/cli.md#-g-gitlab)).
- **Magic-number detection (SonarQube's S109) was considered for this round and deliberately declined, not silently skipped.** Even Sonar's own S109 is widely disabled in real projects because the noise-to-signal ratio is bad without careful scoping: loop bounds, array indices, and HTTP status codes are all "magic numbers" by the literal rule definition but aren't bugs, and getting the exclusion list right (declaration-initializer values, loop headers, index expressions) needs its own accuracy-focused pass across five different grammars' expression shapes — the same bar every SAST rule in this codebase is held to before shipping. Unused-variable/import detection has the same story for a different reason: it needs real scope resolution (which names are declared vs. referenced, without false-positiving on shadowing or per-language "intentionally unused" conventions like Python's `_`) rather than the syntax-only pattern matching every check in this file relies on, and Go's compiler already rejects unused locals at build time regardless. Both are real candidates for a future round once scoped properly — not ruled out, just not rushed.
