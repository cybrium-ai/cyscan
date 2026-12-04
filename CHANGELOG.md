# Changelog

All notable changes to cyscan are documented here.

## [1.2.3] — 2026-12-03

### Fixed — provider secret-rule false-positive gate

The ~295 `CBR-SEC-*` provider secret rules are raw regexes run line-by-line
with no credential validation — so they fired on lockfile integrity
hashes, embedded base64, minified identifiers, and git SHAs. Tightening
individual rules (as 1.2.2 did for the Okta and Sourcegraph patterns) is
whack-a-mole: a tightened pattern still matches a base64 blob that happens
to contain its anchor word.

Measured on a large polyglot Rust/TypeScript/Terraform repo, *after* the
1.2.2 regex tightening: **8,170 secret findings → 3** (Okta 7,951 → 0,
Sourcegraph 215 → 0), with the real Rust findings untouched.

- New shared gate in `matcher::entropy::secret_is_false_positive`, applied
  to `CBR-SEC-*` matches in the regex matcher. A match is dropped when
  **(a)** a base64/hex body character sits flush against either edge of
  the matched span — the "secret" is a slice of a longer contiguous blob
  (integrity hash, embedded binary, git SHA, minified identifier), not a
  delimited credential — or **(b)** the captured value is structurally a
  UUID or a pure-hex digest (MD5/SHA-1/SHA-256 length).
- Deliberately tight: a bounded, quote/assignment/whitespace-delimited
  provider token is never dropped. Non-secret rules are unaffected.

## [1.2.2] — 2026-11-16

### Changed — rule pack quality pass (1,810 → 1,548 rules)

Measured on a 282k-line Python backend: 1,347 findings (1,068 high) in
1.2.1 → 299 findings (26 high) in 1.2.2. On a TypeScript frontend:
915 (873 high) → 135 (16 high).

- **Severity recalibrated** for 741 rules imported from pattern-rule sets.
  Their severity had been collapsed to high/critical on import; it now
  follows the original rule (error → high, warning → medium, info → low).
  Rules whose original form had context clauses the import dropped are
  capped at medium. Non-security rules (best practice, correctness,
  maintainability) are `info`.
- **Removed 239 rules that could not work as written**: 170 non-security
  rules whose context clauses were lost on import, 32 rule-authoring lint
  rules that fired on any YAML file, 30 "missing parameter" AI-SDK rules that
  fired on every SDK call, and 7 others. Removed 26 byte-identical duplicate
  rule files that double-reported findings.
- **Tightened** the noisiest remaining rules: shell-wildcard, reverse
  tabnabbing, Okta token, Sourcegraph token (no longer matches any 40-hex
  string), MongoDB URI (ignores interpolated templates), `eval` /
  `setTimeout` (string argument required), `alert` / `prompt` / `confirm`,
  AngularJS open redirect, GCP public storage, mutable GitHub Action refs.
- **Path-scoped** AI-assistant config and hook rules to config and hook
  files, and the `.env` secret rule to `.env` files.

### Added

- `CBR-PY-JWT-VERIFY-DISABLED`, `CBR-PY-SQLI-FORMATTED-QUERY`,
  `CBR-PY-XML-UNSAFE-PARSE`.
- `CBR-PY-SUBPROCESS-SHELL-TRUE` and `CBR-PY-REQUESTS-VERIFY-FALSE` now match
  when the keyword argument sits on its own line of a multi-line call.
- Integration test `fixture_scan_reports_runtime_recall_set`.

## [1.2.1] — 2026-11-16

### Fixed — default-pack false positives cut ~95-98%

Engine-level fix; no per-rule editing.

- **Pattern specificity gate.** A Semgrep-style `pattern:` lowered to a line
  regex is skipped when it has no literal anchor, when its only anchor is a
  common keyword (`return`, `raise`), or when it is a bare member access.
  Hand-written `regex:` rules and tree-sitter `query:` rules are never gated.
  81 rules that could only match noise no longer fire.
- **Entropy secret detector.** Generic high-entropy strings are reported only
  next to a secret-suggestive key name; the string-prefix-as-key bug is fixed.
  Provider-shaped secrets stay covered by the dedicated secret rules.
- **Default path exclusions.** Vendored, generated and cache directories,
  minified bundles, source maps and lockfiles are skipped. `cyscan supply`
  reads lockfiles through its own path and is unaffected.

Measured on a 6.2 MB Python tree: 5,224 findings before, 96 after. All
fixture-asserted detections still fire.

## [1.2.0] — 2026-07-28

### Added — Android APK scanning (`cyscan app *.apk`)

`cyscan app` now scans Android `.apk` packages, closing the gap where the
CLI help advertised `.apk` but the scanner rejected it with
"Unsupported file type."

The APK scanner decodes the binary `AndroidManifest.xml` (pure-Rust AXML
decode — no Android SDK or Java runtime required) and audits:

- **Debuggable flag** (`android:debuggable`) — critical in release builds
- **Application backup** (`android:allowBackup`, defaults-on aware)
- **Cleartext traffic** (`android:usesCleartextTraffic` / network security config)
- **Minimum SDK version** — flags pre-Android-8 support
- **Exported components** without a guarding permission (activity / service /
  receiver / provider)
- **Dangerous permissions** inventory
- **Code signing scheme** — v1 (JAR) vs v2/v3 (APK Signing Block); flags
  unsigned and v1-only (Janus, CVE-2017-13156)
- **Hardcoded secrets** in bundled text resources/assets

Emits the same `AppReport` shape (`app_type: "apk"`) as the iOS/macOS
scanners, so `--format json` and the platform runner are unchanged.

## [1.1.0] — 2026-05-03

### Added — Kubernetes precision + path-glob rule scoping

Two complementary primitives that let rule authors target specific
file types or path patterns without resorting to over-broad
`languages: ['yaml']` rules.

#### `Lang::Kubernetes` — content-sniffing pseudo-language

YAML files whose head contains both `apiVersion:` and `kind:` are
reclassified as `Kubernetes` at scan time. Rules opt in via
`languages: ['kubernetes']` and only fire on actual K8s manifests —
not on GitHub Actions workflows, Helm chart `values.yaml`, kustomize
patches, ansible playbooks, or any other YAML that happens to share
the file extension.

```yaml
languages: ['kubernetes']
regex: |
  (?i)(?:password|secret|token|api_key|credentials)\s*:\s*\S+
```

Detection happens in `Lang::refine_with_content`, called from the
scanner immediately after `Lang::from_path`. Multi-document YAML
streams (`---` separators) are handled by inspecting the first 4 KB.
Cheap — one regex pass per file.

#### `paths:` filter on the Rule schema

```yaml
languages: ['terraform']
paths:
  include: ["**/cloud/**", "**/prod/**"]
  exclude: ["**/test/**", "**/fixtures/**"]
```

Globs use `globset` syntax (transitively a dep, now pinned directly).
Empty `include` matches everything; `exclude` always overrides. Bad
globs warn but don't disable the rule pack.

Filtering happens in `matcher::run_rules` before per-file dispatch —
zero overhead when the rule has no `paths:` block (the common case).

#### Restored: `kubernetes/k8s-configmap-sensitive.yml`

Deleted in v1.0.1 because there was no way to scope it to actual
K8s manifests. Restored with `languages: ['kubernetes']` — fires on
`secret:` / `password:` / `token:` keys in real ConfigMap manifests,
silent on workflow YAML.

### Validation

- **cydeep regression**: 0 findings (matches v1.0.1)
- **Synthetic K8s ConfigMap with `password:` / `secret:` keys**: 6 findings, all legitimate hardcoded credentials
- **GitHub Actions workflow with `${{ secrets.MY_SECRET }}`**: 0 findings (correctly classified as plain YAML)

10 new unit tests (6 K8s detection cases + 4 path-glob cases),
2 new integration tests (`k8s_rule_fires_on_manifest_but_not_on_github_workflow`,
`paths_include_filter_scopes_rule_to_glob`).

87/87 unit + 44/44 integration tests pass. 0 cargo audit advisories.

## [1.0.1] — 2026-05-03

### Fixed — false-positive elimination

The `regex:` vs `pattern:` distinction was being ignored at the matcher
level: every rule's primary pattern went through `semgrep_to_regex`,
which is correct for semgrep-flavour patterns but **destroys real
regexes**. The conversion aggressively escapes `(`, `)`, `[`, `]`,
`{`, `}`, `?` — so a pattern like `(?i)(?:bitbucket)...([a-z0-9]{32})`
became `\(\?i\)\(\?:bitbucket\)...\(\[a-z0-9\]\{32\}\)`. The mangled
regex still compiled and still matched something — typically a single
backslash character — so every gitleaks-derived rule fired on every
line of every file containing a backslash.

Concrete repro: scanning a 200-LoC Rust project produced 1,847
"secret" findings, every one a false positive on `eprintln!` /
format-string lines.

#### `src/matcher/regex.rs` — split `regex:` from `pattern:`

`regex:` field now passes through verbatim; only `pattern:` (semgrep
flavour) goes through `semgrep_to_regex`. Comment block in
`match_rule` documents the rationale so the next contributor doesn't
re-introduce the bug.

#### Rule pack — switched 678 rules from `pattern:` to `regex:`

- All 189 `sec-gl-*.yml` (gitleaks-derived secret rules)
- 489 other rules across `terraform/`, `cloudformation/`, `arm/`,
  `bash/`, `c/`, `csharp/`, `docker/`, `kubernetes/`, etc. that had
  real-regex syntax stuffed under the `pattern:` field

A rule was renamed when its body contained any of: regex character
classes (`\w`, `\s`, `\d`, `\b`), grouped flags / non-capturing
groups (`(?i)`, `(?m)`, `(?:...)`), or character ranges (`[a-z0-9]`).

#### Removed 9 unsalvageable stub rules

- `gene-changed-semgrepignore.yml` — `regex: ^(.*)$` matched every
  line of every file
- `gene-unquoted-attribute-var.yml`, `gene-var-in-script-src.yml`,
  `gene-var-in-script-tag.yml` — all `pattern: {{ ... }}` stubs
  intended for HTML/Mustache templates; fired on GitHub Actions
  `${{ matrix.os }}` style YAML and Rust format strings
- `yaml-curl-eval.yml`, `yaml-detect-shai-hulud-backdoor.yml`,
  `yaml-run-shell-injection.yml` — all `pattern: run: $SHELL` stubs
  matching every YAML `run:` line. Real semgrep rules from this
  family use multi-step `patterns:` with `pattern-inside` and
  metavariable filters; the imported single-line stubs aren't
  salvageable
- `yaml-legacy-api-clusterrole-excessi.yml` — `pattern: "*"` matched
  every asterisk-quote
- `kubernetes/k8s-configmap-sensitive.yml` — pattern was correct but
  scope was too broad (no `paths:` filter); fired on GitHub Actions
  workflow secrets blocks. Reintroduce when path filtering ships.

#### `src/matcher/entropy.rs` — ANSI escape + format-string suppression

The entropy detector was firing on banner strings like
`"\x1b[35m\n   ___..."` (terminal colour codes — high entropy
because of the mixed digit + bracket + letter codes). Added FP
suppression for:

- ANSI / VT100 escape sequences (`\x1b`, `\033`, ``, `\e[`)
- Format-string heavy content (>25% characters being `\n` / `\t` /
  `\r` / `{}` / `|` placeholders)

#### Validation

Scanning a 200-LoC Rust project (`cydeep`):

  | Build  | Findings on cydeep |
  |--------|--------------------|
  | v1.0.0 | 1,933 (all FP) |
  | v1.0.1 | 0 |

77/77 unit + 42/42 integration tests pass. 0 cargo audit advisories.

## [1.0.0] — 2026-05-03

cyscan ships. v1.0.0 is the first stable release — the 13 internal
preview tags between v0.12.0 and v1.0.0 never published binaries
(Git LFS budget issues blocked every release matrix), so this is
the first version users can actually consume from the public
release page or `brew install`.

The historical per-feature commits and the v0.13–v0.24 internal
preview tags are preserved on the `archive/v0.x-history` branch
for anyone who wants to see the per-feature evolution.

### Matcher / DSL parity

cyscan now ships **every advertised Semgrep DSL operator** plus
two operators that are Semgrep-Pro-only today:

- `pattern`, `patterns`, `pattern-either`, `pattern-either-groups`,
  `pattern-not`, `pattern-inside`, `pattern-not-inside`,
  `pattern-not-regex`
- `metavariable-comparison` (single + list form),
  `metavariable-regex`, `metavariable-pattern` (regex + nested AST
  + cross-language `language:` re-parse), `metavariable-types`
- **`metavariable-analysis`** — `redos` (catastrophic-backtracking
  risk in regex literals) and `entropy` (high-entropy strings
  signalling secrets / tokens). These are Semgrep Pro-only;
  cyscan ships them under the OSS license.
- **`metavariable-receiver-type`** — Checkmarx-style semantic
  disambiguation. The match fires only when the captured
  identifier resolves (via the per-file symbol / import / type-
  hierarchy graph in `FileSemantics`) to one of the listed types.
  Closes the false-positive class where two libraries name a
  method the same way (`db.execute(...)` for sqlite3 vs a local
  `class Foo: def execute(self, ...)`).
- **`pattern-where`** — Semgrep beta operator. Compound boolean
  expressions over metavariables (`and`, `or`, `not`, parens, plus
  the comparison primitives `==`, `!=`, `>`, `<`, `>=`, `<=`,
  `contains`, `starts_with`, `ends_with`, `matches`, `len(...)`).
  Word-boundary keyword detection so `$x contains "android"`
  doesn't false-split on the inner `and`.

### Scope-aware symbol tables for all 12 supported languages

| Language | Scope model | Imports | Receiver typing | Shadowing |
|---|---|---|---|---|
| Python | indent | ✓ | ✓ | ✓ |
| JavaScript / TypeScript | curly braces | ✓ | ✓ | ✓ |
| Java | curly braces | ✓ | ✓ | ✓ |
| C# | curly braces | ✓ | ✓ | ✓ |
| Go | curly braces | ✓ | ✓ | ✓ |
| Rust | curly braces | ✓ | ✓ | ✓ |
| PHP | curly braces | ✓ | ✓ | ✓ |
| Ruby | `def`/`end` | ✓ | ✓ | ✓ |
| Swift | curly braces | ✓ | ✓ | ✓ |
| Scala | curly braces | ✓ | ✓ | ✓ |
| C | curly braces | ✓ | ✓ | ✓ |
| Bash | function blocks | ✓ | ✓ | ✓ |

In-method shadowing is correctly resolved across all 12
languages — when an outer `Connection conn` is shadowed by an
inner `String conn` in a nested block, receiver-type filters
match the outer call and skip the inner.

### Cross-file class hierarchy

`ProjectSemantics::class_hierarchy` aggregates every file's
per-file `type_hierarchy` and exposes `supertypes_of(t)` and
`is_subtype_of(child, parent)` walkers. The receiver-type matcher
consults this graph after the per-file hierarchy is exhausted,
so a `class SqlCommand : DbCommand` declared in `B.cs` and
instantiated in `A.cs` is correctly walked when a rule allow-lists
`DbCommand` only.

### Cross-service taint engine

`xservice` discovers HTTP and gRPC clients and handlers across 18
frameworks, pairs them via path normalisation
(`/users/{id}` ≡ `/users/:id` ≡ `/users/<id>`), and propagates
taint summaries across service boundaries. K8s topology
resolution parses `Service` / `Deployment` YAML so a C# client
calling `https://user-svc/api/users` is connected to the Java
handler running in the matching pod. GraphQL schemas, OpenAPI
specs, and Protobuf definitions are parsed for additional
client/handler discovery.

Cross-service findings carry related-location SARIF links so
reviewers see the call chain in their IDE. DOT and Mermaid graph
renderers ship for debugging.

### `cyscan supply` lockfile tampering detection (sprint-49)

Six new finding IDs covering both offline (always on) and online
(opt-in) tampering checks:

| ID | Severity | Mode | Catches |
|---|---|---|---|
| CYSCAN-TAMPER-001 | medium | offline | Missing integrity (downgrade signature) |
| CYSCAN-TAMPER-002 | high | offline | Malformed integrity |
| CYSCAN-TAMPER-003 | high | offline | Conflicting integrity (lockfile injection) |
| CYSCAN-TAMPER-004 | low | offline | Weak hash (sha1 / md5) |
| CYSCAN-TAMPER-005 | critical | online | Registry mismatch — actual tampering signal |
| CYSCAN-TAMPER-006 | info | online | Registry unreachable (graceful) |

Online verification is opt-in via `cyscan supply --verify-integrity`.
Five registry clients ship: npm, crates.io, PyPI, Go proxy,
Packagist. Off by default for CI friendliness.

Per-ecosystem checksum extraction added to every lockfile parser:
`Cargo.lock`, `package-lock.json` (v1/v2/v3), `yarn.lock`,
`go.sum`, `poetry.lock`, `Pipfile.lock`, `composer.lock`, plus
opt-in `--hash=` lines in `requirements.txt`. New
`Ecosystem::Composer` variant.

### Inter-procedural taint propagation

`ProjectSemantics` runs a fixed-point taint propagator across file
boundaries. Forward + backward reachability through
`param_call_edges`, `return_param_indices`, `direct_return_sources`,
and `return_param_sanitizers`. Findings carry
`evidence.dataflow_function`, `evidence.dataflow_reachable`,
`evidence.dataflow_path`, `evidence.dataflow_reaching_sources`.
Dynamic-dispatch resolution via `callable_aliases` (`f = eval` →
`f` and `eval` taint-mirror), decorator-based framework propagation
via `decorated_functions` (`@app.route` ⇒ Flask handler context
even when the file-level framework set doesn't list flask),
metaprogramming surface tagged via `metaprogrammed_classes`.

### Supply-chain reachability

`cyscan supply` reports findings with `evidence.dependency_path`
(top-down chain that brought the dep in), `matched_imports`
(which Python/JS imports actually pull the vulnerable symbol),
and `callsites` (line-level call sites of the vulnerable function).

### CI / release infrastructure

Migrated `rules/advisories/*.jsonl` out of Git LFS. Files now ship
gzipped (`*.jsonl.gz`) in regular git — JSONL with repeated keys
compresses 8–12× (npm.jsonl: 185 MB → 15 MB), comfortably under
GitHub's 100 MB single-file limit. Advisory loader decompresses
transparently via `flate2`. The advisories-refresh nightly
workflow writes deterministic gzip output (`mtime=0`,
`compresslevel=6`) so unchanged advisories produce zero diff.

`reqwest` switched from `native-tls` to `rustls-tls` so cross-
compilation (aarch64-linux, etc.) doesn't need target-arch
`libssl-dev`. Pure-Rust TLS keeps the matrix portable.

`endpoint::scan()` now compiles on Windows and other targets
that don't have platform-specific endpoint checks (returns an
empty checks vector + zero score rather than an uninitialised-
binding compile error).

### Test surface

77 unit tests + 42 integration tests covering every operator,
symbol-table builder, taint path, supply-chain finding, and the
full DSL parity matrix. 0 cargo audit advisories.

### Repository hygiene

History reset to a single commit on top of v0.12.0. The 13 internal
preview tags (v0.13.0 – v0.24.0) and their constituent commits live
on `archive/v0.x-history` for anyone who wants the granular
evolution.

## [0.12.0] — 2026-05-02

### Added
- **Inter-procedural dataflow / taint propagation (Gap A4)** — closes the last major parity gap in the Semgrep Pro / Checkmarx One audit. New `src/dataflow/mod.rs` aggregates per-file `FileSemantics` from every scanned file, then runs a fixed-point taint propagator that walks `param_call_edges` (caller param N → callee arg M), `return_param_indices` (function returns its param), `direct_return_sources`, and `return_param_sanitizers` across file boundaries. Rules opt in via a `dataflow:` block; with `require_reachable: true`, findings are suppressed unless a real tainted source reaches the matched function. Findings always get `evidence.dataflow_function`, `evidence.dataflow_reachable`, and (when reachable) `evidence.dataflow_path` + `evidence.dataflow_path_string` showing the `caller → callee → … → sink` chain. The path payload falls back to `"source:<kind>"` when the chain ends at a built-in source so reviewers always see where the taint originated.
- New `matcher::run_rules_with_project` orchestrator. The single-file `run_rules` is preserved as a wrapper so non-project tests stay cheap.
- Project pre-pass in `scanner::run` runs only when at least one rule has a `dataflow:` block — rule packs that don't use dataflow pay zero overhead.
- 2 integration tests covering the cross-file path: `dataflow_require_reachable_suppresses_when_no_source_reaches_sink`, `dataflow_path_carries_source_kind_when_caller_chain_unavailable`.

## [0.11.0] — 2026-05-02

### Added
- **Local triage workflow (Gap D2)** — new `cyscan triage init / set / list / history` subcommand. Findings get a stable `fingerprint` (DefaultHasher over rule_id, file, line, normalised snippet → 16 hex chars). `cyscan scan --triage <file>` enriches findings with `triage_status / note / author / history_len` evidence; `--hide-triaged` drops `false_positive / accepted_risk / fixed`. `--fail-on` honours the same suppression so adopting cyscan in CI doesn't mean a permanent red build for known risks.
- **Semgrep DSL operators (Gap B1)** — rule YAML now accepts `pattern_either_groups` (any-of-all-of), `pattern_not_inside` (negative enclosing context), `metavariable_comparison(s)` (`len($x) > 10`, `$fn == "eval"`, `$arg starts_with "http://"`, etc.), and `metavariable_types` (per-capture node-kind constraint). The treesitter matcher feeds `node.kind()` into type checks; the regex matcher exposes a synthetic `match` capture so rules without AST captures still work.
- **Reachability dependency-path evidence (Gap C3)** — every advisory finding now carries `reachable_package`, `reachable_dependency_path[_string|_length]`, `reachable_import_name`, `reachable_callsite_count`, `reachable_callsites`, `reachable_symbol`, and `reachability_confidence` in evidence, plus a `reachability` verdict (`reachable / unreachable / unknown`). The npm v1 lockfile walker now produces top-down `["app", "express", "qs"]` chains so transitive vulnerabilities surface their full bring-in path.
- **Per-file FileSemantics + framework propagation (Gaps A5 + B2)** — new `src/matcher/semantics.rs` (~5,100 lines) extracts per-language semantics (imports, frameworks, variable types, function definitions, call assignments, param-call edges, taint sources/sanitisers, return-param indices, type hierarchy) for Python, JS/TS, Ruby, Java, C#, Go, Rust, PHP, Swift, Scala, C, Bash. Rule YAML can declare `frameworks: [django]` and the dispatcher only runs the rule on files where that framework was detected — eliminating "Django rule fires on a Flask file" false positives. Findings tagged with `evidence.framework` so reviewers see why the rule applied.
- **Apple notarization + Windows Authenticode signing** — release workflow now signs every macOS binary with Developer ID + notarytool and every Windows binary with signtool (SHA-256 timestamped). Existing Cosign keyless signing preserved. New repo secrets required: `APPLE_DEVELOPER_ID_CERT`, `APPLE_DEVELOPER_ID_CERT_PWD`, `APPLE_KEYCHAIN_PWD`, `APPLE_ID`, `APPLE_TEAM_ID`, `APPLE_APP_PASSWORD`, `WINDOWS_CERT`, `WINDOWS_CERT_PWD`.

### Changed
- `Finding` gains a `fingerprint: String` field (empty by default; populated by `Finding::compute_fingerprint()` for triage / future baseline use).
- `lockfile::Dependency` gains a `path: Vec<String>` field carrying the top-down dep chain.
- `ImportIndex` gains `is_any_package_imported`, `get_import_sites_any`, and `matched_import_name` so reachability can probe alias variants (PyYAML → pyyaml + yaml).
- `matcher::run_rules` extracts `FileSemantics` once per file before dispatch; framework-tagged rules are filtered out when the file's frameworks don't intersect.

### Tests
- 14 integration + 39 unit + 0 doc tests pass.
- New tests: `triage_init_set_list_and_history_work`, `scan_applies_triage_status_and_hide_triaged`, `triaged_findings_do_not_trigger_fail_on`, `dsl_pattern_either_groups_match_complete_branch`, `dsl_pattern_not_inside_excludes_enclosing_context`, `dsl_metavariable_comparisons_filter_capture`, `supply_reachability_emits_dependency_path_and_callsite_evidence`, `semantics_extracts_imports_for_python`, `semantics_framework_filter_only_fires_in_matching_files`.

## [0.9.1] — 2026-04-30

### Fixed
- **Entropy secret scanning UTF-8 panic** — high-entropy snippet truncation now respects Unicode character boundaries, preventing crashes on multibyte characters such as `→` during secrets scanning.
- **GitHub Actions advisory loading** — CI and release workflows now fetch Git LFS advisory snapshots so `cyscan supply` tests and release packaging see real advisory data instead of LFS pointer files.
- **GitHub Actions runtime deprecation** — upgraded `actions/checkout` from `v4` to `v5` to align with GitHub's Node 24 transition.

## [0.9.0] — 2026-04-29

### Added
- **CIA triad posture scoring** — `cyscan scan --cia` produces Confidentiality, Integrity, and Availability scores (0-100) with top risks per dimension. Every finding auto-classified via CWE + rule heuristic. Rules can also declare explicit `cia:` blocks. Supports JSON output for dashboards.
- **Application package scanner** — `cyscan app` scans .app, .ipa, .pkg, .apk, .aab, .exe, .msi, .deb, .rpm for security issues (moved from 0.8.2 patch to this release).
- **Git LFS** for advisory snapshots (npm.jsonl 185MB exceeds GitHub limit).
- **NOTICE file** with trademark protection for all Cybrium marks.

## [0.8.2] — 2026-04-29

### Added
- **Application package scanner** — `cyscan app` scans .app, .ipa, .pkg, .apk, .aab, .exe, .msi, .deb, .rpm for security issues. macOS .app checks (12+): code signing, entitlements, sandbox, ATS, Hardened Runtime, notarization, privacy manifest, binary secrets, framework signing. iOS .ipa: provisioning profile, ATS, privacy manifest, binary secrets. Android .apk: debuggable flag, backup, cleartext traffic, permissions (13 dangerous), DEX secrets. Package installers (.pkg/.deb/.rpm): script analysis (curl-pipe-bash, chmod 777, hardcoded passwords), signing, SUID binaries.
- **NOTICE file** with trademark protection for all Cybrium marks (Cybrium, CyConscious, Cymind, PeriDex, Dexter, cyscan, cyweb, cyprobe, cysense, cyguard, cywave, cydeep, cymail).

## [0.8.1] — 2026-04-29

### Added
- **Endpoint security scanner** — `cyscan endpoint` scans the local machine for security posture issues. 23 macOS checks (FileVault, Gatekeeper, SIP, Firewall, auto-update, screen lock, SSH, ARD, sharing services, XProtect, Find My Mac, guest account, unsigned kexts) and 12 Linux checks (LUKS, UFW/iptables, SELinux/AppArmor, SSH hardening, SUID binaries, ASLR, auditd). Scored 0-100 weighted by severity. Supports `--format json` and `--fail-below` for CI gates.

## [0.8.0] — 2026-04-28

### Added
- **Kubernetes cluster scanning** — `cyscan k8s` connects to live clusters via kubectl, extracts manifests from 19 resource types, scans for misconfigurations/secrets, and renders a Trivy-style summary table. Supports `--report summary|full`, `--format json|sarif`, `--namespace`, `--scan-images`, `--fail-on`.
- **Native container image CVE scanning** — `cyscan k8s --scan-images` extracts OS packages (dpkg, apk, rpm, pacman) from image layers and queries OSV + NVD + GitHub Advisories. No grype/trivy dependency required.
- **296 secret detection rules** — full GitLeaks rule set (222 patterns) plus 74 custom rules covering AI providers, database URIs, IaC secrets, and generic patterns. Covers 100+ providers including 1Password, Adobe, Alibaba, Facebook, Fly.io, Grafana, HubSpot, Notion, Twitter/X, and more.
- **Entropy-based secret detection** — Shannon entropy analysis catches high-randomness strings that don't match any known pattern. Thresholds: hex >= 3.0, base64 >= 4.0, generic >= 4.5 bits/char. False positive suppression for UUIDs, git SHAs, URLs, file paths, semver.
- **Secret liveness verification** — `cyscan scan --verify` tests if detected credentials are live via safe, read-only API calls. 20+ providers supported (GitHub, Slack, Stripe, OpenAI, Anthropic, etc.). Live secrets escalated to CRITICAL.
- **License compliance scanning** — `cyscan supply` now flags risky licenses (AGPL, GPL, LGPL, SSPL, BUSL, Elastic). Handles compound SPDX expressions. Five risk categories: permissive, weak-copyleft, copyleft, network-copyleft, restricted.
- **Cloud-native IaC rules** — 59 rules for AWS CloudFormation (22), Azure ARM templates (19), GCP Deployment Manager (18). Covers S3, RDS, IAM, NSG, SQL Server, Key Vault, Compute, Firewall, GKE, and more.
- **.env and config file scanning** — `.env`, `.npmrc`, `.pypirc`, `.netrc`, `.pgpass`, `.git-credentials`, `.pem`, `.key` files now scanned for secrets.
- **Generic rules apply to all files** — rules tagged `generic` now fire on Python, JavaScript, Go, Java, etc. Not just files classified as Generic.

### Changed
- `RulePack.filter_languages()` for scoping rules to specific language sets (used by K8s scanner)
- `Dependency` struct gains `license` field (populated from package-lock.json v2+)
- `tempfile` moved from dev to regular dependency

### Stats
- 1,815 total rules (up from 1,067)
- 296 secret detection rules (up from ~30)
- 767 IaC rules across Terraform, CloudFormation, ARM, GCP DM, Kubernetes, Docker
- 75+ languages
- Native K8s cluster + container image scanning
- Multi-source CVE database (OSV + NVD + GitHub Advisories)

## [0.7.0] — 2026-04-28

### Added
- **75+ language support** — expanded from 19 to 75+ languages including Perl, Lua, Dart, Elixir, Haskell, Solidity, SQL, Protobuf, Ansible, Nginx, Kubernetes YAML, and more. All new languages use regex-only matching.
- **708 IaC misconfiguration rules** — imported and converted from Trivy's open-source check library (Apache 2.0):
  - 615 Terraform rules (AWS, Azure, GCP — encryption, public access, logging, IAM, network security)
  - 48 Kubernetes manifest rules (RBAC wildcards, privileged containers, host access, capability escalation, CIS benchmarks)
  - 45 Dockerfile rules (root user, secrets in ENV, package cache, ADD vs COPY, exposed ports)
- **1,460 total rules** (up from 1,067 in v0.6.1)

### Changed
- `Lang` enum now covers blockchain (Solidity, Vyper, Move, Cairo), database (SQL, PL/SQL, T-SQL), build systems (Makefile, CMake, Gradle, Maven, Bazel), IaC/config management (Ansible, Puppet, Chef, Salt), server configs (Nginx, Apache, Caddy), system configs (systemd, crontab), schemas (Protobuf, Thrift, GraphQL, Avro), and documentation (LaTeX, RST)
- Special filename detection in `from_path()` for Makefile, CMakeLists.txt, Gemfile, BUILD.bazel, Caddyfile, pom.xml, systemd units, Salt states, and more

## [0.6.1] — 2026-04-28

### Fixed
- Rules path resolution — canonicalize symlinks for Homebrew installs
- Self-update tarball extraction — was writing raw `.tar.gz` as binary causing "exec format error"

## [0.6.0] — 2026-04-28

### Added
- `cyscan health` — repository health check with 14 security hygiene checks (score 0-100)
- `cyscan frameworks` — detect 35 frameworks across 9 languages (Django, React, Spring, Rails, etc.)

## [0.5.0] — 2026-04-27

### Added
- **Reachability engine** — trace imports to function calls to vulnerable symbols. Findings now include reachability verdict (Reachable / Unreachable / Unknown) with confidence score.
- Semgrep pattern to regex converter — `$VAR` maps to `\w+`, `...` maps to `.*`, metacharacters escaped. Broad-pattern filter skips rules with fewer than 3 meaningful characters.
- All 1,067 rules now pass CI with the regex converter

## [0.4.0] — 2026-04-27

### Added
- **19 language support** — Python, JavaScript, TypeScript, Go (tree-sitter AST) + Java, Ruby, PHP, C/C++, C#, Rust, Kotlin, Swift, Scala, Bash, JSON, YAML, Terraform, Docker (regex-only)
- **1,025 curated rules** imported from the Semgrep OSS registry (Apache 2.0 licensed)
- `pattern:` field in rule schema for Semgrep-style patterns
- ASCII art banner on scan/supply/fix output

### Changed
- License switched from MIT to Apache 2.0

## [0.3.0] — 2026-04-26

### Added
- `cyscan supply` — software composition analysis
  - Lockfile parsing (package-lock.json, yarn.lock, Pipfile.lock, go.sum, Cargo.lock, Gemfile.lock, pom.xml, composer.lock)
  - OSV.dev vulnerability lookup
  - Typosquat detection (edit distance + popularity heuristics)
  - License compliance checking
  - Policy enforcement (severity thresholds, blocked CWEs)

## [0.2.0] — 2026-04-25

### Added
- `cyscan fix` — span-based autofix application
  - Dry-run mode (preview patches without applying)
  - Interactive mode (approve/reject per fix)
  - Automatic backup before applying
  - Rule schema gains `fix:` block with `replacement:` and `action:` fields

## [0.1.0] — 2026-04-24

### Added
- Initial release — multi-language SAST engine with tree-sitter (Python, JS, Go) + regex fallback
- SARIF, JSON, and text output formats
- `--fail-on` severity gate for CI/CD
- Self-update (`cyscan update`) with GitHub release detection
- Keyless Cosign signing for all release artifacts
- Homebrew tap: `brew install cybrium-ai/cli/cyscan`
