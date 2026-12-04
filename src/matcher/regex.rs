//! Regex matcher. Runs the compiled regex line-by-line, so column/row
//! reporting is straightforward. Multiline anchors aren't supported —
//! if a rule needs that, upgrade to tree-sitter.

use std::path::{Path, PathBuf};
use std::collections::HashMap;

use regex::Regex;

use crate::{finding::Finding, rule::Rule};

use super::dsl::{
    metavariable_analysis_passes, metavariable_comparisons_match,
    metavariable_pattern_ast_match, metavariable_pattern_match,
    metavariable_receiver_type_match, metavariable_regex_match,
    metavariable_types_match, pattern_not_regex_passes,
    pattern_where_match, CaptureMeta,
};
use super::semantics::FileSemantics;

/// Convert semgrep-style AST pattern to regex.
///
/// Semgrep uses `$VAR` for metavariables and `...` for wildcards.
/// We convert these to regex equivalents so imported rules work
/// without a full semgrep engine.
pub(super) fn semgrep_to_regex(pattern: &str) -> String {
    // If pattern already looks like valid regex (no $VAR or ...), return as-is
    if !pattern.contains('$') && !pattern.contains("...") {
        return pattern.to_string();
    }

    // If every `$` in the pattern is preceded by `\` (escaped — i.e.
    // the user wrote `\$` to mean a literal dollar sign), there's no
    // semgrep-style metavariable in play. Run through a focused
    // pass that only handles `\$` and `...` and otherwise hands the
    // user's regex through verbatim. This keeps literal-regex rules
    // (PHP variables, JS template strings) working without the
    // aggressive metacharacter escaping that semgrep mode applies.
    if !pattern.contains("...") {
        let chars: Vec<char> = pattern.chars().collect();
        let mut all_escaped = true;
        for i in 0..chars.len() {
            if chars[i] == '$' && (i == 0 || chars[i - 1] != '\\') {
                all_escaped = false;
                break;
            }
        }
        if all_escaped {
            // Just turn `\$` into `\$` (no-op for the regex engine —
            // both forms are a valid escape) and return.
            return pattern.to_string();
        }
    }

    let mut result = String::with_capacity(pattern.len() * 2);
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        match chars[i] {
            // `\$` is the escape for a literal `$` — used by PHP rules
            // that want to match the variable sigil itself. Without this
            // escape the `$` would be eaten as a metavariable marker.
            '\\' if i + 1 < chars.len() && chars[i + 1] == '$' => {
                result.push_str(r"\$");
                i += 2;
            }
            '$' => {
                // $VAR_NAME → \w+ (match any identifier)
                i += 1;
                // Skip the variable name (uppercase letters + underscores + digits)
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                result.push_str(r"\w+");
            }
            '.' if i + 2 < chars.len() && chars[i+1] == '.' && chars[i+2] == '.' => {
                // ... → .* (match anything)
                result.push_str(".*");
                i += 3;
            }
            // Escape regex metacharacters that might appear in code patterns
            '(' => { result.push_str(r"\("); i += 1; }
            ')' => { result.push_str(r"\)"); i += 1; }
            '[' => { result.push_str(r"\["); i += 1; }
            ']' => { result.push_str(r"\]"); i += 1; }
            '{' => { result.push_str(r"\{"); i += 1; }
            '}' => { result.push_str(r"\}"); i += 1; }
            '+' => { result.push_str(r"\+"); i += 1; }
            '*' => { result.push_str(r"\*"); i += 1; }
            '?' => { result.push_str(r"\?"); i += 1; }
            '|' if !is_regex_alternation(&chars, i) => { result.push_str(r"\|"); i += 1; }
            '^' => { result.push_str(r"\^"); i += 1; }
            c => { result.push(c); i += 1; }
        }
    }

    // Trim whitespace from the result
    result.trim().to_string()
}

/// Check if a `|` is part of a regex alternation (has regex chars around it)
/// vs. a literal pipe in code. Simple heuristic.
fn is_regex_alternation(chars: &[char], pos: usize) -> bool {
    // If the original pattern already has regex escapes, it's intentional
    if pos > 0 && chars[pos - 1] == '\\' { return false; }
    false // Default: treat | as literal in semgrep patterns
}

/// Common language keywords / ubiquitous bare words that carry no
/// security signal on their own. A lowered Semgrep pattern whose only
/// literal anchor is one of these (e.g. `return ...`, `raise "..."`,
/// bare `raw`) cannot be matched reliably as a line regex.
fn is_common_bareword(w: &str) -> bool {
    matches!(
        w.to_ascii_lowercase().as_str(),
        "return" | "if" | "else" | "elif" | "for" | "while" | "pass"
        | "break" | "continue" | "try" | "except" | "finally" | "with"
        | "import" | "from" | "class" | "def" | "print" | "raise"
        | "yield" | "assert" | "global" | "del" | "lambda" | "and"
        | "or" | "not" | "in" | "is" | "true" | "false" | "none"
        | "null" | "new" | "var" | "let" | "const" | "function" | "end"
        | "do" | "then" | "raw" | "public" | "private" | "static"
        | "void" | "int" | "string" | "self" | "this" | "super"
    )
}

/// Literal alphanumeric anchor tokens in a lowered regex, ignoring the
/// metavariable / wildcard placeholders that the Semgrep lowering
/// inserts (`\w+`, `.*`, ...) and any regex escapes. These are the
/// concrete identifiers / keywords the pattern actually pins down.
fn literal_anchors(lowered: &str) -> Vec<String> {
    // Drop placeholders first so their characters don't count as anchors.
    let mut s = lowered.to_string();
    for ph in [
        "\\w+", "\\w*", "\\s+", "\\s*", "\\d+", "\\d*", "\\S+", "\\S*",
        ".*", ".+",
    ] {
        s = s.replace(ph, " ");
    }
    // Strip remaining backslash escapes (`\(`, `\)`, `\{`, `\$`, ...):
    // both the backslash and the escaped char are regex structure, not
    // a literal anchor.
    let chars: Vec<char> = s.chars().collect();
    let mut cleaned = String::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            cleaned.push(' ');
            i += 2;
        } else {
            cleaned.push(chars[i]);
            i += 1;
        }
    }
    cleaned
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect()
}

/// True when the lowered pattern is a bare member / attribute access
/// (`$X.attr` -> `\w+.content`, `$X.$Y` -> `\w+.\w+`) with nothing else
/// of substance -- as a line regex it matches every `.attr` access in
/// the file.
fn is_bare_member_access(lowered: &str) -> bool {
    let mut s = lowered.to_string();
    for ph in [".*", ".+", "\\s+", "\\s*"] {
        s = s.replace(ph, "");
    }
    let s = s.trim();
    use std::sync::OnceLock;
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        // `\w+` then a dot then either another `\w+` or a plain identifier.
        Regex::new(r"^\\w\+\.(?:\\w\+|[A-Za-z_][A-Za-z0-9_]*)$").unwrap()
    });
    re.is_match(s)
}

/// Whether a lowered Semgrep `pattern:` is too generic to run as a
/// line-oriented regex without producing a flood of false positives.
/// See the call site in `match_rule` for the rationale.
pub(super) fn semgrep_pattern_too_generic(lowered: &str) -> bool {
    let has_mv =
        lowered.contains("\\w+") || lowered.contains(".*") || lowered.contains(".+");
    let toks = literal_anchors(lowered);
    let total_alnum: usize = toks.iter().map(|t| t.len()).sum();

    // (1) Pure-structural: metavariables / wildcards with no literal
    //     alphanumeric anchor at all -- `$X(...)`, `$VAR = "$KEY"`,
    //     `$LOG.$CALL($FMT,...)`, `$X == $X`, bare `$X`. A fully literal
    //     pattern (`["*"]`, `/chat/completions`) has no metavariable and
    //     is kept.
    if has_mv && total_alnum == 0 {
        return true;
    }

    // (2) The only literal anchor is a single common keyword / bareword
    //     -- `return ...`, `raise "..."`, `class $C(...)`, bare `raw`.
    if toks.len() == 1 && is_common_bareword(&toks[0]) {
        return true;
    }

    // (3) Bare member / attribute access -- `$X.content`, `$X.$Y`.
    if has_mv && is_bare_member_access(lowered) {
        return true;
    }

    false
}

pub fn match_rule(
    rule:      &Rule,
    path:      &Path,
    source:    &str,
    semantics: &FileSemantics,
    project:   Option<&crate::dataflow::ProjectSemantics>,
) -> Vec<Finding> {
    // YAML block literal `|` keeps a trailing newline, which the regex
    // crate treats as a literal \n requirement. Trim any surrounding
    // whitespace so rule authors don't have to remember `|-` every time.
    //
    // Field semantics:
    //   `regex:`   — literal Rust regex. Pass through verbatim.
    //                  Used by the gitleaks-derived secret rules whose
    //                  authors wrote real regex syntax with `(?i)`,
    //                  `(?:...)`, character classes, etc.
    //   `pattern:` — semgrep-flavour. Run through `semgrep_to_regex`
    //                  which translates `$VAR` to `\w+`, `...` to `.*`
    //                  and escapes regex metacharacters so authors
    //                  don't have to know regex.
    //
    // The historical bug: applying `semgrep_to_regex` to a real regex
    // destroyed it — `(?i)` became `\(\?i\)` (literal text), capture
    // groups became literal `(`/`)`, etc. The result still compiled but
    // matched arbitrary noise (typically a single backslash) on every
    // line, producing a flood of false positives.
    let (raw, is_semgrep_pattern) = match (rule.regex.as_deref(), rule.pattern.as_deref()) {
        (Some(r), _)    => (Some(r), false),
        (None, Some(p)) => (Some(p), true),
        (None, None)    => (None, false),
    };
    let Some(pat) = raw.map(str::trim) else {
        // Even with no primary pattern, the rule may use only the new
        // Semgrep-DSL aggregate sources (patterns/pattern_either/...).
        // Fall through to the DSL-driven match path in that case.
        if rule.patterns.is_empty()
            && rule.pattern_either.is_empty()
            && rule.pattern_either_groups.is_empty()
        {
            return Vec::new();
        }
        return dsl_only_match(rule, path, source, semantics, project);
    };
    if pat.is_empty() { return Vec::new() }

    // Only convert when the author wrote semgrep-flavour. Real regexes
    // from `regex:` go straight to the engine.
    let converted = if is_semgrep_pattern {
        semgrep_to_regex(pat)
    } else {
        pat.to_string()
    };

    // Specificity gate. A Semgrep `pattern:` is an AST-structural
    // pattern; our line-regex lowering throws the structure (and the
    // metavariable constraints) away. A pattern that reduces to a
    // ubiquitous code shape -- `$X(...)` -> `\w+\(.*\)` (any call),
    // `$VAR = "$KEY"` -> `\w+ = "\w+"` (any string assignment),
    // `return ...` -> `return .*` (every return), `$RESP.content` ->
    // `\w+.content` (every member access) -- then matches arbitrary
    // code and floods the results with false positives. Skip those.
    //
    // Hand-written `regex:` rules are precise (gitleaks-style provider
    // patterns, etc.) and are NEVER subject to this gate; they only get
    // the original cheap empty/short guard.
    if is_semgrep_pattern {
        if semgrep_pattern_too_generic(&converted) {
            log::debug!(
                "rule {}: skipped -- lowered pattern too generic as a line regex ({:?})",
                rule.id, converted
            );
            return Vec::new();
        }
    } else {
        // Skip patterns that are too short/broad after conversion.
        let meaningful = converted.replace(r"\w+", "").replace(".*", "").replace(r"\s+", "");
        if meaningful.trim().len() < 3 {
            return Vec::new();
        }
    }

    let re = match Regex::new(&converted) {
        Ok(r)  => r,
        Err(e) => {
            log::debug!("rule {}: pattern compile failed: {e}", rule.id);
            return Vec::new();
        }
    };

    // ── DSL prep: pattern_either_groups, pattern_not_inside, metavar filters ──
    let either_groups = compile_either_groups(&rule.pattern_either_groups);
    let not_inside_ranges = compile_not_inside_ranges(&rule.pattern_not_inside, source);
    let metavar_singular = rule.metavariable_comparison.as_deref();
    let metavar_multi    = &rule.metavariable_comparisons;
    let metavar_types    = &rule.metavariable_types;

    let mut out = Vec::new();
    // Track byte offset of each line start so we can report absolute byte
    // ranges for the fixer. `source.lines()` strips newlines, so we walk
    // the source manually to keep offsets honest on \r\n and \n alike.
    let mut line_start = 0usize;
    let has_group = re.captures_len() > 1;
    for (line_ix, line) in source.split_inclusive('\n').enumerate() {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        // Walk captures so metavariable analyzers see group 1 (when
        // present) rather than the full match. Falls back to the
        // overall match when the regex has no groups.
        let iter: Box<dyn Iterator<Item = (regex::Match, Option<regex::Match>)>> = if has_group {
            Box::new(re.captures_iter(trimmed).map(|c| {
                let whole = c.get(0).unwrap();
                let group = c.get(1);
                (whole, group)
            }))
        } else {
            Box::new(re.find_iter(trimmed).map(|m| (m, None)))
        };
        for (m, group) in iter {
            let abs_start = line_start + m.start();
            let abs_end   = line_start + m.end();
            // pattern_not_inside: drop if absolute span lives inside a
            // forbidden context block.
            if not_inside_ranges.iter().any(|(s, e)| abs_start >= *s && abs_end <= *e) {
                continue;
            }
            // pattern_either_groups: at least one full group must hit
            // somewhere in the source (cheap: any-of-all-of on the buffer).
            if !either_groups.is_empty()
                && !either_groups.iter().any(|group| group.iter().all(|r| r.is_match(source)))
            {
                continue;
            }
            // metavariable_comparison(s) + metavariable_types — captures
            // are per-match snippet; for regex we expose only `text`.
            // Capture text for metavariable analyzers — group 1 if the
            // rule's regex has a capturing group, otherwise the whole
            // match. This lets `regex: TOKEN\s*=\s*['"]([^'"]+)['"]`
            // feed just the literal value (not the surrounding TOKEN=
            // wrapper) into entropy / redos / metavar checks.
            let capture_text = group.map(|g| g.as_str()).unwrap_or(m.as_str());

            // Provider secret-rule FP gate. Secret-family rules
            // (`CBR-SEC-*`) are raw provider regexes with no credential
            // validation; without this they fire on lockfile integrity
            // hashes, embedded base64, and git SHAs -- the FP flood where
            // e.g. the Okta pattern matched 7k+ times on `.json` digest
            // blobs while the real Rust findings were a rounding error.
            // Bounded tokens assigned to real keys survive the gate.
            if rule.id.starts_with("CBR-SEC")
                && super::entropy::secret_is_false_positive(
                    trimmed, m.start(), m.end(), capture_text,
                )
            {
                continue;
            }

            let captures = single_match_captures(capture_text);
            if !metavariable_comparisons_match(metavar_multi, metavar_singular, &captures) {
                continue;
            }
            if !metavar_types.is_empty() && !metavariable_types_match(metavar_types, &captures) {
                continue;
            }
            // Semgrep-max DSL parity: per-capture regex + sub-pattern,
            // and matched-span negative regex.
            if !metavariable_regex_match(&rule.metavariable_regex, &captures) {
                continue;
            }
            if !metavariable_pattern_match(&rule.metavariable_pattern, &captures) {
                continue;
            }
            // Per-capture analyzer (Semgrep Pro `metavariable-analysis`
            // parity — redos / entropy).
            if !metavariable_analysis_passes(&rule.metavariable_analysis, &captures) {
                continue;
            }
            // Nested AST / cross-language sub-pattern (Semgrep
            // `metavariable-pattern: { language: ..., pattern: ... }`).
            if !metavariable_pattern_ast_match(&rule.metavariable_pattern_ast, &captures) {
                continue;
            }
            // Compound boolean — Semgrep beta `pattern-where`.
            if !pattern_where_match(rule.pattern_where.as_deref(), &captures) {
                continue;
            }
            // Resolved-receiver-type filter — Checkmarx-style
            // semantic disambiguation. `db.execute(...)` only fires
            // when `db` resolves to one of the listed types. v0.22.0
            // additionally consults the project-wide class hierarchy
            // (cross-file `class A : B` / `extends` / `impl Trait`).
            if !metavariable_receiver_type_match(
                &rule.metavariable_receiver_type,
                &captures,
                semantics,
                project,
                line_ix + 1,
            ) {
                continue;
            }
            // pattern_not_regex matches against the whole line so a
            // rule like `regex: "SELECT * FROM"` + `pattern_not_regex:
            // ["WHERE id ="]` correctly suppresses `SELECT * FROM
            // users WHERE id = 1` even though the matched span itself
            // doesn't carry the "WHERE id =" text.
            if !pattern_not_regex_passes(&rule.pattern_not_regex, trimmed) {
                continue;
            }
            out.push(Finding {
                rule_id:    rule.id.clone(),
                title:      rule.title.clone(),
                severity:   rule.severity,
                message:    rule.message.clone(),
                file:       PathBuf::from(path),
                line:       line_ix + 1,
                column:     m.start() + 1,
                end_line:   line_ix + 1,
                end_column: m.end() + 1,
                start_byte: line_start + m.start(),
                end_byte:   line_start + m.end(),
                snippet:    trimmed.trim().to_string(),
                fix_recipe: rule.fix_recipe.clone(),
                fix:        rule.fix.clone(),
                cwe:        rule.cwe.clone(),
                evidence: HashMap::new(),
                reachability: None,
                fingerprint: String::new(),
            });
        }
        line_start += line.len();
    }
    out
}

// ── DSL helper functions (Gap 3 / B1) ───────────────────────────────────────

/// Compile a list of pattern groups into regex groups. Empty groups (all
/// patterns failed to compile) are dropped — caller treats an empty result
/// as "no constraint" rather than "must fail".
fn compile_either_groups(groups: &[Vec<String>]) -> Vec<Vec<Regex>> {
    groups
        .iter()
        .map(|group| {
            group
                .iter()
                .filter_map(|p| Regex::new(&semgrep_to_regex(p.trim())).ok())
                .collect::<Vec<_>>()
        })
        .filter(|g| !g.is_empty())
        .collect()
}

/// Resolve `pattern_not_inside` patterns to a set of byte ranges in the
/// source. A finding whose match span is contained in any of these ranges
/// is suppressed. The match start is treated as the *start* of the
/// forbidden block, and the block extends to the next blank line (\n\n)
/// or end-of-file — same heuristic Semgrep uses to scope context blocks
/// in regex-only mode.
fn compile_not_inside_ranges(patterns: &[String], source: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    for raw in patterns {
        let p = raw.trim();
        if p.is_empty() { continue }
        let pat = format!("(?s){}", semgrep_to_regex(p));
        let Ok(re) = Regex::new(&pat) else { continue };
        for m in re.find_iter(source) {
            let tail = &source[m.end()..];
            let block_end = tail
                .find("\n\n")
                .map(|idx| m.end() + idx)
                .unwrap_or(source.len());
            ranges.push((m.start(), block_end));
        }
    }
    ranges
}

/// Build a HashMap with a single synthetic `match` capture so DSL
/// comparison/type checks have *something* to evaluate against in the
/// regex matcher (which has no AST captures of its own).
fn single_match_captures(text: &str) -> HashMap<String, CaptureMeta<'_>> {
    let mut h = HashMap::new();
    h.insert(
        "match".to_string(),
        CaptureMeta { text, kind: None },
    );
    h
}

/// Path used when the rule has no primary regex/pattern but uses only
/// the new aggregate sources (patterns / pattern_either /
/// pattern_either_groups). We OR every supplied pattern into a single
/// alternation regex and run the standard line-by-line scan.
fn dsl_only_match(
    rule:      &Rule,
    path:      &Path,
    source:    &str,
    semantics: &FileSemantics,
    project:   Option<&crate::dataflow::ProjectSemantics>,
) -> Vec<Finding> {
    let mut all: Vec<&str> = Vec::new();
    all.extend(rule.patterns.iter().map(String::as_str));
    all.extend(rule.pattern_either.iter().map(String::as_str));
    all.extend(rule.pattern_either_groups.iter().flat_map(|g| g.iter().map(String::as_str)));
    let alternation = all
        .iter()
        .filter_map(|p| {
            let trimmed = p.trim();
            if trimmed.is_empty() { return None }
            Some(semgrep_to_regex(trimmed))
        })
        .map(|p| format!("(?:{})", p))
        .collect::<Vec<_>>()
        .join("|");
    if alternation.is_empty() { return Vec::new() }

    // Recurse via a synthetic rule that has the alternation as `regex`.
    let mut synthetic = rule.clone();
    synthetic.regex = Some(alternation);
    synthetic.patterns.clear();
    synthetic.pattern_either.clear();
    synthetic.pattern_either_groups.clear();
    match_rule(&synthetic, path, source, semantics, project)
}

#[cfg(test)]
mod specificity_tests {
    use super::{semgrep_pattern_too_generic, semgrep_to_regex};

    fn generic(pat: &str) -> bool {
        semgrep_pattern_too_generic(&semgrep_to_regex(pat))
    }

    #[test]
    fn drops_structural_only_patterns() {
        // Pure structure: metavariables + punctuation, no literal anchor.
        assert!(generic("$SESSION(...)"));        // any call
        assert!(generic("$VAR = \"$KEY\""));       // any string assignment
        assert!(generic("$LOGGER_OBJ.$LOGGER_CALL($FMT,...)")); // any method call
        assert!(generic("$X == $X"));              // any comparison
        assert!(generic("$X"));                    // any identifier
        assert!(generic("$KEY: $VALUE"));          // any yaml pair
    }

    #[test]
    fn drops_bare_keyword_patterns() {
        assert!(generic("return ..."));
        assert!(generic("raise \"...\""));
        assert!(generic("raw"));                   // bare common word
        assert!(generic("import \"$IMPORT\""));
    }

    #[test]
    fn drops_bare_member_access() {
        assert!(generic("$RESP.content"));
        assert!(generic("$X.$FUNC"));
        assert!(generic("$STR.html_safe"));
    }

    #[test]
    fn keeps_anchored_security_patterns() {
        // Real anchors -> kept.
        assert!(!generic("eval(...)"));
        assert!(!generic("pickle.loads(...)"));
        assert!(!generic("subprocess.call(..., shell=True)"));
        assert!(!generic("os.system(...)"));
        // Fully-literal patterns (no metavariable) are kept even without
        // alphanumeric content.
        assert!(!generic("[\"*\"]"));
        assert!(!generic("/chat/completions"));
    }
}

#[cfg(test)]
mod secret_gate_tests {
    use super::match_rule;
    use crate::matcher::semantics::FileSemantics;
    use crate::rule::Rule;
    use std::path::Path;

    // The real Okta API token rule shape (gitleaks-derived). `languages:
    // [generic]` means it runs against every file.
    const OKTA_RULE: &str = r#"
id: CBR-SEC-OKTA-API-TOKEN
title: "Okta API Token"
severity: critical
languages: ['generic']
message: "Okta API Token detected in source code."
regex: |
  (?i)okta[^\n]{0,50}\b00[A-Za-z0-9_-]{40}\b
"#;

    fn run(line: &str) -> Vec<crate::finding::Finding> {
        let rule: Rule = serde_yaml::from_str(OKTA_RULE).unwrap();
        let sem = FileSemantics::default();
        match_rule(&rule, Path::new("pkg.json"), line, &sem, None)
    }

    #[test]
    fn suppresses_lockfile_integrity_blob() {
        // A chunk of an npm `integrity` sha512 base64 blob that happens
        // to contain the letters o-k-t-a and a `\b`-anchored 00+40 run --
        // the exact FP that fired 7k+ times on `.json` files. The match
        // is flush against more base64 on both sides, so the gate drops
        // it. (`okta` is preceded by a base64 char; the 00-run is `/`-
        // anchored and `+`-terminated inside the blob.)
        let line = r#"  "integrity": "sha512okta/001234567890123456789012345678901234567890+Zz==""#;
        // Sanity: the raw regex *does* match this line -- the gate is what
        // suppresses it, not a failure to match.
        assert!(run(line).is_empty(), "integrity-hash blob must not report an Okta token");
    }

    #[test]
    fn still_reports_real_delimited_token() {
        // A genuine hardcoded Okta token, quote-delimited -- must fire.
        let line = r#"OKTA_API_TOKEN = "00aBcDeFgH1234567890aBcDeFgH1234567890aBcD""#;
        assert_eq!(run(line).len(), 1, "a real delimited Okta token must still be reported");
    }
}
