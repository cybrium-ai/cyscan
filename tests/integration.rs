//! End-to-end test: run the built cyscan binary against the fixture
//! directory and assert we see the expected rule IDs.

use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn fixture_scan_reports_expected_rule_ids() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let fixtures = format!("{manifest}/tests/fixtures");
    let rules    = format!("{manifest}/rules");

    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", &fixtures, "--rules", &rules, "--format", "text"])
        .assert()
        .stdout(predicate::str::contains("CBR-PY-SQLI-STRING-CONCAT"))
        .stdout(predicate::str::contains("CBR-SECRETS-AWS-KEY"))
        .stdout(predicate::str::contains("CBR-JS-XSS-INNER-HTML"));
}

/// v1.2.2 recall set: detections that were missed when the keyword sat on
/// its own line of a multi-line call, plus three rules added in 1.2.2.
#[test]
fn fixture_scan_reports_runtime_recall_set() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let fixture  = format!("{manifest}/tests/fixtures/bad_runtime.py");
    let rules    = format!("{manifest}/rules");

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", &fixture, "--rules", &rules, "--format", "json"])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    for id in &[
        "CBR-PY-SUBPROCESS-SHELL-TRUE",
        "CBR-PY-REQUESTS-VERIFY-FALSE",
        "CBR-PY-JWT-VERIFY-DISABLED",
        "CBR-PY-SQLI-FORMATTED-QUERY",
        "CBR-PY-XML-UNSAFE-PARSE",
    ] {
        assert!(stdout.contains(id), "expected {id} in output:\n{stdout}");
    }
    // The parameterised query must not be reported.
    assert_eq!(stdout.matches("CBR-PY-SQLI-FORMATTED-QUERY").count(), 1,
        "formatted-query rule should fire exactly once:\n{stdout}");
}

#[test]
fn fix_dry_run_writes_nothing() {
    use std::fs;
    let manifest = env!("CARGO_MANIFEST_DIR");
    let src = format!("{manifest}/tests/fixtures");
    let tmp = tempfile::tempdir().unwrap();
    copy_tree(std::path::Path::new(&src), tmp.path());
    let before = fs::read(tmp.path().join("bad.py")).unwrap();
    let rules  = format!("{manifest}/rules");

    Command::cargo_bin("cyscan").unwrap()
        .args(["fix", tmp.path().to_str().unwrap(), "--rules", &rules, "--dry-run"])
        .assert()
        .stdout(predicate::str::contains("+++").and(predicate::str::contains("---")));

    let after = fs::read(tmp.path().join("bad.py")).unwrap();
    assert_eq!(before, after, "dry-run must not modify source files");
}

#[test]
fn fix_patches_files_and_writes_backups() {
    use std::fs;
    let manifest = env!("CARGO_MANIFEST_DIR");
    let src = format!("{manifest}/tests/fixtures");
    let tmp = tempfile::tempdir().unwrap();
    copy_tree(std::path::Path::new(&src), tmp.path());
    let rules  = format!("{manifest}/rules");

    Command::cargo_bin("cyscan").unwrap()
        .args(["fix", tmp.path().to_str().unwrap(), "--rules", &rules])
        .assert()
        .success();

    assert!(tmp.path().join("bad.py.cyscan-bak").exists(), "python backup missing");
    assert!(tmp.path().join("bad.go.cyscan-bak").exists(), "go backup missing");

    let py = fs::read_to_string(tmp.path().join("bad.py")).unwrap();
    assert!(!py.contains("AKIA1234567890ABCDEF"), "AWS key not spliced out: {py}");
    let go = fs::read_to_string(tmp.path().join("bad.go")).unwrap();
    assert!(go.contains("InsecureSkipVerify: false"), "TLS fix not applied: {go}");
    assert!(go.contains(r#""crypto/sha256""#), "weak-hash fix not applied: {go}");

    // After fixing, re-scan and verify the FIXED rules are gone.
    // Use regex to match rule IDs at finding-header position (not in snippets).
    let rescan = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", &rules, "--format", "text"])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&rescan.stdout);
    // Check that fixed rules don't appear as finding headers (] RULE_ID path)
    for fixed_rule in &["CBR-GO-TLS-INSECURE-SKIP-VERIFY", "CBR-GO-WEAK-HASH", "CBR-SECRETS-AWS-KEY"] {
        let header_pattern = format!("]  {fixed_rule}  ");
        assert!(!stdout.contains(&header_pattern),
            "Rule {fixed_rule} should not appear as a finding after fix.\nOutput: {stdout}");
    }
}

#[test]
fn supply_detects_advisories_typosquat_and_policy() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let target = format!("{manifest}/tests/fixtures/lockfiles");
    let rules  = format!("{manifest}/rules");

    Command::cargo_bin("cyscan").unwrap()
        .args(["supply", &target, "--rules", &rules, "--format", "text"])
        .assert()
        // npm advisory (event-stream)
        .stdout(predicate::str::contains("GHSA-mh6f-8j2x-4483"))
        // pypi advisory (urllib3)
        .stdout(predicate::str::contains("GHSA-vqm2-6jp7-jqvx"))
        // crates advisory (tokio 1.7.3)
        .stdout(predicate::str::contains("GHSA-w36q-p22w-6q94"))
        // typosquat: `reakt` vs `react`
        .stdout(predicate::str::contains("CBR-SUPPLY-TYPOSQUAT"))
        // user policy rule from rules/supply/
        .stdout(predicate::str::contains("CBR-DEP-EVENT-STREAM-MALWARE"));
}

#[test]
fn supply_offline_tampering_fires_on_synthetic_lockfiles() {
    // Build a synthetic project root with three lockfiles exercising
    // each offline tampering finding ID:
    //   • Cargo.lock with a malformed sha256 (CYSCAN-TAMPER-002)
    //   • npm package-lock.json with a clean entry + a missing-integrity
    //     entry (CYSCAN-TAMPER-001)
    //   • Two Cargo.lock files both pinning the same crate but with
    //     different sha256s (CYSCAN-TAMPER-003)
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();

    // (1) Cargo.lock with malformed sha256 — only 8 hex chars instead of 64.
    fs::create_dir_all(tmp.path().join("a")).unwrap();
    fs::write(tmp.path().join("a/Cargo.lock"), r#"
[[package]]
name = "anyhow"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "deadbeef"
"#).unwrap();

    // (2) Cargo.lock conflicting on the same (name, version) with a
    //     different (well-formed) sha256.
    fs::create_dir_all(tmp.path().join("b")).unwrap();
    fs::write(tmp.path().join("b/Cargo.lock"), &format!(r#"
[[package]]
name = "anyhow"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{}"
"#, "0".repeat(64))).unwrap();
    // Same as (a)/anyhow but in another lockfile = conflicting hashes.
    fs::create_dir_all(tmp.path().join("c")).unwrap();
    fs::write(tmp.path().join("c/Cargo.lock"), &format!(r#"
[[package]]
name = "anyhow"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{}"
"#, "1".repeat(64))).unwrap();

    // (3) npm package-lock.json with one missing-integrity entry.
    fs::write(tmp.path().join("package-lock.json"), r#"{
        "name": "test", "version": "1.0.0", "lockfileVersion": 3,
        "packages": {
            "": {},
            "node_modules/no-integrity-pkg": {
                "version": "1.0.0"
            }
        }
    }"#).unwrap();

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["supply", tmp.path().to_str().unwrap(), "--no-advisories", "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let ids: Vec<&str> = json.as_array().unwrap().iter()
        .filter_map(|f| f["rule_id"].as_str())
        .collect();
    assert!(ids.contains(&"CYSCAN-TAMPER-002"),
        "expected malformed-integrity finding; got rule ids: {ids:?}");
    assert!(ids.contains(&"CYSCAN-TAMPER-003"),
        "expected conflicting-integrity finding; got rule ids: {ids:?}");
    assert!(ids.contains(&"CYSCAN-TAMPER-001"),
        "expected missing-integrity finding; got rule ids: {ids:?}");
}

#[test]
fn supply_offline_tampering_silent_on_clean_lockfile() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("Cargo.lock"), &format!(r#"
[[package]]
name = "anyhow"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{}"
"#, "0".repeat(64))).unwrap();

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["supply", tmp.path().to_str().unwrap(), "--no-advisories", "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let tamper_findings: Vec<_> = json.as_array().unwrap().iter()
        .filter(|f| f["rule_id"].as_str().map_or(false, |s| s.starts_with("CYSCAN-TAMPER")))
        .collect();
    assert_eq!(tamper_findings.len(), 0,
        "clean lockfile should produce no tampering findings; got {tamper_findings:?}");
}

#[test]
fn k8s_rule_fires_on_manifest_but_not_on_github_workflow() {
    // A rule with `languages: ['kubernetes']` only applies to YAML
    // files whose head sniffs as K8s (apiVersion: + kind:).
    // GitHub Actions workflows look like YAML but are not K8s — they
    // must NOT be matched.
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("k8s-only.yml"), r#"
id: TEST-K8S-ONLY
title: "Sensitive ConfigMap key"
severity: medium
languages: ['kubernetes']
regex: |
  (?i)(?:password|secret|token)\s*:\s*\S+
message: "matched"
"#).unwrap();

    fs::write(tmp.path().join("configmap.yaml"), r#"
apiVersion: v1
kind: ConfigMap
metadata:
  name: app
data:
  password: "dontstoreme"
"#).unwrap();
    fs::write(tmp.path().join("workflow.yaml"), r#"
name: CI
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      SECRET: ${{ secrets.MY_SECRET }}
"#).unwrap();

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let hits: Vec<&serde_json::Value> = json.as_array().unwrap().iter()
        .filter(|f| f["rule_id"].as_str() == Some("TEST-K8S-ONLY"))
        .collect();
    let files: Vec<&str> = hits.iter()
        .filter_map(|f| f["file"].as_str().and_then(|p| p.split('/').last()))
        .collect();
    assert!(files.contains(&"configmap.yaml"),
        "rule must fire on the K8s manifest; got {files:?}");
    assert!(!files.contains(&"workflow.yaml"),
        "rule must NOT fire on the GitHub workflow YAML; got {files:?}");
}

#[test]
fn paths_include_filter_scopes_rule_to_glob() {
    // A rule with `paths.include: ["**/k8s/**"]` should only fire on
    // files under a `k8s/` directory anywhere in the tree.
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("scoped.yml"), r#"
id: TEST-PATHS-INCLUDE
title: "Scoped rule"
severity: low
languages: ['generic']
regex: "TODO"
paths:
  include:
    - "**/k8s/**"
message: "matched"
"#).unwrap();

    // .conf is routed to Lang::Generic by the file walker.
    fs::create_dir(tmp.path().join("k8s")).unwrap();
    fs::write(tmp.path().join("k8s/deploy.conf"), "some TODO here\n").unwrap();
    fs::write(tmp.path().join("readme.conf"),     "another TODO here\n").unwrap();

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let hits: Vec<&serde_json::Value> = json.as_array().unwrap().iter()
        .filter(|f| f["rule_id"].as_str() == Some("TEST-PATHS-INCLUDE"))
        .collect();
    let files: Vec<&str> = hits.iter()
        .filter_map(|f| f["file"].as_str().and_then(|p| p.split('/').last()))
        .collect();
    assert!(files.contains(&"deploy.conf"),
        "rule must fire on k8s/ file; got {files:?}");
    assert!(!files.contains(&"readme.conf"),
        "rule must NOT fire outside k8s/; got {files:?}");
}

#[test]
fn supply_no_advisories_flag_skips_osv() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let target = format!("{manifest}/tests/fixtures/lockfiles");
    let rules  = format!("{manifest}/rules");

    Command::cargo_bin("cyscan").unwrap()
        .args(["supply", &target, "--rules", &rules, "--no-advisories", "--format", "text"])
        .assert()
        // Policy + typosquat still fire.
        .stdout(predicate::str::contains("CBR-DEP-EVENT-STREAM-MALWARE"))
        // But no GHSA-prefixed advisory findings.
        .stdout(predicate::str::contains("GHSA-").not());
}

// ─── Semgrep-max DSL parity (Phase B) ───────────────────────────────────────

#[test]
fn dsl_metavariable_regex_filters_capture() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("metavar_re.yml"), r#"
id: TEST-MR
title: "URL token"
severity: low
languages: [python]
regex: "TOKEN_[A-Za-z0-9_]+"
metavariable_regex:
  match: "^TOKEN_[A-Z]{6,}$"
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("a.py"), "x = TOKEN_short\ny = TOKEN_LONGENOUGH\n").unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("TOKEN_LONGENOUGH"))
        .stdout(predicate::str::contains("TOKEN_short").not());
}

#[test]
fn dsl_pattern_not_regex_suppresses_matched_span() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("not_re.yml"), r#"
id: TEST-PNR
title: "Naked SELECT"
severity: medium
languages: [python]
regex: "SELECT \\* FROM"
pattern_not_regex:
  - "WHERE id ="
message: "matched"
"#).unwrap();
    let src = tmp.path().join("a.py");
    fs::write(&src, "x = \"SELECT * FROM users\"\n").unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("TEST-PNR"));

    fs::write(&src, "x = \"SELECT * FROM users WHERE id = 1\"\n").unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("TEST-PNR").not());
}

// ─── metavariable-pattern (nested AST) + cross-language + pattern-where ───

#[test]
fn metavariable_pattern_ast_filters_capture_with_inner_pattern() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("nested.yml"), r#"
id: TEST-MV-AST
title: "JS in HTML script"
severity: high
languages: [generic]
regex: "<script>([^<]*)</script>"
metavariable_pattern_ast:
  match:
    pattern: eval(...)
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("page.env"), r#"
<html><script>console.log("hi")</script></html>
<html><script>eval(payload)</script></html>
"#).unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("eval(payload)"))
        .stdout(predicate::str::contains("console.log").not());
}

#[test]
fn metavariable_pattern_ast_cross_language_re_parses_capture() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("xlang.yml"), r#"
id: TEST-MV-XLANG
title: "JS inside HTML template"
severity: high
languages: [generic]
regex: "<script[^>]*>([^<]*)</script>"
metavariable_pattern_ast:
  match:
    language: javascript
    regex: "eval\\s*\\("
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("page.env"), r#"
<script type="text/javascript">eval(window.location.hash.slice(1))</script>
<script>safe()</script>
"#).unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("eval(window.location.hash"))
        .stdout(predicate::str::contains("<script>safe()</script>").not());
}

#[test]
fn pattern_where_evaluates_compound_boolean_expression() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("where.yml"), r#"
id: TEST-PWHERE
title: "long admin token"
severity: medium
languages: [python]
regex: "TOKEN\\s*=\\s*['\"]([^'\"]+)['\"]"
pattern_where: 'len($match) > 10 and $match contains "admin"'
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("a.py"), r#"
TOKEN = "shortadmin"
TOKEN = "admin-long-token-with-more"
TOKEN = "regular-long-token-no-keyword"
"#).unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("admin-long-token-with-more"))
        .stdout(predicate::str::contains("shortadmin").not())
        .stdout(predicate::str::contains("regular-long-token-no-keyword").not());
}

#[test]
fn pattern_where_supports_not_and_or_with_grouping() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("where_or.yml"), r#"
id: TEST-PWHERE-OR
title: "a or b but not test"
severity: low
languages: [python]
regex: "VAL\\s*=\\s*['\"]([^'\"]+)['\"]"
pattern_where: '($match contains "alpha" or $match contains "beta") and not $match contains "test"'
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("a.py"), r#"
VAL = "alpha"
VAL = "alphatest"
VAL = "beta"
VAL = "gamma"
"#).unwrap();
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let hits: Vec<&serde_json::Value> = json.as_array().unwrap().iter()
        .filter(|f| f["rule_id"].as_str() == Some("TEST-PWHERE-OR"))
        .collect();
    let texts: Vec<&str> = hits.iter()
        .filter_map(|h| h["snippet"].as_str())
        .collect();
    assert!(texts.iter().any(|t| t.contains("alpha") && !t.contains("alphatest")),
        "should fire on alpha; got {texts:?}");
    assert!(texts.iter().any(|t| t.contains("beta")),
        "should fire on beta; got {texts:?}");
    assert!(!texts.iter().any(|t| t.contains("alphatest")),
        "should NOT fire on alphatest (not contains test); got {texts:?}");
    assert!(!texts.iter().any(|t| t.contains("gamma")),
        "should NOT fire on gamma; got {texts:?}");
}

// ─── metavariable-receiver-type (v0.21.0 — Checkmarx-style semantic typing) ─

#[test]
fn receiver_type_accepts_call_on_imported_module() {
    // db is bound from sqlite3.connect() — the rule's allow-list
    // contains "sqlite3", so db.execute(q) should fire.
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("recv.yml"), r#"
id: TEST-RECV-OK
title: "SQLite execute"
severity: medium
languages: [python]
regex: "(\\w+)\\.execute\\("
metavariable_receiver_type:
  match:
    - sqlite3
    - psycopg2
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("a.py"), r#"
import sqlite3
db = sqlite3.connect(':memory:')
db.execute("SELECT 1")
"#).unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("db.execute"));
}

#[test]
fn receiver_type_rejects_unrelated_local_class_with_same_method_name() {
    // foo is a local Foo() instance — Foo is not in the allow-list,
    // so foo.execute(q) must NOT fire even though the method name
    // collides with sqlite3.Connection.execute. This is the
    // false-positive class Checkmarx names "Collision FP".
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("recv.yml"), r#"
id: TEST-RECV-FP
title: "SQLite execute (typed)"
severity: medium
languages: [python]
regex: "(\\w+)\\.execute\\("
metavariable_receiver_type:
  match:
    - sqlite3
    - psycopg2
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("a.py"), r#"
class Foo:
    def execute(self, q):
        return q
foo = Foo()
foo.execute("not a sql call")
"#).unwrap();
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let hits: Vec<&serde_json::Value> = json.as_array().unwrap().iter()
        .filter(|f| f["rule_id"].as_str() == Some("TEST-RECV-FP"))
        .collect();
    assert!(hits.is_empty(), "local-class call must NOT fire; got {hits:?}");
}

#[test]
fn receiver_type_substring_match_works_in_either_direction() {
    // Allow-list says "SqlConnection" but the resolved type might
    // be "Microsoft.Data.SqlClient.SqlConnection" (or just
    // "SqlConnection" on its own). Either should be accepted.
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("recv.yml"), r#"
id: TEST-RECV-SUBSTR
title: "Imported namespace alias"
severity: medium
languages: [python]
regex: "(\\w+)\\.read\\("
metavariable_receiver_type:
  match:
    - boto3
message: "matched"
"#).unwrap();
    // boto3 is imported as `s3`; the resolved alias-to-module is
    // `s3 -> boto3`, which the substring/alias path should accept.
    fs::write(tmp.path().join("a.py"), r#"
import boto3 as s3
s3.read("bucket/key")
"#).unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("s3.read"));
}

#[test]
fn receiver_type_filter_is_skipped_when_unset() {
    // Empty metavariable_receiver_type must not change behaviour —
    // the rule keeps firing on every method call.
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("recv.yml"), r#"
id: TEST-RECV-NOOP
title: "Untyped execute"
severity: low
languages: [python]
regex: "(\\w+)\\.execute\\("
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("a.py"), r#"
class Local:
    def execute(self, q): pass
x = Local()
x.execute("anything")
"#).unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("x.execute"));
}

#[test]
fn receiver_type_resolves_cross_file_class_hierarchy() {
    // class SqlCommand : DbCommand declared in B.cs.
    // foo.Execute() is called in A.cs against a SqlCommand local.
    // Rule allowlists "DbCommand". Without cross-file hierarchy this
    // would miss; with v0.22.0 it fires because the project walker
    // sees SqlCommand : DbCommand.
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("recv.yml"), r#"
id: TEST-RECV-XFILE
title: "DbCommand execute"
severity: medium
languages: [csharp]
regex: "(\\w+)\\.Execute\\("
metavariable_receiver_type:
  match:
    - DbCommand
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("B.cs"), r#"
namespace App;
public class DbCommand { public void Execute() {} }
public class SqlCommand : DbCommand { }
"#).unwrap();
    fs::write(tmp.path().join("A.cs"), r#"
namespace App;
class Caller {
    void Run() {
        SqlCommand cmd = new SqlCommand();
        cmd.Execute();
    }
}
"#).unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("cmd.Execute"));
}

#[test]
fn receiver_type_respects_php_method_shadowing() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("recv.yml"), r#"
id: TEST-RECV-PHP
title: "PDO prepare"
severity: high
languages: [php]
regex: "\\$([A-Za-z_][A-Za-z_0-9]*)\\s*->\\s*prepare\\("
metavariable_receiver_type:
  match:
    - PDO
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("App.php"), r#"<?php
class App {
    public function run() {
        $conn = new PDO("sqlite::memory:");
        $conn->prepare("SELECT outer");
        if (true) {
            $conn = "shadow-string";
            $conn->prepare("SELECT inner");
        }
    }
}
"#).unwrap();
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let hits: Vec<&serde_json::Value> = json.as_array().unwrap().iter()
        .filter(|f| f["rule_id"].as_str() == Some("TEST-RECV-PHP"))
        .collect();
    let texts: Vec<String> = hits.iter()
        .filter_map(|h| h["snippet"].as_str().map(String::from))
        .collect();
    assert!(texts.iter().any(|t| t.contains("SELECT outer")),
        "outer PDO should fire; got {texts:?}");
}

#[test]
fn receiver_type_respects_ruby_method_shadowing() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("recv.yml"), r#"
id: TEST-RECV-RUBY
title: "SQLite3 execute"
severity: medium
languages: [ruby]
regex: "([a-z_][a-z_0-9]*)\\s*\\.\\s*execute\\("
metavariable_receiver_type:
  match:
    - SQLite3
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("app.rb"), r#"
require 'sqlite3'
db = SQLite3.new
db.execute("SELECT 1")
"#).unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("db.execute"));
}

#[test]
fn receiver_type_respects_in_method_shadowing() {
    // Java: outer `Connection conn` from java.sql is shadowed inside
    // an `if {}` block by `String conn`. The rule allowlists
    // java.sql.Connection. The OUTER call should fire; the INNER
    // (where conn is a String) must NOT.
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("recv.yml"), r#"
id: TEST-RECV-SHADOW
title: "Connection prepareStatement"
severity: high
languages: [java]
regex: "(\\w+)\\.prepareStatement\\("
metavariable_receiver_type:
  match:
    - java.sql.Connection
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("App.java"), r#"
import java.sql.Connection;
class App {
    void run(Connection makeConn) {
        Connection conn = makeConn;
        conn.prepareStatement("SELECT outer");
        if (true) {
            String conn = "shadowed";
            conn.prepareStatement("SELECT inner");
        }
    }
}
"#).unwrap();
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let hits: Vec<&serde_json::Value> = json.as_array().unwrap().iter()
        .filter(|f| f["rule_id"].as_str() == Some("TEST-RECV-SHADOW"))
        .collect();
    let texts: Vec<String> = hits.iter()
        .filter_map(|h| h["snippet"].as_str().map(String::from))
        .collect();
    assert!(texts.iter().any(|t| t.contains("SELECT outer")),
        "outer Connection should fire; got {texts:?}");
    assert!(!texts.iter().any(|t| t.contains("SELECT inner")),
        "inner String shadow must NOT fire; got {texts:?}");
}

// ─── metavariable-analysis (v0.19.0 — Semgrep Pro parity) ──────────────────

#[test]
fn metavariable_analysis_redos_filters_safe_patterns() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("redos.yml"), r#"
id: TEST-MV-REDOS
title: "ReDoS regex"
severity: high
languages: [python]
regex: "RE\\s*=\\s*r['\"]([^'\"]+)['\"]"
metavariable_analysis:
  match: redos
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("a.py"), r#"
SAFE_RE = r'^[A-Za-z0-9_-]+$'
RISKY_RE = r'(a+)+'
"#).unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("(a+)+"))
        .stdout(predicate::str::contains("[A-Za-z0-9_-]+").not());
}

#[test]
fn metavariable_analysis_entropy_filters_low_entropy_strings() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("entropy.yml"), r#"
id: TEST-MV-ENTROPY
title: "high-entropy literal"
severity: medium
languages: [python]
regex: "TOKEN\\s*=\\s*['\"]([^'\"]+)['\"]"
metavariable_analysis:
  match: entropy
message: "matched"
"#).unwrap();
    fs::write(tmp.path().join("a.py"), r#"
TOKEN = "hello world example"
TOKEN = "xK7zP9mNvL2qR5tY8wB3aE6h"
"#).unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("xK7zP9mNvL2qR5tY8wB3aE6h"))
        .stdout(predicate::str::contains("hello world example").not());
}

// ─── Cross-service evidence + aggregation + path prefix (v0.17.0) ──────────

#[test]
fn xservice_path_prefix_composes_for_spring_class_level_mapping() {
    // Spring lets @RequestMapping("/api") at class level compose with
    // @PostMapping("/users") at method level → "/api/users". This must
    // match a C# client calling "/api/users".
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("Auth.cs"), r#"
public class Auth {
    public async Task Run() {
        await httpClient.PostAsync("/api/users", body);
    }
}
"#).unwrap();
    fs::write(tmp.path().join("UserService.java"), r#"
@RequestMapping("/api")
public class UserService {
    @PostMapping("/users")
    public Response create(@RequestBody Body b) { return null; }
}
"#).unwrap();
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["xservice", tmp.path().to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let links = map["links"].as_array().unwrap();
    let cs_to_java = links.iter().find(|l| {
        l["client"]["language"].as_str() == Some("csharp")
            && l["handler"].is_object()
            && l["handler"]["language"].as_str() == Some("java")
    });
    assert!(
        cs_to_java.is_some(),
        "C# /api/users should match Java @RequestMapping(/api) + @PostMapping(/users); got {:#?}",
        links,
    );
}

#[test]
fn scan_findings_in_handler_carry_cross_service_callers_evidence() {
    use std::fs;
    let tmp   = tempfile::tempdir().unwrap();
    let cs    = tmp.path().join("auth");
    let py    = tmp.path().join("svc");
    let rules = tmp.path().join("rules");
    fs::create_dir(&cs).unwrap();
    fs::create_dir(&py).unwrap();
    fs::create_dir(&rules).unwrap();

    fs::write(cs.join("Auth.cs"), r#"
public class Auth {
    public async Task Run() {
        await httpClient.PostAsync("/svc/danger", body);
    }
}
"#).unwrap();
    fs::write(py.join("svc.py"), r#"
@app.route("/svc/danger", methods=["POST"])
def handler():
    DANGER_TOKEN
"#).unwrap();
    fs::write(rules.join("danger.yml"), r#"
id: TEST-XSVC-CALLERS
title: "danger"
severity: high
languages: [python]
regex: "DANGER_TOKEN"
message: "matched"
"#).unwrap();

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let hit = json.as_array().unwrap().iter()
        .find(|f| f["rule_id"].as_str() == Some("TEST-XSVC-CALLERS"))
        .expect("rule should fire on the handler");
    let callers = hit["evidence"]["cross_service_callers"].as_array()
        .expect("cross_service_callers evidence should be present");
    assert!(
        !callers.is_empty(),
        "callers list should include the C# upstream caller, got {:?}", callers,
    );
    assert_eq!(callers[0]["language"].as_str(), Some("csharp"));
    assert_eq!(callers[0]["method"].as_str(),   Some("POST"));
    assert_eq!(callers[0]["path"].as_str(),     Some("/svc/danger"));
}

#[test]
fn xservice_dot_and_mermaid_render_for_polyglot_graph() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("Auth.cs"), r#"
public class Auth { public async Task R() { await httpClient.PostAsync("/x", b); } }
"#).unwrap();
    fs::write(tmp.path().join("svc.py"), r#"
@app.route("/x", methods=["POST"])
def h(): pass
"#).unwrap();
    let dot = Command::cargo_bin("cyscan").unwrap()
        .args(["xservice", tmp.path().to_str().unwrap(), "-f", "dot"])
        .assert().success().get_output().stdout.clone();
    let dot = String::from_utf8(dot).unwrap();
    assert!(dot.starts_with("digraph cyscan_xservice"), "DOT preamble missing: {dot}");
    assert!(dot.contains("POST /x"), "DOT should label edge with method+path");

    let mer = Command::cargo_bin("cyscan").unwrap()
        .args(["xservice", tmp.path().to_str().unwrap(), "-f", "mermaid"])
        .assert().success().get_output().stdout.clone();
    let mer = String::from_utf8(mer).unwrap();
    assert!(mer.starts_with("graph LR"), "Mermaid preamble missing: {mer}");
    assert!(mer.contains("|POST /x|"), "Mermaid edge missing label");
}

// ─── Cross-service API contract (Option 1 / v0.16.0) ───────────────────────

#[test]
fn xservice_pairs_csharp_client_to_java_to_python() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let cs   = tmp.path().join("auth");
    let java = tmp.path().join("user-svc");
    let py   = tmp.path().join("db");
    fs::create_dir(&cs).unwrap();
    fs::create_dir(&java).unwrap();
    fs::create_dir(&py).unwrap();

    fs::write(cs.join("AuthController.cs"), r#"
public class AuthController {
    public async Task<Response> Login(LoginRequest body) {
        return await httpClient.PostAsync("/api/users/{id}/login", body);
    }
}
"#).unwrap();
    fs::write(java.join("UserService.java"), r#"
@RestController
public class UserService {
    @PostMapping("/api/users/{id}/login")
    public Response login(@PathVariable String id, @RequestBody LoginRequest body) {
        return restTemplate.getForObject("/db/lookup/{id}", Response.class);
    }
}
"#).unwrap();
    fs::write(py.join("db.py"), r#"
@app.route("/db/lookup/<id>", methods=["GET"])
def lookup(id):
    return {"user": id}
"#).unwrap();

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["xservice", tmp.path().to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let links = map["links"].as_array().unwrap();
    assert!(links.len() >= 2, "expected >= 2 links, got {}", links.len());

    // Find the C# → Java link
    let cs_to_java = links.iter().find(|l| {
        l["client"]["language"].as_str() == Some("csharp")
            && l["handler"].is_object()
            && l["handler"]["language"].as_str() == Some("java")
    });
    assert!(cs_to_java.is_some(), "C# → Java link should exist; got {:#?}", links);

    // Find the Java → Python link
    let java_to_py = links.iter().find(|l| {
        l["client"]["language"].as_str() == Some("java")
            && l["handler"].is_object()
            && l["handler"]["language"].as_str() == Some("python")
    });
    assert!(java_to_py.is_some(), "Java → Python link should exist; got {:#?}", links);
}

#[test]
fn xservice_normalises_path_param_styles() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("client.py"), r#"
requests.get("/users/123")
"#).unwrap();
    fs::write(tmp.path().join("server.py"), r#"
@app.route("/users/<id>", methods=["GET"])
def view(id): pass
"#).unwrap();
    // Different param styles in client vs server — must still match.
    fs::write(tmp.path().join("openapi.yaml"), r#"
openapi: 3.0.0
info: { title: t, version: 1 }
paths:
  /users/{id}:
    get:
      operationId: getUser
"#).unwrap();
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["xservice", tmp.path().to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout.clone();
    let map: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let specs = map["specs"].as_array().unwrap();
    assert!(!specs.is_empty(), "openapi.yaml should be discovered");
    let ops = specs[0]["operations"].as_array().unwrap();
    assert!(
        ops.iter().any(|op| op["normalised_path"].as_str() == Some("/users/{}")),
        "openapi op should normalise to /users/{{}}, got {:?}", ops,
    );
}

// ─── Engine depth: dynamic dispatch / decorators / metaprogramming ────────

#[test]
fn callable_alias_extracted_for_eval() {
    // Phase A — `f = eval` should populate callable_aliases.
    let src = "f = eval\n";
    let s = cyscan::matcher::semantics::extract(cyscan::lang::Lang::Python, src);
    assert_eq!(
        s.callable_aliases.get("f").map(|s| s.as_str()),
        Some("eval"),
        "callable_aliases should map `f -> eval`, got {:?}",
        s.callable_aliases,
    );
}

#[test]
fn decorator_implies_framework_for_handler() {
    // Phase C — a function decorated `@app.route` makes a `frameworks: [flask]`
    // rule fire even when the file's import doesn't pull from flask directly.
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    let src   = tmp.path().join("src");
    fs::create_dir(&rules).unwrap();
    fs::create_dir(&src).unwrap();

    fs::write(rules.join("flask_only.yml"), r#"
id: TEST-DECO-FW
title: "Flask handler bug"
severity: high
languages: [python]
frameworks: [flask]
regex: "DANGER"
message: "matched"
"#).unwrap();
    fs::write(src.join("handler.py"), r#"
from app import app

@app.route("/x", methods=["POST"])
def view():
    DANGER
"#).unwrap();

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", src.to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let hits: Vec<&serde_json::Value> = json.as_array().unwrap().iter()
        .filter(|f| f["rule_id"].as_str() == Some("TEST-DECO-FW"))
        .collect();
    assert_eq!(hits.len(), 1, "decorator-implied framework should fire the rule");
    let fw = &hits[0]["evidence"]["framework"];
    assert!(fw.is_array(), "framework evidence should be array, got {:?}", fw);
    let fws: Vec<&str> = fw.as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert!(fws.contains(&"flask"), "should report flask via decorator, got {:?}", fws);
}

#[test]
fn metaprogrammed_class_surfaces_in_evidence() {
    // Phase D — class with `metaclass=` should be flagged on every
    // finding inside its body so reviewers know to double-check.
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    let src   = tmp.path().join("src");
    fs::create_dir(&rules).unwrap();
    fs::create_dir(&src).unwrap();
    fs::write(rules.join("meta.yml"), r#"
id: TEST-META
title: "danger in class"
severity: low
languages: [python]
regex: "DANGER"
message: "matched"
"#).unwrap();
    fs::write(src.join("plugin.py"), r#"
class Plugin(metaclass=Registry):
    DANGER
"#).unwrap();
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", src.to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let hit = json.as_array().unwrap().iter()
        .find(|f| f["rule_id"].as_str() == Some("TEST-META"))
        .expect("rule should fire");
    let mp = &hit["evidence"]["metaprogrammed_class"];
    assert!(mp.is_object(), "metaprogrammed_class evidence should be present");
    assert_eq!(mp["class"].as_str(), Some("Plugin"));
    let reasons: Vec<&str> = mp["reasons"].as_array().unwrap().iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        reasons.iter().any(|r| r.contains("metaclass=")),
        "reasons should mention metaclass, got {:?}", reasons,
    );
}

// ─── Inter-procedural dataflow tests (Gap A4) ───────────────────────────────

#[test]
fn dataflow_require_reachable_suppresses_when_no_source_reaches_sink() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    let src   = tmp.path().join("src");
    fs::create_dir(&rules).unwrap();
    fs::create_dir(&src).unwrap();

    fs::write(rules.join("sqli.yml"), r#"
id: TEST-DF-SQLI
title: "SQL string-format"
severity: high
languages: [python]
regex: "SELECT \\* FROM users WHERE"
dataflow:
  require_reachable: true
message: "matched"
"#).unwrap();

    // Variant A — tainted source (request.GET) reaches format_query → fire
    fs::write(src.join("util.py"), r#"
def format_query(name):
    return f"SELECT * FROM users WHERE name = '{name}'"
"#).unwrap();
    fs::write(src.join("handler.py"), r#"
from util import format_query

def handle_request(request):
    user = request.GET.get("name")
    return format_query(user)
"#).unwrap();

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", src.to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let arr  = json.as_array().unwrap();
    let hits: Vec<&serde_json::Value> = arr.iter()
        .filter(|f| f["rule_id"].as_str() == Some("TEST-DF-SQLI"))
        .collect();
    assert_eq!(hits.len(), 1, "tainted source should make the rule fire, got {} hits", hits.len());
    let ev = &hits[0]["evidence"];
    assert_eq!(
        ev["dataflow_reachable"].as_bool(),
        Some(true),
        "evidence.dataflow_reachable should be true",
    );
    assert!(
        ev["dataflow_path"].is_array(),
        "evidence.dataflow_path should be a list, got {:?}",
        ev["dataflow_path"],
    );

    // Variant B — replace handler with a hardcoded call (no source) →
    // the same rule should NOT fire because require_reachable: true.
    fs::write(src.join("handler.py"), r#"
from util import format_query

def boot():
    return format_query("admin")
"#).unwrap();

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", src.to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let hits: Vec<&serde_json::Value> = json.as_array().unwrap().iter()
        .filter(|f| f["rule_id"].as_str() == Some("TEST-DF-SQLI"))
        .collect();
    assert_eq!(
        hits.len(),
        0,
        "require_reachable: true should suppress findings when no source reaches the sink",
    );
}

#[test]
fn dataflow_path_carries_source_kind_when_caller_chain_unavailable() {
    // Variant where the source is a built-in (request.GET.get) — the
    // caller chain ends at the source's host function, not at another
    // user-defined function. dataflow_path should still surface the
    // source kind so reviewers see WHERE the taint comes from.
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    let src   = tmp.path().join("src");
    fs::create_dir(&rules).unwrap();
    fs::create_dir(&src).unwrap();

    fs::write(rules.join("sqli.yml"), r#"
id: TEST-DF-PATH
title: "df-path"
severity: medium
languages: [python]
regex: "SELECT \\*"
dataflow: { require_reachable: true }
message: "matched"
"#).unwrap();
    fs::write(src.join("util.py"), r#"
def format_query(name):
    return f"SELECT * FROM users WHERE name = '{name}'"
"#).unwrap();
    fs::write(src.join("h.py"), r#"
from util import format_query
def handle(request):
    return format_query(request.GET.get("name"))
"#).unwrap();

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", src.to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout.clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let h = json.as_array().unwrap().iter()
        .find(|f| f["rule_id"].as_str() == Some("TEST-DF-PATH"))
        .expect("rule should fire");
    let path = h["evidence"]["dataflow_path"].as_array().expect("dataflow_path array");
    let path_strs: Vec<&str> = path.iter().filter_map(|v| v.as_str()).collect();
    assert!(
        path_strs.iter().any(|p| p.starts_with("source:")),
        "dataflow_path should contain a source: entry, got {:?}",
        path_strs,
    );
}

// ─── Type-resolution + framework-propagation tests (Gap 2 + 5 / A5 + B2) ──

#[test]
fn semantics_framework_filter_only_fires_in_matching_files() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("framework_only.yml"), r#"
id: TEST-FW-DJANGO-ONLY
title: "Django-only rule"
severity: medium
languages: [python]
frameworks: [django]
regex: "FORBIDDEN"
message: "matched"
"#).unwrap();

    let django_file = tmp.path().join("with_django.py");
    fs::write(&django_file, "from django.shortcuts import redirect\nFORBIDDEN\n").unwrap();
    let plain_file = tmp.path().join("plain.py");
    fs::write(&plain_file, "FORBIDDEN\n").unwrap();

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let arr = json.as_array().unwrap();
    let hits: Vec<&serde_json::Value> = arr.iter()
        .filter(|f| f["rule_id"].as_str() == Some("TEST-FW-DJANGO-ONLY"))
        .collect();

    // Must fire exactly once — on the django file only.
    assert_eq!(hits.len(), 1, "framework filter should fire only in django file, got {} hits", hits.len());
    let hit = hits[0];
    assert!(
        hit["file"].as_str().unwrap_or("").contains("with_django.py"),
        "django hit should be on with_django.py",
    );
    let fw = &hit["evidence"]["framework"];
    assert!(fw.is_array(), "evidence.framework should be array, got {:?}", fw);
    assert_eq!(fw[0].as_str(), Some("django"));
}

#[test]
fn semantics_extracts_imports_for_python() {
    // Direct unit test through the public API. Confirms FileSemantics
    // populates imported_modules + frameworks when it sees real Python.
    let src = r#"
from django.urls import path
from django.shortcuts import redirect
import yaml
import requests

def view(req):
    target = req.GET.get("next")
    return redirect(target)
"#;
    let s = cyscan::matcher::semantics::extract(cyscan::lang::Lang::Python, src);
    assert!(s.imported_modules.contains("django.urls") || s.imported_modules.contains("django"),
        "expected django imports, got {:?}", s.imported_modules);
    assert!(s.imported_modules.contains("yaml"));
    assert!(s.imported_modules.contains("requests"));
    assert!(
        s.frameworks.contains("django"),
        "django framework should be detected from `from django.X import` lines, got {:?}", s.frameworks,
    );
}

// ─── Reachability evidence tests (Gap 4 / C3) ───────────────────────────────

#[test]
fn supply_reachability_emits_dependency_path_and_callsite_evidence() {
    // Run `cyscan supply` against the fixture lockfiles tree and verify
    // every advisory finding carries the new C3 evidence shape:
    //   - package
    //   - reachable_dependency_path (Vec<String>, falls back to [package])
    //   - reachable_dependency_path_string
    //   - reachable_callsite_count
    //   - reachability verdict on the finding itself
    let manifest = env!("CARGO_MANIFEST_DIR");
    let fixtures = format!("{manifest}/tests/fixtures/lockfiles");
    let rules    = format!("{manifest}/rules");

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["supply", &fixtures, "--rules", &rules, "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    // Pure advisory findings have rule_id `CBR-SUPPLY-GHSA-…` or
    // `CBR-SUPPLY-CVE-…` — typosquat (`CBR-SUPPLY-TYPOSQUAT`) and policy
    // (`CBR-DEP-…`) findings don't carry the dep-path evidence shape so
    // we filter them out.
    let advisories: Vec<&serde_json::Value> = json
        .as_array().unwrap().iter()
        .filter(|f| {
            let id = f["rule_id"].as_str().unwrap_or("");
            id.starts_with("CBR-SUPPLY-GHSA") || id.starts_with("CBR-SUPPLY-CVE")
        })
        .collect();
    assert!(!advisories.is_empty(), "fixture should produce at least one advisory finding");

    for f in &advisories {
        let ev = &f["evidence"];
        assert!(
            ev["package"].is_string(),
            "advisory finding must carry package evidence; got rule={} evidence={:?}",
            f["rule_id"], ev,
        );
        assert!(
            ev["reachable_dependency_path"].is_array(),
            "advisory finding must carry reachable_dependency_path",
        );
        assert!(
            ev["reachable_dependency_path_string"].is_string(),
            "advisory finding must carry reachable_dependency_path_string",
        );
        assert!(
            ev["reachable_callsite_count"].is_number(),
            "advisory finding must carry reachable_callsite_count",
        );
        // reachability verdict on the finding itself
        let verdict = f["reachability"].as_str().unwrap_or("");
        assert!(
            ["reachable", "unreachable", "unknown"].contains(&verdict),
            "reachability must be one of the three verdicts, got '{verdict}'",
        );
    }
}

// ─── DSL semantics tests (Gap 3 / B1) ───────────────────────────────────────

#[test]
fn dsl_pattern_either_groups_match_complete_branch() {
    // pattern_either_groups requires that at least one group fully matches
    // (every entry in the group satisfied somewhere in the source).
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("either_groups.yml"), r#"
id: TEST-DSL-EITHER-GROUPS
title: "Either groups"
severity: high
languages: [python]
regex: "TARGET"
pattern_either_groups:
  - ["AAA", "BBB"]
  - ["XXX", "YYY"]
message: "matched"
"#).unwrap();

    // Source where only group 1 fully matches
    let src = tmp.path().join("a.py");
    fs::write(&src, "TARGET\nAAA\nBBB\n").unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("TEST-DSL-EITHER-GROUPS"));

    // Source with neither group fully present — only AAA + XXX → no match
    fs::write(&src, "TARGET\nAAA\nXXX\n").unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("TEST-DSL-EITHER-GROUPS").not());
}

#[test]
fn dsl_pattern_not_inside_excludes_enclosing_context() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("not_inside.yml"), r#"
id: TEST-DSL-NOT-INSIDE
title: "Not inside"
severity: medium
languages: [python]
regex: "FORBIDDEN"
pattern_not_inside:
  - "def safe_zone"
message: "matched"
"#).unwrap();

    // FORBIDDEN appears outside any safe_zone → should fire
    let src = tmp.path().join("a.py");
    fs::write(&src, "x = FORBIDDEN\n").unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("TEST-DSL-NOT-INSIDE"));

    // FORBIDDEN inside def safe_zone(): block → suppressed
    fs::write(&src, "def safe_zone():\n    x = FORBIDDEN\n").unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("TEST-DSL-NOT-INSIDE").not());
}

#[test]
fn dsl_metavariable_comparisons_filter_capture() {
    // Sanity: regex matcher invokes metavariable_comparisons. With a
    // length comparison on the synthetic `match` capture we filter
    // matches that don't satisfy `len > N`.
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("metavar.yml"), r#"
id: TEST-DSL-METAVAR
title: "Long-token only"
severity: low
languages: [python]
regex: "TOKEN_[A-Z0-9]+"
metavariable_comparisons:
  - "len($match) > 10"
message: "matched"
"#).unwrap();

    let src = tmp.path().join("a.py");
    // TOKEN_ABCDEFGHIJ is 16 chars (matches), TOKEN_X is 7 (filtered out)
    fs::write(&src, "x = TOKEN_X\ny = TOKEN_ABCDEFGHIJ\n").unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", rules.to_str().unwrap(), "-f", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("TOKEN_ABCDEFGHIJ"))
        .stdout(predicate::str::contains("TOKEN_X").not());
}

// ─── Triage workflow tests (Gap 1) ──────────────────────────────────────────

#[test]
fn triage_init_set_list_and_history_work() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let tmp = tempfile::tempdir().unwrap();
    let triage_path = tmp.path().join("triage.json");

    // init
    Command::cargo_bin("cyscan").unwrap()
        .args(["triage", "init", "--path", triage_path.to_str().unwrap()])
        .assert()
        .success();
    assert!(triage_path.exists(), "triage file should be created");

    // set
    let fp = "deadbeefcafef00d";
    Command::cargo_bin("cyscan").unwrap()
        .args([
            "triage", "set", fp, "false_positive",
            "--path", triage_path.to_str().unwrap(),
            "--note", "test note",
            "--author", "anand",
        ])
        .assert()
        .success();

    // list — should contain the fingerprint and status
    Command::cargo_bin("cyscan").unwrap()
        .args(["triage", "list", "--path", triage_path.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains(fp))
        .stdout(predicate::str::contains("false_positive"));

    // history — should show one event
    Command::cargo_bin("cyscan").unwrap()
        .args(["triage", "history", fp, "--path", triage_path.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("anand"))
        .stdout(predicate::str::contains("test note"));

    let _ = manifest; // suppress unused warning when only used for cwd anchor elsewhere
}

#[test]
fn scan_applies_triage_status_and_hide_triaged() {
    use std::fs;
    let manifest = env!("CARGO_MANIFEST_DIR");
    let rules = format!("{manifest}/rules");
    let tmp = tempfile::tempdir().unwrap();

    // fixture: one Python file with eval()
    let src = tmp.path().join("vuln.py");
    fs::write(&src, "eval(user_input)\n").unwrap();
    let triage_path = tmp.path().join("triage.json");

    // initial scan to grab the fingerprint
    let out = Command::cargo_bin("cyscan").unwrap()
        .args([
            "scan", tmp.path().to_str().unwrap(),
            "--rules", &rules,
            "--format", "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let fp = json[0]["fingerprint"].as_str().unwrap().to_string();
    assert!(!fp.is_empty(), "scanner must populate finding.fingerprint");

    // mark as false_positive
    Command::cargo_bin("cyscan").unwrap()
        .args([
            "triage", "init", "--path", triage_path.to_str().unwrap(),
        ]).assert().success();
    Command::cargo_bin("cyscan").unwrap()
        .args([
            "triage", "set", &fp, "false_positive",
            "--path", triage_path.to_str().unwrap(),
        ]).assert().success();

    // re-scan with --hide-triaged: that finding should be gone
    let out2 = Command::cargo_bin("cyscan").unwrap()
        .args([
            "scan", tmp.path().to_str().unwrap(),
            "--rules", &rules,
            "--format", "json",
            "--triage", triage_path.to_str().unwrap(),
            "--hide-triaged",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json2: serde_json::Value = serde_json::from_slice(&out2).unwrap();
    let arr = json2.as_array().unwrap();
    assert!(
        arr.iter().all(|f| f["fingerprint"].as_str() != Some(&fp)),
        "triaged finding should be hidden",
    );
}

#[test]
fn triaged_findings_do_not_trigger_fail_on() {
    use std::fs;
    let manifest = env!("CARGO_MANIFEST_DIR");
    let rules = format!("{manifest}/rules");
    let tmp = tempfile::tempdir().unwrap();

    let src = tmp.path().join("vuln.py");
    fs::write(&src, "eval(user_input)\n").unwrap();
    let triage_path = tmp.path().join("triage.json");

    // Without triage → fail-on=high should exit non-zero (eval is high+)
    Command::cargo_bin("cyscan").unwrap()
        .args([
            "scan", tmp.path().to_str().unwrap(),
            "--rules", &rules,
            "--fail-on", "low",
        ])
        .assert()
        .code(1);

    // Capture fingerprint, then mark every finding as accepted_risk
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", tmp.path().to_str().unwrap(), "--rules", &rules, "--format", "json"])
        .assert()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    Command::cargo_bin("cyscan").unwrap()
        .args(["triage", "init", "--path", triage_path.to_str().unwrap()]).assert().success();
    for f in json.as_array().unwrap() {
        let fp = f["fingerprint"].as_str().unwrap();
        Command::cargo_bin("cyscan").unwrap()
            .args(["triage", "set", fp, "accepted_risk", "--path", triage_path.to_str().unwrap()])
            .assert().success();
    }

    // Now the same scan with --triage should exit 0 — all findings excluded
    Command::cargo_bin("cyscan").unwrap()
        .args([
            "scan", tmp.path().to_str().unwrap(),
            "--rules", &rules,
            "--fail-on", "low",
            "--triage", triage_path.to_str().unwrap(),
        ])
        .assert()
        .code(0);
}

/// Crypto-BOM pack (CBR-CRYPTO-*) — every classical key-gen call in the fixture
/// is an inventory target. Zero-FP: the fixture holds only real crypto calls.
#[test]
fn fixture_scan_reports_crypto_bom_set() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let fixture  = format!("{manifest}/tests/fixtures/crypto_bom.py");
    let rules    = format!("{manifest}/rules/crypto");

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", &fixture, "--rules", &rules, "--format", "json"])
        .assert()
        .get_output()
        .stdout
        .clone();
    let stdout = String::from_utf8(out).unwrap();
    for id in [
        "CBR-CRYPTO-PY-RSA-KEYGEN",
        "CBR-CRYPTO-PY-DSA-KEYGEN",
        "CBR-CRYPTO-PY-ECDSA-KEYGEN",
        "CBR-CRYPTO-PY-DH-PARAMS",
        "CBR-CRYPTO-PY-RSA-PYCRYPTODOME",
    ] {
        assert!(stdout.contains(id), "expected {id} in output:\n{stdout}");
    }
}

/// Crypto-BOM Go tranche (CBR-CRYPTO-GO-*) — classical key material, zero-FP.
#[test]
fn fixture_scan_reports_crypto_bom_go_set() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let fixture  = format!("{manifest}/tests/fixtures/crypto_bom.go");
    let rules    = format!("{manifest}/rules/crypto");

    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", &fixture, "--rules", &rules, "--format", "json"])
        .assert()
        .get_output()
        .stdout
        .clone();
    let stdout = String::from_utf8(out).unwrap();
    for id in [
        "CBR-CRYPTO-GO-RSA-KEYGEN",
        "CBR-CRYPTO-GO-ECDSA-KEYGEN",
        "CBR-CRYPTO-GO-ED25519-KEYGEN",
        "CBR-CRYPTO-GO-DSA-KEYGEN",
    ] {
        assert!(stdout.contains(id), "expected {id} in output:\n{stdout}");
    }
}

/// Crypto-BOM Java tranche (CBR-CRYPTO-JAVA-*) — regex rules, zero-FP.
#[test]
fn fixture_scan_reports_crypto_bom_java_set() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let fixture  = format!("{manifest}/tests/fixtures/CryptoBom.java");
    let rules    = format!("{manifest}/rules/crypto");
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", &fixture, "--rules", &rules, "--format", "json"])
        .assert().get_output().stdout.clone();
    let stdout = String::from_utf8(out).unwrap();
    for id in ["CBR-CRYPTO-JAVA-RSA-KEYPAIR","CBR-CRYPTO-JAVA-EC-KEYPAIR",
               "CBR-CRYPTO-JAVA-DSA-KEYPAIR","CBR-CRYPTO-JAVA-DH-KEYAGREE"] {
        assert!(stdout.contains(id), "expected {id} in output:\n{stdout}");
    }
}

/// Crypto-BOM JS/TS tranche (CBR-CRYPTO-JS-*) — tree-sitter query, zero-FP.
#[test]
fn fixture_scan_reports_crypto_bom_js_set() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let fixture  = format!("{manifest}/tests/fixtures/crypto_bom.js");
    let rules    = format!("{manifest}/rules/crypto");
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", &fixture, "--rules", &rules, "--format", "json"])
        .assert().get_output().stdout.clone();
    let stdout = String::from_utf8(out).unwrap();
    for id in ["CBR-CRYPTO-JS-RSA-KEYGEN","CBR-CRYPTO-JS-ECDSA-KEYGEN",
               "CBR-CRYPTO-JS-DSA-KEYGEN","CBR-CRYPTO-JS-ED25519-KEYGEN","CBR-CRYPTO-JS-DH-KEYGEN"] {
        assert!(stdout.contains(id), "expected {id} in output:\n{stdout}");
    }
}

/// Crypto-BOM tree-sitter tranche for languages that gained a grammar in v1.2.7
/// (C# / Ruby / PHP / Rust). Each fixture carries the classical key-gen calls
/// AND a benign block (algorithm name in a comment / string, a like-named local
/// method, a wrong method on the right receiver) that must NOT fire — proving
/// the `query`-form rules clear the zero-FP bar the `regex` rules could not.
fn crypto_bom_lang(fixture_ext: &str, expect_ids: &[&str], expect_count: usize) {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let fixture  = format!("{manifest}/tests/fixtures/crypto_bom.{fixture_ext}");
    let rules    = format!("{manifest}/rules/crypto");
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", &fixture, "--rules", &rules, "--format", "json"])
        .assert().get_output().stdout.clone();
    let stdout = String::from_utf8(out).unwrap();
    for id in expect_ids {
        assert!(stdout.contains(id), "expected {id} in {fixture_ext} output:\n{stdout}");
    }
    // Exact count locks zero-FP: the fixture's benign block (algorithm name in a
    // comment / string, a like-named local, a wrong method on the right receiver)
    // must contribute no findings, so the total equals only the vuln calls.
    let found = stdout.matches("\"rule_id\"").count();
    assert_eq!(found, expect_count,
        "{fixture_ext}: expected exactly {expect_count} findings (benign block must not fire), got {found}:\n{stdout}");
}

#[test]
fn fixture_scan_reports_crypto_bom_csharp_set() {
    crypto_bom_lang("cs",
        &["CBR-CRYPTO-CS-RSA-KEYGEN","CBR-CRYPTO-CS-ECDSA-KEYGEN","CBR-CRYPTO-CS-DSA-KEYGEN"], 6);
}

#[test]
fn fixture_scan_reports_crypto_bom_ruby_set() {
    crypto_bom_lang("rb",
        &["CBR-CRYPTO-RB-RSA-KEYGEN","CBR-CRYPTO-RB-ECDSA-KEYGEN","CBR-CRYPTO-RB-DSA-KEYGEN"], 3);
}

#[test]
fn fixture_scan_reports_crypto_bom_php_set() {
    crypto_bom_lang("php",
        &["CBR-CRYPTO-PHP-RSA-KEYGEN","CBR-CRYPTO-PHP-ECDSA-KEYGEN","CBR-CRYPTO-PHP-DSA-KEYGEN"], 5);
}

#[test]
fn fixture_scan_reports_crypto_bom_rust_set() {
    crypto_bom_lang("rs", &["CBR-CRYPTO-RS-RSA-KEYGEN"], 2);
}

/// Crypto-BOM extended backlog (T007 weak-hash signing · T008 deprecated ciphers ·
/// T009 classical-curve constants · T010 PQC-positive). Each `crypto_bom_ext.<lang>`
/// fixture mixes the real detections with a benign block (algorithm name in a
/// comment / string, a modern/OK algorithm); the exact finding count proves the
/// benign block contributes nothing.
fn crypto_bom_ext(ext: &str, expect_ids: &[&str], expect_count: usize) {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let fixture  = format!("{manifest}/tests/fixtures/crypto_bom_ext.{ext}");
    let rules    = format!("{manifest}/rules/crypto");
    let out = Command::cargo_bin("cyscan").unwrap()
        .args(["scan", &fixture, "--rules", &rules, "--format", "json"])
        .assert().get_output().stdout.clone();
    let stdout = String::from_utf8(out).unwrap();
    for id in expect_ids {
        assert!(stdout.contains(id), "expected {id} in {ext} output:\n{stdout}");
    }
    let found = stdout.matches("\"rule_id\"").count();
    assert_eq!(found, expect_count,
        "{ext}: expected exactly {expect_count} findings (benign must not fire), got {found}:\n{stdout}");
}

#[test]
fn crypto_bom_ext_python() {
    crypto_bom_ext("py", &["CBR-CRYPTO-PY-PQC-ADOPTION","CBR-CRYPTO-PY-WEAKCIPHER","CBR-CRYPTO-PY-ECDSA-CURVE"], 7);
}
#[test]
fn crypto_bom_ext_go() {
    crypto_bom_ext("go", &["CBR-CRYPTO-GO-PQC-ADOPTION","CBR-CRYPTO-GO-WEAKCIPHER","CBR-CRYPTO-GO-ECDSA-CURVE"], 7);
}
#[test]
fn crypto_bom_ext_java() {
    crypto_bom_ext("java", &["CBR-CRYPTO-JAVA-PQC-ADOPTION","CBR-CRYPTO-JAVA-WEAKCIPHER","CBR-CRYPTO-JAVA-WEAKHASH-SIG"], 6);
}
#[test]
fn crypto_bom_ext_js() {
    crypto_bom_ext("js", &["CBR-CRYPTO-JS-PQC-ADOPTION","CBR-CRYPTO-JS-WEAKCIPHER"], 4);
}
#[test]
fn crypto_bom_ext_csharp() {
    crypto_bom_ext("cs", &["CBR-CRYPTO-CS-PQC-ADOPTION","CBR-CRYPTO-CS-WEAKCIPHER"], 4);
}
#[test]
fn crypto_bom_ext_ruby() {
    crypto_bom_ext("rb", &["CBR-CRYPTO-RB-WEAKCIPHER"], 2);
}
#[test]
fn crypto_bom_ext_rust() {
    crypto_bom_ext("rs", &["CBR-CRYPTO-RS-PQC-ADOPTION"], 4);
}

fn copy_tree(src: &std::path::Path, dst: &std::path::Path) {
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ft = entry.file_type().unwrap();
        let to = dst.join(entry.file_name());
        if ft.is_dir() {
            std::fs::create_dir_all(&to).unwrap();
            copy_tree(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).unwrap();
        }
    }
}
