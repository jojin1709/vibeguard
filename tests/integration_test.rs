use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;
use vibeguard::output::{format_json, format_sarif};
use vibeguard::rules::{all_rules, Confidence, Severity};
use vibeguard::scanner::scan_directory;

fn assert_rule_fixture(rule_dir: &str, expected_rule: &str) {
    let vuln_path = Path::new("tests/fixtures/rules")
        .join(rule_dir)
        .join("vulnerable");
    let clean_path = Path::new("tests/fixtures/rules")
        .join(rule_dir)
        .join("clean");

    let vuln_res = scan_directory(&vuln_path).expect("vulnerable scan should succeed");
    assert!(
        vuln_res.findings.iter().any(|f| f.rule_id == expected_rule),
        "Expected {} to trigger on {}, got: {:#?}",
        expected_rule,
        vuln_path.display(),
        vuln_res.findings
    );

    let clean_res = scan_directory(&clean_path).expect("clean scan should succeed");
    assert!(
        clean_res.findings.is_empty(),
        "Expected 0 findings on {}, got: {:#?}",
        clean_path.display(),
        clean_res.findings
    );
}

#[test]
fn test_vg001_client_secrets() {
    assert_rule_fixture("vg001", "VG001");
}

#[test]
fn test_vg002_supabase_rls() {
    assert_rule_fixture("vg002", "VG002");
}

#[test]
fn test_vg003_nextjs_idor() {
    assert_rule_fixture("vg003", "VG003");
}

#[test]
fn test_vg004_firebase_rules() {
    assert_rule_fixture("vg004", "VG004");
}

#[test]
fn test_vg005_env_tracked() {
    assert_rule_fixture("vg005", "VG005");
}

#[test]
fn test_vg006_cors_wildcard() {
    assert_rule_fixture("vg006", "VG006");
}

#[test]
fn test_vg007_stripe_webhook() {
    assert_rule_fixture("vg007", "VG007");
}

#[test]
fn test_vg008_hardcoded_secrets() {
    assert_rule_fixture("vg008", "VG008");
}

#[test]
fn test_vg003_confidence_levels() {
    let tmp = TempDir::new().unwrap();
    let api_dir = tmp.path().join("app/api/items/[id]");
    fs::create_dir_all(&api_dir).unwrap();

    // Ambiguous handler without an obvious DB lookup -> Confidence::Low
    fs::write(
        api_dir.join("route.ts"),
        r#"
        import { NextResponse } from 'next/server';
        export async function GET(_req: Request, { params }: { params: { id: string } }) {
          return NextResponse.json({ id: params.id });
        }
        "#,
    )
    .unwrap();

    let low_res = scan_directory(tmp.path()).unwrap();
    assert_eq!(low_res.findings.len(), 1);
    assert_eq!(low_res.findings[0].rule_id, "VG003");
    assert_eq!(low_res.findings[0].confidence, Confidence::Low);

    // Obvious unprotected DB lookup by params.id -> Confidence::Medium
    fs::write(
        api_dir.join("route.ts"),
        r#"
        import { NextResponse } from 'next/server';
        import { prisma } from '@/lib/prisma';
        export async function GET(_req: Request, { params }: { params: { id: string } }) {
          const item = await prisma.item.findUnique({ where: { id: params.id } });
          return NextResponse.json(item);
        }
        "#,
    )
    .unwrap();

    let med_res = scan_directory(tmp.path()).unwrap();
    assert_eq!(med_res.findings.len(), 1);
    assert_eq!(med_res.findings[0].rule_id, "VG003");
    assert_eq!(med_res.findings[0].confidence, Confidence::Medium);
}

#[test]
fn test_inline_suppression() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join(".gitignore"), ".env\n").unwrap();

    // `# vibeguard-ignore VG001` on previous line
    fs::write(
        tmp.path().join(".env"),
        "# vibeguard-ignore VG001\nNEXT_PUBLIC_SERVICE_ROLE_KEY=secret\n",
    )
    .unwrap();

    // `-- vibeguard-ignore VG002` on same line
    fs::write(
        tmp.path().join("schema.sql"),
        "CREATE TABLE audit_logs (id int); -- vibeguard-ignore VG002\n",
    )
    .unwrap();

    // `// vibeguard-ignore VG003` on previous line
    let api_dir = tmp.path().join("app/api/public/[id]");
    fs::create_dir_all(&api_dir).unwrap();
    fs::write(
        api_dir.join("route.ts"),
        r#"import { NextResponse } from 'next/server';
// vibeguard-ignore VG003
export async function GET(_req: Request, { params }: { params: { id: string } }) {
  return NextResponse.json({ id: params.id });
}
"#,
    )
    .unwrap();

    // `// vibeguard-ignore` (bare) on same line
    fs::write(
        tmp.path().join("auth.ts"),
        "export const JWT_SECRET = 'intentionally-public-test-secret'; // vibeguard-ignore\n", // vibeguard-ignore VG008
    )
    .unwrap();

    let res = scan_directory(tmp.path()).unwrap();
    assert!(
        res.findings.is_empty(),
        "Expected all findings to be suppressed, got: {:#?}",
        res.findings
    );
}

#[test]
fn test_vibeguard_toml_config() {
    let tmp = TempDir::new().unwrap();
    let ignored_dir = tmp.path().join("legacy");
    fs::create_dir_all(&ignored_dir).unwrap();
    fs::write(
        ignored_dir.join("auth.ts"),
        "export const JWT_SECRET = 'legacy-secret-123';\n", // vibeguard-ignore VG008
    )
    .unwrap();
    fs::write(
        tmp.path().join("schema.sql"),
        "CREATE TABLE users (id int);\n",
    )
    .unwrap();
    fs::write(
        tmp.path().join(".vibeguard.toml"),
        r#"
exclude = ["legacy/**"]
disable_rules = ["VG002"]
min_severity = "high"
"#,
    )
    .unwrap();

    let res = scan_directory(tmp.path()).unwrap();
    assert!(res.findings.is_empty());
    assert_eq!(res.config.min_severity, Some(Severity::High));
}

#[test]
fn vulnerable_fixtures_trigger_all_rules() {
    let vuln_dir = Path::new("tests/fixtures/vulnerable");
    let result = scan_directory(vuln_dir).expect("scan should succeed");

    assert!(
        result.files_scanned >= 7,
        "expected at least 7 files scanned, got {}",
        result.files_scanned
    );

    let rule_ids: HashSet<String> = result.findings.iter().map(|f| f.rule_id.clone()).collect();
    for expected in [
        "VG001", "VG002", "VG003", "VG004", "VG005", "VG006", "VG007", "VG008",
    ] {
        assert!(
            rule_ids.contains(expected),
            "Expected rule {} to fire on vulnerable fixtures, got: {:?}",
            expected,
            rule_ids
        );
    }

    for f in &result.findings {
        assert!(!f.plain_english.trim().is_empty());
        assert!(!f.fix_snippet.trim().is_empty());
        assert!(!f.ai_prompt.trim().is_empty());
        assert!(!f.file.is_empty());
        assert!(f.line >= 1);
    }
}

#[test]
fn clean_fixtures_produce_zero_findings() {
    let clean_dir = Path::new("tests/fixtures/clean");
    let result = scan_directory(clean_dir).expect("scan should succeed");

    assert!(
        result.files_scanned >= 7,
        "expected at least 7 files scanned, got {}",
        result.files_scanned
    );
    assert!(
        result.findings.is_empty(),
        "Expected 0 findings on clean fixtures, but got: {:#?}",
        result.findings
    );
}

#[test]
fn test_sarif_2_1_0_schema_validation() {
    let vuln_dir = Path::new("tests/fixtures/vulnerable");
    let result = scan_directory(vuln_dir).expect("scan should succeed");
    let rules = all_rules();
    let sarif_str =
        format_sarif(&result.findings, &rules).expect("sarif formatting should succeed");

    let parsed: serde_json::Value =
        serde_json::from_str(&sarif_str).expect("sarif output must be valid JSON");

    // Top-level SARIF 2.1.0 required fields
    assert_eq!(parsed["version"], "2.1.0");
    assert_eq!(
        parsed["$schema"],
        "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
    );

    let runs = parsed["runs"].as_array().expect("runs must be an array");
    assert_eq!(runs.len(), 1);

    let driver = &runs[0]["tool"]["driver"];
    assert_eq!(driver["name"], "vibeguard");
    assert!(driver["version"].is_string());

    let sarif_rules = driver["rules"]
        .as_array()
        .expect("driver.rules must be an array");
    assert_eq!(sarif_rules.len(), 8);

    let mut rule_ids = HashSet::new();
    for rule in sarif_rules {
        let id = rule["id"].as_str().expect("rule.id must be string");
        rule_ids.insert(id.to_string());
        assert!(rule["name"].is_string());
        assert!(rule["shortDescription"]["text"].is_string());
        assert!(rule["fullDescription"]["text"].is_string());
        let help_uri = rule["helpUri"]
            .as_str()
            .expect("rule.helpUri must be present");
        assert!(help_uri.starts_with("https://"));
        let level = rule["defaultConfiguration"]["level"]
            .as_str()
            .expect("defaultConfiguration.level must be string");
        assert!(matches!(level, "error" | "warning" | "note"));
        let sec_sev = rule["properties"]["security-severity"]
            .as_str()
            .expect("properties.security-severity must be present");
        let parsed_sev: f64 = sec_sev
            .parse()
            .expect("security-severity must parse as float");
        assert!((0.0..=10.0).contains(&parsed_sev));
    }

    let results = runs[0]["results"]
        .as_array()
        .expect("runs[0].results must be an array");
    assert!(!results.is_empty());
    for res in results {
        let rid = res["ruleId"]
            .as_str()
            .expect("result.ruleId must be string");
        assert!(rule_ids.contains(rid), "unknown ruleId in SARIF: {}", rid);
        let level = res["level"].as_str().expect("result.level must be string");
        assert!(matches!(level, "error" | "warning" | "note"));
        assert!(res["message"]["text"].is_string());
        let loc = &res["locations"][0]["physicalLocation"];
        assert!(loc["artifactLocation"]["uri"].is_string());
        assert!(loc["region"]["startLine"].as_u64().unwrap_or(0) >= 1);
    }
}

#[test]
fn json_output_is_valid() {
    let vuln_dir = Path::new("tests/fixtures/vulnerable");
    let result = scan_directory(vuln_dir).expect("scan should succeed");
    let json_str = format_json(&result.findings, result.files_scanned, result.duration_ms)
        .expect("json formatting should succeed");

    let parsed: serde_json::Value =
        serde_json::from_str(&json_str).expect("json output must be valid JSON");
    assert_eq!(parsed["tool"], "vibeguard");
    assert!(parsed["summary"]["total"].as_u64().unwrap() > 0);
}

#[test]
fn cli_exit_codes_and_min_severity() {
    let bin = env!("CARGO_BIN_EXE_vibeguard");

    // Exit 1: findings present
    let vuln_status = Command::new(bin)
        .args(["scan", "tests/fixtures/vulnerable", "--format", "json"])
        .output()
        .expect("run vibeguard on vulnerable");
    assert_eq!(vuln_status.status.code(), Some(1));

    // Exit 0: clean
    let clean_status = Command::new(bin)
        .args(["scan", "tests/fixtures/clean", "--format", "json"])
        .output()
        .expect("run vibeguard on clean");
    assert_eq!(clean_status.status.code(), Some(0));

    // Exit 2: bad path
    let bad_path = Command::new(bin)
        .args(["scan", "tests/fixtures/does_not_exist_12345"])
        .output()
        .expect("run vibeguard on missing path");
    assert_eq!(bad_path.status.code(), Some(2));

    // Exit 2: invalid .vibeguard.toml
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join(".vibeguard.toml"), "not = [valid toml").unwrap();
    let bad_cfg = Command::new(bin)
        .args(["scan", tmp.path().to_str().unwrap()])
        .output()
        .expect("run vibeguard with invalid config");
    assert_eq!(bad_cfg.status.code(), Some(2));

    // Default path invocation without `scan` subcommand + --min-severity critical
    let direct_crit = Command::new(bin)
        .args([
            "tests/fixtures/vulnerable",
            "--min-severity",
            "critical",
            "--format",
            "json",
        ])
        .output()
        .expect("run vibeguard with --min-severity critical");
    assert_eq!(direct_crit.status.code(), Some(1));

    let stdout = String::from_utf8_lossy(&direct_crit.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    for f in parsed["findings"].as_array().unwrap() {
        assert_eq!(f["severity"], "critical");
    }
}

#[test]
fn skips_node_modules_and_target_directories() {
    let tmp = TempDir::new().unwrap();
    let nm = tmp.path().join("node_modules/pkg");
    let tgt = tmp.path().join("target/debug");
    fs::create_dir_all(&nm).unwrap();
    fs::create_dir_all(&tgt).unwrap();

    fs::write(nm.join(".env"), "NEXT_PUBLIC_SECRET=123").unwrap();
    fs::write(tgt.join("schema.sql"), "CREATE TABLE ignored_tbl (id int);").unwrap();

    let result = scan_directory(tmp.path()).unwrap();
    assert_eq!(result.files_scanned, 0);
    assert!(result.findings.is_empty());
}

#[test]
fn detects_rtdb_and_env_local_edge_cases() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join(".gitignore"), ".env\n").unwrap();
    fs::write(tmp.path().join(".env.local"), "API_KEY=abc\n").unwrap();
    fs::write(
        tmp.path().join("database.rules.json"),
        r#"{ "rules": { ".read": true, ".write": false } }"#,
    )
    .unwrap();
    fs::write(
        tmp.path().join("routes.ts"),
        r#"
        import express from 'express';
        const router = express.Router();
        router.get('/orders/:id', async (req, res) => {
          const order = await prisma.order.findUnique({ where: { id: req.params.id } });
          res.json(order);
        });
        "#,
    )
    .unwrap();

    let result = scan_directory(tmp.path()).unwrap();
    let ids: HashSet<String> = result.findings.iter().map(|f| f.rule_id.clone()).collect();
    assert!(ids.contains("VG005"));
    assert!(ids.contains("VG004"));
    assert!(ids.contains("VG003"));
    assert!(result
        .findings
        .iter()
        .all(|f| f.severity >= Severity::Medium));
}
