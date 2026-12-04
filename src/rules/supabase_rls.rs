use crate::rules::{line_snippet, Confidence, FileContext, Finding, Rule, Severity};
use regex::Regex;
use std::sync::OnceLock;

pub struct SupabaseRlsRule;

fn create_table_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:["`]?\w+["`]?\.)?["`]?([a-zA-Z_][a-zA-Z0-9_]*)["`]?"#,
        )
        .expect("valid regex")
    })
}

fn enable_rls_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:["`]?\w+["`]?\.)?["`]?([a-zA-Z_][a-zA-Z0-9_]*)["`]?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b"#,
        )
        .expect("valid regex")
    })
}

impl Rule for SupabaseRlsRule {
    fn id(&self) -> &'static str {
        "VG002"
    }

    fn name(&self) -> &'static str {
        "Supabase / Postgres Table Missing Row Level Security"
    }

    fn description(&self) -> &'static str {
        "Detects SQL CREATE TABLE statements that do not enable Row Level Security (RLS) in the migration."
    }

    fn default_severity(&self) -> Severity {
        Severity::High
    }

    fn check_file(&self, ctx: &FileContext) -> Vec<Finding> {
        if ctx.extension() != "sql" {
            return Vec::new();
        }

        // Strip single-line SQL comments for RLS detection
        let uncommented: String = ctx
            .content
            .lines()
            .map(|l| match l.find("--") {
                Some(pos) => &l[..pos],
                None => l,
            })
            .collect::<Vec<_>>()
            .join("\n");

        let rls_enabled_tables: Vec<String> = enable_rls_regex()
            .captures_iter(&uncommented)
            .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_ascii_lowercase()))
            .collect();

        let create_re = create_table_regex();
        let mut findings = Vec::new();

        for (idx, line) in ctx.content.lines().enumerate() {
            let code_part = match line.find("--") {
                Some(pos) => &line[..pos],
                None => line,
            };
            if let Some(cap) = create_re.captures(code_part) {
                if let Some(table_match) = cap.get(1) {
                    let table_name = table_match.as_str();
                    let table_lower = table_name.to_ascii_lowercase();
                    if !rls_enabled_tables.iter().any(|t| t == &table_lower) {
                        let line_num = idx + 1;
                        findings.push(Finding {
                            rule_id: self.id().to_string(),
                            title: format!("Table `{}` created without Row Level Security (RLS)", table_name),
                            severity: Severity::High,
                            confidence: Confidence::High,
                            file: ctx.relative_path.clone(),
                            line: line_num,
                            snippet: line_snippet(&ctx.content, line_num),
                            plain_english: format!(
                                "In Supabase/Postgres, a table without Row Level Security allows anyone with your public anon key to read, modify, or delete every row in `{}` directly from the browser.",
                                table_name
                            ),
                            fix_snippet: format!(
                                "ALTER TABLE {} ENABLE ROW LEVEL SECURITY;\n\nCREATE POLICY \"Users can only access their own rows\"\n  ON {} FOR ALL\n  USING (auth.uid() = user_id);",
                                table_name, table_name
                            ),
                            ai_prompt: format!(
                                "In `{}`, enable Row Level Security on table `{}` using `ALTER TABLE {} ENABLE ROW LEVEL SECURITY;` and add least-privilege `CREATE POLICY` rules scoped to `auth.uid()`.",
                                ctx.relative_path, table_name, table_name
                            ),
                        });
                    }
                }
            }
        }

        findings
    }
}
