use crate::rules::{line_snippet, Confidence, FileContext, Finding, Rule, Severity};
use regex::Regex;
use std::sync::OnceLock;

pub struct FirebaseRulesRule;

fn firestore_open_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)allow\s+(read|write|read\s*,\s*write|write\s*,\s*read)\s*:\s*if\s+true\b")
            .expect("valid regex")
    })
}

fn rtdb_open_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)"\.(read|write)"\s*:\s*true\b"#).expect("valid regex"))
}

impl Rule for FirebaseRulesRule {
    fn id(&self) -> &'static str {
        "VG004"
    }

    fn name(&self) -> &'static str {
        "Wide-Open Firebase Security Rules"
    }

    fn description(&self) -> &'static str {
        "Detects Firestore or Firebase Realtime Database rules that grant unrestricted public read or write access."
    }

    fn default_severity(&self) -> Severity {
        Severity::Critical
    }

    fn check_file(&self, ctx: &FileContext) -> Vec<Finding> {
        let name = ctx.file_name();
        let is_firestore = name == "firestore.rules" || name.ends_with(".rules");
        let is_rtdb = name == "database.rules.json";

        if !is_firestore && !is_rtdb {
            return Vec::new();
        }

        let mut findings = Vec::new();
        let fs_re = firestore_open_regex();
        let rtdb_re = rtdb_open_regex();

        for (idx, line) in ctx.content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }

            let matched =
                (is_firestore && fs_re.is_match(line)) || (is_rtdb && rtdb_re.is_match(line));

            if matched {
                let line_num = idx + 1;
                let fix = if is_rtdb {
                    "{\n  \"rules\": {\n    \"users\": {\n      \"$uid\": {\n        \".read\": \"$uid === auth.uid\",\n        \".write\": \"$uid === auth.uid\"\n      }\n    }\n  }\n}"
                } else {
                    "match /users/{userId} {\n  allow read, write: if request.auth != null && request.auth.uid == userId;\n}"
                };

                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: "Wide-open Firebase security rule (`if true` / `true`)".to_string(),
                    severity: Severity::Critical,
                    confidence: Confidence::High,
                    file: ctx.relative_path.clone(),
                    line: line_num,
                    snippet: line_snippet(&ctx.content, line_num),
                    plain_english: "Your Firebase rules allow anyone on the internet to read, overwrite, or wipe your entire database without logging in, using only your public Firebase project ID.".to_string(),
                    fix_snippet: fix.to_string(),
                    ai_prompt: format!(
                        "In `{}`, replace the wide-open `true` rule on line {} with authenticated, user-scoped Firebase security rules (`request.auth != null && request.auth.uid == userId`).",
                        ctx.relative_path, line_num
                    ),
                });
            }
        }

        findings
    }
}
