use crate::rules::{line_snippet, Confidence, FileContext, Finding, Rule, Severity};
use regex::Regex;
use std::sync::OnceLock;

pub struct CorsWildcardRule;

fn origin_wildcard_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"])"#)
            .expect("valid regex")
    })
}

fn credentials_true_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:credentials\s*:\s*true|Access-Control-Allow-Credentials['"]?\s*[:=]\s*['"]?true['"]?)"#)
            .expect("valid regex")
    })
}

impl Rule for CorsWildcardRule {
    fn id(&self) -> &'static str {
        "VG006"
    }

    fn name(&self) -> &'static str {
        "Wildcard CORS Origin Combined with Credentials"
    }

    fn description(&self) -> &'static str {
        "Detects CORS configurations that set origin: '*' alongside credentials: true."
    }

    fn default_severity(&self) -> Severity {
        Severity::High
    }

    fn check_file(&self, ctx: &FileContext) -> Vec<Finding> {
        let ext = ctx.extension();
        if !matches!(
            ext.as_str(),
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "mts" | "json"
        ) {
            return Vec::new();
        }

        let origin_re = origin_wildcard_regex();
        let creds_re = credentials_true_regex();

        if !origin_re.is_match(&ctx.content) || !creds_re.is_match(&ctx.content) {
            return Vec::new();
        }

        let mut findings = Vec::new();
        for (idx, line) in ctx.content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with("/*") {
                continue;
            }
            if origin_re.is_match(line) {
                let line_num = idx + 1;
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: "CORS wildcard `origin: '*'` combined with `credentials: true`".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    file: ctx.relative_path.clone(),
                    line: line_num,
                    snippet: line_snippet(&ctx.content, line_num),
                    plain_english: "Allowing any website (`*`) to make credentialed requests lets malicious third-party sites send authenticated API calls on behalf of your logged-in users or break browser CORS enforcement.".to_string(),
                    fix_snippet: "cors({\n  origin: process.env.ALLOWED_ORIGIN?.split(',') ?? ['https://yourdomain.com'],\n  credentials: true,\n})".to_string(),
                    ai_prompt: format!(
                        "In `{}`, replace the wildcard CORS origin `'*'` on line {} with an explicit allowlist of trusted origins from `process.env.ALLOWED_ORIGIN` while keeping `credentials: true`.",
                        ctx.relative_path, line_num
                    ),
                });
                break;
            }
        }

        findings
    }
}
