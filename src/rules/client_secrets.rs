use crate::rules::{line_snippet, Confidence, FileContext, Finding, Rule, Severity};
use regex::Regex;
use std::sync::OnceLock;

pub struct ClientSecretsRule;

fn client_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(SERVICE_ROLE|SECRET|PRIVATE|ADMIN|DATABASE_URL|STRIPE_SK)[A-Z0-9_]*\b",
        )
        .expect("valid regex")
    })
}

impl Rule for ClientSecretsRule {
    fn id(&self) -> &'static str {
        "VG001"
    }

    fn name(&self) -> &'static str {
        "Client-Exposed Secret Environment Variable"
    }

    fn description(&self) -> &'static str {
        "Detects NEXT_PUBLIC_, VITE_, or REACT_APP_ environment variables that expose server-only secrets to the browser bundle."
    }

    fn default_severity(&self) -> Severity {
        Severity::Critical
    }

    fn check_file(&self, ctx: &FileContext) -> Vec<Finding> {
        let name = ctx.file_name();
        let ext = ctx.extension();
        let is_env = name.starts_with(".env");
        let is_code = matches!(
            ext.as_str(),
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "mts" | "json" | "yml" | "yaml"
        );

        if !is_env && !is_code {
            return Vec::new();
        }
        if name.ends_with(".example") || name.ends_with(".sample") || name.ends_with(".template") {
            return Vec::new();
        }

        let re = client_secret_regex();
        let mut findings = Vec::new();

        for (idx, line) in ctx.content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            if let Some(m) = re.find(line) {
                let var_name = m.as_str();
                let line_num = idx + 1;
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Client-exposed secret variable `{}`", var_name),
                    severity: Severity::Critical,
                    confidence: Confidence::High,
                    file: ctx.relative_path.clone(),
                    line: line_num,
                    snippet: line_snippet(&ctx.content, line_num),
                    plain_english: format!(
                        "Variables prefixed with `NEXT_PUBLIC_`, `VITE_`, or `REACT_APP_` are bundled into client-side JavaScript. Anyone who opens your website can read `{}` in DevTools and gain full admin or database access.",
                        var_name
                    ),
                    fix_snippet: format!(
                        "// Remove the client prefix and only read it in server-side code (API routes / Server Actions):\n// In .env:\n{}\n// In server code:\nconst secret = process.env.{};",
                        var_name
                            .trim_start_matches("NEXT_PUBLIC_")
                            .trim_start_matches("VITE_")
                            .trim_start_matches("REACT_APP_"),
                        var_name
                            .trim_start_matches("NEXT_PUBLIC_")
                            .trim_start_matches("VITE_")
                            .trim_start_matches("REACT_APP_")
                    ),
                    ai_prompt: format!(
                        "In `{}`, `{}` is exposed to the browser via a client env prefix. Rename it to remove the `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` prefix, move any usage into a server-side API route or Server Action, and update `.env` references.",
                        ctx.relative_path, var_name
                    ),
                });
            }
        }

        findings
    }
}
