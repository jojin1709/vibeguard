use crate::rules::{line_snippet, Confidence, FileContext, Finding, Rule, Severity};
use regex::Regex;
use std::sync::OnceLock;

pub struct HardcodedSecretsRule;

fn live_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:sk_live_[0-9a-zA-Z]{16,}|rk_live_[0-9a-zA-Z]{16,}|ghp_[0-9a-zA-Z]{20,}|gho_[0-9a-zA-Z]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"#,
        )
        .expect("valid regex")
    })
}

fn secret_assignment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(JWT_SECRET|NEXTAUTH_SECRET|AUTH_SECRET|SESSION_SECRET|ADMIN_PASSWORD|DEFAULT_PASSWORD)\s*[:=]\s*['"]([^'"]{4,})['"]"#,
        )
        .expect("valid regex")
    })
}

fn default_password_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:password|adminPass|admin_password|rootPassword)\s*[:=]\s*['"](admin123|password123|12345678|changeme|admin|root|qwerty|letmein)['"]"#,
        )
        .expect("valid regex")
    })
}

impl Rule for HardcodedSecretsRule {
    fn id(&self) -> &'static str {
        "VG008"
    }

    fn name(&self) -> &'static str {
        "Hardcoded Secret, Default Password, or Live API Key"
    }

    fn description(&self) -> &'static str {
        "Detects hardcoded JWT/NextAuth secrets, default admin passwords, and live API key prefixes (sk_live_, ghp_, JWTs)."
    }

    fn default_severity(&self) -> Severity {
        Severity::Critical
    }

    fn check_file(&self, ctx: &FileContext) -> Vec<Finding> {
        let name = ctx.file_name();
        if name.ends_with(".example") || name.ends_with(".sample") || name.ends_with(".template") {
            return Vec::new();
        }
        if name.starts_with(".env") {
            // .env files are expected to hold env vars; only flag live keys if we want,
            // but skip secret_assignment_regex since .env has KEY=value without quotes often.
            // Still check live_key_regex on .env? Actually .env is already covered by VG005/VG001.
            return Vec::new();
        }

        let ext = ctx.extension();
        if !matches!(
            ext.as_str(),
            "ts" | "tsx"
                | "js"
                | "jsx"
                | "mjs"
                | "cjs"
                | "mts"
                | "py"
                | "go"
                | "rs"
                | "json"
                | "yml"
                | "yaml"
        ) {
            return Vec::new();
        }

        let live_re = live_key_regex();
        let assign_re = secret_assignment_regex();
        let default_pw_re = default_password_regex();

        let mut findings = Vec::new();

        for (idx, line) in ctx.content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
                continue;
            }
            if trimmed.contains("process.env.") || trimmed.contains("import.meta.env.") {
                // Skip fallback patterns only if it's purely reading from env without a hardcoded fallback
                if !live_re.is_match(line)
                    && !assign_re.is_match(line)
                    && !default_pw_re.is_match(line)
                {
                    continue;
                }
            }

            let line_num = idx + 1;

            if live_re.is_match(line) {
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: "Hardcoded live API key or token detected".to_string(),
                    severity: Severity::Critical,
                    confidence: Confidence::High,
                    file: ctx.relative_path.clone(),
                    line: line_num,
                    snippet: redact_snippet(&line_snippet(&ctx.content, line_num)),
                    plain_english: "A live secret key or token is hardcoded directly in source code. Anyone with access to the repository or build output can use it to impersonate your app or rack up charges.".to_string(),
                    fix_snippet: "const apiKey = process.env.API_SECRET_KEY;\nif (!apiKey) throw new Error('Missing API_SECRET_KEY');".to_string(),
                    ai_prompt: format!(
                        "In `{}` on line {}, remove the hardcoded secret/token, rotate the compromised key immediately, and read it from `process.env` instead.",
                        ctx.relative_path, line_num
                    ),
                });
                continue;
            }

            if let Some(cap) = assign_re.captures(line) {
                let var_name = cap.get(1).map(|m| m.as_str()).unwrap_or("SECRET");
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Hardcoded `{}` in source code", var_name),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    file: ctx.relative_path.clone(),
                    line: line_num,
                    snippet: line_snippet(&ctx.content, line_num),
                    plain_english: format!(
                        "Hardcoding `{}` in source code lets attackers forge valid session cookies or JWTs for any user in your app.",
                        var_name
                    ),
                    fix_snippet: format!(
                        "const {} = process.env.{};\nif (!{}) throw new Error('Missing {}');",
                        var_name, var_name, var_name, var_name
                    ),
                    ai_prompt: format!(
                        "In `{}` on line {}, replace the hardcoded `{}` string with `process.env.{}` and fail fast if it is not set.",
                        ctx.relative_path, line_num, var_name, var_name
                    ),
                });
                continue;
            }

            if default_pw_re.is_match(line) {
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: "Hardcoded default admin password".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    file: ctx.relative_path.clone(),
                    line: line_num,
                    snippet: line_snippet(&ctx.content, line_num),
                    plain_english: "A predictable default password is hardcoded in source code. Automated bots try common passwords like `admin123` and `changeme` within minutes of deployment.".to_string(),
                    fix_snippet: "const adminPassword = process.env.ADMIN_PASSWORD;\nif (!adminPassword) throw new Error('ADMIN_PASSWORD must be set');".to_string(),
                    ai_prompt: format!(
                        "In `{}` on line {}, remove the hardcoded default password and require a strong password from `process.env.ADMIN_PASSWORD` (hashed with bcrypt/argon2).",
                        ctx.relative_path, line_num
                    ),
                });
            }
        }

        findings
    }
}

fn redact_snippet(s: &str) -> String {
    if s.len() > 80 {
        format!("{}...[redacted]", &s[..40])
    } else {
        s.to_string()
    }
}
