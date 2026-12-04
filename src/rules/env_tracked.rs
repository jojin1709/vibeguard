use crate::rules::{Confidence, FileContext, Finding, Rule, Severity};
use std::path::Path;

pub struct EnvTrackedRule;

impl Rule for EnvTrackedRule {
    fn id(&self) -> &'static str {
        "VG005"
    }

    fn name(&self) -> &'static str {
        "Unignored .env File or Missing .gitignore Rule"
    }

    fn description(&self) -> &'static str {
        "Detects .env, .env.local, or .env.production files that are not ignored by .gitignore."
    }

    fn default_severity(&self) -> Severity {
        Severity::Critical
    }

    fn check_project(&self, _root: &Path, files: &[FileContext]) -> Vec<Finding> {
        let env_files: Vec<&FileContext> = files
            .iter()
            .filter(|f| is_sensitive_env_file(f.file_name()))
            .collect();

        if env_files.is_empty() {
            return Vec::new();
        }

        let gitignore = files.iter().find(|f| f.relative_path == ".gitignore");
        let gitignore_lines: Vec<String> = gitignore
            .map(|gi| {
                gi.content
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect()
            })
            .unwrap_or_default();

        let mut findings = Vec::new();

        for env_file in env_files {
            let name = env_file.file_name();
            if !is_env_ignored(name, &gitignore_lines) {
                let reason = if gitignore.is_none() {
                    "No `.gitignore` file was found in the project root."
                } else {
                    "`.gitignore` does not ignore this `.env` file."
                };

                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Unignored secret file `{}`", env_file.relative_path),
                    severity: Severity::Critical,
                    confidence: Confidence::High,
                    file: env_file.relative_path.clone(),
                    line: 1,
                    snippet: format!("{} ({})", env_file.relative_path, reason),
                    plain_english: format!(
                        "{} If you run `git add .` and push, your API keys, database passwords, and tokens in `{}` will be published to Git history.",
                        reason, env_file.relative_path
                    ),
                    fix_snippet: "# Add to .gitignore:\n.env\n.env.local\n.env*.local\n.env.production\n\n# If already committed, untrack it:\ngit rm --cached .env".to_string(),
                    ai_prompt: format!(
                        "Add `.env`, `.env.local`, `.env*.local`, and `.env.production` to `.gitignore` so `{}` is never committed to Git, and create a `.env.example` with placeholder values.",
                        env_file.relative_path
                    ),
                });
            }
        }

        findings
    }
}

fn is_sensitive_env_file(name: &str) -> bool {
    if !name.starts_with(".env") {
        return false;
    }
    !matches!(
        name,
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
    )
}

fn is_env_ignored(file_name: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pat| {
        let p = pat.trim_start_matches('/');
        if p == file_name || p == ".env*" || p == ".env.*" || p == "*.env" {
            return true;
        }
        if p == ".env*.local" && file_name.starts_with(".env") && file_name.ends_with(".local") {
            return true;
        }
        false
    })
}
