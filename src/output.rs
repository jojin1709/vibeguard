use crate::rules::{Finding, Rule, Severity};
use anyhow::Result;
use clap::ValueEnum;
use colored::*;
use serde::Serialize;

/// Supported CLI output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Terminal,
    Json,
    Sarif,
}

#[derive(Serialize)]
struct JsonReport<'a> {
    tool: &'static str,
    version: &'static str,
    files_scanned: usize,
    duration_ms: u128,
    summary: JsonSummary,
    findings: &'a [Finding],
}

#[derive(Serialize)]
struct JsonSummary {
    total: usize,
    critical: usize,
    high: usize,
    medium: usize,
}

/// Renders findings in the requested format.
pub fn render_output(
    format: OutputFormat,
    findings: &[Finding],
    files_scanned: usize,
    duration_ms: u128,
    rules: &[Box<dyn Rule>],
) -> Result<String> {
    match format {
        OutputFormat::Terminal => Ok(format_terminal(findings, files_scanned, duration_ms)),
        OutputFormat::Json => format_json(findings, files_scanned, duration_ms),
        OutputFormat::Sarif => format_sarif(findings, rules),
    }
}

pub fn format_terminal(findings: &[Finding], files_scanned: usize, duration_ms: u128) -> String {
    let mut out = String::new();

    out.push_str(&format!(
        "\n{} {}\n",
        "vibeguard".bold().bright_cyan(),
        format!("v{}", env!("CARGO_PKG_VERSION")).dimmed()
    ));
    out.push_str(&format!(
        "{}\n\n",
        format!("Scanned {} file(s) in {} ms", files_scanned, duration_ms).dimmed()
    ));

    if findings.is_empty() {
        out.push_str(&format!(
            "{} {}\n",
            "✔".green().bold(),
            "No security issues found above the minimum severity threshold."
                .green()
                .bold()
        ));
        return out;
    }

    for (idx, f) in findings.iter().enumerate() {
        let sev_badge = match f.severity {
            Severity::Critical => " CRITICAL ".on_red().white().bold(),
            Severity::High => " HIGH ".on_yellow().black().bold(),
            Severity::Medium => " MEDIUM ".on_blue().white().bold(),
        };

        out.push_str(&format!(
            "{} {} {} {}\n",
            sev_badge,
            format!("[{}]", f.rule_id).bold(),
            f.title.bold(),
            format!("(Confidence: {})", f.confidence).dimmed()
        ));

        out.push_str(&format!(
            "  {} {}:{}\n",
            "Location:".dimmed(),
            f.file.cyan(),
            f.line.to_string().cyan()
        ));

        if !f.snippet.is_empty() {
            out.push_str(&format!("  {} {}\n", "Code:".dimmed(), f.snippet.yellow()));
        }

        out.push_str(&format!(
            "  {} {}\n",
            "Why it matters:".bold(),
            f.plain_english
        ));

        out.push_str(&format!("  {}\n", "Fix:".green().bold()));
        for line in f.fix_snippet.lines() {
            out.push_str(&format!("    {}\n", line.green()));
        }

        out.push_str(&format!(
            "  {} {}\n",
            "AI Prompt:".magenta().bold(),
            f.ai_prompt.italic()
        ));

        if idx + 1 < findings.len() {
            out.push('\n');
        }
    }

    let critical = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high = findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium = findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();

    out.push_str(&format!(
        "\n{} {} finding(s): {} critical, {} high, {} medium\n",
        "✖".red().bold(),
        findings.len().to_string().bold(),
        critical.to_string().red().bold(),
        high.to_string().yellow().bold(),
        medium.to_string().blue().bold()
    ));

    out
}

pub fn format_json(
    findings: &[Finding],
    files_scanned: usize,
    duration_ms: u128,
) -> Result<String> {
    let summary = JsonSummary {
        total: findings.len(),
        critical: findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count(),
        high: findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count(),
        medium: findings
            .iter()
            .filter(|f| f.severity == Severity::Medium)
            .count(),
    };

    let report = JsonReport {
        tool: "vibeguard",
        version: env!("CARGO_PKG_VERSION"),
        files_scanned,
        duration_ms,
        summary,
        findings,
    };

    Ok(serde_json::to_string_pretty(&report)?)
}

pub fn format_sarif(findings: &[Finding], rules: &[Box<dyn Rule>]) -> Result<String> {
    let sarif_rules: Vec<serde_json::Value> = rules
        .iter()
        .map(|r| {
            let (level, security_severity) = match r.default_severity() {
                Severity::Critical => ("error", "9.5"),
                Severity::High => ("error", "7.5"),
                Severity::Medium => ("warning", "5.0"),
            };
            let help_uri = format!(
                "https://github.com/jojin1709/vibeguard/blob/main/README.md#{}",
                r.id().to_ascii_lowercase()
            );
            serde_json::json!({
                "id": r.id(),
                "name": r.name(),
                "shortDescription": { "text": r.name() },
                "fullDescription": { "text": r.description() },
                "helpUri": help_uri,
                "defaultConfiguration": { "level": level },
                "properties": {
                    "tags": ["security", "vibeguard"],
                    "precision": "high",
                    "security-severity": security_severity
                }
            })
        })
        .collect();

    let sarif_results: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
            };
            let uri = f.file.replace('\\', "/");
            let start_line = f.line.max(1);
            let message_text = format!(
                "{}: {}\n\nFix:\n{}\n\nAI Prompt:\n{}",
                f.title, f.plain_english, f.fix_snippet, f.ai_prompt
            );

            serde_json::json!({
                "ruleId": f.rule_id,
                "level": level,
                "message": { "text": message_text },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri,
                                "uriBaseId": "%SRCROOT%"
                            },
                            "region": {
                                "startLine": start_line
                            }
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity.to_string(),
                    "confidence": f.confidence.to_string(),
                    "plain_english": f.plain_english,
                    "fix_snippet": f.fix_snippet,
                    "ai_prompt": f.ai_prompt
                }
            })
        })
        .collect();

    let sarif = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vibeguard",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://github.com/jojin1709/vibeguard",
                        "rules": sarif_rules
                    }
                },
                "results": sarif_results
            }
        ]
    });

    Ok(serde_json::to_string_pretty(&sarif)?)
}
