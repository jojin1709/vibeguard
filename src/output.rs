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

/// Renders a standalone, self-contained HTML security report.
pub fn format_html(
    findings: &[Finding],
    project_path: &str,
    files_scanned: usize,
    duration_ms: u128,
) -> String {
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

    let mut cards = String::new();
    if findings.is_empty() {
        cards.push_str(
            r#"<div class="empty"><strong>No security issues found</strong><p>All scanned files passed VibeGuard checks.</p></div>"#,
        );
    } else {
        for f in findings {
            let sev_class = match f.severity {
                Severity::Critical => "critical",
                Severity::High => "high",
                Severity::Medium => "medium",
            };
            cards.push_str(&format!(
                r#"<div class="card">
  <div class="card-head">
    <span class="badge {sev_class}">{sev}</span>
    <span class="rule">[{rule_id}]</span>
    <strong>{title}</strong>
    <span class="conf">Confidence: {conf}</span>
  </div>
  <div class="loc">{file}:{line}</div>
  <pre class="code">{snippet}</pre>
  <p class="why"><strong>Why it matters:</strong> {why}</p>
  <div class="label">Suggested Fix</div>
  <pre class="fix">{fix}</pre>
  <div class="label">AI Prompt</div>
  <pre class="prompt">{prompt}</pre>
</div>"#,
                sev_class = sev_class,
                sev = f.severity,
                rule_id = html_escape(&f.rule_id),
                title = html_escape(&f.title),
                conf = f.confidence,
                file = html_escape(&f.file),
                line = f.line,
                snippet = html_escape(&f.snippet),
                why = html_escape(&f.plain_english),
                fix = html_escape(&f.fix_snippet),
                prompt = html_escape(&f.ai_prompt),
            ));
        }
    }

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>VibeGuard Security Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f5f5f7; color: #1d1d1f; margin: 0; padding: 32px; }}
  .wrap {{ max-width: 960px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px; font-size: 28px; }}
  .meta {{ color: #6e6e73; margin-bottom: 24px; font-size: 14px; }}
  .summary {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 24px; }}
  .stat {{ background: #fff; border-radius: 12px; padding: 16px 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.06); }}
  .stat .num {{ font-size: 28px; font-weight: 700; }}
  .stat.c .num {{ color: #dc2626; }} .stat.h .num {{ color: #ea580c; }} .stat.m .num {{ color: #ca8a04; }}
  .card {{ background: #fff; border-radius: 12px; padding: 20px; margin-bottom: 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.06); }}
  .card-head {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }}
  .badge {{ font-size: 11px; font-weight: 700; text-transform: uppercase; padding: 3px 8px; border-radius: 6px; color: #fff; }}
  .badge.critical {{ background: #ef4444; }} .badge.high {{ background: #f97316; }} .badge.medium {{ background: #eab308; color: #1d1d1f; }}
  .rule {{ font-family: monospace; font-weight: 600; color: #0a84ff; }}
  .conf {{ margin-left: auto; font-size: 12px; color: #6e6e73; }}
  .loc {{ font-family: monospace; font-size: 13px; color: #0a84ff; margin-bottom: 8px; }}
  pre {{ background: #f5f5f7; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 13px; margin: 6px 0 12px; }}
  .label {{ font-size: 12px; font-weight: 600; color: #6e6e73; text-transform: uppercase; margin-top: 8px; }}
  .empty {{ background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; border-radius: 12px; padding: 28px; text-align: center; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>VibeGuard Security Report</h1>
  <div class="meta">Project: <strong>{project}</strong> · Scanned {files} file(s) in {ms} ms · VibeGuard v{ver}</div>
  <div class="summary">
    <div class="stat c"><div>Critical</div><div class="num">{critical}</div></div>
    <div class="stat h"><div>High</div><div class="num">{high}</div></div>
    <div class="stat m"><div>Medium</div><div class="num">{medium}</div></div>
  </div>
  {cards}
</div>
</body>
</html>"#,
        project = html_escape(project_path),
        files = files_scanned,
        ms = duration_ms,
        ver = env!("CARGO_PKG_VERSION"),
        critical = critical,
        high = high,
        medium = medium,
        cards = cards,
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
