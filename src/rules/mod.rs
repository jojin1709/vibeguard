pub mod client_secrets;
pub mod cors_wildcard;
pub mod env_tracked;
pub mod firebase_rules;
pub mod hardcoded_secrets;
pub mod nextjs_idor;
pub mod stripe_webhook;
pub mod supabase_rls;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};

/// Severity level of a security finding.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Critical => write!(f, "Critical"),
            Severity::High => write!(f, "High"),
            Severity::Medium => write!(f, "Medium"),
        }
    }
}

/// Confidence level that a finding is a true positive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Confidence::High => write!(f, "High"),
            Confidence::Medium => write!(f, "Medium"),
            Confidence::Low => write!(f, "Low"),
        }
    }
}

/// A single actionable security finding produced by a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub plain_english: String,
    pub fix_snippet: String,
    pub ai_prompt: String,
}

/// Context for a single scanned file.
#[derive(Debug, Clone)]
pub struct FileContext {
    pub path: PathBuf,
    pub relative_path: String,
    pub content: String,
}

impl FileContext {
    /// Returns the file name (e.g. `.env.local`, `route.ts`, `firestore.rules`).
    pub fn file_name(&self) -> &str {
        self.path.file_name().and_then(|n| n.to_str()).unwrap_or("")
    }

    /// Returns the lowercase extension without leading dot (e.g. `ts`, `sql`, `json`).
    pub fn extension(&self) -> String {
        self.path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default()
    }
}

/// Trait implemented by all VibeGuard security rules.
pub trait Rule: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn default_severity(&self) -> Severity;

    /// Inspects a single file and returns any findings.
    fn check_file(&self, _ctx: &FileContext) -> Vec<Finding> {
        Vec::new()
    }

    /// Inspects the project as a whole (e.g., cross-file checks like `.gitignore` vs `.env`).
    fn check_project(&self, _root: &Path, _files: &[FileContext]) -> Vec<Finding> {
        Vec::new()
    }
}

/// Returns all built-in VibeGuard rules in deterministic order.
pub fn all_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(client_secrets::ClientSecretsRule),
        Box::new(supabase_rls::SupabaseRlsRule),
        Box::new(nextjs_idor::NextjsIdorRule),
        Box::new(firebase_rules::FirebaseRulesRule),
        Box::new(env_tracked::EnvTrackedRule),
        Box::new(cors_wildcard::CorsWildcardRule),
        Box::new(stripe_webhook::StripeWebhookRule),
        Box::new(hardcoded_secrets::HardcodedSecretsRule),
    ]
}

/// Extracts a trimmed single-line snippet at the given 1-based line number.
pub fn line_snippet(content: &str, line_num: usize) -> String {
    content
        .lines()
        .nth(line_num.saturating_sub(1))
        .unwrap_or("")
        .trim()
        .to_string()
}
