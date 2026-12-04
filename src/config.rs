use crate::rules::Severity;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Optional project-level configuration loaded from `.vibeguard.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VibeguardConfig {
    /// Relative path patterns to exclude from scanning (e.g. `"tests/**"`, `"legacy/*.ts"`).
    pub exclude: Vec<String>,
    /// Rule IDs to disable (e.g. `["VG003", "VG006"]`).
    pub disable_rules: Vec<String>,
    /// Default minimum severity threshold if `--min-severity` is not provided on the CLI.
    pub min_severity: Option<Severity>,
}

impl VibeguardConfig {
    /// Saves configuration to `.vibeguard.toml` in `root` (or its parent if `root` is a file).
    pub fn save(&self, root: &Path) -> Result<()> {
        let base_dir = if root.is_file() {
            root.parent().unwrap_or(root)
        } else {
            root
        };
        let config_path = base_dir.join(".vibeguard.toml");
        let serialized =
            toml::to_string_pretty(self).context("Failed to serialize .vibeguard.toml")?;
        fs::write(&config_path, serialized)
            .with_context(|| format!("Failed to write config file: {}", config_path.display()))?;
        Ok(())
    }

    /// Loads `.vibeguard.toml` from `root` (or its parent if `root` is a file).
    /// Returns `Ok(Default::default())` if no `.vibeguard.toml` exists.
    /// Returns `Err` if `.vibeguard.toml` exists but cannot be read or parsed.
    pub fn load(root: &Path) -> Result<Self> {
        let base_dir = if root.is_file() {
            root.parent().unwrap_or(root)
        } else {
            root
        };
        let config_path = base_dir.join(".vibeguard.toml");
        if !config_path.exists() {
            return Ok(Self::default());
        }

        let raw = fs::read_to_string(&config_path)
            .with_context(|| format!("Failed to read config file: {}", config_path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("Invalid TOML in config file: {}", config_path.display()))?;
        Ok(cfg)
    }

    /// Returns `true` if `rule_id` is listed in `disable_rules` (case-insensitive).
    pub fn is_rule_disabled(&self, rule_id: &str) -> bool {
        self.disable_rules
            .iter()
            .any(|disabled| disabled.eq_ignore_ascii_case(rule_id))
    }

    /// Returns `true` if `relative_path` (forward-slash normalized) matches any `exclude` pattern.
    pub fn is_excluded(&self, relative_path: &str) -> bool {
        let norm_path = relative_path.replace('\\', "/");
        self.exclude.iter().any(|pat| {
            let norm_pat = pat.replace('\\', "/");
            let norm_pat = norm_pat.trim_start_matches("./");
            matches_glob(norm_pat, &norm_path)
        })
    }
}

/// Simple deterministic glob matcher supporting `*`, `**`, `?`, and directory prefixes.
fn matches_glob(pattern: &str, text: &str) -> bool {
    if pattern == text {
        return true;
    }
    if let Some(dir_prefix) = pattern.strip_suffix("/**") {
        return text == dir_prefix || text.starts_with(&format!("{dir_prefix}/"));
    }
    if !pattern.contains('*') && !pattern.contains('?') {
        // Treat bare directory names or exact paths as prefix/exact match
        return text == pattern || text.starts_with(&format!("{pattern}/"));
    }
    glob_match_recursive(pattern.as_bytes(), text.as_bytes())
}

fn glob_match_recursive(pat: &[u8], txt: &[u8]) -> bool {
    let mut p = 0;
    let mut t = 0;
    let mut star_p = None;
    let mut star_t = 0;

    while t < txt.len() {
        if p + 1 < pat.len() && pat[p] == b'*' && pat[p + 1] == b'*' {
            // `**` matches anything including `/`
            p += 2;
            if p < pat.len() && pat[p] == b'/' {
                p += 1;
            }
            if p == pat.len() {
                return true;
            }
            for idx in t..=txt.len() {
                if glob_match_recursive(&pat[p..], &txt[idx..]) {
                    return true;
                }
            }
            return false;
        } else if p < pat.len() && pat[p] == b'*' {
            star_p = Some(p);
            star_t = t;
            p += 1;
        } else if p < pat.len() && (pat[p] == b'?' || pat[p] == txt[t]) {
            p += 1;
            t += 1;
        } else if let Some(sp) = star_p {
            if txt[star_t] == b'/' {
                return false;
            }
            star_t += 1;
            t = star_t;
            p = sp + 1;
        } else {
            return false;
        }
    }

    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}
