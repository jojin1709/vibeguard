use crate::config::VibeguardConfig;
use crate::rules::{all_rules, FileContext, Finding, Rule};
use anyhow::{Context, Result};
use ignore::WalkBuilder;
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const MAX_FILE_SIZE_BYTES: u64 = 1_048_576; // 1 MiB

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".next",
    "dist",
    "build",
    ".turbo",
    ".vercel",
    "coverage",
    ".venv",
    "venv",
];

const SKIP_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp", "tiff", "woff", "woff2", "ttf",
    "eot", "otf", "pdf", "zip", "tar", "gz", "7z", "rar", "exe", "dll", "so", "dylib", "wasm",
    "bin", "dat", "db", "sqlite", "mp3", "mp4", "mov", "avi", "lock",
];

const SKIP_FILENAMES: &[&str] = &["package-lock.json", "yarn.lock", "pnpm-lock.yaml"];

/// Result of scanning a directory.
#[derive(Debug, Clone)]
pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub duration_ms: u128,
    pub config: VibeguardConfig,
}

/// Scans the given root directory (or single file) using all built-in rules and optional `.vibeguard.toml`.
pub fn scan_directory(root: &Path) -> Result<ScanResult> {
    let start = Instant::now();
    let canonical_raw = root
        .canonicalize()
        .with_context(|| format!("Failed to access path: {}", root.display()))?;
    let canonical_root = strip_windows_verbatim_prefix(canonical_raw);

    let config = VibeguardConfig::load(&canonical_root)?;
    let paths = collect_candidate_paths(&canonical_root);

    let files: Vec<FileContext> = paths
        .into_par_iter()
        .filter_map(|path| load_file_context(&canonical_root, path))
        .filter(|ctx| !config.is_excluded(&ctx.relative_path))
        .collect();

    let files_scanned = files.len();
    let rules: Vec<Box<dyn Rule>> = all_rules()
        .into_iter()
        .filter(|r| !config.is_rule_disabled(r.id()))
        .collect();

    let mut findings: Vec<Finding> = files
        .par_iter()
        .flat_map_iter(|file_ctx| rules.iter().flat_map(move |rule| rule.check_file(file_ctx)))
        .collect();

    for rule in &rules {
        findings.extend(rule.check_project(&canonical_root, &files));
    }

    let content_by_file: HashMap<&str, &str> = files
        .iter()
        .map(|f| (f.relative_path.as_str(), f.content.as_str()))
        .collect();

    findings.retain(|f| {
        content_by_file
            .get(f.file.as_str())
            .is_none_or(|content| !is_line_suppressed(content, f.line, &f.rule_id))
    });

    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    Ok(ScanResult {
        findings,
        files_scanned,
        duration_ms: start.elapsed().as_millis(),
        config,
    })
}

/// Checks if a finding at `line_num` (1-based) is suppressed by an inline
/// `vibeguard-ignore` directive on the same line or the immediately preceding line.
pub fn is_line_suppressed(content: &str, line_num: usize, rule_id: &str) -> bool {
    if line_num == 0 {
        return false;
    }
    let lines: Vec<&str> = content.lines().collect();
    let same_idx = line_num.saturating_sub(1);

    if let Some(line) = lines.get(same_idx) {
        if line_has_ignore_directive(line, rule_id) {
            return true;
        }
    }
    if same_idx > 0 {
        if let Some(prev_line) = lines.get(same_idx - 1) {
            if line_has_ignore_directive(prev_line, rule_id) {
                return true;
            }
        }
    }
    false
}

fn line_has_ignore_directive(line: &str, rule_id: &str) -> bool {
    let markers = ["//", "#", "--", "/*"];
    for marker in markers {
        if let Some(comment_pos) = line.find(marker) {
            let comment = &line[comment_pos + marker.len()..];
            let comment_lower = comment.to_ascii_lowercase();
            if let Some(idx) = comment_lower.find("vibeguard-ignore") {
                let after = comment[idx + "vibeguard-ignore".len()..].trim();
                let after = after.trim_end_matches("*/").trim();
                // Bare `vibeguard-ignore` suppresses all rules on that line
                if after.is_empty() {
                    return true;
                }
                // Otherwise check if any token matches `rule_id` (case-insensitive)
                let target = rule_id.to_ascii_uppercase();
                for token in after.split(|c: char| c.is_whitespace() || c == ',' || c == ':') {
                    let clean = token.trim();
                    if clean.is_empty() {
                        continue;
                    }
                    if clean.to_ascii_uppercase() == target {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn collect_candidate_paths(root: &Path) -> Vec<PathBuf> {
    if root.is_file() {
        return if should_scan_path(root) {
            vec![root.to_path_buf()]
        } else {
            Vec::new()
        };
    }

    let mut paths = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .parents(false)
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                return !SKIP_DIRS.contains(&name.as_ref());
            }
            true
        })
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        if path.is_file() && should_scan_path(path) {
            paths.push(path.to_path_buf());
        }
    }

    paths
}

fn should_scan_path(path: &Path) -> bool {
    if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
        if SKIP_FILENAMES.contains(&file_name) {
            return false;
        }
    }

    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if SKIP_EXTENSIONS.contains(&lower.as_str()) {
            return false;
        }
    }

    match fs::metadata(path) {
        Ok(meta) => meta.len() <= MAX_FILE_SIZE_BYTES,
        Err(_) => false,
    }
}

fn load_file_context(root: &Path, path: PathBuf) -> Option<FileContext> {
    let bytes = fs::read(&path).ok()?;
    // Skip files with null bytes (binary heuristic)
    if bytes.contains(&0) {
        return None;
    }
    let content = String::from_utf8(bytes).ok()?;

    let rel = if root.is_file() {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned())
    } else {
        path.strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/")
    };

    Some(FileContext {
        path,
        relative_path: rel,
        content,
    })
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(s) = path.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
        }
    }
    path
}
