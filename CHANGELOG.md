# Changelog

All notable changes to **VibeGuard** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-04

### Added
- Fast parallel directory scanner (`ignore` + `rayon`) that scans `.env*` files while skipping `.git`, `node_modules`, `target`, and binary files.
- Eight high-signal security rules (`VG001`–`VG008`) including Tree-sitter AST analysis (`VG003`) for Next.js and Express API handlers.
- Actionable output with plain-English exploit explanations, copy-pasteable fix snippets, and ready-to-paste AI prompts.
- Output formats: colored `terminal`, `json`, and `sarif` (SARIF 2.1.0 with `helpUri` and `security-severity`).
- Optional `.vibeguard.toml` configuration (`exclude`, `disable_rules`, `min_severity`) and inline `vibeguard-ignore` suppressions.
- Composite GitHub Action (`action.yml`) with prebuilt release binary download and Cargo fallback.
- Cross-platform CI, release, and self-test GitHub Actions workflows.
