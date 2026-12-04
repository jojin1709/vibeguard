# Contributing to VibeGuard

Thank you for your interest in contributing to **VibeGuard**!

## Development Setup

1. Install [Rust](https://rustup.rs/) (stable toolchain).
2. Clone the repository:
   ```bash
   git clone https://github.com/jojin1709/vibeguard.git
   cd vibeguard
   ```
3. Run formatting, linting, and tests:
   ```bash
   cargo fmt --check
   cargo clippy --all-targets -- -D warnings
   cargo test --all-targets
   cargo run -- scan .
   ```

## Adding a New Security Rule

1. Create `src/rules/<rule_name>.rs` implementing the `Rule` trait (`id`, `name`, `description`, `default_severity`, and `check_file` or `check_project`).
2. Register the rule in `src/rules/mod.rs` (`all_rules()`).
3. Add isolated `vulnerable/` and `clean/` fixtures under `tests/fixtures/rules/vgXXX/` and a dedicated test in `tests/integration_test.rs`.
4. Document the rule in `docs/rules/VGXXX.md` and update `README.md`.

## Pull Request Checklist

- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes with zero warnings
- [ ] `cargo test --all-targets` passes
- [ ] `cargo run -- scan .` exits `0`
