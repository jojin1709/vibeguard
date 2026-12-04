<p align="center">
  <img src="assets/logo.png" width="96" height="96" alt="VibeGuard Logo" />
</p>

<h1 align="center">VibeGuard</h1>

<p align="center"><em>Ship AI-generated web apps without shipping wide-open secrets or broken auth.</em></p>

<p align="center"><em>A native Windows desktop app &amp; fast CLI security guardrail built in pure Rust &amp; Slint for Next.js, Supabase, Firebase, Express &amp; Stripe apps.</em></p>

<p align="center">
  <a href="https://github.com/jojin1709/vibeguard/releases/latest"><img src="https://img.shields.io/badge/Download_for_Windows-Setup.exe-0a84ff?style=for-the-badge&logo=windows&logoColor=white" alt="Download for Windows"></a>
</p>

<p align="center">
  <a href="https://jojin1709.github.io/vibeguard/"><img src="https://img.shields.io/badge/Website-jojin1709.github.io%2Fvibeguard-214fc4?style=flat-square" alt="Website"></a>
  <a href="https://github.com/jojin1709/vibeguard/releases/latest"><img src="https://img.shields.io/github/v/release/jojin1709/vibeguard?style=flat-square&color=5aa2ff" alt="Latest Release"></a>
  <a href="https://github.com/jojin1709/vibeguard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/jojin1709/vibeguard/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Proprietary-30363d?style=flat-square" alt="License: Proprietary"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Built%20with-Rust-orange?style=flat-square&logo=rust&logoColor=white" alt="Built with Rust"></a>
  <a href="https://slint.dev"><img src="https://img.shields.io/badge/UI-Slint-2379F4?style=flat-square" alt="Made with Slint"></a>
  <a href="https://sarifweb.azurewebsites.net/"><img src="https://img.shields.io/badge/SARIF-2.1.0-214fc4?style=flat-square" alt="SARIF 2.1.0"></a>
  <br>
  <a href="https://github.com/jojin1709/vibeguard"><img src="https://img.shields.io/github/stars/jojin1709/vibeguard?style=social" alt="GitHub stars"></a>
</p>

<p align="center">Single-binary Rust CLI · Parallel Tree-sitter &amp; regex engine · Plain-English explanations · Copy-paste AI prompts</p>

<p align="center">
  <a href="https://jojin1709.github.io/vibeguard/">Website</a> ·
  <a href="https://github.com/jojin1709/vibeguard/releases/latest">Download</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="#rules">Rules</a> ·
  <a href="https://github.com/jojin1709/vibeguard/issues">Issues</a>
</p>

<p align="center">Made in India 🇮🇳 by <a href="https://github.com/jojin1709">JOJIN JOHN</a> · <a href="https://github.com/sponsors/jojin1709">❤️ Sponsor me</a> · <a href="https://buymeacoffee.com/jojin1709">☕ Buy Me a Coffee</a> · <a href="https://www.linkedin.com/in/jojin-john/">LinkedIn</a> · <a href="mailto:jojinn1709@gmail.com">Email</a></p>

---

## Windows Desktop App (No Terminal Needed)

1. **Download** **`VibeGuard-Setup-0.1.0.exe`** (or the latest installer) from **[GitHub Releases](https://github.com/jojin1709/vibeguard/releases/latest)**.
2. **Double-click** the installer to install VibeGuard (includes the graphical app, optional CLI `PATH` setup, and optional *"Scan with VibeGuard"* folder right-click menu).
3. **Open VibeGuard** from the Start Menu, choose your project folder, and click **Scan**.

> **Windows SmartScreen Note:** Because VibeGuard is not code-signed yet, Windows SmartScreen may show *"Windows protected your PC"* on first launch. Click **More info → Run anyway** to proceed.

### Screenshots

> *Screenshots coming soon — Home, Results, Finding Detail & AI Prompt, and Settings (Light & Dark mode).*

---

## Why VibeGuard

- **Millisecond Scans** — Parallel directory walking (`ignore` + `rayon`) skips `node_modules`, `target`, `.git`, and binaries while scanning `.env*` files.
- **Built for "Vibe-Coded" Stacks** — Targets the exact security mistakes AI coding assistants make most often in Next.js, Supabase, Firebase, Express, and Stripe projects.
- **Plain-English Impact** — Every finding explains the real-world exploit in 1–2 clear sentences with zero CVE jargon.
- **Actionable Fixes + AI Prompts** — Outputs concrete code/SQL/config fixes alongside a ready-to-paste prompt for Cursor, Claude Code, or Antigravity.
- **CI/CD & Agent Ready** — Supports colored terminal output, structured JSON, and valid **SARIF 2.1.0** for GitHub Code Scanning.

---

## Rules

| Rule | Severity | Description |
| --- | --- | --- |
| [`VG001`](docs/rules/VG001.md) | Critical | `NEXT_PUBLIC_`, `VITE_`, or `REACT_APP_` exposing `SERVICE_ROLE`, `SECRET`, `PRIVATE`, `ADMIN`, `DATABASE_URL`, or `STRIPE_SK` |
| [`VG002`](docs/rules/VG002.md) | High | SQL `CREATE TABLE` migrations missing `ENABLE ROW LEVEL SECURITY` |
| [`VG003`](docs/rules/VG003.md) | High / Medium | Tree-sitter AST check for Next.js / Express API handlers accessing `params`/`id` without auth/session checks (IDOR) |
| [`VG004`](docs/rules/VG004.md) | Critical | Wide-open `firestore.rules` (`allow read, write: if true`) or `database.rules.json` (`".read": true`) |
| [`VG005`](docs/rules/VG005.md) | Critical | Unignored `.env`, `.env.local`, or `.env.production` files or missing `.gitignore` rules |
| [`VG006`](docs/rules/VG006.md) | High | Wildcard CORS `origin: '*'` combined with `credentials: true` |
| [`VG007`](docs/rules/VG007.md) | Critical | Stripe webhook handlers missing `stripe.webhooks.constructEvent` signature verification |
| [`VG008`](docs/rules/VG008.md) | Critical / High | Hardcoded `JWT_SECRET`, `NEXTAUTH_SECRET`, default admin passwords, or live API key prefixes (`sk_live_`, `ghp_`, JWTs) |

---

## Confidence Levels

Every finding includes a `confidence` rating (`High`, `Medium`, `Low`) to help you prioritize triage:

- **High** — Deterministic pattern with minimal false-positive risk (e.g., `NEXT_PUBLIC_*_SERVICE_ROLE` in `.env`, missing `ENABLE ROW LEVEL SECURITY` in SQL, `allow read, write: if true` in `firestore.rules`, hardcoded `sk_live_` keys).
- **Medium** — Strong heuristic indicator where context can occasionally mitigate the risk (e.g., `VG003` when an API handler performs an obvious unprotected `findUnique` / `findById` / `.eq()` lookup by `params.id` with no auth checks in the file).
- **Low** — Advisory signal worth a quick human or AI review (e.g., `VG003` when an API handler references `params` without an auth check in the handler body, but without an obvious unprotected ID-keyed database lookup).

---

## Installation

Download the latest **`VibeGuard-Setup-<version>.exe`** (Windows installer) or prebuilt release binary for your platform from **[GitHub Releases](https://github.com/jojin1709/vibeguard/releases/latest)** (each release includes `.sha256` checksums).

- **Windows**: Download and run `VibeGuard-Setup-<version>.exe` from [GitHub Releases](https://github.com/jojin1709/vibeguard/releases/latest) (or extract `vibeguard-windows-x86_64.zip`).
- **macOS**: Download `VibeGuard-<version>-macos-arm64.dmg` (Apple Silicon) or `VibeGuard-<version>-macos-x86_64.dmg` (Intel) for the desktop app + CLI, or the `.tar.gz` archives.
- **Linux**: Download `vibeguard_<version>_amd64.deb` (Debian/Ubuntu) or `vibeguard-linux-x86_64.tar.gz` (both include `vibeguard` CLI and `vibeguard-gui`).

---

## Usage

```bash
# Scan the current directory with colored terminal output
vibeguard

# Scan a specific path
vibeguard scan ./my-app

# Filter by minimum severity (medium | high | critical)
vibeguard scan ./my-app --min-severity high

# Output JSON for AI coding agents or scripts
vibeguard scan ./my-app --format json

# Output SARIF 2.1.0 for GitHub Code Scanning
vibeguard scan ./my-app --format sarif > vibeguard.sarif
```

### Sample Terminal Output

```text
vibeguard v0.1.0
Scanned 7 file(s) in 21 ms

 CRITICAL  [VG001] Client-exposed secret variable `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` (Confidence: High)
  Location: .env:2
  Code: NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.dummy
  Why it matters: Variables prefixed with `NEXT_PUBLIC_`, `VITE_`, or `REACT_APP_` are bundled into client-side JavaScript. Anyone who opens your website can read `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` in DevTools and gain full admin or database access.
  Fix:
    // Remove the client prefix and only read it in server-side code (API routes / Server Actions):
    // In .env:
    SUPABASE_SERVICE_ROLE_KEY
    // In server code:
    const secret = process.env.SUPABASE_SERVICE_ROLE_KEY;
  AI Prompt: In `.env`, `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` is exposed to the browser via a client env prefix. Rename it to remove the `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` prefix, move any usage into a server-side API route or Server Action, and update `.env` references.

✖ 10 finding(s): 6 critical, 4 high, 0 medium
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean — no findings meet or exceed `--min-severity` |
| `1` | Findings detected at or above `--min-severity` |
| `2` | Tool error (bad path, unreadable/invalid `.vibeguard.toml`, or invalid CLI arguments) |

---

## Configuration (`.vibeguard.toml`)

Optionally place a `.vibeguard.toml` in your project root to customize exclusions, disabled rules, or default severity:

```toml
exclude = ["tests/**", "scripts/seed.ts"]
disable_rules = ["VG003"]
min_severity = "high"
```

---

## Inline Suppression

Suppress false positives on the same line or the immediately preceding line using a comment:

```ts
// vibeguard-ignore VG003
export async function GET(_req: Request, { params }: { params: { id: string } }) {
  return NextResponse.json({ id: params.id });
}
```

For `.env` or `.sql` files, use `# vibeguard-ignore VG001` or `-- vibeguard-ignore VG002` (omit the rule ID to suppress all rules on that line).

---

## GitHub Action

Add `.github/workflows/vibeguard.yml` to run VibeGuard on every push and pull request and upload results to the GitHub **Security** tab:

```yaml
name: VibeGuard Security Scan
on: [push, pull_request]

permissions:
  security-events: write
  contents: read

jobs:
  vibeguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: scan
        uses: jojin1709/vibeguard@v1
        with:
          path: '.'
          format: 'sarif'
          min-severity: 'medium'
          fail-on-findings: 'true'
          upload-sarif: 'true'
      - if: always()
        run: echo "Findings detected: ${{ steps.scan.outputs.findings-count }}"
```

---

## Architecture

```mermaid
flowchart LR
    CLI["main.rs (clap CLI)"] --> SCAN["scanner.rs (ignore + rayon)"]
    CFG[".vibeguard.toml (config.rs)"] --> SCAN
    SCAN --> RULES["rules/ (VG001–VG008 + Tree-sitter)"]
    RULES --> SUPP["Inline Suppression"]
    SUPP --> OUT["output.rs (Terminal | JSON | SARIF 2.1.0)"]
```

| Module | Responsibility |
| --- | --- |
| [`src/main.rs`](src/main.rs) | `clap` CLI entrypoint, severity filtering, and exit codes (`0` / `1` / `2`). |
| [`src/bin/vibeguard_gui.rs`](src/bin/vibeguard_gui.rs) | Native Slint desktop app (`vibeguard-gui`) with background scanning and export. |
| [`ui/app.slint`](ui/app.slint) | Slint UI layout (Home, Scanning, Results, Detail, Settings, About). |
| [`src/config.rs`](src/config.rs) | Optional `.vibeguard.toml` loader and saver (`exclude`, `disable_rules`, `min_severity`). |
| [`src/scanner.rs`](src/scanner.rs) | Parallel directory walker (`ignore` + `rayon`) and inline `vibeguard-ignore` suppression. |
| [`src/rules/`](src/rules/mod.rs) | `Rule` trait, `Finding` model, and rules `VG001`–`VG008` (including Tree-sitter AST analysis). |
| [`src/output.rs`](src/output.rs) | Colored terminal formatter, JSON serializer, and SARIF 2.1.0 exporter. |

---

## Limitations

VibeGuard is a **fast, deterministic static guardrail**, not a replacement for a full security audit or penetration test:

- **Heuristic checks**: Rules are pattern- and AST-based; `VG003` (IDOR) is **advisory** (`Low`/`Medium` confidence) and may flag routes protected by external Next.js `middleware.ts` or upstream API gateways.
- **What VibeGuard does NOT detect**:
  - Runtime business-logic flaws, race conditions, or broken state machines
  - Dependency vulnerabilities / CVEs (use `npm audit`, `cargo audit`, or Dependabot)
  - Complex multi-file taint flows (e.g., SQL injection or XSS across helper modules)
  - Encrypted, obfuscated, or dynamically constructed secrets
  - Cloud IAM / infrastructure misconfigurations outside `.env`, SQL, Firebase rules, and JS/TS handlers

---

## Support & Connect

<p align="center">
  <strong>VibeGuard</strong> is free to use, closed source (All Rights Reserved). If it caught a bug before production or saved you time, consider supporting development!
</p>

<p align="center">
  <a href="https://github.com/sponsors/jojin1709"><img src="https://img.shields.io/badge/Sponsor_on_GitHub-%E2%9D%A4-db61a2?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="Sponsor on GitHub"></a>
  <a href="https://buymeacoffee.com/jojin1709"><img src="https://img.shields.io/badge/Buy_me_a_coffee-%E2%98%95-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black" alt="Buy me a coffee"></a>
  <a href="https://www.linkedin.com/in/jojin-john/"><img src="https://img.shields.io/badge/LinkedIn-JOJIN_JOHN-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"></a>
  <a href="mailto:jojinn1709@gmail.com"><img src="https://img.shields.io/badge/Email-jojinn1709%40gmail.com-EA4335?style=for-the-badge&logo=gmail&logoColor=white" alt="Email"></a>
</p>

---

## License

VibeGuard is **free to use, closed source** proprietary software licensed under the **[VibeGuard Proprietary Software License](LICENSE)** (*All Rights Reserved — binary use only; unauthorized copying, redistribution, or modification is strictly prohibited*).
See [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md).

<p align="center">
  <sub>Developed by <strong>JOJIN JOHN</strong> · <a href="mailto:jojinn1709@gmail.com">jojinn1709@gmail.com</a> · <a href="https://github.com/jojin1709">GitHub</a> · <a href="https://www.linkedin.com/in/jojin-john/">LinkedIn</a> · <a href="https://github.com/sponsors/jojin1709">Sponsor</a></sub>
</p>
