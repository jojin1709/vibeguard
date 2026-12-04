# VibeGuard

[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-blue.svg)](https://sarifweb.azurewebsites.net/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**VibeGuard** is a fast, deterministic security guardrail and AI-fix generator built specifically for AI-generated ("vibe-coded") web apps.

It scans a project directory in milliseconds, catches high-signal security flaws common in Next.js, Supabase, Firebase, Express, and Stripe apps, explains each issue in plain English, and outputs copy-pasteable fix snippets alongside ready-to-paste AI prompts.

## Rules

| Rule | Severity | Description |
| --- | --- | --- |
| `VG001` | Critical | `NEXT_PUBLIC_`, `VITE_`, or `REACT_APP_` exposing `SERVICE_ROLE`, `SECRET`, `PRIVATE`, `ADMIN`, `DATABASE_URL`, or `STRIPE_SK` |
| `VG002` | High | SQL `CREATE TABLE` migrations missing `ENABLE ROW LEVEL SECURITY` |
| `VG003` | High / Medium | Tree-sitter AST check for Next.js / Express API handlers accessing `params`/`id` without auth/session checks (IDOR) |
| `VG004` | Critical | Wide-open `firestore.rules` (`allow read, write: if true`) or `database.rules.json` (`".read": true`) |
| `VG005` | Critical | Unignored `.env`, `.env.local`, or `.env.production` files or missing `.gitignore` rules |
| `VG006` | High | Wildcard CORS `origin: '*'` combined with `credentials: true` |
| `VG007` | Critical | Stripe webhook handlers missing `stripe.webhooks.constructEvent` signature verification |
| `VG008` | Critical / High | Hardcoded `JWT_SECRET`, `NEXTAUTH_SECRET`, default admin passwords, or live API key prefixes (`sk_live_`, `ghp_`, JWTs) |

## Installation

### Prebuilt Release Binary

Download the latest archive for your platform from [GitHub Releases](https://github.com/jojin1709/vibeguard/releases/latest) (each release includes `.sha256` checksums):

```bash
# Linux (x86_64)
curl -fsSL https://github.com/jojin1709/vibeguard/releases/latest/download/vibeguard-linux-x86_64.tar.gz | tar -xz
sudo mv vibeguard /usr/local/bin/

# macOS (Apple Silicon)
curl -fsSL https://github.com/jojin1709/vibeguard/releases/latest/download/vibeguard-macos-arm64.tar.gz | tar -xz
sudo mv vibeguard /usr/local/bin/
```

### From Source via Cargo

```bash
cargo install --git https://github.com/jojin1709/vibeguard
```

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

- `0`: No findings meet or exceed `--min-severity`
- `1`: One or more findings meet or exceed `--min-severity`
- `2`: Tool error (bad path, unreadable or invalid `.vibeguard.toml`, or invalid CLI arguments)

## Confidence Levels

Every finding includes a `confidence` rating (`High`, `Medium`, `Low`) to help you prioritize triage:

- **High**: Deterministic pattern with minimal false-positive risk (e.g., `NEXT_PUBLIC_*_SERVICE_ROLE` in `.env`, missing `ENABLE ROW LEVEL SECURITY` in SQL, `allow read, write: if true` in `firestore.rules`, hardcoded `sk_live_` keys).
- **Medium**: Strong heuristic indicator where context can occasionally mitigate the risk (e.g., `VG003` when an API handler performs an obvious unprotected `findUnique` / `findById` / `.eq()` lookup by `params.id` with no auth checks in the file).
- **Low**: Advisory signal worth a quick human or AI review (e.g., `VG003` when an API handler references `params` without an auth check in the handler body, but without an obvious unprotected ID-keyed database lookup).

## Configuration (`.vibeguard.toml`)

Optionally place a `.vibeguard.toml` in your project root to customize exclusions, disabled rules, or default severity:

```toml
exclude = ["tests/**", "scripts/seed.ts"]
disable_rules = ["VG003"]
min_severity = "high"
```

## Inline Suppression

Suppress false positives on the same line or the immediately preceding line using a comment:

```ts
// vibeguard-ignore VG003
export async function GET(_req: Request, { params }: { params: { id: string } }) {
  return NextResponse.json({ id: params.id });
}
```

For `.env` or `.sql` files, use `# vibeguard-ignore VG001` or `-- vibeguard-ignore VG002` (omit the rule ID to suppress all rules on that line).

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

## Development

```bash
cargo build
cargo test
```

## Author

Developed by **JOJIN JOHN** — licensed under the [MIT License](LICENSE).
