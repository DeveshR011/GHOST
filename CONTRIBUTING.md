# Contributing to GHOST

Thank you for your interest in contributing to GHOST! This project helps individuals reclaim control of their digital footprint through lawful, local-first privacy operations.

## Code of Conduct

- Be respectful and constructive.
- This tool is **defensive** — never add features that scrape, bypass authentication, impersonate, or automate submissions without explicit user consent.
- All contributions must be lawful and ethical.

## Getting Started

### Prerequisites

- Python 3.11 or later
- Git

### Setup

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/GHOST.git
cd GHOST

# Create a virtual environment
python -m venv .venv
source .venv/bin/activate   # Linux/macOS
.venv\Scripts\activate      # Windows

# Install in development mode
pip install -e .[dev]

# Run the test suite
pytest
```

### Environment

Set `GHOST_PASSPHRASE` so tests don't prompt for input:

```bash
export GHOST_PASSPHRASE="dev-testing-passphrase"   # Linux/macOS
$env:GHOST_PASSPHRASE = "dev-testing-passphrase"   # Windows PowerShell
```

## Development Workflow

### Branch Naming

- `fix/description` — Bug fixes
- `feat/description` — New features
- `docs/description` — Documentation changes
- `refactor/description` — Code restructuring
- `test/description` — Test additions

### Making Changes

1. **Fork** the repository and create a branch from `main`.
2. **Write tests** for any new functionality or bug fix.
3. **Run the full test suite** and ensure all tests pass:
   ```bash
   pytest tests/ -v --tb=short
   ```
4. **Run the linter** and fix any issues:
   ```bash
   ruff check footprint/
   ruff check footprint/ --fix  # Auto-fix safe issues
   ```
5. **Run type checking** (optional but appreciated):
   ```bash
   mypy footprint/
   ```
6. **Commit** with a clear, descriptive message.
7. **Open a Pull Request** against `main`.

### Commit Messages

Use conventional commit style:

```
fix: prevent XSS in HTML report output
feat: add credit card PII redaction pattern
docs: update README with mermaid architecture diagram
test: add CLI integration tests for vault commands
refactor: consolidate vault/security crypto primitives
```

## Project Structure

```text
GHOST/
├── footprint/           # Main package
│   ├── cli.py           # CLI entry point and command handlers
│   ├── workspace.py     # SQLite workspace management
│   ├── vault.py         # Encrypted vault (Fernet + PBKDF2)
│   ├── security.py      # Security utilities and auditing
│   ├── classify.py      # Source classification engine
│   ├── redact.py        # PII redaction (Aadhaar, PAN, etc.)
│   ├── risk.py          # Risk scoring engine
│   ├── reports.py       # Report generation (MD, HTML, PDF)
│   ├── graph.py         # Identity graph and bridge analysis
│   ├── tasks.py         # Task generation and management
│   ├── tui.py           # Textual terminal UI
│   ├── enums.py         # Type-safe enums for statuses/levels
│   ├── exceptions.py    # Custom exception hierarchy
│   └── ...              # 40+ additional modules
├── tests/               # Test suite (75+ tests)
├── samples/             # Sample data files
├── request_templates/   # DPDP/erasure request templates
└── playbooks/           # Privacy operation playbooks
```

## Security Guidelines

### What to NEVER do in contributions:

- **Never** add automatic form submission, scraping, or CAPTCHA bypass
- **Never** log or print passphrase values
- **Never** store raw PII in SQLite — use the encrypted vault
- **Never** make network calls without explicit user consent
- **Never** import `os.system()` or `subprocess` for user-supplied input without sanitization

### What to ALWAYS do:

- **Always** use `html.escape()` when generating HTML output
- **Always** use parameterized SQL queries (never f-strings)
- **Always** run PII through `redact_text()` before logging or display
- **Always** use the `connect()` context manager for database operations
- **Always** add tests for new PII patterns

## Testing

### Running Tests

```bash
# All tests
pytest

# Specific test file
pytest tests/test_security_audit.py -v

# With coverage
pytest --cov=footprint --cov-report=html
```

### Test Categories

- `test_cli_integration.py` — Full CLI command tests through `main()`
- `test_security_audit.py` — PII redaction and vault security tests
- `test_e2e_workflow.py` — End-to-end lifecycle tests
- `test_classifier.py` — Source classification accuracy tests
- `test_redaction.py` — Core redaction pattern tests

## Reporting Issues

When opening an issue, include:

1. **Description** — What happened vs. what you expected
2. **Steps to reproduce** — Minimal commands to trigger the issue
3. **Environment** — OS, Python version, package version
4. **Logs** — Relevant error output (redact any PII first!)

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
