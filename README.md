<p align="center">
  <h1 align="center">GHOST</h1>
  <p align="center">
    <strong>Self-OSINT & Digital Footprint Removal Command Center</strong>
  </p>
  <p align="center">
    <em>Local-first · India-first · Privacy-first · Defensive · Lawful</em>
  </p>
  <p align="center">
    <a href="#quick-start"><img src="https://img.shields.io/badge/python-3.11+-blue?logo=python&logoColor=white" alt="Python 3.11+"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License"></a>
    <a href="#testing"><img src="https://img.shields.io/badge/tests-75%20passing-brightgreen" alt="Tests"></a>
    <a href="#installation"><img src="https://img.shields.io/badge/version-0.2.0-orange" alt="Version"></a>
  </p>
</p>

---

## Table of Contents

- [What is GHOST?](#what-is-ghost)
- [Why GHOST Exists](#why-ghost-exists)
- [Architecture](#architecture)
- [How It Works](#how-it-works)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Core Workflows](#core-workflows)
- [Command Reference](#command-reference)
- [India-First Scope](#india-first-scope)
- [Storage Model](#storage-model)
- [Security Model](#security-model)
- [PII Redaction Engine](#pii-redaction-engine)
- [Risk Scoring & Classification](#risk-scoring--classification)
- [Identity Graph Analysis](#identity-graph-analysis)
- [Terminal UI (TUI)](#terminal-ui-tui)
- [Reports & Exports](#reports--exports)
- [Threat Modeling](#threat-modeling)
- [Plugin System](#plugin-system)
- [Testing](#testing)
- [Contributing](#contributing)
- [Safety Model](#safety-model)
- [Legal Limits & Disclaimer](#legal-limits--disclaimer)
- [Changelog](#changelog)
- [License](#license)

---

## What is GHOST?

GHOST (**G**uard and **H**arden your **O**nline **S**elf **T**horoughly) is a local-first Python CLI and TUI that helps you:

1. **Discover** where your personal information exists online
2. **Classify** exposures by risk severity and category
3. **Prioritize** what to fix first using attack-surface scoring
4. **Remove, suppress, deindex, and redact** your data through lawful channels
5. **Monitor** for reappearances over time
6. **Track** every action with an evidence chain

It is **defensive and lawful**. It does not scrape, bypass authentication, submit requests automatically, upload documents, target other people, or claim 100% invisibility.

```mermaid
mindmap
  root((GHOST))
    Discovery
      Self-OSINT searches
      Browser history import
      Password manager import
      Breach database check
      Local file scanning
    Classification
      Auto-categorization
      Risk scoring
      Combination risk
      Priority ranking
    Action
      DPDP erasure drafts
      Deletion requests
      Account cleanup
      Document watermarking
    Monitoring
      Reappearance detection
      Snapshot diffing
      Follow-up calendar
      Verification states
    Reporting
      Redacted reports
      HTML/PDF/Markdown
      Attack surface score
      Identity graph
```

---

## Why GHOST Exists

As an Indian resident, your personal information — Aadhaar, PAN, phone number, email, address, bank details, UPI IDs — is scattered across hundreds of platforms, some legitimate, many not. A single data broker listing or leaked resume can contain enough PII for identity theft, SIM swap fraud, or loan fraud.

**GHOST gives you a structured operations center to fight back.**

```mermaid
graph LR
    subgraph "The Problem"
        A[Resume on Naukri] --> D{Your Identity}
        B[Bank statement PDF] --> D
        C[Phone on JustDial] --> D
        E[Aadhaar in breach] --> D
        F[Address on 99acres] --> D
        G[PAN on GST portal] --> D
    end

    subgraph "GHOST"
        D --> H[Classify & Score]
        H --> I[Generate Tasks]
        I --> J[Draft Requests]
        J --> K[Track & Verify]
        K --> L[Monitor]
    end

    style D fill:#dc2626,color:#fff,stroke:#991b1b
    style H fill:#2563eb,color:#fff
    style I fill:#2563eb,color:#fff
    style J fill:#2563eb,color:#fff
    style K fill:#16a34a,color:#fff
    style L fill:#16a34a,color:#fff
```

---

## Architecture

```mermaid
graph TB
    subgraph "User Interface Layer"
        CLI["CLI<br/>footprint command"]
        TUI["TUI<br/>Textual Interface"]
        DASH["Dashboard<br/>Rich Terminal"]
    end

    subgraph "Command Layer"
        INIT["Init / Vault"]
        PROFILE["Profile Mgmt"]
        SOURCES["Source Tracking"]
        REQUESTS["Request Lifecycle"]
        REPORTS["Reports / Export"]
        TASKS["Task Engine"]
        EVIDENCE["Evidence Chain"]
    end

    subgraph "Core Engine"
        CLASSIFY["Classifier<br/>24 categories"]
        RISK["Risk Scorer<br/>Combination risk"]
        REDACT["Redaction Engine<br/>14 PII patterns"]
        GRAPH["Identity Graph<br/>Bridge analysis"]
        SCORE["Attack Surface<br/>Scoring"]
        MONITOR["Monitoring<br/>Reappearance"]
    end

    subgraph "Storage Layer"
        VAULT["vault.enc<br/>Encrypted Profile"]
        DB["footprint.db<br/>SQLite Tracker"]
        FS["Evidence<br/>Local Files"]
    end

    CLI --> INIT & PROFILE & SOURCES & REQUESTS & REPORTS & TASKS & EVIDENCE
    TUI --> SOURCES & TASKS & EVIDENCE & REQUESTS & GRAPH & SCORE
    DASH --> SCORE & TASKS

    SOURCES --> CLASSIFY --> RISK
    SOURCES --> REDACT
    REQUESTS --> REDACT
    REPORTS --> REDACT
    GRAPH --> RISK
    GRAPH --> SCORE

    INIT --> VAULT
    PROFILE --> VAULT
    SOURCES --> DB
    REQUESTS --> DB
    TASKS --> DB
    EVIDENCE --> DB & FS
    MONITOR --> DB

    style VAULT fill:#7c3aed,color:#fff
    style DB fill:#2563eb,color:#fff
    style FS fill:#059669,color:#fff
    style REDACT fill:#dc2626,color:#fff
```

### Module Map

| Module | Responsibility | Lines |
|--------|---------------|-------|
| `cli.py` | Command handlers + argument parser | ~2000 |
| `workspace.py` | SQLite workspace, schema, CRUD | ~540 |
| `vault.py` | Encrypted vault (Fernet + PBKDF2) | ~130 |
| `classify.py` | 24-category source classification | ~150 |
| `risk.py` | Multi-factor risk scoring engine | ~400 |
| `redact.py` | 14-pattern PII redaction | ~200 |
| `graph.py` | Identity graph + bridge identifiers | ~250 |
| `reports.py` | Markdown, HTML, PDF report generation | ~200 |
| `tasks.py` | Automated task generation | ~130 |
| `tui.py` | Full Textual terminal interface | ~290 |
| `security.py` | File permissions + security audit | ~95 |
| `score.py` | Attack surface scoring | ~80 |
| `templates.py` | DPDP/erasure request templates | ~250 |
| `enums.py` | Type-safe status/risk/PII enums | ~90 |
| `exceptions.py` | Custom exception hierarchy | ~35 |

---

## How It Works

```mermaid
sequenceDiagram
    participant U as User
    participant G as GHOST CLI
    participant V as Encrypted Vault
    participant DB as SQLite DB
    participant C as Classifier
    participant R as Redaction Engine

    U->>G: footprint init --india-first
    G->>V: Create encrypted vault
    G->>DB: Initialize schema (13 tables)
    G-->>U: Workspace ready

    U->>G: footprint profile add --legal-name "Name" --email user@mail.com
    G->>V: Encrypt & store profile
    G-->>U: Profile saved (redacted output)

    U->>G: footprint searches generate --india
    G->>V: Read profile identifiers
    G->>R: Redact search suggestions
    G-->>U: Generated search queries

    U->>G: footprint searches import-results results.csv
    G->>C: Classify each result
    C->>DB: Store with risk scores
    G-->>U: Imported & classified

    U->>G: footprint report monthly --redacted
    G->>DB: Query all records
    G->>R: Redact all PII
    G-->>U: Redacted monthly report
```

---

## Installation

### Prerequisites

- **Python 3.11** or later
- **pip** (comes with Python)
- **Git** (optional, for cloning)

### Install from Source

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/GHOST.git
cd GHOST

# Install with all dependencies
pip install -e .

# Install with development tools (pytest, ruff, mypy)
pip install -e .[dev]
```

### Verify Installation

```bash
footprint --help
```

### Optional Dependencies

| Dependency | Required For |
|-----------|-------------|
| `tesseract` | OCR image scanning (`footprint ocr scan-image`) |
| `reportlab` | PDF report generation (`--format pdf`) |
| `python-docx` | DOCX local file scanning |
| `openpyxl` | XLSX local file scanning |

---

## Quick Start

### 1. Set Your Passphrase

```powershell
# PowerShell (Windows)
$env:GHOST_PASSPHRASE = "use-a-strong-local-passphrase-minimum-16-chars"

# Bash (Linux/macOS)
export GHOST_PASSPHRASE="use-a-strong-local-passphrase-minimum-16-chars"
```

### 2. Initialize Workspace

```bash
footprint init --india-first
```

This creates the `.ghost/` directory with an encrypted vault, SQLite database, and workspace subdirectories.

### 3. Add Your Profile

```bash
footprint profile add \
  --legal-name "Asha Sharma" \
  --email "asha@example.com" \
  --mobile "+91 98765 43210" \
  --city Pune \
  --aadhaar-last4 9012 \
  --pan-last4-or-masked "A***F"
```

> **Note:** Full private identifiers (Aadhaar, PAN) require `--allow-full-private` and are stored only in the encrypted vault.

### 4. Generate Search Queries

```bash
footprint searches generate --india
footprint searches generate --category aadhaar
```

GHOST generates self-OSINT search queries based on your profile. Copy these into Google, Bing, DuckDuckGo, Yandex, etc.

### 5. Import What You Find

```bash
footprint searches import-results search_results.csv
```

Each result is auto-classified into one of 24 categories, scored for risk, and queued for action.

### 6. Review Your Dashboard

```bash
footprint dashboard
```

See your attack surface score, critical queue, next tasks, and fastest ways to reduce exposure.

### 7. Take Action

```bash
# Draft a DPDP erasure request
footprint dpdp draft <source-id> --type erasure

# Request deletion from a bank/entity
footprint bank request-redaction <source-id>

# Track progress
footprint sources update-status <source-id> request_submitted

# Schedule a follow-up
footprint verify schedule <source-id> --days 30
```

```mermaid
stateDiagram-v2
    [*] --> discovered
    discovered --> needs_review
    needs_review --> confirmed_exposure
    confirmed_exposure --> request_drafted
    request_drafted --> request_submitted
    request_submitted --> verification_pending
    verification_pending --> removed
    verification_pending --> reappeared
    reappeared --> request_drafted
    removed --> [*]

    needs_review --> false_positive
    false_positive --> [*]

    request_submitted --> rejected
    rejected --> request_drafted

    confirmed_exposure --> cannot_remove
    cannot_remove --> monitoring
```

---

## Core Workflows

### Workflow 1: Full OSINT Cycle

```mermaid
graph TD
    A["Generate Searches<br/>footprint searches generate --india"] --> B["Import Results<br/>footprint searches import-results file.csv"]
    B --> C["Auto-Classify<br/>24 categories, risk score"]
    C --> D["Review Critical<br/>footprint sources list --critical"]
    D --> E["Draft Request<br/>footprint dpdp draft source-id --type erasure"]
    E --> F["Validate Draft<br/>footprint request validate draft.txt"]
    F --> G["Submit Manually<br/>footprint request mark-submitted req-id"]
    G --> H["Schedule Follow-up<br/>footprint verify schedule source-id --days 30"]
    H --> I["Monitor<br/>footprint monitor run"]
    I --> |Reappeared| E
    I --> |Removed| J["Mark Removed<br/>footprint sources update-status source-id removed"]

    style A fill:#3b82f6,color:#fff
    style C fill:#f59e0b,color:#000
    style E fill:#8b5cf6,color:#fff
    style G fill:#10b981,color:#fff
    style J fill:#22c55e,color:#fff
```

### Workflow 2: Document Sharing Protection

```bash
# Before sharing any KYC document:
footprint documents sharing-checklist

# Watermark a document copy
footprint documents watermark --input aadhaar.pdf --output aadhaar-for-bank.pdf \
  --purpose "For KYC verification by HDFC Bank only, 2026-05-21"

# Record that you shared it
footprint documents shared-add --entity-name "HDFC Bank" --document-type Aadhaar \
  --masked-or-unmasked masked --purpose "KYC for savings account" --channel email

# Later, request deletion
footprint documents request-deletion <record-id>
```

### Workflow 3: Breach Response

```bash
# Record a breach
footprint breaches add --email asha@example.com --name "SomeCompanyBreach" \
  --exposed-data email --exposed-data phone

# Get a remediation plan
footprint breaches plan

# Check breach exposure report
footprint breaches report --redacted
```

### Workflow 4: Account Sprawl Cleanup

```bash
# Import accounts from password manager
footprint accounts import-password-manager exported_passwords.csv

# See account sprawl analysis
footprint accounts sprawl

# Draft account deletion
footprint accounts draft-delete <account-id>
```

---

## Command Reference

### Core Commands

| Command | Description |
|---------|------------|
| `footprint init --india-first` | Initialize workspace and encrypted vault |
| `footprint vault status` | Show vault and workspace status |
| `footprint vault change-password` | Rotate encryption passphrase |
| `footprint vault backup --encrypted` | Backup vault + salt file |
| `footprint dashboard` | Terminal dashboard with scores and tasks |
| `footprint tui` | Full Textual terminal interface |

### Profile Management

| Command | Description |
|---------|------------|
| `footprint profile add [--field value...]` | Add/update profile fields |
| `footprint profile show --redacted` | Show redacted profile |
| `footprint profile show --full-private` | Show full private profile |
| `footprint profile delete-field <field>` | Remove a profile field |
| `footprint profile export --redacted` | Export redacted profile |
| `footprint profile export --encrypted` | Export encrypted profile |

### Source Discovery & Tracking

| Command | Description |
|---------|------------|
| `footprint searches generate --india` | Generate India-specific OSINT queries |
| `footprint searches generate --global` | Generate global OSINT queries |
| `footprint searches generate --category <cat>` | Generate queries for a specific category |
| `footprint searches import-results <file>` | Import and auto-classify search results |
| `footprint sources add --url <url>` | Manually add an exposure source |
| `footprint sources list [--critical]` | List all sources, optionally critical only |
| `footprint sources classify <id>` | Re-classify a source |
| `footprint sources risk-score <id>` | Show risk score breakdown |
| `footprint sources update-status <id> <status>` | Update source status |

### India-Specific Commands

| Command | Description |
|---------|------------|
| `footprint aadhaar checklist` | Aadhaar containment checklist |
| `footprint aadhaar entity-add` | Track entity with Aadhaar access |
| `footprint aadhaar incident-add` | Log an Aadhaar incident |
| `footprint pan checklist` | PAN exposure checklist |
| `footprint bank exposure-add --kind upi` | Log bank/UPI exposure |
| `footprint bank fraud-checklist` | Bank fraud prevention checklist |
| `footprint residence scan-plan` | Residential address scan plan |
| `footprint dpdp draft <id> --type erasure` | Generate DPDP erasure draft |
| `footprint india-hardening sim-upi-checklist` | SIM/UPI hardening checklist |

### Privacy Requests

| Command | Description |
|---------|------------|
| `footprint request validate <draft>` | Validate a request draft |
| `footprint request improve <draft>` | Get improvement suggestions |
| `footprint request checklist` | Pre-submission checklist |
| `footprint request save-draft <file> --source-id <id>` | Save a draft |
| `footprint request mark <id> <status>` | Update request status |
| `footprint request review <id>` | Review a request |
| `footprint request approve-manual <id>` | Approve for manual submission |
| `footprint grievance add --entity <name>` | File a grievance |

### Analysis & Scoring

| Command | Description |
|---------|------------|
| `footprint score` | Current attack surface score |
| `footprint score explain` | Score breakdown with reasons |
| `footprint score report --redacted` | Full score report |
| `footprint threat-model setup --threat "identity theft"` | Configure threat model |
| `footprint graph build` | Build identity graph |
| `footprint graph bridge-identifiers` | Find bridge identifiers |
| `footprint graph top-risks` | Graph-based risk analysis |
| `footprint graph recommend-removals` | Recommended removal targets |

### Monitoring & Verification

| Command | Description |
|---------|------------|
| `footprint verify <source-id>` | Verify a source removal |
| `footprint verify schedule <id> --days 30` | Schedule re-verification |
| `footprint verify due` | List overdue verifications |
| `footprint monitor run` | Run monitoring scan |
| `footprint monitor compare <file>` | Compare against new results |
| `footprint followups list` | List active follow-ups |
| `footprint followups due` | List due follow-ups |

### Reports & Export

| Command | Description |
|---------|------------|
| `footprint report monthly --redacted` | Monthly privacy report |
| `footprint report critical --redacted` | Critical exposure report |
| `footprint report india --redacted` | India-specific report |
| `footprint export report --format html` | HTML report with styling |
| `footprint export report --format pdf` | PDF report for escalation |
| `footprint export calendar --format ics` | Calendar export (ICS) |
| `footprint export --private-encrypted` | Encrypted full export |

### Operations

| Command | Description |
|---------|------------|
| `footprint tasks list [--status <s>]` | List tasks |
| `footprint tasks next [--limit N]` | Next best actions |
| `footprint tasks complete <id>` | Complete a task |
| `footprint plan urgent/today/week/month` | Batched work plan |
| `footprint playbooks list` | Available playbooks |
| `footprint playbooks show <id>` | Show playbook steps |
| `footprint playbooks run <id> --dry-run` | Dry-run a playbook |
| `footprint snapshot create --period 2026-05` | Create snapshot |
| `footprint diff --from 2026-05 --to 2026-06` | Diff snapshots |

### Scanning & Evidence

| Command | Description |
|---------|------------|
| `footprint local scan <directory>` | Scan directory for PII |
| `footprint local scan-file <file>` | Scan single file |
| `footprint ocr scan-image <image>` | OCR scan an image |
| `footprint evidence add <path>` | Add evidence file |
| `footprint evidence import <type> <file>` | Import typed evidence |
| `footprint evidence pack <source-id>` | Build evidence pack |
| `footprint documents watermark --input <f> --output <f>` | Watermark document |

---

## India-First Scope

GHOST's risk model is specifically calibrated for Indian privacy threats:

```mermaid
graph TB
    subgraph "Critical Risk - Score 70-100"
        A1["Aadhaar Exposure<br/>Full number, masked PDFs, VID/UID"]
        A2["PAN Exposure<br/>Full PAN on public sites"]
        A3["Bank/UPI Exposure<br/>Account details, IFSC, passbook"]
        A4["KYC Document Leaks<br/>ID proof on public cloud"]
    end

    subgraph "High Risk - Score 40-69"
        B1["Residence Exposure<br/>Home address, flat/house details"]
        B2["Phone/Email Exposure<br/>Linked to identity"]
        B3["Fintech/Loan App<br/>Digital lending exposure"]
        B4["Resume Exposure<br/>Full profile on job portals"]
    end

    subgraph "Medium Risk - Score 15-39"
        C1["Local Directories<br/>JustDial, Sulekha, IndiaMART"]
        C2["Property Portals<br/>99acres, MagicBricks, NoBroker"]
        C3["Social Profiles<br/>LinkedIn, Facebook, Instagram"]
        C4["GST/MCA/Director<br/>Business registry records"]
    end

    subgraph "Lower Risk - Score 0-14"
        D1["Search Engine Cache<br/>Outdated snippets"]
        D2["Domain/WHOIS<br/>DNS and certificate data"]
        D3["Global Brokers<br/>Spokeo, WhitePages"]
    end

    style A1 fill:#dc2626,color:#fff
    style A2 fill:#dc2626,color:#fff
    style A3 fill:#dc2626,color:#fff
    style A4 fill:#dc2626,color:#fff
    style B1 fill:#ea580c,color:#fff
    style B2 fill:#ea580c,color:#fff
    style B3 fill:#ea580c,color:#fff
    style B4 fill:#ea580c,color:#fff
```

### Supported India-Specific Categories

| Category | Examples |
|----------|---------|
| Aadhaar Exposure | UIDAI portal leaks, KYC documents, scanned copies |
| PAN Exposure | Tax filings, GST portals, company records |
| Bank/UPI Exposure | UPI ID, IFSC codes, bank statements, passbook photos |
| KYC Document Exposure | ID proof on cloud drives, email attachments |
| Residence Exposure | Property listings, delivery addresses, voter rolls |
| Job/Resume Exposure | Naukri, Indeed, LinkedIn, Shine, Monster profiles |
| Telecom/KYC | SIM KYC records, mobile number portability |
| Fintech/Loan App | Digital lending, BNPL, wallet, insurance apps |
| GST/MCA Records | Company director listings, GST registrations |
| Property/Rental | 99acres, MagicBricks, NoBroker, Housing.com |
| Local Directories | JustDial, Sulekha, IndiaMART, TradeIndia |
| Court/Public Records | eCourts, tribunal records, case status portals |

---

## Storage Model

```mermaid
graph LR
    subgraph ".ghost/ workspace"
        direction TB
        V["vault.enc<br/>Fernet encrypted<br/>PBKDF2-SHA256"]
        S["vault.salt<br/>16-byte random salt"]
        DB["footprint.db<br/>SQLite 3"]
        EV["evidence/"]
        RP["reports/"]
        EX["exports/"]
        RQ["requests/"]
        SS["screenshots/"]
        IM["imports/"]
        LG["logs/"]
    end

    V --- |"Profile, private notes,<br/>full identifiers"| SENSITIVE["Sensitive Data"]
    DB --- |"Sources, requests, tasks,<br/>evidence refs, scores"| TRACKING["Tracking Data"]

    style V fill:#7c3aed,color:#fff
    style S fill:#7c3aed,color:#fff
    style DB fill:#2563eb,color:#fff
    style SENSITIVE fill:#dc2626,color:#fff
    style TRACKING fill:#3b82f6,color:#fff
```

### Database Schema (13 Tables)

| Table | Purpose |
|-------|---------|
| `records` | Central record store (all types) |
| `sources` | Normalized source URLs with risk data |
| `requests` | Privacy request lifecycle tracking |
| `request_versions` | Draft versioning and diffing |
| `evidence` | Evidence files with SHA-256 hashes |
| `followups` | Scheduled follow-up reminders |
| `documents_shared` | KYC/ID document sharing inventory |
| `breaches` | Breach exposure records |
| `accounts` | Account sprawl tracking |
| `graph_edges` | Identity graph relationships |
| `tasks` | Generated privacy tasks |
| `snapshots` | Point-in-time snapshots for diffing |
| `plugin_runs` | Plugin execution audit log |
| `action_log` | Full action audit trail |
| `schema_migrations` | Database version tracking |

---

## Security Model

### Encryption

```mermaid
graph LR
    P["Passphrase<br/>(user input or env var)"] --> KDF["PBKDF2-HMAC-SHA256<br/>390,000 iterations"]
    SALT["Random Salt<br/>(vault.salt, 16 bytes)"] --> KDF
    KDF --> KEY["Derived Key<br/>(256-bit)"]
    KEY --> FERNET["Fernet Encryption"]
    DATA["Profile JSON"] --> FERNET
    FERNET --> ENC["vault.enc<br/>(encrypted blob)"]

    style P fill:#f59e0b,color:#000
    style SALT fill:#8b5cf6,color:#fff
    style KEY fill:#dc2626,color:#fff
    style ENC fill:#059669,color:#fff
```

### Safety Guarantees

| Feature | Status |
|---------|--------|
| Auto-submission of requests | Never |
| Search engine scraping | Never |
| CAPTCHA bypass | Never |
| Reverse image upload | Never |
| Password storage from imports | Never |
| Document upload to third parties | Never (by default) |
| Network calls | Disabled by default |
| Plugin execution | Blocked without approval |
| Git tracking of `.ghost/` | Warned on startup |
| Redacted output | Default for all commands |
| Connection cleanup | Context manager with rollback |
| HTML output XSS | All fields escaped |
| SQL injection | Parameterized queries |

---

## PII Redaction Engine

GHOST's redaction engine detects and masks 14 types of personally identifiable information:

```mermaid
graph TD
    INPUT["Raw Text Input"] --> ENGINE["Redaction Engine<br/>14 Patterns"]

    ENGINE --> CC["Credit Card<br/>4111-****-****-1111"]
    ENGINE --> AA["Aadhaar<br/>XXXX-XXXX-9012"]
    ENGINE --> PN["PAN<br/>A***F"]
    ENGINE --> GS["GSTIN<br/>REDACTED_GSTIN"]
    ENGINE --> IF["IFSC<br/>REDACTED_IFSC"]
    ENGINE --> EM["Email<br/>a***a@domain.com"]
    ENGINE --> UP["UPI<br/>u***r@paytm"]
    ENGINE --> PH["Phone<br/>XXXXXX4321"]
    ENGINE --> DB["DOB<br/>REDACTED_DOB"]
    ENGINE --> PP["Passport<br/>REDACTED_PASSPORT"]
    ENGINE --> VT["Voter ID<br/>REDACTED_VOTER_ID"]
    ENGINE --> DL["Driving Licence<br/>REDACTED_DL"]
    ENGINE --> BA["Bank Account<br/>XXXXXXXX1234"]
    ENGINE --> PT["Path Segments<br/>REDACTED_PATH"]

    style INPUT fill:#1e293b,color:#fff
    style ENGINE fill:#dc2626,color:#fff
```

### Pattern Priority

Patterns are applied in a specific order to prevent conflicts:

1. **Bank Account** (context-required: "account number:", "a/c:", etc.)
2. **Credit Card** (16 digits — must run before Aadhaar's 12-digit match)
3. **Aadhaar** (spaced: `1234 5678 9012`, compact: `123456789012`)
4. **PAN** (`ABCDE1234F`)
5. **GSTIN** (`22AAAAA0000A1Z5`)
6. **IFSC** (`SBIN0001234`)
7. **Email** (`user@domain.com`)
8. **UPI** (`user@paytm`, `user@ybl`)
9. **Phone** (`+91 98765 43210`, `9876543210`)
10. **DOB** (context-required: "DOB:", "date of birth:")
11. **Passport**, **Voter ID**, **Driving Licence**
12. **Path segments** (file paths containing PII)

---

## Risk Scoring & Classification

### 24 Auto-Detection Categories

GHOST automatically classifies sources into 24 risk categories using URL patterns, keyword detection, and PII pattern matching.

```mermaid
pie title Category Distribution (Example)
    "Aadhaar Exposure" : 15
    "Job/Resume" : 12
    "Phone/Email" : 10
    "Bank/UPI" : 8
    "Residence" : 7
    "Social Profile" : 6
    "Local Directory" : 5
    "Other" : 10
```

### Risk Score Components

| Factor | Weight | Description |
|--------|--------|-------------|
| Category severity | 40% | Aadhaar > PAN > Bank > Phone |
| Combination risk | 25% | Multiple PII types together |
| Source quality | 15% | Public, cached, archived, removed |
| Actionability | 10% | Can it be removed? |
| India-specific boost | 10% | Extra weight for India-specific threats |

### Combination Risk

When multiple PII types appear together, the risk multiplies:

```mermaid
graph LR
    A["Name + Phone"] -->|"Medium"| R1["Score: 35"]
    B["Name + Phone + Aadhaar"] -->|"Critical"| R2["Score: 85"]
    C["Name + Phone + Address + PAN"] -->|"Critical"| R3["Score: 95"]
    D["Resume + Full Profile"] -->|"High"| R4["Score: 65"]

    style R1 fill:#3b82f6,color:#fff
    style R2 fill:#dc2626,color:#fff
    style R3 fill:#dc2626,color:#fff
    style R4 fill:#ea580c,color:#fff
```

---

## Identity Graph Analysis

GHOST builds an identity linkage graph showing how your PII connects across platforms:

```mermaid
graph TD
    subgraph "Identity Nodes"
        E1["asha@example.com"]
        E2["asha.old@gmail.com"]
        P1["+91-98765-43210"]
        N1["Asha Sharma"]
        A1["Flat 302, Pune"]
    end

    subgraph "Platform Sources"
        S1["Naukri Profile"]
        S2["JustDial Listing"]
        S3["99acres Property"]
        S4["LinkedIn Profile"]
        S5["HDFC Bank Record"]
    end

    E1 --> S1 & S4
    E2 --> S2
    P1 --> S1 & S2 & S5
    N1 --> S1 & S2 & S3 & S4 & S5
    A1 --> S3 & S5

    P1 -.->|"Bridge Identifier<br/>Links 3 sources"| BRIDGE["High Risk Bridge"]

    style BRIDGE fill:#dc2626,color:#fff
    style P1 fill:#f59e0b,color:#000
```

**Bridge identifiers** are PII values that link the most sources together — removing them has the highest impact on your attack surface.

```bash
footprint graph build
footprint graph bridge-identifiers
footprint graph top-risks
footprint graph recommend-removals
footprint graph clusters
```

---

## Terminal UI (TUI)

Launch the full interactive interface:

```bash
footprint tui
```

### TUI Features

| Tab | Content |
|-----|---------|
| **Tasks** | Priority-sorted task inbox |
| **Sources** | All tracked sources with risk scores |
| **Evidence** | Evidence files with SHA-256 hashes |
| **Requests** | Request lifecycle tracking |
| **Calendar** | Follow-up schedule |
| **Graph** | Identity bridge identifiers |
| **Score** | Live attack surface score |

### Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `r` | Refresh all tables |
| `Enter` | Show detail panel |
| `c` | Complete selected task |
| `s` | Advance source status |
| `f` | Schedule 30-day follow-up |
| `a` | Assign playbook / approve request |
| `q` | Quit |

---

## Reports & Exports

### Report Types

```mermaid
graph LR
    subgraph "Report Formats"
        MD["Markdown<br/>Human-readable"]
        HTML["HTML<br/>Styled, navigable"]
        PDF["PDF<br/>Printable escalation"]
        ICS["ICS<br/>Calendar import"]
        JSON["JSON<br/>Machine-readable"]
    end

    subgraph "Report Types"
        MONTHLY["Monthly Report"]
        CRITICAL["Critical Report"]
        INDIA["India Report"]
        THREAT["Threat Model Report"]
        SCORE["Score Report"]
    end

    MONTHLY & CRITICAL & INDIA & THREAT & SCORE --> MD & HTML & PDF
    MONTHLY --> ICS
    MONTHLY --> JSON

    style MD fill:#3b82f6,color:#fff
    style HTML fill:#8b5cf6,color:#fff
    style PDF fill:#dc2626,color:#fff
```

### Example Commands

```bash
# Markdown reports
footprint report monthly --redacted
footprint report critical --redacted
footprint report india --redacted

# HTML report (styled, dark theme)
footprint export report --format html --output report.html

# PDF for escalation
footprint export report --format pdf --output report.pdf

# Calendar export for follow-ups
footprint export calendar --format ics

# Encrypted private export
footprint export --private-encrypted
```

---

## Threat Modeling

Configure your threat model to prioritize defenses:

```bash
footprint threat-model setup --threat "identity theft" --threat "financial fraud"
footprint threat-model show
footprint report threat-model --redacted
```

### Supported Threats

| Threat | Focus Areas |
|--------|------------|
| Identity Theft | Aadhaar, PAN, bank details, KYC documents |
| Financial Fraud | UPI, bank accounts, loan apps, credit cards |
| SIM Swap | Phone numbers, telecom KYC |
| Doxxing | Address, photos, social profiles, employer |
| Stalking | Location data, social media, phone numbers |
| Corporate Espionage | Code repos, cloud docs, API keys |
| Reputation Damage | Social profiles, public records, old content |

---

## Plugin System

GHOST has a plugin registry for extensibility, but plugins are **disabled by default** and **never auto-execute**:

```bash
# List available plugins
footprint plugins list

# Dry-run a plugin (preview only)
footprint plugins run manual-query-generator --dry-run

# Run with network access (requires explicit approval)
footprint plugins run <plugin> --dry-run --approve-network --timeout 30
```

All plugin runs are audited in the database with: dry-run status, declared network access, PII disclosure summary, timeout, start/finish timestamps.

---

## Testing

### Running Tests

```bash
# Run all tests
pytest

# Run with verbose output
pytest tests/ -v --tb=short

# Run specific test file
pytest tests/test_security_audit.py -v

# Run with coverage
pytest --cov=footprint --cov-report=html
```

### Test Suite Overview

| Test File | Tests | Coverage |
|-----------|-------|----------|
| `test_cli_integration.py` | 10 | CLI commands through `main()` |
| `test_security_audit.py` | 18 | PII redaction + vault security |
| `test_e2e_workflow.py` | 3 | Full lifecycle + false positive regression |
| `test_classifier.py` | 4 | Classification accuracy |
| `test_advanced_ops.py` | 10 | Advanced operations |
| `test_ops_upgrade.py` | 8 | Operations upgrades |
| `test_redaction.py` | 5 | Core redaction patterns |
| `test_redaction_properties.py` | 3 | Property-based redaction tests |
| `test_risk.py` | 3 | Risk scoring engine |
| `test_vault.py` | 2 | Vault encryption |
| `test_tui_review_pack_scan.py` | 5 | TUI + evidence packs |
| `test_store.py` | 1 | Store operations |
| `test_templates.py` | 2 | Request templates |
| `test_searches_reports_safety.py` | 1 | Search/report safety |
| **Total** | **75** | **All passing** |

### CI Pipeline

Tests run automatically on every push via GitHub Actions:

```yaml
# .github/workflows/ci.yml
- Python 3.11 and 3.12
- pytest with verbose output
- ruff linting
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for:

- Development setup instructions
- Branch naming conventions
- Security guidelines for contributors
- Testing requirements
- Commit message format

---

## Safety Model

GHOST is designed with a **defense-in-depth safety model**:

```mermaid
graph TB
    subgraph "Layer 1: No Auto-Submission"
        L1["All requests require<br/>manual submission"]
    end

    subgraph "Layer 2: No Network by Default"
        L2["Zero network calls<br/>unless explicitly approved"]
    end

    subgraph "Layer 3: Redacted Output"
        L3["All output redacted<br/>by default"]
    end

    subgraph "Layer 4: Encrypted Storage"
        L4["Sensitive data in<br/>Fernet-encrypted vault"]
    end

    subgraph "Layer 5: Audit Trail"
        L5["Every action logged<br/>in action_log table"]
    end

    subgraph "Layer 6: Git Safety"
        L6["Startup warning if<br/>.ghost/ not in .gitignore"]
    end

    L1 --> L2 --> L3 --> L4 --> L5 --> L6

    style L1 fill:#dc2626,color:#fff
    style L2 fill:#ea580c,color:#fff
    style L3 fill:#f59e0b,color:#000
    style L4 fill:#7c3aed,color:#fff
    style L5 fill:#2563eb,color:#fff
    style L6 fill:#059669,color:#fff
```

### What GHOST Will NEVER Do

- Auto-submit requests, complaints, or legal notices
- Scrape search engines or websites
- Bypass CAPTCHAs or authentication
- Upload documents or images to external services
- Store passwords from password manager imports
- Make network calls without explicit user approval
- Target other people's data
- Claim 100% invisibility

---

## Legal Limits & Disclaimer

> **This tool is not legal advice.** DPDP drafts, erasure requests, and grievance templates are starting points, not legal documents. Consult a lawyer for legal advice.

### Important Limitations

- Use this tool **lawfully** and **only for your own data**
- Do not hack, scrape unlawfully, bypass authentication, or impersonate
- Regulated entities (banks, SEBI, tax authorities) may lawfully retain data
- Government, court, property, GST, MCA, and tax records may not be removable
- Public records, archives, backups, screenshots, reposts, and breach dumps may persist
- The user is responsible for truthful requests and appropriate identity verification
- DPDP drafts are not legal advice

See [LEGAL_LIMITS.md](LEGAL_LIMITS.md) for full details.

---

## Changelog

### v0.2.0 (2026-05-21)

#### Security Fixes
- **Fixed XSS vulnerability** in HTML report generation — all user data now HTML-escaped
- **Fixed vault backup data loss** — salt file now backed up alongside vault.enc
- **Fixed SQLite connection leak** — `connect()` is now a proper context manager
- **Fixed SQL injection** — `list_records()` now uses parameterized queries
- **Consolidated vault/security** — eliminated duplicated crypto primitives

#### Bug Fixes
- **Fixed TUI status update** — was silently failing due to `INSERT OR IGNORE` on duplicate fingerprint
- **Fixed TUI graph** — now loads vault profile instead of always using empty dict
- **Fixed PAN false positives** — "frying pan" no longer triggers PAN detection
- **Fixed address false positives** — "email address" no longer triggers residence detection
- **Fixed category priority** — primary category now chosen by risk severity, not alphabetically

#### New Features
- **Credit card redaction** — Visa, Mastercard, Amex, Discover card numbers
- **GSTIN redaction** — Indian GST registration numbers
- **Type-safe enums** — `SourceStatus`, `RiskLevel`, `RecordType`, `PiiType`
- **Custom exceptions** — `GhostError` hierarchy replacing raw exceptions
- **Security audit** — `check_file_permissions()` and `startup_security_audit()`

#### Testing & CI
- Added `conftest.py` with shared fixtures
- Added CLI integration tests (10 tests)
- Added security audit tests (18 tests)
- Added end-to-end workflow tests (3 tests)
- Added GitHub Actions CI (Python 3.11, 3.12)
- Added ruff and mypy configuration

#### Infrastructure
- Added MIT LICENSE
- Added CONTRIBUTING.md
- Expanded .gitignore (IDE, build, cache, coverage)
- Bumped version to 0.2.0

### v0.1.0

- Initial release with full CLI, 50+ commands, encrypted vault, 24 risk categories, India-first scope

---

## License

This project is licensed under the [MIT License](LICENSE).

---

<p align="center">
  <strong>Built for privacy. Built for India. Built to fight back.</strong>
</p>
