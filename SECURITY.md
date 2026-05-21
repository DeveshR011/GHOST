# Security

## Encryption

`footprint` stores sensitive profile data in `.ghost/vault.enc`. The vault uses `cryptography`, PBKDF2HMAC, a random per-workspace salt at `.ghost/vault.salt`, and Fernet encrypted JSON payloads.

The passphrase is read with `getpass` or `GHOST_PASSPHRASE`. It is never logged.

## Redaction

Default output mode is redacted. Normal CLI output and reports redact Aadhaar, PAN, bank/account-like values, IFSC, DOB, full address fields, phone numbers, email addresses, UPI IDs, and sensitive path segments.

`--full-private` is explicit and only for local private viewing.

## Local-Only Defaults

The tool does not perform network calls by default. External APIs and plugins are optional, disabled by default, and must be documented and approved before use.

The plugin runner is audit-first. It records dry-run previews, declared network access, declared PII disclosure, timeout settings, and status in `.ghost/footprint.db`. Network-capable plugins are blocked unless explicit approval is supplied for that run, and this build still does not execute live third-party integrations automatically.

## Evidence Handling

Evidence is stored as local paths and hashes unless the user explicitly imports or copies files. Do not store `.ghost/` in git. `.gitignore` excludes `.ghost/`, `.env`, `*.enc`, evidence, screenshots, imports, exports, reports, and private drafts.

Evidence packs are redacted by default. They include hashes, paths, request timelines, follow-up history, and status records, but not raw Aadhaar, PAN, bank, IFSC, DOB, full phone, full email, or full address values.

OCR and document scanning are local-only. Tesseract, PDF, DOCX, and XLSX parsing run against user-provided local files and never upload files.

## Git Safety

On startup, the tool warns if `.ghost/` is not ignored in a git repository. Sensitive evidence should not be written into tracked directories.
