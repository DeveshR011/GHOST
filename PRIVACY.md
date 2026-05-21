# Privacy

## Stored Data

Encrypted vault:

- Profile fields
- Optional full private identifiers only when explicitly enabled
- Private notes

SQLite tracker:

- Source records
- Request drafts, request versions, and manual submission statuses
- Redacted summaries
- Risk scores
- Statuses
- Evidence file paths and hashes
- Follow-up metadata
- Shared-document inventory metadata
- Breach, account, graph edge, task, snapshot, and plugin audit metadata

## Never Uploaded By Default

The tool never uploads Aadhaar, PAN, bank details, address proof, documents, images, passwords, or profile data by default.

Reverse image search, OCR, document scanning, breach checks, code checks, domain checks, and plugins are manual or local-first by default. Optional integrations must be explicitly configured and approved before they can send data outside the machine.

## Delete Workspace

To delete local data, remove `.ghost/`. This deletes the encrypted vault, SQLite tracker, evidence paths, exports, reports, requests, logs, imports, and screenshots stored under that workspace.

## Exports

`export --redacted` produces redacted JSON. `export report --format markdown|html|pdf` produces redacted reports. `evidence pack` produces a redacted escalation packet. `export --private-encrypted` copies the encrypted vault only.
