DOCUMENT_FILETYPES = ["pdf", "doc", "docx", "xls", "xlsx", "csv", "txt"]
DOCUMENT_TERMS = ["Aadhaar", "PAN", "UPI", "bank", "resume", "invoice", "KYC", "address proof"]


def document_queries(name: str) -> list[str]:
    return [f'"{name}" filetype:{ext}' for ext in DOCUMENT_FILETYPES] + [f'"{name}" "{term}"' for term in DOCUMENT_TERMS]


def checklist() -> list[str]:
    return [
        "Import found document URLs manually.",
        "Extract metadata only from user-provided local files.",
        "Do not download documents automatically unless explicitly approved.",
        "Track redaction/removal requests for each document.",
    ]
