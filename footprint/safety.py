SAFETY_RULES = [
    "No hacking, exploiting, credential stuffing, authentication bypass, CAPTCHA bypass, or unlawful scraping.",
    "No auto-submission of deletion, legal, complaint, or opt-out requests.",
    "No targeting other people or building doxxing workflows.",
    "No third-party uploads of Aadhaar, PAN, bank, address proof, or documents unless explicitly configured and approved.",
    "All external integrations are optional, disabled by default, rate-limited, logged, and documented.",
]


def plugins_enabled_by_default() -> bool:
    return False


def network_calls_enabled_by_default() -> bool:
    return False
