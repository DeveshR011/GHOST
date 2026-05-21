"""Centralized enums and constants for the footprint package."""
from __future__ import annotations

from enum import Enum


class SourceStatus(str, Enum):
    """All valid statuses for source records."""

    DISCOVERED = "discovered"
    NEEDS_REVIEW = "needs_review"
    CONFIRMED_EXPOSURE = "confirmed_exposure"
    REQUEST_DRAFTED = "request_drafted"
    REQUEST_SUBMITTED = "request_submitted"
    VERIFICATION_PENDING = "verification_pending"
    REMOVED = "removed"
    REDACTED = "redacted"
    SUPPRESSED = "suppressed"
    DEINDEXED = "deindexed"
    REJECTED = "rejected"
    RETAINED_DUE_TO_LAW = "retained_due_to_law"
    ACCOUNT_DELETED = "account_deleted"
    ACCOUNT_ANONYMIZED = "account_anonymized"
    ACCOUNT_DEACTIVATED_ONLY = "account_deactivated_only"
    NEEDS_FOLLOW_UP = "needs_follow_up"
    REAPPEARED = "reappeared"
    DUPLICATE = "duplicate"
    LIKELY_DUPLICATE = "likely_duplicate"
    REPOSTED = "reposted"
    CACHED_COPY = "cached_copy"
    MIRROR = "mirror"
    FALSE_POSITIVE = "false_positive"
    CANNOT_REMOVE = "cannot_remove"
    MONITORING = "monitoring"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Priority(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RecordType(str, Enum):
    SOURCE = "source"
    EVIDENCE = "evidence"
    FOLLOWUP = "followup"
    ACCOUNT = "account"
    BREACH = "breach"
    GRIEVANCE = "grievance"
    DOCUMENT_SHARED = "document_shared"
    AADHAAR_ENTITY = "aadhaar_entity"
    AADHAAR_INCIDENT = "aadhaar_incident"
    BANK_KYC = "bank_kyc"
    BROKER = "broker"
    SEARCH_CLEANUP = "search_cleanup"
    INBOX_EMAIL = "inbox_email"
    PLAYBOOK_ASSIGNMENT = "playbook_assignment"


class PiiType(str, Enum):
    AADHAAR = "aadhaar"
    PAN = "pan"
    PASSPORT = "passport"
    VOTER_ID = "voter_id"
    DRIVING_LICENCE = "driving_licence"
    CREDIT_CARD = "credit_card"
    GSTIN = "gstin"
    PHONE = "phone"
    EMAIL = "email"
    UPI = "upi"
    IFSC = "ifsc"
    BANK_ACCOUNT = "bank_account"
    DOB = "dob"
    ADDRESS = "address"


# Backward-compatible set for workspace.py and other code that uses VALID_STATUSES
VALID_STATUSES = {s.value for s in SourceStatus}
