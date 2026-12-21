"""Domain models, orthogonal certification axes, and exceptions."""

from __future__ import annotations

from enum import Enum


class ResearchProgress(str, Enum):
    NOT_STARTED = "NOT_STARTED"
    EXPLORING = "EXPLORING"
    CANDIDATE = "CANDIDATE"
    PARTIAL_RESULT = "PARTIAL_RESULT"
    STOPPED = "STOPPED"


class MathResultKind(str, Enum):
    UNDECIDED = "UNDECIDED"
    PROOF_CANDIDATE = "PROOF_CANDIDATE"
    COUNTEREXAMPLE_CANDIDATE = "COUNTEREXAMPLE_CANDIDATE"
    CONDITIONAL = "CONDITIONAL"
    COMPUTATIONAL_EXPERIMENT = "COMPUTATIONAL_EXPERIMENT"


class FormalVerificationStatus(str, Enum):
    UNFORMALIZED = "UNFORMALIZED"
    FORMALIZING = "FORMALIZING"
    FAILED = "FAILED"
    UNVERIFIABLE = "UNVERIFIABLE"
    FORMAL_VERIFIED = "FORMAL_VERIFIED"
    REVERIFY_REQUIRED = "REVERIFY_REQUIRED"


class AlignmentStatus(str, Enum):
    UNVERIFIED = "UNVERIFIED"
    PARTIAL = "PARTIAL"
    CONDITIONAL = "CONDITIONAL"
    SUFFICIENT = "SUFFICIENT"
    MISALIGNED = "MISALIGNED"


class NoveltyStatus(str, Enum):
    UNINVESTIGATED = "UNINVESTIGATED"
    KNOWN = "KNOWN"
    POTENTIALLY_NOVEL_WITHIN_SCOPE = "POTENTIALLY_NOVEL_WITHIN_SCOPE"
    DEFERRED = "DEFERRED"


class PublicationStatus(str, Enum):
    INTERNAL = "INTERNAL"
    PENDING_REVIEW = "PENDING_REVIEW"
    APPROVED = "APPROVED"


class SkillVersionStatus(str, Enum):
    PROPOSED = "PROPOSED"
    ACTIVE = "ACTIVE"
    REJECTED = "REJECTED"
    ROLLED_BACK = "ROLLED_BACK"
    SUPERSEDED = "SUPERSEDED"


STANDARD_ALLOWED_AXIOMS: frozenset[str] = frozenset(
    {"propext", "Classical.choice", "Quot.sound"}
)


class HubError(Exception):
    """Base error for research hub operations."""


class NotFoundError(HubError):
    """Entity not found."""


class ConflictError(HubError):
    """Optimistic concurrency (CAS) version mismatch."""


class LeaseError(HubError):
    """Work lease expired, revoked, or fencing token mismatch."""


class BudgetExceededError(HubError):
    """Requested resource reservation exceeds remaining problem budget."""


class PermissionBoundaryError(HubError):
    """Operation violates trust/authority boundary (e.g. AI attempting verification/publication)."""


class CertificationError(HubError):
    """Problem solution, novelty claim, or publication preconditions not met."""
