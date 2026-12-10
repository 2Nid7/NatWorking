"""
Custom exception types for Pi-hole integration failures.

Separating integration errors from FastAPI HTTP exceptions keeps the adapter
clean and lets API routes translate failures into clear HTTP status codes.
"""


class PiholeError(Exception):
    """Base exception for all Pi-hole communication or protocol errors."""


class PiholeAuthError(PiholeError):
    """Raised when Pi-hole rejects the configured API password or session."""


class PiholeConnectionError(PiholeError):
    """Raised when the Pi-hole API cannot be reached or times out."""


class PiholeNotFoundError(PiholeError):
    """Raised when a requested Pi-hole resource or rule does not exist."""
