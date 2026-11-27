"""
Abstract interface placeholder for DNS engine providers.

Keeping DNS filtering behind a clean Python interface ensures LANShield's
application logic stays decoupled from Pi-hole's specific API details.
"""

from abc import ABC, abstractmethod


class DNSProvider(ABC):
    """Contract that any DNS filtering engine adapter (e.g. Pi-hole v6) will implement."""

    @abstractmethod
    async def is_reachable(self) -> bool:
        """Check whether the underlying DNS management API is reachable."""
        raise NotImplementedError
