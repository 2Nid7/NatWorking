# Pi-hole Integration Package

Implements the **Pi-hole v6 REST API Adapter** (`PiholeV6Adapter`) behind the `DNSProvider` contract defined in `base.py`:

- `base.py`: Abstract `DNSProvider` interface + normalized dataclasses (`DNSBlockingState`, `DNSSummaryStats`, `DNSQueryRecord`, `DNSQueryPage`, `DNSDomainRule`).
- `client.py`: `PiholeV6Adapter` using `httpx.AsyncClient` with `asyncio.Lock`-protected session caching (`X-FTL-SID`, `X-FTL-CSRF`), automatic `401` refresh, and server-side `/api/queries` filter/cursor support with strict UTC conversion.
- `exceptions.py`: Clean `PiholeError`, `PiholeAuthError`, and `PiholeConnectionError` exception hierarchy.
