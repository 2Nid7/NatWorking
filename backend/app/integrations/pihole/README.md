# Pi-hole Integration Package

Implements the **Pi-hole v6 REST API Adapter** (`PiholeV6Adapter`) behind the `DNSProvider` contract defined in `base.py`:

- `base.py`: Abstract `DNSProvider` interface + normalized dataclasses (`DNSBlockingState`, `DNSSummaryStats`).
- `client.py`: `PiholeV6Adapter` using `httpx.AsyncClient` with `asyncio.Lock`-protected session caching (`X-FTL-SID`, `X-FTL-CSRF`) and automatic `401` refresh.
- `exceptions.py`: Clean `PiholeError`, `PiholeAuthError`, and `PiholeConnectionError` exception hierarchy.
