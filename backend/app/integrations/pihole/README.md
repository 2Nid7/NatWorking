# Pi-hole Integration Directory (Prepared)

This directory is reserved for the **Pi-hole v6 REST API Adapter** (`PiholeV6Adapter`) described in `docs/architecture.md` and `docs/api-design.md`.

- **Current Phase (Phase 1):** Directory and abstract interface boundary prepared only. **No DNS filtering logic is implemented yet.**
- **Upcoming Phase (Phase 3):** Will implement `httpx`-based session authentication, blocking toggle, Gravity updates, and query/device retrieval through `DNSProvider`.
