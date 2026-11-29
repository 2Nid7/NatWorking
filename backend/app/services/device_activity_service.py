"""
Device DNS Activity and Query Attribution Service (`DeviceActivityService`).

Coordinates Pi-hole's DNS query feed (`DNSProvider`) with PostgreSQL's device
and historical IP ownership records (`DeviceRepository`, `DeviceIP.covers_timestamp`)
to attribute queries accurately, paginate multi-IP device logs, and compute
retention-bounded per-device statistics.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple
import uuid
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.network_validators import normalize_and_validate_ip
from app.integrations.pihole.base import DNSProvider, DNSQueryRecord
from app.models.device_ip import DeviceIP
from app.models.enums import AttributionStatus
from app.repositories.device_repo import DeviceRepository
from app.schemas.device_activity import (
    AttributedDeviceSummary,
    AttributedDNSQuery,
    DeviceDNSQueryListResponse,
    DeviceDNSStatsResponse,
)
from app.services.device_exceptions import DeviceNotFoundError, DeviceValidationError

# Pi-hole status values representing queries blocked by lists, regex, or upstream.
BLOCKED_QUERY_STATUSES: FrozenSet[str] = frozenset(
    {
        "GRAVITY",
        "REGEX",
        "DENYLIST",
        "GRAVITY_CNAME",
        "REGEX_CNAME",
        "DENYLIST_CNAME",
        "EXTERNAL_BLOCKED_IP",
        "EXTERNAL_BLOCKED_NULL",
        "EXTERNAL_BLOCKED_NXRA",
        "EXTERNAL_BLOCKED_EDE15",
    }
)

# Pi-hole status values representing queries explicitly permitted or resolved.
ALLOWED_QUERY_STATUSES: FrozenSet[str] = frozenset(
    {
        "FORWARDED",
        "CACHE",
        "CACHE_STALE",
        "SPECIAL_DOMAIN",
    }
)

# Safety caps preventing unbounded Pi-hole HTTP scans or high-cardinality fan-outs.
DEFAULT_MAX_IP_WINDOWS = 10
DEFAULT_PIHOLE_PAGE_SIZE = 200
DEFAULT_MAX_SCAN_QUERIES = 2000
DEFAULT_MAX_STATS_QUERIES = 5000
DEFAULT_STATS_WINDOW_HOURS = 24
MAX_STATS_WINDOW_HOURS = 168


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def _validate_utc_datetime(value: datetime, field_name: str) -> datetime:
    """
    Validate that a datetime is timezone-aware and normalize it to UTC.

    Raises `DeviceValidationError` for naive datetimes so local server timezones
    are never silently treated as UTC.
    """
    # Ensure caller supplied a real datetime before inspecting tzinfo.
    if not isinstance(value, datetime):
        raise DeviceValidationError(f"{field_name} must be a datetime instance.")
    # Naive datetimes omit timezone metadata; reject them explicitly.
    if value.tzinfo is None or value.utcoffset() is None:
        raise DeviceValidationError(
            f"{field_name} must be timezone-aware (UTC or explicit offset); "
            "naive datetimes are not allowed."
        )
    # Normalize any explicit offset (such as +05:30) cleanly into UTC.
    return value.astimezone(timezone.utc)


def _normalize_shared_ips(raw_ips: Iterable[str]) -> FrozenSet[str]:
    """Validate and normalize a collection of infrastructure IP addresses."""
    # Preserve canonical IPv4/IPv6 representation so exact comparisons match reliably.
    return frozenset(normalize_and_validate_ip(ip)[0] for ip in raw_ips)


def _build_query_dedup_key(query: DNSQueryRecord) -> Tuple[object, ...]:
    """
    Build a deterministic deduplication key for a `DNSQueryRecord`.

    Prefers Pi-hole's unique `query_id` when present and falls back to a
    composite content tuple when rows omit an ID.
    """
    # Pi-hole's FTL database assigns monotonically increasing integer IDs.
    if query.query_id is not None:
        return ("id", query.query_id)
    # Fallback composite key protects against duplicate merged items missing IDs.
    return (
        "tuple",
        query.timestamp,
        query.domain,
        query.query_type,
        query.status,
        query.client_ip,
    )


def _query_sort_key(query: DNSQueryRecord) -> Tuple[datetime, int]:
    """Sort queries newest-first by `(timestamp, query_id)` descending."""
    # Place any timestamp-less record cleanly at the bottom without crashing.
    ts_key = (
        query.timestamp.astimezone(timezone.utc)
        if query.timestamp is not None
        else datetime.min.replace(tzinfo=timezone.utc)
    )
    id_key = query.query_id if query.query_id is not None else -1
    return (ts_key, id_key)


def _build_attributed_entry(
    query: DNSQueryRecord,
    attribution_status: AttributionStatus,
    attribution_reason: str,
    matched_ip: Optional[str] = None,
    device: Optional[AttributedDeviceSummary] = None,
    candidate_device_ids: Optional[List[uuid.UUID]] = None,
) -> AttributedDNSQuery:
    """Create an `AttributedDNSQuery` preserving all original Pi-hole query fields."""
    return AttributedDNSQuery(
        query_id=query.query_id,
        timestamp=query.timestamp,
        domain=query.domain,
        query_type=query.query_type,
        status=query.status,
        client_ip=query.client_ip,
        client_name=query.client_name,
        reply_type=query.reply_type,
        attribution_status=attribution_status,
        attribution_reason=attribution_reason,
        matched_ip=matched_ip,
        device=device,
        candidate_device_ids=candidate_device_ids or [],
    )


@dataclass(frozen=True)
class _EligibleIPWindow:
    """Internal pairing of a `DeviceIP` association with clamped scan bounds."""

    ip_address: str
    ip_record: DeviceIP
    scan_from: datetime
    scan_until: Optional[datetime]


@dataclass(frozen=True)
class _WindowScanResult:
    """Internal result returned after scanning bounded device IP windows."""

    items: List[Tuple[DNSQueryRecord, str]]
    scanned_ip_windows: int
    total_ip_windows: int
    is_truncated: bool
    truncation_reason: Optional[str]


class DeviceActivityService:
    """
    Coordinates Pi-hole DNS queries with PostgreSQL device IP ownership history.
    """

    def __init__(
        self,
        session: AsyncSession,
        provider: DNSProvider,
        repository: Optional[DeviceRepository] = None,
        shared_client_ips: Optional[Iterable[str]] = None,
        max_ip_windows: int = DEFAULT_MAX_IP_WINDOWS,
        pihole_page_size: int = DEFAULT_PIHOLE_PAGE_SIZE,
        max_scan_queries: int = DEFAULT_MAX_SCAN_QUERIES,
        max_stats_queries: int = DEFAULT_MAX_STATS_QUERIES,
    ) -> None:
        """
        Initialize the activity service with database access, Pi-hole adapter,
        shared infrastructure IP config, and bounded query scan limits.
        """
        self._session = session
        self._provider = provider
        self._repo = repository or DeviceRepository(session)
        # Load configured infrastructure IPs unless caller injects an explicit override.
        self._shared_client_ips: FrozenSet[str] = (
            _normalize_shared_ips(shared_client_ips)
            if shared_client_ips is not None
            else settings.shared_dns_client_ips
        )
        # Guard configurable operational limits against nonsensical <= 0 settings.
        self._max_ip_windows = max(1, max_ip_windows)
        self._pihole_page_size = max(1, min(200, pihole_page_size))
        self._max_scan_queries = max(1, max_scan_queries)
        self._max_stats_queries = max(1, max_stats_queries)

    async def attribute_queries(
        self, queries: Sequence[DNSQueryRecord]
    ) -> List[AttributedDNSQuery]:
        """
        Enrich a sequence of Pi-hole DNS queries with device ownership attribution.

        Uses one batch PostgreSQL lookup across all unique non-infrastructure
        client IPs in the batch and evaluates strict half-open intervals
        `[first_seen_at, expires_at)` at each query's UTC timestamp.
        """
        # Return immediately without touching PostgreSQL for an empty batch.
        if not queries:
            return []

        # Step 1-3: Validate unique client IPs and isolate non-shared lookup candidates.
        normalized_by_index: Dict[int, Optional[str]] = {}
        invalid_indices: set[int] = set()
        lookup_ips_ordered: Dict[str, None] = {}

        for idx, query in enumerate(queries):
            raw_ip = query.client_ip
            if raw_ip is None or not str(raw_ip).strip():
                normalized_by_index[idx] = None
                continue

            try:
                normalized_ip, _ = normalize_and_validate_ip(str(raw_ip))
            except ValueError:
                normalized_by_index[idx] = None
                invalid_indices.add(idx)
                continue

            normalized_by_index[idx] = normalized_ip
            # Skip database lookups for configured shared loopback/NAT gateway IPs.
            if normalized_ip not in self._shared_client_ips:
                lookup_ips_ordered.setdefault(normalized_ip, None)

        # Step 4: Batch-fetch all active and historical DeviceIP rows in ONE SQL query.
        associations = await self._repo.get_ip_associations_for_ips(
            list(lookup_ips_ordered.keys())
        )
        associations_by_ip: Dict[str, List[DeviceIP]] = {}
        for row in associations:
            associations_by_ip.setdefault(str(row.ip_address), []).append(row)

        # Step 5-8: Attribute every query deterministically while preserving input order.
        results: List[AttributedDNSQuery] = []
        for idx, query in enumerate(queries):
            if idx in invalid_indices:
                results.append(
                    _build_attributed_entry(
                        query=query,
                        attribution_status=AttributionStatus.UNREGISTERED,
                        attribution_reason="invalid_client_ip",
                    )
                )
                continue

            normalized_ip = normalized_by_index.get(idx)
            if normalized_ip is None:
                results.append(
                    _build_attributed_entry(
                        query=query,
                        attribution_status=AttributionStatus.UNREGISTERED,
                        attribution_reason="missing_client_ip",
                    )
                )
                continue

            # Exact configured shared infrastructure check takes precedence over devices.
            if normalized_ip in self._shared_client_ips:
                results.append(
                    _build_attributed_entry(
                        query=query,
                        attribution_status=AttributionStatus.INFRASTRUCTURE_SHARED,
                        attribution_reason="shared_infrastructure_ip",
                        matched_ip=normalized_ip,
                    )
                )
                continue

            ip_candidates = associations_by_ip.get(normalized_ip, [])
            if not ip_candidates:
                results.append(
                    _build_attributed_entry(
                        query=query,
                        attribution_status=AttributionStatus.UNREGISTERED,
                        attribution_reason="unregistered_ip",
                    )
                )
                continue

            # Reject queries without timestamps from claiming ownership blindly.
            if query.timestamp is None:
                results.append(
                    _build_attributed_entry(
                        query=query,
                        attribution_status=AttributionStatus.UNREGISTERED,
                        attribution_reason="missing_query_timestamp",
                    )
                )
                continue

            # Enforce UTC-aware comparison cleanly (rejecting naive timestamps).
            query_ts = _validate_utc_datetime(query.timestamp, "query.timestamp")

            # Match strictly against half-open `[first_seen_at, expires_at)` windows.
            matching_rows = [
                assoc for assoc in ip_candidates if assoc.covers_timestamp(query_ts)
            ]
            if not matching_rows:
                results.append(
                    _build_attributed_entry(
                        query=query,
                        attribution_status=AttributionStatus.UNREGISTERED,
                        attribution_reason="outside_ip_ownership_window",
                    )
                )
                continue

            # Deduplicate matched devices in case of multiple overlapping rows.
            unique_device_ids = list(
                dict.fromkeys(assoc.device_id for assoc in matching_rows)
            )
            if len(unique_device_ids) == 1:
                owner = matching_rows[0].device
                results.append(
                    _build_attributed_entry(
                        query=query,
                        attribution_status=AttributionStatus.ATTRIBUTED,
                        attribution_reason="matched_ip_ownership_window",
                        matched_ip=normalized_ip,
                        device=AttributedDeviceSummary.model_validate(owner),
                    )
                )
                continue

            # Ambiguous overlap: never guess silently; surface all candidate UUIDs.
            results.append(
                _build_attributed_entry(
                    query=query,
                    attribution_status=AttributionStatus.AMBIGUOUS,
                    attribution_reason="overlapping_ip_ownership_windows",
                    matched_ip=normalized_ip,
                    device=None,
                    candidate_device_ids=unique_device_ids,
                )
            )

        return results

    def _build_eligible_windows(
        self,
        ip_rows: Sequence[DeviceIP],
        from_ts: Optional[datetime],
        until_ts: Optional[datetime],
    ) -> List[_EligibleIPWindow]:
        """
        Intersect a device's IP associations with `[from_ts, until_ts]`,
        skipping shared infrastructure IPs and empty intervals.
        """
        eligible: List[_EligibleIPWindow] = []
        for row in ip_rows:
            ip_str = str(row.ip_address)
            # Never scan or attribute configured loopback / NAT gateway traffic.
            if ip_str in self._shared_client_ips:
                continue

            row_start = _validate_utc_datetime(row.first_seen_at, "first_seen_at")
            if row.is_active:
                row_end = (
                    _validate_utc_datetime(row.expires_at, "expires_at")
                    if row.expires_at is not None
                    else None
                )
            else:
                raw_end = (
                    row.expires_at if row.expires_at is not None else row.last_seen_at
                )
                if raw_end is None:
                    continue
                row_end = _validate_utc_datetime(raw_end, "expires_at")

            # Discard empty or inverted ownership windows.
            if row_end is not None and row_end <= row_start:
                continue

            # Intersect ownership interval with caller-supplied `[from_ts, until_ts]`.
            scan_from = max(row_start, from_ts) if from_ts is not None else row_start
            if row_end is None:
                scan_until = until_ts
            elif until_ts is None:
                scan_until = row_end
            else:
                scan_until = min(row_end, until_ts)

            # Skip intervals whose end bound falls on or before scan_from.
            if scan_until is not None and scan_from >= scan_until:
                continue

            eligible.append(
                _EligibleIPWindow(
                    ip_address=ip_str,
                    ip_record=row,
                    scan_from=scan_from,
                    scan_until=scan_until,
                )
            )

        # Scan active and newest ownership windows first when bounded by max_ip_windows.
        max_utc = datetime.max.replace(tzinfo=timezone.utc)
        eligible.sort(
            key=lambda w: (
                w.ip_record.is_active,
                w.scan_until or max_utc,
                w.scan_from,
            ),
            reverse=True,
        )
        return eligible

    async def _collect_device_queries_across_windows(
        self,
        ip_rows: Sequence[DeviceIP],
        from_ts: Optional[datetime],
        until_ts: Optional[datetime],
        per_window_target: Optional[int],
        max_total_scan: int,
        domain: Optional[str] = None,
        status: Optional[str] = None,
    ) -> _WindowScanResult:
        """
        Scan bounded Pi-hole query pages across a device's IP windows safely.

        Uses cursor-pinned pagination inside each window scan, enforces strict
        half-open `covers_timestamp()` filtering, deduplicates across pages and
        windows, and returns merged records ordered newest-first.
        """
        eligible_windows = self._build_eligible_windows(
            ip_rows=ip_rows, from_ts=from_ts, until_ts=until_ts
        )
        total_ip_windows = len(eligible_windows)
        if total_ip_windows == 0:
            return _WindowScanResult(
                items=[],
                scanned_ip_windows=0,
                total_ip_windows=0,
                is_truncated=False,
                truncation_reason=None,
            )

        # Enforce documented cap on the maximum number of IP windows scanned.
        windows_to_scan = eligible_windows[: self._max_ip_windows]
        truncation_reasons: List[str] = []
        is_truncated = False
        if total_ip_windows > self._max_ip_windows:
            is_truncated = True
            truncation_reasons.append(
                f"IP window scan cap reached ({self._max_ip_windows} of {total_ip_windows} windows scanned)."
            )

        deduped_items: Dict[Tuple[object, ...], Tuple[DNSQueryRecord, str]] = {}
        total_scanned_raw = 0

        for window in windows_to_scan:
            if total_scanned_raw >= max_total_scan:
                is_truncated = True
                truncation_reasons.append(
                    f"Maximum total query scan cap ({max_total_scan}) reached."
                )
                break

            window_offset = 0
            window_fetched = 0
            anchor_cursor: Optional[int] = None
            window_cap = (
                min(per_window_target, max_total_scan)
                if per_window_target is not None
                else max_total_scan
            )

            while (
                window_fetched < window_cap
                and total_scanned_raw < max_total_scan
            ):
                remaining_window = window_cap - window_fetched
                remaining_global = max_total_scan - total_scanned_raw
                batch_limit = min(
                    self._pihole_page_size, remaining_window, remaining_global
                )

                page = await self._provider.get_recent_queries(
                    limit=batch_limit,
                    offset=window_offset,
                    domain=domain,
                    status=status,
                    client_ip=window.ip_address,
                    from_ts=window.scan_from,
                    until_ts=window.scan_until,
                    cursor=anchor_cursor,
                )
                # Pin cursor returned on page 1 so live incoming DNS traffic cannot shift offsets.
                if anchor_cursor is None and page.cursor is not None:
                    anchor_cursor = page.cursor

                if not page.queries:
                    break

                for query in page.queries:
                    if query.timestamp is None:
                        continue
                    query_ts = _validate_utc_datetime(
                        query.timestamp, "query.timestamp"
                    )
                    # Enforce exact half-open [first_seen_at, expires_at) ownership.
                    if not window.ip_record.covers_timestamp(query_ts):
                        continue
                    # Enforce explicit caller `[from_ts, until_ts]` filter bounds.
                    if from_ts is not None and query_ts < from_ts:
                        continue
                    if until_ts is not None and query_ts > until_ts:
                        continue

                    dedup_key = _build_query_dedup_key(query)
                    if dedup_key not in deduped_items:
                        deduped_items[dedup_key] = (query, window.ip_address)

                batch_count = len(page.queries)
                window_offset += batch_count
                window_fetched += batch_count
                total_scanned_raw += batch_count

                # Stop scanning this window once Pi-hole confirms all matches were read.
                if batch_count < batch_limit or window_offset >= page.filtered_records:
                    break
            else:
                # Only mark truncated when the *safety* cap (`max_total_scan`) cut off
                # remaining records, not when `per_window_target` (`offset + limit`)
                # intentionally satisfied a normal page request.
                if (
                    total_scanned_raw >= max_total_scan
                    and window_offset < page.filtered_records
                ):
                    is_truncated = True
                    truncation_reasons.append(
                        f"Maximum total query scan cap ({max_total_scan}) reached."
                    )

        # Merge and sort globally descending by (timestamp, query_id).
        merged_items = sorted(
            deduped_items.values(),
            key=lambda pair: _query_sort_key(pair[0]),
            reverse=True,
        )

        # Preserve a concise unique truncation summary if any cap triggered.
        deduped_reasons = list(dict.fromkeys(truncation_reasons))
        return _WindowScanResult(
            items=merged_items,
            scanned_ip_windows=len(windows_to_scan),
            total_ip_windows=total_ip_windows,
            is_truncated=is_truncated,
            truncation_reason="; ".join(deduped_reasons) if deduped_reasons else None,
        )

    async def get_device_queries(
        self,
        device_id: uuid.UUID,
        limit: int = 50,
        offset: int = 0,
        from_ts: Optional[datetime] = None,
        until_ts: Optional[datetime] = None,
        domain: Optional[str] = None,
        status: Optional[str] = None,
    ) -> DeviceDNSQueryListResponse:
        """
        Retrieve paginated DNS queries attributed to a single device across all
        of its active and historical non-shared IP ownership windows.
        """
        # Enforce safe pagination bounds consistent with DeviceService & REST conventions.
        if limit < 1 or limit > 200:
            raise DeviceValidationError("limit must be between 1 and 200.")
        if offset < 0:
            raise DeviceValidationError("offset must be greater than or equal to 0.")

        # Validate optional datetime bounds strictly as UTC-aware values.
        valid_from = (
            _validate_utc_datetime(from_ts, "from_ts")
            if from_ts is not None
            else None
        )
        valid_until = (
            _validate_utc_datetime(until_ts, "until_ts")
            if until_ts is not None
            else None
        )
        if valid_from is not None and valid_until is not None and valid_from > valid_until:
            raise DeviceValidationError(
                "from_ts must be earlier than or equal to until_ts."
            )

        # Verify device exists before loading its IP associations.
        device = await self._repo.get_device_by_id(device_id)
        if device is None:
            raise DeviceNotFoundError(f"Device '{device_id}' was not found.")

        ip_rows = await self._repo.get_device_ips(device_id=device.id, active_only=False)
        needed_per_window = offset + limit
        effective_target = min(needed_per_window, self._max_scan_queries)

        scan_result = await self._collect_device_queries_across_windows(
            ip_rows=ip_rows,
            from_ts=valid_from,
            until_ts=valid_until,
            per_window_target=effective_target,
            max_total_scan=self._max_scan_queries,
            domain=domain,
            status=status,
        )

        is_truncated = scan_result.is_truncated
        truncation_reason = scan_result.truncation_reason
        if needed_per_window > self._max_scan_queries:
            is_truncated = True
            extra_note = (
                f"Requested offset + limit ({needed_per_window}) exceeds bounded scan limit "
                f"({self._max_scan_queries})."
            )
            truncation_reason = (
                f"{truncation_reason}; {extra_note}" if truncation_reason else extra_note
            )

        # Apply pagination globally AFTER merging across all IP windows.
        device_summary = AttributedDeviceSummary.model_validate(device)
        page_slice = scan_result.items[offset : offset + limit]
        enriched_queries = [
            _build_attributed_entry(
                query=query,
                attribution_status=AttributionStatus.ATTRIBUTED,
                attribution_reason="matched_ip_ownership_window",
                matched_ip=matched_ip,
                device=device_summary,
            )
            for query, matched_ip in page_slice
        ]

        return DeviceDNSQueryListResponse(
            device_id=device.id,
            device_name=device.name,
            queries=enriched_queries,
            total_records=len(scan_result.items),
            limit=limit,
            offset=offset,
            scanned_ip_windows=scan_result.scanned_ip_windows,
            total_ip_windows=scan_result.total_ip_windows,
            is_truncated=is_truncated,
            truncation_reason=truncation_reason,
        )

    async def get_device_stats(
        self,
        device_id: uuid.UUID,
        window_hours: int = DEFAULT_STATS_WINDOW_HOURS,
        from_ts: Optional[datetime] = None,
        until_ts: Optional[datetime] = None,
    ) -> DeviceDNSStatsResponse:
        """
        Compute bounded retention-window DNS statistics for a single device.

        Supports a default 24-hour window up to a maximum 168-hour (7-day) window
        and exposes explicit scan caps (`max_queries_scanned_limit`, `is_truncated`).
        """
        if window_hours < 1 or window_hours > MAX_STATS_WINDOW_HOURS:
            raise DeviceValidationError(
                f"window_hours must be between 1 and {MAX_STATS_WINDOW_HOURS}."
            )

        valid_until = (
            _validate_utc_datetime(until_ts, "until_ts")
            if until_ts is not None
            else _utc_now()
        )
        valid_from = (
            _validate_utc_datetime(from_ts, "from_ts")
            if from_ts is not None
            else valid_until - timedelta(hours=window_hours)
        )
        if valid_from > valid_until:
            raise DeviceValidationError(
                "from_ts must be earlier than or equal to until_ts."
            )
        if (valid_until - valid_from) > timedelta(hours=MAX_STATS_WINDOW_HOURS):
            raise DeviceValidationError(
                f"Statistics time window cannot exceed {MAX_STATS_WINDOW_HOURS} hours."
            )

        device = await self._repo.get_device_by_id(device_id)
        if device is None:
            raise DeviceNotFoundError(f"Device '{device_id}' was not found.")

        ip_rows = await self._repo.get_device_ips(device_id=device.id, active_only=False)
        scan_result = await self._collect_device_queries_across_windows(
            ip_rows=ip_rows,
            from_ts=valid_from,
            until_ts=valid_until,
            per_window_target=None,
            max_total_scan=self._max_stats_queries,
        )

        # Classify every deduplicated query using documented Pi-hole v6 status sets.
        blocked_count = 0
        allowed_count = 0
        other_count = 0
        unique_domains: set[str] = set()
        last_activity_time: Optional[datetime] = None

        for query, _matched_ip in scan_result.items:
            normalized_status = (query.status or "").strip().upper()
            if normalized_status in BLOCKED_QUERY_STATUSES:
                blocked_count += 1
            elif normalized_status in ALLOWED_QUERY_STATUSES:
                allowed_count += 1
            else:
                # Transient/unknown states (RETRIED, DBBUSY, UNKNOWN, etc.) stay separate.
                other_count += 1

            if query.domain:
                unique_domains.add(query.domain.lower())

            if query.timestamp is not None:
                ts_utc = _validate_utc_datetime(query.timestamp, "query.timestamp")
                if last_activity_time is None or ts_utc > last_activity_time:
                    last_activity_time = ts_utc

        total_queries = len(scan_result.items)
        block_percentage = (
            round((blocked_count / total_queries) * 100.0, 2)
            if total_queries > 0
            else 0.0
        )

        return DeviceDNSStatsResponse(
            device_id=device.id,
            device_name=device.name,
            window_hours=window_hours if from_ts is None else None,
            window_start=valid_from,
            window_end=valid_until,
            total_queries=total_queries,
            blocked_queries=blocked_count,
            allowed_queries=allowed_count,
            other_queries=other_count,
            unique_queried_domains=len(unique_domains),
            last_activity_time=last_activity_time,
            block_percentage=block_percentage,
            scanned_ip_windows=scan_result.scanned_ip_windows,
            total_ip_windows=scan_result.total_ip_windows,
            max_queries_scanned_limit=self._max_stats_queries,
            is_truncated=scan_result.is_truncated,
            truncation_reason=scan_result.truncation_reason,
        )
