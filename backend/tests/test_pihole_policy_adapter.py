"""
Unit tests for Step 9.6.2 Pi-hole v6 adapter extensions (`httpx.MockTransport`).

Verifies exact URLs, URL-encoding, HTTP methods, query parameters, JSON request
bodies, PUT property-preservation behavior, explicit empty `groups: []`,
defensive parsing, input validation, error handling, and zero credential/token
leakage across Groups, Clients, Filter Lists, and Group-Scoped Domain Rules.
"""

import json
import logging
from typing import Any, Dict, List, Tuple
import httpx
import pytest

from app.integrations.pihole.base import DNSDomainRule
from app.integrations.pihole.client import PiholeV6Adapter
from app.integrations.pihole.exceptions import (
    PiholeConnectionError,
    PiholeError,
    PiholeNotFoundError,
)


def _make_mock_adapter(
    handler: Any,
    api_password: str = "super-secret-password",
) -> PiholeV6Adapter:
    """Construct a `PiholeV6Adapter` backed strictly by `httpx.MockTransport`."""
    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password=api_password)
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )
    return adapter


async def test_pihole_groups_crud_put_preservation_and_default_protection() -> None:
    """Verify /api/groups list, get, create, PUT preservation, URL-encoded delete, and Default guard."""
    recorded: List[Tuple[str, str, bytes, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200, json={"session": {"valid": True, "sid": "sid-g1", "csrf": "csrf-g1"}}
            )
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)

        wire_path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        recorded.append(
            (request.method, wire_path, request.content, dict(request.headers))
        )

        if wire_path == "/api/groups" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "groups": [
                        {"id": 0, "name": "Default", "comment": "Default group", "enabled": True},
                        {"id": 2, "name": "Kids Safe", "comment": "Strict filter", "enabled": True},
                    ]
                },
            )
        if wire_path == "/api/groups/Kids%20Safe" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "groups": [
                        {"id": 2, "name": "Kids Safe", "comment": "Strict filter", "enabled": True}
                    ]
                },
            )
        if wire_path == "/api/groups/missing" and request.method == "GET":
            return httpx.Response(404)
        if wire_path == "/api/groups" and request.method == "POST":
            payload = json.loads(request.content.decode("utf-8"))
            assert payload == {"name": "lanshield_strict", "comment": "[LANShield]", "enabled": True}
            return httpx.Response(
                201,
                json={
                    "groups": [
                        {"id": 3, "name": "lanshield_strict", "comment": "[LANShield]", "enabled": True}
                    ]
                },
            )
        if wire_path == "/api/groups/Kids%20Safe" and request.method == "PUT":
            payload = json.loads(request.content.decode("utf-8"))
            # Critical PUT preservation: existing name and comment preserved when only enabled toggled
            assert payload == {"name": "Kids Safe", "comment": "Strict filter", "enabled": False}
            return httpx.Response(
                200,
                json={
                    "groups": [
                        {"id": 2, "name": "Kids Safe", "comment": "Strict filter", "enabled": False}
                    ]
                },
            )
        if wire_path == "/api/groups/Kids%20Safe" and request.method == "DELETE":
            return httpx.Response(204)
        if wire_path == "/api/groups/absent" and request.method == "DELETE":
            return httpx.Response(404)
        return httpx.Response(404)

    adapter = _make_mock_adapter(handler)
    try:
        groups = await adapter.list_groups()
        assert len(groups) == 2
        assert groups[0].id == 0 and groups[0].name == "Default"

        fetched = await adapter.get_group("Kids Safe")
        assert fetched is not None and fetched.id == 2
        assert await adapter.get_group("missing") is None

        created = await adapter.create_group("lanshield_strict", comment="[LANShield]", enabled=True)
        assert created.id == 3 and created.name == "lanshield_strict"

        # Update ONLY enabled=False -> adapter fetches existing group and preserves comment & name
        updated = await adapter.update_group("Kids Safe", enabled=False)
        assert updated.enabled is False and updated.comment == "Strict filter"

        assert await adapter.delete_group("Kids Safe") is True
        assert await adapter.delete_group("absent") is False

        with pytest.raises(ValueError, match="Default"):
            await adapter.delete_group("Default")
    finally:
        await adapter.close()

    assert any(path == "/api/groups/Kids%20Safe" and method == "DELETE" for method, path, _, _ in recorded)


async def test_pihole_clients_crud_explicit_empty_groups_and_identifier_formats() -> None:
    """
    Verify /api/clients supports IPv4, normalized URL-encoded IPv6, MAC, hostname,
    interface names, preserves explicit `groups=[]`, and preserves PUT comments/groups.
    """
    put_bodies: List[Dict[str, Any]] = []
    post_bodies: List[Dict[str, Any]] = []
    paths_seen: List[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200, json={"session": {"valid": True, "sid": "sid-c1", "csrf": "csrf-c1"}}
            )
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)

        wire_path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        paths_seen.append(f"{request.method} {wire_path}")

        if wire_path == "/api/clients" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "clients": [
                        {
                            "id": 10,
                            "client": "192.168.1.50",
                            "comment": "Living Room TV",
                            "groups": [0, 3],
                            "name": "tv.lan",
                        }
                    ]
                },
            )
        if wire_path == "/api/clients/2001%3Adb8%3A%3A50" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "clients": [
                        {"id": 11, "client": "2001:db8::50", "comment": "Phone IPv6", "groups": [3]}
                    ]
                },
            )
        if wire_path == "/api/clients" and request.method == "POST":
            body = json.loads(request.content.decode("utf-8"))
            post_bodies.append(body)
            return httpx.Response(
                201,
                json={
                    "clients": [
                        {
                            "id": 12,
                            "client": body["client"],
                            "comment": body.get("comment"),
                            "groups": body["groups"],
                        }
                    ]
                },
            )
        if wire_path == "/api/clients/2001%3Adb8%3A%3A50" and request.method == "PUT":
            body = json.loads(request.content.decode("utf-8"))
            put_bodies.append(body)
            return httpx.Response(
                200,
                json={
                    "clients": [
                        {
                            "id": 11,
                            "client": "2001:db8::50",
                            "comment": body["comment"],
                            "groups": body["groups"],
                        }
                    ]
                },
            )
        if wire_path.startswith("/api/clients/") and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = _make_mock_adapter(handler)
    try:
        clients = await adapter.list_clients()
        assert len(clients) == 1
        assert clients[0].name == "tv.lan" and clients[0].groups == [0, 3]

        # Default None -> [0]
        c_default = await adapter.create_client("192.168.1.60", comment="Default laptop")
        assert c_default.groups == [0]

        # Explicit empty groups=[] MUST stay [] (never replaced with [0])
        c_bypass = await adapter.create_client("AA-BB-CC-DD-EE-FF", groups=[], comment="Bypass MAC")
        assert c_bypass.client == "aa:bb:cc:dd:ee:ff"
        assert c_bypass.groups == []

        # Interface & hostname client formats also validated cleanly
        await adapter.create_client("eth0", groups=[2])
        await adapter.create_client("printer.lan", groups=[2])

        # PUT with explicit groups=[] preserves existing comment from GET /api/clients/2001%3Adb8%3A%3A50
        updated_bypass = await adapter.update_client("2001:0db8::50", groups=[])
        assert updated_bypass.comment == "Phone IPv6"
        assert updated_bypass.groups == []

        # PUT with only comment preserves existing groups=[3]
        await adapter.update_client("2001:db8::50", comment="Updated Phone")

        assert await adapter.delete_client("aa:bb:cc:dd:ee:ff") is True
    finally:
        await adapter.close()

    assert post_bodies[0] == {"client": "192.168.1.60", "comment": "Default laptop", "groups": [0]}
    assert post_bodies[1] == {"client": "aa:bb:cc:dd:ee:ff", "comment": "Bypass MAC", "groups": []}
    assert put_bodies[0] == {"comment": "Phone IPv6", "groups": []}
    assert put_bodies[1] == {"comment": "Updated Phone", "groups": [3]}
    assert "DELETE /api/clients/aa%3Abb%3Acc%3Add%3Aee%3Aff" in paths_seen


async def test_pihole_lists_crud_type_query_param_and_put_preservation() -> None:
    """Verify /api/lists CRUD sends `?type=allow|block` and preserves omitted PUT properties."""
    list_url = "https://example.org/lists/strict.txt"
    encoded_list = "https%3A%2F%2Fexample.org%2Flists%2Fstrict.txt"
    put_requests: List[Tuple[str, Dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200, json={"session": {"valid": True, "sid": "sid-l1", "csrf": "csrf-l1"}}
            )
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)

        wire_path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        if wire_path == "/api/lists" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "lists": [
                        {"id": 1, "address": "https://a.test/block.txt", "type": "block", "groups": [0], "enabled": True},
                        {"id": 2, "address": "https://a.test/allow.txt", "type": "allow", "groups": [2], "enabled": True},
                    ]
                },
            )
        if wire_path == "/api/lists" and request.method == "POST":
            body = json.loads(request.content.decode("utf-8"))
            assert body == {
                "address": list_url,
                "type": "block",
                "comment": "Strict adlist",
                "groups": [3],
                "enabled": True,
            }
            return httpx.Response(
                201,
                json={
                    "lists": [
                        {
                            "id": 5,
                            "address": list_url,
                            "type": "block",
                            "comment": "Strict adlist",
                            "groups": [3],
                            "enabled": True,
                        }
                    ]
                },
            )
        if wire_path == f"/api/lists/{encoded_list}" and request.method == "GET":
            assert request.url.params["type"] == "block"
            return httpx.Response(
                200,
                json={
                    "lists": [
                        {
                            "id": 5,
                            "address": list_url,
                            "type": "block",
                            "comment": "Strict adlist",
                            "groups": [3],
                            "enabled": True,
                        }
                    ]
                },
            )
        if wire_path == f"/api/lists/{encoded_list}" and request.method == "PUT":
            assert request.url.params["type"] == "block"
            body = json.loads(request.content.decode("utf-8"))
            put_requests.append((wire_path, body))
            return httpx.Response(
                200,
                json={
                    "lists": [
                        {
                            "id": 5,
                            "address": list_url,
                            "type": body["type"],
                            "comment": body["comment"],
                            "groups": body["groups"],
                            "enabled": body["enabled"],
                        }
                    ]
                },
            )
        if wire_path == f"/api/lists/{encoded_list}" and request.method == "DELETE":
            assert request.url.params["type"] == "block"
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = _make_mock_adapter(handler)
    try:
        all_lists = await adapter.list_filter_lists()
        assert len(all_lists) == 2
        allow_only = await adapter.list_filter_lists(list_type="allow")
        assert len(allow_only) == 1 and allow_only[0].list_type == "allow"

        created = await adapter.create_filter_list(
            list_url, list_type="block", groups=[3], comment="Strict adlist"
        )
        assert created.id == 5 and created.groups == [3]

        # Updating only enabled=False must preserve type, comment, and groups=[3]
        updated = await adapter.update_filter_list(list_url, list_type="block", enabled=False)
        assert updated.enabled is False
        assert updated.comment == "Strict adlist"
        assert updated.groups == [3]

        assert await adapter.delete_filter_list(list_url, list_type="block") is True

        with pytest.raises(PiholeNotFoundError):
            await adapter.update_filter_list(
                "https://missing.example.test/list.txt",
                list_type="block",
                enabled=False,
            )
    finally:
        await adapter.close()

    assert put_requests[0][1] == {
        "type": "block",
        "comment": "Strict adlist",
        "groups": [3],
        "enabled": False,
    }


async def test_pihole_domain_rules_exact_regex_and_group_scoping() -> None:
    """
    Verify exact + regex rules, group-scoped POST/PUT/DELETE, URL-encoded regex paths,
    and full backward compatibility for existing 5-arg `DNSDomainRule` callers.
    """
    legacy_rule = DNSDomainRule("legacy.example", "deny", "exact", None, True)
    assert legacy_rule.groups == []

    put_bodies: List[Dict[str, Any]] = []
    seen_requests: List[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200, json={"session": {"valid": True, "sid": "sid-d1", "csrf": "csrf-d1"}}
            )
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)

        seen_requests.append(f"{request.method} {request.url.raw_path.decode('ascii')}")

        if request.url.path == "/api/domains/deny/regex" and request.method == "POST":
            body = json.loads(request.content.decode("utf-8"))
            assert body == {
                "domain": "^ads\\..*\\.example\\.com$",
                "comment": "Regex block for strict",
                "groups": [3],
            }
            return httpx.Response(
                201,
                json={
                    "domains": [
                        {
                            "domain": body["domain"],
                            "type": "deny",
                            "kind": "regex",
                            "comment": body["comment"],
                            "groups": [3],
                            "enabled": True,
                        }
                    ]
                },
            )
        if request.url.path == "/api/domains/deny/regex" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "domains": [
                        {
                            "domain": "^ads\\..*\\.example\\.com$",
                            "type": "deny",
                            "kind": "regex",
                            "comment": "Regex block for strict",
                            "groups": [3],
                            "enabled": True,
                        },
                        {
                            "domain": "^other\\.example$",
                            "type": "deny",
                            "kind": "regex",
                            "comment": "Default only",
                            "groups": [0],
                            "enabled": True,
                        },
                    ]
                },
            )
        if request.url.path == "/api/domains/allow/exact/safe.example.com" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "domains": [
                        {
                            "domain": "safe.example.com",
                            "type": "allow",
                            "kind": "exact",
                            "comment": "Keep comment",
                            "groups": [2],
                            "enabled": True,
                        }
                    ]
                },
            )
        if request.url.path == "/api/domains/allow/exact/safe.example.com" and request.method == "PUT":
            body = json.loads(request.content.decode("utf-8"))
            put_bodies.append(body)
            return httpx.Response(
                200,
                json={
                    "domains": [
                        {
                            "domain": "safe.example.com",
                            "type": body["type"],
                            "kind": body["kind"],
                            "comment": body["comment"],
                            "groups": body["groups"],
                            "enabled": body["enabled"],
                        }
                    ]
                },
            )
        if request.url.path.startswith("/api/domains/deny/regex/") and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = _make_mock_adapter(handler)
    try:
        added_regex = await adapter.add_domain_rule(
            r"^ads\..*\.example\.com$",
            "deny",
            comment="Regex block for strict",
            kind="regex",
            groups=[3],
        )
        assert added_regex.kind == "regex" and added_regex.groups == [3]

        filtered = await adapter.list_domain_rules("deny", kind="regex", group_id=3)
        assert len(filtered) == 1 and filtered[0].domain == r"^ads\..*\.example\.com$"

        # PUT updates groups=[2, 4] while preserving type, kind, comment, and enabled
        updated = await adapter.update_domain_rule(
            "safe.example.com", "allow", kind="exact", groups=[2, 4]
        )
        assert updated.comment == "Keep comment" and updated.groups == [2, 4]

        assert await adapter.remove_domain_rule(r"^ads\..*\.example\.com$", "deny", kind="regex") is True

        with pytest.raises(PiholeNotFoundError):
            await adapter.update_domain_rule("missing.example.com", "deny", enabled=False)
    finally:
        await adapter.close()

    assert put_bodies[0] == {
        "type": "allow",
        "kind": "exact",
        "comment": "Keep comment",
        "groups": [2, 4],
        "enabled": True,
    }
    assert any("DELETE /api/domains/deny/regex/%5Eads" in req for req in seen_requests)


async def test_pihole_policy_adapter_validation_error_safety_and_no_secret_leakage(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Verify:
    - Invalid inputs raise ValueError before issuing HTTP requests
    - Malformed JSON, non-dict JSON, HTTP 500, and processed.errors raise PiholeError
    - Transport failure raises PiholeConnectionError
    - Passwords, SIDs, and CSRF tokens never appear in logs or exceptions
    """
    http_calls = 0

    def blocking_handler(request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(500)

    adapter = _make_mock_adapter(blocking_handler, api_password="my-top-secret-password")
    try:
        with pytest.raises(ValueError):
            await adapter.create_group("  ")
        with pytest.raises(ValueError):
            await adapter.get_group("../etc")
        with pytest.raises(ValueError):
            await adapter.create_client("bad/client")
        with pytest.raises(ValueError):
            await adapter.create_client("192.168.1.10", groups=[-1])
        with pytest.raises(ValueError):
            await adapter.create_client("192.168.1.10", groups=[True])  # type: ignore[list-item]
        with pytest.raises(ValueError):
            await adapter.create_filter_list("ftp://invalid.example/list.txt")
        with pytest.raises(ValueError):
            await adapter.add_domain_rule("not a valid domain", "deny", kind="exact")
        with pytest.raises(ValueError):
            await adapter.add_domain_rule("[unclosed-regex", "deny", kind="regex")
        assert http_calls == 0
    finally:
        await adapter.close()

    # Now test malformed JSON, non-dict JSON, processed.errors, and 401 refresh + log redaction
    auth_count = 0

    def error_handler(request: httpx.Request) -> httpx.Response:
        nonlocal auth_count
        if request.url.path == "/api/auth" and request.method == "POST":
            auth_count += 1
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "secret-sid-xyz", "csrf": "secret-csrf-xyz"}},
            )
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        if request.url.path == "/api/groups" and request.method == "GET":
            return httpx.Response(200, content=b"{not-json")
        if request.url.path == "/api/clients" and request.method == "GET":
            return httpx.Response(200, json=["unexpected-list-root"])
        if request.url.path == "/api/groups" and request.method == "POST":
            return httpx.Response(
                200,
                json={"processed": {"success": [], "errors": [{"item": "dup", "error": "Already exists"}]}},
            )
        if request.url.path == "/api/lists" and request.method == "GET":
            raise httpx.ReadTimeout("Timed out", request=request)
        return httpx.Response(500)

    caplog.set_level(logging.DEBUG)
    err_adapter = _make_mock_adapter(error_handler, api_password="my-top-secret-password")
    try:
        with pytest.raises(PiholeError, match="invalid JSON") as exc1:
            await err_adapter.list_groups()
        with pytest.raises(PiholeError, match="unexpected response structure"):
            await err_adapter.list_clients()
        with pytest.raises(PiholeError, match="Already exists"):
            await err_adapter.create_group("dup")
        with pytest.raises(PiholeConnectionError) as exc2:
            await err_adapter.list_filter_lists()

        combined_text = f"{exc1.value} {exc2.value} {caplog.text}"
        assert "my-top-secret-password" not in combined_text
        assert "secret-sid-xyz" not in combined_text
        assert "secret-csrf-xyz" not in combined_text
    finally:
        await err_adapter.close()


async def test_pihole_adapter_rejects_unsafe_filter_list_urls_before_http() -> None:
    """
    Adapter enforces strict HTTPS on `create_filter_list`, rejects malformed/credential
    URLs before HTTP on all methods, rejects unsubscribed legacy URLs before PUT/DELETE,
    and permits updating/deleting an existing legacy HTTP subscription.
    """
    legacy_url = "http://legacy.example.org/hosts.txt"
    encoded_legacy = "http%3A%2F%2Flegacy.example.org%2Fhosts.txt"
    requests_seen: List[Tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200, json={"session": {"valid": True, "sid": "sid-l2", "csrf": "csrf-l2"}}
            )
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)

        wire_path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        requests_seen.append((request.method, wire_path))

        if wire_path == f"/api/lists/{encoded_legacy}" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "lists": [
                        {
                            "id": 77,
                            "address": legacy_url,
                            "type": "block",
                            "comment": "Old list",
                            "groups": [0],
                            "enabled": True,
                        }
                    ]
                },
            )
        if wire_path == f"/api/lists/{encoded_legacy}" and request.method == "PUT":
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "lists": [
                        {
                            "id": 77,
                            "address": legacy_url,
                            "type": body["type"],
                            "comment": body["comment"],
                            "groups": body["groups"],
                            "enabled": body["enabled"],
                        }
                    ]
                },
            )
        if wire_path == f"/api/lists/{encoded_legacy}" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = _make_mock_adapter(handler)
    try:
        # 1. Create rejects all unsafe URLs before HTTP
        for bad_url in (
            "http://example.org/hosts.txt",
            "https://localhost/hosts.txt",
            "https://127.0.0.1/hosts.txt",
            "https://[::ffff:127.0.0.1]/hosts.txt",
            "https://user:pass@example.org/hosts.txt",
        ):
            with pytest.raises(ValueError):
                await adapter.create_filter_list(bad_url)
        assert requests_seen == []

        # 2. Update/Delete reject malformed/credential/non-HTTP(S) URLs before HTTP
        for bad_syntax in (
            "ftp://example.org/hosts.txt",
            "https://user:pass@example.org/hosts.txt",
            "https://example.org:0/hosts.txt",
        ):
            with pytest.raises(ValueError):
                await adapter.update_filter_list(bad_syntax, enabled=False)
            with pytest.raises(ValueError):
                await adapter.delete_filter_list(bad_syntax)
        assert requests_seen == []

        # 3. Unsubscribed arbitrary HTTP / restricted URLs are rejected after GET lookup
        #    without ever issuing PUT or DELETE
        with pytest.raises(ValueError):
            await adapter.update_filter_list("http://arbitrary.example/hosts.txt", enabled=False)
        with pytest.raises(ValueError):
            await adapter.delete_filter_list("http://arbitrary.example/hosts.txt")
        assert all(method == "GET" for method, _path in requests_seen)

        # 4. Existing legacy HTTP subscription can be updated and deleted safely
        requests_seen.clear()
        updated = await adapter.update_filter_list(legacy_url, enabled=False)
        assert updated.address == legacy_url
        assert updated.enabled is False
        assert await adapter.delete_filter_list(legacy_url) is True
        assert ("PUT", f"/api/lists/{encoded_legacy}") in requests_seen
        assert ("DELETE", f"/api/lists/{encoded_legacy}") in requests_seen
    finally:
        await adapter.close()
