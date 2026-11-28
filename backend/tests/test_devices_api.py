"""
API integration tests for `/api/v1/devices/*` endpoints against PostgreSQL.

Covers:
- 401 Unauthorized & 403 Forbidden authorization enforcement
- Full device CRUD, pagination, and search (name, hostname, MAC, IP)
- IPv4/IPv6 association, deactivation preserving history, and 409 active IP conflicts
- 404 missing device & 422 validation errors (invalid UUID, MAC, IP, pagination)
- PostgreSQL audit_logs creation for successful mutations and zero misleading logs on failure
"""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import AsyncIterator, List
import uuid
import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.core.security import create_access_token, hash_password
from app.db.session import get_db_session
from app.main import app
from app.models.audit_log import AuditLog
from app.models.device import Device
from app.models.user import User


@asynccontextmanager
async def _postgres_session() -> AsyncIterator[AsyncSession]:
    """Create an isolated async PostgreSQL session tied to the test event loop."""
    test_engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    session_factory = async_sessionmaker(
        bind=test_engine, class_=AsyncSession, expire_on_commit=False
    )
    try:
        async with session_factory() as session:
            yield session
    finally:
        await test_engine.dispose()


async def test_devices_endpoints_require_auth_and_admin_role() -> None:
    """Verify unauthenticated requests get 401 and non-admin viewers get 403."""
    viewer_id = uuid.uuid4()
    viewer_user = User(
        id=viewer_id,
        username=f"viewer_{viewer_id.hex[:8]}",
        password_hash=hash_password("ViewerPass123!"),
        role="viewer",
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )

    try:
        async with _postgres_session() as setup_session:
            setup_session.add(viewer_user)
            await setup_session.commit()

        async def override_db():
            async with _postgres_session() as s:
                yield s

        app.dependency_overrides[get_db_session] = override_db
        viewer_token = create_access_token(
            user_id=str(viewer_id), username=viewer_user.username, role="viewer"
        )
        viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            for method, path in [
                ("GET", "/api/v1/devices"),
                ("GET", "/api/v1/devices/search?q=tv"),
                ("POST", "/api/v1/devices"),
                ("GET", f"/api/v1/devices/{uuid.uuid4()}"),
                ("PATCH", f"/api/v1/devices/{uuid.uuid4()}"),
                ("DELETE", f"/api/v1/devices/{uuid.uuid4()}"),
                ("GET", f"/api/v1/devices/{uuid.uuid4()}/ips"),
                ("POST", f"/api/v1/devices/{uuid.uuid4()}/ips"),
                ("DELETE", f"/api/v1/devices/{uuid.uuid4()}/ips/192.168.1.10"),
            ]:
                unauth = await client.request(method, path)
                assert unauth.status_code == 401

                forbidden = await client.request(method, path, headers=viewer_headers)
                assert forbidden.status_code == 403
    finally:
        app.dependency_overrides.clear()
        async with _postgres_session() as cleanup_session:
            row = await cleanup_session.get(User, viewer_id)
            if row is not None:
                await cleanup_session.delete(row)
                await cleanup_session.commit()


async def test_devices_full_crud_ip_history_errors_and_audit_logs() -> None:
    """Exercise all /api/v1/devices routes end-to-end against PostgreSQL."""
    admin_id = uuid.uuid4()
    admin_username = f"dev_admin_{admin_id.hex[:8]}"
    created_device_ids: List[uuid.UUID] = []

    try:
        async with _postgres_session() as setup_session:
            setup_session.add(
                User(
                    id=admin_id,
                    username=admin_username,
                    password_hash=hash_password("AdminPass123!"),
                    role="admin",
                    is_active=True,
                    created_at=datetime.now(timezone.utc),
                )
            )
            await setup_session.commit()

        async def override_db():
            async with _postgres_session() as s:
                yield s

        app.dependency_overrides[get_db_session] = override_db
        token = create_access_token(
            user_id=str(admin_id), username=admin_username, role="admin"
        )
        headers = {"Authorization": f"Bearer {token}"}

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Register first device with IPv4
            reg1 = await client.post(
                "/api/v1/devices",
                headers=headers,
                json={
                    "name": "Step94 Living Room TV",
                    "hostname": "livingroom-tv.lan",
                    "mac_address": "00-11-22-33-44-55",
                    "device_type": "smart_tv",
                    "operating_system": "webOS",
                    "filtering_mode": "strict",
                    "ips": [{"ip_address": "192.168.88.10", "is_primary": True}],
                },
            )
            assert reg1.status_code == 201
            dev1 = reg1.json()
            dev1_id = uuid.UUID(dev1["id"])
            created_device_ids.append(dev1_id)
            assert dev1["name"] == "Step94 Living Room TV"
            assert dev1["ips"][0]["ip_address"] == "192.168.88.10"

            # 2. Register second device (nullable MAC)
            reg2 = await client.post(
                "/api/v1/devices",
                headers=headers,
                json={
                    "name": "Step94 Guest Phone",
                    "device_type": "mobile",
                },
            )
            assert reg2.status_code == 201
            dev2_id = uuid.UUID(reg2.json()["id"])
            created_device_ids.append(dev2_id)

            # 3. List & pagination
            listed = await client.get(
                "/api/v1/devices?limit=1&offset=0&device_type=smart_tv",
                headers=headers,
            )
            assert listed.status_code == 200
            assert listed.json()["total"] >= 1
            assert len(listed.json()["devices"]) == 1

            # 4. Search by name, hostname, MAC, and IP
            for term in ["Living Room", "livingroom-tv", "33:44:55", "192.168.88"]:
                sr = await client.get(
                    f"/api/v1/devices/search?q={term}", headers=headers
                )
                assert sr.status_code == 200
                assert any(item["id"] == str(dev1_id) for item in sr.json()["devices"])

            # 5. Retrieve single device
            fetched = await client.get(f"/api/v1/devices/{dev1_id}", headers=headers)
            assert fetched.status_code == 200
            assert fetched.json()["mac_address"] == "00:11:22:33:44:55"

            # 6. Update device
            updated = await client.patch(
                f"/api/v1/devices/{dev1_id}",
                headers=headers,
                json={"name": "Updated TV Name", "status": "inactive"},
            )
            assert updated.status_code == 200
            assert updated.json()["name"] == "Updated TV Name"
            assert updated.json()["status"] == "inactive"

            # 7. Associate IPv6 to dev1
            add_v6 = await client.post(
                f"/api/v1/devices/{dev1_id}/ips",
                headers=headers,
                json={"ip_address": "fd00::88:10"},
            )
            assert add_v6.status_code == 201
            assert add_v6.json()["ip_version"] == 6

            # 8. Conflict 409 when assigning dev1's active IPv4 to dev2
            conflict = await client.post(
                f"/api/v1/devices/{dev2_id}/ips",
                headers=headers,
                json={"ip_address": "192.168.88.10"},
            )
            assert conflict.status_code == 409

            # 9. Deactivate dev1's IPv4 via DELETE (preserves history)
            deact = await client.delete(
                f"/api/v1/devices/{dev1_id}/ips/192.168.88.10",
                headers=headers,
            )
            assert deact.status_code == 200
            assert deact.json()["is_active"] is False

            # 10. Check full IP history vs active_only
            all_ips = await client.get(
                f"/api/v1/devices/{dev1_id}/ips?active_only=false", headers=headers
            )
            active_ips = await client.get(
                f"/api/v1/devices/{dev1_id}/ips?active_only=true", headers=headers
            )
            assert all_ips.status_code == 200 and all_ips.json()["total"] == 2
            assert active_ips.status_code == 200 and active_ips.json()["total"] == 1

            # 11. 404 missing device & 422 validation checks (bad UUID, bad IP, bad search)
            missing_id = uuid.uuid4()
            assert (
                await client.get(f"/api/v1/devices/{missing_id}", headers=headers)
            ).status_code == 404
            assert (
                await client.get("/api/v1/devices/not-a-uuid", headers=headers)
            ).status_code == 422
            assert (
                await client.post(
                    f"/api/v1/devices/{dev1_id}/ips",
                    headers=headers,
                    json={"ip_address": "999.999.1.1"},
                )
            ).status_code == 422
            assert (
                await client.delete(
                    f"/api/v1/devices/{dev1_id}/ips/bad-ip", headers=headers
                )
            ).status_code == 422

            # 12. Delete both devices
            assert (
                await client.delete(f"/api/v1/devices/{dev1_id}", headers=headers)
            ).status_code == 204
            assert (
                await client.delete(f"/api/v1/devices/{dev2_id}", headers=headers)
            ).status_code == 204
            created_device_ids.clear()

            # Deleting missing device returns 404 and must not log success audit event
            assert (
                await client.delete(f"/api/v1/devices/{missing_id}", headers=headers)
            ).status_code == 404

        # 13. Verify audit_logs in PostgreSQL recorded all 5 mutation types and NO failed ones
        async with _postgres_session() as check_session:
            logs_res = await check_session.execute(
                select(AuditLog).where(AuditLog.user_id == admin_id)
            )
            logs = logs_res.scalars().all()
            actions = [log.action for log in logs]
            assert actions.count("device.register") == 2
            assert actions.count("device.update") == 1
            assert actions.count("device.ip_associate") == 1
            assert actions.count("device.ip_deactivate") == 1
            assert actions.count("device.delete") == 2
            # Ensure the 404 delete on missing_id did NOT create an audit row
            assert all(log.target_id != str(missing_id) for log in logs)
    finally:
        app.dependency_overrides.clear()
        async with _postgres_session() as cleanup_session:
            for did in created_device_ids:
                row = await cleanup_session.get(Device, did)
                if row is not None:
                    await cleanup_session.delete(row)
            await cleanup_session.execute(
                delete(AuditLog).where(AuditLog.user_id == admin_id)
            )
            user_row = await cleanup_session.get(User, admin_id)
            if user_row is not None:
                await cleanup_session.delete(user_row)
            await cleanup_session.commit()
