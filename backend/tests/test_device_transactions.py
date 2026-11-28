"""
Atomic transaction-safety tests for Device, DNS, and Auth audit logging.

Deliberately simulates audit-log insertion failures against live PostgreSQL to
verify that device registrations, updates, IP associations, and deletions roll
back completely instead of leaving partially committed state.
"""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import asyncio
from typing import AsyncIterator, List
from unittest.mock import AsyncMock, patch
import uuid
import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.v1.dns import get_dns_provider
from app.core.config import settings
from app.core.security import create_access_token, hash_password
from app.db.session import get_db_session
from app.main import app
from app.models.audit_log import AuditLog
from app.models.device import Device
from app.models.device_ip import DeviceIP
from app.models.user import User
from app.services.auth_service import AuthService
from tests.test_dns_api import FakeDNSProvider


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


async def test_failed_audit_rolls_back_all_device_mutations_atomically() -> None:
    """
    Verify failed audit logging rolls back registration, update, IP add, and delete
    in PostgreSQL while successful mutations produce exactly one audit entry each.
    """
    admin_id = uuid.uuid4()
    admin_username = f"tx_admin_{admin_id.hex[:8]}"
    cleanup_device_ids: List[uuid.UUID] = []

    try:
        async with _postgres_session() as setup_session:
            setup_session.add(
                User(
                    id=admin_id,
                    username=admin_username,
                    password_hash=hash_password("TxPass123!"),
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
            # 1. Failed registration when audit insertion fails -> zero Device/DeviceIP rows
            with patch(
                "app.api.v1.devices.record_audit_log",
                new=AsyncMock(side_effect=RuntimeError("Simulated audit DB failure")),
            ):
                fail_reg = await client.post(
                    "/api/v1/devices",
                    headers=headers,
                    json={
                        "name": "Rollback Registration Device",
                        "mac_address": "00:11:22:99:88:77",
                        "ips": [{"ip_address": "192.168.99.10", "is_primary": True}],
                    },
                )
            assert fail_reg.status_code == 500
            assert "Simulated audit DB failure" not in fail_reg.text

            async with _postgres_session() as verify_session:
                dev_rows = (
                    await verify_session.execute(
                        select(Device).where(Device.mac_address == "00:11:22:99:88:77")
                    )
                ).scalars().all()
                ip_rows = (
                    await verify_session.execute(
                        select(DeviceIP).where(DeviceIP.ip_address == "192.168.99.10")
                    )
                ).scalars().all()
                assert dev_rows == []
                assert ip_rows == []

            # 2. Successful registration produces device + exactly one audit entry
            ok_reg = await client.post(
                "/api/v1/devices",
                headers=headers,
                json={
                    "name": "Original Device Name",
                    "mac_address": "00:11:22:99:88:01",
                    "filtering_mode": "default",
                    "ips": [{"ip_address": "192.168.99.20", "is_primary": True}],
                },
            )
            assert ok_reg.status_code == 201
            device_id = uuid.UUID(ok_reg.json()["id"])
            cleanup_device_ids.append(device_id)

            # 3. Failed update when audit fails -> preserves original name & filtering_mode
            with patch(
                "app.api.v1.devices.record_audit_log",
                new=AsyncMock(side_effect=RuntimeError("Simulated audit update failure")),
            ):
                fail_upd = await client.patch(
                    f"/api/v1/devices/{device_id}",
                    headers=headers,
                    json={"name": "Should Roll Back", "filtering_mode": "strict"},
                )
            assert fail_upd.status_code == 500

            async with _postgres_session() as verify_session:
                still_original = await verify_session.get(Device, device_id)
                assert still_original is not None
                assert still_original.name == "Original Device Name"
                assert still_original.filtering_mode == "default"

            # 4. Failed IP association when audit fails -> leaves no new IP association
            with patch(
                "app.api.v1.devices.record_audit_log",
                new=AsyncMock(side_effect=RuntimeError("Simulated audit IP failure")),
            ):
                fail_ip = await client.post(
                    f"/api/v1/devices/{device_id}/ips",
                    headers=headers,
                    json={"ip_address": "fd00::99:20"},
                )
            assert fail_ip.status_code == 500

            async with _postgres_session() as verify_session:
                ips_after_fail = (
                    await verify_session.execute(
                        select(DeviceIP).where(DeviceIP.device_id == device_id)
                    )
                ).scalars().all()
                assert len(ips_after_fail) == 1
                assert str(ips_after_fail[0].ip_address) == "192.168.99.20"

            # 5. Failed deletion when audit fails -> preserves device and its IP records
            with patch(
                "app.api.v1.devices.record_audit_log",
                new=AsyncMock(side_effect=RuntimeError("Simulated audit delete failure")),
            ):
                fail_del = await client.delete(
                    f"/api/v1/devices/{device_id}", headers=headers
                )
            assert fail_del.status_code == 500

            async with _postgres_session() as verify_session:
                preserved_dev = await verify_session.get(Device, device_id)
                assert preserved_dev is not None
                assert len(preserved_dev.ips) == 1

            # 6. Verify successful registration produced exactly one audit entry
            async with _postgres_session() as verify_session:
                audits = (
                    await verify_session.execute(
                        select(AuditLog).where(AuditLog.user_id == admin_id)
                    )
                ).scalars().all()
                assert len(audits) == 1
                assert audits[0].action == "device.register"
                assert audits[0].target_id == str(device_id)
    finally:
        app.dependency_overrides.clear()
        async with _postgres_session() as cleanup_session:
            for did in cleanup_device_ids:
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


async def test_auth_and_dns_audit_transaction_behavior() -> None:
    """Verify AuthService and DNS routes commit audit logs and roll back on failure."""
    user_id = uuid.uuid4()
    username = f"auth_tx_{user_id.hex[:8]}"

    try:
        async with _postgres_session() as setup_session:
            setup_session.add(
                User(
                    id=user_id,
                    username=username,
                    password_hash=hash_password("InitialPass123!"),
                    role="admin",
                    is_active=True,
                    created_at=datetime.now(timezone.utc),
                )
            )
            await setup_session.commit()

        # Simulate audit failure during password change -> password must stay unchanged
        async with _postgres_session() as tx_session:
            auth_service = AuthService(tx_session)
            user = await tx_session.get(User, user_id)
            assert user is not None
            with patch(
                "app.services.auth_service.record_audit_log",
                new=AsyncMock(side_effect=RuntimeError("Auth audit failure")),
            ):
                try:
                    await auth_service.change_password(
                        user=user,
                        current_password="InitialPass123!",
                        new_password="NewPassword456!",
                    )
                    assert False, "Expected RuntimeError"
                except RuntimeError:
                    pass

        # Confirm original password still logs in and creates exactly 1 auth.login audit row
        async with _postgres_session() as login_session:
            auth_service = AuthService(login_session)
            token_res, _ = await auth_service.login(username, "InitialPass123!")
            assert token_res.user.username == username

        async with _postgres_session() as verify_session:
            auth_audits = (
                await verify_session.execute(
                    select(AuditLog).where(AuditLog.user_id == user_id)
                )
            ).scalars().all()
            assert [a.action for a in auth_audits] == ["auth.login"]

        # Verify DNS route commits audit on success and rolls back cleanly on audit failure
        async def override_db():
            async with _postgres_session() as s:
                yield s

        fake_dns = FakeDNSProvider()
        app.dependency_overrides[get_dns_provider] = lambda: fake_dns
        app.dependency_overrides[get_db_session] = override_db
        token = create_access_token(
            user_id=str(user_id), username=username, role="admin"
        )
        headers = {"Authorization": f"Bearer {token}"}

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            ok_dns = await client.post("/api/v1/dns/enable", headers=headers)
            assert ok_dns.status_code == 200

            with patch(
                "app.api.v1.dns.record_audit_log",
                new=AsyncMock(side_effect=RuntimeError("DNS audit failure")),
            ):
                fail_dns = await client.post("/api/v1/dns/enable", headers=headers)
            assert fail_dns.status_code == 500

        async with _postgres_session() as verify_session:
            dns_audits = (
                await verify_session.execute(
                    select(AuditLog).where(
                        AuditLog.user_id == user_id,
                        AuditLog.action == "dns.enable",
                    )
                )
            ).scalars().all()
            assert len(dns_audits) == 1
    finally:
        app.dependency_overrides.clear()
        async with _postgres_session() as cleanup_session:
            await cleanup_session.execute(
                delete(AuditLog).where(AuditLog.user_id == user_id)
            )
            user_row = await cleanup_session.get(User, user_id)
            if user_row is not None:
                await cleanup_session.delete(user_row)
            await cleanup_session.commit()


async def test_failed_audit_rolls_back_ip_deactivation() -> None:
    """
    Verify failed audit insertion during DELETE /api/v1/devices/{id}/ips/{ip}
    returns HTTP 500, preserves is_active=True and prior last_seen_at, writes
    no deactivation audit entry, and rolls back the transaction completely.
    """
    admin_id = uuid.uuid4()
    admin_username = f"ip_tx_{admin_id.hex[:8]}"
    device_id: uuid.UUID | None = None

    try:
        async with _postgres_session() as setup_session:
            setup_session.add(
                User(
                    id=admin_id,
                    username=admin_username,
                    password_hash=hash_password("IpTxPass123!"),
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
            reg = await client.post(
                "/api/v1/devices",
                headers=headers,
                json={
                    "name": "IP Deactivate Rollback Device",
                    "ips": [{"ip_address": "192.168.99.30", "is_primary": True}],
                },
            )
            assert reg.status_code == 201
            device_id = uuid.UUID(reg.json()["id"])

            async with _postgres_session() as baseline_session:
                baseline_device = await baseline_session.get(Device, device_id)
                assert baseline_device is not None
                previous_updated_at = baseline_device.updated_at
                previous_last_seen_at = baseline_device.ips[0].last_seen_at

            # Advance wall clock slightly so an uncommitted/rolled-back timestamp check is conclusive
            await asyncio.sleep(0.05)

            with patch(
                "app.api.v1.devices.record_audit_log",
                new=AsyncMock(side_effect=RuntimeError("Simulated audit ip_deactivate failure")),
            ):
                fail_deact = await client.delete(
                    f"/api/v1/devices/{device_id}/ips/192.168.99.30",
                    headers=headers,
                )

            assert fail_deact.status_code == 500
            assert "Simulated audit ip_deactivate failure" not in fail_deact.text

        async with _postgres_session() as verify_session:
            persisted_device = await verify_session.get(Device, device_id)
            assert persisted_device is not None
            assert persisted_device.updated_at == previous_updated_at

            ip_rows = (
                await verify_session.execute(
                    select(DeviceIP).where(DeviceIP.device_id == device_id)
                )
            ).scalars().all()
            assert len(ip_rows) == 1
            assert ip_rows[0].is_active is True
            assert ip_rows[0].is_primary is True
            assert ip_rows[0].expires_at is None
            assert ip_rows[0].last_seen_at == previous_last_seen_at

            audits = (
                await verify_session.execute(
                    select(AuditLog).where(AuditLog.user_id == admin_id)
                )
            ).scalars().all()
            assert [a.action for a in audits] == ["device.register"]
    finally:
        app.dependency_overrides.clear()
        async with _postgres_session() as cleanup_session:
            if device_id is not None:
                row = await cleanup_session.get(Device, device_id)
                if row is not None:
                    await cleanup_session.delete(row)
            await cleanup_session.execute(
                delete(AuditLog).where(AuditLog.user_id == admin_id)
            )
            user_row = await cleanup_session.get(User, admin_id)
            if user_row is not None:
                await cleanup_session.delete(user_row)
            await cleanup_session.commit()
