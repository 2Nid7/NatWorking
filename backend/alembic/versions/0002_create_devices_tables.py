"""Create devices and device_ips tables.

Revision ID: 0002_create_devices
Revises: 0001_users_audit
Create Date: 2026-11-28
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0002_create_devices"
down_revision: Union[str, None] = "0001_users_audit"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create `devices` and `device_ips` tables with indexes and constraints."""
    op.create_table(
        "devices",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("mac_address", sa.String(length=17), nullable=True),
        sa.Column(
            "is_randomized_mac",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "device_type",
            sa.String(length=40),
            nullable=False,
            server_default="unknown",
        ),
        sa.Column("operating_system", sa.String(length=80), nullable=True),
        sa.Column("vendor", sa.String(length=120), nullable=True),
        sa.Column(
            "registration_source",
            sa.String(length=40),
            nullable=False,
            server_default="manual",
        ),
        sa.Column(
            "status",
            sa.String(length=24),
            nullable=False,
            server_default="active",
        ),
        sa.Column(
            "filtering_mode",
            sa.String(length=32),
            nullable=False,
            server_default="default",
        ),
        sa.Column("pihole_client_id", sa.Integer(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "device_type IN ('browser_pc','mobile','smart_tv','iot','router','gaming_console','other','unknown')",
            name="ck_devices_device_type",
        ),
        sa.CheckConstraint(
            "registration_source IN ('manual','pihole_network','dhcp_lease','router_api','linux_arp')",
            name="ck_devices_registration_source",
        ),
        sa.CheckConstraint(
            "status IN ('active','inactive','offline','archived')",
            name="ck_devices_status",
        ),
        sa.CheckConstraint(
            "filtering_mode IN ('default','strict','bypass','custom')",
            name="ck_devices_filtering_mode",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_devices_device_type"), "devices", ["device_type"], unique=False)
    op.create_index(op.f("ix_devices_mac_address"), "devices", ["mac_address"], unique=True)
    op.create_index(op.f("ix_devices_name"), "devices", ["name"], unique=False)
    op.create_index(op.f("ix_devices_status"), "devices", ["status"], unique=False)

    op.create_table(
        "device_ips",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("device_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "ip_address",
            sa.String(length=45).with_variant(postgresql.INET(), "postgresql"),
            nullable=False,
        ),
        sa.Column("ip_version", sa.SmallInteger(), nullable=False),
        sa.Column(
            "is_primary",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "source",
            sa.String(length=40),
            nullable=False,
            server_default="manual",
        ),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("ip_version IN (4, 6)", name="ck_device_ips_ip_version"),
        sa.CheckConstraint(
            "source IN ('manual','pihole_network','dhcp_lease','router_api','linux_arp')",
            name="ck_device_ips_source",
        ),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_device_ips_device_id"), "device_ips", ["device_id"], unique=False)
    op.create_index(op.f("ix_device_ips_ip_address"), "device_ips", ["ip_address"], unique=False)
    op.create_index(op.f("ix_device_ips_is_active"), "device_ips", ["is_active"], unique=False)
    op.create_index(
        "uq_device_ips_active_ip",
        "device_ips",
        ["ip_address"],
        unique=True,
        postgresql_where=sa.text("is_active = true"),
    )


def downgrade() -> None:
    """Drop `device_ips` and `devices` tables cleanly."""
    op.drop_index("uq_device_ips_active_ip", table_name="device_ips")
    op.drop_index(op.f("ix_device_ips_is_active"), table_name="device_ips")
    op.drop_index(op.f("ix_device_ips_ip_address"), table_name="device_ips")
    op.drop_index(op.f("ix_device_ips_device_id"), table_name="device_ips")
    op.drop_table("device_ips")

    op.drop_index(op.f("ix_devices_status"), table_name="devices")
    op.drop_index(op.f("ix_devices_name"), table_name="devices")
    op.drop_index(op.f("ix_devices_mac_address"), table_name="devices")
    op.drop_index(op.f("ix_devices_device_type"), table_name="devices")
    op.drop_table("devices")
