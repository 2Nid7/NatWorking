"""
Central API v1 router that combines all feature routers under `/api/v1`.
"""

from fastapi import APIRouter
from app.api.v1 import auth, devices, dns, health, network

# Master router for version 1 of the LANShield REST API
api_v1_router = APIRouter(prefix="/api/v1")

# Register feature routers under /api/v1
api_v1_router.include_router(health.router)
api_v1_router.include_router(auth.router)
api_v1_router.include_router(dns.router)
api_v1_router.include_router(devices.router)
api_v1_router.include_router(network.router)
