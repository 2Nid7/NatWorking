"""
Central API v1 router that combines all feature routers under `/api/v1`.
"""

from fastapi import APIRouter
from app.api.v1 import health

# Master router for version 1 of the LANShield REST API
api_v1_router = APIRouter(prefix="/api/v1")

# Register the health-check module (additional feature routers attach here in later phases)
api_v1_router.include_router(health.router)
