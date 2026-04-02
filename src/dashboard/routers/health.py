"""Health check router: unauthenticated endpoint for load balancers and monitoring."""
from fastapi import APIRouter

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict:
    return {"status": "ok"}
