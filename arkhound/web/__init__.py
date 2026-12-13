"""ArkHound Cybernetic Observatory web backend (FastAPI + SSE)."""

from arkhound.web.server import create_app, run_server

__all__ = ["create_app", "run_server"]
