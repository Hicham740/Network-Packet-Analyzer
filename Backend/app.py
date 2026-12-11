"""FastAPI entrypoint for the Network Packet Analyzer.

Run from the project root with::

    uvicorn app:app --app-dir Backend --host 127.0.0.1 --port 8000 --reload

The existing CLI entrypoint remains ``Backend/main.py``.
"""

from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.routes import router, ws_router
from services.capture_manager import capture_manager


@asynccontextmanager
async def lifespan(_: FastAPI):
    capture_manager.bind_loop(asyncio.get_running_loop())
    capture_manager.start_broadcaster()
    try:
        yield
    finally:
        await capture_manager.shutdown()


app = FastAPI(
    title="Network Packet Analyzer API",
    description=(
        "FastAPI control and streaming layer around the existing Scapy "
        "packet analyzer."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

_origins = [
    origin.strip()
    for origin in os.getenv("NPA_CORS_ORIGINS", "*").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
app.include_router(ws_router)


@app.get("/")
def root() -> dict[str, str]:
    return {
        "application": "Network Packet Analyzer",
        "docs": "/docs",
        "health": "/api/health",
    }
