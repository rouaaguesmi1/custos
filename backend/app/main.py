import asyncio
from contextlib import asynccontextmanager

from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from app.api import events, investigations, operations, sources
from app.config import get_settings
from app.database import SessionLocal, init_db
from app.intel.knowledge import seed_indicators
from app.investigations.service import recover_interrupted
from app.seed import seed
from app.ingest.live import collector
from app.llm.client import warm_up
from app.utils.bus import bus


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    with SessionLocal() as db:
        if get_settings().seed_on_start:
            seed(db)
        else:
            seed_indicators(db)
        recover_interrupted(db)
    bus.loop = asyncio.get_running_loop()
    asyncio.get_running_loop().run_in_executor(None, warm_up)
    collector.restore()
    yield


app = FastAPI(title="CUSTOS API", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=get_settings().origins, allow_methods=["GET", "POST"], allow_headers=["Content-Type"])
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"])
app.include_router(events.router)
app.include_router(investigations.router)
app.include_router(operations.router)
app.include_router(sources.router)


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.websocket("/ws")
async def live(socket: WebSocket):
    origin = socket.headers.get("origin")
    same_origin = origin and origin.split("://", 1)[-1] == socket.headers.get("host")
    if origin and origin not in get_settings().origins and not same_origin:
        await socket.close(code=1008)
        return
    await socket.accept()
    bus.clients.add(socket)
    try:
        while True:
            await socket.receive_text()
    except WebSocketDisconnect:
        bus.clients.discard(socket)


# Serve the built interface (frontend/out) from the same origin, as the desktop app does. Mounted last so /api wins.
if Path(get_settings().web_dir, "index.html").is_file():
    app.mount("/", StaticFiles(directory=get_settings().web_dir, html=True), name="web")
