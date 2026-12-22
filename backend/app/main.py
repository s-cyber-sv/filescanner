import asyncio
import os
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app import scans
from app.detail import Detail
from app.scans import Scan, ScanInProgress, ScanQueue, Status
from app.virustotal import RateLimiter, VirusTotalClient

TOO_LARGE = "El archivo supera los 650 MB"
MULTIPART_OVERHEAD = 1024 * 1024  # margen para los encabezados del formulario


class BodyLimit:
    """Corta el pedido apenas se pasa del máximo, antes de que llene el disco."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        limit = scans.MAX_FILE_SIZE + MULTIPART_OVERHEAD
        length = dict(scope["headers"]).get(b"content-length", b"")
        if length.isdigit() and int(length) > limit:
            return await JSONResponse({"detail": TOO_LARGE}, 413)(scope, receive, send)

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > limit:
                raise HTTPException(413, TOO_LARGE)
            return message

        await self.app(scope, limited_receive, send)


@asynccontextmanager
async def lifespan(app: FastAPI):
    load_dotenv(Path(__file__).parent.parent / ".env")
    api_key = os.getenv("VT_API_KEY", "").strip()
    scans.prepare_temp_dir()

    client = VirusTotalClient(api_key, RateLimiter()) if api_key else None
    app.state.queue = queue = ScanQueue(client)
    worker = asyncio.create_task(queue.run())
    yield
    worker.cancel()
    await asyncio.gather(worker, return_exceptions=True)
    queue.discard_files()
    if client:
        await client.close()


app = FastAPI(title="File Scanner", lifespan=lifespan)
app.add_middleware(BodyLimit)


class ScanCreated(BaseModel):
    id: str


class ScanResult(BaseModel):
    id: str
    nombre: str
    sha256: str
    estado: Status
    detectados: int | None
    total: int | None
    posicion: int | None  # solo si está en espera
    error: str | None


class ScanWithDetail(ScanResult):
    detalle: Detail | None  # null hasta que termina, o si terminó en error


def to_result(scan: Scan, positions: dict[str, int]) -> ScanResult:
    return ScanResult(
        id=scan.id,
        nombre=scan.name,
        sha256=scan.sha256,
        estado=scan.status,
        detectados=scan.detected,
        total=scan.total,
        posicion=positions.get(scan.id),
        error=scan.error,
    )


def find_scan(scan_id: str) -> Scan:
    scan = app.state.queue.get(scan_id)
    if scan is None:
        raise HTTPException(404, "No existe ese escaneo")
    return scan


@app.post("/api/scan", status_code=202)
async def create_scan(file: UploadFile) -> ScanCreated:
    queue = app.state.queue
    if queue.client is None:
        raise HTTPException(503, "Falta configurar VT_API_KEY en backend/.env")
    try:
        path, sha256 = await run_in_threadpool(scans.save_file, file.file)
    except scans.FileTooLarge:
        raise HTTPException(413, TOO_LARGE) from None

    scan = Scan(name=file.filename, sha256=sha256, path=path)
    queue.add(scan)
    return ScanCreated(id=scan.id)


@app.get("/api/scans")
async def list_scans() -> list[ScanResult]:
    positions = app.state.queue.positions()
    return [to_result(scan, positions) for scan in app.state.queue.all()]


@app.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str) -> ScanWithDetail:
    scan = find_scan(scan_id)
    result = to_result(scan, app.state.queue.positions())
    return ScanWithDetail(**result.model_dump(), detalle=scan.detail)


@app.delete("/api/scan/{scan_id}", status_code=204)
async def delete_scan(scan_id: str) -> None:
    try:
        app.state.queue.remove(find_scan(scan_id))
    except ScanInProgress:
        raise HTTPException(409, "El archivo se está escaneando") from None
