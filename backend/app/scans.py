"""Guardado temporal de los archivos y fila de escaneo."""

import asyncio
import hashlib
import logging
import tempfile
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import BinaryIO

from app.detail import Detail, build_detail
from app.virustotal import VirusTotalClient, VirusTotalError

MAX_FILE_SIZE = 650 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024
# Fuera del proyecto, para que OneDrive no sincronice archivos sospechosos.
TEMP_DIR = Path(tempfile.gettempdir()) / "filescanner"

logger = logging.getLogger("uvicorn.error")


class Status(StrEnum):
    WAITING = "en_espera"
    SCANNING = "escaneando"
    CLEAN = "limpio"
    SUSPICIOUS = "sospechoso"
    MALICIOUS = "malicioso"
    ERROR = "error"


@dataclass
class Scan:
    name: str
    sha256: str
    path: Path  # temporal: se borra al terminar o al quitarlo de la fila
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    status: Status = Status.WAITING
    detected: int | None = None
    total: int | None = None
    error: str | None = None
    detail: Detail | None = None

    def finish(self, stats: dict, detail: Detail) -> None:
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        self.detected = malicious + suspicious
        self.total = count_engines(stats)
        self.detail = detail
        if malicious > 0:
            self.status = Status.MALICIOUS
        elif suspicious > 0:
            self.status = Status.SUSPICIOUS
        else:
            self.status = Status.CLEAN


def count_engines(stats: dict) -> int:
    # Los motores que fallaron o no soportan el tipo de archivo no cuentan.
    total = sum(stats.get(key, 0) for key in ("malicious", "suspicious", "undetected", "harmless"))
    if total == 0:
        raise VirusTotalError("Ningún motor pudo analizar el archivo")
    return total


class FileTooLarge(Exception):
    pass


def prepare_temp_dir() -> None:
    """Crea la carpeta temporal y borra restos de un cierre abrupto."""
    TEMP_DIR.mkdir(parents=True, exist_ok=True)
    for path in TEMP_DIR.glob("*.bin"):
        delete_file(path)


def delete_file(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        logger.exception("No se pudo borrar el archivo temporal %s", path)


def save_file(source: BinaryIO) -> tuple[Path, str]:
    """Copia por partes a un temporal con nombre generado y calcula el SHA-256."""
    path = TEMP_DIR / f"{uuid.uuid4().hex}.bin"
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("xb") as target:
            while chunk := source.read(CHUNK_SIZE):
                size += len(chunk)
                if size > MAX_FILE_SIZE:
                    raise FileTooLarge
                digest.update(chunk)
                target.write(chunk)
    except BaseException:
        delete_file(path)
        raise
    return path, digest.hexdigest()


async def fetch_detail(sha256: str, analysis: dict, client: VirusTotalClient) -> Detail:
    """Detalle de un archivo nuevo. Si falla la petición, queda solo lo que trajo el análisis."""
    known = {"last_analysis_results": analysis.get("results"), "last_analysis_date": analysis.get("date")}
    try:
        attributes = await client.get_attributes(sha256)
        return build_detail(sha256, known | {key: value for key, value in attributes.items() if value})
    except VirusTotalError as error:
        logger.warning("Sin detalle completo para %s: %s", sha256, error)
    except Exception:
        logger.exception("Sin detalle completo para %s", sha256)
    return build_detail(sha256, known)


async def run_scan(scan: Scan, client: VirusTotalClient) -> None:
    try:
        scan.status = Status.SCANNING
        report = await client.find_report(scan.sha256)
        if report is not None:
            stats = report["last_analysis_stats"]
            detail = build_detail(scan.sha256, report)
        else:
            analysis = await client.wait_for_analysis(await client.upload(scan.path))
            stats = analysis["stats"]
            count_engines(stats)  # si nadie lo analizó, no hace falta pedir el detalle
            detail = await fetch_detail(scan.sha256, analysis, client)
        scan.finish(stats, detail)
    except VirusTotalError as error:
        scan.status = Status.ERROR
        scan.error = str(error)
    except Exception:
        logger.exception("Falló el escaneo %s", scan.id)
        scan.status = Status.ERROR
        scan.error = "Error inesperado al escanear el archivo"
    finally:
        delete_file(scan.path)


class ScanInProgress(Exception):
    pass


class ScanQueue:
    """Fila en memoria: se pierde al reiniciar. `run` escanea de a uno, por orden de llegada."""

    def __init__(self, client: VirusTotalClient | None):
        self.client = client
        self._scans: dict[str, Scan] = {}  # el dict conserva el orden de llegada
        self._added = asyncio.Event()

    def add(self, scan: Scan) -> None:
        self._scans[scan.id] = scan
        self._added.set()

    def get(self, scan_id: str) -> Scan | None:
        return self._scans.get(scan_id)

    def all(self) -> list[Scan]:
        return list(self._scans.values())

    def positions(self) -> dict[str, int]:
        """Lugar de cada archivo en espera; el 1 es el próximo."""
        return {scan.id: place for place, scan in enumerate(self._waiting(), start=1)}

    def remove(self, scan: Scan) -> None:
        if scan.status is Status.SCANNING:
            raise ScanInProgress
        del self._scans[scan.id]
        delete_file(scan.path)

    async def run(self) -> None:
        while True:
            scan = next(iter(self._waiting()), None)
            if scan is None:
                self._added.clear()
                await self._added.wait()
            else:
                await run_scan(scan, self.client)

    def discard_files(self) -> None:
        for scan in self._scans.values():
            delete_file(scan.path)

    def _waiting(self) -> list[Scan]:
        return [scan for scan in self._scans.values() if scan.status is Status.WAITING]
