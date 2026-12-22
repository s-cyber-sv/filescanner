"""Cliente mínimo de la API v3 de VirusTotal."""

import asyncio
import time
from collections import deque
from collections.abc import Awaitable, Callable
from pathlib import Path

import httpx

API_URL = "https://www.virustotal.com/api/v3"
DIRECT_UPLOAD_LIMIT = 32 * 1024 * 1024  # por encima hay que pedir una URL de subida

REQUESTS_PER_PERIOD = 4
PERIOD = 60.0
RETRY_WAIT = 60.0  # espera ante un 429 si no viene Retry-After
MAX_RETRIES = 5  # un 429 también puede ser la cuota diaria: no reintentar para siempre
POLL_INTERVAL = 15.0
ANALYSIS_TIMEOUT = 10 * 60.0


class VirusTotalError(Exception):
    """Error con un mensaje apto para mostrarle al usuario."""


class TemporaryError(VirusTotalError):
    """Falla de red o del servidor: puede andar en el próximo intento."""


class RateLimited(VirusTotalError):
    def __init__(self, retry_after: float):
        super().__init__("Límite de VirusTotal alcanzado")
        self.retry_after = retry_after


class RateLimiter:
    """Permite como máximo `limit` peticiones en cualquier ventana de `period` segundos."""

    def __init__(self, limit=REQUESTS_PER_PERIOD, period=PERIOD, clock=time.monotonic, sleep=asyncio.sleep):
        self._period = period
        self._clock = clock
        self._sleep = sleep
        self._sent: deque[float] = deque(maxlen=limit)
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            if len(self._sent) == self._sent.maxlen:
                while (wait := self._sent[0] + self._period - self._clock()) > 0:
                    await self._sleep(wait)
            self._sent.append(self._clock())


class VirusTotalClient:
    def __init__(self, api_key: str, limiter: RateLimiter, transport: httpx.AsyncBaseTransport | None = None):
        self._limiter = limiter
        self._http = httpx.AsyncClient(
            headers={"x-apikey": api_key},
            timeout=httpx.Timeout(60, read=300),
            transport=transport,
        )

    async def close(self) -> None:
        await self._http.aclose()

    async def find_report(self, sha256: str) -> dict | None:
        """Atributos del archivo, o None si no hay resultados previos."""
        response = await self._retrying(lambda: self._send("GET", f"{API_URL}/files/{sha256}", allow_404=True))
        if response.status_code == 404:
            return None
        attributes = response.json()["data"]["attributes"]
        stats = attributes.get("last_analysis_stats") or {}
        return attributes if any(stats.values()) else None

    async def get_attributes(self, sha256: str) -> dict:
        """Atributos de un archivo recién analizado, en una única petición sin reintentos."""
        response = await self._send("GET", f"{API_URL}/files/{sha256}")
        return response.json()["data"]["attributes"]

    async def upload(self, path: Path) -> str:
        """Sube el archivo y devuelve el id del análisis."""

        async def attempt() -> httpx.Response:
            url = f"{API_URL}/files"
            if path.stat().st_size > DIRECT_UPLOAD_LIMIT:
                # La URL sirve una sola vez: cada reintento pide una nueva.
                response = await self._send("GET", f"{API_URL}/files/upload_url")
                url = httpx.URL(response.json()["data"]).copy_with(scheme="https")
            return await self._send("POST", url, path)

        return (await self._retrying(attempt)).json()["data"]["id"]

    async def wait_for_analysis(self, analysis_id: str) -> dict:
        """Consulta el análisis hasta que termina y devuelve sus atributos."""
        try:
            async with asyncio.timeout(ANALYSIS_TIMEOUT):
                while True:
                    await asyncio.sleep(POLL_INTERVAL)
                    try:
                        response = await self._retrying(
                            lambda: self._send("GET", f"{API_URL}/analyses/{analysis_id}")
                        )
                    except TemporaryError:
                        continue
                    attributes = response.json()["data"]["attributes"]
                    if attributes["status"] == "completed":
                        return attributes
        except TimeoutError:
            raise VirusTotalError("El análisis no terminó dentro de los 10 minutos") from None

    async def _retrying(self, attempt: Callable[[], Awaitable[httpx.Response]]) -> httpx.Response:
        """Ejecuta `attempt` y, si VirusTotal responde 429, espera y reintenta."""
        for _ in range(MAX_RETRIES):
            try:
                return await attempt()
            except RateLimited as error:
                await asyncio.sleep(error.retry_after)
        return await attempt()

    async def _send(self, method: str, url: str | httpx.URL, path: Path | None = None, allow_404=False) -> httpx.Response:
        """Única salida hacia VirusTotal: toda petición pasa por el limitador."""
        await self._limiter.acquire()
        try:
            if path is None:
                response = await self._http.request(method, url)
            else:
                with path.open("rb") as file:
                    # Va el nombre generado, no el original.
                    response = await self._http.request(method, url, files={"file": (path.name, file)})
        except httpx.TransportError as error:
            raise TemporaryError("No se pudo conectar con VirusTotal") from error

        status = response.status_code
        if status == 429:
            retry_after = response.headers.get("retry-after", "")
            raise RateLimited(float(retry_after) if retry_after.isdecimal() else RETRY_WAIT)
        if status in (401, 403):
            raise VirusTotalError("VirusTotal rechazó la clave de API")
        if status >= 500:
            raise TemporaryError(f"VirusTotal no está disponible (código {status})")
        if not response.is_success and not (allow_404 and status == 404):
            raise VirusTotalError(f"VirusTotal respondió con un error (código {status})")
        return response
