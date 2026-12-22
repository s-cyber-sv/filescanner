"""Pruebas con VirusTotal simulado: no salen peticiones reales.

Correr desde backend/:  .venv\\Scripts\\python -m unittest
"""

import asyncio
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from app import scans, virustotal
from app.main import app, lifespan
from app.virustotal import RateLimiter, VirusTotalClient

KEY = "clave-de-prueba"
real_sleep = asyncio.sleep  # una prueba reemplaza asyncio.sleep
CLEAN = {"malicious": 0, "suspicious": 0, "undetected": 60, "harmless": 0, "timeout": 2, "type-unsupported": 9}


def reply(status=200, data=None, headers=None):
    return httpx.Response(status, json={"data": data}, headers=headers)


def report(stats, **attributes):
    return reply(data={"attributes": {"last_analysis_stats": stats, **attributes}})


def analysis(status, stats=None, **attributes):
    return reply(data={"attributes": {"status": status, "stats": stats or {}, **attributes}})


ENGINES = {
    "Uno": {"category": "malicious", "engine_name": "Uno", "result": "Trojan.X"},
    "Dos": {"category": "undetected", "engine_name": "Dos", "result": None},
    "Tres": {"category": "suspicious", "engine_name": "Tres", "result": None},
}
UPLOADED = reply(data={"type": "analysis", "id": "an1"})


class ScanTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.temp = Path(folder.name)
        for target, name, value in [
            (scans, "TEMP_DIR", self.temp),
            (virustotal, "RETRY_WAIT", 0.01),
            (virustotal, "POLL_INTERVAL", 0.01),
        ]:
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        env = patch.dict(os.environ, {"VT_API_KEY": KEY})
        env.start()
        self.addCleanup(env.stop)
        # Las pruebas nunca leen el .env real.
        dotenv = patch("app.main.load_dotenv")
        dotenv.start()
        self.addCleanup(dotenv.stop)

        await self.enterAsyncContext(lifespan(app))
        self.calls = []
        self.replies = []
        self.queue = app.state.queue
        await self.queue.client.close()
        self.queue.client = VirusTotalClient(KEY, RateLimiter(limit=1000), httpx.MockTransport(self.virustotal))
        self.http = await self.enterAsyncContext(
            httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://test")
        )

    async def virustotal(self, request):
        """Responde en orden; la última respuesta se repite."""
        body = await request.aread()
        self.assertEqual(request.headers["x-apikey"], KEY)
        self.calls.append((request.method, str(request.url).replace(virustotal.API_URL, ""), body))
        answer = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(answer, Exception):
            raise answer
        # Copia: una Response no se puede enviar dos veces.
        return httpx.Response(answer.status_code, content=answer.content, headers=answer.headers)

    async def post(self, name, content):
        response = await self.http.post("/api/scan", files={"file": (name, content)})
        self.assertEqual(response.status_code, 202, response.text)
        return response.json()["id"]

    async def list(self):
        return (await self.http.get("/api/scans")).json()

    async def until(self, condition):
        async with asyncio.timeout(20):
            while not condition(await self.list()):
                await real_sleep(0.005)

    async def until_done(self):
        await self.until(lambda all: not any(s["estado"] in ("en_espera", "escaneando") for s in all))

    async def scan(self, *replies, content=b"hola"):
        self.replies = list(replies)
        scan_id = await self.post("mi archivo.pdf", content)
        await self.until_done()
        result = await self.http.get(f"/api/scan/{scan_id}")
        self.assertNotIn(KEY, result.text)
        self.assertEqual(list(self.temp.iterdir()), [], "quedó un archivo temporal")
        return result.json()

    def paths(self):
        return [(method, path) for method, path, _ in self.calls]

    async def test_known_file_is_not_uploaded(self):
        result = await self.scan(report({**CLEAN, "malicious": 3, "suspicious": 1}))
        sha256 = hashlib.sha256(b"hola").hexdigest()
        self.assertEqual(self.paths(), [("GET", f"/files/{sha256}")])
        self.assertEqual(result["nombre"], "mi archivo.pdf")
        self.assertEqual(result["sha256"], sha256)
        self.assertEqual((result["estado"], result["detectados"], result["total"]), ("malicioso", 4, 64))

    async def test_suspicious_and_clean(self):
        result = await self.scan(report({**CLEAN, "suspicious": 2}))
        self.assertEqual((result["estado"], result["detectados"], result["total"]), ("sospechoso", 2, 62))
        result = await self.scan(report(CLEAN))
        self.assertEqual((result["estado"], result["detectados"], result["total"]), ("limpio", 0, 60))

    async def test_unknown_file_is_uploaded_and_polled(self):
        result = await self.scan(
            reply(404), UPLOADED, analysis("queued"), reply(503), httpx.ConnectError("x"),
            analysis("in-progress", {"malicious": 1}), analysis("completed", CLEAN),
        )
        sha256 = hashlib.sha256(b"hola").hexdigest()
        self.assertEqual(
            self.paths()[1:], [("POST", "/files")] + [("GET", "/analyses/an1")] * 5 + [("GET", f"/files/{sha256}")]
        )
        self.assertIn(b'name="file"', self.calls[1][2])
        self.assertIn(b"hola", self.calls[1][2])
        self.assertNotIn(b"mi archivo", self.calls[1][2])
        self.assertEqual(result["estado"], "limpio")

    async def test_detail_of_known_file(self):
        result = await self.scan(report(
            {**CLEAN, "malicious": 1, "suspicious": 1},
            last_analysis_results=ENGINES,
            last_analysis_date=1700000000,
            type_description="PDF",
            popular_threat_classification={"suggested_threat_label": "trojan.x"},
        ))
        sha256 = hashlib.sha256(b"hola").hexdigest()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(result["detalle"], {
            "motores": [
                {"motor": "Uno", "categoria": "malicious", "deteccion": "Trojan.X"},
                {"motor": "Tres", "categoria": "suspicious", "deteccion": None},
            ],
            "amenaza": "trojan.x",
            "tipo_real": "PDF",
            "ultimo_analisis": "2023-11-14T22:13:20Z",
            "sha256": sha256,
            "enlace": f"https://www.virustotal.com/gui/file/{sha256}",
        })
        self.assertNotIn("detalle", (await self.list())[0])

    async def test_detail_of_new_clean_file(self):
        result = await self.scan(
            reply(404), UPLOADED, analysis("completed", CLEAN),
            report(CLEAN, last_analysis_results={"Dos": ENGINES["Dos"]}, last_analysis_date=1700000000,
                   type_description="Text"),
        )
        self.assertEqual(len(self.calls), 4)
        self.assertEqual((result["estado"], result["detectados"], result["total"]), ("limpio", 0, 60))
        detail = result["detalle"]
        self.assertEqual((detail["motores"], detail["amenaza"], detail["tipo_real"]), ([], None, "Text"))

    async def test_last_request_failure_keeps_result(self):
        stats = {**CLEAN, "malicious": 1}
        for failure in (reply(429), reply(500), reply(404), httpx.ConnectError("x"), httpx.Response(200, text="?")):
            with self.subTest(failure), patch.object(scans, "logger"):
                self.calls.clear()
                result = await self.scan(
                    reply(404), UPLOADED, analysis("completed", stats, results=ENGINES, date=1700000000), failure
                )
                self.assertEqual(len(self.calls), 4)  # un único intento
                self.assertEqual(
                    (result["estado"], result["detectados"], result["total"], result["error"]),
                    ("malicioso", 1, 61, None),
                )
                detail = result["detalle"]
                self.assertEqual([engine["motor"] for engine in detail["motores"]], ["Uno", "Tres"])
                self.assertEqual((detail["amenaza"], detail["tipo_real"]), (None, None))
                self.assertEqual(detail["ultimo_analisis"], "2023-11-14T22:13:20Z")

    async def test_known_file_without_results_is_uploaded(self):
        result = await self.scan(report({}), UPLOADED, analysis("completed", CLEAN))
        self.assertIn(("POST", "/files"), self.paths())
        self.assertEqual(result["estado"], "limpio")

    async def test_upload_url_only_above_32_mb(self):
        limit = 32 * 1024 * 1024
        await self.scan(reply(404), UPLOADED, analysis("completed", CLEAN), content=b"a" * limit)
        self.assertEqual(self.paths()[1], ("POST", "/files"))

        self.calls.clear()
        first, second = (reply(data=f"http://www.virustotal.com/_ah/upload/{n}/") for n in (1, 2))
        await self.scan(
            reply(404), first, reply(429), second, UPLOADED, analysis("completed", CLEAN), content=b"a" * (limit + 1)
        )
        # Ante un 429 pide otra URL, porque cada una sirve una sola vez.
        self.assertEqual(self.paths()[1:5], [
            ("GET", "/files/upload_url"), ("POST", "https://www.virustotal.com/_ah/upload/1/"),
            ("GET", "/files/upload_url"), ("POST", "https://www.virustotal.com/_ah/upload/2/"),
        ])

    async def test_429_waits_and_retries(self):
        waits = []

        async def sleep(seconds):
            waits.append(seconds)
            await real_sleep(0)

        with patch.object(virustotal.asyncio, "sleep", sleep):
            result = await self.scan(reply(429, headers={"retry-after": "7"}), reply(429), report(CLEAN))
        self.assertEqual(waits, [7.0, 0.01])
        self.assertEqual(result["estado"], "limpio")

    async def test_permanent_429_ends_in_error(self):
        result = await self.scan(reply(429))
        self.assertEqual((result["estado"], result["error"]), ("error", "Límite de VirusTotal alcanzado"))
        self.assertEqual(len(self.calls), virustotal.MAX_RETRIES + 1)

    async def test_errors(self):
        for replies in ([reply(401)], [httpx.ConnectError("x")], [httpx.Response(200, text="no es json")],
                        [reply(404), reply(400)], [report({"timeout": 5}), UPLOADED, analysis("completed", {"timeout": 5})]):
            with self.subTest(replies), patch.object(scans.logger, "exception"):
                result = await self.scan(*replies)
                self.assertEqual(result["estado"], "error")
                self.assertTrue(result["error"])

    async def test_analysis_timeout(self):
        with patch.object(virustotal, "ANALYSIS_TIMEOUT", 0.1):
            result = await self.scan(reply(404), UPLOADED, analysis("queued"))
        self.assertEqual(result["estado"], "error")
        self.assertIn("10 minutos", result["error"])

    async def test_too_large(self):
        async def chunked():
            yield b'--x\r\nContent-Disposition: form-data; name="file"; filename="a"\r\n\r\n'
            for _ in range(40):
                yield b"a" * 50_000
            yield b"\r\n--x--\r\n"

        with patch.object(scans, "MAX_FILE_SIZE", 100):
            for size in (101, 2_000_000):  # corta al copiar / por Content-Length
                response = await self.http.post("/api/scan", files={"file": ("a", b"a" * size)})
                self.assertEqual(response.status_code, 413)
            response = await self.http.post(
                "/api/scan", content=chunked(), headers={"content-type": "multipart/form-data; boundary=x"}
            )
            self.assertEqual(response.status_code, 413)
            self.assertEqual(list(self.temp.iterdir()), [])
            await self.scan(report(CLEAN), content=b"a" * 100)

    async def test_queue_of_20_with_one_error(self):
        contents = [f"archivo {n}".encode() for n in range(20)]
        by_hash = {hashlib.sha256(content).hexdigest(): n for n, content in enumerate(contents)}
        order = []
        gate = asyncio.Event()

        async def answer(request):
            """Todos son desconocidos; al subir el 7, VirusTotal lo rechaza."""
            path = request.url.path.removeprefix("/api/v3")
            body = await request.aread()
            running = [s for s in await self.list() if s["estado"] == "escaneando"]
            self.assertEqual(len(running), 1)
            if path.startswith("/files/"):
                await gate.wait()
                n = by_hash[path.removeprefix("/files/")]
                if n in order:  # la última petición, para el detalle
                    return report({**CLEAN, "malicious": 3})
                order.append(n)
                return reply(404)
            if path == "/files":
                return reply(400) if b"archivo 7\r\n" in body else UPLOADED
            return analysis("completed", {**CLEAN, "malicious": 3})

        await self.queue.client.close()
        self.queue.client = VirusTotalClient(KEY, RateLimiter(limit=1000), httpx.MockTransport(answer))
        ids = [await self.post(f"{n}.txt", content) for n, content in enumerate(contents)]
        await self.until(lambda all: all[0]["estado"] == "escaneando")
        waiting = await self.list()
        self.assertEqual([s["id"] for s in waiting], ids)
        self.assertEqual([s["posicion"] for s in waiting], [None, *range(1, 20)])
        self.assertEqual({s["estado"] for s in waiting[1:]}, {"en_espera"})

        gate.set()
        await self.until_done()
        self.assertEqual(order, list(range(20)))
        for n, result in enumerate(await self.list()):
            self.assertIsNone(result["posicion"])
            if n == 7:
                self.assertEqual(result["estado"], "error")
                self.assertTrue(result["error"])
            else:
                self.assertEqual((result["estado"], result["detectados"], result["total"]), ("malicioso", 3, 63))
        self.assertEqual(list(self.temp.iterdir()), [])

    async def test_queue_continues_after_permanent_429(self):
        self.replies = [reply(429)] * (virustotal.MAX_RETRIES + 1) + [report(CLEAN)]
        await self.post("a", b"a")
        await self.post("b", b"b")
        await self.until_done()
        self.assertEqual([s["estado"] for s in await self.list()], ["error", "limpio"])

    async def test_delete(self):
        self.replies = [reply(404), UPLOADED, analysis("queued")]
        running, second, third = [await self.post(name, name.encode()) for name in "abc"]
        await self.until(lambda all: all[0]["estado"] == "escaneando")
        self.assertEqual(len(list(self.temp.iterdir())), 3)

        self.assertEqual((await self.http.delete(f"/api/scan/{running}")).status_code, 409)
        self.assertEqual((await self.http.delete(f"/api/scan/{second}")).status_code, 204)
        self.assertEqual((await self.http.delete(f"/api/scan/{second}")).status_code, 404)
        self.assertEqual(len(list(self.temp.iterdir())), 2)
        self.assertEqual([(s["id"], s["posicion"]) for s in await self.list()], [(running, None), (third, 1)])

        self.replies = [analysis("completed", CLEAN), report(CLEAN)]
        await self.until_done()
        self.assertEqual((await self.http.delete(f"/api/scan/{running}")).status_code, 204)
        self.assertEqual([s["id"] for s in await self.list()], [third])

    async def test_shutdown_deletes_files(self):
        self.replies = [reply(404), UPLOADED, analysis("queued")]
        async with lifespan(app):
            queue = app.state.queue
            await queue.client.close()
            queue.client = VirusTotalClient(KEY, RateLimiter(limit=1000), httpx.MockTransport(self.virustotal))
            await self.post("a", b"a")
            await self.post("b", b"b")
            await self.until(lambda all: all[0]["estado"] == "escaneando")
        self.assertEqual(list(self.temp.iterdir()), [])

    async def test_missing_key_and_unknown_id(self):
        self.assertEqual((await self.http.get("/api/scan/nada")).status_code, 404)
        with patch.object(self.queue, "client", None):
            response = await self.http.post("/api/scan", files={"file": ("a", b"a")})
        self.assertEqual(response.status_code, 503)


class RateLimiterTest(unittest.IsolatedAsyncioTestCase):
    async def test_never_more_than_4_per_minute(self):
        now = 0.0

        async def sleep(seconds):
            nonlocal now
            now += seconds

        limiter = RateLimiter(clock=lambda: now, sleep=sleep)
        times = []

        async def request():
            await limiter.acquire()
            times.append(now)

        await asyncio.gather(*(request() for _ in range(10)))
        self.assertEqual(times, [0] * 4 + [60] * 4 + [120] * 2)


if __name__ == "__main__":
    unittest.main()
