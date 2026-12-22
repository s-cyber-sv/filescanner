"""Detalle de un archivo, armado con los atributos que informa VirusTotal."""

from datetime import UTC, datetime

from pydantic import BaseModel


class Engine(BaseModel):
    motor: str
    categoria: str
    deteccion: str | None


class Detail(BaseModel):
    """Lo que VirusTotal no informó queda en null."""

    motores: list[Engine] | None
    amenaza: str | None
    tipo_real: str | None
    ultimo_analisis: datetime | None
    sha256: str
    enlace: str


def build_detail(sha256: str, attributes: dict) -> Detail:
    results = attributes.get("last_analysis_results")
    date = attributes.get("last_analysis_date")
    return Detail(
        motores=None if results is None else [
            Engine(motor=name, categoria=result["category"], deteccion=result.get("result"))
            for name, result in results.items()
            if result["category"] in ("malicious", "suspicious")
        ],
        amenaza=(attributes.get("popular_threat_classification") or {}).get("suggested_threat_label"),
        tipo_real=attributes.get("type_description"),
        ultimo_analisis=None if date is None else datetime.fromtimestamp(date, UTC),
        sha256=sha256,
        enlace=f"https://www.virustotal.com/gui/file/{sha256}",
    )
