"""Configuración compartida de pytest para SecureDocs Lite.

Incluye:
- Fixture `app` con base de datos SQLite temporal inicializada y sembrada.
- Fixture `client` de Flask.
- Helper `login_as(client, username)` usando la variable de entorno DEV_FAKE_USER.
- Marcador personalizado `@pytest.mark.caso(id="PXX", objetivo="...")`.
- Hook que genera automáticamente `docs/resultados-pruebas.md` al finalizar pytest.
"""

from __future__ import annotations

import os
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import create_app  # noqa: E402
from app.config import Config  # noqa: E402
from app.db import init_db_from_schema  # noqa: E402
from scripts.seed import seed_database  # noqa: E402

_TEST_RESULTS: list[dict[str, str]] = []


def pytest_configure(config: pytest.Config) -> None:
    """Registra marcadores personalizados para evitar warnings."""
    config.addinivalue_line(
        "markers",
        "caso(id, objetivo): identifica un caso de prueba formal (P01..P11) para el reporte.",
    )


def pytest_sessionstart(session: pytest.Session) -> None:
    """Reinicia la lista de resultados al iniciar la sesión."""
    _TEST_RESULTS.clear()


def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo) -> None:
    """Recolecta el estado final de cada prueba marcada o ejecutada."""
    # Registramos tanto pruebas ejecutadas (phase == "call") como skipped en setup
    if call.when == "call" or (call.when == "setup" and call.excinfo is not None):
        marker = item.get_closest_marker("caso")
        case_id = marker.kwargs.get("id", item.name) if marker else item.name
        objetivo = (
            marker.kwargs.get("objetivo", (item.obj.__doc__ or "").strip().splitlines()[0] if item.obj.__doc__ else "")
            if marker
            else ((item.obj.__doc__ or "").strip().splitlines()[0] if item.obj.__doc__ else "")
        )

        if call.excinfo is None:
            estado = "PASSED"
            resultado = "Prueba aprobada."
        elif call.excinfo.errisinstance(pytest.skip.Exception):
            estado = "SKIPPED"
            resultado = str(call.excinfo.value)
        else:
            estado = "FAILED"
            resultado = f"{call.excinfo.typename}: {call.excinfo.value}"

        _TEST_RESULTS.append(
            {
                "id": str(case_id),
                "objetivo": str(objetivo).replace("|", "\\|"),
                "resultado": str(resultado).replace("|", "\\|").replace("\n", " "),
                "estado": estado,
            }
        )


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Escribe docs/resultados-pruebas.md con la tabla consolidada de resultados."""
    if not _TEST_RESULTS:
        return

    out_path = ROOT_DIR / "docs" / "resultados-pruebas.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = [
        "# Resultados de Pruebas — SecureDocs Lite",
        "",
        f"> Generado automáticamente por `pytest` (`tests/conftest.py`) el {now_utc}.",
        "",
        "| ID | Objetivo | Resultado | Estado |",
        "| --- | --- | --- | --- |",
    ]
    for row in sorted(_TEST_RESULTS, key=lambda r: r["id"]):
        lines.append(
            f"| {row['id']} | {row['objetivo']} | {row['resultado']} | **{row['estado']}** |"
        )
    lines.append("")
    lines.append(
        "> Nota: `P10` (captura de tráfico TLS con Wireshark) es una prueba manual documentada en `docs/modulo-4-firma-https.md`."
    )
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture()
def app(tmp_path: Path):
    """Crea una instancia de Flask con una BD temporal inicializada y sembrada."""
    db_file = tmp_path / "test_securedocs.db"
    keys_dir = tmp_path / "keys"
    storage_dir = tmp_path / "storage"
    keys_dir.mkdir()
    storage_dir.mkdir()

    init_db_from_schema(db_file, Config.SCHEMA_PATH)
    seed_database(db_path=db_file, keys_dir=keys_dir, generate_qr=False)

    flask_app = create_app(
        {
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
            "DATABASE_PATH": str(db_file),
            "KEYS_DIR": str(keys_dir),
            "STORAGE_DIR": str(storage_dir),
        }
    )
    yield flask_app


@pytest.fixture()
def client(app):
    """Cliente de pruebas de Flask."""
    return app.test_client()


@contextmanager
def login_as(client, username: str) -> Iterator[None]:
    """Helper de pruebas que simula sesión usando DEV_FAKE_USER.

    Uso:
        with login_as(client, "admin"):
            resp = client.get("/documents/")
    """
    previous = os.environ.get("DEV_FAKE_USER")
    os.environ["DEV_FAKE_USER"] = username
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("DEV_FAKE_USER", None)
        else:
            os.environ["DEV_FAKE_USER"] = previous
