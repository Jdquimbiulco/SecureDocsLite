"""Simula la alteración de un archivo cifrado para demostrar P05.

Uso:
    python scripts/tamper.py <stored_filename> [--storage-dir DIR] [--offset N]

El script modifica exactamente 1 byte del archivo cifrado en storage/.
Al volver a descargar o verificar la integridad, AES-256-GCM (tag) o el
SHA-256 registrado deben detectar la manipulación.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.config import Config  # noqa: E402


def _resolve_target(storage_dir: Path, stored_filename: str) -> Path:
    """Valida que el archivo quede dentro de storage/ (anti path traversal)."""
    if not stored_filename or Path(stored_filename).name != stored_filename:
        raise ValueError(f"stored_filename inválido: {stored_filename!r}")
    base = storage_dir.resolve()
    target = (base / stored_filename).resolve()
    if target.parent != base:
        raise ValueError("El archivo debe estar directamente dentro de storage/.")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Altera 1 byte de un documento cifrado (demostración de P05)."
    )
    parser.add_argument("stored_filename", help="Nombre del archivo en storage/.")
    parser.add_argument(
        "--storage-dir",
        default=Config.STORAGE_DIR,
        help=f"Directorio de almacenamiento (por defecto {Config.STORAGE_DIR}).",
    )
    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Índice del byte a alterar (por defecto 0).",
    )
    args = parser.parse_args(argv)

    try:
        target = _resolve_target(Path(args.storage_dir), args.stored_filename)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    if not target.is_file():
        print(f"[ERROR] No existe el archivo: {target}", file=sys.stderr)
        return 1

    data = bytearray(target.read_bytes())
    if not data:
        print(f"[ERROR] El archivo está vacío: {target}", file=sys.stderr)
        return 1

    index = args.offset % len(data)
    original_byte = data[index]
    data[index] ^= 0xFF
    target.write_bytes(data)

    print(
        f"[OK] Byte {index} alterado en {target.name}: "
        f"0x{original_byte:02x} -> 0x{data[index]:02x}"
    )
    print("     La descarga y la verificación de integridad deben fallar ahora.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
