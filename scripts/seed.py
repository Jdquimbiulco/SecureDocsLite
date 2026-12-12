"""Siembra datos ficticios de desarrollo en SQLite (idempotente).

Crea:
- 4 usuarios: admin, gerente, empleado1 (Finanzas), empleado2 (TI)
  con contraseña de desarrollo fija, hash Argon2 y secreto TOTP.
  Guarda los códigos QR de cada usuario en keys/qr/<username>.png.
- 3 documentos ficticios SOLO como filas de metadata (sin archivo cifrado real)
  con departamentos distintos, un assigned_manager_id y un registro en document_access
  para que los módulos 3 y 4 puedan probar sin depender del módulo 2.
"""

from __future__ import annotations

import hashlib
import sqlite3
import sys
from pathlib import Path

import pyotp
import qrcode
from argon2 import PasswordHasher

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from app.config import Config  # noqa: E402
from app.db import init_db_from_schema  # noqa: E402

# Contraseña fija exclusivamente para desarrollo local / pruebas académicas.
DEV_PASSWORD = "DevPassword123!"

SEED_USERS = [
    ("admin", "admin", "Administración"),
    ("gerente", "gerente", "Finanzas"),
    ("empleado1", "empleado", "Finanzas"),
    ("empleado2", "empleado", "TI"),
]


def _save_qr(username: str, totp_secret: str, qr_dir: Path) -> Path:
    uri = pyotp.TOTP(totp_secret).provisioning_uri(
        name=username, issuer_name="SecureDocs Lite"
    )
    qr_dir.mkdir(parents=True, exist_ok=True)
    out_path = qr_dir / f"{username}.png"
    img = qrcode.make(uri)
    img.save(out_path)
    return out_path


def seed_database(
    db_path: str | Path | None = None,
    keys_dir: str | Path | None = None,
    generate_qr: bool = True,
) -> None:
    target_db = Path(db_path or Config.DATABASE_PATH)
    target_keys = Path(keys_dir or Config.KEYS_DIR)
    qr_dir = target_keys / "qr"

    if not target_db.exists():
        init_db_from_schema(target_db, Config.SCHEMA_PATH)

    ph = PasswordHasher()
    conn = sqlite3.connect(str(target_db))
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")

        user_ids: dict[str, int] = {}
        for username, role, department in SEED_USERS:
            existing = conn.execute(
                "SELECT id, totp_secret FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if existing is not None:
                user_ids[username] = int(existing["id"])
                totp_secret = existing["totp_secret"]
                print(f"[SKIP] Usuario ya existe: {username} (id={user_ids[username]})")
            else:
                pw_hash = ph.hash(DEV_PASSWORD)
                totp_secret = pyotp.random_base32()
                cur = conn.execute(
                    "INSERT INTO users (username, password_hash, role, department, totp_secret) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (username, pw_hash, role, department, totp_secret),
                )
                user_ids[username] = int(cur.lastrowid)
                print(
                    f"[OK] Usuario creado: {username} (role={role}, dept={department}, id={user_ids[username]})"
                )

            if generate_qr and not (qr_dir / f"{username}.png").exists():
                qr_path = _save_qr(username, totp_secret, qr_dir)
                print(f"[OK] QR TOTP guardado en: {qr_path}")

        # 3 documentos ficticios SOLO de metadata (sin archivo real en storage/)
        seed_docs = [
            {
                "owner_id": user_ids["empleado1"],
                "assigned_manager_id": user_ids["gerente"],
                "department": "Finanzas",
                "classification": "confidencial",
                "original_filename": "presupuesto_2026_demo.pdf",
                "stored_filename": "seed_finanzas_presupuesto.bin",
                "nonce": "000000000000000000000001",
                "sha256": hashlib.sha256(b"seed-doc-finanzas-confidencial").hexdigest(),
            },
            {
                "owner_id": user_ids["empleado2"],
                "assigned_manager_id": None,
                "department": "TI",
                "classification": "interno",
                "original_filename": "arquitectura_red_demo.txt",
                "stored_filename": "seed_ti_arquitectura.bin",
                "nonce": "000000000000000000000002",
                "sha256": hashlib.sha256(b"seed-doc-ti-interno").hexdigest(),
            },
            {
                "owner_id": user_ids["admin"],
                "assigned_manager_id": None,
                "department": "Administración",
                "classification": "publico",
                "original_filename": "politica_uso_publica.pdf",
                "stored_filename": "seed_admin_politica.bin",
                "nonce": "000000000000000000000003",
                "sha256": hashlib.sha256(b"seed-doc-admin-publico").hexdigest(),
            },
        ]

        doc_ids: dict[str, int] = {}
        for doc in seed_docs:
            existing_doc = conn.execute(
                "SELECT id FROM documents WHERE stored_filename = ?",
                (doc["stored_filename"],),
            ).fetchone()
            if existing_doc is not None:
                doc_ids[doc["stored_filename"]] = int(existing_doc["id"])
                print(f"[SKIP] Documento ficticio ya existe: {doc['original_filename']}")
            else:
                cur = conn.execute(
                    "INSERT INTO documents "
                    "(owner_id, assigned_manager_id, department, classification, "
                    "original_filename, stored_filename, nonce, sha256) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        doc["owner_id"],
                        doc["assigned_manager_id"],
                        doc["department"],
                        doc["classification"],
                        doc["original_filename"],
                        doc["stored_filename"],
                        doc["nonce"],
                        doc["sha256"],
                    ),
                )
                doc_ids[doc["stored_filename"]] = int(cur.lastrowid)
                print(f"[OK] Documento ficticio creado: {doc['original_filename']} (id={doc_ids[doc['stored_filename']]})")

        # Acceso explícito ABAC: empleado2 puede acceder al documento confidencial de Finanzas
        finanzas_doc_id = doc_ids["seed_finanzas_presupuesto.bin"]
        conn.execute(
            "INSERT OR IGNORE INTO document_access (document_id, user_id) VALUES (?, ?)",
            (finanzas_doc_id, user_ids["empleado2"]),
        )
        print(
            f"[OK] Acceso explícito asegurado: document_id={finanzas_doc_id} -> user_id={user_ids['empleado2']} (empleado2)"
        )

        conn.commit()
    finally:
        conn.close()


def main() -> None:
    seed_database()
    print(f"\n[INFO] Contraseña de desarrollo para los usuarios semilla: {DEV_PASSWORD}")


if __name__ == "__main__":
    main()
