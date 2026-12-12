# Arquitectura de SecureDocs Lite

## Diagrama de arquitectura

```mermaid
flowchart TD
    Browser["Navegador (HTTPS TLS 1.2/1.3)"] --> RunPy["run.py (Flask App Factory)"]
    RunPy --> Base["app/templates/base.html"]

    subgraph App["app/ — Blueprints independientes"]
        M1["M1: m1_auth (Juan)<br/>Argon2 + TOTP + Sesión"]
        M2["M2: m2_documents (Jerson)<br/>AES-256-GCM + SHA-256"]
        M3["M3: m3_authz_audit (Erickoso)<br/>authorize() RBAC+ABAC + audit.log()"]
        M4["M4: m4_signing_tls (JaGuaquin)<br/>Firma/Verificación RSA-3072"]
        Shared["app/shared/ (CONGELADO)<br/>constants.py + repo.py"]
    end

    RunPy --> M1
    RunPy --> M2
    RunPy --> M3
    RunPy --> M4

    M1 --> Shared
    M2 --> Shared
    M3 --> Shared
    M4 --> Shared

    M2 -.->|"current_user()"| M1
    M2 -.->|"authorize()"| M3
    M4 -.->|"current_user()"| M1
    M4 -.->|"authorize()"| M3
    M1 -.->|"authorize() / audit.log()"| M3

    Shared --> DB[("instance/securedocs.db<br/>SQLite (foreign_keys=ON)")]
    M3 --> DB
    M2 --> Storage[("storage/<br/>Archivos cifrados")]
    M2 --> Keys[("keys/<br/>aes_master.key")]
    M4 --> Keys2[("keys/<br/>rsa_private.pem / rsa_public.pem<br/>cert.pem / key.pem")]
```

## Modelo de datos (ER)

```mermaid
erDiagram
    users {
        INTEGER id PK
        TEXT username UK
        TEXT password_hash
        TEXT role "admin | gerente | empleado"
        TEXT department
        TEXT totp_secret
        TEXT created_at
    }

    documents {
        INTEGER id PK
        INTEGER owner_id FK
        INTEGER assigned_manager_id FK "nullable"
        TEXT department
        TEXT classification "publico | interno | confidencial"
        TEXT original_filename
        TEXT stored_filename
        TEXT nonce
        TEXT sha256
        TEXT created_at
    }

    document_access {
        INTEGER document_id PK, FK
        INTEGER user_id PK, FK
    }

    signatures {
        INTEGER id PK
        INTEGER document_id FK
        INTEGER signer_id FK
        TEXT signed_hash
        BLOB signature
        TEXT created_at
    }

    audit_log {
        INTEGER id PK
        TEXT timestamp "UTC ISO-8601"
        TEXT username "nullable"
        TEXT action
        TEXT resource
        TEXT result "ALLOWED | DENIED | FAILED"
        TEXT detail
    }

    users ||--o{ documents : "owns (owner_id)"
    users ||--o{ documents : "manages (assigned_manager_id)"
    users ||--o{ document_access : "granted"
    documents ||--o{ document_access : "shared_with"
    documents ||--o{ signatures : "signed_as"
    users ||--o{ signatures : "signs (signer_id)"
```
