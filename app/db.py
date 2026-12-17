"""Acceso a la base de datos SQLite."""
import os
import sqlite3
import threading
from datetime import datetime, timezone

DATA_DIR = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(__file__), "..", "data"))
DB_PATH = os.path.join(DATA_DIR, "netvuln.db")

_local = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    can_edit INTEGER NOT NULL DEFAULT 1,
    email TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    notes TEXT DEFAULT '',
    emails TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS user_clients (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, client_id)
);
CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY,
    part TEXT NOT NULL DEFAULT '*',
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    last_sync TEXT,
    last_error TEXT,
    UNIQUE(part, vendor, product)
);
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY,
    client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'otro',
    vendor TEXT DEFAULT '',
    model TEXT DEFAULT '',
    version TEXT DEFAULT '',
    ip TEXT DEFAULT '',
    mgmt_url TEXT DEFAULT '',
    location TEXT DEFAULT '',
    serial TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    cpe_part TEXT DEFAULT '*',
    cpe_vendor TEXT DEFAULT '',
    cpe_product TEXT DEFAULT '',
    hw_vendor TEXT DEFAULT '',
    hw_product TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    version_updated_at TEXT
);
CREATE TABLE IF NOT EXISTS cves (
    id TEXT PRIMARY KEY,
    published TEXT,
    last_modified TEXT,
    vuln_status TEXT,
    description TEXT,
    cvss REAL,
    severity TEXT,
    vector TEXT,
    refs TEXT,
    configurations TEXT
);
CREATE TABLE IF NOT EXISTS product_cves (
    product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    PRIMARY KEY (product_id, cve_id)
);
CREATE TABLE IF NOT EXISTS cve_cpes (
    cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    PRIMARY KEY (vendor, product, cve_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_cve_cpes_cve ON cve_cpes(cve_id);
CREATE TABLE IF NOT EXISTS kev (
    cve_id TEXT PRIMARY KEY,
    date_added TEXT,
    due_date TEXT,
    ransomware TEXT,
    name TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'abierta',
    confidence TEXT NOT NULL DEFAULT 'confirmada',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved_at TEXT,
    note TEXT DEFAULT '',
    notified INTEGER NOT NULL DEFAULT 1,
    UNIQUE(device_id, cve_id)
);
CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    ip TEXT,
    username TEXT,
    ok INTEGER NOT NULL,
    kind TEXT
);
CREATE INDEX IF NOT EXISTS idx_login_attempts ON login_attempts(ts, username, ip);
CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY,
    client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    notes TEXT DEFAULT '',
    token_hash TEXT UNIQUE,
    token_hint TEXT,
    created_at TEXT NOT NULL,
    hostname TEXT,
    os_family TEXT,
    os_id TEXT,
    os_version TEXT,
    os_name TEXT,
    kernel TEXT,
    build TEXT,
    package_manager TEXT,
    cve_source TEXT,
    agent_version TEXT,
    reboot_required INTEGER DEFAULT 0,
    last_patch TEXT,
    last_report TEXT,
    last_report_ip TEXT,
    warnings TEXT,
    reports INTEGER NOT NULL DEFAULT 0,
    baseline INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_servers_client ON servers(client_id);
CREATE TABLE IF NOT EXISTS server_updates (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    kb TEXT,
    current_version TEXT,
    new_version TEXT,
    security INTEGER NOT NULL DEFAULT 0,
    severity TEXT,
    cves TEXT
);
CREATE INDEX IF NOT EXISTS idx_server_updates ON server_updates(server_id);
CREATE TABLE IF NOT EXISTS server_cves (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    cve_id TEXT NOT NULL,
    fix TEXT,
    src_severity TEXT,
    src_cvss REAL,
    src_title TEXT,
    status TEXT NOT NULL DEFAULT 'abierta',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved_at TEXT,
    notified INTEGER NOT NULL DEFAULT 1,
    UNIQUE(server_id, cve_id)
);
CREATE INDEX IF NOT EXISTS idx_server_cves_cve ON server_cves(cve_id);
CREATE TABLE IF NOT EXISTS win_fixes (
    cve_id TEXT NOT NULL,
    product TEXT NOT NULL,
    fixed_build TEXT NOT NULL,
    kb TEXT,
    severity TEXT,
    cvss REAL,
    title TEXT,
    month TEXT,
    PRIMARY KEY (product, cve_id, fixed_build)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS msrc_docs (
    id TEXT PRIMARY KEY,
    current_release TEXT,
    fetched_at TEXT
);
CREATE TABLE IF NOT EXISTS os_eol (
    product TEXT NOT NULL,
    cycle TEXT NOT NULL,
    eol TEXT,
    support TEXT,
    extended TEXT,
    PRIMARY KEY (product, cycle)
);
CREATE TABLE IF NOT EXISTS cve_candidates (
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    PRIMARY KEY (vendor, product, cve_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS cna_records (
    cve_id TEXT PRIMARY KEY,
    fetched_at TEXT NOT NULL,
    affected TEXT
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS sync_log (
    id INTEGER PRIMARY KEY,
    started TEXT NOT NULL,
    finished TEXT,
    status TEXT,
    message TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_device ON findings(device_id);
CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(cve_id);
CREATE INDEX IF NOT EXISTS idx_devices_client ON devices(client_id);
"""


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def get_db():
    """Conexión por hilo (vale tanto para peticiones web como para el sincronizador)."""
    conn = getattr(_local, "conn", None)
    if conn is None:
        conn = connect()
        _local.conn = conn
    return conn


def init_db():
    conn = get_db()
    conn.executescript(SCHEMA)
    conn.commit()
    # Migración: roles por usuario. Los usuarios no administradores que ya existían veían todos los
    # clientes, así que se les asignan todos para que no pierdan acceso.
    ucols = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
    if "can_edit" not in ucols:
        conn.execute("ALTER TABLE users ADD COLUMN can_edit INTEGER NOT NULL DEFAULT 1")
        conn.execute("""INSERT OR IGNORE INTO user_clients(user_id, client_id)
                        SELECT u.id, c.id FROM users u, clients c WHERE u.is_admin=0""")
        conn.commit()
    # Migración: 2FA, control de sesiones y último acceso
    ucols = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
    for col, ddl in (("totp_secret", "TEXT"), ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
                     ("totp_required", "INTEGER NOT NULL DEFAULT 0"), ("totp_last_step", "INTEGER"),
                     ("recovery_codes", "TEXT"), ("session_gen", "INTEGER NOT NULL DEFAULT 0"),
                     ("last_login", "TEXT"), ("last_login_ip", "TEXT")):
        if col not in ucols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
    conn.commit()
    scols = {r["name"] for r in conn.execute("PRAGMA table_info(servers)")}
    if scols and "baseline" not in scols:
        conn.execute("ALTER TABLE servers ADD COLUMN baseline INTEGER NOT NULL DEFAULT 0")
        conn.commit()
    # Migración: descripción en inglés y origen de cada CVE (para encontrar CVE sin analizar aunque la
    # descripción esté traducida). Se vuelven a descargar los últimos 120 días para rellenarlas y recuperar
    # CVE que una actualización incremental pudiera haber perdido.
    ccols = {r["name"] for r in conn.execute("PRAGMA table_info(cves)")}
    if "description_en" not in ccols:
        conn.execute("ALTER TABLE cves ADD COLUMN description_en TEXT")
        conn.execute("ALTER TABLE cves ADD COLUMN source TEXT")
        row = conn.execute("SELECT value FROM settings WHERE key='cve_db_updated'").fetchone()
        if row and row["value"]:
            from datetime import timedelta as _td
            back = (datetime.now(timezone.utc) - _td(days=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
            conn.execute("UPDATE settings SET value=? WHERE key='cve_db_updated'", (min(row["value"], back),))
        conn.commit()
    # Migración: columna de destinatarios por cliente
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(clients)")}
    if "emails" not in cols:
        conn.execute("ALTER TABLE clients ADD COLUMN emails TEXT DEFAULT ''")
        conn.commit()
    # Migración: versiones anteriores no tenían el índice cve_cpes
    has_cves = conn.execute("SELECT 1 FROM cves LIMIT 1").fetchone()
    has_idx = conn.execute("SELECT 1 FROM cve_cpes LIMIT 1").fetchone()
    if has_cves and not has_idx:
        from .nvd import index_cpes
        import json
        for r in conn.execute("SELECT id, configurations FROM cves").fetchall():
            index_cpes(conn, r["id"], json.loads(r["configurations"] or "[]"))
        conn.commit()


def get_setting(key, default=None):
    row = get_db().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    if row is None or row["value"] is None or row["value"] == "":
        env = os.environ.get(key.upper())
        return env if env not in (None, "") else default
    return row["value"]


def set_setting(key, value):
    db = get_db()
    db.execute(
        "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )
    db.commit()
