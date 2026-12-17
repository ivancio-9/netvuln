"""Servidores Linux y Windows: informes del agente, CVEs pendientes, fin de soporte y datos de Microsoft (MSRC).

Cómo se sabe qué CVEs afectan a un servidor:
  * Linux: el propio gestor de paquetes. En Ubuntu/Debian el agente lee el changelog de cada actualización
    pendiente (desde la versión instalada) y extrae los CVE corregidos; en RHEL/Rocky/Alma usa
    `dnf updateinfo --with-cve`; en CentOS, que no publica avisos, el changelog de `dnf changelog --upgrades`.
    No se compara la versión con el NVD porque las distribuciones parchean sin cambiar el número de versión.
  * Windows: la compilación instalada (p. ej. 10.0.26100.7019) frente a la compilación que corrige cada CVE
    según Microsoft (campo FixedBuild de las notas de seguridad mensuales del MSRC).
"""
import hashlib
import json
import logging
import re
import secrets
import threading
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta, timezone

import requests

from . import versions
from .db import get_db, now_iso

log = logging.getLogger("netvuln.servers")

STALE_DAYS = 3
MSRC_UPDATES = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
MSRC_MONTHS = 36
EOL_API = "https://endoflife.date/api/{}.json"
EOL_PRODUCTS = ["ubuntu", "debian", "centos", "centos-stream", "rhel", "rocky-linux", "almalinux", "windows-server"]
UA = {"User-Agent": "NetVuln/1.2 (inventario de red autoalojado)"}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")

# Fin de soporte conocido, por si endoflife.date no está disponible (fecha de fin de parches de seguridad)
EOL_FALLBACK = {
    ("centos", "7"): "2024-06-30", ("centos", "8"): "2021-12-31",
    ("centos-stream", "8"): "2024-05-31", ("centos-stream", "9"): "2027-05-31",
    ("debian", "10"): "2022-09-10", ("debian", "11"): "2024-08-14", ("debian", "12"): "2026-06-10",
    ("ubuntu", "18.04"): "2023-05-31", ("ubuntu", "20.04"): "2025-05-29", ("ubuntu", "22.04"): "2027-06-01",
    ("ubuntu", "24.04"): "2029-05-31", ("windows-server", "2016"): "2027-01-12",
    ("windows-server", "2019"): "2029-01-09", ("windows-server", "2022"): "2031-10-14",
    ("windows-server", "2025"): "2034-11-14",
}
EOL_EXTENDED_FALLBACK = {("debian", "11"): "2026-08-31", ("debian", "12"): "2028-06-30",
                         ("ubuntu", "18.04"): "2028-05-31", ("ubuntu", "20.04"): "2030-05-31"}


# ---------------------------------------------------------------- tokens
def new_token():
    token = "nv_" + secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest(), token[:7] + "…" + token[-4:]


def server_by_token(token):
    if not token or not token.startswith("nv_") or len(token) > 200:
        return None
    h = hashlib.sha256(token.encode()).hexdigest()
    return get_db().execute("SELECT * FROM servers WHERE token_hash=?", (h,)).fetchone()


# ---------------------------------------------------------------- informe del agente
def _s(v, n=300):
    return ("" if v is None else str(v))[:n]


def _cves(v):
    if isinstance(v, str):
        v = re.split(r"[,\s]+", v)
    out = []
    for c in v or []:
        c = _s(c, 30).strip().upper()
        if CVE_RE.match(c) and c not in out:
            out.append(c)
    return out


def ingest_report(server, data, ip=None):
    """Guarda el informe enviado por el agente y recalcula sus CVEs. Devuelve un resumen."""
    if not isinstance(data, dict):
        raise ValueError("informe no válido")
    db = get_db()
    os_ = data.get("os") or {}
    family = _s(os_.get("family"), 20).lower()
    if family not in ("linux", "windows"):
        raise ValueError("familia de sistema desconocida")
    build = ""
    if family == "windows":
        ver = _s(os_.get("version"), 40)  # 10.0.26100
        ubr = _s(os_.get("ubr"), 12)
        build = f"{ver}.{ubr}" if ver and ubr.isdigit() else ver
    updates = data.get("updates") or []
    if not isinstance(updates, list):
        updates = []
    updates = updates[:3000]
    warnings = [_s(w, 300) for w in (data.get("warnings") or [])][:20] if isinstance(data.get("warnings"), list) else []
    db.execute(
        """UPDATE servers SET hostname=?, os_family=?, os_id=?, os_version=?, os_name=?, kernel=?, build=?,
             package_manager=?, cve_source=?, agent_version=?, reboot_required=?, last_patch=?, last_report=?,
             last_report_ip=?, warnings=?, reports=reports+1 WHERE id=?""",
        (_s(data.get("hostname"), 120), family, _s(os_.get("id"), 40).lower(), _s(os_.get("version_id") or os_.get("version"), 40),
         _s(os_.get("name"), 120), _s(os_.get("kernel"), 120), build, _s(data.get("package_manager"), 30),
         _s(data.get("cve_source"), 30), _s(data.get("agent_version"), 20), 1 if data.get("reboot_required") else 0,
         _s(data.get("last_patch"), 30), now_iso(), _s(ip, 64), json.dumps(warnings), server["id"]))
    db.execute("DELETE FROM server_updates WHERE server_id=?", (server["id"],))
    rows = []
    for u in updates:
        if not isinstance(u, dict):
            continue
        cves = _cves(u.get("cves"))
        sev = _s(u.get("severity"), 20)
        security = bool(u.get("security")) or bool(cves)
        rows.append((server["id"], _s(u.get("name"), 300) or "?", _s(u.get("kb"), 60), _s(u.get("current"), 80),
                     _s(u.get("new"), 80), 1 if security else 0, sev, json.dumps(cves)))
    db.executemany("""INSERT INTO server_updates(server_id, name, kb, current_version, new_version, security, severity, cves)
                      VALUES(?,?,?,?,?,?,?,?)""", rows)
    db.commit()
    new = recompute_server(server["id"], notify=True)
    return {"updates": len(rows), "security": sum(r[5] for r in rows), "new_cves": new}


# ---------------------------------------------------------------- cálculo de CVEs
def _windows_product(os_name):
    m = re.search(r"Windows Server (\d{4})( R2)?", os_name or "", re.I)
    return f"Windows Server {m.group(1)}{' R2' if m.group(2) else ''}" if m else None


def windows_missing(os_name, build):
    """CVEs que Microsoft corrige en una compilación posterior a la instalada: {cve: (kb, severity, cvss, title)}."""
    product = _windows_product(os_name)
    if not product or not build or build.count(".") < 3:
        return {}
    prefix = build.rsplit(".", 1)[0] + "."
    rows = get_db().execute(
        "SELECT * FROM win_fixes WHERE product=? AND fixed_build LIKE ?", (product, prefix + "%")).fetchall()
    out = {}
    for r in rows:
        if versions.compare(build, r["fixed_build"]) < 0:
            prev = out.get(r["cve_id"])
            if prev is None or versions.compare(r["fixed_build"], prev[4]) < 0:
                out[r["cve_id"]] = (f"KB{r['kb']}" if r["kb"] and r["kb"].isdigit() else r["kb"],
                                    r["severity"], r["cvss"], r["title"], r["fixed_build"])
    return out


_recompute_lock = threading.RLock()


def recompute_server(server_id, notify=True):
    """Actualiza la tabla de CVEs abiertas del servidor (seguro frente a llamadas simultáneas)."""
    db = get_db()
    with _recompute_lock:
        try:
            return _recompute_server(server_id, notify)
        except Exception:
            db.rollback()
            raise


def _recompute_server(server_id, notify=True):
    """Actualiza la tabla de CVEs abiertas del servidor. Devuelve cuántas son nuevas."""
    db = get_db()
    s = db.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
    if s is None or not s["reports"]:
        return 0
    found = {}  # cve -> (fix, severity, cvss, title)
    for u in db.execute("SELECT * FROM server_updates WHERE server_id=?", (server_id,)):
        fix = u["kb"] or (f"{u['name']} {u['new_version']}".strip())
        for c in json.loads(u["cves"] or "[]"):
            found.setdefault(c, (fix, u["severity"], None, None))
    ready = True  # ¿hay datos suficientes para que esta evaluación sea la referencia?
    if s["os_family"] == "windows":
        product = _windows_product(s["os_name"])
        ready = bool(product and db.execute("SELECT 1 FROM win_fixes WHERE product=? LIMIT 1", (product,)).fetchone())
        for c, (kb, sev, cvss, title, fixed) in windows_missing(s["os_name"], s["build"]).items():
            found[c] = (f"{kb} (compilación {fixed})" if kb else f"compilación {fixed}", sev, cvss, title)
    # La primera evaluación completa de un servidor sólo establece la referencia: no se avisa de todo lo
    # que ya tenía pendiente, sólo de lo que aparezca después.
    notify = notify and bool(s["baseline"])
    now = now_iso()
    existing = {r["cve_id"]: r for r in db.execute("SELECT * FROM server_cves WHERE server_id=?", (server_id,))}
    new = 0
    for c, (fix, sev, cvss, title) in found.items():
        e = existing.get(c)
        if e is None:
            db.execute("""INSERT INTO server_cves(server_id, cve_id, fix, src_severity, src_cvss, src_title, status,
                          first_seen, last_seen, notified) VALUES(?,?,?,?,?,?,'abierta',?,?,?)
                          ON CONFLICT(server_id, cve_id) DO UPDATE SET fix=excluded.fix, last_seen=excluded.last_seen""",
                       (server_id, c, fix, sev, cvss, title, now, now, 0 if notify else 1))
            new += 1
        else:
            reopened = e["status"] == "resuelta"
            db.execute("""UPDATE server_cves SET fix=?, src_severity=COALESCE(?, src_severity),
                          src_cvss=COALESCE(?, src_cvss), src_title=COALESCE(?, src_title), status='abierta',
                          last_seen=?, resolved_at=NULL, notified=CASE WHEN ? THEN ? ELSE notified END WHERE id=?""",
                       (fix, sev, cvss, title, now, reopened, 0 if notify else 1, e["id"]))
            new += 1 if reopened else 0
    for c, e in existing.items():
        if c not in found and e["status"] != "resuelta":
            db.execute("UPDATE server_cves SET status='resuelta', resolved_at=? WHERE id=?", (now, e["id"]))
    if ready and not s["baseline"]:
        db.execute("UPDATE servers SET baseline=1 WHERE id=?", (server_id,))
    db.commit()
    return new if notify else 0


MSRC_SEV = {"critical": "CRITICAL", "important": "HIGH", "moderate": "MEDIUM", "low": "LOW"}


def norm_severity(nvd_sev, src_sev):
    """Gravedad a mostrar: la del NVD si existe; si no, la del fabricante (Microsoft: Important → Alta…)."""
    if nvd_sev:
        return nvd_sev
    return MSRC_SEV.get((src_sev or "").strip().lower(), (src_sev or "").upper() or None)


# Gravedad efectiva en SQL (alias c = cves del NVD, sc = server_cves)
EFF_SEV_SQL = ("COALESCE(c.severity, CASE lower(sc.src_severity) WHEN 'critical' THEN 'CRITICAL' "
               "WHEN 'important' THEN 'HIGH' WHEN 'moderate' THEN 'MEDIUM' WHEN 'low' THEN 'LOW' "
               "ELSE upper(NULLIF(sc.src_severity, '')) END)")

SUMMARY_SQL = f"""
SELECT s.*, COALESCE(cl.name,'') client,
  (SELECT COUNT(*) FROM server_updates u WHERE u.server_id=s.id) n_updates,
  (SELECT COUNT(*) FROM server_updates u WHERE u.server_id=s.id AND u.security=1) n_security,
  COALESCE(x.n_cves,0) n_cves, COALESCE(x.crit,0) crit, COALESCE(x.high,0) high, COALESCE(x.med,0) med,
  COALESCE(x.low,0) low, COALESCE(x.kev,0) kev, x.max_cvss
FROM servers s LEFT JOIN clients cl ON cl.id=s.client_id
LEFT JOIN (
  SELECT sc.server_id, COUNT(*) n_cves,
    SUM(({EFF_SEV_SQL})='CRITICAL') crit, SUM(({EFF_SEV_SQL})='HIGH') high, SUM(({EFF_SEV_SQL})='MEDIUM') med,
    SUM(({EFF_SEV_SQL}) IS NULL OR ({EFF_SEV_SQL}) NOT IN ('CRITICAL','HIGH','MEDIUM')) low,
    SUM(k.cve_id IS NOT NULL) kev, MAX(COALESCE(c.cvss, sc.src_cvss)) max_cvss
  FROM server_cves sc LEFT JOIN cves c ON c.id=sc.cve_id LEFT JOIN kev k ON k.cve_id=sc.cve_id
  WHERE sc.status='abierta' GROUP BY sc.server_id) x ON x.server_id=s.id
"""


def server_state(s):
    """Estado resumido para listas y Excel."""
    if not s["reports"]:
        return "Esperando primer informe"
    if s["kev"] or s["crit"]:
        return "Actualizar urgente"
    if s["n_security"] or s["n_cves"]:
        return "Actualizar"
    if s["n_updates"]:
        return "Actualizaciones no de seguridad"
    return "Al día"


def recompute_all(notify=True):
    n = 0
    for r in get_db().execute("SELECT id FROM servers WHERE reports>0").fetchall():
        n += recompute_server(r["id"], notify=notify)
    return n


# ---------------------------------------------------------------- fin de soporte
def eol_key(s):
    os_id = (s["os_id"] or "").lower()
    ver = (s["os_version"] or "").strip()
    name = (s["os_name"] or "")
    if s["os_family"] == "windows":
        m = re.search(r"Windows Server (\d{4})( R2)?", name, re.I)
        return ("windows-server", m.group(1) + ("-r2" if m.group(2) else "")) if m else None
    major = ver.split(".")[0]
    if os_id == "centos":
        return ("centos-stream", major) if "stream" in name.lower() else ("centos", major)
    if os_id == "ubuntu":
        return ("ubuntu", ver)
    if os_id in ("debian", "rhel", "rocky", "almalinux"):
        prod = {"rocky": "rocky-linux"}.get(os_id, os_id)
        return (prod, major)
    return None


def eol_status(s):
    """{'state': ok|soon|extended|eol|unknown, 'date': ..., 'extended': ..., 'text': ...}"""
    key = eol_key(s) if s["os_family"] else None
    if not key:
        return {"state": "unknown", "text": ""}
    row = get_db().execute("SELECT * FROM os_eol WHERE product=? AND cycle=?", key).fetchone()
    eol = row["eol"] if row else EOL_FALLBACK.get(key)
    ext = row["extended"] if row else EOL_EXTENDED_FALLBACK.get(key)
    today = date.today().isoformat()
    if not eol or eol in ("False", "0"):
        return {"state": "unknown" if not eol else "ok", "text": "Con soporte"}
    if eol in ("True", "1"):
        return {"state": "eol", "text": "Sin soporte: ya no recibe parches de seguridad"}
    if eol < today:
        if ext and ext not in ("False", "0") and (ext in ("True", "1") or ext >= today):
            label = {"ubuntu": "Ubuntu Pro (ESM)", "debian": "Debian LTS"}.get(key[0], "soporte extendido")
            return {"state": "extended", "date": eol, "extended": ext,
                    "text": f"Soporte normal terminado el {eol}; sólo recibe parches con {label}"
                            + (f" hasta {ext}" if ext not in ("True", "1") else "")}
        return {"state": "eol", "date": eol,
                "text": f"Sin soporte desde {eol}: ya no recibe parches de seguridad"}
    soon = (date.fromisoformat(eol) - date.today()).days < 180
    return {"state": "soon" if soon else "ok", "date": eol,
            "text": f"Con soporte hasta {eol}" + (" (queda poco)" if soon else "")}


def sync_eol():
    db = get_db()
    n = 0
    for prod in EOL_PRODUCTS:
        try:
            r = requests.get(EOL_API.format(prod), headers=UA, timeout=30)
            r.raise_for_status()
            for c in r.json():
                db.execute("INSERT OR REPLACE INTO os_eol(product, cycle, eol, support, extended) VALUES(?,?,?,?,?)",
                           (prod, str(c.get("cycle")), str(c.get("eol")), str(c.get("support")),
                            str(c.get("extendedSupport")) if c.get("extendedSupport") is not None else None))
                n += 1
        except Exception as e:  # noqa: BLE001
            log.warning("endoflife.date %s: %s", prod, e)
    db.commit()
    return n


# ---------------------------------------------------------------- Microsoft (MSRC)
def _local(tag):
    return tag.rsplit("}", 1)[-1]


def parse_cvrf(xml_bytes, month):
    """Extrae de un documento CVRF mensual del MSRC las correcciones para Windows Server."""
    root = ET.fromstring(xml_bytes)
    products = {}
    for el in root.iter():
        if _local(el.tag) == "FullProductName" and el.get("ProductID"):
            name = (el.text or "").strip()
            if name.startswith("Windows Server"):
                products[el.get("ProductID")] = name.replace(" (Server Core installation)", "").strip()
    rows = []
    for vuln in root.iter():
        if _local(vuln.tag) != "Vulnerability":
            continue
        cve, title, sev_by_pid, score_by_pid = None, None, {}, {}
        for ch in vuln:
            t = _local(ch.tag)
            if t == "CVE":
                cve = (ch.text or "").strip()
            elif t == "Title":
                title = (ch.text or "").strip()
            elif t == "Threats":
                for th in ch:
                    if th.get("Type") == "Severity":
                        desc = next((x.text for x in th if _local(x.tag) == "Description"), None)
                        for x in th:
                            if _local(x.tag) == "ProductID":
                                sev_by_pid[(x.text or "").strip()] = desc
            elif t == "CVSSScoreSets":
                for ss in ch:
                    base = next((x.text for x in ss if _local(x.tag) == "BaseScore"), None)
                    for x in ss:
                        if _local(x.tag) == "ProductID":
                            try:
                                score_by_pid[(x.text or "").strip()] = float(base)
                            except (TypeError, ValueError):
                                pass
        if not cve or not CVE_RE.match(cve):
            continue
        for ch in vuln:
            if _local(ch.tag) != "Remediations":
                continue
            for rem in ch:
                if rem.get("Type") != "Vendor Fix":
                    continue
                fields = {_local(x.tag): x for x in rem}
                fixed = (fields["FixedBuild"].text or "").strip() if "FixedBuild" in fields else ""
                kb = (fields["Description"].text or "").strip() if "Description" in fields else ""
                if not re.match(r"^\d+\.\d+\.\d+\.\d+$", fixed):
                    continue
                for x in rem:
                    if _local(x.tag) == "ProductID":
                        pid = (x.text or "").strip()
                        if pid in products:
                            sev = sev_by_pid.get(pid)
                            rows.append((cve, products[pid], fixed, kb[:20], sev, score_by_pid.get(pid), title, month))
    return rows


def sync_msrc(force_months=3):
    """Descarga las notas mensuales del MSRC de los últimos 36 meses (sólo si hay servidores Windows)."""
    db = get_db()
    if not db.execute("SELECT 1 FROM servers WHERE os_family='windows' LIMIT 1").fetchone():
        return "sin servidores Windows"
    r = requests.get(MSRC_UPDATES, headers=UA, timeout=60)
    r.raise_for_status()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=31 * MSRC_MONTHS)).strftime("%Y-%m-%d")
    recent = (datetime.now(timezone.utc) - timedelta(days=31 * force_months)).strftime("%Y-%m-%d")
    docs = [d for d in r.json().get("value", [])
            if re.match(r"^\d{4}-[A-Z][a-z]{2}$", d.get("ID", "")) and "Security Update" in (d.get("DocumentTitle") or "")
            and (d.get("InitialReleaseDate") or "") >= cutoff]
    fetched = 0
    for d in sorted(docs, key=lambda x: x.get("InitialReleaseDate", "")):
        known = db.execute("SELECT * FROM msrc_docs WHERE id=?", (d["ID"],)).fetchone()
        is_recent = (d.get("InitialReleaseDate") or "") >= recent
        if known and not (is_recent and known["current_release"] != d.get("CurrentReleaseDate")):
            continue
        x = requests.get(d["CvrfUrl"], headers=dict(UA, Accept="application/xml"), timeout=180)
        x.raise_for_status()
        rows = parse_cvrf(x.content, d["ID"])
        db.execute("DELETE FROM win_fixes WHERE month=?", (d["ID"],))
        db.executemany("INSERT OR REPLACE INTO win_fixes VALUES(?,?,?,?,?,?,?,?)", rows)
        db.execute("INSERT OR REPLACE INTO msrc_docs(id, current_release, fetched_at) VALUES(?,?,?)",
                   (d["ID"], d.get("CurrentReleaseDate"), now_iso()))
        db.commit()
        fetched += 1
    return f"MSRC: {fetched} boletines nuevos o revisados"


def is_stale(s):
    if not s["last_report"]:
        return True
    last = datetime.strptime(s["last_report"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - last > timedelta(days=STALE_DAYS)
