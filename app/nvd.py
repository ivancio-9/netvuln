"""Descarga de CVEs desde la API 2.0 del NVD y del catálogo KEV de CISA.

Dos modos (Ajustes → «Qué CVEs descargar»):
  * completa  (por defecto): se descarga TODA la base del NVD una vez (reanudable) y después
    sólo los cambios. Al añadir un equipo, el cruce es inmediato y local.
  * productos: sólo se descargan las CVEs de los productos que hay en el inventario.
"""
import json
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

import requests

from . import matcher, notify
from .db import get_db, get_setting, now_iso, set_setting

log = logging.getLogger("netvuln.sync")

NVD_CVES = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPES = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = {"User-Agent": "NetVuln/1.1 (inventario de red autoalojado)"}
PAGE = 2000

_sync_lock = threading.Lock()
_rerun = threading.Event()
_last_request = [0.0]
progress = {"phase": "", "done": 0, "total": 0}


class SyncError(Exception):
    pass


def full_mode():
    return (get_setting("cve_mode", "completa") or "completa") == "completa"


def full_db_ready():
    return bool(get_setting("full_db_completed"))


def _headers():
    h = dict(UA)
    key = get_setting("nvd_api_key")
    if key:
        h["apiKey"] = key.strip()
    return h


def _nvd_get(url, params):
    """GET al NVD respetando el límite de peticiones (6 s sin clave, ~0,7 s con clave)."""
    delay = 0.7 if get_setting("nvd_api_key") else 6.5
    for attempt in range(8):
        wait = _last_request[0] + delay - time.time()
        if wait > 0:
            time.sleep(wait)
        _last_request[0] = time.time()
        try:
            r = requests.get(url, params=params, headers=_headers(), timeout=180)
        except requests.RequestException as e:
            log.warning("NVD error de red: %s", e)
            time.sleep(10 * (attempt + 1))
            continue
        if r.status_code == 200:
            try:
                return r.json()
            except ValueError:
                log.warning("NVD respuesta truncada, reintento")
                time.sleep(10 * (attempt + 1))
                continue
        if r.status_code == 404 and ("virtualMatchString" in params or "keywordSearch" in params):
            return {"totalResults": 0, "vulnerabilities": [], "products": []}
        msg = r.headers.get("message", "")
        log.warning("NVD HTTP %s %s", r.status_code, msg)
        if r.status_code in (403, 429, 500, 502, 503, 504):
            time.sleep(15 * (attempt + 1))
            continue
        raise SyncError(f"NVD HTTP {r.status_code}: {msg or r.text[:200]}")
    raise SyncError("El NVD no responde tras varios intentos")


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _parse(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _extract_metrics(cve):
    m = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        items = m.get(key) or []
        if items:
            prim = next((i for i in items if i.get("type") == "Primary"), items[0])
            d = prim.get("cvssData", {})
            return d.get("baseScore"), d.get("baseSeverity"), d.get("vectorString")
    items = m.get("cvssMetricV2") or []
    if items:
        prim = next((i for i in items if i.get("type") == "Primary"), items[0])
        d = prim.get("cvssData", {})
        return d.get("baseScore"), prim.get("baseSeverity"), d.get("vectorString")
    return None, None, None


_KEEP = ("vulnerable", "criteria", "versionStartIncluding", "versionStartExcluding",
         "versionEndIncluding", "versionEndExcluding")


def _compact(configurations):
    """Quita los campos que no usamos para que la base completa ocupe menos."""
    out = []
    for conf in configurations or []:
        nodes = []
        for n in conf.get("nodes", []):
            nodes.append({"operator": n.get("operator", "OR"), "negate": n.get("negate", False),
                          "cpeMatch": [{k: cm[k] for k in _KEEP if k in cm} for cm in n.get("cpeMatch", [])]})
        c = {"nodes": nodes}
        if conf.get("operator"):
            c["operator"] = conf["operator"]
        out.append(c)
    return out


def index_cpes(db, cve_id, configurations):
    """Índice fabricante:producto → CVE (sólo entradas marcadas como vulnerables)."""
    db.execute("DELETE FROM cve_cpes WHERE cve_id=?", (cve_id,))
    seen = set()
    for conf in configurations or []:
        for n in conf.get("nodes", []):
            for cm in n.get("cpeMatch", []):
                if cm.get("vulnerable"):
                    p = matcher.parse_cpe(cm.get("criteria", ""))
                    seen.add((p["vendor"], p["product"]))
    db.executemany("INSERT OR IGNORE INTO cve_cpes(cve_id, vendor, product) VALUES(?,?,?)",
                   [(cve_id, v, p) for v, p in seen])


def store_cve(cve):
    db = get_db()
    if cve.get("vulnStatus") == "Rejected":
        db.execute("UPDATE cves SET vuln_status='Rejected' WHERE id=?", (cve["id"],))
        db.execute("DELETE FROM cve_cpes WHERE cve_id=?", (cve["id"],))
        return
    desc_en = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "es"), None) or desc_en
    score, sev, vector = _extract_metrics(cve)
    refs = [r.get("url") for r in cve.get("references", [])][:15]
    confs = _compact(cve.get("configurations", []))
    db.execute(
        """INSERT INTO cves(id, published, last_modified, vuln_status, description, cvss, severity, vector, refs,
                            configurations, description_en, source)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(id) DO UPDATE SET published=excluded.published, last_modified=excluded.last_modified,
             vuln_status=excluded.vuln_status, description=excluded.description, cvss=excluded.cvss,
             severity=excluded.severity, vector=excluded.vector, refs=excluded.refs,
             configurations=excluded.configurations, description_en=excluded.description_en, source=excluded.source""",
        (cve["id"], cve.get("published"), cve.get("lastModified"), cve.get("vulnStatus"), desc,
         score, (sev or "").upper() or None, vector, json.dumps(refs), json.dumps(confs, separators=(",", ":")),
         desc_en if desc_en != desc else None, (cve.get("sourceIdentifier") or "")[:100]),
    )
    index_cpes(db, cve["id"], confs)


def _fetch_pages(params, phase, start=0, on_page=None):
    """Recorre todas las páginas de una consulta. Devuelve los IDs descargados."""
    db = get_db()
    touched = set()
    params = dict(params, resultsPerPage=PAGE)
    while True:
        params["startIndex"] = start
        data = _nvd_get(NVD_CVES, params)
        vulns = data.get("vulnerabilities", [])
        for v in vulns:
            store_cve(v["cve"])
            touched.add(v["cve"]["id"])
        db.commit()
        total = data.get("totalResults", 0)
        start += len(vulns)
        progress.update(phase=phase, done=start, total=total)
        if on_page:
            on_page(start, total)
        if not vulns or start >= total:
            return touched


# ---------------------------------------------------------------- modo base completa
def full_download():
    """Descarga toda la base del NVD. Reanudable: si se corta, sigue por donde iba."""
    if not get_setting("full_db_started"):
        set_setting("full_db_started", now_iso())
    start = int(get_setting("full_db_index", "0") or 0)

    def save(idx, total):
        set_setting("full_db_index", str(idx))
        set_setting("full_db_total", str(total))

    _fetch_pages({}, "Descargando base completa de CVEs", start=start, on_page=save)
    # Lo modificado durante la descarga se recoge con una pasada incremental desde el inicio
    set_setting("cve_db_updated", get_setting("full_db_started"))
    set_setting("full_db_completed", now_iso())
    incremental_update()


def incremental_update():
    """Descarga las CVEs creadas o modificadas desde la última actualización (tramos de 119 días)."""
    since = get_setting("cve_db_updated")
    now = datetime.now(timezone.utc)
    # Solape de 2 días: el NVD a veces publica registros con una fecha de modificación anterior al momento en
    # que aparecen en su API; con un solape corto se perderían para siempre.
    cur = _parse(since) - timedelta(days=2) if since else now - timedelta(days=2)
    touched = set()
    while cur < now:
        end = min(cur + timedelta(days=119), now)
        touched |= _fetch_pages({"lastModStartDate": _iso(cur), "lastModEndDate": _iso(end)},
                                "Buscando CVEs nuevas o modificadas")
        cur = end
    set_setting("cve_db_updated", now.strftime("%Y-%m-%dT%H:%M:%SZ"))
    return touched


def reset_full_db():
    for k in ("full_db_started", "full_db_index", "full_db_total", "full_db_completed", "cve_db_updated"):
        set_setting(k, "")


# ---------------------------------------------------------------- modo por producto
def sync_product(product):
    """Descarga (completa o incremental) las CVEs de un producto CPE. Devuelve los IDs tocados."""
    db = get_db()
    params = {"virtualMatchString": f"cpe:2.3:*:{product['vendor']}:{product['product']}"}
    now = datetime.now(timezone.utc)
    incremental = False
    if product["last_sync"] and now - _parse(product["last_sync"]) < timedelta(days=119):
        params["lastModStartDate"] = _iso(_parse(product["last_sync"]) - timedelta(hours=1))
        params["lastModEndDate"] = _iso(now)
        incremental = True
    touched = _fetch_pages(params, f"Descargando CVEs de {product['vendor']}:{product['product']}")
    for cid in touched:
        db.execute("INSERT OR IGNORE INTO product_cves(product_id, cve_id) VALUES(?,?)", (product["id"], cid))
    db.execute("UPDATE products SET last_sync=?, last_error=NULL WHERE id=?", (now_iso(), product["id"]))
    db.commit()
    return touched, incremental


def sync_kev():
    db = get_db()
    r = requests.get(KEV_URL, headers=UA, timeout=60)
    r.raise_for_status()
    data = r.json()
    rows = [(v["cveID"], v.get("dateAdded"), v.get("dueDate"), v.get("knownRansomwareCampaignUse"),
             v.get("vulnerabilityName")) for v in data.get("vulnerabilities", [])]
    db.execute("DELETE FROM kev")
    db.executemany("INSERT OR REPLACE INTO kev VALUES(?,?,?,?,?)", rows)
    db.commit()
    return len(rows)


def ensure_products():
    """Crea un producto por cada fabricante:producto del inventario.

    Con la base completa ya descargada, los productos nuevos quedan listos al momento.
    """
    db = get_db()
    ready = get_setting("cve_db_updated") if (full_mode() and full_db_ready()) else None
    # Se lee la lista completa antes de escribir: leer y escribir a la vez con la misma conexión puede dar
    # «database is locked» si otro hilo está escribiendo (modo WAL)
    for d in db.execute(
            "SELECT DISTINCT lower(cpe_vendor) v, lower(cpe_product) p FROM devices WHERE cpe_vendor!='' AND cpe_product!=''"
            ).fetchall():
        db.execute("INSERT OR IGNORE INTO products(part, vendor, product, last_sync) VALUES('*', ?, ?, ?)",
                   (d["v"], d["p"], ready))
    if ready:
        db.execute("UPDATE products SET last_sync=?, last_error=NULL WHERE last_sync IS NULL", (ready,))
    db.commit()


def _sync_once(only_product_ids, msgs, errors):
    db = get_db()
    ensure_products()
    try:
        msgs.append(f"KEV: {sync_kev()} CVE explotadas")
    except Exception as e:  # noqa: BLE001
        errors.append(f"KEV: {e}")
    notify_cves = set()
    if full_mode():
        if not full_db_ready():
            full_download()
            total = db.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
            msgs.append(f"base completa descargada: {total} CVE")
        else:
            touched = incremental_update()
            notify_cves |= touched
            msgs.append(f"{len(touched)} CVE nuevas o modificadas")
        db.execute("UPDATE products SET last_sync=?, last_error=NULL", (get_setting("cve_db_updated"),))
        db.commit()
    else:
        products = db.execute("SELECT * FROM products").fetchall()
        if only_product_ids:
            products = [p for p in products if p["id"] in only_product_ids]
        for p in products:
            used = db.execute("SELECT 1 FROM devices WHERE lower(cpe_vendor)=? AND lower(cpe_product)=? LIMIT 1",
                              (p["vendor"], p["product"])).fetchone()
            if not used:
                continue
            try:
                touched, incremental = sync_product(p)
                if incremental:
                    notify_cves |= touched
                msgs.append(f"{p['vendor']}:{p['product']} → {len(touched)} CVE{' (incremental)' if incremental else ''}")
            except Exception as e:  # noqa: BLE001
                db.execute("UPDATE products SET last_error=? WHERE id=?", (str(e)[:500], p["id"]))
                db.commit()
                errors.append(f"{p['vendor']}:{p['product']}: {e}")
    # CVE que el NVD aún no ha analizado: datos de versiones publicados por el fabricante (CVE.org)
    progress.update(phase="Consultando datos de los fabricantes para CVE sin analizar", done=0, total=0)
    try:
        from . import cna
        changed = cna.refresh_candidates()
        notify_cves |= changed
        n_cand = db.execute("SELECT COUNT(DISTINCT cve_id) FROM cve_candidates").fetchone()[0]
        if n_cand:
            msgs.append(f"{n_cand} CVE sin analizar por el NVD revisadas con datos del fabricante")
    except Exception as e:  # noqa: BLE001
        errors.append(f"Datos del fabricante (CVE.org): {e}")
    progress.update(phase="Cruzando con el inventario", done=0, total=0)
    msgs.append(f"{matcher.recompute_all(notify_cves)} hallazgos nuevos")
    # Servidores: fin de soporte de cada sistema y boletines de Microsoft para Windows
    from . import servers
    if db.execute("SELECT 1 FROM servers LIMIT 1").fetchone():
        progress.update(phase="Actualizando datos de servidores", done=0, total=0)
        try:
            servers.sync_eol()
        except Exception as e:  # noqa: BLE001
            errors.append(f"Fin de soporte: {e}")
        try:
            msgs.append(servers.sync_msrc())
        except Exception as e:  # noqa: BLE001
            errors.append(f"MSRC: {e}")
        msgs.append(f"{servers.recompute_all(notify=True)} CVE nuevas en servidores")
    try:
        sent = notify.notify_now_if_immediate()
        if sent:
            msgs.append(f"email enviado ({sent} hallazgos)")
    except Exception as e:  # noqa: BLE001
        errors.append(f"Email: {e}")


def run_sync(only_product_ids=None, reason="programada"):
    """Sincronización. Devuelve un resumen en texto."""
    if not _sync_lock.acquire(blocking=False):
        _rerun.set()  # se repetirá al terminar la actual
        return "Ya hay una sincronización en curso; se repetirá al terminar"
    db = get_db()
    try:
        summary = ""
        while True:
            _rerun.clear()
            log_id = db.execute("INSERT INTO sync_log(started, status, message) VALUES(?, 'en curso', ?)",
                                (now_iso(), reason)).lastrowid
            db.commit()
            msgs, errors = [], []
            try:
                _sync_once(only_product_ids, msgs, errors)
                status = "ok" if not errors else "con errores"
                summary = " · ".join(msgs + errors)
            except Exception as e:  # noqa: BLE001
                db.rollback()
                log.exception("Fallo en la sincronización")
                status, summary = "error", f"Error: {e}" + (" (se reanudará en la próxima)" if full_mode() else "")
            db.execute("UPDATE sync_log SET finished=?, status=?, message=? WHERE id=?",
                       (now_iso(), status, f"[{reason}] {summary}", log_id))
            db.commit()
            if status != "error" and not only_product_ids:
                set_setting("last_full_sync", now_iso())
            if not _rerun.is_set():
                break
            only_product_ids, reason = None, "repetida (cambios durante la anterior)"
        return summary
    finally:
        progress.update(phase="", done=0, total=0)
        _sync_lock.release()


def sync_in_background(only_product_ids=None, reason="manual"):
    if is_running():
        _rerun.set()
        return False
    threading.Thread(target=run_sync, kwargs={"only_product_ids": only_product_ids, "reason": reason},
                     daemon=True).start()
    return True


def is_running():
    return _sync_lock.locked()


def scheduler_loop():
    """Hilo en segundo plano: lanza la sincronización cada N horas (y completa la descarga inicial)."""
    time.sleep(20)
    while True:
        try:
            hours = float(get_setting("sync_interval_hours", "12") or 12)
            last = get_setting("last_full_sync")
            due = not last or datetime.now(timezone.utc) - _parse(last) >= timedelta(hours=hours)
            if full_mode() and not full_db_ready():
                due = True  # descarga inicial pendiente o interrumpida
            if due:
                log.info("Sincronización programada: %s", run_sync(reason="programada"))
        except Exception:  # noqa: BLE001
            log.exception("Error en el planificador")
        time.sleep(600)


def fetch_single(cve_id):
    """Descarga ahora una CVE concreta del NVD (y los datos del fabricante si aún no está analizada)."""
    from . import cna
    data = _nvd_get(NVD_CVES, {"cveId": cve_id})
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return False
    store_cve(vulns[0]["cve"])
    get_db().commit()
    if not vulns[0]["cve"].get("configurations"):
        cna.refresh_candidates(fetch=False)
        try:
            cna.fetch_record(cve_id, force=True)
        except Exception as e:  # noqa: BLE001
            log.warning("CVE.org %s: %s", cve_id, e)
    matcher.recompute_all()
    return True


def search_cpe_local(query, limit=30):
    """Busca fabricante:producto en las CVEs ya descargadas (instantáneo)."""
    terms = [t for t in query.lower().replace(":", " ").split() if t]
    if not terms:
        return []
    cond = " AND ".join(["(vendor || ':' || product) LIKE ?"] * len(terms))
    rows = get_db().execute(
        f"SELECT vendor, product, COUNT(*) n FROM cve_cpes WHERE {cond} GROUP BY vendor, product "
        f"ORDER BY n DESC LIMIT ?", [f"%{t}%" for t in terms] + [limit]).fetchall()
    return [{"part": "", "vendor": r["vendor"], "product": r["product"], "example": f"{r['n']} CVE en la base local",
             "local": True} for r in rows]


def search_cpe(query, limit=40):
    """Busca en el diccionario CPE del NVD y agrupa por fabricante:producto."""
    data = _nvd_get(NVD_CPES, {"keywordSearch": query, "resultsPerPage": 200})
    seen = {}
    for p in data.get("products", []):
        cpe = p.get("cpe", {})
        if cpe.get("deprecated"):
            continue
        c = matcher.parse_cpe(cpe.get("cpeName", ""))
        key = (c["vendor"], c["product"])
        if key not in seen:
            title = next((t["title"] for t in cpe.get("titles", []) if t.get("lang") == "en"), "")
            seen[key] = {"part": c["part"], "vendor": c["vendor"], "product": c["product"], "example": title}
    return list(seen.values())[:limit]
