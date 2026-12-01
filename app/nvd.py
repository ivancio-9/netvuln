"""Descarga de CVEs desde la API 2.0 del NVD y del catálogo KEV de CISA."""
import json
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

import requests

from . import matcher, notify
from .db import get_db, get_setting, now_iso

log = logging.getLogger("netvuln.sync")

NVD_CVES = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPES = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = {"User-Agent": "NetVuln/1.0 (inventario de red autoalojado)"}

_sync_lock = threading.Lock()
_last_request = [0.0]


class SyncError(Exception):
    pass


def _headers():
    h = dict(UA)
    key = get_setting("nvd_api_key")
    if key:
        h["apiKey"] = key.strip()
    return h


def _nvd_get(url, params):
    """GET al NVD respetando el límite de peticiones (6 s sin clave, ~0,7 s con clave)."""
    delay = 0.7 if get_setting("nvd_api_key") else 6.5
    for attempt in range(6):
        wait = _last_request[0] + delay - time.time()
        if wait > 0:
            time.sleep(wait)
        _last_request[0] = time.time()
        try:
            r = requests.get(url, params=params, headers=_headers(), timeout=60)
        except requests.RequestException as e:
            log.warning("NVD error de red: %s", e)
            time.sleep(10 * (attempt + 1))
            continue
        if r.status_code == 200:
            return r.json()
        if r.status_code == 404 and "virtualMatchString" in params:
            # El NVD responde 404 cuando no hay resultados para algunos filtros
            return {"totalResults": 0, "vulnerabilities": []}
        msg = r.headers.get("message", "")
        log.warning("NVD HTTP %s %s", r.status_code, msg)
        if r.status_code in (403, 429, 500, 502, 503, 504):
            time.sleep(15 * (attempt + 1))
            continue
        raise SyncError(f"NVD HTTP {r.status_code}: {msg or r.text[:200]}")
    raise SyncError("El NVD no responde tras varios intentos")


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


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


def store_cve(cve):
    db = get_db()
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "es"), None) or \
        next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score, sev, vector = _extract_metrics(cve)
    refs = [r.get("url") for r in cve.get("references", [])][:40]
    db.execute(
        """INSERT INTO cves(id, published, last_modified, vuln_status, description, cvss, severity, vector, refs, configurations)
           VALUES(?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(id) DO UPDATE SET published=excluded.published, last_modified=excluded.last_modified,
             vuln_status=excluded.vuln_status, description=excluded.description, cvss=excluded.cvss,
             severity=excluded.severity, vector=excluded.vector, refs=excluded.refs,
             configurations=excluded.configurations""",
        (cve["id"], cve.get("published"), cve.get("lastModified"), cve.get("vulnStatus"), desc,
         score, (sev or "").upper() or None, vector, json.dumps(refs), json.dumps(cve.get("configurations", []))),
    )


def sync_product(product):
    """Descarga (completa o incremental) las CVEs de un producto CPE. Devuelve los IDs tocados."""
    db = get_db()
    part = product["part"] or "*"
    params = {"virtualMatchString": f"cpe:2.3:{part}:{product['vendor']}:{product['product']}",
              "resultsPerPage": 2000}
    now = datetime.now(timezone.utc)
    incremental = False
    if product["last_sync"]:
        last = datetime.strptime(product["last_sync"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if now - last < timedelta(days=119):
            params["lastModStartDate"] = _iso(last - timedelta(hours=1))
            params["lastModEndDate"] = _iso(now)
            incremental = True
    touched = set()
    start = 0
    while True:
        params["startIndex"] = start
        data = _nvd_get(NVD_CVES, params)
        vulns = data.get("vulnerabilities", [])
        for v in vulns:
            cve = v["cve"]
            store_cve(cve)
            db.execute("INSERT OR IGNORE INTO product_cves(product_id, cve_id) VALUES(?,?)",
                       (product["id"], cve["id"]))
            touched.add(cve["id"])
        db.commit()
        start += len(vulns)
        if not vulns or start >= data.get("totalResults", 0):
            break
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
    """Crea un producto por cada vendor:product usado en el inventario."""
    db = get_db()
    for d in db.execute(
            "SELECT DISTINCT lower(cpe_vendor) v, lower(cpe_product) p FROM devices WHERE cpe_vendor!='' AND cpe_product!=''"):
        db.execute("INSERT OR IGNORE INTO products(part, vendor, product) VALUES('*', ?, ?)", (d["v"], d["p"]))
    db.commit()


def run_sync(only_product_ids=None, reason="programada"):
    """Sincronización completa. Devuelve un resumen en texto."""
    if not _sync_lock.acquire(blocking=False):
        return "Ya hay una sincronización en curso"
    db = get_db()
    log_id = db.execute("INSERT INTO sync_log(started, status, message) VALUES(?, 'en curso', ?)",
                        (now_iso(), reason)).lastrowid
    db.commit()
    msgs, errors = [], []
    try:
        ensure_products()
        try:
            n = sync_kev()
            msgs.append(f"KEV: {n} CVE explotadas")
        except Exception as e:  # noqa: BLE001
            errors.append(f"KEV: {e}")
        q = "SELECT * FROM products"
        products = db.execute(q).fetchall()
        if only_product_ids:
            products = [p for p in products if p["id"] in only_product_ids]
        notify_cves = set()
        for p in products:
            # Sólo se sincronizan productos con algún dispositivo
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
        new = matcher.recompute_all(notify_cves)
        msgs.append(f"{new} hallazgos nuevos")
        try:
            sent = notify.send_pending()
            if sent:
                msgs.append(f"email enviado ({sent} hallazgos)")
        except Exception as e:  # noqa: BLE001
            errors.append(f"Email: {e}")
        status = "ok" if not errors else "con errores"
        summary = " · ".join(msgs + errors)
        db.execute("UPDATE sync_log SET finished=?, status=?, message=? WHERE id=?",
                   (now_iso(), status, f"[{reason}] {summary}", log_id))
        db.commit()
        if not only_product_ids:
            from .db import set_setting
            set_setting("last_full_sync", now_iso())
        return summary
    except Exception as e:  # noqa: BLE001
        log.exception("Fallo en la sincronización")
        db.execute("UPDATE sync_log SET finished=?, status='error', message=? WHERE id=?",
                   (now_iso(), f"[{reason}] {e}", log_id))
        db.commit()
        return f"Error: {e}"
    finally:
        _sync_lock.release()


def sync_in_background(only_product_ids=None, reason="manual"):
    t = threading.Thread(target=run_sync, kwargs={"only_product_ids": only_product_ids, "reason": reason},
                         daemon=True)
    t.start()


def is_running():
    return _sync_lock.locked()


def scheduler_loop():
    """Hilo en segundo plano: lanza la sincronización cada N horas."""
    time.sleep(20)
    while True:
        try:
            hours = float(get_setting("sync_interval_hours", "12") or 12)
            last = get_setting("last_full_sync")
            due = True
            if last:
                last_dt = datetime.strptime(last, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                due = datetime.now(timezone.utc) - last_dt >= timedelta(hours=hours)
            if due:
                log.info("Sincronización programada: %s", run_sync(reason="programada"))
        except Exception:  # noqa: BLE001
            log.exception("Error en el planificador")
        time.sleep(600)


def search_cpe(query, limit=40):
    """Busca en el diccionario CPE del NVD y agrupa por fabricante:producto."""
    data = _nvd_get(NVD_CPES, {"keywordSearch": query, "resultsPerPage": 200})
    seen = {}
    for p in data.get("products", []):
        cpe = p.get("cpe", {})
        if cpe.get("deprecated"):
            continue
        c = matcher.parse_cpe(cpe.get("cpeName", ""))
        key = (c["part"], c["vendor"], c["product"])
        if key not in seen:
            title = next((t["title"] for t in cpe.get("titles", []) if t.get("lang") == "en"), "")
            seen[key] = {"part": c["part"], "vendor": c["vendor"], "product": c["product"], "example": title}
    return list(seen.values())[:limit]
