"""Cruce entre los dispositivos del inventario y las CVE.

Dos fuentes, por este orden:
  1. NVD: configuraciones CPE de la CVE (productos y rangos de versiones analizados por el NIST).
  2. Fabricante (CVE.org), sólo para CVE que el NVD aún no ha analizado y cuya descripción menciona el producto.

Resultado de cada pareja equipo–CVE (lo que se guarda en «findings»):
  * status 'abierta'   + confidence 'confirmada'          → afectado según el NVD.
  * status 'abierta'   + confidence 'revisar'             → afectado según el NVD si el hardware coincide.
  * status 'abierta'   + confidence 'fabricante'          → afectado según el fabricante; el NVD aún no la ha analizado.
  * status 'abierta'   + confidence 'fabricante_probable' → versión no listada pero de una rama afectada.
  * status 'pendiente' + confidence 'sin_datos'           → la CVE menciona el producto, pero no hay datos de versiones.
Las parejas descartadas no se guardan; el motivo se puede consultar en Diagnóstico.
"""
import json
import threading

from . import cna, versions
from .db import get_db, now_iso

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, None: 0}
CONFIDENCE_LABELS = {
    "confirmada": "Confirmada (NVD)",
    "revisar": "Revisar: depende del modelo de hardware",
    "fabricante": "Según el fabricante (NVD pendiente de análisis)",
    "fabricante_probable": "Probable: versión no listada por el fabricante, de una rama afectada",
    "sin_datos": "Sin datos de versiones todavía",
}


def parse_cpe(cpe):
    """cpe:2.3:part:vendor:product:version:update:... -> dict (respeta los '\\:' escapados)."""
    parts, cur, esc = [], "", False
    for ch in cpe:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    parts += ["*"] * (13 - len(parts))
    return {
        "part": parts[2],
        "vendor": parts[3].lower(),
        "product": parts[4].lower(),
        "version": parts[5],
        "update": parts[6],
    }


def range_text(cm):
    """Texto legible del rango de versiones de una entrada cpeMatch."""
    c = parse_cpe(cm.get("criteria", ""))
    rng = []
    if cm.get("versionStartIncluding"):
        rng.append(f"≥ {cm['versionStartIncluding']}")
    if cm.get("versionStartExcluding"):
        rng.append(f"> {cm['versionStartExcluding']}")
    if cm.get("versionEndIncluding"):
        rng.append(f"≤ {cm['versionEndIncluding']}")
    if cm.get("versionEndExcluding"):
        rng.append(f"< {cm['versionEndExcluding']}")
    if rng:
        return " y ".join(rng)
    ver = c["version"].replace("\\", "")
    if ver == "*":
        return "todas las versiones"
    if ver in ("-", ""):
        return "sin versión (no aplicable)"
    return ver + (f" {c['update']}" if c["update"] not in ("*", "-") else "")


def _product_of(cm, device):
    c = parse_cpe(cm.get("criteria", ""))
    return c["vendor"] == (device["cpe_vendor"] or "").lower() and c["product"] == (device["cpe_product"] or "").lower()


def _version_in(cm, dev_ver):
    """¿La versión del equipo está dentro de lo que describe la entrada cpeMatch?"""
    if not dev_ver:
        return False
    c = parse_cpe(cm.get("criteria", ""))
    ver, upd = c["version"], c["update"]
    has_range = any(cm.get(k) for k in (
        "versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"))
    if ver in ("*", "-", ""):
        if has_range:
            return versions.in_range(
                dev_ver,
                cm.get("versionStartIncluding"), cm.get("versionStartExcluding"),
                cm.get("versionEndIncluding"), cm.get("versionEndExcluding"),
            )
        return ver == "*"  # "*" sin rango = todas las versiones
    candidates = [ver]
    if upd not in ("*", "-", ""):
        candidates = [ver + upd, ver + "-" + upd, ver + "." + upd]
    return any(versions.equal(dev_ver, cand) for cand in candidates)


def _sw_match(cm, device):
    return bool(cm.get("vulnerable")) and _product_of(cm, device) and \
        _version_in(cm, (device["version"] or "").strip())


def _hw_match(cm, device):
    c = parse_cpe(cm.get("criteria", ""))
    return c["vendor"] == (device["hw_vendor"] or "").lower() and c["product"] == (device["hw_product"] or "").lower()


def evaluate(configurations, device, trace=None):
    """Configuraciones del NVD → 'confirmada', 'revisar' o None. Si se pasa trace (dict), se rellena el porqué."""
    best = None
    dev_ver = (device["version"] or "").strip()
    if trace is not None:
        trace.setdefault("nvd_entries", [])
    for conf in configurations or []:
        nodes = conf.get("nodes", [])
        sw_nodes, other_nodes = [], []
        for node in nodes:
            if node.get("negate"):
                continue
            hit = False
            for cm in node.get("cpeMatch", []):
                if trace is not None and cm.get("vulnerable") and _product_of(cm, device):
                    trace["nvd_entries"].append({"criteria": cm.get("criteria"), "range": range_text(cm),
                                                 "version_match": _version_in(cm, dev_ver),
                                                 "conditional": conf.get("operator") == "AND"})
                if _sw_match(cm, device):
                    hit = True
            (sw_nodes if hit else other_nodes).append(node)
        if not sw_nodes:
            continue
        if conf.get("operator", "OR") != "AND" or not other_nodes:
            return "confirmada"
        # Configuración "firmware X ejecutándose en hardware Y"
        if device["hw_vendor"] and device["hw_product"]:
            if all(any(_hw_match(cm, device) for cm in n.get("cpeMatch", [])) for n in other_nodes):
                return "confirmada"
            if trace is not None:
                trace["hardware"] = "La CVE sólo afecta a otros modelos de hardware"
            continue
        if trace is not None:
            trace["hardware"] = "La CVE depende del modelo de hardware y el equipo no tiene CPE de hardware"
        best = "revisar"
    return best


CNA_RESULT = {"affected": ("abierta", "fabricante"), "probable": ("abierta", "fabricante_probable"),
              "unknown": ("pendiente", "sin_datos")}


def _device_matches(device):
    """{cve_id: (status, confidence)} para un dispositivo."""
    db = get_db()
    if not (device["cpe_vendor"] and device["cpe_product"] and device["version"]):
        return {}
    vendor, product = device["cpe_vendor"].lower(), device["cpe_product"].lower()
    result = {}
    for r in db.execute(
            """SELECT c.id, c.configurations FROM cve_cpes x JOIN cves c ON c.id = x.cve_id
               WHERE x.vendor = ? AND x.product = ? AND (c.vuln_status IS NULL OR c.vuln_status != 'Rejected')""",
            (vendor, product)).fetchall():
        conf = evaluate(json.loads(r["configurations"] or "[]"), device)
        if conf:
            result[r["id"]] = ("abierta", conf)
    # CVE aún sin analizar por el NVD que mencionan el producto: datos del fabricante
    for r in db.execute(
            """SELECT k.cve_id, n.affected, n.cve_id fetched, c.description, c.description_en
               FROM cve_candidates k LEFT JOIN cna_records n ON n.cve_id = k.cve_id
               LEFT JOIN cves c ON c.id = k.cve_id WHERE k.vendor=? AND k.product=?""",
            (vendor, product)).fetchall():
        if r["cve_id"] in result:
            continue
        affected = json.loads(r["affected"] or "[]") if r["fetched"] else None
        res, _reason, _ = cna.evaluate(affected, vendor, product, device["version"])
        mentions = cna.text_mentions(r["description"], vendor, product) or \
            cna.text_mentions(r["description_en"], vendor, product)
        if res == "unknown" and not mentions and affected is not None:
            continue  # candidata sólo por ser del fabricante, y su registro no habla de este producto
        if res in CNA_RESULT:
            result[r["cve_id"]] = CNA_RESULT[res]
    return result


# Los recálculos se hacen de uno en uno: el alta de un equipo, la descarga en segundo plano de los datos del
# fabricante y la sincronización pueden coincidir sobre el mismo equipo.
_recompute_lock = threading.RLock()


def recompute_device(device_id, notify_cves=None):
    """Recalcula los hallazgos de un dispositivo (seguro frente a llamadas simultáneas)."""
    db = get_db()
    with _recompute_lock:
        try:
            return _recompute_device(device_id, notify_cves)
        except Exception:
            db.rollback()  # nunca dejar una transacción abierta (bloquearía la base para los demás)
            raise


def _recompute_device(device_id, notify_cves=None):
    """Recalcula los hallazgos de un dispositivo.

    notify_cves: CVE recién descargadas o modificadas; sólo los hallazgos nuevos de esas CVE se avisan por email.
    Devuelve el número de hallazgos nuevos (abiertos).
    """
    db = get_db()
    device = db.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
    if device is None:
        return 0
    matches = _device_matches(device)
    now = now_iso()
    existing = {r["cve_id"]: r for r in db.execute("SELECT * FROM findings WHERE device_id=?", (device_id,))}
    new_count = 0
    for cve_id, (status, conf) in matches.items():
        notified = 0 if (notify_cves and cve_id in notify_cves and status == "abierta") else 1
        f = existing.get(cve_id)
        if f is None:
            db.execute(
                """INSERT INTO findings(device_id, cve_id, status, confidence, first_seen, last_seen, notified)
                   VALUES(?,?,?,?,?,?,?)
                   ON CONFLICT(device_id, cve_id) DO UPDATE SET confidence=excluded.confidence,
                     last_seen=excluded.last_seen""",
                (device_id, cve_id, status, conf, now, now, notified))
            new_count += status == "abierta"
        elif f["status"] == "resuelta" or (f["status"] == "pendiente" and status == "abierta"):
            # Vuelve a estar afectado, o una CVE pendiente pasa a confirmada
            db.execute("""UPDATE findings SET status=?, confidence=?, last_seen=?, resolved_at=NULL, notified=?
                          WHERE id=?""", (status, conf, now, notified, f["id"]))
            new_count += status == "abierta"
        elif f["status"] == "aceptada":
            db.execute("UPDATE findings SET confidence=?, last_seen=? WHERE id=?", (conf, now, f["id"]))
        else:
            db.execute("UPDATE findings SET status=?, confidence=?, last_seen=? WHERE id=?",
                       (status, conf, now, f["id"]))
    for cve_id, f in existing.items():
        if cve_id in matches:
            continue
        if f["status"] == "pendiente":
            # Nunca llegó a confirmarse: se quita sin más (p. ej. el NVD la analizó y no afecta)
            db.execute("DELETE FROM findings WHERE id=?", (f["id"],))
        elif f["status"] != "resuelta":
            db.execute("UPDATE findings SET status='resuelta', resolved_at=? WHERE id=?", (now, f["id"]))
    db.commit()
    return new_count


def explain(device, cve_id, cna_record=None, cna_fetch_error=None):
    """Traza completa de por qué una CVE afecta o no a un dispositivo (pantalla de Diagnóstico)."""
    db = get_db()
    vendor, product = (device["cpe_vendor"] or "").lower(), (device["cpe_product"] or "").lower()
    t = {"device": device["name"], "vendor": vendor, "product": product, "version": device["version"],
         "cve": cve_id, "cve_in_local_database": False, "vuln_status": None, "has_cpe_configuration": None,
         "nvd_products": [], "product_match": None, "version_match": None, "nvd_entries": [],
         "candidate": None, "cna": None, "finding": None, "result": None, "reason": None}
    if not (vendor and product):
        t.update(result="NOT_EVALUATED", reason="El equipo no tiene producto CPE: no se puede cruzar con ninguna CVE")
        return t
    if not device["version"]:
        t.update(result="NOT_EVALUATED", reason="El equipo no tiene versión registrada")
        return t
    c = db.execute("SELECT * FROM cves WHERE id=?", (cve_id,)).fetchone()
    f = db.execute("SELECT status, confidence, first_seen, note FROM findings WHERE device_id=? AND cve_id=?",
                   (device["id"], cve_id)).fetchone()
    t["finding"] = dict(f) if f else None
    if c is None:
        t.update(result="NOT_IN_LOCAL_DATABASE",
                 reason="La CVE no está en la base local. Puede que el NVD aún no la haya publicado o que falte "
                        "una sincronización: usa «Descargar del NVD ahora».")
        return t
    t.update(cve_in_local_database=True, vuln_status=c["vuln_status"], published=c["published"],
             last_modified=c["last_modified"])
    if c["vuln_status"] == "Rejected":
        t.update(result="NOT_AFFECTED", reason="La CVE ha sido rechazada (anulada) por su autor")
        return t
    configs = json.loads(c["configurations"] or "[]")
    t["has_cpe_configuration"] = bool(configs)
    prods = []
    for conf in configs:
        for n in conf.get("nodes", []):
            for cm in n.get("cpeMatch", []):
                if cm.get("vulnerable"):
                    p = parse_cpe(cm.get("criteria", ""))
                    key = f"{p['vendor']}:{p['product']}"
                    if key not in prods:
                        prods.append(key)
    t["nvd_products"] = prods[:15]
    if configs:
        res = evaluate(configs, device, trace=t)
        t["product_match"] = f"{vendor}:{product}" in prods
        t["version_match"] = any(e["version_match"] for e in t["nvd_entries"]) if t["nvd_entries"] else False
        if res == "confirmada":
            t.update(result="VULNERABLE", reason="El NVD incluye este producto y la versión del equipo está en un rango afectado")
        elif res == "revisar":
            t.update(result="VULNERABLE", reason=t.get("hardware") + ": se muestra como «Revisar»")
        elif not t["product_match"]:
            t.update(result="NOT_AFFECTED", reason=f"El NVD ha analizado la CVE y no incluye el producto {vendor}:{product}")
        elif t.get("hardware"):
            t.update(result="NOT_AFFECTED", reason=t["hardware"])
        else:
            t.update(result="NOT_AFFECTED", reason=f"La versión {device['version']} no está en ninguno de los rangos afectados")
        return t
    # Sin análisis del NVD
    t["candidate"] = bool(db.execute("SELECT 1 FROM cve_candidates WHERE vendor=? AND product=? AND cve_id=?",
                                     (vendor, product, cve_id)).fetchone())
    mentions = cna.text_mentions(c["description"], vendor, product) or \
        cna.text_mentions(c["description_en"], vendor, product)
    if cna_record is None and cna_fetch_error is None:
        cna_record = cna.record(cve_id)
    res, reason, detail = cna.evaluate(cna_record, vendor, product, device["version"])
    t["cna"] = {"available": cna_record is not None, "error": cna_fetch_error, "result": res, "reason": reason,
                "products": [f"{a.get('vendor', '?')} / {a.get('product', '?')}" for a in (cna_record or [])][:10],
                "detail": detail}
    t["product_match"] = mentions or res in ("affected", "probable", "unaffected")
    if res == "affected":
        t.update(version_match=True, result="VULNERABLE",
                 reason=f"El NVD aún no la ha analizado ({c['vuln_status']}). {reason}")
    elif res == "probable":
        t.update(version_match=None, result="VULNERABLE", reason=f"El NVD aún no la ha analizado. {reason}")
    elif res == "unaffected":
        t.update(version_match=False, result="NOT_AFFECTED", reason=f"El NVD aún no la ha analizado. {reason}")
    elif mentions:
        t.update(result="PENDING_ANALYSIS",
                 reason=f"El NVD aún no la ha analizado ({c['vuln_status']}) y la descripción menciona el producto, "
                        f"pero no hay datos de versiones suficientes: {reason}")
    else:
        t.update(result="PENDING_ANALYSIS",
                 reason=f"El NVD aún no la ha analizado ({c['vuln_status']}) y ni su descripción ni los datos del "
                        f"fabricante mencionan {vendor}:{product}. Si crees que le afecta, revisa el producto CPE del equipo.")
    return t


def known_cves(vendor, product):
    """Cuántas CVEs hay en la base local para un fabricante:producto."""
    return get_db().execute("SELECT COUNT(*) FROM cve_cpes WHERE vendor=? AND product=?",
                            ((vendor or "").lower(), (product or "").lower())).fetchone()[0]


def recompute_all(notify_cves=None):
    total = 0
    for r in get_db().execute("SELECT id FROM devices").fetchall():
        total += recompute_device(r["id"], notify_cves)
    return total
