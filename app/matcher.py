"""Cruce entre los dispositivos del inventario y las configuraciones CPE de cada CVE."""
import json

from . import versions
from .db import get_db, now_iso

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, None: 0}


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


def _sw_match(cm, device):
    """¿Esta entrada cpeMatch describe el software/firmware del dispositivo en su versión?"""
    if not cm.get("vulnerable", False):
        return False
    c = parse_cpe(cm.get("criteria", ""))
    if c["vendor"] != device["cpe_vendor"].lower() or c["product"] != device["cpe_product"].lower():
        return False
    dev_ver = (device["version"] or "").strip()
    if not dev_ver:
        return False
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
        # "*" sin rango = todas las versiones afectadas
        return ver == "*"
    # Versión concreta (p. ej. fortios 7.2.5 o junos 21.2 + update r3-s2)
    candidates = [ver]
    if upd not in ("*", "-", ""):
        candidates = [ver + upd, ver + "-" + upd, ver + "." + upd]
    return any(versions.equal(dev_ver, cand) for cand in candidates)


def _hw_match(cm, device):
    c = parse_cpe(cm.get("criteria", ""))
    return c["vendor"] == device["hw_vendor"].lower() and c["product"] == device["hw_product"].lower()


def evaluate(configurations, device):
    """Devuelve 'confirmada', 'revisar' o None."""
    best = None
    for conf in configurations or []:
        nodes = conf.get("nodes", [])
        sw_nodes, other_nodes = [], []
        for node in nodes:
            if node.get("negate"):
                continue
            if any(_sw_match(cm, device) for cm in node.get("cpeMatch", [])):
                sw_nodes.append(node)
            else:
                other_nodes.append(node)
        if not sw_nodes:
            continue
        if conf.get("operator", "OR") != "AND" or not other_nodes:
            return "confirmada"
        # Configuración "firmware X ejecutándose en hardware Y"
        if device["hw_vendor"] and device["hw_product"]:
            if all(any(_hw_match(cm, device) for cm in n.get("cpeMatch", [])) for n in other_nodes):
                return "confirmada"
            continue  # el hardware del equipo no es el de esta configuración
        best = "revisar"
    return best


def _device_matches(device):
    db = get_db()
    if not (device["cpe_vendor"] and device["cpe_product"] and device["version"]):
        return {}
    rows = db.execute(
        """SELECT c.id, c.configurations FROM cve_cpes x JOIN cves c ON c.id = x.cve_id
           WHERE x.vendor = ? AND x.product = ? AND (c.vuln_status IS NULL OR c.vuln_status != 'Rejected')""",
        (device["cpe_vendor"].lower(), device["cpe_product"].lower()),
    ).fetchall()
    result = {}
    for r in rows:
        conf = evaluate(json.loads(r["configurations"] or "[]"), device)
        if conf:
            result[r["id"]] = conf
    return result


def recompute_device(device_id, notify_cves=None):
    """Recalcula los hallazgos de un dispositivo.

    notify_cves: conjunto de CVE recién descargadas en una sincronización incremental;
    sólo los hallazgos nuevos de esas CVE se marcan para avisar por email.
    Devuelve el número de hallazgos nuevos.
    """
    db = get_db()
    device = db.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
    if device is None:
        return 0
    matches = _device_matches(device)
    now = now_iso()
    existing = {r["cve_id"]: r for r in db.execute("SELECT * FROM findings WHERE device_id=?", (device_id,))}
    new_count = 0
    for cve_id, conf in matches.items():
        notified = 0 if (notify_cves and cve_id in notify_cves) else 1
        f = existing.get(cve_id)
        if f is None:
            db.execute(
                """INSERT INTO findings(device_id, cve_id, status, confidence, first_seen, last_seen, notified)
                   VALUES(?,?,?,?,?,?,?)""",
                (device_id, cve_id, "abierta", conf, now, now, notified),
            )
            new_count += 1
        elif f["status"] == "resuelta":
            # Vuelve a estar afectado (p. ej. bajaron la versión o la CVE amplió su rango)
            db.execute(
                "UPDATE findings SET status='abierta', confidence=?, last_seen=?, resolved_at=NULL, notified=? WHERE id=?",
                (conf, now, notified, f["id"]),
            )
            new_count += 1
        else:
            db.execute("UPDATE findings SET confidence=?, last_seen=? WHERE id=?", (conf, now, f["id"]))
    for cve_id, f in existing.items():
        if cve_id not in matches and f["status"] != "resuelta":
            db.execute(
                "UPDATE findings SET status='resuelta', resolved_at=? WHERE id=?", (now, f["id"]))
    db.commit()
    return new_count


def known_cves(vendor, product):
    """Cuántas CVEs hay en la base local para un fabricante:producto."""
    return get_db().execute("SELECT COUNT(*) FROM cve_cpes WHERE vendor=? AND product=?",
                            ((vendor or "").lower(), (product or "").lower())).fetchone()[0]


def recompute_all(notify_cves=None):
    total = 0
    for r in get_db().execute("SELECT id FROM devices").fetchall():
        total += recompute_device(r["id"], notify_cves)
    return total
