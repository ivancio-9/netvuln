"""Datos del fabricante (CNA) para CVE que el NVD todavía no ha analizado.

El NVD tarda días o semanas en añadir a cada CVE la lista de productos y versiones afectadas (bloque
«configurations»). Mientras tanto, la CVE existe pero no se puede cruzar con el inventario. Muchos fabricantes
(Cisco, Fortinet, Palo Alto, Juniper…) publican esa información desde el primer día en el registro oficial de
CVE.org (campo containers.cna.affected). Este módulo:

  1. Busca, entre las CVE sin analizar de la base local, las que por su descripción mencionan un producto del
     inventario (candidatas).
  2. Descarga para esas candidatas el registro de CVE.org y lo guarda en caché.
  3. Evalúa si la versión de cada equipo figura como afectada según el fabricante.

Resultados posibles para un equipo:
  * affected        → el fabricante lista esa versión (o un rango que la incluye) como afectada.
  * probable        → la versión no aparece en la lista, pero es de la misma rama y anterior a versiones
                      afectadas (p. ej. Cisco lista 9.22.1.6 y 9.22.2.32; el equipo dice 9.22.1.48).
  * unaffected      → el fabricante la da por no afectada, o lista versiones afectadas y la del equipo no está
                      ni en su rama.
  * unknown         → no hay datos suficientes: queda «pendiente de análisis».
"""
import functools
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone

import requests

from . import versions
from .db import get_db, now_iso

log = logging.getLogger("netvuln.cna")

CVE_API = "https://cveawg.mitre.org/api/cve/{}"
UA = {"User-Agent": "NetVuln/1.3 (inventario de red autoalojado)", "Accept": "application/json"}
UNANALYZED = ("Received", "Awaiting Analysis", "Undergoing Analysis", "Deferred")
CANDIDATE_DAYS = 3 * 365  # sólo CVE publicadas en los últimos 3 años
REFETCH_AFTER = timedelta(days=3)

# Cómo se nombra cada producto CPE en las descripciones y en los registros de los fabricantes
PRODUCT_ALIASES = {
    ("cisco", "adaptive_security_appliance_software"): ["adaptive security appliance", "asa software"],
    ("cisco", "firepower_threat_defense"): ["firepower threat defense", "secure firewall threat defense", "ftd software"],
    ("cisco", "ios_xe"): ["ios xe"],
    ("cisco", "ios"): ["cisco ios software", "cisco ios and ios xe"],
    ("cisco", "nx-os"): ["nx os"],
    ("fortinet", "fortios"): ["fortios"],
    ("fortinet", "fortiswitch"): ["fortiswitch"],
    ("fortinet", "fortiap"): ["fortiap"],
    ("paloaltonetworks", "pan-os"): ["pan os"],
    ("juniper", "junos"): ["junos"],
    ("mikrotik", "routeros"): ["routeros"],
    ("sonicwall", "sonicos"): ["sonicos"],
    ("sophos", "sfos"): ["sophos firewall", "sfos"],
    ("watchguard", "fireware"): ["fireware"],
    ("arubanetworks", "arubaos"): ["arubaos"],
    ("arubanetworks", "instant"): ["aruba instant", "instantos"],
    ("netgate", "pfsense"): ["pfsense"],
    ("opnsense", "opnsense"): ["opnsense"],
    ("openwrt", "openwrt"): ["openwrt"],
    ("synology", "diskstation_manager"): ["diskstation manager"],
}
# Quién publica las CVE de cada fabricante en el NVD (sourceIdentifier)
VENDOR_SOURCES = {
    "cisco": ["psirt@cisco.com"], "fortinet": ["psirt@fortinet.com"], "paloaltonetworks": ["psirt@paloaltonetworks.com"],
    "juniper": ["sirt@juniper.net"], "sonicwall": ["psirt@sonicwall.com"], "arubanetworks": ["security-alert@hpe.com"],
    "sophos": ["security-alert@sophos.com"], "watchguard": ["psirt@watchguard.com"], "synology": ["security@synology.com"],
}
VENDOR_ALIASES = {
    "paloaltonetworks": ["palo alto"],
    "arubanetworks": ["aruba", "hewlett packard enterprise", "hpe"],
    "netgate": ["netgate", "pfsense"],
}


def norm(text):
    """Minúsculas, sin guiones/barras bajas/paréntesis y con espacios simples."""
    return re.sub(r"\s+", " ", re.sub(r"[-_()/,;:]", " ", (text or "").lower())).strip()


def product_phrases(vendor, product):
    key = ((vendor or "").lower(), (product or "").lower())
    if key in PRODUCT_ALIASES:
        return PRODUCT_ALIASES[key]
    p = norm(product)
    p = re.sub(r"\s+(firmware|software)$", "", p)
    return [p] if len(p) >= 3 else []


def vendor_phrases(vendor):
    v = (vendor or "").lower()
    return VENDOR_ALIASES.get(v, [norm(v)])


def text_mentions(text, vendor, product):
    t = norm(text)
    return any(v in t for v in vendor_phrases(vendor)) and any(p in t for p in product_phrases(vendor, product))


# ---------------------------------------------------------------- candidatas y caché
def refresh_candidates(products=None, fetch=True):
    """Recalcula qué CVE sin analizar mencionan cada producto del inventario y descarga sus datos del fabricante.

    Devuelve el conjunto de CVE cuyo registro del fabricante es nuevo o ha cambiado (para avisar por email).
    """
    db = get_db()
    if products is None:
        products = [(r["v"], r["p"]) for r in db.execute(
            """SELECT DISTINCT lower(cpe_vendor) v, lower(cpe_product) p FROM devices
               WHERE cpe_vendor!='' AND cpe_product!=''""")]
    since = (datetime.now(timezone.utc) - timedelta(days=CANDIDATE_DAYS)).strftime("%Y-%m-%d")
    unanalyzed = db.execute(
        f"""SELECT id, description, description_en, source, published FROM cves
            WHERE (configurations IS NULL OR configurations='[]' OR vuln_status IN ({','.join('?' * len(UNANALYZED))}))
              AND (vuln_status IS NULL OR vuln_status != 'Rejected') AND published >= ?""",
        list(UNANALYZED) + [since]).fetchall()
    recent = (datetime.now(timezone.utc) - timedelta(days=365)).strftime("%Y-%m-%d")
    changed = set()
    for vendor, product in products:
        sources = VENDOR_SOURCES.get(vendor, [])
        found = {r["id"] for r in unanalyzed
                 if text_mentions(r["description"], vendor, product)
                 or text_mentions(r["description_en"], vendor, product)
                 or (sources and (r["source"] or "").lower() in sources and (r["published"] or "") >= recent)}
        old = {r[0] for r in db.execute("SELECT cve_id FROM cve_candidates WHERE vendor=? AND product=?", (vendor, product))}
        for cid in old - found:
            db.execute("DELETE FROM cve_candidates WHERE vendor=? AND product=? AND cve_id=?", (vendor, product, cid))
        db.executemany("INSERT OR IGNORE INTO cve_candidates(vendor, product, cve_id) VALUES(?,?,?)",
                       [(vendor, product, c) for c in found - old])
        db.commit()
        if fetch:
            for cid in sorted(found):
                try:
                    if fetch_record(cid):
                        changed.add(cid)
                except Exception as e:  # noqa: BLE001
                    log.warning("CVE.org %s: %s", cid, e)
    return changed


def fetch_record(cve_id, force=False):
    """Descarga (o refresca) el registro de CVE.org. Devuelve True si es nuevo o ha cambiado."""
    db = get_db()
    row = db.execute("SELECT * FROM cna_records WHERE cve_id=?", (cve_id,)).fetchone()
    if row and not force:
        fetched = datetime.strptime(row["fetched_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - fetched < REFETCH_AFTER:
            return False
    time.sleep(0.2)
    r = requests.get(CVE_API.format(cve_id), headers=UA, timeout=30)
    if r.status_code == 404:
        affected = []
    else:
        r.raise_for_status()
        affected = ((r.json().get("containers") or {}).get("cna") or {}).get("affected") or []
    data = json.dumps(affected, separators=(",", ":"))
    db.execute("""INSERT INTO cna_records(cve_id, fetched_at, affected) VALUES(?,?,?)
                  ON CONFLICT(cve_id) DO UPDATE SET fetched_at=excluded.fetched_at, affected=excluded.affected""",
               (cve_id, now_iso(), data))
    db.commit()
    return row is None or row["affected"] != data


def record(cve_id):
    row = get_db().execute("SELECT affected FROM cna_records WHERE cve_id=?", (cve_id,)).fetchone()
    return None if row is None else json.loads(row["affected"] or "[]")


# ---------------------------------------------------------------- evaluación
_EMPTY = {"", "*", "n/a", "na", "unspecified", "unknown", "all", "-"}


def _is_version(v):
    return str(v or "").strip().lower() not in _EMPTY


def evaluate(affected, vendor, product, dev_version):
    """Evalúa los datos del fabricante para un equipo. Devuelve (resultado, motivo, detalle)."""
    if affected is None:
        return "unknown", "No se ha podido descargar el registro del fabricante (CVE.org)", {}
    entries = [a for a in affected
               if any(v in norm(a.get("vendor", "")) for v in vendor_phrases(vendor))
               and any(p in norm(a.get("product", "")) for p in product_phrases(vendor, product))]
    products_listed = [f"{a.get('vendor', '?')} / {a.get('product', '?')}" for a in affected][:10]
    if not entries:
        return "unknown", ("El registro del fabricante no menciona este producto" if affected
                           else "El registro del fabricante no incluye productos afectados"), {"listed": products_listed}
    dev = (dev_version or "").strip()
    if not dev:
        return "unknown", "El equipo no tiene versión registrada", {"listed": products_listed}
    listed_affected, any_version_info = [], False
    for a in entries:
        default = (a.get("defaultStatus") or "unknown").lower()
        for e in a.get("versions") or []:
            st = (e.get("status") or "").lower()
            v = str(e.get("version") or "").strip()
            lt, lte = e.get("lessThan"), e.get("lessThanOrEqual")
            if (lt and _is_version(lt)) or (lte and _is_version(lte)):
                any_version_info = True
                start_ok = (not _is_version(v)) or v == "0" or versions.compare(dev, v) >= 0
                end_ok = (versions.compare(dev, lt) < 0) if lt and _is_version(lt) else versions.compare(dev, lte) <= 0
                if start_ok and end_ok:
                    rng = f"{v if _is_version(v) and v != '0' else 'cualquier versión'} ≤ v {'<' if lt else '≤'} {lt or lte}"
                    if st == "affected":
                        return "affected", f"El fabricante indica que el rango {rng} está afectado", {"entry": e}
                    if st == "unaffected":
                        return "unaffected", f"El fabricante indica que el rango {rng} no está afectado", {"entry": e}
            elif _is_version(v):
                any_version_info = True
                if versions.equal(dev, v):
                    if st == "affected":
                        return "affected", f"El fabricante lista la versión {v} como afectada", {"entry": e}
                    if st == "unaffected":
                        return "unaffected", f"El fabricante lista la versión {v} como no afectada", {"entry": e}
                elif st == "affected":
                    listed_affected.append(v)
        if default == "affected" and not any_version_info:
            return "affected", "El fabricante indica que todas las versiones están afectadas", {}
    if listed_affected:
        train = [t for t in versions.tokens(dev) if isinstance(t, int)][:2]
        same = [v for v in listed_affected if [t for t in versions.tokens(v) if isinstance(t, int)][:2] == train]
        if same:
            top = max(same, key=functools.cmp_to_key(versions.compare))
            low = min(same, key=functools.cmp_to_key(versions.compare))
            if versions.compare(dev, top) <= 0:
                return "probable", (f"La versión {dev} no figura en la lista del fabricante, pero es de la rama "
                                    f"{'.'.join(map(str, train))}, cuyas versiones {low}…{top} están afectadas. "
                                    f"Comprueba que la versión registrada es la correcta"), {"same_train": len(same)}
            return "unaffected", (f"La versión {dev} es posterior a todas las versiones afectadas de su rama "
                                  f"(la última afectada es {top})"), {}
        return "unaffected", (f"El fabricante lista {len(listed_affected)} versiones afectadas y ninguna es de la "
                              f"rama de {dev}"), {}
    if not any_version_info:
        return "unknown", "El fabricante menciona el producto pero no indica versiones", {}
    return "unknown", "Los datos del fabricante no permiten decidir para esta versión", {}
