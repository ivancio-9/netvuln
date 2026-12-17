"""Regresión de la incidencia del 17/12/2026: CVE-2026-131526 no aparecía en IKU-FTD01 (Cisco ASA).

Causa: el NVD aún no había analizado la CVE (estado «Received», sin configuraciones CPE) y el motor la descartaba
en silencio. Corrección: datos de versiones del fabricante (CVE.org), estado «pendiente de análisis» y diagnóstico.
"""
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["DATA_DIR"] = tempfile.mkdtemp()

import app.db as dbmod  # noqa: E402
from app import cna, create_app, matcher, notify, nvd, versions  # noqa: E402
from tests import fake_nvd  # noqa: E402
from tests.fake_nvd import cm, cve  # noqa: E402

ASA = "cpe:2.3:o:cisco:adaptive_security_appliance_software"
DESC_131526 = ("A vulnerability in the remote access SSL VPN feature of Cisco Secure Firewall Adaptive Security "
               "Appliance (ASA) Software and Cisco Secure Firewall Threat Defense (FTD) Software could allow an "
               "unauthenticated, remote attacker to cancel the authentication of other users.")


def unanalyzed(cid, desc, score=5.3, sev="MEDIUM"):
    c = cve(cid, score, sev, desc, [], published="2026-12-16T17:17:53.550")
    c["cve"]["vulnStatus"] = "Received"
    del c["cve"]["configurations"]
    return c


fake_nvd.BY_PRODUCT.clear()
fake_nvd.FILLER.clear()
fake_nvd.BY_PRODUCT["cisco:adaptive_security_appliance_software"] = [
    # Analizada por el NVD con rango: afecta a 9.22.0 ≤ v < 9.22.3.50
    cve("CVE-2026-100001", 8.6, "HIGH", "Cisco ASA IKEv2 DoS (analizada, con rango).",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            cm(f"{ASA}:*:*:*:*:*:*:*:*", versionStartIncluding="9.22.0", versionEndExcluding="9.22.3.50")]}]}],
        published="2026-10-01T00:00:00.000"),
    # Analizada con versiones exactas (estilo Cisco)
    cve("CVE-2026-100002", 6.1, "MEDIUM", "Cisco ASA XSS (analizada, versiones exactas).",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            cm(f"{ASA}:9.22.2.32:*:*:*:*:*:*:*"), cm(f"{ASA}:9.22.2.29:*:*:*:*:*:*:*")]}]}],
        published="2026-10-02T00:00:00.000"),
    # Analizada, sólo si corre en un hardware concreto (Firepower 2100)
    cve("CVE-2026-100003", 7.5, "HIGH", "Cisco ASA on Firepower 2100 DoS (condicionada al hardware).",
        [{"operator": "AND", "nodes": [
            {"operator": "OR", "negate": False, "cpeMatch": [cm(f"{ASA}:*:*:*:*:*:*:*:*", versionEndExcluding="9.22.3.50")]},
            {"operator": "OR", "negate": False, "cpeMatch": [
                cm("cpe:2.3:h:cisco:firepower_2110:-:*:*:*:*:*:*:*", vulnerable=False)]}]}],
        published="2026-10-03T00:00:00.000"),
    # La CVE de la incidencia: sin analizar
    unanalyzed("CVE-2026-131526", DESC_131526),
    # Otra sin analizar que menciona ASA pero el fabricante no da versiones
    unanalyzed("CVE-2026-131600", "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software logging issue.", 4.3),
    # Sin analizar, de otro producto (no debe aparecer)
    unanalyzed("CVE-2026-131700", "A heap overflow in Fortinet FortiOS SSL-VPN.", 9.8, "CRITICAL"),
]

CNA = {
    "CVE-2026-131526": [
        {"vendor": "Cisco", "product": "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software",
         "defaultStatus": "unknown", "versions": [{"version": v, "status": "affected"} for v in (
             "9.16.1", "9.16.3", "9.16.3.3", "9.20.1", "9.20.3.7", "9.22.1.1", "9.22.1.2", "9.22.1.3", "9.22.1.6",
             "9.22.2", "9.22.2.4", "9.22.2.29", "9.22.2.32", "9.24.1")]},
        {"vendor": "Cisco", "product": "Cisco Secure Firewall Threat Defense (FTD) Software",
         "defaultStatus": "unknown", "versions": [{"version": "7.4.2", "status": "affected"}]}],
    "CVE-2026-131600": [{"vendor": "Cisco", "product": "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software",
                         "defaultStatus": "unknown", "versions": [{"version": "n/a", "status": "affected"}]}],
}
CNA_CALLS = []


class R:
    def __init__(self, data, status=200):
        self._d, self.status_code = data, status

    def json(self):
        return self._d

    def raise_for_status(self):
        pass


def fake_cna_get(url, headers=None, timeout=None):
    cid = url.rsplit("/", 1)[-1]
    CNA_CALLS.append(cid)
    if cid not in CNA:
        return R({}, 404)
    return R({"containers": {"cna": {"affected": CNA[cid]}}})


nvd._nvd_get = fake_nvd.fake_nvd_get
nvd.sync_kev = fake_nvd.fake_sync_kev
cna.requests.get = fake_cna_get
app = create_app(start_scheduler=False)
db = dbmod.connect()


def tok(c, url="/login"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(url).get_data(as_text=True)).group(1)


def findings(name):
    return {r[0]: (r[1], r[2]) for r in db.execute(
        "SELECT f.cve_id, f.status, f.confidence FROM findings f JOIN devices d ON d.id=f.device_id WHERE d.name=?",
        (name,)) if r[1] != "resuelta"}


def run():
    # ---- comparación de versiones Cisco (prueba 6 del informe)
    c = versions.compare
    assert c("9.22.1.48", "9.22.2.32") == -1 and c("9.22.2.32", "9.22.3.50") == -1 and c("9.22.3.50", "9.22.3.50") == 0
    assert c("9.22.10.1", "9.22.3.50") == 1, "comparación numérica, no lexicográfica"
    assert c("9.8(4)35", "9.8(4)40") == -1 and c("9.16.3.3", "9.16.3") == 1 and c("15.2(4)M10", "15.2(4)M3") == 1
    assert versions.in_range("9.22.2.32", start_incl="9.22.0", end_excl="9.22.3.50")
    assert not versions.in_range("9.22.3.50", start_incl="9.22.0", end_excl="9.22.3.50")
    print("versiones Cisco OK")

    cl = app.test_client()
    cl.post("/setup", data={"username": "admin", "password": "Admin-12345", "csrf": tok(cl, "/setup")})
    cl.post("/login", data={"username": "admin", "password": "Admin-12345", "csrf": tok(cl)})
    t = tok(cl, "/")
    print(nvd.run_sync(reason="test"))
    cl.post("/clientes", data={"csrf": t, "name": "IKU"})
    iku = db.execute("SELECT id FROM clients WHERE name='IKU'").fetchone()[0]

    def add(name, version, hw=""):
        cl.post("/dispositivos/nuevo", data={"csrf": t, "name": name, "client_id": iku, "type": "firewall",
                                             "vendor": "Cisco", "model": "Firepower 1010", "version": version,
                                             "cpe": "cisco:adaptive_security_appliance_software", "hw_cpe": hw})
        import threading
        import time
        for _ in range(100):  # espera a la descarga en segundo plano de los datos del fabricante
            if not [th for th in threading.enumerate() if th.name != "MainThread" and th.daemon]:
                break
            time.sleep(0.1)
        return db.execute("SELECT id FROM devices WHERE name=?", (name,)).fetchone()[0]

    # ---- el caso de la incidencia: versión registrada 9.22.1.48
    dev = add("IKU-FTD01", "9.22.1.48")
    f = findings("IKU-FTD01")
    assert f["CVE-2026-100001"] == ("abierta", "confirmada"), f  # analizada con rango
    assert "CVE-2026-100002" not in f, "9.22.1.48 no es ninguna de las versiones exactas"
    assert f["CVE-2026-100003"] == ("abierta", "revisar"), "condicionada al hardware, sin CPE de hardware"
    assert f["CVE-2026-131526"] == ("abierta", "fabricante_probable"), f  # la CVE de la incidencia ya aparece
    assert f["CVE-2026-131600"] == ("pendiente", "sin_datos"), f
    assert "CVE-2026-131700" not in f, "una CVE de FortiOS no debe aparecer en un ASA"
    print("IKU-FTD01 9.22.1.48:", f)

    # ---- versión real del firmware 9.22.2.32 (prueba 6 + recálculo al cambiar versión, prueba 8)
    cl.post(f"/dispositivos/{dev}/version", data={"csrf": t, "version": "9.22.2.32"})
    f = findings("IKU-FTD01")
    assert f["CVE-2026-131526"] == ("abierta", "fabricante"), f
    assert f["CVE-2026-100002"] == ("abierta", "confirmada")
    # ---- versión corregida 9.22.3.50: desaparecen las de la rama 9.22
    cl.post(f"/dispositivos/{dev}/version", data={"csrf": t, "version": "9.22.3.50"})
    f = findings("IKU-FTD01")
    assert "CVE-2026-131526" not in f and "CVE-2026-100001" not in f and "CVE-2026-100002" not in f, f
    assert f["CVE-2026-131600"] == ("pendiente", "sin_datos")
    # ---- otras ramas
    add("ASA-918", "9.18.4.22")
    assert "CVE-2026-131526" not in findings("ASA-918"), "rama no listada por el fabricante"
    add("ASA-920", "9.20.3.7")
    assert findings("ASA-920")["CVE-2026-131526"] == ("abierta", "fabricante")
    # ---- hardware conocido y distinto: la condicionada se descarta; igual: se confirma
    add("ASA-1010-HW", "9.22.2.32", hw="cisco:firepower_1010")
    assert "CVE-2026-100003" not in findings("ASA-1010-HW")
    add("ASA-2110-HW", "9.22.2.32", hw="cisco:firepower_2110")
    assert findings("ASA-2110-HW")["CVE-2026-100003"] == ("abierta", "confirmada")
    print("ramas, versión corregida y hardware OK")

    # ---- los pendientes no cuentan como CVE abiertas, pero se ven
    cl.post(f"/dispositivos/{dev}/version", data={"csrf": t, "version": "9.22.1.48"})
    html = cl.get("/dispositivos").get_data(as_text=True)
    assert "1 sin analizar" in html
    html = cl.get(f"/dispositivos/{dev}?estado=pendiente").get_data(as_text=True)
    assert "CVE-2026-131600" in html and "No significa que el equipo esté a salvo" in html
    html = cl.get(f"/dispositivos/{dev}").get_data(as_text=True)
    assert "CVE-2026-131526" in html and "Probable · revisa la versión" in html

    # ---- diagnóstico (pruebas 1–5 y 7 del informe)
    def diag(cid, d=dev):
        import html as _html
        return _html.unescape(cl.get(f"/diagnostico?cve={cid}&dispositivo={d}").get_data(as_text=True))
    h = diag("CVE-2026-131526")
    assert "Afectado" in h and "Received" in h and "no figura en la lista del fabricante" in h and "9.22.1.1…9.22.2.32" in h, h[-3000:]
    assert '"result": "VULNERABLE"' in h and '"has_cpe_configuration": false' in h
    h = diag("CVE-2026-100001")
    assert "Afectado" in h and "≥ 9.22.0 y < 9.22.3.50" in h and "✅ dentro" in h
    h = diag("CVE-2026-100002")
    assert "No afectado" in h and "no está en ninguno de los rangos" in h
    h = diag("CVE-2026-131600")
    assert "Pendiente de análisis" in h
    h = diag("CVE-2026-131700")
    assert "PENDING_ANALYSIS" in h and "revisa el producto CPE" in h
    h = diag("CVE-2026-999999")
    assert "No está en la base local" in h and "Descargar del NVD ahora" in h
    assert "formato CVE-AAAA-NNNN" in cl.get("/diagnostico?cve=nada&dispositivo=1").get_data(as_text=True)
    print("diagnóstico OK")

    # ---- el NVD analiza la CVE: pasa a confirmada; la pendiente analizada sin el producto desaparece
    sent = []
    notify.send_email = lambda s, h, x, to=None: sent.append((to[0], s, h))
    with app.app_context():
        dbmod.set_setting("smtp_host", "smtp.test")
        dbmod.set_setting("email_to", "yo@test.es")
        dbmod.set_setting("email_mode", "inmediato")
    analyzed = cve("CVE-2026-131526", 5.3, "MEDIUM", DESC_131526,
                   [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
                       cm(f"{ASA}:*:*:*:*:*:*:*:*", versionStartIncluding="9.22.0", versionEndExcluding="9.22.3.50")]}]}],
                   published="2026-12-16T17:17:53.550")
    other = cve("CVE-2026-131600", 4.3, "MEDIUM", "Cisco ASA logging issue.",
                [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
                    cm("cpe:2.3:a:cisco:secure_firewall_management_center:*:*:*:*:*:*:*:*", versionEndExcluding="7.4")]}]}])
    fake_nvd.INCREMENTAL[:] = [analyzed, other]
    print(nvd.run_sync(reason="test NVD analiza"))
    f = findings("IKU-FTD01")
    assert f["CVE-2026-131526"] == ("abierta", "confirmada"), f
    assert "CVE-2026-131600" not in f, f
    assert not db.execute("SELECT 1 FROM cve_candidates WHERE cve_id='CVE-2026-131526'").fetchone()
    assert sent == [], "ya estaba abierta (según el fabricante): no se vuelve a avisar"
    print("transición a análisis del NVD OK")

    # ---- CVE nueva sin analizar con datos del fabricante -> aviso por email
    fake_nvd.INCREMENTAL[:] = [unanalyzed("CVE-2026-131800", "Cisco Secure Firewall Adaptive Security Appliance (ASA) "
                                                             "Software SNMP denial of service.", 8.6, "HIGH")]
    CNA["CVE-2026-131800"] = [{"vendor": "Cisco", "product": "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software",
                               "defaultStatus": "unaffected", "versions": [
                                   {"version": "9.22.0", "lessThan": "9.22.3.50", "status": "affected", "versionType": "custom"}]}]
    print(nvd.run_sync(reason="test nueva sin analizar"))
    assert findings("IKU-FTD01")["CVE-2026-131800"] == ("abierta", "fabricante")
    assert sent and "CVE-2026-131800" in sent[0][2] and "Según el fabricante" in sent[0][2], sent
    print("aviso de CVE nueva con datos del fabricante OK")

    # ---- CVE con descripción traducida (sin el nombre del producto) publicada por Cisco
    tr = unanalyzed("CVE-2026-131900", "A vulnerability in Cisco Secure Firewall ASA and FTD web services.", 7.5, "HIGH")
    tr["cve"]["descriptions"] = [{"lang": "es", "value": "Una vulnerabilidad en los servicios web del cortafuegos de Cisco."},
                                 {"lang": "en", "value": "A vulnerability in the web services of the Cisco firewall."}]
    tr["cve"]["sourceIdentifier"] = "psirt@cisco.com"
    otra = unanalyzed("CVE-2026-131901", "Una vulnerabilidad en Cisco Webex.", 6.5)
    otra["cve"]["sourceIdentifier"] = "psirt@cisco.com"
    CNA["CVE-2026-131900"] = [{"vendor": "Cisco", "product": "Cisco Adaptive Security Appliance (ASA) Software",
                               "defaultStatus": "unknown", "versions": [{"version": "9.22.1.48", "status": "affected"}]}]
    CNA["CVE-2026-131901"] = [{"vendor": "Cisco", "product": "Cisco Webex Meetings", "defaultStatus": "unknown",
                               "versions": [{"version": "45.1", "status": "affected"}]}]
    fake_nvd.INCREMENTAL[:] = [tr, otra]
    nvd.run_sync(reason="test traducida")
    f = findings("IKU-FTD01")
    assert f["CVE-2026-131900"] == ("abierta", "fabricante"), f
    assert "CVE-2026-131901" not in f, "una CVE de Webex no debe aparecer ni como «sin analizar»"
    print("CVE con descripción traducida, detectada por ser de Cisco OK")

    # ---- el solape de la actualización incremental es de 2 días
    from datetime import datetime, timedelta, timezone
    fake_nvd.CALLS.clear()
    nvd.run_sync(reason="test solape")
    start = [c for c in fake_nvd.CALLS if "lastModStartDate" in c][0]["lastModStartDate"]
    gap = datetime.now(timezone.utc) - datetime.strptime(start[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    assert gap > timedelta(days=1, hours=23), gap
    print("solape de 2 días en la actualización incremental OK")

    # ---- Excel
    import io
    from openpyxl import load_workbook
    wb = load_workbook(io.BytesIO(cl.get(f"/exportar/dispositivos.xlsx?cliente={iku}").data))
    rows = {r[5]: r for r in wb["CVE pendientes"].iter_rows(min_row=2, values_only=True) if r[1] == "IKU-FTD01"}
    assert "Según el fabricante" in rows["CVE-2026-131800"][11], rows["CVE-2026-131800"]
    print("TODO OK (incidencia Cisco)")


if __name__ == "__main__":
    run()
