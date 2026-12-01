import io
import os
import re
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["DATA_DIR"] = tempfile.mkdtemp()

import app.db as dbmod  # noqa: E402
from app import create_app, notify, nvd, versions  # noqa: E402
from tests import fake_nvd  # noqa: E402

nvd._nvd_get = fake_nvd.fake_nvd_get
nvd.sync_kev = fake_nvd.fake_sync_kev
nvd.PAGE = 4  # páginas pequeñas para probar la paginación y la reanudación

CSV = (
    "cliente;nombre;tipo;fabricante;modelo;version;ip;url_gestion;ubicacion;numero_serie;cpe;cpe_hardware;notas\n"
    "Clínica Dental Sol;FW-Central;firewall;Fortinet;FortiGate 60F;7.2.5;10.0.0.1;;CPD;;;;\n"
    "Clínica Dental Sol;FW-Backup;firewall;Fortinet;FortiGate 40F;7.2.8;10.0.0.2;;CPD;;fortinet:fortios;;\n"
    "Clínica Dental Sol;CAM-Recepcion;camara;Hikvision;DS-2CD2143G0-I;V5.5.0 build 170725;10.0.0.50;;Recepción;;hikvision:ds-2cd2x43g0_firmware;hikvision:ds-2cd2143g0-i;\n"
    "Clínica Dental Sol;CAM-Parking;camara;Hikvision;DS-2CD2043G0;5.5.0;10.0.0.51;;Parking;;hikvision:ds-2cd2x43g0_firmware;;\n"
    "Transportes Ruiz;SW-Core;switch;Cisco;Catalyst 9300;17.9.4;172.16.0.2;;Nave 1;;cisco:ios_xe;;\n"
    "Transportes Ruiz;RT-Mikrotik;router;MikroTik;RB5009;6.49.10;172.16.0.1;https://172.16.0.1:8443;Nave 1;;;;\n"
    "Transportes Ruiz;EX-Acceso;switch;Juniper;EX2300;21.2R3-S2;172.16.0.3;;Nave 2;;juniper:junos;;\n"
    "Transportes Ruiz;AP-Oficina;ap;Ubiquiti;U6-Lite;6.6.77;172.16.0.20;;Oficina;;;;\n"
)


def test_versions():
    c = versions.compare
    assert c("7.2.5", "7.2.7") == -1
    assert c("7.2.10", "7.2.9") == 1
    assert c("16.12.04", "16.12.4") == 0
    assert c("7.2", "7.2.0") == 0
    assert c("7.2.0rc1", "7.2.0") == -1
    assert c("v7.2.5", "7.2.5") == 0
    assert c("V5.5.800 build 210628", "5.5.800") == 1
    assert c("6.49.10", "6.49.7") == 1
    assert c("15.2(4)M3", "15.2(4)M10") == -1
    assert c("21.2R3-S2", "21.2R3-S4") == -1
    assert versions.equal("21.2R3-S2", "21.2r3-s2")
    assert versions.in_range("7.2.5", start_incl="7.2.0", end_excl="7.2.7")
    assert not versions.in_range("7.2.7", start_incl="7.2.0", end_excl="7.2.7")
    assert versions.in_range("7.2.4", end_incl="7.2.4")
    print("versiones OK")


def wait_sync():
    time.sleep(0.2)
    for _ in range(100):
        if not nvd.is_running():
            break
        time.sleep(0.1)
    time.sleep(0.2)


def run():
    test_versions()
    app = create_app(start_scheduler=False)
    cl = app.test_client()
    assert "/setup" in cl.get("/").location
    cl.post("/setup", data={"username": "admin", "password": "supersecreta"})
    assert cl.post("/login", data={"username": "admin", "password": "supersecreta"}).status_code == 302
    csrf = re.search(r'name="csrf" value="([^"]+)"', cl.get("/").get_data(as_text=True)).group(1)
    db = dbmod.connect()

    # --- descarga completa interrumpida y reanudada
    fake_nvd.FAIL_AFTER[0] = 2
    print("1ª:", nvd.run_sync(reason="test"))
    idx = int(dbmod.get_setting("full_db_index"))
    assert idx == 8 and not nvd.full_db_ready(), idx
    fake_nvd.CALLS.clear()
    print("2ª:", nvd.run_sync(reason="test"))
    assert fake_nvd.CALLS[0]["startIndex"] == 8, "reanuda por donde iba"
    assert nvd.full_db_ready()
    total = db.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    assert total == 29, total
    print("descarga completa y reanudación OK")

    # --- importación CSV: con la base completa el cruce es inmediato
    r = cl.post("/importar", data={"csrf": csrf, "update": "1", "file": (io.BytesIO(CSV.encode()), "inv.csv")},
                content_type="multipart/form-data")
    assert r.status_code == 302
    dev = {r["name"]: r for r in db.execute("SELECT * FROM devices")}

    def open_cves(name):
        return {r["cve_id"]: r["confidence"] for r in db.execute(
            "SELECT cve_id, confidence FROM findings WHERE device_id=? AND status='abierta'", (dev[name]["id"],))}

    assert set(open_cves("FW-Central")) == {"CVE-2024-21762", "CVE-2024-23113", "CVE-2024-26010"}
    assert set(open_cves("FW-Backup")) == {"CVE-2024-26010"}
    assert open_cves("CAM-Recepcion") == {"CVE-2021-36260": "confirmada"}
    assert open_cves("CAM-Parking") == {"CVE-2021-36260": "revisar"}
    assert set(open_cves("SW-Core")) == {"CVE-2023-20198"}
    assert set(open_cves("RT-Mikrotik")) == {"CVE-2024-54772"}
    assert set(open_cves("EX-Acceso")) == {"CVE-2023-36844"}
    assert open_cves("AP-Oficina") == {}
    print("cruce al importar OK")

    # --- alta manual: comprobación inmediata con mensaje
    r = cl.post("/dispositivos/nuevo", data={"csrf": csrf, "name": "FW-Nuevo", "new_client": "Gestoría Pérez",
                                             "type": "firewall", "vendor": "Fortinet", "model": "FortiGate 30G",
                                             "version": "7.4.1", "cpe": "fortinet:fortios"}, follow_redirects=True)
    page = r.get_data(as_text=True)
    assert "Comprobado contra 4 CVE de fortinet:fortios: 1 afectan a la versión 7.4.1" in page, page[:3000]
    assert "CVE-2024-21762" in page
    r = cl.post("/dispositivos/nuevo", data={"csrf": csrf, "name": "SW-Raro", "type": "switch",
                                             "version": "1.0", "cpe": "fortinet:fortoss"}, follow_redirects=True)
    assert "No hay ninguna CVE registrada para «fortinet:fortoss»" in r.get_data(as_text=True)
    # buscador local de CPE
    j = cl.get("/api/cpe?q=forti").get_json()
    assert j[0]["vendor"] == "fortinet" and j[0]["local"]
    print("alta con comprobación inmediata y buscador local OK")

    # --- actualizar versión
    cl.post(f"/dispositivos/{dev['FW-Central']['id']}/version", data={"csrf": csrf, "version": "7.2.11"})
    assert open_cves("FW-Central") == {}
    print("actualización de versión OK")

    # --- páginas
    for url in ["/", "/dispositivos", "/cves", "/cves/CVE-2021-36260", "/clientes", "/importar", "/ajustes",
                "/usuarios", "/perfil", f"/dispositivos/{dev['SW-Core']['id']}", "/dispositivos/nuevo",
                "/exportar/dispositivos.csv", "/exportar/hallazgos.csv", "/plantilla.csv", "/api/estado"]:
        assert cl.get(url).status_code == 200, url

    # --- CVE nueva en actualización incremental -> email por cliente (y no en la descarga inicial)
    sent = []
    notify.send_email = lambda subject, html, text, to=None: sent.append((tuple(to), subject, text))
    with app.app_context():
        dbmod.set_setting("smtp_host", "smtp.test")
        dbmod.set_setting("email_to", "yo@test.es")
    ruiz = db.execute("SELECT id FROM clients WHERE name='Transportes Ruiz'").fetchone()[0]
    sol = db.execute("SELECT id FROM clients WHERE name='Clínica Dental Sol'").fetchone()[0]
    r = cl.post("/clientes", data={"csrf": csrf, "id": ruiz, "name": "Transportes Ruiz",
                                   "emails": "it@ruiz.es; jefe@ruiz.es,yo@test.es", "notes": ""})
    assert db.execute("SELECT emails FROM clients WHERE id=?", (ruiz,)).fetchone()[0] == "it@ruiz.es, jefe@ruiz.es, yo@test.es"
    r = cl.post("/clientes", data={"csrf": csrf, "id": sol, "name": "Clínica Dental Sol", "emails": "mal@", "notes": ""},
                follow_redirects=True)
    assert "no parecen válidas: mal@" in r.get_data(as_text=True)
    cl.post("/clientes", data={"csrf": csrf, "id": sol, "name": "Clínica Dental Sol", "emails": "admin@clinicasol.es"})
    fake_nvd.INCREMENTAL.append(fake_nvd.cve(
        "CVE-2026-99999", 8.8, "HIGH", "Nueva CVE de prueba en RouterOS.",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            fake_nvd.cm("cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*", versionEndExcluding="7.0")]}]}]))
    fake_nvd.INCREMENTAL.append(fake_nvd.cve(
        "CVE-2026-88888", 9.1, "CRITICAL", "Nueva CVE de prueba en Hikvision.",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            fake_nvd.cm("cpe:2.3:o:hikvision:ds-2cd2x43g0_firmware:*:*:*:*:*:*:*:*", versionEndExcluding="9")]}]}]))
    cl.post(f"/dispositivos/{dev['RT-Mikrotik']['id']}/comprobar", data={"csrf": csrf})
    wait_sync()
    assert "CVE-2026-99999" in open_cves("RT-Mikrotik")
    by_to = {t[0][0]: t for t in sent}
    assert set(by_to) == {"yo@test.es", "it@ruiz.es", "jefe@ruiz.es", "admin@clinicasol.es"}, list(by_to)
    assert len(sent) == 4, "cada persona recibe un solo email aunque esté en dos sitios"
    assert "CVE-2026-99999" in by_to["it@ruiz.es"][2] and "CVE-2026-88888" not in by_to["it@ruiz.es"][2]
    assert "CVE-2026-88888" in by_to["admin@clinicasol.es"][2] and "CVE-2026-99999" not in by_to["admin@clinicasol.es"][2]
    assert "CVE-2026-99999" in by_to["yo@test.es"][2] and "CVE-2026-88888" in by_to["yo@test.es"][2]
    assert "de Transportes Ruiz" in by_to["it@ruiz.es"][1] and "2 clientes" in by_to["yo@test.es"][1]
    sent.clear()
    print(nvd.run_sync(reason="test"))
    assert not sent, "no se repiten avisos ya enviados"
    r = cl.post("/clientes", data={"csrf": csrf, "id": ruiz, "test": "1", "name": "x"}, follow_redirects=True)
    assert "Email de prueba enviado a it@ruiz.es, jefe@ruiz.es, yo@test.es" in r.get_data(as_text=True)
    print("emails por cliente OK")

    # --- modo por producto sigue funcionando
    with app.app_context():
        dbmod.set_setting("cve_mode", "productos")
    db.execute("UPDATE products SET last_sync=NULL")
    db.commit()
    print("productos:", nvd.run_sync(reason="test"))
    assert set(open_cves("SW-Core")) == {"CVE-2023-20198"}
    assert cl.post("/sincronizar", data={}).status_code == 400  # CSRF
    print("TODO OK")


if __name__ == "__main__":
    run()
