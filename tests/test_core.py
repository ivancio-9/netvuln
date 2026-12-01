import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["DATA_DIR"] = tempfile.mkdtemp()

import app.db as dbmod  # noqa: E402
from app import create_app, nvd, versions  # noqa: E402
from tests import fake_nvd  # noqa: E402

nvd._nvd_get = fake_nvd.fake_nvd_get
nvd.sync_kev = fake_nvd.fake_sync_kev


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


def run():
    test_versions()
    app = create_app(start_scheduler=False)
    app.config["TESTING"] = True
    cl = app.test_client()

    # primer arranque -> setup
    r = cl.get("/")
    assert r.status_code == 302 and "/setup" in r.location
    cl.post("/setup", data={"username": "admin", "password": "supersecreta"})
    r = cl.post("/login", data={"username": "admin", "password": "supersecreta"})
    assert r.status_code == 302
    page = cl.get("/").get_data(as_text=True)
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)

    # importación CSV (con ; como Excel en español)
    csv_text = (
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
    import io
    r = cl.post("/importar", data={"csrf": csrf, "update": "1",
                                   "file": (io.BytesIO(csv_text.encode("utf-8")), "inv.csv")},
                content_type="multipart/form-data")
    assert r.status_code == 302, r.status_code
    # esperar a la sincronización en segundo plano
    import time
    for _ in range(50):
        if not nvd.is_running():
            break
        time.sleep(0.1)
    time.sleep(0.3)
    db = dbmod.connect()
    dev = {r["name"]: r for r in db.execute("SELECT * FROM devices")}
    assert dev["FW-Central"]["cpe_vendor"] == "fortinet", "CPE deducido del fabricante/modelo"
    assert dev["RT-Mikrotik"]["cpe_product"] == "routeros"

    def open_cves(name):
        return {r["cve_id"]: r["confidence"] for r in db.execute(
            "SELECT f.cve_id, f.confidence FROM findings f WHERE f.device_id=? AND f.status='abierta'",
            (dev[name]["id"],))}

    fc = open_cves("FW-Central")
    assert set(fc) == {"CVE-2024-21762", "CVE-2024-23113", "CVE-2024-26010"}, fc  # 27997 sólo hasta 7.2.4
    assert set(open_cves("FW-Backup")) == {"CVE-2024-26010"}
    assert open_cves("CAM-Recepcion") == {"CVE-2021-36260": "confirmada"}
    assert open_cves("CAM-Parking") == {"CVE-2021-36260": "revisar"}
    assert set(open_cves("SW-Core")) == {"CVE-2023-20198"}
    assert set(open_cves("RT-Mikrotik")) == {"CVE-2024-54772"}
    assert set(open_cves("EX-Acceso")) == {"CVE-2023-36844"}
    assert open_cves("AP-Oficina") == {}
    print("cruce CVE OK")

    # actualizar versión -> se resuelven
    page = cl.get(f"/dispositivos/{dev['FW-Central']['id']}").get_data(as_text=True)
    assert "CVE-2024-21762" in page and "Explotada (KEV)" in page
    cl.post(f"/dispositivos/{dev['FW-Central']['id']}/version", data={"csrf": csrf, "version": "7.2.11"})
    assert set(open_cves("FW-Central")) == set(), open_cves("FW-Central")
    st = {r["cve_id"]: r["status"] for r in db.execute("SELECT * FROM findings WHERE device_id=?", (dev["FW-Central"]["id"],))}
    assert all(s == "resuelta" for s in st.values())
    print("actualización de versión OK")

    # todas las páginas cargan
    for url in ["/", "/dispositivos", "/dispositivos?estado=afectados", "/cves", "/cves/CVE-2021-36260", "/clientes",
                "/importar", "/ajustes", "/usuarios", "/perfil", f"/dispositivos/{dev['SW-Core']['id']}/editar",
                "/dispositivos/nuevo", "/exportar/dispositivos.csv", "/exportar/hallazgos.csv", "/plantilla.csv"]:
        r = cl.get(url)
        assert r.status_code == 200, (url, r.status_code)
    # aceptar riesgo
    fid = db.execute("SELECT id FROM findings WHERE device_id=? AND status='abierta'", (dev["RT-Mikrotik"]["id"],)).fetchone()[0]
    cl.post(f"/hallazgos/{fid}/estado", data={"csrf": csrf, "action": "aceptar", "note": "Winbox no expuesto"})
    assert db.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()[0] == "aceptada"

    # email: hallazgo nuevo en sincronización incremental
    sent = []
    from app import notify
    notify.send_email = lambda s, h, t: sent.append(s)
    dbmod.set_setting = dbmod.set_setting
    with app.app_context():
        from app.db import set_setting
        set_setting("smtp_host", "smtp.test")
        set_setting("email_to", "yo@test")
    fake_nvd.ROUTEROS.append(fake_nvd.cve(
        "CVE-2025-99999", 8.8, "HIGH", "Nueva CVE de prueba en RouterOS.",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            fake_nvd.cm("cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*", versionEndExcluding="7.0")]}]}]))
    print(nvd.run_sync(reason="test"))
    assert sent and "1 CVE nuevas" in sent[0], sent
    # CSRF
    assert cl.post("/sincronizar", data={}).status_code == 400
    print("emails y CSRF OK")
    print("TODO OK")


if __name__ == "__main__":
    run()
