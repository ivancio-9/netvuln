"""Pruebas de servidores: informes del agente (Ubuntu real + Debian/CentOS/Windows simulados), MSRC, fin de soporte."""
import io
import json
import os
import re
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["DATA_DIR"] = tempfile.mkdtemp()

import app.db as dbmod  # noqa: E402
from app import create_app, notify, nvd, servers  # noqa: E402
from tests import fake_nvd  # noqa: E402

nvd._nvd_get = fake_nvd.fake_nvd_get
nvd.sync_kev = fake_nvd.fake_sync_kev
app = create_app(start_scheduler=False)
db = dbmod.connect()

# ------------------------------------------------------------------ datos externos simulados
EOL = {
    "ubuntu": [{"cycle": "24.04", "eol": "2029-05-31", "extendedSupport": "2036-04-25"},
               {"cycle": "20.04", "eol": "2025-05-29", "extendedSupport": "2030-04-23"}],
    "debian": [{"cycle": "12", "eol": "2026-06-10", "extendedSupport": "2028-06-30"},
               {"cycle": "11", "eol": "2024-08-14", "extendedSupport": "2026-08-31"}],
    "centos": [{"cycle": "7", "eol": "2024-06-30", "extendedSupport": False}],
    "centos-stream": [{"cycle": "9", "eol": "2027-05-31"}],
    "windows-server": [{"cycle": "2025", "eol": "2034-11-14", "support": "2029-11-13", "extendedSupport": False}],
}

NS = 'xmlns="http://www.icasi.org/CVRF/schema/cvrf/1.1" xmlns:prod="http://www.icasi.org/CVRF/schema/prod/1.1" xmlns:vuln="http://www.icasi.org/CVRF/schema/vuln/1.1"'


def vuln(cve, title, kb, fixed, sev="Important", score="7.8"):
    pids = "".join(f"<vuln:ProductID>{p}</vuln:ProductID>" for p in ("12436", "12437"))
    return f"""<vuln:Vulnerability Ordinal="1"><vuln:Title>{title}</vuln:Title><vuln:CVE>{cve}</vuln:CVE>
      <vuln:Threats><vuln:Threat Type="Impact"><vuln:Description>Elevation of Privilege</vuln:Description>{pids}</vuln:Threat>
        <vuln:Threat Type="Severity"><vuln:Description>{sev}</vuln:Description>{pids}</vuln:Threat></vuln:Threats>
      <vuln:CVSSScoreSets><vuln:ScoreSet><vuln:BaseScore>{score}</vuln:BaseScore><vuln:TemporalScore>6.8</vuln:TemporalScore>
        <vuln:Vector>CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H</vuln:Vector><vuln:ProductID>12436</vuln:ProductID></vuln:ScoreSet></vuln:CVSSScoreSets>
      <vuln:Remediations>
        <vuln:Remediation Type="Vendor Fix"><vuln:Description>{kb}</vuln:Description>
          <vuln:URL>https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB{kb}</vuln:URL><vuln:Supercedence>5066835</vuln:Supercedence>
          {pids}<vuln:ProductID>11999</vuln:ProductID><vuln:AffectedFiles /><vuln:RestartRequired>Yes</vuln:RestartRequired>
          <vuln:SubType>Security Update</vuln:SubType><vuln:FixedBuild>{fixed}</vuln:FixedBuild></vuln:Remediation>
        <vuln:Remediation Type="Release Notes"><vuln:Description>{kb}</vuln:Description>{pids}</vuln:Remediation>
      </vuln:Remediations></vuln:Vulnerability>"""


def cvrf(vulns):
    return f"""<?xml version="1.0" encoding="utf-8"?><cvrfdoc {NS}><DocumentTitle>November 2025 Security Updates</DocumentTitle>
    <prod:ProductTree><prod:Branch Type="Vendor" Name="Microsoft"><prod:Branch Type="Product Family" Name="Windows">
      <prod:FullProductName ProductID="12436" CPE="cpe:2.3:o:microsoft:windows_server_2025:*">Windows Server 2025</prod:FullProductName>
      <prod:FullProductName ProductID="12437">Windows Server 2025 (Server Core installation)</prod:FullProductName>
      <prod:FullProductName ProductID="11999">Windows 11 Version 24H2 for x64-based Systems</prod:FullProductName>
    </prod:Branch></prod:Branch></prod:ProductTree>{''.join(vulns)}</cvrfdoc>""".encode()


DOCS = {
    "2025-Oct": cvrf([vuln("CVE-2025-50001", "Windows Kernel EoP", "5066835", "10.0.26100.6899", "Critical", "8.8")]),
    "2025-Nov": cvrf([vuln("CVE-2025-60703", "Windows Remote Desktop EoP", "5068861", "10.0.26100.7171"),
                      vuln("CVE-2024-21762", "Ya explotada (en KEV)", "5068861", "10.0.26100.7171", "Critical", "9.8")]),
}


class FakeResp:
    def __init__(self, data=None, content=b"", status=200):
        self._data, self.content, self.status_code = data, content, status

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


def fake_get(url, headers=None, timeout=None, params=None):
    if "endoflife.date" in url:
        prod = url.rsplit("/", 1)[-1].replace(".json", "")
        return FakeResp(EOL.get(prod, []))
    if url.endswith("/cvrf/v3.0/updates"):
        return FakeResp({"value": [
            {"ID": k, "DocumentTitle": f"{k} Security Updates", "InitialReleaseDate": f"{k[:4]}-{ {'Oct': '10', 'Nov': '11', 'Dec': '12'}[k[5:]] }-14T08:00:00Z",
             "CurrentReleaseDate": "2025-11-20T00:00:00Z", "CvrfUrl": f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{k}"}
            for k in DOCS] + [{"ID": "1999-Sep", "DocumentTitle": "Mariner Release Notes", "InitialReleaseDate": "1999-09-02",
                               "CurrentReleaseDate": "x", "CvrfUrl": "x"}]})
    if "/cvrf/v3.0/cvrf/" in url:
        return FakeResp(content=DOCS[url.rsplit("/", 1)[-1]])
    raise AssertionError(url)


servers.requests.get = fake_get
servers.MSRC_MONTHS = 400  # los boletines simulados son de 2025


def tok(c, url="/login"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(url).get_data(as_text=True)).group(1)


def report(token, data):
    from datetime import datetime as _dt, timedelta as _td, timezone as _tz
    hace_2_min = (_dt.now(_tz.utc) - _td(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    db.execute("UPDATE servers SET last_report=? WHERE last_report IS NOT NULL", (hace_2_min,))  # límite 1/minuto
    db.commit()
    return app.test_client().post("/api/agente/informe", json=data, headers={"Authorization": f"Bearer {token}"})


def create_server(cl, csrf, name, client_id):
    html = cl.post("/servidores/nuevo", data={"csrf": csrf, "name": name, "client_id": client_id}).get_data(as_text=True)
    token = re.search(r"--token (nv_[A-Za-z0-9_\-]+)", html).group(1)
    assert f"-Token &#39;{token}&#39;" in html and "instalar.ps1" in html
    sid = db.execute("SELECT id FROM servers WHERE name=?", (name,)).fetchone()[0]
    return token, sid


def open_cves(sid):
    return {r[0] for r in db.execute("SELECT cve_id FROM server_cves WHERE server_id=? AND status='abierta'", (sid,))}


def run():
    cl = app.test_client()
    cl.post("/setup", data={"username": "admin", "password": "Admin-12345", "csrf": tok(cl, "/setup")})
    cl.post("/login", data={"username": "admin", "password": "Admin-12345", "csrf": tok(cl)})
    csrf = tok(cl, "/")
    print(nvd.run_sync(reason="test"))  # base completa simulada (para gravedades del NVD/KEV)
    for name, emails in (("Clínica Dental Sol", "admin@clinicasol.es"), ("Transportes Ruiz", "it@ruiz.es")):
        cl.post("/clientes", data={"csrf": csrf, "name": name, "emails": emails})
    sol = db.execute("SELECT id FROM clients WHERE name='Clínica Dental Sol'").fetchone()[0]
    ruiz = db.execute("SELECT id FROM clients WHERE name='Transportes Ruiz'").fetchone()[0]

    # ---- scripts del agente descargables sin sesión
    anon = app.test_client()
    for n in ("instalar.sh", "netvuln-agent.sh", "instalar.ps1", "netvuln-agent.ps1"):
        r = anon.get(f"/agente/{n}")
        assert r.status_code == 200 and "text/plain" in r.headers["Content-Type"], n
    assert b"\r\n" in anon.get("/agente/netvuln-agent.ps1").data
    assert anon.get("/agente/../db.py").status_code == 404
    print("descarga de scripts OK")

    # ---- Ubuntu: informe REAL generado por el agente en este equipo
    tok_u, sid_u = create_server(cl, csrf, "SRV-UBUNTU", sol)
    real = json.load(open("/tmp/report.json"))
    r = report(tok_u, real)
    assert r.status_code == 200, r.get_data(as_text=True)
    j = r.get_json()
    assert j["actualizaciones"] == len(real["updates"]) and j["de_seguridad"] > 0, j
    expected = {c for u in real["updates"] for c in u["cves"]}
    assert open_cves(sid_u) == expected and len(expected) > 100
    assert db.execute("SELECT notified FROM server_cves WHERE server_id=? LIMIT 1", (sid_u,)).fetchone()[0] == 1, \
        "el primer informe no genera emails"
    print(f"Ubuntu real: {j['actualizaciones']} actualizaciones, {j['de_seguridad']} de seguridad, {len(expected)} CVE OK")

    # ---- autenticación y límites del API
    assert report("nv_inventado", real).status_code == 401
    assert app.test_client().post("/api/agente/informe", json=real).status_code == 401
    for _ in range(5):
        app.test_client().post("/api/agente/informe", json={}, headers={"Authorization": "Bearer nv_malo"})
    r = app.test_client().post("/api/agente/informe", json=real, headers={"Authorization": f"Bearer {tok_u}"})
    assert r.status_code == 429, "IP bloqueada tras 5 tokens erróneos"
    db.execute("DELETE FROM login_attempts")
    db.commit()
    c2 = app.test_client()
    assert c2.post("/api/agente/informe", json=real, headers={"Authorization": f"Bearer {tok_u}"}).status_code == 200
    assert c2.post("/api/agente/informe", json=real, headers={"Authorization": f"Bearer {tok_u}"}).status_code == 429, \
        "máximo un informe por minuto"
    assert report(tok_u, {"os": {"family": "amiga"}}).status_code == 400
    assert report(tok_u, "no es json").status_code == 400
    print("API del agente: token, límites y validación OK")

    # ---- Debian 11 (soporte LTS terminado en agosto de 2026) con dos actualizaciones
    tok_d, sid_d = create_server(cl, csrf, "SRV-DEBIAN", ruiz)
    deb = {"agent_version": "1.0", "hostname": "debian11", "os": {"family": "linux", "id": "debian", "version_id": "11",
           "name": "Debian GNU/Linux 11 (bullseye)", "kernel": "5.10.0-30-amd64"}, "reboot_required": True,
           "package_manager": "apt", "cve_source": "changelog", "updates": [
               {"name": "openssl", "current": "1.1.1w-0+deb11u1", "new": "1.1.1w-0+deb11u2", "security": True,
                "cves": ["CVE-2024-5535", "CVE-2023-27997", "bad-id"]},
               {"name": "tzdata", "current": "2024a-0+deb11u1", "new": "2025b-0+deb11u1", "security": False, "cves": []}],
           "warnings": []}
    assert report(tok_d, deb).status_code == 200
    assert open_cves(sid_d) == {"CVE-2024-5535", "CVE-2023-27997"}

    # ---- CentOS 7 (sin soporte, repositorios caídos) y CentOS Stream 9 con CVE del changelog
    tok_c7, sid_c7 = create_server(cl, csrf, "SRV-CENTOS7", ruiz)
    assert report(tok_c7, {"os": {"family": "linux", "id": "centos", "version_id": "7", "name": "CentOS Linux 7 (Core)",
                                  "kernel": "3.10.0-1160.el7.x86_64"}, "package_manager": "yum", "cve_source": "none",
                           "updates": [], "warnings": ["yum check-update terminó con error 1 (¿repositorios caídos o sistema sin soporte?)"]
                           }).status_code == 200
    tok_c9, sid_c9 = create_server(cl, csrf, "SRV-STREAM9", ruiz)
    assert report(tok_c9, {"os": {"family": "linux", "id": "centos", "version_id": "9", "name": "CentOS Stream 9",
                                  "kernel": "5.14.0-570.el9.x86_64"}, "package_manager": "dnf", "cve_source": "changelog",
                           "updates": [{"name": "kernel", "current": "5.14.0-570.el9", "new": "5.14.0-580.el9",
                                        "security": True, "cves": ["CVE-2025-21756"]}], "warnings": []}).status_code == 200

    # ---- Windows Server 2025: boletines del MSRC y compilación instalada 10.0.26100.7019
    tok_w, sid_w = create_server(cl, csrf, "SRV-WIN2025", sol)
    win = {"agent_version": "1.0", "hostname": "WIN2025", "os": {"family": "windows", "id": "windows",
           "name": "Microsoft Windows Server 2025 Standard", "version": "10.0.26100", "version_id": "24H2", "build": "26100",
           "ubr": 7019, "kernel": "10.0.26100.7019"}, "reboot_required": False, "package_manager": "windows-update",
           "cve_source": "msrc", "updates": [{"name": "2025-11 Cumulative Update for Microsoft server operating system version 24H2 for x64-based Systems (KB5068861)",
                                             "kb": "KB5068861", "security": True, "severity": "Important", "cves": [], "categories": ["Security Updates"]}],
           "warnings": []}
    assert report(tok_w, win).status_code == 200
    with app.app_context():
        print(nvd.run_sync(reason="test servidores"))  # descarga fin de soporte + MSRC y recalcula
    assert db.execute("SELECT COUNT(*) FROM win_fixes WHERE product='Windows Server 2025'").fetchone()[0] == 3, \
        list(db.execute("SELECT * FROM win_fixes"))
    assert db.execute("SELECT COUNT(*) FROM win_fixes WHERE product LIKE 'Windows 11%'").fetchone()[0] == 0
    assert open_cves(sid_w) == {"CVE-2025-60703", "CVE-2024-21762"}, open_cves(sid_w)  # 50001 se corrigió en 6899
    fix = db.execute("SELECT fix, src_severity FROM server_cves WHERE server_id=? AND cve_id='CVE-2025-60703'", (sid_w,)).fetchone()
    assert fix[0] == "KB5068861 (compilación 10.0.26100.7171)" and fix[1] == "Important", tuple(fix)
    assert db.execute("SELECT COUNT(*) FROM server_cves WHERE server_id=? AND notified=0", (sid_w,)).fetchone()[0] == 0, \
        "la primera evaluación con datos de Microsoft no genera avisos"
    assert db.execute("SELECT baseline FROM servers WHERE id=?", (sid_w,)).fetchone()[0] == 1
    # Llega el boletín de diciembre: eso sí es nuevo y se avisa
    DOCS["2025-Dec"] = cvrf([vuln("CVE-2025-70001", "Windows SMB RCE", "5070000", "10.0.26100.7300", "Critical", "9.8")])
    with app.app_context():
        nvd.run_sync(reason="test diciembre")
    assert "CVE-2025-70001" in open_cves(sid_w)
    msg = db.execute("SELECT message FROM sync_log ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert "1 CVE nuevas en servidores" in msg, msg
    db.execute("UPDATE server_cves SET notified=1")
    db.commit()
    print("Windows: cruce de compilación con boletines del MSRC OK")

    # ---- fin de soporte
    st = {n: servers.eol_status(db.execute("SELECT * FROM servers WHERE name=?", (n,)).fetchone())["state"]
          for n in ("SRV-UBUNTU", "SRV-DEBIAN", "SRV-CENTOS7", "SRV-STREAM9", "SRV-WIN2025")}
    assert st == {"SRV-UBUNTU": "ok", "SRV-DEBIAN": "eol", "SRV-CENTOS7": "eol", "SRV-STREAM9": "soon",
                  "SRV-WIN2025": "ok"}, st
    print("fin de soporte OK", st)

    # ---- páginas
    pages = {"/servidores": ["SRV-UBUNTU", "SRV-CENTOS7", "Sin soporte", "Reinicio pendiente"],
             f"/servidores/{sid_w}": ["CVE-2025-60703", "CVE-2025-70001", "KB5068861 (compilación 10.0.26100.7171)", "Explotada (KEV)"],
             f"/servidores/{sid_w}?ver=actualizaciones": ["KB5068861", "Seguridad"],
             f"/servidores/{sid_c7}": ["Sin soporte desde 2024-06-30", "repositorios caídos"],
             f"/servidores/{sid_u}?ver=actualizaciones": ["binutils"],
             "/": ["Servidores que requieren atención", "SRV-WIN2025"],
             "/cves?q=CVE-2025-60703": ["CVE-2025-60703", "Windows Server 2025"],
             "/cves/CVE-2025-60703": ["Servidores afectados", "SRV-WIN2025", "Windows Remote Desktop EoP"],
             "/servidores?estado=sin_soporte": ["SRV-CENTOS7", "SRV-DEBIAN"]}
    for url, needles in pages.items():
        r = cl.get(url)
        assert r.status_code == 200, (url, r.status_code)
        html = r.get_data(as_text=True)
        for n in needles:
            assert n in html, (url, n)
    assert "SRV-UBUNTU" not in cl.get("/servidores?estado=sin_soporte").get_data(as_text=True)
    print("páginas de servidores OK")

    # ---- informe siguiente: CVE nueva -> email al cliente; las ya instaladas -> resueltas
    sent = []
    notify.send_email = lambda subject, html, text, to=None: sent.append((to[0], subject, html))
    with app.app_context():
        dbmod.set_setting("smtp_host", "smtp.test")
        dbmod.set_setting("email_to", "yo@test.es")
        dbmod.set_setting("email_mode", "inmediato")
    deb["updates"][0]["cves"] = ["CVE-2024-5535", "CVE-2025-99001"]  # 27997 ya no, 99001 nueva
    db.execute("INSERT OR REPLACE INTO cves(id, cvss, severity, description) VALUES('CVE-2025-99001', 9.1, 'CRITICAL', 'OpenSSL de prueba')")
    db.commit()
    assert report(tok_d, deb).get_json()["cves_nuevas"] == 1
    time.sleep(0.5)
    assert open_cves(sid_d) == {"CVE-2024-5535", "CVE-2025-99001"}
    assert db.execute("SELECT status FROM server_cves WHERE server_id=? AND cve_id='CVE-2023-27997'", (sid_d,)).fetchone()[0] == "resuelta"
    to = {t[0]: t for t in sent}
    assert set(to) == {"yo@test.es", "it@ruiz.es"}, list(to)
    assert "SRV-DEBIAN" in to["it@ruiz.es"][2] and "CVE-2025-99001" in to["it@ruiz.es"][2] and "openssl" in to["it@ruiz.es"][2]
    assert "Por equipo" in to["it@ruiz.es"][2] and "Instalar: openssl" in to["it@ruiz.es"][2]
    print("email de CVE nueva en servidor al cliente OK")

    # ---- resumen diario: varios servidores con novedades el mismo día -> un único email por persona
    from datetime import datetime
    from zoneinfo import ZoneInfo
    sent.clear()
    with app.app_context():
        dbmod.set_setting("email_mode", "diario")
        dbmod.set_setting("email_hour", "8")
        dbmod.set_setting("last_digest_date", "")
    db.execute("INSERT OR REPLACE INTO cves(id, cvss, severity, description) VALUES('CVE-2025-99002', 8.1, 'HIGH', 'Kernel de prueba')")
    db.execute("INSERT OR REPLACE INTO cves(id, cvss, severity, description) VALUES('CVE-2025-99003', 9.8, 'CRITICAL', 'glibc de prueba')")
    db.commit()
    deb["updates"][0]["cves"] = ["CVE-2024-5535", "CVE-2025-99001", "CVE-2025-99003"]
    assert report(tok_d, deb).get_json()["cves_nuevas"] == 1
    assert report(tok_c9, {"os": {"family": "linux", "id": "centos", "version_id": "9", "name": "CentOS Stream 9",
                                  "kernel": "5.14.0-570.el9.x86_64"}, "package_manager": "dnf", "cve_source": "changelog",
                           "updates": [{"name": "kernel", "current": "5.14.0-570.el9", "new": "5.14.0-590.el9",
                                        "security": True, "cves": ["CVE-2025-21756", "CVE-2025-99002"]}]}).get_json()["cves_nuevas"] == 1
    with app.app_context():
        nvd.run_sync(reason="test resumen")
    time.sleep(0.5)
    assert sent == [], "en modo diario no se envía nada hasta la hora del resumen"
    tz = ZoneInfo("Europe/Madrid")
    assert not notify.digest_due(datetime(2026, 12, 11, 7, 30, tzinfo=tz))
    assert notify.digest_due(datetime(2026, 12, 11, 8, 1, tzinfo=tz))
    with app.app_context():
        notify.run_digest(datetime(2026, 12, 11, 8, 1, tzinfo=tz))
    by = {}
    for to_, subj, html in sent:
        by.setdefault(to_, []).append((subj, html))
    assert all(len(v) == 1 for v in by.values()), {k: len(v) for k, v in by.items()}
    assert set(by) == {"yo@test.es", "it@ruiz.es"}, list(by)
    subj, html = by["it@ruiz.es"][0]
    assert "SRV-DEBIAN" in html and "SRV-STREAM9" in html and "CVE-2025-99003" in html and "CVE-2025-99002" in html
    assert "2 CVE nuevas en 2 equipos de Transportes Ruiz (1 crítica)" in subj, subj
    assert "Por equipo" in html and "Instalar:" in html
    assert not notify.digest_due(datetime(2026, 12, 11, 18, 0, tzinfo=tz)), "sólo un resumen al día"
    sent.clear()
    assert notify.digest_due(datetime(2026, 12, 12, 8, 0, tzinfo=tz))
    with app.app_context():
        notify.run_digest(datetime(2026, 12, 12, 8, 0, tzinfo=tz))
    assert sent == [], "sin novedades no se envía nada"
    assert "nada nuevo" in db.execute("SELECT value FROM settings WHERE key='last_digest_info'").fetchone()[0]
    open("/tmp/resumen.html", "w").write(html)
    print("resumen diario: un único email por persona OK")

    # ---- Excel con hojas de servidores
    from openpyxl import load_workbook
    wb = load_workbook(io.BytesIO(cl.get(f"/exportar/dispositivos.xlsx?cliente={ruiz}").data))
    assert "Servidores" in wb.sheetnames and "Servidores - CVE" in wb.sheetnames, wb.sheetnames
    names = [r[1] for r in wb["Servidores"].iter_rows(min_row=2, values_only=True)]
    assert set(names) == {"SRV-DEBIAN", "SRV-CENTOS7", "SRV-STREAM9"}, names
    deb_row = next(r for r in wb["Servidores"].iter_rows(min_row=2, values_only=True) if r[1] == "SRV-DEBIAN")
    assert "Sin soporte" in deb_row[5] and deb_row[6] == "Actualizar urgente" and deb_row[13] == "Sí", deb_row
    cves_x = {r[3] for r in wb["Servidores - CVE"].iter_rows(min_row=2, values_only=True)}
    assert cves_x == {"CVE-2024-5535", "CVE-2025-99001", "CVE-2025-99003", "CVE-2025-21756", "CVE-2025-99002"}, cves_x
    open("/tmp/informe_servidores.xlsx", "wb").write(cl.get(f"/exportar/dispositivos.xlsx?cliente={ruiz}").data)
    print("Excel de servidores OK")

    # ---- permisos
    cl.post("/usuarios", data={"csrf": csrf, "action": "create", "username": "ruiz", "password": "Cliente-2026",
                               "role": "lectura", "clients": [str(ruiz)]})
    rc = app.test_client()
    rc.post("/login", data={"username": "ruiz", "password": "Cliente-2026", "csrf": tok(rc)})
    rt = tok(rc, "/")
    html = rc.get("/servidores").get_data(as_text=True)
    assert "SRV-DEBIAN" in html and "SRV-WIN2025" not in html and "+ Servidor" not in html
    assert rc.get(f"/servidores/{sid_w}").status_code == 404
    assert rc.get(f"/servidores/{sid_d}").status_code == 200
    assert rc.post(f"/servidores/{sid_d}/token", data={"csrf": rt}).status_code == 403
    assert rc.get("/servidores/nuevo").status_code == 403
    assert "SRV-WIN2025" not in rc.get("/cves/CVE-2025-60703").get_data(as_text=True)
    print("permisos de servidores OK")

    # ---- nuevo token invalida el anterior
    html = cl.post(f"/servidores/{sid_d}/token", data={"csrf": csrf}).get_data(as_text=True)
    new_tok = re.search(r"--token (nv_[A-Za-z0-9_\-]+)", html).group(1)
    assert report(tok_d, deb).status_code == 401 and report(new_tok, deb).status_code == 200
    print("TODO OK (servidores)")


if __name__ == "__main__":
    run()
