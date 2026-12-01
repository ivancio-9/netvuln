"""Pruebas de seguridad: XSS, CSP, límite de intentos, cookies tras Cloudflare, sesiones y 2FA."""
import os
import re
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["DATA_DIR"] = tempfile.mkdtemp()

import pyotp  # noqa: E402

import app.db as dbmod  # noqa: E402
from app import create_app, security  # noqa: E402

app = create_app(start_scheduler=False)
db = dbmod.connect()


def tok(c, url="/login"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(url).get_data(as_text=True)).group(1)


def login(c, user, pw, **kw):
    return c.post("/login", data={"username": user, "password": pw, "csrf": tok(c)}, **kw)


def setting(k, v):
    with app.app_context():
        dbmod.set_setting(k, v)
    security._cache["t"] = 0


def run():
    admin = app.test_client()
    # el login exige token CSRF
    assert admin.post("/setup", data={"username": "admin", "password": "corta"}).status_code == 400
    r = admin.post("/setup", data={"username": "admin", "password": "corta", "csrf": tok(admin, "/setup")},
                   follow_redirects=True)
    assert "al menos 10 caracteres" in r.get_data(as_text=True)
    admin.post("/setup", data={"username": "admin", "password": "Admin-12345", "csrf": tok(admin, "/setup")})
    assert login(admin, "admin", "Admin-12345").status_code == 302
    t = tok(admin, "/")

    # ---- cabeceras y CSP estricta, sin scripts en línea
    r = admin.get("/")
    csp = r.headers["Content-Security-Policy"]
    assert "script-src 'self';" in csp and "frame-ancestors 'none'" in csp
    assert r.headers["X-Frame-Options"] == "DENY" and r.headers["Cache-Control"] == "no-store"
    for url in ["/", "/dispositivos", "/dispositivos/nuevo", "/usuarios", "/ajustes", "/perfil", "/clientes", "/cves"]:
        html = admin.get(url).get_data(as_text=True)
        assert not re.search(r"<script(?![^>]*\bsrc=)", html), url
        assert not re.search(r"\son(click|submit|change|load)=", html), url
    print("CSP y cabeceras OK")

    # ---- XSS: URL javascript: y nombres con comillas
    admin.post("/clientes", data={"csrf": t, "name": "ACME"})
    acme = db.execute("SELECT id FROM clients WHERE name='ACME'").fetchone()[0]
    r = admin.post("/dispositivos/nuevo", data={"csrf": t, "name": "X", "client_id": acme,
                                                "mgmt_url": "javascript:alert(document.cookie)"}, follow_redirects=True)
    assert "debe empezar por http" in r.get_data(as_text=True)
    assert not db.execute("SELECT 1 FROM devices WHERE name='X'").fetchone()
    evil = "SW'); alert(1); ('<b>"
    admin.post("/dispositivos/nuevo", data={"csrf": t, "name": evil, "client_id": acme, "mgmt_url": "10.0.0.9"})
    d = db.execute("SELECT * FROM devices WHERE client_id=?", (acme,)).fetchone()
    assert d["mgmt_url"] == "https://10.0.0.9"
    db.execute("UPDATE devices SET mgmt_url='javascript:alert(1)' WHERE id=?", (d["id"],))  # dato antiguo malicioso
    db.commit()
    html = admin.get(f"/dispositivos/{d['id']}").get_data(as_text=True)
    assert "javascript:alert" not in html and "<b>" not in html.split("<h1>")[1].split("</h1>")[0]
    html = admin.get(f"/dispositivos/{d['id']}/editar").get_data(as_text=True)
    assert "data-confirm=\"¿Eliminar SW&#39;); alert(1); (&#39;&lt;b&gt; y su historial?\"" in html
    print("XSS OK")

    # ---- usuario cliente y límite de intentos
    admin.post("/usuarios", data={"csrf": t, "action": "create", "username": "cliente", "password": "Cliente-2026",
                                  "role": "lectura", "clients": [str(acme)]})
    c = app.test_client()
    for _ in range(5):
        assert login(c, "cliente", "mala-clave").status_code == 401
    r = login(c, "cliente", "Cliente-2026")
    assert r.status_code == 429 and "Demasiados intentos" in r.get_data(as_text=True)
    # Modo directo: la cabecera de Cloudflare se ignora (no se puede falsear la IP)
    r = c.post("/login", data={"username": "cliente", "password": "Cliente-2026", "csrf": tok(c)},
               headers={"CF-Connecting-IP": "203.0.113.9"})
    assert r.status_code == 429
    # Tras Cloudflare se usa la IP real: otro visitante no queda bloqueado por los fallos de este
    setting("proxy_mode", "cloudflare")
    c2 = app.test_client()
    r = c2.post("/login", data={"username": "cliente", "password": "Cliente-2026", "csrf": tok(c2)},
                headers={"CF-Connecting-IP": "203.0.113.9", "X-Forwarded-Proto": "https"})
    assert r.status_code == 302, r.status_code
    cookie = r.headers.get("Set-Cookie", "")
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie, cookie
    assert "Strict-Transport-Security" in r.headers
    r = app.test_client().get("/login")  # por HTTP en la red local no se marca Secure
    assert "Secure" not in r.headers.get("Set-Cookie", "")
    att = db.execute("SELECT ip FROM login_attempts WHERE ok=1 AND username='cliente'").fetchone()[0]
    assert att == "203.0.113.9"
    setting("proxy_mode", "none")
    print("límite de intentos, IP real tras Cloudflare y cookie Secure OK")

    # ---- cambiar contraseña cierra las otras sesiones
    a2 = app.test_client()
    login(a2, "admin", "Admin-12345")
    assert a2.get("/").status_code == 200
    r = admin.post("/perfil", data={"csrf": t, "action": "password", "current": "Admin-12345", "new": "Admin-67890!"},
                   follow_redirects=True)
    assert "Contraseña cambiada" in r.get_data(as_text=True)
    assert admin.get("/").status_code == 200          # la sesión actual sigue
    r = a2.get("/")
    assert r.status_code == 302 and "/login" in r.location   # la otra se cierra
    print("cierre de otras sesiones OK")

    # ---- caducidad por inactividad
    setting("session_idle_hours", "0.0005")  # 1,8 s
    a3 = app.test_client()
    login(a3, "admin", "Admin-67890!")
    time.sleep(2.2)
    r = a3.get("/")
    assert r.status_code == 302 and "/login" in r.location
    setting("session_idle_hours", "8")
    print("caducidad por inactividad OK")

    # ---- 2FA voluntario del administrador
    r = admin.post("/perfil", data={"csrf": t, "action": "2fa_start"}, follow_redirects=True)
    html = r.get_data(as_text=True)
    assert "data:image/svg+xml" in html
    secret = re.search(r'data-select-all>([A-Z2-7]{16,})<', html).group(1)
    r = admin.post("/perfil", data={"csrf": t, "action": "2fa_confirm", "code": "000000"}, follow_redirects=True)
    assert "no es correcto" in r.get_data(as_text=True)
    r = admin.post("/perfil", data={"csrf": t, "action": "2fa_confirm", "code": pyotp.TOTP(secret).now()})
    html = r.get_data(as_text=True)
    codes = re.findall(r"<span>([A-Z2-7]{4}-[A-Z2-7]{4})</span>", html)
    assert len(codes) == 10, html[-1500:]
    assert admin.get("/").status_code == 200  # sigue dentro
    # entrar ahora pide el código
    a4 = app.test_client()
    r = login(a4, "admin", "Admin-67890!")
    assert "/login/2fa" in r.location
    assert a4.get("/").status_code == 302  # sin el segundo paso no hay sesión
    t4 = tok(a4, "/login/2fa")
    assert a4.post("/login/2fa", data={"csrf": t4, "code": "123456"}).status_code == 401
    # el código ya usado al activar no vale (anti-repetición): esperar al siguiente si coincide
    code = pyotp.TOTP(secret).now()
    last = db.execute("SELECT totp_last_step FROM users WHERE username='admin'").fetchone()[0]
    if int(time.time()) // 30 <= last:
        time.sleep(30 - time.time() % 30 + 0.5)
        code = pyotp.TOTP(secret).now()
    r = a4.post("/login/2fa", data={"csrf": t4, "code": code})
    assert r.status_code == 302 and a4.get("/").status_code == 200
    # repetir el mismo código en otro login no funciona
    a5 = app.test_client()
    login(a5, "admin", "Admin-67890!")
    assert a5.post("/login/2fa", data={"csrf": tok(a5, "/login/2fa"), "code": code}).status_code == 401
    # código de recuperación: vale una vez
    r = a5.post("/login/2fa", data={"csrf": tok(a5, "/login/2fa"), "code": codes[0].lower()}, follow_redirects=True)
    assert "Te quedan 9" in r.get_data(as_text=True)
    a6 = app.test_client()
    login(a6, "admin", "Admin-67890!")
    assert a6.post("/login/2fa", data={"csrf": tok(a6, "/login/2fa"), "code": codes[0]}).status_code == 401
    print("2FA, anti-repetición y códigos de recuperación OK")

    # ---- 2FA exigido por el administrador al cliente
    uid = db.execute("SELECT id FROM users WHERE username='cliente'").fetchone()[0]
    db.execute("DELETE FROM login_attempts")
    db.commit()
    admin.post("/usuarios", data={"csrf": t, "action": "require2fa", "id": uid})
    cc = app.test_client()
    assert login(cc, "cliente", "Cliente-2026").status_code == 302
    r = cc.get("/dispositivos")
    assert r.status_code == 302 and r.location.endswith("/perfil")
    assert cc.get("/exportar/dispositivos.xlsx").status_code == 302
    assert "exige verificación en dos pasos" in cc.get("/clientes", follow_redirects=True).get_data(as_text=True)
    tc = tok(cc, "/perfil")
    html = cc.post("/perfil", data={"csrf": tc, "action": "2fa_start"}, follow_redirects=True).get_data(as_text=True)
    sec2 = re.search(r'data-select-all>([A-Z2-7]{16,})<', html).group(1)
    cc.post("/perfil", data={"csrf": tc, "action": "2fa_confirm", "code": pyotp.TOTP(sec2).now()})
    assert cc.get("/dispositivos").status_code == 200
    # no puede desactivarlo
    time.sleep(30 - time.time() % 30 + 0.5)
    r = cc.post("/perfil", data={"csrf": tc, "action": "2fa_disable", "password": "Cliente-2026",
                                 "code": pyotp.TOTP(sec2).now()}, follow_redirects=True)
    assert "no puedes desactivarla" in r.get_data(as_text=True)
    assert db.execute("SELECT totp_enabled FROM users WHERE id=?", (uid,)).fetchone()[0] == 1
    # el administrador lo restablece (móvil perdido): se cierra su sesión y deberá configurarlo de nuevo
    admin.post("/usuarios", data={"csrf": t, "action": "reset2fa", "id": uid})
    assert cc.get("/dispositivos").status_code == 302
    users_html = admin.get("/usuarios").get_data(as_text=True)
    assert "Exigida · pendiente" in users_html
    print("2FA exigido por el administrador OK")

    # ---- redirección abierta tras el login
    setting("proxy_mode", "none")
    db.execute("DELETE FROM login_attempts")
    db.commit()
    x = app.test_client()
    r = x.post("/login?next=//evil.example/", data={"username": "cliente", "password": "Cliente-2026",
                                                    "csrf": tok(x, "/login?next=//evil.example/")})
    assert "evil.example" not in (r.location or "")
    print("TODO OK (seguridad)")


if __name__ == "__main__":
    run()
