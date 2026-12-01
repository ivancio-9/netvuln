"""Seguridad: IP real tras Cloudflare/proxy, límite de intentos de login, cookies, cabeceras y 2FA (TOTP)."""
import base64
import hashlib
import hmac
import json
import secrets
import time

import pyotp
import segno
from flask import g, request
from flask.sessions import SecureCookieSessionInterface

from .db import get_db, get_setting

# ---------------------------------------------------------------- IP real y HTTPS
# proxy_mode (Ajustes → Seguridad):
#   none        acceso directo: se usa la IP de la conexión.
#   cloudflare  Cloudflare Tunnel: IP en CF-Connecting-IP y esquema en X-Forwarded-Proto.
#   proxy       proxy inverso propio (Nginx Proxy Manager, Traefik…): último salto de X-Forwarded-For.
_cache = {"t": 0, "mode": "none"}


def proxy_mode():
    if time.time() - _cache["t"] > 30:
        _cache.update(t=time.time(), mode=get_setting("proxy_mode", "none") or "none")
    return _cache["mode"]


def client_ip():
    mode = proxy_mode()
    if mode == "cloudflare" and request.headers.get("CF-Connecting-IP"):
        return request.headers["CF-Connecting-IP"].strip()[:64]
    if mode in ("cloudflare", "proxy") and request.headers.get("X-Forwarded-For"):
        return request.headers["X-Forwarded-For"].split(",")[-1].strip()[:64]
    return request.remote_addr or "?"


def is_https():
    if request.scheme == "https":
        return True
    if proxy_mode() in ("cloudflare", "proxy"):
        return request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower() == "https"
    return False


class SessionInterface(SecureCookieSessionInterface):
    """La cookie se marca como «Secure» cuando la petición llega por HTTPS (p. ej. vía Cloudflare)
    y se sigue pudiendo entrar por HTTP desde la red local."""

    def get_cookie_secure(self, app):
        try:
            return is_https()
        except RuntimeError:
            return False

    def get_cookie_name(self, app):
        return "netvuln_session"


# ---------------------------------------------------------------- límite de intentos
WINDOW = 15 * 60          # ventana de 15 minutos
MAX_USER_IP = 5           # fallos del mismo usuario desde la misma IP
MAX_USER = 20             # fallos del mismo usuario desde cualquier IP (ataque distribuido)
MAX_IP = 30               # fallos desde la misma IP contra cualquier usuario


def _norm(username):
    return (username or "").strip().lower()[:100]


def wait_seconds(ip, username):
    """0 si puede intentarlo; si no, segundos que debe esperar."""
    db = get_db()
    since = time.time() - WINDOW
    u = _norm(username)
    checks = [
        ("SELECT COUNT(*), MIN(ts) FROM login_attempts WHERE ok=0 AND ts>? AND ip=? AND username=?",
         (since, ip, u), MAX_USER_IP),
        ("SELECT COUNT(*), MIN(ts) FROM login_attempts WHERE ok=0 AND ts>? AND username=?", (since, u), MAX_USER),
        ("SELECT COUNT(*), MIN(ts) FROM login_attempts WHERE ok=0 AND ts>? AND ip=?", (since, ip), MAX_IP),
    ]
    wait = 0
    for sql, args, limit in checks:
        n, first = db.execute(sql, args).fetchone()
        if n >= limit:
            wait = max(wait, int(first + WINDOW - time.time()) + 1)
    return wait


def record_attempt(ip, username, ok, kind="password"):
    db = get_db()
    db.execute("INSERT INTO login_attempts(ts, ip, username, ok, kind) VALUES(?,?,?,?,?)",
               (time.time(), ip, _norm(username), 1 if ok else 0, kind))
    if ok:
        # un acceso correcto limpia los fallos de ese usuario desde esa IP
        db.execute("DELETE FROM login_attempts WHERE ok=0 AND ip=? AND username=?", (ip, _norm(username)))
    db.execute("DELETE FROM login_attempts WHERE ts<?", (time.time() - 30 * 86400,))
    db.commit()


# ---------------------------------------------------------------- cabeceras
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
       "frame-ancestors 'none'")


def add_headers(resp):
    h = resp.headers
    h.setdefault("Content-Security-Policy", CSP)
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("Referrer-Policy", "same-origin")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if is_https():
        h.setdefault("Strict-Transport-Security", "max-age=31536000")
    if not request.path.startswith("/static/"):
        h["Cache-Control"] = "no-store"
    return resp


# ---------------------------------------------------------------- 2FA (TOTP)
ISSUER = "NetVuln"


def new_totp_secret():
    return pyotp.random_base32()


def totp_uri(secret, username):
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)


def qr_data_uri(uri):
    return segno.make(uri, error="m").svg_data_uri(scale=5, border=2)


def verify_totp(secret, code, last_step=None):
    """Devuelve el paso de tiempo usado si el código es válido (±30 s) y no se ha usado antes; si no, None."""
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    if not secret or len(code) != 6:
        return None
    totp = pyotp.TOTP(secret)
    now = int(time.time()) // 30
    for step in (now, now - 1, now + 1):
        if last_step is not None and step <= last_step:
            continue  # evita reutilizar un código ya usado
        if hmac.compare_digest(totp.at(step * 30), code):
            return step
    return None


def _hash_code(code):
    return hashlib.sha256(code.replace("-", "").upper().encode()).hexdigest()


def new_recovery_codes(n=10):
    codes = []
    for _ in range(n):
        raw = base64.b32encode(secrets.token_bytes(5)).decode()[:8]
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes, json.dumps([_hash_code(c) for c in codes])


def use_recovery_code(stored_json, code):
    """Si el código es válido, devuelve la lista actualizada (sin ese código); si no, None."""
    code = (code or "").strip()
    if len(code.replace("-", "")) != 8:
        return None
    hashes = json.loads(stored_json or "[]")
    h = _hash_code(code)
    for i, x in enumerate(hashes):
        if hmac.compare_digest(x, h):
            return json.dumps(hashes[:i] + hashes[i + 1:])
    return None


def ensure_request_ip():
    g.client_ip = client_ip()
