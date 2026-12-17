import csv
import hmac
import io
import json
import math
import os
import secrets
import threading
import time
from functools import wraps

from flask import (Blueprint, Response, abort, flash, g, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import cna, matcher, notify, nvd, security, servers
from .db import get_db, get_setting, now_iso, set_setting
from .presets import DEVICE_TYPES, PRESETS, TYPE_LABELS, guess

bp = Blueprint("main", __name__)

SEV_LABEL = {"CRITICAL": "Crítica", "HIGH": "Alta", "MEDIUM": "Media", "LOW": "Baja", "NONE": "Ninguna"}


# ---------------------------------------------------------------- utilidades
@bp.app_template_filter("sev")
def sev_label(s):
    return SEV_LABEL.get((s or "").upper(), "Sin puntuar")


@bp.app_template_filter("date")
def short_date(s):
    return (s or "")[:10]


@bp.app_template_filter("dt")
def short_dt(s):
    return (s or "").replace("T", " ").replace("Z", "")[:16]


@bp.app_context_processor
def inject():
    running = nvd.is_running()
    status = None
    if g.get("user"):
        if running and nvd.progress.get("phase"):
            status = nvd.progress["phase"]
            if nvd.progress.get("total"):
                status += f": {nvd.progress['done']:,} / {nvd.progress['total']:,}".replace(",", ".")
        elif nvd.full_mode() and not nvd.full_db_ready():
            pct = _progress_pct()
            status = "Descarga de la base de CVEs pendiente" + (f" ({pct} %)" if pct is not None else "")
    return {"csrf_token": _csrf_token, "TYPE_LABELS": TYPE_LABELS, "current_user": g.get("user"),
            "sync_running": running, "sync_status": status, "can_edit": can_edit(), "is_admin": is_admin()}


def _csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


MIN_PASSWORD = 10
FORCED_2FA_ALLOWED = ("main.profile", "main.logout", "main.api_status", "static")


@bp.before_app_request
def load_user():
    g.user = None
    g.client_ip = security.client_ip()
    if request.endpoint == "static":
        return None
    uid = session.get("uid")
    if uid:
        u = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        now = time.time()
        idle = float(get_setting("session_idle_hours", "8") or 8) * 3600
        if u is None or session.get("gen") != u["session_gen"] or now - session.get("seen", 0) > idle \
                or now - session.get("since", 0) > 24 * 3600:
            session.clear()
            if u is not None:
                flash("Tu sesión ha caducado. Vuelve a entrar.", "warn")
        else:
            g.user = u
            if now - session.get("seen", 0) > 60:
                session["seen"] = now
    if request.method == "POST" and request.endpoint != "main.agent_report":
        sent, expected = request.form.get("csrf", ""), session.get("csrf", "")
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, "Token CSRF no válido. Recarga la página.")
    # 2FA exigido por el administrador y aún sin configurar: sólo puede ir a su perfil
    if g.user and g.user["totp_required"] and not g.user["totp_enabled"] \
            and request.endpoint not in FORCED_2FA_ALLOWED:
        flash("El administrador exige verificación en dos pasos para tu cuenta. Actívala para continuar.", "warn")
        return redirect(url_for("main.profile"))
    return None


def _password_problem(password, username):
    if len(password) < MIN_PASSWORD:
        return f"La contraseña debe tener al menos {MIN_PASSWORD} caracteres."
    if password.strip().lower() == (username or "").strip().lower():
        return "La contraseña no puede ser igual al nombre de usuario."
    return None


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            return redirect(url_for("main.setup"))
        if g.user is None:
            return redirect(url_for("main.login", next=request.path))
        return f(*a, **kw)
    return wrapper


def admin_required(f):
    @wraps(f)
    @login_required
    def wrapper(*a, **kw):
        if not g.user["is_admin"]:
            abort(403)
        return f(*a, **kw)
    return wrapper


# ---------------------------------------------------------------- permisos
# Administrador: todo. Técnico: gestiona los equipos de sus clientes. Solo lectura: ve y exporta sus clientes.
ROLES = [("admin", "Administrador"), ("tecnico", "Técnico"), ("lectura", "Solo lectura")]


def role_of(u):
    if u["is_admin"]:
        return "admin"
    return "tecnico" if u["can_edit"] else "lectura"


def is_admin():
    return bool(g.get("user") and g.user["is_admin"])


def can_edit():
    return bool(g.get("user") and (g.user["is_admin"] or g.user["can_edit"]))


def allowed_clients():
    """None = todos los clientes (administrador); si no, lista de IDs asignados."""
    if is_admin():
        return None
    if "allowed" not in g:
        g.allowed = [r[0] for r in get_db().execute(
            "SELECT client_id FROM user_clients WHERE user_id=?", (g.user["id"],))]
    return g.allowed


def scope(alias="d"):
    """Condición SQL que limita a los clientes del usuario."""
    ids = allowed_clients()
    if ids is None:
        return "1=1", []
    if not ids:
        return "0=1", []
    return f"{alias}.client_id IN ({','.join('?' * len(ids))})", list(ids)


def device_or_404(device_id, edit=False):
    cond, args = scope()
    d = get_db().execute(f"SELECT * FROM devices d WHERE d.id=? AND {cond}", [device_id] + args).fetchone()
    if d is None:
        abort(404)
    if edit and not can_edit():
        abort(403)
    return d


def edit_required(f):
    @wraps(f)
    @login_required
    def wrapper(*a, **kw):
        if not can_edit():
            abort(403)
        return f(*a, **kw)
    return wrapper


def _clients():
    cond, args = scope("c")
    return get_db().execute(f"SELECT * FROM clients c WHERE {cond.replace('c.client_id', 'c.id')} "
                            "ORDER BY name COLLATE NOCASE", args).fetchall()


def _client_id_from_name(name, create=True):
    name = (name or "").strip()
    if not name:
        return None
    db = get_db()
    row = db.execute("SELECT id FROM clients WHERE name=? COLLATE NOCASE", (name,)).fetchone()
    if row:
        return row["id"]
    if not create:
        return None
    cur = db.execute("INSERT INTO clients(name) VALUES(?)", (name,))
    return cur.lastrowid


def _safe_url(value):
    """Sólo se aceptan enlaces http:// o https:// (evita enlaces javascript: y similares)."""
    value = (value or "").strip()
    if not value:
        return ""
    import re
    if "://" not in value:
        # «javascript:…», «data:…», «file:…» no son direcciones; «host:8443» sí (puerto numérico)
        if re.match(r"^[A-Za-z][A-Za-z0-9+\-]*:(?!\d)", value):
            return None
        value = "https://" + value
    from urllib.parse import urlparse
    u = urlparse(value)
    if u.scheme.lower() not in ("http", "https") or not u.netloc or any(c in value for c in '<>"\'\\ '):
        return None
    return value


def _parse_cpe_field(value):
    """Acepta 'vendor:product' o un CPE 2.3 completo."""
    value = (value or "").strip().lower()
    if not value:
        return "", ""
    if value.startswith("cpe:2.3:"):
        c = matcher.parse_cpe(value)
        return c["vendor"], c["product"]
    if ":" in value:
        v, p = value.split(":", 1)
        return v.strip(), p.strip()
    return "", ""


def _after_device_change(device_id):
    """Comprueba el dispositivo contra las CVEs al momento y explica el resultado."""
    nvd.ensure_products()
    db = get_db()
    d = db.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
    if d is None:
        return
    if d["cpe_vendor"] and d["cpe_product"]:
        # CVE recientes que el NVD aún no ha analizado y mencionan este producto (datos del fabricante en 2º plano)
        prod = [(d["cpe_vendor"].lower(), d["cpe_product"].lower())]
        cna.refresh_candidates(prod, fetch=False)
        threading.Thread(target=_fetch_cna_background, args=(prod, device_id), daemon=True).start()
    matcher.recompute_device(device_id)
    if not d["cpe_vendor"]:
        flash("Sin producto CPE no se puede comprobar contra las CVEs. Asígnalo con el buscador.", "warn")
        return
    cpe = f"{d['cpe_vendor']}:{d['cpe_product']}"
    if nvd.full_mode() and not nvd.full_db_ready():
        pct = _progress_pct()
        flash(f"La base completa de CVEs aún se está descargando{f' ({pct} %)' if pct is not None else ''}. "
              "Este equipo se comprobará automáticamente al terminar.", "warn")
        if not nvd.is_running():
            nvd.sync_in_background(reason="descarga inicial")
        return
    if not nvd.full_mode():
        p = db.execute("SELECT * FROM products WHERE vendor=? AND product=?",
                       (d["cpe_vendor"].lower(), d["cpe_product"].lower())).fetchone()
        if p and not p["last_sync"]:
            nvd.sync_in_background([p["id"]], reason=f"nuevo producto {cpe}")
            flash(f"Descargando las CVEs de {cpe} del NVD; el resultado aparecerá en unos minutos.", "ok")
            return
    known = matcher.known_cves(d["cpe_vendor"], d["cpe_product"])
    if known == 0:
        flash(f"No hay ninguna CVE registrada para «{cpe}». Puede que el equipo no tenga ninguna, "
              "pero revisa que el producto CPE es el correcto (usa el buscador del formulario).", "warn")
        return
    if not d["version"]:
        flash(f"Hay {known} CVE de {cpe} en la base, pero falta la versión instalada para saber cuáles le afectan.", "warn")
        return
    n = db.execute("SELECT COUNT(*) FROM findings WHERE device_id=? AND status='abierta'", (device_id,)).fetchone()[0]
    pend = db.execute("SELECT COUNT(*) FROM findings WHERE device_id=? AND status='pendiente'", (device_id,)).fetchone()[0]
    if pend:
        flash(f"Además, {pend} CVE recientes mencionan este producto pero el NVD aún no las ha analizado: "
              "las verás en la pestaña «Sin analizar».", "warn")
    if n:
        flash(f"Comprobado contra {known} CVE de {cpe}: {n} afectan a la versión {d['version']}.", "warn")
    else:
        flash(f"Comprobado contra {known} CVE de {cpe}: ninguna afecta a la versión {d['version']}. ✅", "ok")


def _fetch_cna_background(products, device_id):
    import sqlite3
    for attempt in range(3):
        try:
            cna.refresh_candidates(products, fetch=True)
            matcher.recompute_device(device_id)
            return
        except sqlite3.OperationalError:
            get_db().rollback()
            time.sleep(1 + attempt)
        except Exception:  # noqa: BLE001
            get_db().rollback()
            return


def _progress_pct():
    if nvd.progress.get("total"):
        return int(100 * nvd.progress["done"] / nvd.progress["total"])
    total = int(get_setting("full_db_total", "0") or 0)
    if total:
        return int(100 * int(get_setting("full_db_index", "0") or 0) / total)
    return None


SUMMARY_SQL = """
SELECT d.*, COALESCE(cl.name,'') client,
  SUM(CASE WHEN f.status='abierta' THEN 1 ELSE 0 END) open_count,
  SUM(CASE WHEN f.status='abierta' AND c.severity='CRITICAL' THEN 1 ELSE 0 END) crit,
  SUM(CASE WHEN f.status='abierta' AND c.severity='HIGH' THEN 1 ELSE 0 END) high,
  SUM(CASE WHEN f.status='abierta' AND c.severity='MEDIUM' THEN 1 ELSE 0 END) med,
  SUM(CASE WHEN f.status='abierta' AND (c.severity IN ('LOW','NONE') OR c.severity IS NULL) THEN 1 ELSE 0 END) low,
  SUM(CASE WHEN f.status='abierta' AND k.cve_id IS NOT NULL THEN 1 ELSE 0 END) kev,
  MAX(CASE WHEN f.status='abierta' THEN c.cvss END) max_cvss,
  SUM(CASE WHEN f.status='aceptada' THEN 1 ELSE 0 END) accepted,
  SUM(CASE WHEN f.status='pendiente' THEN 1 ELSE 0 END) pending,
  p.last_sync product_sync, p.last_error product_error
FROM devices d
LEFT JOIN clients cl ON cl.id=d.client_id
LEFT JOIN findings f ON f.device_id=d.id
LEFT JOIN cves c ON c.id=f.cve_id
LEFT JOIN kev k ON k.cve_id=f.cve_id
LEFT JOIN products p ON p.vendor=lower(d.cpe_vendor) AND p.product=lower(d.cpe_product)
"""


# ---------------------------------------------------------------- autenticación
@bp.route("/setup", methods=["GET", "POST"])
def setup():
    db = get_db()
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0:
        return redirect(url_for("main.login"))
    if request.method == "POST":
        u, p = request.form.get("username", "").strip(), request.form.get("password", "")
        problem = _password_problem(p, u)
        if len(u) < 3:
            flash("El usuario debe tener al menos 3 caracteres.", "error")
        elif problem:
            flash(problem, "error")
        else:
            db.execute("INSERT INTO users(username, password_hash, is_admin, created_at) VALUES(?,?,1,?)",
                       (u, generate_password_hash(p), now_iso()))
            db.commit()
            flash("Administrador creado. Inicia sesión.", "ok")
            return redirect(url_for("main.login"))
    return render_template("setup.html", min_password=MIN_PASSWORD)


_DUMMY_HASH = generate_password_hash("netvuln-usuario-inexistente")


def _safe_next(nxt):
    nxt = nxt or ""
    return nxt if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt else url_for("main.dashboard")


def _complete_login(u):
    nxt = session.get("pending_next")
    session.clear()
    session.permanent = True
    now = time.time()
    session.update(uid=u["id"], gen=u["session_gen"], since=now, seen=now, csrf=secrets.token_hex(16))
    db = get_db()
    db.execute("UPDATE users SET last_login=?, last_login_ip=? WHERE id=?", (now_iso(), g.client_ip, u["id"]))
    db.commit()
    security.record_attempt(g.client_ip, u["username"], True)
    return redirect(_safe_next(nxt))


def _too_many(wait):
    flash(f"Demasiados intentos fallidos. Espera {math.ceil(wait / 60)} minuto(s) y vuelve a probar.", "error")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("main.dashboard"))
    if get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        return redirect(url_for("main.setup"))
    status = 200
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        wait = security.wait_seconds(g.client_ip, username)
        if wait:
            _too_many(wait)
            return render_template("login.html"), 429
        u = get_db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        # Se calcula el hash también si el usuario no existe, para no delatar qué usuarios existen
        ok = check_password_hash(u["password_hash"] if u else _DUMMY_HASH, request.form.get("password", ""))
        if not (u and ok):
            security.record_attempt(g.client_ip, username, False)
            flash("Usuario o contraseña incorrectos.", "error")
            status = 401
        elif u["totp_enabled"]:
            session.clear()
            session.update(pending_uid=u["id"], pending_ts=time.time(), csrf=secrets.token_hex(16),
                           pending_next=request.args.get("next"))
            return redirect(url_for("main.login_2fa"))
        else:
            session["pending_next"] = request.args.get("next")
            return _complete_login(u)
    return render_template("login.html"), status


@bp.route("/login/2fa", methods=["GET", "POST"])
def login_2fa():
    uid = session.get("pending_uid")
    if not uid or time.time() - session.get("pending_ts", 0) > 300:
        session.clear()
        flash("Vuelve a introducir tu usuario y contraseña.", "warn")
        return redirect(url_for("main.login"))
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if u is None or not u["totp_enabled"]:
        session.clear()
        return redirect(url_for("main.login"))
    status = 200
    if request.method == "POST":
        wait = security.wait_seconds(g.client_ip, u["username"])
        if wait:
            _too_many(wait)
            return render_template("login_2fa.html"), 429
        code = request.form.get("code", "")
        step = security.verify_totp(u["totp_secret"], code, u["totp_last_step"])
        if step is not None:
            db.execute("UPDATE users SET totp_last_step=? WHERE id=?", (step, u["id"]))
            db.commit()
            return _complete_login(u)
        remaining = security.use_recovery_code(u["recovery_codes"], code)
        if remaining is not None:
            db.execute("UPDATE users SET recovery_codes=? WHERE id=?", (remaining, u["id"]))
            db.commit()
            left = len(json.loads(remaining))
            resp = _complete_login(u)
            flash(f"Has entrado con un código de recuperación. Te quedan {left}. "
                  "Genera códigos nuevos en Mi cuenta si te quedan pocos.", "warn")
            return resp
        security.record_attempt(g.client_ip, u["username"], False, kind="2fa")
        flash("Código incorrecto.", "error")
        status = 401
    return render_template("login_2fa.html"), status


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("main.login"))


def _bump_sessions(uid, keep_current=False):
    """Cierra todas las sesiones abiertas de un usuario (opcionalmente mantiene la actual)."""
    db = get_db()
    db.execute("UPDATE users SET session_gen=session_gen+1 WHERE id=?", (uid,))
    db.commit()
    if keep_current:
        session["gen"] = db.execute("SELECT session_gen FROM users WHERE id=?", (uid,)).fetchone()[0]


@bp.route("/perfil", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    u = g.user
    codes = None
    if request.method == "POST":
        action = request.form.get("action", "password")
        if action == "password":
            new = request.form.get("new", "")
            problem = _password_problem(new, u["username"])
            if not check_password_hash(u["password_hash"], request.form.get("current", "")):
                flash("La contraseña actual no es correcta.", "error")
            elif problem:
                flash(problem, "error")
            else:
                db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), u["id"]))
                db.commit()
                _bump_sessions(u["id"], keep_current=True)
                flash("Contraseña cambiada. Se han cerrado tus sesiones en otros dispositivos.", "ok")
        elif action == "2fa_start":
            session["totp_setup"] = security.new_totp_secret()
        elif action == "2fa_cancel":
            session.pop("totp_setup", None)
        elif action == "2fa_confirm":
            secret = session.get("totp_setup")
            step = security.verify_totp(secret, request.form.get("code", ""))
            if not secret:
                flash("Empieza de nuevo la activación.", "error")
            elif step is None:
                flash("El código no es correcto. Comprueba que la hora del móvil es la correcta y prueba otra vez.", "error")
            else:
                codes, hashed = security.new_recovery_codes()
                db.execute("""UPDATE users SET totp_secret=?, totp_enabled=1, totp_last_step=?, recovery_codes=?
                              WHERE id=?""", (secret, step, hashed, u["id"]))
                db.commit()
                session.pop("totp_setup", None)
                _bump_sessions(u["id"], keep_current=True)
                flash("Verificación en dos pasos activada.", "ok")
        elif action in ("2fa_disable", "2fa_codes"):
            code = request.form.get("code", "")
            valid = security.verify_totp(u["totp_secret"], code, u["totp_last_step"]) is not None
            if not valid:
                flash("El código de la aplicación no es correcto.", "error")
            elif action == "2fa_disable":
                if u["totp_required"]:
                    flash("El administrador exige la verificación en dos pasos para tu cuenta; no puedes desactivarla.", "error")
                elif not check_password_hash(u["password_hash"], request.form.get("password", "")):
                    flash("La contraseña no es correcta.", "error")
                else:
                    db.execute("""UPDATE users SET totp_secret=NULL, totp_enabled=0, totp_last_step=NULL,
                                  recovery_codes=NULL WHERE id=?""", (u["id"],))
                    db.commit()
                    _bump_sessions(u["id"], keep_current=True)
                    flash("Verificación en dos pasos desactivada.", "warn")
            else:
                codes, hashed = security.new_recovery_codes()
                db.execute("UPDATE users SET recovery_codes=? WHERE id=?", (hashed, u["id"]))
                db.commit()
                flash("Códigos de recuperación nuevos generados; los anteriores ya no valen.", "ok")
        if codes is None:
            return redirect(url_for("main.profile"))
        g.user = db.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    u = g.user
    setup_secret = session.get("totp_setup") if not u["totp_enabled"] else None
    qr = security.qr_data_uri(security.totp_uri(setup_secret, u["username"])) if setup_secret else None
    left = len(json.loads(u["recovery_codes"] or "[]"))
    clients = [] if u["is_admin"] else _clients()
    return render_template("profile.html", codes=codes, qr=qr, setup_secret=setup_secret, codes_left=left,
                           min_password=MIN_PASSWORD, my_clients=clients)


# ---------------------------------------------------------------- panel
@bp.route("/")
@login_required
def dashboard():
    db = get_db()
    client_id = request.args.get("cliente", type=int)
    cond, args = scope()
    if client_id:
        cond += " AND d.client_id=?"
        args.append(client_id)
    where = "WHERE " + cond
    devices = db.execute(SUMMARY_SQL + where + " GROUP BY d.id", args).fetchall()
    affected = sorted([d for d in devices if d["open_count"]],
                      key=lambda d: (-(d["kev"] or 0), -(d["max_cvss"] or 0), -(d["open_count"] or 0)))
    stats = {
        "devices": len(devices),
        "affected": len(affected),
        "crit": sum(d["crit"] or 0 for d in devices),
        "high": sum(d["high"] or 0 for d in devices),
        "kev": sum(1 for d in devices if d["kev"]),
        "no_cpe": sum(1 for d in devices if not d["cpe_vendor"] or not d["version"]),
        "pending": sum(1 for d in devices if d["cpe_vendor"] and not d["product_sync"]),
    }
    recent = db.execute(
        """SELECT f.*, d.name device, c.severity, c.cvss, (k.cve_id IS NOT NULL) is_kev, COALESCE(cl.name,'') client
           FROM findings f JOIN devices d ON d.id=f.device_id JOIN cves c ON c.id=f.cve_id
           LEFT JOIN kev k ON k.cve_id=f.cve_id LEFT JOIN clients cl ON cl.id=d.client_id
           WHERE f.status='abierta' AND """ + cond +
        " ORDER BY f.first_seen DESC, c.cvss DESC LIMIT 10", args).fetchall()
    last = db.execute("SELECT * FROM sync_log ORDER BY id DESC LIMIT 1").fetchone()
    srv = sorted(_servers_scoped(client_id), key=_server_sort_key)
    srv_info = {r["id"]: {"eol": servers.eol_status(r), "stale": servers.is_stale(r)} for r in srv}
    stats.update(
        servers=len(srv),
        srv_pending=sum(1 for r in srv if r["n_security"] or r["n_cves"]),
        srv_stale=sum(1 for r in srv if srv_info[r["id"]]["stale"]),
        srv_eol=sum(1 for r in srv if srv_info[r["id"]]["eol"]["state"] in ("eol", "extended")))
    srv_attention = [r for r in srv if r["n_security"] or r["n_cves"] or srv_info[r["id"]]["stale"]
                     or srv_info[r["id"]]["eol"]["state"] in ("eol", "extended")][:15]
    return render_template("dashboard.html", affected=affected, stats=stats, recent=recent, last=last,
                           srv_attention=srv_attention, srv_info=srv_info,
                           clients=_clients(), client_id=client_id,
                           has_key=bool(get_setting("nvd_api_key")),
                           db_downloading=nvd.full_mode() and not nvd.full_db_ready(), db_pct=_progress_pct())


# ---------------------------------------------------------------- dispositivos
def _filtered_devices():
    """Dispositivos visibles para el usuario con los filtros de la URL (lista y exportaciones)."""
    db = get_db()
    cond, args = scope()
    conds = [cond]
    client_id = request.args.get("cliente", type=int)
    dtype = request.args.get("tipo", "")
    q = request.args.get("q", "").strip()
    estado = request.args.get("estado", "")
    if client_id:
        conds.append("d.client_id=?")
        args.append(client_id)
    if dtype:
        conds.append("d.type=?")
        args.append(dtype)
    if q:
        conds.append("(d.name LIKE ? OR d.vendor LIKE ? OR d.model LIKE ? OR d.ip LIKE ? OR d.location LIKE ?)")
        args += [f"%{q}%"] * 5
    if estado == "sin_cpe":
        conds.append("(d.cpe_vendor='' OR d.version='')")
    sql = SUMMARY_SQL + (" WHERE " + " AND ".join(conds) if conds else "") + \
        " GROUP BY d.id ORDER BY client COLLATE NOCASE, d.name COLLATE NOCASE"
    rows = db.execute(sql, args).fetchall()
    if estado == "afectados":
        rows = [r for r in rows if r["open_count"]]
    elif estado == "ok":
        rows = [r for r in rows if not r["open_count"] and r["cpe_vendor"] and r["version"]]
    return rows, {"cliente": client_id, "tipo": dtype, "q": q, "estado": estado}


@bp.route("/dispositivos")
@login_required
def devices():
    rows, f = _filtered_devices()
    return render_template("devices.html", devices=rows, clients=_clients(), types=DEVICE_TYPES, f=f,
                           export_args={k: v for k, v in f.items() if v})


def _device_form_data():
    f = request.form
    vendor_cpe, product_cpe = _parse_cpe_field(f.get("cpe", ""))
    hw_vendor, hw_product = _parse_cpe_field(f.get("hw_cpe", ""))
    client_id = f.get("client_id", type=int)
    if f.get("new_client", "").strip() and is_admin():
        client_id = _client_id_from_name(f["new_client"])
    return {
        "client_id": client_id or None,
        "name": f.get("name", "").strip(),
        "type": f.get("type", "otro"),
        "vendor": f.get("vendor", "").strip(),
        "model": f.get("model", "").strip(),
        "version": f.get("version", "").strip(),
        "ip": f.get("ip", "").strip(),
        "mgmt_url": _safe_url(f.get("mgmt_url", "")),
        "location": f.get("location", "").strip(),
        "serial": f.get("serial", "").strip(),
        "notes": f.get("notes", "").strip(),
        "cpe_vendor": vendor_cpe,
        "cpe_product": product_cpe,
        "hw_vendor": hw_vendor,
        "hw_product": hw_product,
    }


def _client_allowed(client_id):
    ids = allowed_clients()
    return ids is None or client_id in ids


@bp.route("/dispositivos/nuevo", methods=["GET", "POST"])
@edit_required
def device_new():
    if request.method == "POST":
        data = _device_form_data()
        if not data["name"]:
            flash("El nombre es obligatorio.", "error")
        elif data["mgmt_url"] is None:
            flash("La URL de gestión debe empezar por http:// o https://", "error")
        elif not _client_allowed(data["client_id"]):
            flash("Elige uno de tus clientes.", "error")
        else:
            db = get_db()
            now = now_iso()
            cols = list(data.keys()) + ["created_at", "updated_at", "version_updated_at"]
            cur = db.execute(f"INSERT INTO devices({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
                             list(data.values()) + [now, now, now])
            db.commit()
            flash("Dispositivo añadido.", "ok")
            _after_device_change(cur.lastrowid)
            if request.form.get("again"):
                return redirect(url_for("main.device_new", cliente=data["client_id"] or ""))
            return redirect(url_for("main.device_detail", device_id=cur.lastrowid))
    pre = {"client_id": request.args.get("cliente", type=int)}
    return render_template("device_form.html", d=pre, clients=_clients(), types=DEVICE_TYPES, presets=PRESETS)


@bp.route("/dispositivos/<int:device_id>/editar", methods=["GET", "POST"])
@login_required
def device_edit(device_id):
    db = get_db()
    d = device_or_404(device_id, edit=True)
    if request.method == "POST":
        data = _device_form_data()
        if not data["name"]:
            flash("El nombre es obligatorio.", "error")
        elif data["mgmt_url"] is None:
            flash("La URL de gestión debe empezar por http:// o https://", "error")
        elif not _client_allowed(data["client_id"]):
            flash("Elige uno de tus clientes.", "error")
        else:
            sets = ", ".join(f"{k}=?" for k in data) + ", updated_at=?"
            vals = list(data.values()) + [now_iso()]
            if data["version"] != d["version"]:
                sets += ", version_updated_at=?"
                vals.append(now_iso())
            db.execute(f"UPDATE devices SET {sets} WHERE id=?", vals + [device_id])
            db.commit()
            flash("Cambios guardados.", "ok")
            _after_device_change(device_id)
            return redirect(url_for("main.device_detail", device_id=device_id))
    return render_template("device_form.html", d=d, clients=_clients(), types=DEVICE_TYPES, presets=PRESETS)


@bp.route("/dispositivos/<int:device_id>/borrar", methods=["POST"])
@login_required
def device_delete(device_id):
    device_or_404(device_id, edit=True)
    db = get_db()
    db.execute("DELETE FROM devices WHERE id=?", (device_id,))
    db.commit()
    flash("Dispositivo eliminado.", "ok")
    return redirect(url_for("main.devices"))


@bp.route("/dispositivos/<int:device_id>/version", methods=["POST"])
@login_required
def device_update_version(device_id):
    db = get_db()
    d = device_or_404(device_id, edit=True)
    new = request.form.get("version", "").strip()
    if new and new != d["version"]:
        before = db.execute("SELECT COUNT(*) FROM findings WHERE device_id=? AND status='abierta'",
                            (device_id,)).fetchone()[0]
        db.execute("UPDATE devices SET version=?, updated_at=?, version_updated_at=? WHERE id=?",
                   (new, now_iso(), now_iso(), device_id))
        db.commit()
        matcher.recompute_device(device_id)
        after = db.execute("SELECT COUNT(*) FROM findings WHERE device_id=? AND status='abierta'",
                           (device_id,)).fetchone()[0]
        flash(f"Versión actualizada de {d['version'] or '—'} a {new}. CVE abiertas: {before} → {after}.",
              "ok" if after < before or after == 0 else "warn")
    return redirect(url_for("main.device_detail", device_id=device_id))


@bp.route("/dispositivos/<int:device_id>")
@login_required
def device_detail(device_id):
    db = get_db()
    device_or_404(device_id)
    d = db.execute(SUMMARY_SQL + " WHERE d.id=? GROUP BY d.id", (device_id,)).fetchone()
    if d is None or d["id"] is None:
        abort(404)
    status = request.args.get("estado", "abierta")
    q = """SELECT f.*, c.description, c.cvss, c.severity, c.vector, c.published, c.vuln_status,
                  k.date_added kev_added, k.ransomware, (k.cve_id IS NOT NULL) is_kev
           FROM findings f JOIN cves c ON c.id=f.cve_id LEFT JOIN kev k ON k.cve_id=f.cve_id
           WHERE f.device_id=?"""
    args = [device_id]
    if status != "todas":
        q += " AND f.status=?"
        args.append(status)
    q += " ORDER BY is_kev DESC, c.cvss DESC, c.published DESC"
    findings = db.execute(q, args).fetchall()
    counts = {r["status"]: r["n"] for r in db.execute(
        "SELECT status, COUNT(*) n FROM findings WHERE device_id=? GROUP BY status", (device_id,))}
    return render_template("device_detail.html", d=d, findings=findings, status=status, tab_counts=counts)


@bp.route("/diagnostico", methods=["GET", "POST"])
@login_required
def diagnostic():
    """Explica paso a paso por qué una CVE afecta o no a un dispositivo."""
    import re as _re
    db = get_db()
    cve_id = (request.values.get("cve") or "").strip().upper()
    device_id = request.values.get("dispositivo", type=int)
    cond, args = scope()
    devs = db.execute(f"""SELECT d.id, d.name, COALESCE(cl.name,'') client FROM devices d
                          LEFT JOIN clients cl ON cl.id=d.client_id WHERE {cond}
                          ORDER BY client COLLATE NOCASE, d.name COLLATE NOCASE""", args).fetchall()
    trace, valid = None, bool(_re.match(r"^CVE-\d{4}-\d{4,7}$", cve_id))
    if cve_id and not valid:
        flash("El identificador debe tener el formato CVE-AAAA-NNNN.", "error")
    if request.method == "POST" and valid:
        action = request.form.get("action")
        if action == "fetch_nvd":
            if not can_edit():
                abort(403)
            try:
                ok = nvd.fetch_single(cve_id)
                flash("CVE descargada del NVD y equipos recalculados." if ok else
                      "El NVD todavía no tiene publicada esa CVE.", "ok" if ok else "warn")
            except Exception as e:  # noqa: BLE001
                flash(f"No se pudo consultar el NVD: {e}", "error")
        elif action == "recompute" and device_id:
            device_or_404(device_id, edit=True)
            matcher.recompute_device(device_id)
            flash("Equipo recalculado.", "ok")
        return redirect(url_for("main.diagnostic", cve=cve_id, dispositivo=device_id or ""))
    if valid and device_id:
        d = device_or_404(device_id)
        rec, err = None, None
        c = db.execute("SELECT configurations, vuln_status FROM cves WHERE id=?", (cve_id,)).fetchone()
        if c is not None and (c["configurations"] in (None, "[]")):
            try:
                cna.fetch_record(cve_id)  # usa la caché si es reciente
                rec = cna.record(cve_id)
            except Exception as e:  # noqa: BLE001
                err = str(e)
                rec = cna.record(cve_id)
        trace = matcher.explain(d, cve_id, cna_record=rec, cna_fetch_error=err)
    return render_template("diagnostic.html", devices=devs, cve_id=cve_id, device_id=device_id, t=trace,
                           trace_json=json.dumps(trace, ensure_ascii=False, indent=2, default=str) if trace else "",
                           labels=matcher.CONFIDENCE_LABELS)


@bp.route("/hallazgos/<int:finding_id>/estado", methods=["POST"])
@login_required
def finding_status(finding_id):
    db = get_db()
    f = db.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone() or abort(404)
    device_or_404(f["device_id"], edit=True)
    action = request.form.get("action")
    note = request.form.get("note", "").strip()
    if action == "aceptar":
        db.execute("UPDATE findings SET status='aceptada', note=? WHERE id=?",
                   (note or f"Aceptado por {g.user['username']}", finding_id))
    elif action == "reabrir":
        db.execute("UPDATE findings SET status='abierta' WHERE id=?", (finding_id,))
    db.commit()
    back = request.form.get("back") or ""
    if not back.startswith("/") or back.startswith("//"):
        back = url_for("main.device_detail", device_id=f["device_id"])
    return redirect(back)


# ---------------------------------------------------------------- CVEs
@bp.route("/cves")
@login_required
def cves():
    db = get_db()
    sev = request.args.get("gravedad", "")
    only_kev = request.args.get("kev") == "1"
    q = request.args.get("q", "").strip()
    dcond, dargs = scope("d")
    scond, sargs = scope("s")
    src_sev = ("CASE lower(sc.src_severity) WHEN 'critical' THEN 'CRITICAL' WHEN 'important' THEN 'HIGH' "
               "WHEN 'moderate' THEN 'MEDIUM' WHEN 'low' THEN 'LOW' ELSE upper(NULLIF(sc.src_severity,'')) END")
    outer, oargs = [], []
    if sev:
        outer.append("severity=?")
        oargs.append(sev)
    if only_kev:
        outer.append("is_kev")
    if q:
        outer.append("(id LIKE ? OR description LIKE ?)")
        oargs += [f"%{q}%"] * 2
    rows = db.execute(
        f"""WITH hits AS (
              SELECT f.cve_id, f.device_id dev, NULL srv, lower(d.cpe_vendor) || ':' || lower(d.cpe_product) prod,
                     NULL ssev, NULL scvss, NULL stitle
              FROM findings f JOIN devices d ON d.id=f.device_id WHERE f.status='abierta' AND {dcond}
              UNION ALL
              SELECT sc.cve_id, NULL, sc.server_id, s.os_name, {src_sev}, sc.src_cvss, sc.src_title
              FROM server_cves sc JOIN servers s ON s.id=sc.server_id WHERE sc.status='abierta' AND {scond})
            SELECT * FROM (
              SELECT h.cve_id id, COALESCE(c.cvss, MAX(h.scvss)) cvss, COALESCE(c.severity, MAX(h.ssev)) severity,
                     COALESCE(c.description, MAX(h.stitle)) description, c.published,
                     COUNT(DISTINCT h.dev) n_devices, COUNT(DISTINCT h.srv) n_servers,
                     (MAX(k.cve_id) IS NOT NULL) is_kev, GROUP_CONCAT(DISTINCT h.prod) products
              FROM hits h LEFT JOIN cves c ON c.id=h.cve_id LEFT JOIN kev k ON k.cve_id=h.cve_id
              GROUP BY h.cve_id)
            {('WHERE ' + ' AND '.join(outer)) if outer else ''}
            ORDER BY is_kev DESC, cvss DESC, published DESC LIMIT 1000""", dargs + sargs + oargs).fetchall()
    return render_template("cves.html", cves=rows, f={"gravedad": sev, "kev": only_kev, "q": q})


@bp.route("/cves/<cve_id>")
@login_required
def cve_detail(cve_id):
    db = get_db()
    c = db.execute("""SELECT c.*, k.date_added kev_added, k.due_date kev_due, k.ransomware, k.name kev_name
                      FROM cves c LEFT JOIN kev k ON k.cve_id=c.id WHERE c.id=?""", (cve_id,)).fetchone()
    if c is None:
        # CVE que sólo conocemos por un servidor (aún no está en la base local del NVD)
        sc = db.execute(f"""SELECT sc.cve_id id, sc.src_title description, sc.src_cvss cvss,
                                   {servers.EFF_SEV_SQL} severity, NULL published, NULL last_modified,
                                   '' vuln_status, NULL vector, '[]' refs, '[]' configurations,
                                   k.date_added kev_added, k.due_date kev_due, k.ransomware, k.name kev_name
                            FROM server_cves sc LEFT JOIN cves c ON 0 LEFT JOIN kev k ON k.cve_id=sc.cve_id
                            WHERE sc.cve_id=? LIMIT 1""", (cve_id,)).fetchone()
        c = sc or abort(404)
    cond, args = scope()
    devs = db.execute(
        f"""SELECT d.*, f.status, f.confidence, f.first_seen, f.id finding_id, f.note, COALESCE(cl.name,'') client
           FROM findings f JOIN devices d ON d.id=f.device_id LEFT JOIN clients cl ON cl.id=d.client_id
           WHERE f.cve_id=? AND {cond} ORDER BY f.status, client, d.name""", [cve_id] + args).fetchall()
    scond, sargs = scope("s")
    srvs = db.execute(
        f"""SELECT s.*, sc.status, sc.fix, sc.first_seen, COALESCE(cl.name,'') client
            FROM server_cves sc JOIN servers s ON s.id=sc.server_id LEFT JOIN clients cl ON cl.id=s.client_id
            WHERE sc.cve_id=? AND {scond} ORDER BY sc.status, client, s.name""", [cve_id] + sargs).fetchall()
    ranges = []
    for conf in json.loads(c["configurations"] or "[]"):
        for node in conf.get("nodes", []):
            for cm in node.get("cpeMatch", []):
                if not cm.get("vulnerable"):
                    continue
                p = matcher.parse_cpe(cm["criteria"])
                rng = []
                if cm.get("versionStartIncluding"):
                    rng.append(f"≥ {cm['versionStartIncluding']}")
                if cm.get("versionStartExcluding"):
                    rng.append(f"> {cm['versionStartExcluding']}")
                if cm.get("versionEndIncluding"):
                    rng.append(f"≤ {cm['versionEndIncluding']}")
                if cm.get("versionEndExcluding"):
                    rng.append(f"< {cm['versionEndExcluding']}")
                ver = p["version"].replace("\\", "")
                if p["update"] not in ("*", "-"):
                    ver += " " + p["update"]
                ranges.append({"product": f"{p['vendor']}:{p['product']}",
                               "versions": " y ".join(rng) if rng else ("todas" if ver == "*" else ver)})
    return render_template("cve_detail.html", c=c, devices=devs, servers=srvs, refs=json.loads(c["refs"] or "[]"),
                           ranges=ranges[:200])


# ---------------------------------------------------------------- clientes
@bp.route("/clientes", methods=["GET", "POST"])
@login_required
def clients():
    db = get_db()
    if request.method == "POST":
        if not is_admin():
            abort(403)
        name = request.form.get("name", "").strip()
        cid = request.form.get("id", type=int)
        emails, bad = notify.parse_emails(request.form.get("emails", ""))
        if request.form.get("delete") and cid:
            db.execute("DELETE FROM clients WHERE id=?", (cid,))
            flash("Cliente eliminado (sus dispositivos quedan sin cliente).", "ok")
        elif request.form.get("test") and cid:
            row = db.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone()
            to, _ = notify.parse_emails(row["emails"] if row else "")
            if not to:
                flash("Este cliente no tiene destinatarios guardados.", "warn")
            else:
                try:
                    notify.send_test(to)
                    flash(f"Email de prueba enviado a {', '.join(to)}.", "ok")
                except Exception as e:  # noqa: BLE001
                    flash(f"No se pudo enviar: {e}", "error")
        elif bad:
            flash(f"Revisa estas direcciones, no parecen válidas: {', '.join(bad)}", "error")
        elif name:
            try:
                if cid:
                    db.execute("UPDATE clients SET name=?, notes=?, emails=? WHERE id=?",
                               (name, request.form.get("notes", ""), ", ".join(emails), cid))
                else:
                    db.execute("INSERT INTO clients(name, notes, emails) VALUES(?,?,?)",
                               (name, request.form.get("notes", ""), ", ".join(emails)))
                flash("Cliente guardado.", "ok")
            except Exception:  # noqa: BLE001
                flash("Ya existe un cliente con ese nombre.", "error")
        db.commit()
        return redirect(url_for("main.clients"))
    cond, args = scope("cl")
    cond = cond.replace("cl.client_id", "cl.id")
    rows = db.execute(
        f"""SELECT cl.*, COUNT(DISTINCT d.id) n_devices,
                  COUNT(DISTINCT CASE WHEN f.status='abierta' THEN d.id END) n_affected,
                  COUNT(CASE WHEN f.status='abierta' AND c.severity='CRITICAL' THEN 1 END) n_crit,
                  (SELECT GROUP_CONCAT(u.username, ', ') FROM user_clients uc JOIN users u ON u.id=uc.user_id
                   WHERE uc.client_id=cl.id) users
           FROM clients cl LEFT JOIN devices d ON d.client_id=cl.id
           LEFT JOIN findings f ON f.device_id=d.id LEFT JOIN cves c ON c.id=f.cve_id
           WHERE {cond} GROUP BY cl.id ORDER BY cl.name COLLATE NOCASE""", args).fetchall()
    return render_template("clients.html", clients=rows, smtp_ok=notify.smtp_configured(),
                           global_to=", ".join(notify.parse_emails(get_setting("email_to"))[0]),
                           min_sev=get_setting("email_min_severity", "HIGH"))


# ---------------------------------------------------------------- importar / exportar
CSV_COLUMNS = ["cliente", "nombre", "tipo", "fabricante", "modelo", "version", "ip", "url_gestion",
               "ubicacion", "numero_serie", "cpe", "cpe_hardware", "notas"]


@bp.route("/importar", methods=["GET", "POST"])
@edit_required
def import_csv():
    if request.method == "POST":
        file = request.files.get("file")
        if not file or not file.filename:
            flash("Selecciona un fichero CSV.", "error")
            return redirect(url_for("main.import_csv"))
        raw = file.read()
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("latin-1")
        try:
            dialect = csv.Sniffer().sniff(text[:4096], delimiters=";,\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(io.StringIO(text), dialect=dialect)
        reader.fieldnames = [(h or "").strip().lower().replace(" ", "_") for h in (reader.fieldnames or [])]
        db = get_db()
        valid_types = {t for t, _ in DEVICE_TYPES}
        added = updated = guessed = 0
        errors = []
        ids = []
        update_existing = bool(request.form.get("update"))
        for i, row in enumerate(reader, start=2):
            row = {k: (v or "").strip() for k, v in row.items() if k}
            name = row.get("nombre", "")
            if not name:
                errors.append(f"Fila {i}: sin nombre")
                continue
            cv, cp = _parse_cpe_field(row.get("cpe", ""))
            if not cv:
                g_ = guess(row.get("fabricante"), row.get("modelo"))
                if g_:
                    cv, cp = g_
                    guessed += 1
            client_id = _client_id_from_name(row.get("cliente"), create=is_admin())
            if not is_admin() and (client_id is None or not _client_allowed(client_id)):
                errors.append(f"Fila {i} ({name}): el cliente «{row.get('cliente', '')}» no es uno de los tuyos")
                continue
            hv, hp = _parse_cpe_field(row.get("cpe_hardware", ""))
            dtype = row.get("tipo", "otro").lower()
            dtype = {"cámara": "camara", "punto de acceso": "ap", "firewall": "firewall"}.get(dtype, dtype)
            data = {
                "client_id": client_id,
                "name": name, "type": dtype if dtype in valid_types else "otro",
                "vendor": row.get("fabricante", ""), "model": row.get("modelo", ""),
                "version": row.get("version", ""), "ip": row.get("ip", ""),
                "mgmt_url": _safe_url(row.get("url_gestion", "")) or "", "location": row.get("ubicacion", ""),
                "serial": row.get("numero_serie", ""), "notes": row.get("notas", ""),
                "cpe_vendor": cv, "cpe_product": cp, "hw_vendor": hv, "hw_product": hp,
            }
            now = now_iso()
            existing = None
            if update_existing:
                existing = db.execute(
                    "SELECT id FROM devices WHERE name=? AND COALESCE(client_id,0)=COALESCE(?,0)",
                    (name, data["client_id"])).fetchone()
            if existing:
                sets = ", ".join(f"{k}=?" for k in data) + ", updated_at=?"
                db.execute(f"UPDATE devices SET {sets} WHERE id=?", list(data.values()) + [now, existing["id"]])
                ids.append(existing["id"])
                updated += 1
            else:
                cols = list(data.keys()) + ["created_at", "updated_at", "version_updated_at"]
                cur = db.execute(f"INSERT INTO devices({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
                                 list(data.values()) + [now, now, now])
                ids.append(cur.lastrowid)
                added += 1
        db.commit()
        nvd.ensure_products()
        for i in ids:
            matcher.recompute_device(i)
        pending = [p["id"] for p in db.execute("SELECT id FROM products WHERE last_sync IS NULL")]
        if pending and not nvd.is_running():
            nvd.sync_in_background(pending, reason="importación CSV")
        msg = f"Importación: {added} añadidos, {updated} actualizados"
        if guessed:
            msg += f", {guessed} con CPE deducido automáticamente"
        flash(msg + ".", "ok")
        for e in errors[:10]:
            flash(e, "warn")
        return redirect(url_for("main.devices"))
    return render_template("import.html", columns=CSV_COLUMNS)


@bp.route("/plantilla.csv")
@login_required
def csv_template():
    out = io.StringIO()
    w = csv.writer(out, delimiter=";")
    w.writerow(CSV_COLUMNS)
    w.writerow(["Cliente Ejemplo", "FW-Sede-Central", "firewall", "Fortinet", "FortiGate 60F", "7.2.5",
                "192.168.1.1", "https://192.168.1.1", "Rack CPD", "FGT60F0000000000", "fortinet:fortios", "", ""])
    w.writerow(["Cliente Ejemplo", "SW-Planta1", "switch", "MikroTik", "CRS326-24G-2S+", "6.49.10",
                "192.168.1.2", "", "Planta 1", "", "mikrotik:routeros", "", ""])
    return Response("﻿" + out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=plantilla_dispositivos.csv"})


@bp.route("/exportar/dispositivos.csv")
@login_required
def export_devices():
    rows, _f = _filtered_devices()
    out = io.StringIO()
    w = csv.writer(out, delimiter=";")
    w.writerow(CSV_COLUMNS + ["cve_abiertas", "criticas", "altas", "kev", "cvss_max"])
    for r in rows:
        w.writerow([r["client"], r["name"], r["type"], r["vendor"], r["model"], r["version"], r["ip"],
                    r["mgmt_url"], r["location"], r["serial"],
                    f"{r['cpe_vendor']}:{r['cpe_product']}" if r["cpe_vendor"] else "",
                    f"{r['hw_vendor']}:{r['hw_product']}" if r["hw_vendor"] else "", r["notes"],
                    r["open_count"] or 0, r["crit"] or 0, r["high"] or 0, r["kev"] or 0, r["max_cvss"] or ""])
    return Response("﻿" + out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=dispositivos.csv"})


@bp.route("/exportar/hallazgos.csv")
@login_required
def export_findings():
    cond, args = scope()
    rows = get_db().execute(
        f"""SELECT COALESCE(cl.name,'') client, d.name, d.vendor, d.model, d.version, d.ip, f.cve_id, c.severity,
                  c.cvss, (k.cve_id IS NOT NULL) kev, f.status, f.confidence, f.first_seen, c.description
           FROM findings f JOIN devices d ON d.id=f.device_id JOIN cves c ON c.id=f.cve_id
           LEFT JOIN clients cl ON cl.id=d.client_id LEFT JOIN kev k ON k.cve_id=f.cve_id
           WHERE f.status IN ('abierta','aceptada') AND {cond} ORDER BY client, d.name, c.cvss DESC""", args).fetchall()
    out = io.StringIO()
    w = csv.writer(out, delimiter=";")
    w.writerow(["cliente", "dispositivo", "fabricante", "modelo", "version", "ip", "cve", "gravedad", "cvss",
                "kev", "estado", "confianza", "detectada", "descripcion"])
    for r in rows:
        w.writerow([r["client"], r["name"], r["vendor"], r["model"], r["version"], r["ip"], r["cve_id"],
                    sev_label(r["severity"]), r["cvss"] or "", "sí" if r["kev"] else "", r["status"],
                    r["confidence"], short_date(r["first_seen"]), r["description"]])
    return Response("﻿" + out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=cves_afectados.csv"})


@bp.route("/exportar/dispositivos.xlsx")
@login_required
def export_xlsx():
    """Informe Excel con los mismos filtros que la lista de Dispositivos (p. ej. un cliente)."""
    import re
    import unicodedata
    from datetime import date

    from . import export_xlsx as xl
    rows, f = _filtered_devices()
    ids = [r["id"] for r in rows]
    findings, accepted = [], []
    if ids:
        q = f"""SELECT f.*, d.name device, d.vendor, d.model, d.version, COALESCE(cl.name,'') client,
                       c.severity, c.cvss, c.published, c.description, (k.cve_id IS NOT NULL) kev
                FROM findings f JOIN devices d ON d.id=f.device_id JOIN cves c ON c.id=f.cve_id
                LEFT JOIN clients cl ON cl.id=d.client_id LEFT JOIN kev k ON k.cve_id=f.cve_id
                WHERE f.status=? AND f.device_id IN ({','.join('?' * len(ids))})
                ORDER BY client COLLATE NOCASE, d.name COLLATE NOCASE, kev DESC, c.cvss DESC"""
        db = get_db()
        findings = db.execute(q, ["abierta"] + ids).fetchall()
        accepted = db.execute(q, ["aceptada"] + ids).fetchall()
    client = None
    if f["cliente"]:
        client = next((c["name"] for c in _clients() if c["id"] == f["cliente"]), None)
    if client:
        title = f"Cliente: {client}"
    elif allowed_clients() is not None:
        title = "Clientes: " + ", ".join(c["name"] for c in _clients())
    else:
        title = "Todos los clientes"
    extra = [v for k, v in (("Tipo", TYPE_LABELS.get(f["tipo"])), ("Búsqueda", f["q"]), ("Estado", f["estado"])) if v]
    if extra:
        title += " · Filtro: " + ", ".join(extra)
    srv_rows = sorted(_servers_scoped(f["cliente"]), key=_server_sort_key)
    srv = [{"row": r, "eol": servers.eol_status(r), "stale": servers.is_stale(r), "state": servers.server_state(r)}
           for r in srv_rows]
    srv_cves = []
    if srv_rows:
        sids = [r["id"] for r in srv_rows]
        srv_cves = get_db().execute(
            f"""SELECT sc.*, s.name server, s.os_name, COALESCE(cl.name,'') client, {servers.EFF_SEV_SQL} severity,
                       COALESCE(c.cvss, sc.src_cvss) cvss, COALESCE(c.description, sc.src_title) description,
                       (k.cve_id IS NOT NULL) kev
                FROM server_cves sc JOIN servers s ON s.id=sc.server_id LEFT JOIN clients cl ON cl.id=s.client_id
                LEFT JOIN cves c ON c.id=sc.cve_id LEFT JOIN kev k ON k.cve_id=sc.cve_id
                WHERE sc.status='abierta' AND sc.server_id IN ({','.join('?' * len(sids))})
                ORDER BY client COLLATE NOCASE, s.name COLLATE NOCASE, kev DESC, cvss DESC""", sids).fetchall()
    data = xl.build(title, rows, findings, accepted, g.user["username"], srv, srv_cves)
    slug = unicodedata.normalize("NFKD", client or "dispositivos").encode("ascii", "ignore").decode()
    slug = re.sub(r"[^A-Za-z0-9]+", "_", slug).strip("_") or "dispositivos"
    return Response(data, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition":
                             f"attachment; filename=NetVuln_{slug}_{date.today().isoformat()}.xlsx"})


# ---------------------------------------------------------------- servidores
AGENT_FILES = {"netvuln-agent.sh", "instalar.sh", "netvuln-agent.ps1", "instalar.ps1"}


def _base_url():
    base = (get_setting("base_url") or "").strip().rstrip("/")
    if base:
        return base
    return f"{'https' if security.is_https() else request.scheme}://{request.host}"


def _install_commands(token=None):
    base = _base_url()
    t = token or "nv_TU_TOKEN"
    return {
        "linux": f"curl -fsSL {base}/agente/instalar.sh | sudo bash -s -- --url {base} --token {t}",
        "windows": f"& ([scriptblock]::Create((irm {base}/agente/instalar.ps1))) -Url '{base}' -Token '{t}'",
        "linux_uninstall": f"curl -fsSL {base}/agente/instalar.sh | sudo bash -s -- --uninstall",
        "windows_uninstall": f"& ([scriptblock]::Create((irm {base}/agente/instalar.ps1))) -Uninstall",
        "linux_run": "sudo /usr/local/sbin/netvuln-agent",
        "windows_run": "Start-ScheduledTask -TaskName 'NetVuln Agent'",
    }


def server_or_404(server_id, edit=False):
    cond, args = scope("s")
    srv = get_db().execute(f"SELECT * FROM servers s WHERE s.id=? AND {cond}", [server_id] + args).fetchone()
    if srv is None:
        abort(404)
    if edit and not can_edit():
        abort(403)
    return srv


def _servers_scoped(client_id=None, extra=""):
    cond, args = scope("s")
    if client_id:
        cond += " AND s.client_id=?"
        args.append(client_id)
    return get_db().execute(servers.SUMMARY_SQL + f" WHERE {cond} {extra}", args).fetchall()


def _server_sort_key(r):
    return (0 if r["reports"] else 1, -(r["kev"] or 0), -(r["crit"] or 0), -(r["max_cvss"] or 0),
            -(r["n_security"] or 0), (r["client"] or "").lower(), r["name"].lower())


@bp.route("/agente/<name>")
def agent_file(name):
    """Scripts del agente (no contienen secretos: el token se pasa al instalarlo)."""
    if name not in AGENT_FILES:
        abort(404)
    with open(os.path.join(os.path.dirname(__file__), "agent", name), encoding="utf-8") as f:
        data = f.read()
    if name.endswith(".ps1"):
        data = data.replace("\n", "\r\n")
    return Response(data, content_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f"inline; filename={name}"})


def _notify_background():
    try:
        notify.notify_now_if_immediate()
    except Exception:  # noqa: BLE001
        pass


@bp.route("/api/agente/informe", methods=["POST"])
def agent_report():
    """Recibe el informe del agente. Autenticación: «Authorization: Bearer nv_…» (token por servidor)."""
    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
    ip = g.client_ip
    key = f"agente:{ip}"
    if security.wait_seconds(ip, key):
        return jsonify({"error": "Demasiados intentos con un token no válido; espera 15 minutos"}), 429
    srv = servers.server_by_token(token)
    if srv is None:
        security.record_attempt(ip, key, False, kind="agente")
        return jsonify({"error": "Token no válido"}), 401
    if srv["last_report"]:
        import calendar
        last = calendar.timegm(time.strptime(srv["last_report"], "%Y-%m-%dT%H:%M:%SZ"))
        if time.time() - last < 60:
            return jsonify({"error": "Ya se recibió un informe hace menos de un minuto"}), 429
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "El informe no es un JSON válido"}), 400
    try:
        res = servers.ingest_report(srv, data, ip)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if res["new_cves"]:
        threading.Thread(target=_notify_background, daemon=True).start()
    return jsonify({"ok": True, "servidor": srv["name"], "actualizaciones": res["updates"],
                    "de_seguridad": res["security"], "cves_nuevas": res["new_cves"]})


@bp.route("/servidores")
@login_required
def servers_list():
    client_id = request.args.get("cliente", type=int)
    estado = request.args.get("estado", "")
    rows = sorted(_servers_scoped(client_id), key=_server_sort_key)
    if estado == "pendientes":
        rows = [r for r in rows if r["n_security"] or r["n_cves"]]
    elif estado == "sin_informe":
        rows = [r for r in rows if servers.is_stale(r)]
    elif estado == "sin_soporte":
        rows = [r for r in rows if servers.eol_status(r)["state"] in ("eol", "extended")]
    info = {r["id"]: {"eol": servers.eol_status(r), "stale": servers.is_stale(r), "state": servers.server_state(r)}
            for r in rows}
    return render_template("servers.html", servers=rows, info=info, clients=_clients(),
                           f={"cliente": client_id, "estado": estado})


@bp.route("/servidores/nuevo", methods=["GET", "POST"])
@edit_required
def server_new():
    if request.method == "POST":
        name = request.form.get("name", "").strip()[:120]
        client_id = request.form.get("client_id", type=int)
        if not name:
            flash("El nombre es obligatorio.", "error")
        elif not _client_allowed(client_id) or (client_id is None and not is_admin()):
            flash("Elige uno de tus clientes.", "error")
        else:
            token, h, hint = servers.new_token()
            db = get_db()
            cur = db.execute("""INSERT INTO servers(client_id, name, notes, token_hash, token_hint, created_at)
                                VALUES(?,?,?,?,?,?)""",
                             (client_id, name, request.form.get("notes", "").strip()[:2000], h, hint, now_iso()))
            db.commit()
            srv = db.execute("SELECT * FROM servers WHERE id=?", (cur.lastrowid,)).fetchone()
            return render_template("server_token.html", s=srv, cmd=_install_commands(token), new=True)
    return render_template("server_form.html", s={"client_id": request.args.get("cliente", type=int)},
                           clients=_clients())


@bp.route("/servidores/<int:server_id>")
@login_required
def server_detail(server_id):
    server_or_404(server_id)
    db = get_db()
    s_ = _servers_scoped(extra=f"AND s.id={int(server_id)}")[0]
    tab = request.args.get("ver", "cves")
    cves = db.execute(
        f"""SELECT sc.*, {servers.EFF_SEV_SQL} severity, COALESCE(c.cvss, sc.src_cvss) cvss,
                   COALESCE(c.description, sc.src_title) description, c.published,
                   (k.cve_id IS NOT NULL) is_kev, k.date_added kev_added
            FROM server_cves sc LEFT JOIN cves c ON c.id=sc.cve_id LEFT JOIN kev k ON k.cve_id=sc.cve_id
            WHERE sc.server_id=? AND sc.status=? ORDER BY is_kev DESC, COALESCE(c.cvss, sc.src_cvss) DESC, sc.cve_id DESC""",
        (server_id, "resuelta" if tab == "resueltas" else "abierta")).fetchall()
    updates = db.execute("SELECT * FROM server_updates WHERE server_id=? ORDER BY security DESC, name",
                         (server_id,)).fetchall()
    n_resolved = db.execute("SELECT COUNT(*) FROM server_cves WHERE server_id=? AND status='resuelta'",
                            (server_id,)).fetchone()[0]
    return render_template("server_detail.html", s=s_, cves=cves, updates=updates, tab=tab, n_resolved=n_resolved,
                           eol=servers.eol_status(s_), stale=servers.is_stale(s_), clients=_clients(),
                           warnings=json.loads(s_["warnings"] or "[]"), cmd=_install_commands(),
                           json_loads=json.loads)


@bp.route("/servidores/<int:server_id>/editar", methods=["POST"])
@login_required
def server_edit(server_id):
    server_or_404(server_id, edit=True)
    name = request.form.get("name", "").strip()[:120]
    client_id = request.form.get("client_id", type=int)
    if not name or not _client_allowed(client_id) or (client_id is None and not is_admin()):
        flash("Revisa el nombre y el cliente.", "error")
    else:
        db = get_db()
        db.execute("UPDATE servers SET name=?, client_id=?, notes=? WHERE id=?",
                   (name, client_id, request.form.get("notes", "").strip()[:2000], server_id))
        db.commit()
        flash("Servidor actualizado.", "ok")
    return redirect(url_for("main.server_detail", server_id=server_id))


@bp.route("/servidores/<int:server_id>/token", methods=["POST"])
@login_required
def server_token(server_id):
    server_or_404(server_id, edit=True)
    token, h, hint = servers.new_token()
    db = get_db()
    db.execute("UPDATE servers SET token_hash=?, token_hint=? WHERE id=?", (h, hint, server_id))
    db.commit()
    srv = db.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
    return render_template("server_token.html", s=srv, cmd=_install_commands(token), new=False)


@bp.route("/servidores/<int:server_id>/borrar", methods=["POST"])
@login_required
def server_delete(server_id):
    server_or_404(server_id, edit=True)
    db = get_db()
    db.execute("DELETE FROM servers WHERE id=?", (server_id,))
    db.commit()
    flash("Servidor eliminado. Desinstala también el agente del servidor (su token ya no vale).", "ok")
    return redirect(url_for("main.servers_list"))


# ---------------------------------------------------------------- API auxiliar
@bp.route("/api/cpe")
@login_required
def api_cpe():
    q = request.args.get("q", "").strip()
    if len(q) < 3:
        return jsonify([])
    local = nvd.search_cpe_local(q)
    try:
        remote = nvd.search_cpe(q)
    except Exception as e:  # noqa: BLE001
        if not local:
            return jsonify({"error": str(e)}), 502
        remote = []
    seen = {(r["vendor"], r["product"]) for r in local}
    return jsonify(local + [r for r in remote if (r["vendor"], r["product"]) not in seen])


@bp.route("/api/estado")
@login_required
def api_status():
    last = get_db().execute("SELECT * FROM sync_log ORDER BY id DESC LIMIT 1").fetchone()
    status = None
    if nvd.progress.get("phase"):
        status = nvd.progress["phase"]
        if nvd.progress.get("total"):
            status += f": {nvd.progress['done']:,} / {nvd.progress['total']:,}".replace(",", ".")
    return jsonify({"running": nvd.is_running(), "status": status, "last": dict(last) if last else None})


# ---------------------------------------------------------------- ajustes
SETTING_KEYS = ["proxy_mode", "session_idle_hours", "cve_mode", "nvd_api_key", "sync_interval_hours", "smtp_host", "smtp_port", "smtp_security", "smtp_user",
                "smtp_password", "smtp_from", "email_to", "email_min_severity", "base_url",
                "email_mode", "email_hour"]


@bp.route("/ajustes", methods=["GET", "POST"])
@admin_required
def settings():
    db = get_db()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "save":
            _, bad = notify.parse_emails(request.form.get("email_to", ""))
            if bad:
                flash(f"Revisa estas direcciones, no parecen válidas: {', '.join(bad)}", "error")
                return redirect(url_for("main.settings"))
            old_mode = nvd.full_mode()
            for k in SETTING_KEYS:
                if k == "smtp_password" and not request.form.get(k):
                    continue  # no borrar la contraseña si el campo se deja vacío
                set_setting(k, request.form.get(k, "").strip())
            security._cache["t"] = 0  # aplicar ya el modo de publicación
            flash("Ajustes guardados.", "ok")
            if nvd.full_mode() and not old_mode and not nvd.full_db_ready():
                nvd.sync_in_background(reason="descarga de la base completa")
                flash("Empieza la descarga de la base completa de CVEs en segundo plano.", "ok")
        elif action == "test_email":
            to, _ = notify.parse_emails(get_setting("email_to"))
            try:
                if not to:
                    raise RuntimeError("rellena «Recibir todos los avisos» o prueba desde Clientes")
                notify.send_test(to)
                flash(f"Email de prueba enviado a {', '.join(to)}.", "ok")
            except Exception as e:  # noqa: BLE001
                flash(f"No se pudo enviar: {e}", "error")
        elif action == "send_now":
            try:
                n = notify.send_pending()
                flash(f"Avisos enviados ({n} CVE nuevas)." if n else "No había avisos pendientes.", "ok")
            except Exception as e:  # noqa: BLE001
                flash(f"No se pudo enviar: {e}", "error")
        elif action == "sync":
            if nvd.is_running():
                flash("Ya hay una sincronización en curso.", "warn")
            else:
                nvd.sync_in_background(reason="manual")
                flash("Sincronización iniciada en segundo plano.", "ok")
        elif action == "resync":
            if nvd.is_running():
                flash("Espera a que termine la sincronización en curso.", "warn")
            else:
                nvd.reset_full_db()
                db.execute("UPDATE products SET last_sync=NULL")
                db.commit()
                nvd.sync_in_background(reason="descarga completa")
                flash("Descarga completa iniciada.", "ok")
        return redirect(url_for("main.settings"))
    values = {k: get_setting(k, "") for k in SETTING_KEYS}
    values["last_digest_info"] = get_setting("last_digest_info", "")
    values["pending"] = db.execute("SELECT COUNT(*) FROM findings WHERE notified=0 AND status='abierta'").fetchone()[0] \
        + db.execute("SELECT COUNT(*) FROM server_cves WHERE notified=0 AND status='abierta'").fetchone()[0]
    products = db.execute(
        """SELECT p.*, (SELECT COUNT(*) FROM cve_cpes x WHERE x.vendor=p.vendor AND x.product=p.product) n_cves,
                  (SELECT COUNT(*) FROM devices d WHERE lower(d.cpe_vendor)=p.vendor AND lower(d.cpe_product)=p.product) n_devices
           FROM products p ORDER BY p.vendor, p.product""").fetchall()
    logs = db.execute("SELECT * FROM sync_log ORDER BY id DESC LIMIT 15").fetchall()
    import os
    from .db import DB_PATH
    size = sum(os.path.getsize(DB_PATH + s) for s in ("", "-wal") if os.path.exists(DB_PATH + s))
    db_info = {
        "cves": db.execute("SELECT COUNT(*) FROM cves").fetchone()[0],
        "kev": db.execute("SELECT COUNT(*) FROM kev").fetchone()[0],
        "size_mb": round(size / 1048576, 1),
        "ready": nvd.full_db_ready(), "full": nvd.full_mode(),
        "updated": get_setting("cve_db_updated"), "pct": _progress_pct(),
    }
    return render_template("settings.html", v=values, products=products, logs=logs, db_info=db_info)


@bp.route("/dispositivos/<int:device_id>/comprobar", methods=["POST"])
@login_required
def device_check(device_id):
    """Comprueba ya el equipo con lo que hay en local y lanza una búsqueda de CVEs nuevas en el NVD."""
    db = get_db()
    d = device_or_404(device_id)
    _after_device_change(device_id)
    if d["cpe_vendor"] and (not nvd.full_mode() or nvd.full_db_ready()):
        if nvd.full_mode():
            ids = None
        else:
            p = db.execute("SELECT id FROM products WHERE vendor=? AND product=?",
                           (d["cpe_vendor"].lower(), d["cpe_product"].lower())).fetchone()
            ids = [p["id"]] if p else None
        if nvd.sync_in_background(ids, reason=f"comprobar {d['name']}"):
            flash("Buscando además CVEs publicadas en las últimas horas en el NVD…", "ok")
        else:
            flash("Hay una sincronización en curso; se repetirá al terminar para incluir este equipo.", "ok")
    return redirect(url_for("main.device_detail", device_id=device_id))


@bp.route("/sincronizar", methods=["POST"])
@edit_required
def sync_now():
    if nvd.is_running():
        nvd.sync_in_background()
        flash("Ya hay una sincronización en curso; se repetirá al terminar.", "warn")
    else:
        nvd.sync_in_background(reason=f"manual ({g.user['username']})")
        flash("Sincronización iniciada. Tarda unos minutos; la página se actualizará sola.", "ok")
    return redirect(request.form.get("back") or url_for("main.dashboard"))


def _set_role(uid, role, client_ids):
    db = get_db()
    db.execute("UPDATE users SET is_admin=?, can_edit=? WHERE id=?",
               (1 if role == "admin" else 0, 0 if role == "lectura" else 1, uid))
    db.execute("DELETE FROM user_clients WHERE user_id=?", (uid,))
    if role != "admin":
        valid = {r[0] for r in db.execute("SELECT id FROM clients")}
        db.executemany("INSERT INTO user_clients(user_id, client_id) VALUES(?,?)",
                       [(uid, c) for c in client_ids if c in valid])


@bp.route("/usuarios", methods=["GET", "POST"])
@admin_required
def users():
    db = get_db()
    if request.method == "POST":
        action = request.form.get("action")
        uid = request.form.get("id", type=int)
        role = request.form.get("role", "lectura")
        role = role if role in dict(ROLES) else "lectura"
        client_ids = [int(c) for c in request.form.getlist("clients") if c.isdigit()]
        if action in ("create", "update") and role != "admin" and not client_ids:
            flash("Selecciona al menos un cliente para un usuario que no es administrador.", "error")
            return redirect(url_for("main.users"))
        if action == "create":
            u, p = request.form.get("username", "").strip(), request.form.get("password", "")
            problem = _password_problem(p, u)
            if len(u) < 3:
                flash("El usuario debe tener al menos 3 caracteres.", "error")
            elif problem:
                flash(problem, "error")
            elif db.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
                flash("Ese usuario ya existe.", "error")
            else:
                cur = db.execute("INSERT INTO users(username, password_hash, is_admin, created_at) VALUES(?,?,0,?)",
                                 (u, generate_password_hash(p), now_iso()))
                _set_role(cur.lastrowid, role, client_ids)
                if request.form.get("totp_required"):
                    db.execute("UPDATE users SET totp_required=1 WHERE id=?", (cur.lastrowid,))
                flash(f"Usuario {u} creado.", "ok")
        elif action == "update" and uid:
            if uid == g.user["id"] and role != "admin":
                flash("No puedes quitarte a ti mismo el rol de administrador.", "error")
            else:
                _set_role(uid, role, client_ids)
                flash("Usuario actualizado.", "ok")
        elif action == "delete" and uid and uid != g.user["id"]:
            db.execute("DELETE FROM users WHERE id=?", (uid,))
            flash("Usuario eliminado.", "ok")
        elif action == "reset" and uid:
            p = request.form.get("password", "")
            target = db.execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
            problem = _password_problem(p, target["username"] if target else "")
            if problem:
                flash(problem, "error")
            else:
                db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(p), uid))
                db.commit()
                _bump_sessions(uid, keep_current=(uid == g.user["id"]))
                flash("Contraseña cambiada y sesiones de ese usuario cerradas.", "ok")
        elif action == "require2fa" and uid:
            db.execute("UPDATE users SET totp_required=1-totp_required WHERE id=?", (uid,))
            flash("Cambiada la exigencia de verificación en dos pasos.", "ok")
        elif action == "reset2fa" and uid:
            db.execute("""UPDATE users SET totp_secret=NULL, totp_enabled=0, totp_last_step=NULL, recovery_codes=NULL
                          WHERE id=?""", (uid,))
            db.commit()
            _bump_sessions(uid, keep_current=(uid == g.user["id"]))
            flash("Verificación en dos pasos restablecida: tendrá que volver a configurarla.", "ok")
        db.commit()
        return redirect(url_for("main.users"))
    users_ = []
    for u in db.execute("SELECT * FROM users ORDER BY is_admin DESC, username COLLATE NOCASE").fetchall():
        cl = db.execute("""SELECT c.id, c.name FROM user_clients uc JOIN clients c ON c.id=uc.client_id
                           WHERE uc.user_id=? ORDER BY c.name COLLATE NOCASE""", (u["id"],)).fetchall()
        users_.append({"u": u, "role": role_of(u), "clients": cl, "client_ids": {c["id"] for c in cl}})
    return render_template("users.html", users=users_, roles=ROLES, all_clients=_clients(),
                           min_password=MIN_PASSWORD)
