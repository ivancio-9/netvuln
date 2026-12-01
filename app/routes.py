import csv
import io
import json
import secrets
from functools import wraps

from flask import (Blueprint, Response, abort, flash, g, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import matcher, notify, nvd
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
            "sync_running": running, "sync_status": status}


def _csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@bp.before_app_request
def load_user():
    g.user = None
    uid = session.get("uid")
    if uid:
        g.user = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if request.method == "POST" and request.endpoint not in ("main.login", "main.setup"):
        if request.form.get("csrf") != session.get("csrf"):
            abort(400, "Token CSRF no válido. Recarga la página.")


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


def _clients():
    return get_db().execute("SELECT * FROM clients ORDER BY name COLLATE NOCASE").fetchall()


def _client_id_from_name(name):
    name = (name or "").strip()
    if not name:
        return None
    db = get_db()
    row = db.execute("SELECT id FROM clients WHERE name=? COLLATE NOCASE", (name,)).fetchone()
    if row:
        return row["id"]
    cur = db.execute("INSERT INTO clients(name) VALUES(?)", (name,))
    return cur.lastrowid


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
    if n:
        flash(f"Comprobado contra {known} CVE de {cpe}: {n} afectan a la versión {d['version']}.", "warn")
    else:
        flash(f"Comprobado contra {known} CVE de {cpe}: ninguna afecta a la versión {d['version']}. ✅", "ok")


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
        if len(u) < 3 or len(p) < 8:
            flash("Usuario de 3+ caracteres y contraseña de 8+ caracteres.", "error")
        else:
            db.execute("INSERT INTO users(username, password_hash, is_admin, created_at) VALUES(?,?,1,?)",
                       (u, generate_password_hash(p), now_iso()))
            db.commit()
            flash("Administrador creado. Inicia sesión.", "ok")
            return redirect(url_for("main.login"))
    return render_template("setup.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = get_db().execute("SELECT * FROM users WHERE username=?",
                             (request.form.get("username", "").strip(),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form.get("password", "")):
            session.clear()
            session["uid"] = u["id"]
            session.permanent = True
            nxt = request.args.get("next") or ""
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("main.dashboard"))
        flash("Usuario o contraseña incorrectos.", "error")
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("main.login"))


@bp.route("/perfil", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        if not check_password_hash(g.user["password_hash"], request.form.get("current", "")):
            flash("La contraseña actual no es correcta.", "error")
        elif len(request.form.get("new", "")) < 8:
            flash("La nueva contraseña debe tener al menos 8 caracteres.", "error")
        else:
            db = get_db()
            db.execute("UPDATE users SET password_hash=? WHERE id=?",
                       (generate_password_hash(request.form["new"]), g.user["id"]))
            db.commit()
            flash("Contraseña cambiada.", "ok")
    return render_template("profile.html")


# ---------------------------------------------------------------- panel
@bp.route("/")
@login_required
def dashboard():
    db = get_db()
    client_id = request.args.get("cliente", type=int)
    where = "WHERE d.client_id=?" if client_id else ""
    args = (client_id,) if client_id else ()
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
           WHERE f.status='abierta' """ + ("AND d.client_id=? " if client_id else "") +
        "ORDER BY f.first_seen DESC, c.cvss DESC LIMIT 10", args).fetchall()
    last = db.execute("SELECT * FROM sync_log ORDER BY id DESC LIMIT 1").fetchone()
    return render_template("dashboard.html", affected=affected, stats=stats, recent=recent, last=last,
                           clients=_clients(), client_id=client_id,
                           has_key=bool(get_setting("nvd_api_key")),
                           db_downloading=nvd.full_mode() and not nvd.full_db_ready(), db_pct=_progress_pct())


# ---------------------------------------------------------------- dispositivos
@bp.route("/dispositivos")
@login_required
def devices():
    db = get_db()
    conds, args = [], []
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
    return render_template("devices.html", devices=rows, clients=_clients(), types=DEVICE_TYPES,
                           f={"cliente": client_id, "tipo": dtype, "q": q, "estado": estado})


def _device_form_data():
    f = request.form
    vendor_cpe, product_cpe = _parse_cpe_field(f.get("cpe", ""))
    hw_vendor, hw_product = _parse_cpe_field(f.get("hw_cpe", ""))
    client_id = f.get("client_id", type=int)
    if f.get("new_client", "").strip():
        client_id = _client_id_from_name(f["new_client"])
    return {
        "client_id": client_id or None,
        "name": f.get("name", "").strip(),
        "type": f.get("type", "otro"),
        "vendor": f.get("vendor", "").strip(),
        "model": f.get("model", "").strip(),
        "version": f.get("version", "").strip(),
        "ip": f.get("ip", "").strip(),
        "mgmt_url": f.get("mgmt_url", "").strip(),
        "location": f.get("location", "").strip(),
        "serial": f.get("serial", "").strip(),
        "notes": f.get("notes", "").strip(),
        "cpe_vendor": vendor_cpe,
        "cpe_product": product_cpe,
        "hw_vendor": hw_vendor,
        "hw_product": hw_product,
    }


@bp.route("/dispositivos/nuevo", methods=["GET", "POST"])
@login_required
def device_new():
    if request.method == "POST":
        data = _device_form_data()
        if not data["name"]:
            flash("El nombre es obligatorio.", "error")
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
    d = db.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone() or abort(404)
    if request.method == "POST":
        data = _device_form_data()
        if not data["name"]:
            flash("El nombre es obligatorio.", "error")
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
    db = get_db()
    db.execute("DELETE FROM devices WHERE id=?", (device_id,))
    db.commit()
    flash("Dispositivo eliminado.", "ok")
    return redirect(url_for("main.devices"))


@bp.route("/dispositivos/<int:device_id>/version", methods=["POST"])
@login_required
def device_update_version(device_id):
    db = get_db()
    d = db.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone() or abort(404)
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


@bp.route("/hallazgos/<int:finding_id>/estado", methods=["POST"])
@login_required
def finding_status(finding_id):
    db = get_db()
    f = db.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone() or abort(404)
    action = request.form.get("action")
    note = request.form.get("note", "").strip()
    if action == "aceptar":
        db.execute("UPDATE findings SET status='aceptada', note=? WHERE id=?",
                   (note or f"Aceptado por {g.user['username']}", finding_id))
    elif action == "reabrir":
        db.execute("UPDATE findings SET status='abierta' WHERE id=?", (finding_id,))
    db.commit()
    return redirect(request.form.get("back") or url_for("main.device_detail", device_id=f["device_id"]))


# ---------------------------------------------------------------- CVEs
@bp.route("/cves")
@login_required
def cves():
    db = get_db()
    sev = request.args.get("gravedad", "")
    only_kev = request.args.get("kev") == "1"
    q = request.args.get("q", "").strip()
    conds = ["f.status='abierta'"]
    args = []
    if sev:
        conds.append("c.severity=?")
        args.append(sev)
    if only_kev:
        conds.append("k.cve_id IS NOT NULL")
    if q:
        conds.append("(c.id LIKE ? OR c.description LIKE ?)")
        args += [f"%{q}%"] * 2
    rows = db.execute(
        f"""SELECT c.*, COUNT(DISTINCT f.device_id) n_devices, (k.cve_id IS NOT NULL) is_kev,
                   GROUP_CONCAT(DISTINCT p.vendor || ':' || p.product) products
            FROM cves c JOIN findings f ON f.cve_id=c.id LEFT JOIN kev k ON k.cve_id=c.id
            LEFT JOIN product_cves pc ON pc.cve_id=c.id LEFT JOIN products p ON p.id=pc.product_id
            WHERE {' AND '.join(conds)} GROUP BY c.id
            ORDER BY is_kev DESC, c.cvss DESC, c.published DESC LIMIT 1000""", args).fetchall()
    return render_template("cves.html", cves=rows, f={"gravedad": sev, "kev": only_kev, "q": q})


@bp.route("/cves/<cve_id>")
@login_required
def cve_detail(cve_id):
    db = get_db()
    c = db.execute("""SELECT c.*, k.date_added kev_added, k.due_date kev_due, k.ransomware, k.name kev_name
                      FROM cves c LEFT JOIN kev k ON k.cve_id=c.id WHERE c.id=?""", (cve_id,)).fetchone() or abort(404)
    devs = db.execute(
        """SELECT d.*, f.status, f.confidence, f.first_seen, f.id finding_id, f.note, COALESCE(cl.name,'') client
           FROM findings f JOIN devices d ON d.id=f.device_id LEFT JOIN clients cl ON cl.id=d.client_id
           WHERE f.cve_id=? ORDER BY f.status, client, d.name""", (cve_id,)).fetchall()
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
    return render_template("cve_detail.html", c=c, devices=devs, refs=json.loads(c["refs"] or "[]"),
                           ranges=ranges[:200])


# ---------------------------------------------------------------- clientes
@bp.route("/clientes", methods=["GET", "POST"])
@login_required
def clients():
    db = get_db()
    if request.method == "POST":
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
    rows = db.execute(
        """SELECT cl.*, COUNT(DISTINCT d.id) n_devices,
                  COUNT(DISTINCT CASE WHEN f.status='abierta' THEN d.id END) n_affected,
                  COUNT(CASE WHEN f.status='abierta' AND c.severity='CRITICAL' THEN 1 END) n_crit
           FROM clients cl LEFT JOIN devices d ON d.client_id=cl.id
           LEFT JOIN findings f ON f.device_id=d.id LEFT JOIN cves c ON c.id=f.cve_id
           GROUP BY cl.id ORDER BY cl.name COLLATE NOCASE""").fetchall()
    return render_template("clients.html", clients=rows, smtp_ok=notify.smtp_configured(),
                           global_to=", ".join(notify.parse_emails(get_setting("email_to"))[0]),
                           min_sev=get_setting("email_min_severity", "HIGH"))


# ---------------------------------------------------------------- importar / exportar
CSV_COLUMNS = ["cliente", "nombre", "tipo", "fabricante", "modelo", "version", "ip", "url_gestion",
               "ubicacion", "numero_serie", "cpe", "cpe_hardware", "notas"]


@bp.route("/importar", methods=["GET", "POST"])
@login_required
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
            hv, hp = _parse_cpe_field(row.get("cpe_hardware", ""))
            dtype = row.get("tipo", "otro").lower()
            dtype = {"cámara": "camara", "punto de acceso": "ap", "firewall": "firewall"}.get(dtype, dtype)
            data = {
                "client_id": _client_id_from_name(row.get("cliente")),
                "name": name, "type": dtype if dtype in valid_types else "otro",
                "vendor": row.get("fabricante", ""), "model": row.get("modelo", ""),
                "version": row.get("version", ""), "ip": row.get("ip", ""),
                "mgmt_url": row.get("url_gestion", ""), "location": row.get("ubicacion", ""),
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
    rows = get_db().execute(SUMMARY_SQL + " GROUP BY d.id ORDER BY client, d.name").fetchall()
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
    rows = get_db().execute(
        """SELECT COALESCE(cl.name,'') client, d.name, d.vendor, d.model, d.version, d.ip, f.cve_id, c.severity,
                  c.cvss, (k.cve_id IS NOT NULL) kev, f.status, f.confidence, f.first_seen, c.description
           FROM findings f JOIN devices d ON d.id=f.device_id JOIN cves c ON c.id=f.cve_id
           LEFT JOIN clients cl ON cl.id=d.client_id LEFT JOIN kev k ON k.cve_id=f.cve_id
           WHERE f.status IN ('abierta','aceptada') ORDER BY client, d.name, c.cvss DESC""").fetchall()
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
SETTING_KEYS = ["cve_mode", "nvd_api_key", "sync_interval_hours", "smtp_host", "smtp_port", "smtp_security", "smtp_user",
                "smtp_password", "smtp_from", "email_to", "email_min_severity", "base_url"]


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
    d = db.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone() or abort(404)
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
@login_required
def sync_now():
    if nvd.is_running():
        nvd.sync_in_background()
        flash("Ya hay una sincronización en curso; se repetirá al terminar.", "warn")
    else:
        nvd.sync_in_background(reason=f"manual ({g.user['username']})")
        flash("Sincronización iniciada. Tarda unos minutos; la página se actualizará sola.", "ok")
    return redirect(request.form.get("back") or url_for("main.dashboard"))


@bp.route("/usuarios", methods=["GET", "POST"])
@admin_required
def users():
    db = get_db()
    if request.method == "POST":
        action = request.form.get("action")
        uid = request.form.get("id", type=int)
        if action == "create":
            u, p = request.form.get("username", "").strip(), request.form.get("password", "")
            if len(u) < 3 or len(p) < 8:
                flash("Usuario de 3+ caracteres y contraseña de 8+.", "error")
            else:
                try:
                    db.execute("INSERT INTO users(username, password_hash, is_admin, created_at) VALUES(?,?,?,?)",
                               (u, generate_password_hash(p), 1 if request.form.get("is_admin") else 0, now_iso()))
                    flash("Usuario creado.", "ok")
                except Exception:  # noqa: BLE001
                    flash("Ese usuario ya existe.", "error")
        elif action == "delete" and uid and uid != g.user["id"]:
            db.execute("DELETE FROM users WHERE id=?", (uid,))
            flash("Usuario eliminado.", "ok")
        elif action == "reset" and uid:
            p = request.form.get("password", "")
            if len(p) >= 8:
                db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(p), uid))
                flash("Contraseña cambiada.", "ok")
            else:
                flash("La contraseña debe tener 8+ caracteres.", "error")
        elif action == "toggle_admin" and uid and uid != g.user["id"]:
            db.execute("UPDATE users SET is_admin=1-is_admin WHERE id=?", (uid,))
        db.commit()
        return redirect(url_for("main.users"))
    return render_template("users.html", users=db.execute("SELECT * FROM users ORDER BY username").fetchall())
