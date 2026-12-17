"""Avisos por email de hallazgos nuevos.

Destinatarios:
  * Ajustes → «Recibir todos los avisos»: reciben los de todos los clientes.
  * Clientes → «Emails de avisos»: reciben sólo los de los equipos de ese cliente.
Cada persona recibe un único email con todo lo que le corresponde.
"""
import re
import smtplib
import ssl
from email.message import EmailMessage
from html import escape

from .db import get_db, get_setting

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
_EMAIL = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")


def parse_emails(value):
    """'a@x.es; b@y.com , c@z.es' -> (['a@x.es', 'b@y.com', 'c@z.es'], [inválidos])."""
    ok, bad = [], []
    for a in re.split(r"[,;\s]+", value or ""):
        a = a.strip()
        if not a:
            continue
        (ok if _EMAIL.match(a) else bad).append(a)
    seen = set()
    ok = [a for a in ok if not (a.lower() in seen or seen.add(a.lower()))]
    return ok, bad


def smtp_configured():
    return bool(get_setting("smtp_host"))


def send_email(subject, html, text, to=None):
    host = get_setting("smtp_host")
    port = int(get_setting("smtp_port", "587") or 587)
    user = get_setting("smtp_user")
    password = get_setting("smtp_password")
    sender = get_setting("smtp_from") or user
    if to is None:
        to, _ = parse_emails(get_setting("email_to"))
    security = get_setting("smtp_security", "starttls")
    if not host:
        raise RuntimeError("Falta el servidor SMTP en Ajustes")
    if not to:
        raise RuntimeError("No hay destinatarios")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    ctx = ssl.create_default_context()
    if security == "ssl":
        with smtplib.SMTP_SSL(host, port, context=ctx, timeout=30) as s:
            if user:
                s.login(user, password or "")
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=30) as s:
            if security == "starttls":
                s.starttls(context=ctx)
            if user:
                s.login(user, password or "")
            s.send_message(msg)


SEV_ES = {"CRITICAL": "Crítica", "HIGH": "Alta", "MEDIUM": "Media", "LOW": "Baja"}
SEV_COLOR = {"CRITICAL": "#b3123b", "HIGH": "#d9480f", "MEDIUM": "#c88a04", "LOW": "#2f7d4f"}
MAX_DETAIL = 150  # filas de detalle por email; el resto se consulta en NetVuln
CELL = "padding:6px 8px;border-bottom:1px solid #e2e6ec;vertical-align:top;text-align:left"


def _table(head, trs):
    return ("<table cellspacing=0 style='border-collapse:collapse;font-family:Segoe UI,Arial,sans-serif;"
            "font-size:13px;margin-bottom:18px;min-width:600px'><tr>"
            + "".join(f"<th style='{CELL};background:#1f2a3a;color:#fff'>{h}</th>" for h in head) + "</tr>"
            + "".join(trs) + "</table>")


def _badge(text, color):
    return (f"<span style='background:{color};color:#fff;border-radius:9px;padding:1px 7px;"
            f"font-size:11px;font-weight:bold;white-space:nowrap'>{escape(str(text))}</span>")


def _sev_badges(items):
    out = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        n = sum(1 for r in items if r["severity"] == sev)
        if n:
            out.append(_badge(f"{n} {SEV_ES[sev].lower()}{'s' if n > 1 else ''}", SEV_COLOR[sev]))
    n = sum(1 for r in items if r["severity"] not in SEV_COLOR)
    if n:
        out.append(_badge(f"{n} sin puntuar", "#8b95a5"))
    k = sum(1 for r in items if r["kev"])
    if k:
        out.append(_badge(f"{k} explotada{'s' if k > 1 else ''}", "#7b1fa2"))
    return " ".join(out)


def _prio(r):
    return (0 if r["kev"] else 1, -(r["cvss"] or 0), r["cve_id"])


def _build(rows, srows=()):
    """Un email con todo: resumen por equipo y detalle de las CVE (las más graves primero)."""
    from datetime import datetime
    base = (get_setting("base_url") or "").rstrip("/")
    rows, srows = list(rows), list(srows)
    groups = {}  # (tipo, id) -> datos del equipo + sus filas
    for r in rows:
        g = groups.setdefault(("d", r["device_id"]), {
            "client": r["client"], "name": r["device"], "kind": "Dispositivo",
            "detail": f"{r['vendor'] or ''} {r['model'] or ''} · versión {r['version'] or '?'}".strip(),
            "link": f"{base}/dispositivos/{r['device_id']}" if base else "", "items": [], "fixes": []})
        g["items"].append(r)
    for r in srows:
        g = groups.setdefault(("s", r["server_id"]), {
            "client": r["client"], "name": r["server"], "kind": "Servidor", "detail": r["os_name"] or "",
            "link": f"{base}/servidores/{r['server_id']}" if base else "", "items": [], "fixes": []})
        g["items"].append(r)
        if r["fix"] and r["fix"] not in g["fixes"]:
            g["fixes"].append(r["fix"])
    ordered = sorted(groups.values(), key=lambda g: (min(_prio(r) for r in g["items"]), g["client"], g["name"]))
    total = len(rows) + len(srows)
    n_kev = sum(1 for r in rows + srows if r["kev"])
    n_crit = sum(1 for r in rows + srows if r["severity"] == "CRITICAL")
    clients = sorted({g["client"] for g in ordered})
    who = clients[0] if len(clients) == 1 else f"{len(clients)} clientes"
    today = datetime.now().strftime("%d/%m/%Y")
    extra = ", ".join(x for x in (f"{n_crit} crítica{'s' if n_crit != 1 else ''}" if n_crit else "",
                                  f"{n_kev} explotada{'s' if n_kev != 1 else ''}" if n_kev else "") if x)
    subject = (f"[NetVuln] {today}: {total} CVE nuevas en {len(ordered)} equipo{'s' if len(ordered) != 1 else ''}"
               f" de {who}" + (f" ({extra})" if extra else ""))

    # Resumen por equipo
    trs, lines = [], [f"Resumen del {today}: {total} CVE nuevas en {len(ordered)} equipos.", ""]
    for g in ordered:
        name = escape(g["name"])
        if g["link"]:
            name = f"<a href='{escape(g['link'])}'>{name}</a>"
        if g["kind"] == "Servidor":
            todo = "Instalar: " + "; ".join(escape(f) for f in g["fixes"][:3]) + (" …" if len(g["fixes"]) > 3 else "")
        else:
            todo = "Actualizar el firmware"
        trs.append(f"<tr><td style='{CELL}'>{escape(g['client'])}</td>"
                   f"<td style='{CELL}'><b>{name}</b><br><small style='color:#677285'>{g['kind']} · {escape(g['detail'])}</small></td>"
                   f"<td style='{CELL}'>{_sev_badges(g['items'])}</td><td style='{CELL}'><small>{todo}</small></td></tr>")
        lines.append(f"- [{g['client']}] {g['name']} ({g['kind'].lower()}, {g['detail']}): {len(g['items'])} CVE nuevas"
                     + (f" -> {g['link']}" if g["link"] else ""))
    html = (f"<div style='font-family:Segoe UI,Arial,sans-serif'><h2 style='margin:0 0 4px'>NetVuln · resumen del {today}</h2>"
            f"<p style='color:#677285;margin:0 0 16px'>{total} CVE nuevas afectan a {len(ordered)} equipo(s)"
            f"{' de ' + escape(who) if who else ''}.</p><h3>Por equipo</h3>"
            + _table(["Cliente", "Equipo", "CVE nuevas", "Qué hacer"], trs))

    # Detalle (limitado)
    detail = sorted([(r, g) for g in ordered for r in g["items"]], key=lambda x: _prio(x[0]))
    dtrs = []
    for r, g in detail[:MAX_DETAIL]:
        sev = r["severity"] if r["severity"] in SEV_COLOR else None
        sev_text = SEV_ES.get(sev, "Sin puntuar") + (f" {r['cvss']}" if r["cvss"] else "")
        dtrs.append(
            f"<tr><td style='{CELL}'>{escape(g['name'])}<br><small style='color:#677285'>{escape(g['client'])}</small></td>"
            f"<td style='{CELL};white-space:nowrap'><a href='https://nvd.nist.gov/vuln/detail/{r['cve_id']}'>{r['cve_id']}</a>"
            f"{'<br>' + _badge('Explotada (KEV)', '#7b1fa2') if r['kev'] else ''}</td>"
            f"<td style='{CELL}'>{_badge(sev_text, SEV_COLOR.get(sev, '#8b95a5'))}</td>"
            f"<td style='{CELL}'><small>{'<b>[Según el fabricante; el NVD aún no la ha analizado]</b> ' if r['confidence'] in ('fabricante', 'fabricante_probable') else ''}"
            f"{escape((r['description'] or '')[:200])}</small></td></tr>")
    html += "<h3>Detalle</h3>" + _table(["Equipo", "CVE", "Gravedad", "Descripción"], dtrs)
    if len(detail) > MAX_DETAIL:
        more = len(detail) - MAX_DETAIL
        html += (f"<p style='color:#677285'>… y {more} CVE más de menor gravedad. "
                 + (f"<a href='{escape(base)}/cves'>Consúltalas en NetVuln</a>." if base else "Consúltalas en NetVuln.") + "</p>")
    html += "</div>"
    lines += ["", "Detalle:"] + [f"- {g['name']}: {r['cve_id']} {SEV_ES.get(r['severity'], 'Sin puntuar')}"
                                 f"{' ' + str(r['cvss']) if r['cvss'] else ''}{' [EXPLOTADA]' if r['kev'] else ''}"
                                 for r, g in detail[:MAX_DETAIL]]
    return subject, html, "\n".join(lines)


def send_pending():
    """Envía los hallazgos nuevos pendientes de avisar: un único email por destinatario con todo.

    Devuelve cuántos hallazgos se avisaron. Si falla algún envío, todo queda pendiente para reintentarlo.
    """
    from .servers import EFF_SEV_SQL
    db = get_db()
    min_sev = SEV_RANK.get((get_setting("email_min_severity", "HIGH") or "HIGH").upper(), 3)
    rows = db.execute(
        """SELECT f.id, f.cve_id, f.confidence, d.id device_id, d.name device, d.vendor, d.model, d.version, d.ip,
                  d.mgmt_url, COALESCE(cl.name, 'Sin cliente') client, cl.emails client_emails,
                  c.cvss, c.severity, c.description, (k.cve_id IS NOT NULL) kev
           FROM findings f JOIN devices d ON d.id=f.device_id JOIN cves c ON c.id=f.cve_id
           LEFT JOIN clients cl ON cl.id=d.client_id LEFT JOIN kev k ON k.cve_id=f.cve_id
           WHERE f.notified=0 AND f.status='abierta'
           ORDER BY client, device, c.cvss DESC""").fetchall()
    srows = db.execute(
        f"""SELECT sc.id, sc.cve_id, sc.fix, s.id server_id, s.name server, s.os_name, NULL confidence,
                  COALESCE(cl.name, 'Sin cliente') client, cl.emails client_emails,
                  COALESCE(c.cvss, sc.src_cvss) cvss, {EFF_SEV_SQL} severity,
                  COALESCE(c.description, sc.src_title) description, (k.cve_id IS NOT NULL) kev
           FROM server_cves sc JOIN servers s ON s.id=sc.server_id LEFT JOIN cves c ON c.id=sc.cve_id
           LEFT JOIN clients cl ON cl.id=s.client_id LEFT JOIN kev k ON k.cve_id=sc.cve_id
           WHERE sc.notified=0 AND sc.status='abierta'
           ORDER BY client, server, COALESCE(c.cvss, sc.src_cvss) DESC""").fetchall()
    if not rows and not srows:
        return 0

    def wanted(r):
        return r["kev"] or SEV_RANK.get(r["severity"] or "", 0) >= min_sev

    global_to, _ = parse_emails(get_setting("email_to"))
    per_person = {}  # email -> (dirección, filas de dispositivos, filas de servidores)
    for kind, items in ((1, rows), (2, srows)):
        for r in items:
            if not wanted(r):
                continue
            client_to, _ = parse_emails(r["client_emails"])
            for addr in global_to + client_to:
                entry = per_person.setdefault(addr.lower(), (addr, {}, {}))
                entry[kind][r["id"]] = r
    errors, sent = [], 0
    if smtp_configured():
        for addr, devs, srvs in per_person.values():
            try:
                send_email(*_build(list(devs.values()), list(srvs.values())), to=[addr])
                sent = max(sent, len(devs) + len(srvs))
            except Exception as e:  # noqa: BLE001
                errors.append(f"{addr}: {e}")
    if errors and not sent:
        raise RuntimeError("; ".join(errors))  # no se marca nada: se reintentará
    db.executemany("UPDATE findings SET notified=1 WHERE id=?", [(r["id"],) for r in rows])
    db.executemany("UPDATE server_cves SET notified=1 WHERE id=?", [(r["id"],) for r in srows])
    db.commit()
    if errors:
        raise RuntimeError("; ".join(errors))
    return sent


# ---------------------------------------------------------------- resumen diario
def digest_mode():
    """'diario' (por defecto): un único email al día a la hora elegida. 'inmediato': tras cada novedad."""
    return (get_setting("email_mode", "diario") or "diario") != "inmediato"


def _local_now():
    from datetime import datetime
    from zoneinfo import ZoneInfo
    try:
        return datetime.now(ZoneInfo(get_setting("timezone") or "Europe/Madrid"))
    except Exception:  # noqa: BLE001
        return datetime.now()


def notify_now_if_immediate():
    """Lo llaman la sincronización y los informes de los agentes: sólo envía si el modo es inmediato."""
    if not digest_mode():
        return send_pending()
    return 0


def digest_due(now=None):
    now = now or _local_now()
    hour = int(get_setting("email_hour", "8") or 8)
    return digest_mode() and now.hour >= hour and get_setting("last_digest_date") != now.date().isoformat()


def run_digest(now=None):
    """Envía el resumen del día (si hay algo) y lo apunta para no repetirlo."""
    from .db import set_setting
    now = now or _local_now()
    sent = send_pending()
    set_setting("last_digest_date", now.date().isoformat())
    set_setting("last_digest_info", f"{now.strftime('%d/%m/%Y %H:%M')} · "
                + (f"enviado ({sent} CVE nuevas)" if sent else "nada nuevo que avisar"))
    return sent


def digest_loop():
    """Hilo en segundo plano: comprueba cada minuto si toca enviar el resumen diario."""
    import logging
    import time
    log = logging.getLogger("netvuln.notify")
    time.sleep(30)
    failures = 0
    while True:
        try:
            if digest_due():
                run_digest()
                failures = 0
        except Exception as e:  # noqa: BLE001
            failures += 1
            log.warning("No se pudo enviar el resumen diario: %s", e)
            time.sleep(min(1800, 120 * failures))  # reintento progresivo si el correo falla
        time.sleep(60)


def send_test(to):
    send_email("[NetVuln] Prueba de correo",
               "<p>El envío de avisos de NetVuln funciona. A esta dirección llegarán los avisos de CVEs nuevas.</p>",
               "El envío de avisos de NetVuln funciona.", to=to)
