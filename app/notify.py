"""Avisos por email de hallazgos nuevos."""
import smtplib
import ssl
from email.message import EmailMessage
from html import escape

from .db import get_db, get_setting

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def smtp_configured():
    return bool(get_setting("smtp_host") and get_setting("email_to"))


def send_email(subject, html, text):
    host = get_setting("smtp_host")
    port = int(get_setting("smtp_port", "587") or 587)
    user = get_setting("smtp_user")
    password = get_setting("smtp_password")
    sender = get_setting("smtp_from") or user
    to = [a.strip() for a in (get_setting("email_to") or "").replace(";", ",").split(",") if a.strip()]
    security = get_setting("smtp_security", "starttls")
    if not host or not to:
        raise RuntimeError("SMTP sin configurar (servidor o destinatarios vacíos)")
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


def send_pending():
    """Envía un único email con los hallazgos nuevos pendientes de avisar. Devuelve cuántos."""
    db = get_db()
    min_sev = SEV_RANK.get((get_setting("email_min_severity", "HIGH") or "HIGH").upper(), 3)
    rows = db.execute(
        """SELECT f.id, f.cve_id, f.confidence, d.id device_id, d.name device, d.vendor, d.model, d.version, d.ip,
                  d.mgmt_url, COALESCE(cl.name, 'Sin cliente') client, c.cvss, c.severity, c.description,
                  (k.cve_id IS NOT NULL) kev
           FROM findings f JOIN devices d ON d.id=f.device_id JOIN cves c ON c.id=f.cve_id
           LEFT JOIN clients cl ON cl.id=d.client_id LEFT JOIN kev k ON k.cve_id=f.cve_id
           WHERE f.notified=0 AND f.status='abierta'
           ORDER BY client, device, c.cvss DESC""").fetchall()
    if not rows:
        return 0
    to_send = [r for r in rows if r["kev"] or SEV_RANK.get(r["severity"] or "", 0) >= min_sev]
    ids = [r["id"] for r in rows]
    if to_send and smtp_configured():
        base = (get_setting("base_url") or "").rstrip("/")
        lines, trs = [], []
        for r in to_send:
            link = f"{base}/dispositivos/{r['device_id']}" if base else ""
            lines.append(f"- [{r['client']}] {r['device']} ({r['vendor']} {r['model']} {r['version']}): "
                         f"{r['cve_id']} {r['severity'] or ''} {r['cvss'] or ''}{' KEV' if r['kev'] else ''} {link}")
            dev = escape(r["device"])
            if link:
                dev = f'<a href="{escape(link)}">{dev}</a>'
            trs.append(
                f"<tr><td>{escape(r['client'])}</td><td>{dev}<br><small>{escape(r['vendor'] or '')} "
                f"{escape(r['model'] or '')} · v{escape(r['version'] or '')}</small></td>"
                f"<td><a href='https://nvd.nist.gov/vuln/detail/{r['cve_id']}'>{r['cve_id']}</a>"
                f"{' <b style=color:#b00>KEV</b>' if r['kev'] else ''}</td>"
                f"<td>{escape(r['severity'] or '-')} {r['cvss'] or ''}</td>"
                f"<td><small>{escape((r['description'] or '')[:220])}</small></td></tr>")
        html = ("<h2>NetVuln: nuevas vulnerabilidades en tus dispositivos</h2>"
                "<table border=1 cellpadding=6 cellspacing=0 style='border-collapse:collapse;font-family:sans-serif;font-size:13px'>"
                "<tr><th>Cliente</th><th>Dispositivo</th><th>CVE</th><th>Gravedad</th><th>Descripción</th></tr>"
                + "".join(trs) + "</table>")
        n_dev = len({r["device_id"] for r in to_send})
        send_email(f"[NetVuln] {len(to_send)} CVE nuevas afectan a {n_dev} dispositivo(s)",
                   html, "Nuevas vulnerabilidades:\n\n" + "\n".join(lines))
    db.executemany("UPDATE findings SET notified=1 WHERE id=?", [(i,) for i in ids])
    db.commit()
    return len(to_send) if smtp_configured() else 0
