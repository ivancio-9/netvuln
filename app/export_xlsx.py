"""Informe Excel de dispositivos, versiones y CVEs pendientes."""
import io
from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from .matcher import CONFIDENCE_LABELS
from .presets import TYPE_LABELS

SEV_ES = {"CRITICAL": "Crítica", "HIGH": "Alta", "MEDIUM": "Media", "LOW": "Baja", "NONE": "Ninguna"}
SEV_FILL = {"CRITICAL": "B3123B", "HIGH": "D9480F", "MEDIUM": "C88A04", "LOW": "2F7D4F"}
HEAD_FILL = PatternFill("solid", fgColor="1F2A3A")
HEAD_FONT = Font(bold=True, color="FFFFFF")
THIN = Border(bottom=Side(style="thin", color="E2E6EC"))
STATE_STYLE = {
    "Esperando primer informe": ("F1F3F6", "677285"),
    "Actualizaciones no de seguridad": ("EEF4FF", "1E3A8A"),
    "Actualizar urgente": ("FDE2E7", "8D0F2F"),
    "Actualizar": ("FFE8D6", "8A3A00"),
    "Pendiente de revisar": ("FFF3D6", "7A4700"),
    "Sin analizar (NVD pendiente)": ("FFF3D6", "7A4700"),
    "Al día": ("E3F5EA", "145C38"),
    "Riesgo aceptado": ("ECEFF3", "3A4352"),
    "Sin datos para comprobar": ("F1F3F6", "677285"),
}


def device_state(d):
    if not d["cpe_vendor"] or not d["version"]:
        return "Sin datos para comprobar"
    if d["open_count"]:
        if d["kev"] or d["crit"]:
            return "Actualizar urgente"
        if d["high"] or d["med"]:
            return "Actualizar"
        return "Pendiente de revisar"
    if d["pending"]:
        return "Sin analizar (NVD pendiente)"
    if d["accepted"]:
        return "Riesgo aceptado"
    return "Al día"


def _sheet(ws, headers, rows, widths):
    ws.append(headers)
    for c in ws[1]:
        c.fill, c.font = HEAD_FILL, HEAD_FONT
        c.alignment = Alignment(vertical="center", wrap_text=True)
    ws.row_dimensions[1].height = 30
    for r in rows:
        ws.append(r)
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A2"
    # Impresión: horizontal, ajustado al ancho de la página y con la cabecera repetida
    ws.page_setup.orientation = "landscape"
    ws.page_setup.paperSize = ws.PAPERSIZE_A4
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.print_title_rows = "1:1"
    if rows:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(rows) + 1}"
    for row in ws.iter_rows(min_row=2):
        for c in row:
            c.border = THIN
            c.alignment = Alignment(vertical="top", wrap_text=isinstance(c.value, str) and len(c.value) > 40)


def _sev_cell(cell, sev):
    color = SEV_FILL.get(sev or "")
    if color:
        cell.fill = PatternFill("solid", fgColor=color)
        cell.font = Font(bold=True, color="FFFFFF")


def build(title, devices, findings, accepted, generated_by, servers=(), server_cves=()):
    wb = Workbook()
    now = datetime.now()

    # ---------------- Resumen
    ws = wb.active
    ws.title = "Resumen"
    ws["A1"] = "Informe de vulnerabilidades de dispositivos de red"
    ws["A1"].font = Font(bold=True, size=16)
    ws["A2"] = title
    ws["A2"].font = Font(size=12, color="677285")
    states = {}
    for d in devices:
        states[device_state(d)] = states.get(device_state(d), 0) + 1
    info = [
        ("Fecha del informe", now.strftime("%d/%m/%Y %H:%M")),
        ("Generado por", generated_by),
        ("", ""),
        ("Dispositivos", len(devices)),
        ("Dispositivos con CVE pendientes", sum(1 for d in devices if d["open_count"])),
        ("CVE pendientes (total)", sum(d["open_count"] or 0 for d in devices)),
        ("  · Críticas", sum(d["crit"] or 0 for d in devices)),
        ("  · Altas", sum(d["high"] or 0 for d in devices)),
        ("  · Medias", sum(d["med"] or 0 for d in devices)),
        ("  · Bajas / sin puntuar", sum(d["low"] or 0 for d in devices)),
        ("Explotadas activamente (CISA KEV)", sum(d["kev"] or 0 for d in devices)),
        ("Riesgos aceptados", len(accepted)),
        ("", ""),
    ]
    if servers:
        info += [
            ("Servidores", len(servers)),
            ("Servidores con parches de seguridad pendientes", sum(1 for x in servers if x["row"]["n_security"] or x["row"]["n_cves"])),
            ("CVE pendientes en servidores", sum(x["row"]["n_cves"] or 0 for x in servers)),
            ("Servidores con sistema sin soporte", sum(1 for x in servers if x["eol"]["state"] in ("eol", "extended"))),
            ("Servidores sin informar 3+ días", sum(1 for x in servers if x["stale"])),
            ("", ""),
        ]
    info += [
        ("Estado de los dispositivos", ""),
    ] + [(f"  · {k}", states.get(k, 0)) for k in STATE_STYLE if states.get(k)]
    for i, (k, v) in enumerate(info, start=4):
        ws.cell(row=i, column=1, value=k)
        ws.cell(row=i, column=2, value=v)
        if k and not k.startswith("  ·") and v != "":
            ws.cell(row=i, column=1).font = Font(bold=True)
        st = STATE_STYLE.get(k.replace("  · ", ""))
        if st:
            ws.cell(row=i, column=1).fill = PatternFill("solid", fgColor=st[0])
    ws.column_dimensions["A"].width = 38
    ws.column_dimensions["B"].width = 22
    ws.cell(row=len(info) + 6, column=1,
            value="Fuente: NVD (NIST) y catálogo KEV de CISA. CVSS: puntuación de gravedad de 0 a 10.").font = \
        Font(italic=True, color="677285")

    # ---------------- Dispositivos
    ws = wb.create_sheet("Dispositivos")
    headers = ["Cliente", "Dispositivo", "Tipo", "Fabricante", "Modelo", "Versión instalada", "Versión desde",
               "IP", "Ubicación", "Nº serie", "Estado", "CVE pendientes", "Críticas", "Altas", "Medias",
               "Bajas", "Explotadas (KEV)", "CVSS máx.", "Riesgos aceptados", "CVE pendientes (lista)", "Notas",
               "CVE sin analizar por el NVD"]
    by_dev = {}
    for f in findings:
        by_dev.setdefault(f["device_id"], []).append(f["cve_id"])
    order = {k: i for i, k in enumerate(STATE_STYLE)}
    devices = sorted(devices, key=lambda d: (order[device_state(d)], (d["client"] or "").lower(), d["name"].lower()))
    rows = []
    for d in devices:
        rows.append([d["client"] or "", d["name"], TYPE_LABELS.get(d["type"], d["type"]), d["vendor"], d["model"],
                     d["version"], (d["version_updated_at"] or "")[:10], d["ip"], d["location"], d["serial"],
                     device_state(d), d["open_count"] or 0, d["crit"] or 0, d["high"] or 0, d["med"] or 0,
                     d["low"] or 0, d["kev"] or 0, d["max_cvss"], d["accepted"] or 0,
                     ", ".join(by_dev.get(d["id"], [])), d["notes"], d["pending"] or 0])
    _sheet(ws, headers, rows, [20, 22, 14, 14, 20, 16, 12, 15, 16, 16, 22, 10, 9, 9, 9, 9, 10, 9, 10, 40, 30, 12])
    for r in range(2, len(rows) + 2):
        st = STATE_STYLE.get(ws.cell(row=r, column=11).value)
        if st:
            c = ws.cell(row=r, column=11)
            c.fill, c.font = PatternFill("solid", fgColor=st[0]), Font(bold=True, color=st[1])
        for col, sev in ((13, "CRITICAL"), (14, "HIGH"), (17, "CRITICAL")):
            if ws.cell(row=r, column=col).value:
                ws.cell(row=r, column=col).font = Font(bold=True, color=SEV_FILL[sev])

    # ---------------- CVE pendientes
    def finding_rows(items, extra):
        out = []
        for f in items:
            row = [f["client"] or "", f["device"], f["vendor"], f["model"], f["version"], f["cve_id"],
                   SEV_ES.get(f["severity"] or "", "Sin puntuar"), f["cvss"], "Sí" if f["kev"] else "",
                   (f["published"] or "")[:10], (f["first_seen"] or "")[:10],
                   CONFIDENCE_LABELS.get(f["confidence"], f["confidence"] or ""),
                   f["description"]]
            out.append(row + extra(f))
        return out

    fh = ["Cliente", "Dispositivo", "Fabricante", "Modelo", "Versión", "CVE", "Gravedad", "CVSS",
          "Explotada (KEV)", "Publicada", "Detectada", "Coincidencia", "Descripción"]
    fw = [20, 22, 14, 18, 14, 17, 11, 7, 10, 11, 11, 30, 70]
    for name, items, extra_h, extra, extra_w in (
            ("CVE pendientes", findings, ["Más información"], lambda f: [f"https://nvd.nist.gov/vuln/detail/{f['cve_id']}"], [20]),
            ("Riesgos aceptados", accepted, ["Motivo"], lambda f: [f["note"] or ""], [40])):
        ws = wb.create_sheet(name)
        rows = finding_rows(items, extra)
        _sheet(ws, fh + extra_h, rows, fw + extra_w)
        for r in range(2, len(rows) + 2):
            _sev_cell(ws.cell(row=r, column=7), items[r - 2]["severity"])
            if items[r - 2]["kev"]:
                ws.cell(row=r, column=9).font = Font(bold=True, color="7B1FA2")
            if name == "CVE pendientes":
                c = ws.cell(row=r, column=14)
                c.hyperlink, c.value, c.font = c.value, "Ver en NVD", Font(color="2563EB", underline="single")
        if not rows:
            ws.cell(row=2, column=1, value="Nada pendiente." if name == "CVE pendientes" else "Ninguno.")

    # ---------------- Servidores
    if servers:
        ws = wb.create_sheet("Servidores")
        sh = ["Cliente", "Servidor", "Equipo", "Sistema", "Compilación / kernel", "Soporte del sistema", "Estado",
              "Actualizaciones pendientes", "De seguridad", "CVE pendientes", "Críticas", "Altas", "Explotadas (KEV)",
              "Reinicio pendiente", "Último parcheo", "Último informe", "Notas"]
        rows = []
        for x in servers:
            r = x["row"]
            rows.append([r["client"] or "", r["name"], r["hostname"] or "", r["os_name"] or "", r["build"] or r["kernel"] or "",
                         x["eol"].get("text", ""), x["state"] + (" · sin informar" if x["stale"] and r["reports"] else ""),
                         r["n_updates"], r["n_security"], r["n_cves"], r["crit"], r["high"], r["kev"],
                         "Sí" if r["reboot_required"] else "", r["last_patch"] or "",
                         (r["last_report"] or "").replace("T", " ").replace("Z", "")[:16], r["notes"] or ""])
        _sheet(ws, sh, rows, [20, 20, 18, 30, 20, 36, 24, 12, 11, 10, 9, 9, 10, 10, 22, 16, 30])
        for i, x in enumerate(servers, start=2):
            st = STATE_STYLE.get(x["state"])
            if st:
                c = ws.cell(row=i, column=7)
                c.fill, c.font = PatternFill("solid", fgColor=st[0]), Font(bold=True, color=st[1])
            if x["eol"]["state"] in ("eol", "extended"):
                c = ws.cell(row=i, column=6)
                c.fill, c.font = PatternFill("solid", fgColor="FDE2E7"), Font(bold=True, color="8D0F2F")
        ws = wb.create_sheet("Servidores - CVE")
        sh = ["Cliente", "Servidor", "Sistema", "CVE", "Gravedad", "CVSS", "Explotada (KEV)", "Se corrige con",
              "Detectada", "Descripción", "Más información"]
        rows = [[c["client"] or "", c["server"], c["os_name"] or "", c["cve_id"], SEV_ES.get(c["severity"] or "", "Sin puntuar"),
                 c["cvss"], "Sí" if c["kev"] else "", c["fix"] or "", (c["first_seen"] or "")[:10],
                 c["description"] or "", f"https://nvd.nist.gov/vuln/detail/{c['cve_id']}"] for c in server_cves]
        _sheet(ws, sh, rows, [20, 20, 28, 17, 11, 7, 10, 30, 11, 70, 14])
        for i, c in enumerate(server_cves, start=2):
            _sev_cell(ws.cell(row=i, column=5), c["severity"])
            if c["kev"]:
                ws.cell(row=i, column=7).font = Font(bold=True, color="7B1FA2")
            cell = ws.cell(row=i, column=11)
            cell.hyperlink, cell.value, cell.font = cell.value, "Ver en NVD", Font(color="2563EB", underline="single")
        if not rows:
            ws.cell(row=2, column=1, value="Nada pendiente.")

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
