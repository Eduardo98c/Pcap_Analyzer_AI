"""Esporta l'analisi a livelli (dati deterministici + letture dell'IA + correlazione) in Markdown e PDF."""
from __future__ import annotations

import io
import time
from xml.sax.saxutils import escape

import levelreport as lr
import report as rp
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

SEV_COLOR = {"critica": "#b3002d", "alta": "#d9480f", "media": "#b08800", "bassa": "#2b6cb0", "info": "#64748b"}


def stamp(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts)) if ts else "-"


def ordered(data: dict) -> list[str]:
    return [lv for lv in (*lr.LEVELS, "ZEEK") if lv in data]


def to_markdown(job: dict, data: dict) -> str:
    rep = data.get("_report") or {}
    out = [f"# Analisi a livelli · {job.get('name', '')}", ""]
    if rep:
        out += [f"Generata il {stamp(rep.get('at'))} · modello: {rep.get('model', '-')} · {'approfondita' if rep.get('deep') else 'leggera'}", ""]
        if rep.get("summary"):
            out += ["## Sintesi", "", rep["summary"], ""]
        cor = data.get("_correlation") or {}
        if rep.get("correlation_ai") or cor.get("items"):
            out += ["## Correlazione fra i livelli", ""]
            if rep.get("correlation_ai"):
                out += [rep["correlation_ai"], ""]
            if cor.get("items"):
                out += ["Correlazioni calcolate dall'app:", ""] + [f"- **[{i['severity']}] {i['title']}** ({', '.join(i['levels'])}): {i['detail']}" for i in cor["items"][:25]] + [""]
    for lv in ordered(data):
        r = data[lv]
        out += [f"## {r['title']}", "", f"Dati da: {r.get('source', '-')} · analisi del {stamp(r.get('at'))}", ""]
        out += [f"- {s['label']}: {s['value']}" for s in r["stats"]] + [""]
        if (rep.get("narratives") or {}).get(lv):
            out += ["### Lettura dell'IA", "", rep["narratives"][lv], ""]
        elif (r.get("ai") or {}).get("text"):
            out += ["### Lettura dell'IA", "", r["ai"]["text"], ""]
        if r["findings"]:
            out += ["### Problemi trovati", ""] + [f"- **[{f['severity']}] {f['title']}**: {f['detail']}" for f in r["findings"]] + [""]
        for sec in r["sections"]:
            if sec["kind"] == "table" and sec["rows"]:
                out += [f"### {sec['title']}", "", "| " + " | ".join(sec["columns"]) + " |", "|" + "---|" * len(sec["columns"])]
                out += ["| " + " | ".join(str(x).replace("|", "/") for x in row) + " |" for row in sec["rows"][:25]] + [""]
            elif sec["kind"] == "bars" and sec["rows"]:
                out += [f"### {sec['title']}", ""] + [f"- {a}: {b}" for a, b in sec["rows"]] + [""]
    return "\n".join(out)


def to_pdf(job: dict, data: dict) -> bytes:
    styles = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=styles["BodyText"], fontSize=8.5, leading=10.5)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=42, rightMargin=42, topMargin=42, bottomMargin=42, title="Analisi a livelli")

    def p(text, style="BodyText", raw=False):
        body = text if raw else escape(rp.plain(text)).replace("\n", "<br/>")
        return Paragraph(body, small if style == "small" else styles[style])

    def box(label, text, color="#f4f6fb"):
        rows = [[Paragraph(f"<b>{escape(label)}</b>", small)]] + [[Paragraph(rp.rich(c), small)] for c in rp.ai_clean(text).split("\n\n") if c.strip()]
        t = Table(rows, colWidths=[rp.WIDTH])
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(color)), ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")), ("LEFTPADDING", (0, 0), (-1, -1), 8)]))
        return t

    rep = data.get("_report") or {}
    cor = data.get("_correlation") or {}
    s = [p(f"Analisi a livelli · {job.get('name', '')}", "Title")]
    if rep:
        s.append(p(f"Generata il {stamp(rep.get('at'))} · modello {rep.get('model', '-')} · {'approfondita' if rep.get('deep') else 'leggera'}. "
                   "I testi nei riquadri sono interpretazione del modello e vanno verificati; tabelle e numeri sono calcolati dall'app.", "small"))
        if rep.get("summary"):
            s += [Spacer(1, 6), p("Sintesi", "Heading2"), box("Sintesi (IA)", rep["summary"])]
    if rep.get("correlation_ai") or cor.get("items"):
        s += [Spacer(1, 6), p("Correlazione fra i livelli", "Heading2")]
        if rep.get("correlation_ai"):
            s.append(box("Correlazione (IA)", rep["correlation_ai"]))
        for i in cor.get("items", [])[:20]:
            s.append(p(f"<font color='{SEV_COLOR.get(i['severity'], '#000')}'><b>[{escape(i['severity'])}]</b></font> <b>{escape(rp.plain(i['title']))}</b> ({escape(', '.join(i['levels']))}): {escape(rp.plain(i['detail']))}", "small", raw=True))
    for lv in ordered(data):
        r = data[lv]
        s += [Spacer(1, 10), p(r["title"], "Heading2"), p(f"Dati da: {r.get('source', '-')} · analisi del {stamp(r.get('at'))}", "small")]
        if r["stats"]:
            s.append(Table([[p(x["label"], "small"), p(str(x["value"]), "small")] for x in r["stats"]], colWidths=[240, 270],
                           style=TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")])))
        text = (rep.get("narratives") or {}).get(lv) or (r.get("ai") or {}).get("text")
        if text:
            s += [Spacer(1, 4), box("Lettura dell'IA", text)]
        if r["findings"]:
            s.append(p("Problemi trovati", "Heading3"))
            for f in r["findings"]:
                s.append(p(f"<font color='{SEV_COLOR.get(f['severity'], '#000')}'><b>[{escape(f['severity'])}]</b></font> <b>{escape(rp.plain(f['title']))}</b>: {escape(rp.plain(f['detail']))}", "small", raw=True))
        for sec in r["sections"][:12]:
            if sec["kind"] == "table" and sec["rows"]:
                n = len(sec["columns"])
                w = rp.WIDTH / n
                t = Table([[p(c, "small") for c in sec["columns"]]] + [[p(str(x), "small") for x in row] for row in sec["rows"][:12]], colWidths=[w] * n, repeatRows=1)
                t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
                s.append(KeepTogether([p(sec["title"], "Heading4"), t]))
            elif sec["kind"] == "bars" and sec["rows"]:
                s.append(KeepTogether([p(sec["title"], "Heading4"), p("; ".join(f"{a}: {b}" for a, b in sec["rows"][:10]), "small")]))
    doc.build(s, onFirstPage=rp.footer, onLaterPages=rp.footer)
    return buf.getvalue()
