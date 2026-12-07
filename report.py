"""Report PDF: tecnico (solo regole) oppure con l'analisi IA."""
import io
from datetime import UTC, datetime
from xml.sax.saxutils import escape

import findings as rules
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

COLORS = {"critica": "#b3002d", "alta": "#d9480f", "media": "#b08800", "bassa": "#2b6cb0"}


def when(ts):
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"


def build(job, findings, overview, ai=None) -> bytes:
    styles = getSampleStyleSheet()
    out = io.BytesIO()

    def p(text, style="BodyText"):
        # I testi vengono dal traffico o dal modello: vanno sempre neutralizzati.
        clean = "".join(c for c in str(text) if c in "\n\t" or ord(c) >= 32)
        return Paragraph(escape(clean).replace("\n", "<br/>"), styles[style])

    def table(data, widths):
        t = Table([[p(c) for c in row] for row in data], colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7"))]))
        return t

    title = "Report di analisi con IA locale" if ai else "Report tecnico di analisi"
    story = [p("Pcap_Analyzer_AI", "Title"), p(title, "Heading2"),
             table([["File", job["name"]], ["SHA-256", job.get("sha256", "-")],
                    ["Pacchetti", job.get("packets", "-")],
                    ["Connessioni", job.get("zeek_tables", {}).get("zeek_conn", 0)],
                    ["Generato (UTC)", datetime.now(UTC).strftime("%Y-%m-%d %H:%M")]], [110, 400]),
             Spacer(1, 12), p("Problemi per gravità", "Heading2"),
             table([["Critica", "Alta", "Media", "Bassa"], [findings["counts"][s] for s in COLORS]], [127] * 4)]
    story += [p("Tipi di problema", "Heading2"),
              table([["Tipo", "Gravità massima", "Quanti"]] +
                    [[k["kind"], k["severity"], k["n"]] for k in rules.kinds(findings["items"])[:40]], [300, 110, 100])]
    if ai:
        story += [p("Sintesi dell'IA", "Heading2"),
                  p(f"Testo generato dal modello {ai['model']}: va verificato sulle evidenze. "
                    f"Approfonditi {ai['analyzed']} problemi su {ai['total']} (tipi diversi, non i primi della lista).",
                    "Italic"), p(ai["summary"])]
    story.append(p("Dettaglio problemi", "Heading2"))
    notes = {d["id"]: d["text"] for d in ai["details"]} if ai else {}
    shown = findings["items"]
    if len(shown) > 200:  # elenco variato: ogni tipo di problema ha il suo posto
        keep = {f["id"] for f in rules.pick(shown, 200)}
        shown = [f for f in shown if f["id"] in keep]
    for f in shown:
        head = Paragraph(f'<font color="{COLORS[f["severity"]]}">{f["severity"].upper()}</font> '
                         f'{escape(f["id"])} - {escape(f["title"])}', styles["Heading3"])
        story += [head, p(f"{f['category']} | {f['src'] or '-'} -> {f['dst'] or '-'} | "
                          f"dal {when(f['first'])} al {when(f['last'])} UTC"),
                  p(f["meaning"]), p("Cosa fare: " + f["action"])]
        if f["uids"]:
            story.append(p("UID Zeek: " + ", ".join(f["uids"])))
        if f["id"] in notes:
            story.append(p("Analisi IA: " + notes[f["id"]]))
    if not findings["items"]:
        story.append(p("Nessuna regola ha segnalato problemi. Non significa che il traffico sia sicuro."))
    if len(findings["items"]) > 200:
        story.append(p(f"Mostrati 200 problemi su {len(findings['items'])}, scelti per coprire tutti i tipi."))
    for key, label in (("sources", "Sorgenti più attive"), ("ports", "Porte di destinazione"), ("services", "Servizi")):
        if overview.get(key):
            story += [p(label, "Heading2"), table([["Valore", "Connessioni"]] + [[r["value"], r["n"]] for r in overview[key]], [300, 100])]
    story += [p("Limiti", "Heading2"), p("Le regole sono euristiche, senza firme di malware. "
              "I problemi vanno confermati da un analista. " + " ".join(findings["skipped"]))]
    SimpleDocTemplate(out, pagesize=A4, title=title).build(story)
    return out.getvalue()
