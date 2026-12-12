"""Report PDF: tecnico (solo regole) oppure con l'analisi IA."""
import io
from datetime import UTC, datetime
from xml.sax.saxutils import escape

import correlate
import findings as rules
import triage as tri
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

COLORS = {"critica": "#b3002d", "alta": "#d9480f", "media": "#b08800", "bassa": "#2b6cb0"}


def when(ts):
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"


def story_sections(n, ai, case, p, table, styles) -> list:
    """Panoramica, sintesi dell'IA, incidenti ricostruiti (cronologia unica e fatti dai log) e collegamenti."""
    out = []
    if n.get("overview_text"):
        out += [p("Panoramica della cattura", "Heading2"), p(n["overview_text"])]
        ov = n.get("overview") or {}
        if ov.get("tables"):
            out.append(p("Log Zeek generati: " + ", ".join(f"{k} {v}" for k, v in ov["tables"].items()) + "."))
    if ai:
        out += [p("Sintesi dell'IA", "Heading2"),
                p(f"Testo generato dal modello {ai['model']}: va verificato sulle evidenze. Approfonditi {len(ai.get('incidents') or [])} incidenti e "
                  f"{ai['analyzed']} problemi su {ai['total']} (tipi diversi, non i primi della lista).", "Italic"), p(ai["summary"])]
    roles = (case or {}).get("roles", {})
    why_of = {a["ip"]: a.get("why") for a in (case or {}).get("actors", [])}
    notes = {i["n"]: i["text"] for i in (ai or {}).get("incidents", [])}
    if n.get("incidents"):
        out.append(p("Incidenti ricostruiti", "Heading2"))
        out.append(p("I problemi che coinvolgono gli stessi host sono raggruppati in un incidente, con la cronologia unica di log, pacchetti e payload.", "Italic"))
    for inc in n.get("incidents", []):
        head = Paragraph(f'<font color="{COLORS[inc["severity"]]}">{inc["severity"].upper()}</font> Incidente {inc["n"]} - {escape(inc["title"])}', styles["Heading3"])
        span = f"dalle {correlate.when(inc['start'])} alle {correlate.when(inc['end'])} UTC" if inc.get("start") is not None else ""
        out += [head, p(f"{inc['count']} {'problema' if inc['count'] == 1 else 'problemi'} ({', '.join(inc['problems'][:10])}{'…' if len(inc['problems']) > 10 else ''}) {span}"),
                p("Host: " + ", ".join(f"{ip} ({roles.get(inc['roles'].get(ip), 'coinvolto')})" for ip in inc["ips"][:8]))]
        for ip in inc["ips"][:6]:
            for w in (why_of.get(ip) or [])[:2]:
                out.append(p(f"  {ip}: {w}"))
        if inc.get("sequence"):
            out.append(p("Fasi osservate: " + inc["sequence"]))
        if inc.get("kinds"):
            out.append(p("Tipi di problema: " + ", ".join(f"{k} x{c}" for k, c in inc["kinds"])))
        for fact in inc["facts"][:8]:
            out.append(p("- " + fact))
        if inc.get("events"):
            out.append(table([["Ora (UTC)", "Tipo", "Evento"]] + [[correlate.when(e["ts"]), e["type"], e["text"][:200]] for e in inc["events"][:24]], [60, 55, 395]))
        if notes.get(inc["n"]):
            out.append(p("Analisi IA: " + notes[inc["n"]]))
        if inc.get("actions"):
            out.append(p("Cosa fare: " + " | ".join(inc["actions"][:4])))
    if n.get("links"):
        out += [p("Collegamenti fra i problemi", "Heading3")] + [p("- " + line) for line in n["links"]]
    return out


def build(job, findings, overview, ai=None, case=None, narrative=None) -> bytes:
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
    if narrative:
        story += story_sections(narrative, ai, case, p, table, styles)
    discarded = [f for f in findings["items"] if tri.excluded(f)]
    items = [f for f in findings["items"] if f not in discarded]
    stats = findings.get("triage_counts") or {}
    cfg = findings.get("settings") or {}
    if cfg.get("perimeter") or cfg.get("trusted"):
        story += [p("Perimetro usato", "Heading2"),
                  p("Mio: " + (", ".join(f"{e['net']}" + (f" ({e['name']})" if e.get("name") else "") for e in cfg["perimeter"][:40]) or "reti private standard")),
                  p("Host fidati: " + (", ".join(f"{e['net']}" + (f" ({e['note']})" if e.get("note") else "") for e in cfg["trusted"][:40]) or "nessuno")),
                  p("Con un perimetro definito, 'esterno' è tutto ciò che non è nelle liste (esclusi loopback, link-local, multicast "
                    "e broadcast). Cambiare le liste cambia i risultati: riportale se rianalizzi.", "Italic")]
    if any(stats.values()):
        story += [p("Valutazione dell'analista", "Heading2"),
                  table([[tri.LABELS[k] for k in tri.STATUSES] + ["Host fidato"], [stats.get(k, 0) for k in tri.STATUSES] + [stats.get("fidato", 0)]], [127] * 4),
                  p("Falsi positivi e problemi di host fidati non sono conteggiati nella gravità né approfonditi dall'IA; sono elencati in fondo.", "Italic")]
    if case and case.get("actors"):
        labels = case["roles"]
        story += [p("Fascicolo dell'indagine", "Heading2"),
                  p("Ruoli calcolati dalle regole dell'app (o corretti dall'analista) e fasi in cui compaiono i problemi di ciascun host.", "Italic"),
                  table([["Host", "Ruolo", "Perché", "Fasi", "Problemi"]] +
                        [[a["ip"], labels.get(a["role"], a["role"]) + (" *" if a["manual"] else ""), "\n".join(a.get("why") or []),
                          ", ".join(a["phases"]), ", ".join(a["problems"][:6])] for a in case["actors"][:15]], [80, 85, 215, 70, 60]),
                  p("* ruolo deciso dall'analista.", "Italic")]
        todo = [(a["ip"], s["text"]) for a in case["actors"][:5] if a["role"] != "normale" for s in a["steps"] if not s["done"]]
        if todo:
            story += [p("Passi ancora da verificare", "Heading3")] + [p(f"{ip}: {text}") for ip, text in todo[:15]]
        for e in case.get("evidence", [])[:20]:
            story += [p(f"Prova salvata ({e['kind']}): {e['title']}", "Heading3"), p(e["text"][:1200])]
    story += [p("Tipi di problema", "Heading2"),
              table([["Tipo", "Gravità massima", "Quanti"]] +
                    [[k["kind"], k["severity"], k["n"]] for k in rules.kinds(items)[:40]], [300, 110, 100])]
    if ai and not narrative:
        story += [p("Sintesi dell'IA", "Heading2"), p(f"Testo generato dal modello {ai['model']}: va verificato sulle evidenze."), p(ai["summary"])]
    story.append(p("Dettaglio problemi", "Heading2"))
    notes = {d["id"]: d["text"] for d in ai["details"]} if ai else {}
    shown = items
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
        mark = f.get("triage")
        if mark:
            story.append(p("Valutazione dell'analista: " + tri.LABELS.get(mark["status"], "nota") +
                           (f" - {mark['note']}" if mark.get("note") else ""), "Italic"))
        if f["id"] in notes:
            story.append(p("Analisi IA: " + notes[f["id"]]))
    if not items:
        story.append(p("Nessuna regola ha segnalato problemi. Non significa che il traffico sia sicuro."))
    if len(items) > 200:
        story.append(p(f"Mostrati 200 problemi su {len(items)}, scelti per coprire tutti i tipi."))
    if discarded:
        story.append(p("Scartati (falsi positivi e host fidati)", "Heading2"))
        story.append(table([["ID", "Problema", "Nota"]] + [[f["id"], f["title"], ((f["triage"] or {}).get("note") or ("Host fidato" if f.get("trusted") else "-"))]
                                                          for f in discarded[:200]], [40, 270, 200]))
    for key, label in (("sources", "Sorgenti più attive"), ("ports", "Porte di destinazione"), ("services", "Servizi")):
        if overview.get(key):
            story += [p(label, "Heading2"), table([["Valore", "Connessioni"]] + [[r["value"], r["n"]] for r in overview[key]], [300, 100])]
    story += [p("Limiti", "Heading2"), p("Le regole sono euristiche, senza firme di malware. "
              "I problemi vanno confermati da un analista. " + " ".join(findings["skipped"]))]
    SimpleDocTemplate(out, pagesize=A4, title=title).build(story)
    return out.getvalue()
