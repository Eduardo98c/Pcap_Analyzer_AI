"""Report PDF: tecnico (solo regole) oppure con l'analisi IA.

Struttura, pensata per essere letta dall'alto verso il basso e fermarsi quando si ha abbastanza:
1. In breve: dati del file, gravità, panoramica a punti, sintesi dell'IA (separata e marcata come da verificare);
2. Da dove cominciare: gli host più importanti con il motivo;
3. Incidenti: ognuno con cosa è successo, host, cronologia ridotta e (se c'è) l'interpretazione dell'IA;
4. Problemi per tipo e dettaglio dei soli problemi più gravi;
5. Appendici: elenco compatto di tutti i problemi, scartati, statistiche, perimetro e limiti.
Nel PDF le note dell'IA che ripetono quasi alla lettera la spiegazione di una regola vengono omesse."""
import io
import re
from datetime import UTC, datetime
from xml.sax.saxutils import escape

import findings as rules
import triage as tri
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

COLORS = {"critica": "#b3002d", "alta": "#d9480f", "media": "#b08800", "bassa": "#2b6cb0"}
DETAIL_MAX = 25      # problemi con scheda completa (i più gravi e variati); gli altri stanno nell'elenco compatto
LIST_MAX = 300       # righe dell'elenco compatto
EVENTS_MAX = 12      # righe della cronologia di un incidente
WIDTH = 510


def when(ts):
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"


def hm(ts):
    return datetime.fromtimestamp(ts, UTC).strftime("%H:%M:%S") if ts else "-"


# ---------------------------------------------------------------- testi

def plain(text) -> str:
    return "".join(c for c in str(text) if c in "\n\t" or ord(c) >= 32)


def ai_clean(text) -> str:
    """Toglie dal testo del modello i residui di formattazione e gli echi della consegna, e sostituisce i simboli che il font del PDF non ha."""
    t = plain(text).replace("⚠", "ATTENZIONE:")
    t = re.sub(r"(?im)^\W*(?:sintesi per il responsabile|ricostruzione[^\n]{0,40}|analisi)[^\n]{0,40}\(\s*max(?:imo)?\s*\d+\s*parole\s*\)\W*$", "", t)
    t = re.sub(r"\s*\(\s*max(?:imo)?\s*\d+\s*parole\s*\)", "", t)
    t = re.sub(r"(?m)^#{1,6}\s*", "", t)
    t = re.sub(r"(?m)^\s*[-*•]\s+", "• ", t)
    t = re.sub(r"\n{3,}", "\n\n", t)
    return t.strip()


def rich(text) -> str:
    """Testo → markup di ReportLab: **grassetto** reso davvero, tutto il resto neutralizzato."""
    t = escape(ai_clean(text))
    t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t, flags=re.S)
    return t.replace("**", "").replace("\n", "<br/>")


def words(text) -> set:
    return {w for w in re.findall(r"[a-zà-ÿ0-9.]{4,}", str(text).lower())}


def redundant(note, *known) -> bool:
    """Vero se la nota dell'IA dice quasi le stesse parole di ciò che l'app ha già scritto."""
    mine = words(note)
    if len(mine) < 6:
        return True
    have = set().union(*(words(k) for k in known))
    return len(mine & have) / len(mine) > 0.6


def bullets(text) -> list[str]:
    """Una frase per riga: la panoramica è un paragrafo unico di numeri, illeggibile così com'è."""
    return [s.strip() for s in re.split(r"(?<=[.;])\s+(?=[A-ZÀ-Ý])", plain(text)) if s.strip()]


# ---------------------------------------------------------------- impaginazione

class Doc(SimpleDocTemplate):
    """Aggiunge i segnalibri del PDF (pannello laterale del lettore) per le sezioni e gli incidenti."""

    def afterFlowable(self, flowable):
        level = getattr(flowable, "_outline", None)
        if level is None:
            return
        key = f"b{self.page}_{id(flowable)}"
        self.canv.bookmarkPage(key)
        self.canv.addOutlineEntry(flowable.getPlainText()[:90], key, level=level, closed=False)


def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.grey)
    canvas.drawString(42, 24, "Pcap_Analyzer_AI")
    canvas.drawRightString(A4[0] - 42, 24, f"pagina {doc.page}")
    canvas.restoreState()


NET_ROLE = {"uscita": "host in uscita", "server": "server esposto", "fidato": "fidato", "sospetto": "IP sospetto elencato"}


def session_outcome(s) -> str:
    bits = [f"{s['established']} stabilit{'a' if s['established'] == 1 else 'e'}" if s["established"] else "", f"{s['refused']} respint{'a' if s['refused'] == 1 else 'e'}" if s["refused"] else "",
            f"{s['noreply']} senza risposta" if s["noreply"] else "", f"{s['midstream']} già in corso" if s["midstream"] else ""]
    return ", ".join(b for b in bits if b) + "\n" + s["verdict"]


def session_bytes(s) -> str:
    import sessions
    est = "≈" if "stima" in s["source"] else ""
    return f"{est}{sessions.size(s['bytes_up'])} / {est}{sessions.size(s['bytes_down'])}" if (s["bytes_up"] or s["bytes_down"]) else "nessun dato"


def session_close(s) -> str:
    import sessions
    c = sessions.Counter(s.get("close") or {})
    tls = s.get("tls")
    enc = sessions.encryption(s["port"], s["proto"], tls, bool(s["bytes_up"] or s["bytes_down"]))
    return (sessions.closing(c) or "-") + ("\n" + enc if enc else "")


def build(job, findings, overview, ai=None, case=None, narrative=None) -> bytes:
    styles = getSampleStyleSheet()
    out = io.BytesIO()
    for name in ("Heading2", "Heading3", "Heading4", "Italic"):  # un titolo non resta mai solo in fondo alla pagina
        styles[name].keepWithNext = 1
    small = ParagraphStyle("small", parent=styles["BodyText"], fontSize=8.5, leading=10.5)

    def p(text, style="BodyText", raw=False):
        # I testi vengono dal traffico o dal modello: vanno sempre neutralizzati.
        body = text if raw else escape(plain(text)).replace("\n", "<br/>")
        return Paragraph(body, small if style == "small" else styles[style])

    def h2(text):
        para = p(text, "Heading2")
        para._outline = 0
        return para

    def table(data, widths, size=None):
        t = Table([[p(c, "small" if size else "BodyText") for c in row] for row in data], colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7"))]))
        return t

    def note_box(label, text, color="#f4f6fb"):
        """Testo dell'IA in un riquadro a parte: si vede subito cosa è calcolato dall'app e cosa è interpretazione del modello."""
        body = [[Paragraph(f"<b>{escape(label)}</b>", small)]] + [[Paragraph(rich(chunk), small)] for chunk in ai_clean(text).split("\n\n") if chunk.strip()]
        t = Table(body, colWidths=[WIDTH])
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(color)), ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#c5cde0")),
                               ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6)]))
        return t

    title = "Report di analisi con IA locale" if ai else "Report tecnico di analisi"
    discarded = [f for f in findings["items"] if tri.excluded(f)]
    items = [f for f in findings["items"] if f not in discarded]
    story = [p("Pcap_Analyzer_AI", "Title"), p(title, "Heading2"),
             table([["File", job["name"]], ["SHA-256", job.get("sha256", "-")], ["Pacchetti", job.get("packets", "-")],
                    ["Connessioni", job.get("zeek_tables", {}).get("zeek_conn", 0)],
                    ["Generato (UTC)", datetime.now(UTC).strftime("%Y-%m-%d %H:%M")]], [110, 400]),
             Spacer(1, 10), table([["Critica", "Alta", "Media", "Bassa"], [findings["counts"][s] for s in COLORS]], [127] * 4)]

    # ---- 1. in breve
    n = narrative or {}
    story.append(h2("In breve"))
    if n.get("overview_text"):
        story += [p("• " + line) for line in bullets(n["overview_text"])]
        ov = n.get("overview") or {}
        if ov.get("tables"):
            story.append(p("• Log Zeek generati: " + ", ".join(f"{k} {v}" for k, v in ov["tables"].items()) + "."))
    if ai and ai.get("summary"):
        story += [Spacer(1, 6), note_box(f"Sintesi dell'IA ({ai['model']}): interpretazione da verificare sulle evidenze", ai["summary"], "#fff8e6"),
                  p(f"L'IA ha ricostruito {len(ai.get('incidents') or [])} " + ("incidente" if len(ai.get("incidents") or []) == 1 else "incidenti") + (f" e approfondito {len(ai.get('details') or [])} problemi non coperti da nessun incidente" if ai.get("details") else "")
                    + f"; i problemi totali sono {ai['total']}.", "small")]

    # ---- 2. da dove cominciare
    if case and case.get("actors"):
        labels = case["roles"]
        key = [a for a in case["actors"] if a["role"] != "normale"][:8] or case["actors"][:8]
        story += [h2("Da dove cominciare"),
                  p("Gli host più importanti, con ruolo e motivo calcolati dalle regole dell'app (* = ruolo deciso dall'analista).", "Italic"),
                  table([["Host", "Ruolo", "Perché", "Problemi"]] +
                        [[a["ip"], labels.get(a["role"], a["role"]) + (" *" if a["manual"] else "") + (f"\n({a['net_role_text']})" if a.get("net_role_text") else ""), "\n".join((a.get("why") or [])[:2]), ", ".join(a["problems"][:5])] for a in key],
                        [85, 80, 265, 80], size=True)]

    # ---- 3. incidenti
    roles = (case or {}).get("roles", {})
    why_of = {a["ip"]: a.get("why") for a in (case or {}).get("actors", [])}
    notes = {i["n"]: i["text"] for i in (ai or {}).get("incidents", [])}
    incidents = n.get("incidents") or []
    if incidents:
        story += [h2(f"Incidenti ({len(incidents)})"),
                  p("I problemi che coinvolgono gli stessi host sono raggruppati in un incidente, con la cronologia unica di log, pacchetti e payload. "
                    "Nelle tabelle «Esito delle sessioni» si vede se il bersaglio ha risposto, se l'handshake è stato completato, quanti dati sono passati, come è finita e se era cifrata: "
                    "con Zeek i dati sono esatti, senza Zeek sono stimati dai flag TCP e dalla lunghezza dei pacchetti.", "Italic")]
    for inc in incidents:
        head = Paragraph(f'<font color="{COLORS[inc["severity"]]}">{inc["severity"].upper()}</font> Incidente {inc["n"]} - {escape(plain(inc["title"]))}', styles["Heading3"])
        head._outline = 1
        span = f" · dalle {hm(inc['start'])} alle {hm(inc['end'])} UTC ({when(inc['start'])[:10]})" if inc.get("start") is not None else ""
        block = [head, p(f"{inc['count']} {'problema' if inc['count'] == 1 else 'problemi'}{span}", "small"),
                 p("Host: " + ", ".join(f"{ip} ({roles.get(inc['roles'].get(ip), 'coinvolto')}" + (f", {NET_ROLE.get(inc['net_roles'][ip], '')}" if (inc.get('net_roles') or {}).get(ip) else "") + ")" for ip in inc["ips"][:8]) + (f" e altri {len(inc['ips']) - 8}" if len(inc["ips"]) > 8 else ""), "small")]
        if inc.get("sequence"):
            block.append(p("Fasi osservate: " + inc["sequence"], "small"))
        if inc.get("kinds"):
            block.append(p("Tipi di problema: " + ", ".join(f"{k} x{c}" for k, c in inc["kinds"][:8]) + (" …" if len(inc["kinds"]) > 8 else ""), "small"))
        story += block
        shown_roles = [(ip, (why_of.get(ip) or [])) for ip in inc["ips"][:6] if why_of.get(ip)]
        if shown_roles:  # un solo motivo per host, il resto è nel fascicolo
            story.append(p("Chi fa cosa", "Heading4"))
            story += [p(f"• {ip}: {w[0]}" + (f" (+{len(w) - 1} altri motivi)" if len(w) > 1 else ""), "small") for ip, w in shown_roles]
        if inc.get("outcome") or inc.get("digests"):
            story += [p("Esito complessivo (calcolato dai log, non dall'IA)", "Heading4")]
            if inc.get("outcome"):
                story.append(p(inc["outcome"], "small"))
            story += [p("• " + d["text"], "small") for d in (inc.get("digests") or [])[:4]]
        if inc.get("sessions"):
            story += [p("Esito delle sessioni (prove)", "Heading4"),
                      table([["Sessioni verso", "Esito", "Dati (client→/←server)", "Chiusura e cifratura"]] +
                            [[f"{s['client']} → {s['label']}\n{s['sessions']} {'sessione' if s['sessions'] == 1 else 'sessioni'}",
                              session_outcome(s), session_bytes(s), session_close(s)] for s in inc["sessions"][:8]],
                            [120, 150, 100, 140], size=True)]
        if inc.get("behaviors") and not (n.get("behavior") or {}).get("hosts"):  # con la sezione globale dei comportamenti non si ripetono qui
            story += [p("Comportamenti nel tempo (dai pacchetti)", "Heading4")] + [p("• " + b, "small") for b in inc["behaviors"][:5]]
        facts = [] if inc.get("sessions") else list(dict.fromkeys(inc.get("facts") or []))[:6]  # con la tabella delle sessioni i «fatti» sulle connessioni sarebbero ripetuti
        if facts:
            story += [p("Fatti dai log", "Heading4")] + [p("• " + f, "small") for f in facts]
        if inc.get("events"):
            story += [p("Cronologia (primi eventi)", "Heading4"),
                      table([["Ora (UTC)", "Tipo", "Evento"]] + [[hm(e["ts"]), e["type"], e["text"][:170]] for e in inc["events"][:EVENTS_MAX]], [55, 50, 405], size=True)]
            if len(inc["events"]) > EVENTS_MAX:
                story.append(p(f"… altri {len(inc['events']) - EVENTS_MAX} eventi nella cronologia completa dell'app.", "small"))
        note = notes.get(inc["n"])
        if note and not note.startswith("(nessuna") and not redundant(note, " ".join(inc.get("facts") or []), inc["title"], inc.get("sequence") or ""):
            story += [Spacer(1, 4), note_box("Interpretazione dell'IA (da verificare sui dati sopra)", note)]
        sess = inc.get("sessions") or []
        success = [s for s in sess if s["established"] and (s["bytes_up"] or s["bytes_down"])]
        actions = list(dict.fromkeys(inc.get("actions") or []))[:2]
        if success and actions:
            story.append(p("Cosa fare (ci sono sessioni riuscite con scambio di dati): " + " | ".join(actions), "small"))
        elif sess and not success:
            story.append(p("Nessuna sessione ha scambiato dati con i bersagli osservati: nessuna azione urgente, basta verificare che la sorgente non sia attesa.", "small"))
        elif actions and inc["severity"] in ("critica", "alta"):
            story.append(p("Cosa fare (esito delle sessioni non determinabile dai dati): " + " | ".join(actions), "small"))
        story.append(Spacer(1, 8))
    if n.get("links"):
        story += [p("Collegamenti fra i problemi", "Heading3")] + [p("• " + line, "small") for line in n["links"][:12]]

    # ---- 3b. comportamenti nel tempo e fra host
    bh = n.get("behavior") or {}
    if bh.get("hosts"):
        import behavior_story as bs
        story += [h2("Comportamenti nel tempo"),
                  p("Calcolati dai pacchetti, indipendentemente dalle regole dei problemi: cosa fa ogni host nel tempo, quante volte, con che ritmo e chi fa la stessa cosa insieme a lui.", "Italic")]
        if bh.get("coordinated"):
            story += [p("Azioni nello stesso momento da più host", "Heading4")] + [p("• " + c["text"], "small") for c in bh["coordinated"][:8]]
        if bh.get("uncovered"):
            story += [p("Host con comportamenti rilevanti che nessun problema ha segnalato", "Heading4"),
                      table([["Host", "Cosa ha fatto", "Quando (UTC)", "Valutazione"]] +
                            [[u["ip"], f"{u['sentence']} ({u['episodes']} episodi)" + (f"; bersagli {', '.join(u['targets'][:3])}" if u.get("targets") else ""),
                              f"{hm(u['first'])} - {hm(u['last'])}", u.get("why") or bs.LEVEL_TEXT_IT.get(u["level"], "")] for u in bh["uncovered"][:10]],
                            [85, 215, 80, 130], size=True)]
        top = sorted(bh["hosts"].items(), key=lambda kv: (bs.LEVEL_RANK.get(kv[1]["level"], 3), -kv[1]["episodes"]))[:10]
        story += [p("Host più attivi nel tempo", "Heading4"),
                  table([["Host", "Sequenza di comportamenti", "Ripetizioni e ritmo", "Dalle - alle (UTC)"]] +
                        [[ip, h["sentence"], "; ".join(f"{x['title']} x{x['n']}" + (f" ({x['rhythm']})" if x["rhythm"] else "") for x in h["lines"][:3]),
                          f"{hm(h['first'])} - {hm(h['last'])}"] for ip, h in top], [85, 150, 185, 90], size=True)]
        multi = [g for g in bh.get("groups", []) if g["n_hosts"] >= 2][:6]
        if multi:
            story += [p("Stesso comportamento da più host", "Heading4")] + [
                p(f"• {g['title']}: {g['n_hosts']} host ({', '.join(g['hosts'][:5])}), {g['episodes']} episodi" + (f", bersagli {', '.join(g['targets'][:3])}" if g["targets"] else ""), "small") for g in multi]

    # ---- 4. problemi per tipo e schede dei più gravi
    kinds = rules.kinds(items)
    story += [h2("Problemi per tipo"),
              table([["Tipo", "Gravità massima", "Quanti"]] + [[k["kind"], k["severity"], k["n"]] for k in kinds[:40]], [300, 110, 100], size=True)]
    if len(kinds) > 40:
        story.append(p(f"Mostrati 40 tipi su {len(kinds)}.", "small"))
    severe = [f for f in items if f["severity"] in ("critica", "alta")] or items
    detail = rules.pick(severe, DETAIL_MAX)
    detail_notes = {d["id"]: d["text"] for d in (ai or {}).get("details", [])}
    if detail:
        story += [h2(f"Problemi più gravi ({len(detail)} su {len(items)})"),
                  p("Un esempio per ogni tipo, dal più grave. Tutti gli altri sono nell'elenco compatto in appendice.", "Italic")]
    for f in detail:
        head = Paragraph(f'<font color="{COLORS[f["severity"]]}">{f["severity"].upper()}</font> {escape(f["id"])} - {escape(plain(f["title"]))}', styles["Heading4"])
        block = [head, p(f"{f['category']} | {f['src'] or '-'} -> {f['dst'] or '-'} | dal {when(f['first'])} al {when(f['last'])} UTC", "small"),
                 p(f["meaning"], "small")]
        if f["uids"]:
            block.append(p("UID Zeek: " + ", ".join(f["uids"][:6]), "small"))
        mark = f.get("triage")
        if mark:
            block.append(p("Valutazione dell'analista: " + tri.LABELS.get(mark["status"], "nota") + (f" - {mark['note']}" if mark.get("note") else ""), "small"))
        text = detail_notes.get(f["id"])
        if text and not text.startswith("(nessuna") and not redundant(text, f["meaning"], f["action"], f["title"]):
            block.append(note_box("Interpretazione dell'IA", text))
        story.append(KeepTogether(block))
    if not items:
        story.append(p("Nessuna regola ha segnalato problemi. Non significa che il traffico sia sicuro."))

    # ---- 5. appendici
    story.append(h2("Appendice A - Elenco compatto dei problemi"))
    rows = items[:LIST_MAX] if len(items) <= LIST_MAX else rules.pick(items, LIST_MAX)
    rows = sorted(rows, key=lambda f: (rules.SEVERITIES.index(f["severity"]), f["first"] or 0))
    story.append(table([["ID", "Gravità", "Problema", "Origine → destinazione", "Ora (UTC)"]] +
                       [[f["id"], f["severity"], f["title"][:90], f"{f['src'] or '-'} → {f['dst'] or '-'}", hm(f["first"])] for f in rows], [32, 45, 240, 130, 63], size=True))
    if len(items) > LIST_MAX:
        story.append(p(f"Mostrati {LIST_MAX} problemi su {len(items)}, scelti per coprire tutti i tipi.", "small"))
    stats = findings.get("triage_counts") or {}
    cfg = findings.get("settings") or {}
    if any(stats.values()):
        story += [h2("Appendice B - Valutazione dell'analista"),
                  table([[tri.LABELS[k] for k in tri.STATUSES] + ["Host fidato"], [stats.get(k, 0) for k in tri.STATUSES] + [stats.get("fidato", 0)]], [127] * 4),
                  p("Falsi positivi e problemi di host fidati non sono conteggiati nella gravità né approfonditi dall'IA; sono elencati in fondo.", "Italic")]
    if cfg.get("perimeter") or cfg.get("trusted"):
        story += [h2("Perimetro usato"),
                  p("Mio: " + (", ".join(f"{e['net']}" + (f" ({e['name']})" if e.get("name") else "") for e in cfg["perimeter"][:40]) or "reti private standard")),
                  p("Host fidati: " + (", ".join(f"{e['net']}" + (f" ({e['note']})" if e.get("note") else "") for e in cfg["trusted"][:40]) or "nessuno")),
                  p("Con un perimetro definito, 'esterno' è tutto ciò che non è nelle liste (esclusi loopback, link-local, multicast "
                    "e broadcast). Cambiare le liste cambia i risultati: riportale se rianalizzi.", "Italic")]
    for e in (case or {}).get("evidence", [])[:20]:
        story += [p(f"Prova salvata ({e['kind']}): {e['title']}", "Heading4"), p(e["text"][:1200], "small")]
    if discarded:
        story += [h2("Scartati (falsi positivi e host fidati)"),
                  table([["ID", "Problema", "Nota"]] + [[f["id"], f["title"], ((f["triage"] or {}).get("note") or ("Host fidato" if f.get("trusted") else "-"))]
                                                        for f in discarded[:200]], [40, 270, 200], size=True)]
    for key, label in (("sources", "Sorgenti più attive"), ("ports", "Porte di destinazione"), ("services", "Servizi")):
        if overview.get(key):
            story += [p(label, "Heading3"), table([["Valore", "Connessioni"]] + [[r["value"], r["n"]] for r in overview[key]], [300, 100], size=True)]
    story += [h2("Limiti"), p("Le regole sono euristiche, senza firme di malware. I problemi vanno confermati da un analista. "
                              "Le parti scritte dall'IA sono interpretazioni di un modello: l'app controlla frase per frase che IP, problemi, porte e servizi citati compaiano insieme nei dati e toglie quelle non confermate (la riga «Verifica automatica» dice quante), ma non può verificare la correttezza del ragionamento. "
                              + " ".join(findings["skipped"]))]
    Doc(out, pagesize=A4, title=title, leftMargin=42, rightMargin=42, topMargin=42, bottomMargin=40).build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()
