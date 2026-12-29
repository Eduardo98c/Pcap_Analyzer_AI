"use strict";
// «Analisi livelli»: analisi approfondita di un livello alla volta (anche senza averlo caricato), lettura dell'IA e report a livelli con correlazione.
// Backend: levelreport.py (dati), levelai.py (IA), levelexport.py (PDF/Markdown). I risultati restano nel caso e l'assistente li usa nelle risposte.
const lrState = {open: {}, deep: true, timer: null};
const lrSev = {critica: "#e5383b", alta: "#ea580c", media: "#ca8a04", bassa: "#2563eb", info: "#8394b0"};
const lrStamp = t => t ? new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC" : "";
const lrEngine = () => state.aiDefault === "cloud" ? "cloud" : "";

function lrSeries(sec) {
  const max = Math.max(...sec.values, 1), w = 520, h = 60, bw = w / sec.values.length;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`); svg.style.cssText = "width:100%;max-width:560px;height:64px;background:var(--panel2);border:1px solid var(--line);border-radius:6px";
  sec.values.forEach((v, i) => { const r = document.createElementNS("http://www.w3.org/2000/svg", "rect"); const bh = v / max * (h - 4);
    r.setAttribute("x", i * bw); r.setAttribute("y", h - bh - 1); r.setAttribute("width", Math.max(bw - 1, 1)); r.setAttribute("height", bh); r.setAttribute("fill", "var(--accent)");
    const t = document.createElementNS("http://www.w3.org/2000/svg", "title"); t.textContent = `${lrStamp(sec.start + i * sec.step).slice(11, 16)} · ${v}`; r.append(t); svg.append(r); });
  return svg;
}

function lrSection(sec) {
  const head = el("h4", {textContent: sec.title, style: "margin:12px 0 4px"});
  if (sec.kind === "series") return el("div", {}, head, lrSeries(sec));
  if (sec.kind === "bars") {
    const max = Math.max(...sec.rows.map(r => r[1]), 1);
    return el("div", {}, head, ...sec.rows.map(([a, b]) => el("div", {className: "row2", style: "gap:8px"}, el("span", {textContent: a, style: "min-width:230px;font-size:12px"}),
      el("span", {style: `display:inline-block;height:10px;border-radius:3px;background:var(--accent);width:${Math.max(2, b / max * 220)}px`}), el("small", {textContent: num(b)}))));
  }
  return el("div", {}, head, el("div", {className: "lvscroll"}, el("table", {className: "lvtbl"}, el("tr", {}, ...sec.columns.map(c => el("th", {textContent: c}))),
    ...sec.rows.map(r => el("tr", {}, ...r.map((v, i) => { const td = el("td", {textContent: typeof v === "number" ? num(v) : String(v)}); if (/^\d+\.\d+\.\d+\.\d+$/.test(String(v))) { td.style.cursor = "pointer"; td.title = "Clic: pannello dell'host · tasto destro: threat intelligence"; td.onclick = () => hubSelect(String(v)); } return td; }))))),
    ...(sec.note ? [el("small", {textContent: sec.note})] : []));
}

function lrFindings(list) {
  return list.length ? el("div", {}, ...list.map(f => el("p", {style: "margin:4px 0"}, el("span", {className: "sev " + f.severity, textContent: f.severity, style: `background:${lrSev[f.severity] || "#8394b0"};color:#fff;padding:1px 7px;border-radius:9px;font-size:11px;margin-right:6px`}),
    el("b", {textContent: f.title + ": "}), el("span", {textContent: f.detail})))) : el("p", {className: "note", textContent: "Nessun problema trovato in questo livello."});
}

function lrResult(r) {
  return el("div", {className: "card"},
    el("div", {className: "toolbar"}, el("h3", {textContent: r.title, style: "margin:0;flex:1"}), el("small", {textContent: `analizzato il ${lrStamp(r.at)} · dati da: ${r.source || "-"}`})),
    el("div", {className: "cards"}, ...r.stats.map(s => el("div", {className: "card", style: "padding:6px 10px"}, el("small", {textContent: s.label}), el("div", {textContent: String(s.value), style: "font-weight:700"})))),
    ...(r.ai ? [el("div", {className: "card", style: "background:var(--panel2)"}, el("b", {textContent: "Lettura dell'IA (da verificare)"}), el("p", {textContent: r.ai.text, style: "white-space:pre-wrap"}))] : []),
    el("h4", {textContent: "Problemi trovati", style: "margin:10px 0 4px"}), lrFindings(r.findings),
    ...r.sections.map(lrSection), ...(r.warnings ? [el("small", {className: "warn", textContent: "Alcune query non sono riuscite: " + r.warnings.join("; ")})] : []));
}

async function lrPage(engine) {
  // engine: indicato dal pannello dell'assistente (locale/cloud); nella pagina «Analisi livelli» vale il motore predefinito
  const id = state.job.id, root = el("div", {className: engine === undefined ? "" : "panelbody"}), eng = () => engine === undefined ? lrEngine() : engine;
  const refresh = async () => { const fresh = await lrBuild(); root.replaceChildren(...fresh); };
  const poll = async () => {
    clearTimeout(lrState.timer);
    if (!root.isConnected || state.job?.id !== id) return;
    const d = await api(`/api/jobs/${id}/levels-analysis`);
    if (d.state.status === "in corso") { lrState.timer = setTimeout(() => poll(), 2500); const bar = root.querySelector("#lrProgress"); if (bar) bar.replaceWith(lrProgress(d.state)); else await refresh(); }
    else if (root.querySelector("#lrProgress")) await refresh();
  };
  const lrProgress = s => el("div", {id: "lrProgress", className: "card", style: "background:var(--accent-soft)"}, el("b", {textContent: `In corso: ${s.step || ""}`}),
    el("div", {style: "height:8px;background:var(--line);border-radius:4px;margin:6px 0"}, el("div", {style: `height:8px;border-radius:4px;background:var(--accent);width:${Math.min(100, Math.round((s.done || 0) / Math.max(s.total || 1, 1) * 100))}%`})),
    btn("Annulla", () => post(`/api/jobs/${id}/cancel`).catch(e => alert(e.message))));
  const act = async (url, body) => { try { await post(url, body); await refresh(); poll(); } catch (e) { alert(e.message); } };
  async function lrBuild() {
    const d = await api(`/api/jobs/${id}/levels-analysis`), running = d.state.status === "in corso", rep = (d.data || {})._report;
    const cor = (d.data || {})._correlation;
    const nodes = [];
    nodes.push(el("div", {className: "card"}, el("h3", {textContent: "Analisi per livello"}),
      el("p", {textContent: "Ogni livello viene analizzato a fondo da solo (statistiche, protocolli, host, anomalie), come un mini-report. Funziona anche se il livello non è caricato: in quel caso il pcap viene letto "
        + "una volta in una cartella temporanea, che si cancella a fine lavoro (non cambia nulla nei livelli caricati). I risultati restano nel caso e l'assistente li usa nelle risposte."}),
      ...(d.pcap ? [] : [el("p", {className: "warn", textContent: "Il pcap originale non è più nel caso: si possono vedere solo le analisi già salvate."})])));
    if (running) nodes.push(lrProgress(d.state));
    if (d.state.status === "errore") nodes.push(el("p", {className: "warn", textContent: "Ultima operazione non riuscita: " + d.state.error}));
    if (d.state.status === "annullata") nodes.push(el("p", {className: "note", textContent: "Ultima operazione annullata."}));
    const cards = d.levels.map(l => {
      const can = !running && d.pcap && (l.id !== "ZEEK" || l.available);
      return el("div", {className: "card"}, el("b", {textContent: l.title}),
        el("p", {className: "note", textContent: (l.id === "ZEEK" ? (l.available ? "Log di Zeek presenti." : "Nessun log di Zeek.") : (l.ready ? "Caricato: si usano i dati già in memoria." : "Non caricato: lettura temporanea del pcap.")) + (l.analysed ? ` · analizzato il ${lrStamp(l.at)}, ${l.findings} problemi` : " · non ancora analizzato")}),
        el("div", {className: "toolbar", style: "flex-wrap:wrap"},
          btn(l.analysed ? "Rianalizza" : "Analizza", () => act(`/api/jobs/${id}/levels-analysis/run`, {levels: [l.id]}), l.analysed ? "" : "primary"),
          ...(l.analysed ? [btn(lrState.open[l.id] ? "Nascondi" : "Mostra", () => { lrState.open[l.id] = !lrState.open[l.id]; refresh(); })] : []),
          ...(l.analysed ? [btn(l.ai ? "Rifai lettura IA" : aiText("Lettura IA"), () => act(`/api/jobs/${id}/levels-analysis/ai`, {level: l.id, model: state.aiPicked || "", engine: eng(), deep: lrState.deep}))] : [])));
      // i pulsanti restano attivi solo se si può partire
    });
    cards.forEach((c, i) => { if (!(!running && d.pcap && (d.levels[i].id !== "ZEEK" || d.levels[i].available))) c.querySelectorAll("button").forEach(b => { if (!/Mostra|Nascondi/.test(b.textContent)) b.disabled = true; }); });
    nodes.push(el("div", {className: "cards"}, ...cards));
    nodes.push(el("div", {className: "toolbar"}, btn("Analizza tutti i livelli", () => act(`/api/jobs/${id}/levels-analysis/run`, {levels: "all"}), "primary"),
      el("label", {}, el("input", {type: "checkbox", checked: lrState.deep, onchange: e => { lrState.deep = e.target.checked; }}), " IA approfondita"),
      el("span", {style: "flex:1"}),
      ...(d.levels.some(l => l.analysed) ? [el("a", {className: "btn", textContent: "⬇ PDF", href: `/api/jobs/${id}/levels-report/export?format=pdf`}), el("a", {className: "btn", textContent: "⬇ Markdown", href: `/api/jobs/${id}/levels-report/export?format=md`}),
        btn("Cancella analisi", async () => { if (confirm("Cancellare tutte le analisi per livello salvate in questo caso?")) { await api(`/api/jobs/${id}/levels-analysis`, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}}); refresh(); } })] : [])));
    nodes.push(el("div", {className: "card"}, el("h3", {textContent: "Analisi IA a livelli (alternativa al report classico)"}),
      el("p", {textContent: "L'IA legge a fondo un livello alla volta (2, poi 3, 4 e 7, più Zeek se c'è), poi correla ciò che ha trovato nei vari livelli (host e porte che compaiono in più livelli, picchi simultanei, legami IP-MAC) "
        + "e scrive una sintesi con le priorità. Il report viene salvato nel caso e si scarica in PDF o Markdown. Può richiedere alcuni minuti."}),
      el("div", {className: "toolbar"}, btn(rep ? aiText("Rigenera il report a livelli") : aiText("Avvia l'analisi IA a livelli"), () => act(`/api/jobs/${id}/levels-report/run`, {model: state.aiPicked || "", engine: eng(), deep: lrState.deep}), "primary"),
        btn("Rileggi anche il pcap", () => act(`/api/jobs/${id}/levels-report/run`, {model: state.aiPicked || "", engine: eng(), deep: lrState.deep, refresh: true}))),
      ...(state.aiOnline === false && eng() === "" ? [el("p", {className: "warn", textContent: "Il modello locale non risponde: avvia LM Studio."})] : [])));
    if (rep) {
      nodes.push(el("div", {className: "card"}, el("h3", {textContent: "Report a livelli"}), el("small", {textContent: `generato il ${lrStamp(rep.at)} · modello ${rep.model} · ${rep.deep ? "approfondito" : "leggero"} · testi dell'IA da verificare`}),
        el("h4", {textContent: "Sintesi"}), el("p", {textContent: rep.summary, style: "white-space:pre-wrap"}),
        el("h4", {textContent: "Correlazione fra i livelli"}), el("p", {textContent: rep.correlation_ai, style: "white-space:pre-wrap"}),
        ...((cor && cor.items && cor.items.length) ? [el("h4", {textContent: "Correlazioni calcolate dall'app"}), ...cor.items.slice(0, 20).map(i => el("p", {style: "margin:3px 0"}, el("b", {textContent: `[${i.severity}] ${i.title} `}), el("small", {textContent: `(${i.levels.join(", ")}) `}), el("span", {textContent: i.detail})))] : [])));
    } else if (cor && cor.items && cor.items.length) {
      nodes.push(el("div", {className: "card"}, el("h3", {textContent: "Correlazione fra i livelli analizzati"}), ...cor.items.slice(0, 20).map(i => el("p", {style: "margin:3px 0"}, el("b", {textContent: `[${i.severity}] ${i.title} `}), el("small", {textContent: `(${i.levels.join(", ")}) `}), el("span", {textContent: i.detail})))));
    }
    for (const l of d.levels) if (l.analysed && lrState.open[l.id]) nodes.push(lrResult(d.data[l.id]));
    return nodes;
  }
  root.replaceChildren(...await lrBuild());
  setTimeout(poll, 100);
  return engine === undefined ? [root] : root;
}
const levelsEl = engine => { const holder = el("div", {className: "panelbody"}, el("p", {className: "note", textContent: "Carico…"})); lrPage(engine).then(r => holder.replaceChildren(r), e => holder.replaceChildren(el("p", {className: "warn", textContent: e.message}))); return holder; };
