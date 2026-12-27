"use strict";
// Modalità «a livelli»: schede Livelli, Grafici e Pattern. Script classico che condivide i globali di app.js (el, btn, api, post, put, state, hbars, donut, columns, human, num, COLORS).
// Tutto il testo che arriva dalla cattura si scrive con textContent, mai con innerHTML.
const LV_TABS = ["Livelli", "Grafici", "Pattern"];
const LV_NEEDS_ZEEK = ["Log Zeek", "Rete"];
const LV_SOFT_ZEEK = ["Riepilogo", "Host", "File"];  // funzionano anche senza Zeek, dai pacchetti caricati (con Zeek hanno più dettagli)
const LV_NEEDS_INDEX = ["Pacchetti", "Livello 2", "Wi-Fi"];
const lvState = {chart: "L2", info: null, timer: null, msg: "", scope: {}, selected: new Set(), patternTab: "comportamenti"};
const lvApi = id => `/api/jobs/${id}`;
const lvIsLayered = () => state.job && state.job.mode === "livelli";
const lvSecs = s => s == null ? "" : `${s} s`;

// ---- contenitore per le schede che dipendono da dati non ancora caricati
function lvBlocked(text) {
  return [el("div", {className: "card"}, el("h3", {textContent: "Dati non caricati"}), el("p", {textContent: text}),
    btn("Apri «Livelli»", () => { state.tab = "Livelli"; draw(); }, "primary"))];
}

// chiamato da draw(): ritorna i nodi da mostrare, oppure null per proseguire normalmente
async function lvDraw() {
  if (!lvIsLayered()) return null;
  const t = state.tab, job = state.job;
  if (!state.findings && ["Livelli", "Grafici", "Pattern"].includes(t) && job.index === "pronto" && !lvState.fetching) {
    // il numero accanto a «Problemi» si aggiorna anche restando su queste schede (prima restava quello vecchio o spariva)
    lvState.fetching = true;
    api(`/api/jobs/${job.id}/findings`).then(f => { if (state.job?.id === job.id && !state.findings) { state.findings = f; menu(); } }).catch(() => {}).finally(() => { lvState.fetching = false; });
  }
  if (t === "Livelli") return lvLevelsPage();
  if (t === "Grafici") return lvChartsPage();
  if (t === "Pattern") return lvPatternsPage();
  if (LV_SOFT_ZEEK.includes(t) && job.zeek !== "pronto") {
    const have = new Set((await api(`${lvApi(job.id)}/layers`)).levels.filter(l => l.loaded).map(l => l.id));
    const names = {L2: "livello 2", L3: "livello 3", L4: "livello 4", L7: "livello 7"};
    const all = t === "File" ? ["L3", "L4", "L7"] : null;  // i file si riconoscono solo con IP, porte e payload insieme
    const missing = all ? all.filter(x => !have.has(x)) : (["L2", "L3"].some(x => have.has(x)) ? [] : ["L2"]);
    if (missing.length) return lvBlocked(all
      ? `La scheda «File» senza Zeek usa i pacchetti e ha bisogno insieme dei livelli 3, 4 e 7. Mancano: ${missing.map(x => names[x]).join(", ")}. Caricali da «Livelli», oppure applica Zeek.`
      : `La scheda «${t}» senza Zeek usa i pacchetti: carica da «Livelli» ${t === "Riepilogo" ? "almeno il livello 2 o 3" : "il livello 3"}, oppure applica Zeek.`);
    return null;
  }
  if (LV_NEEDS_ZEEK.includes(t) && job.zeek !== "pronto") return lvBlocked(`La scheda «${t}» usa i log di Zeek: ${job.zeek === "in corso" ? "Zeek è ancora in esecuzione, attendi la fine." : "Zeek non è applicato (o è stato scartato: al riavvio dell'app vengono scartati livelli e strumenti non segnati «persistente»)."} Applicalo da «Livelli» (preimpostazione «completo» o «flussi»).`);
  if (LV_NEEDS_INDEX.includes(t)) {  // si decide da ciò che è davvero caricato, non dallo stato del job che può essere rimasto indietro
    const have = new Set((await api(`${lvApi(job.id)}/layers`)).levels.filter(l => l.loaded).map(l => l.id));
    if (have.size) return null;
  }
  if (LV_NEEDS_INDEX.includes(t)) return lvBlocked(`La scheda «${t}» usa i pacchetti: carica da «Livelli» almeno il livello necessario (L2 per il livello 2 e il Wi-Fi, L3/L4 per i pacchetti e il riepilogo).`);
  return null;
}

const lvMsg = () => { const p = el("p", {className: "lvmsg"}); return {node: p, set(t, bad = false) { p.textContent = t; p.className = "lvmsg" + (bad ? " warn" : ""); }}; };

// Controlla l'operazione in corso su QUALSIASI scheda: quando finisce, i dati (pacchetti, problemi, grafici, menu) si rileggono.
// Prima l'aggiornamento partiva solo se si restava sulla scheda «Livelli»: andando altrove si continuava a vedere il livello vecchio.
function lvWatch(id) {
  clearTimeout(lvState.timer);
  lvState.timer = setTimeout(async () => {
    if (state.job?.id !== id) return;
    try {
      const info = await api(`${lvApi(id)}/layers`);
      if (info.running?.status === "in corso") {
        if (state.tab === "Livelli") draw(); else lvWatch(id);
      } else await lvSettled(id, info.running);
    } catch (_) { lvWatch(id); }
  }, 1200);
}

async function lvSettled(id, running) {
  const key = `${id}|${running?.op}|${running?.ended}`;
  if (lvState.settled === key) return;  // già riletto
  lvState.settled = key;
  state.findings = null;
  state.seen = "";
  await poll(id).catch(() => {});  // rilegge il job, il menu e ridisegna la scheda in uso
}

// ---- scheda Livelli
async function lvLevelsPage() {
  const id = state.job.id;
  const info = await api(`${lvApi(id)}/layers`);
  lvState.info = info;
  if (info.running?.status === "in corso") lvWatch(id);
  else if (["finito", "errore", "annullata"].includes(info.running?.status)) lvSettled(id, info.running);
  const msg = lvMsg();
  const out = [];
  const m = info.memory, limit = m.limit || m.total || 1;
  const bar = el("div", {className: "track", title: "Memoria usata dall'app rispetto al tetto"}, el("i", {style: `width:${Math.min(100, 100 * m.rss / limit)}%;background:${m.rss > 0.8 * limit ? "#dc2626" : "#2563eb"}`}));
  out.push(el("div", {className: "card"}, el("h3", {textContent: "Memoria e dati"}),
    el("div", {className: "lvmem"}, el("b", {textContent: human(m.rss)}), el("span", {textContent: ` usati dall'app · tetto ${m.limit ? human(m.limit) : "non noto"}` + (m.total ? ` · PC ${human(m.total)}` : "")})), bar,
    el("small", {textContent: `Dati su disco di questa analisi: ${human(m.data_bytes)} (pcap ${human(info.pcap_bytes)}); «usati dall'app» è la RAM del processo, un'altra cosa: DuckDB legge i dati dal disco quando servono. Per tabella: ${Object.entries(m.tables || {}).map(([k, v]) => k + " " + human(v)).join(" · ")}. I livelli e gli strumenti non segnati «persistente» vengono scartati al prossimo avvio dell'app.`}),
    el("div", {className: "row2"}, btn("Esporta in Parquet", async () => {
      try { const r = await post(`${lvApi(id)}/layers/export`); msg.set(`Esportati ${r.files.length} file in ${r.folder}`); } catch (e) { msg.set(e.message, true); }
    }), el("small", {textContent: " per usarli con altri programmi (Grafana, Superset, Python…)"})), msg.node));
  if (info.running) {
    const r = info.running;
    out.push(el("div", {className: `card ${r.status === "errore" ? "lverr" : ""}`}, el("b", {textContent: r.status === "in corso" ? `In corso: ${r.op}… ${r.progress || 0}%` : r.status === "finito" ? `Finito: ${r.op}` : r.status === "annullata" ? `Annullata: ${r.op} (nessun dato modificato)` : `Errore: ${r.op}`}),
      ...(r.status === "in corso" ? [" ", btn("Annulla", async () => { try { await post(`${lvApi(id)}/cancel`); msg.set("Annullamento in corso: fermo i processi…"); } catch (e) { msg.set(e.message, true); } }, "danger")] : []),
      ...(r.error ? [el("p", {className: "warn", textContent: r.error})] : []),
      ...(r.status === "finito" && r.result?.secs != null ? [el("small", {textContent: ` ${r.result.secs} s`})] : [])));
  }
  const busy = info.running?.status === "in corso";
  const ask = async (levels) => {
    try {
      const est = await post(`${lvApi(id)}/layers/estimate`, {levels});
      const text = `Carico ${levels.join(", ")}: circa ${num(est.packets)} pacchetti, tempo stimato ${est.secs} s, spazio ${human(est.bytes)}.` +
        (est.over_limit ? `\n\nATTENZIONE: supera il tetto di memoria (${human(est.limit)}). Procedere comunque?` : "\n\nProcedere?");
      if (!confirm(text)) return;
      try { await post(`${lvApi(id)}/layers/load`, {levels, force: est.over_limit}); } catch (e) {
        if (/Memoria/.test(e.message) && confirm(e.message + "\n\nForzare il caricamento?")) await post(`${lvApi(id)}/layers/load`, {levels, force: true}); else throw e;
      }
      draw();
    } catch (e) { msg.set(e.message, true); }
  };
  out.push(el("h2", {textContent: "Livelli"}), el("p", {textContent: "Ogni livello legge tutti i pacchetti ma salva solo le sue colonne. Si caricano in qualsiasi ordine e da soli. Niente parte senza che tu lo chieda."}));
  const pick = lvState.selected;
  const cards = info.levels.map(l => {
    const cb = el("input", {type: "checkbox", checked: pick.has(l.id), disabled: busy || l.loaded, onchange: ev => ev.target.checked ? pick.add(l.id) : pick.delete(l.id)});
    const pers = el("input", {type: "checkbox", checked: l.persistent, disabled: !l.loaded, onchange: async ev => { await post(`${lvApi(id)}/layers/persist`, {names: [l.id], value: ev.target.checked}); }});
    return el("div", {className: `card lvlevel ${l.loaded ? "on" : ""}`}, el("label", {}, cb, " ", el("b", {textContent: l.label})), el("p", {textContent: l.what}),
      el("div", {textContent: l.loaded ? `✓ caricato · ${num(l.rows)} righe · ${lvSecs(l.secs)} · ~${human(l.est_bytes)}` : "non caricato", className: l.loaded ? "lvok" : "lvoff"}),
      ...(l.warning ? [el("small", {className: "warn", textContent: l.warning})] : []),
      el("div", {className: "row2"}, l.loaded ? btn("Scarica", async () => { try { await post(`${lvApi(id)}/layers/unload`, {levels: [l.id]}); state.findings = null; state.seen = ""; await poll(id); } catch (e) { msg.set(e.message, true); } }) : btn("Carica", () => ask([l.id]), "primary"),
        el("label", {className: "inline"}, pers, " persistente")), );
  });
  out.push(el("div", {className: "cards"}, ...cards));
  out.push(btn("Carica i livelli selezionati", () => { const l = [...pick]; if (l.length) ask(l); }), " ", btn("Carica L2, L3, L4", () => ask(["L2", "L3", "L4"])), " ", btn("Carica tutto", () => ask(["L2", "L3", "L4", "L7"])), " ",
    btn("Carica tutto + Zeek", async () => { try { await post(`/api/jobs/${id}/layers/load-all`); draw(); } catch (e) { msg.set(e.message, true); } }, "primary"));
  out.push(el("h2", {textContent: "Strumenti (opzionali)"}), el("p", {textContent: "Si applicano sopra ai livelli caricati, a tutto il file o a una parte. I loro risultati compaiono nei grafici, nelle regole e all'IA."}));
  out.push(el("div", {className: "cards"}, ...info.tools.map(t => lvToolCard(id, t, info, busy, msg))));
  if (info.not_run.length) out.push(el("h2", {textContent: "Regole non eseguite"}),
    el("div", {className: "card"}, el("p", {textContent: "Queste regole non hanno potuto girare perché mancano dati: «nessun problema» non vale per loro."}),
      ...info.not_run.map(n => el("div", {textContent: `• ${n.rule}: serve ${n.needs}`, title: n.detail || ""}))));
  out.push(el("h2", {textContent: "Dati disponibili (anche per l'IA)"}), el("div", {className: "card"},
    ...(info.catalog.length ? info.catalog.map(c => el("details", {}, el("summary", {textContent: `${c.table} · ${num(c.rows)} righe — ${c.doc}`}), el("small", {textContent: c.columns.join(", ")}))) : [el("p", {textContent: "Nessun dato caricato."})])));
  return out;
}

function lvToolCard(id, t, info, busy, msg) {
  const have = new Set(info.levels.filter(l => l.loaded).map(l => l.id));
  const missing = t.requires.filter(r => !have.has(r));
  const box = el("div", {className: `card lvtool ${t.status === "pronto" ? "on" : ""}`}, el("b", {textContent: t.label}), el("small", {textContent: `  costo: ${t.cost} · livelli: ${t.levels.join(", ")}`}), el("p", {textContent: t.what}));
  if (!t.available) box.append(el("p", {className: "warn", textContent: `Non disponibile: ${t.why}`}));
  const f = {};
  const field = (key, label, props = {}) => { const inp = el("input", {placeholder: label, title: label, ...props}); f[key] = inp; return inp; };
  const row = el("div", {className: "row2"});
  if (t.id === "zeek") {
    // senza il livello 7 i protocolli applicativi (http, dns, ssl, file…) non vanno decodificati: Zeek segue i livelli caricati
    const l7 = have.has("L7");
    f.preset = el("select", {title: "Preimpostazione"}, el("option", {value: "completo", textContent: "completo (tutti i protocolli)", disabled: !l7}), el("option", {value: "flussi", textContent: "solo flussi (L3/L4)"}));
    f.preset.value = l7 ? "completo" : "flussi";
    row.append(f.preset);
    if (!l7) box.append(el("small", {textContent: "Con L7 non caricato Zeek produce solo i log di connessione: carica L7 per http, dns, ssl, file."}));
  }
  row.append(field("host", "solo host (IP, richiede L3)", {size: 18}), field("start", "da (epoch)", {size: 12}), field("end", "a (epoch)", {size: 12}));
  if (t.id === "tshark") row.append(field("filter", "filtro tshark (es. http)", {size: 18}), field("limit", "righe max", {size: 8, value: "200000"}));
  box.append(row);
  const status = t.status === "pronto" ? `✓ applicato · ${num(t.rows)} righe · ${lvSecs(t.secs)}${t.scope && Object.values(t.scope).some(Boolean) ? " · su una parte" : ""}` : t.status === "in corso" ? "in corso…" : t.status === "errore" ? `errore: ${t.error}` : "non applicato";
  box.append(el("div", {textContent: status, className: t.status === "pronto" ? "lvok" : "lvoff"}));
  if (missing.length) box.append(el("small", {className: "warn", textContent: `Richiede prima il livello ${missing.join(", ")}`}));
  const pers = el("input", {type: "checkbox", checked: t.persistent, disabled: t.status !== "pronto", onchange: async ev => { await post(`${lvApi(id)}/layers/persist`, {names: [t.id], value: ev.target.checked}); }});
  box.append(el("div", {className: "row2"}, btn(t.status === "pronto" ? "Applica di nuovo" : "Applica", async () => {
    const scope = {};
    if (f.host.value.trim()) scope.host = f.host.value.trim();
    if (f.start.value.trim()) scope.start = Number(f.start.value);
    if (f.end.value.trim()) scope.end = Number(f.end.value);
    const body = {scope};
    if (f.preset) body.preset = f.preset.value;
    if (f.filter?.value.trim()) body.filter = f.filter.value.trim();
    if (f.limit?.value) body.limit = Number(f.limit.value);
    try { await post(`${lvApi(id)}/tools/${t.id}/run`, body); draw(); } catch (e) { msg.set(e.message, true); }
  }, "primary"), ...(t.status === "pronto" ? [btn("Rimuovi", async () => { try { await api(`${lvApi(id)}/tools/${t.id}`, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}}); draw(); } catch (e) { msg.set(e.message, true); } })] : []),
    el("label", {className: "inline"}, pers, " persistente")));
  const apply = box.querySelector(".btn.primary");
  if (apply) apply.disabled = busy || !t.available || missing.length > 0;
  return box;
}

// ---- grafici
const LVCOLORS = ["#2563eb", "#ea580c", "#16a34a", "#9333ea", "#ca8a04", "#0891b2", "#dc2626", "#64748b"];
function lvLine(data, height = 150) {
  const W = 640, H = height, pad = 26, names = Object.keys(data.series);
  const max = Math.max(1, ...names.flatMap(n => data.series[n]));
  const svg = sv("svg", {viewBox: `0 0 ${W} ${H}`, class: "lvline", role: "img"});
  const x = i => pad + (W - pad - 6) * i / (data.series[names[0]].length - 1 || 1), y = v => H - 16 - (H - 26) * v / max;
  svg.append(sv("line", {x1: pad, y1: H - 16, x2: W - 6, y2: H - 16, stroke: "#94a3b8"}), sv("text", {x: 2, y: 12, "font-size": 10}, num(max)), sv("text", {x: pad, y: H - 3, "font-size": 10}, lvTime(data.start)),
    sv("text", {x: W - 6, y: H - 3, "font-size": 10, "text-anchor": "end"}, lvTime(data.start + data.step * data.series[names[0]].length)));
  names.forEach((n, k) => {
    const pts = data.series[n].map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
    svg.append(sv("polyline", {points: pts, fill: "none", stroke: LVCOLORS[k % 8], "stroke-width": 2, "stroke-linejoin": "round"}, sv("title", {}, n)));
  });
  const legend = el("div", {className: "lvlegend"}, ...names.map((n, k) => el("span", {}, el("i", {style: `background:${LVCOLORS[k % 8]}`}), ` ${n}`)));
  return el("div", {}, svg, legend);
}
const lvTime = t => { try { return new Date(t * 1000).toISOString().slice(11, 19) + " UTC"; } catch { return ""; } };

function lvHeat(d) {
  if (!d.rows.length || !d.cols.length) return el("p", {textContent: "Nessun dato."});
  const max = Math.max(1, ...d.values.flat());
  const names = d.colnames || {};
  const t = el("table", {className: "lvheat"}, el("tr", {}, el("th", {textContent: `${d.rowlabel || ""} \\ ${d.collabel || ""}`}), ...d.cols.map(c => el("th", {textContent: String(names[c] || c).slice(0, 22), title: String(names[c] || c)}))));
  d.rows.forEach((r, i) => t.append(el("tr", {}, el("th", {textContent: r}), ...d.values[i].map(v => {
    const td = el("td", {textContent: v ? num(v) : "", title: String(v)});
    td.style.background = v ? `rgba(79,70,229,${0.12 + 0.88 * Math.sqrt(v / max)})` : "";
    td.style.color = v && v / max > 0.5 ? "#fff" : "";
    return td;
  }))));
  return el("div", {className: "lvscroll"}, t);
}

function lvTable(d) {
  if (!d.rows.length) return el("p", {textContent: "Nessun dato."});
  return el("div", {className: "lvscroll"}, el("table", {className: "lvtbl"}, el("tr", {}, ...d.columns.map(c => el("th", {textContent: c}))),
    ...d.rows.map(r => el("tr", {}, ...r.map(v => el("td", {textContent: String(v ?? "")}))))));
}

function lvChartCard(c) {
  const body = c.kind === "bars" ? el("div", {}, ...hbars(c.data.length ? c.data : [])) : c.kind === "donut" ? donut(c.data) :
    c.kind === "columns" ? columns(c.data.map(d => ({label: d.label, n: d.value}))) : c.kind === "line" ? lvLine(c.data) : c.kind === "heat" ? lvHeat(c.data) : lvTable(c.data);
  return el("div", {className: "card lvchart"}, el("h3", {textContent: c.title}), c.kind === "bars" && !c.data.length ? el("p", {textContent: "Nessun dato."}) : body, ...(c.note ? [el("small", {textContent: c.note})] : []));
}

async function lvChartsPage() {
  const id = state.job.id;
  const tabs = ["L2", "L3", "L4", "L7"];
  const loaded = new Set((await api(`${lvApi(id)}/layers/loaded`)).loaded);
  const strip = el("div", {className: "subtabs"}, ...tabs.map(t => el("button", {className: t === lvState.chart ? "active" : "", textContent: `${t}${loaded.has(t) ? " ✓" : ""}`, onclick: () => { lvState.chart = t; draw(); }})));
  const out = [strip];
  const res = await api(`${lvApi(id)}/charts/${lvState.chart}`);
  if (!res.charts.length) out.push(el("div", {className: "card"}, el("p", {textContent: res.message}), btn("Apri «Livelli»", () => { state.tab = "Livelli"; draw(); }, "primary")));
  else out.push(el("div", {className: "cards lvcharts"}, ...res.charts.map(lvChartCard)));
  try {  // le mappe che nella modalità completa stavano in «Livello 2» e «Rete»
    if (lvState.chart === "L2" && loaded.has("L2")) out.push(el("h2", {textContent: "Mappa dei dispositivi (MAC)"}), ...await layer2());
    if (lvState.chart === "L3" && loaded.has("L3")) out.push(el("h2", {textContent: "Mappa degli host (IP)"}), ...await lvNetMap(id));
  } catch (e) { out.push(el("p", {className: "lvmsg warn", textContent: e.message})); }
  return out;
}

// mappa degli host dai pacchetti (livello 3)
// Collegamenti principali di un host, ciascuno con il pulsante per leggerne i pacchetti.
function lvNeighbours(data, v) {
  const rows = data.edges.filter(e => e.source === v.id || e.target === v.id).sort((a, b) => b.conns - a.conns).slice(0, 10);
  if (!rows.length) return [];
  return [el("small", {textContent: "Collegamenti principali:"}), ...rows.map(e => {
    const other = e.source === v.id ? e.target : e.source;
    return el("div", {}, el("span", {textContent: `${other} · ${num(e.conns)} pacchetti · ${human(e.bytes)} `}),
      btn("Pacchetti", () => { state.pk = {page: 0, ip: v.id, peer: other}; go("Pacchetti"); }));
  })];
}
async function lvNetMap(id) {
  const data = await api(`${lvApi(id)}/network?limit=120`);
  if (!data.nodes.length) return [el("p", {textContent: "Nessun collegamento IP nei dati caricati."})];
  const graph = graphView(data.nodes, data.edges, {
    size: v => v.bytes, weight: e => e.bytes,
    color: v => v.severity ? SEVCOL[v.severity] : v.internal ? "#2563eb" : "#64748b",
    label: v => v.id, always: v => !!v.severity,
    edgeTitle: e => `${e.source} ↔ ${e.target} · ${num(e.conns)} pacchetti · ${human(e.bytes)}`,
    nodeTitle: v => `${v.id} · ${num(v.conns)} pacchetti`,
    panel: v => [el("h3", {textContent: v.id}), el("p", {textContent: `${v.internal ? "Indirizzo locale o privato" : "Indirizzo esterno"} · ${num(v.conns)} pacchetti · ${human(v.bytes)}`}),
      ...(v.severity ? [el("p", {}, el("span", {className: `sev ${v.severity}`, textContent: v.severity}), " ha almeno un problema")] : []),
      el("div", {className: "toolbar"}, btn("Tutti i pacchetti di questo host", () => { state.pk = {page: 0, ip: v.id}; go("Pacchetti"); })),
      ...lvNeighbours(data, v)],
    edgePanel: e => [el("h3", {textContent: `${e.source} ↔ ${e.target}`}), el("p", {textContent: `${num(e.conns)} pacchetti · ${human(e.bytes)}`}),
      el("div", {className: "toolbar"}, btn("Vedi i pacchetti", () => { state.pk = {page: 0, ip: e.source, peer: e.target}; go("Pacchetti"); }))],
  });
  return [el("small", {textContent: `Mostrati ${num(data.edges.length)} collegamenti su ${num(data.total)} coppie di indirizzi (conteggio in pacchetti).`}), graph];
}

// ---- pattern
const lvPatternStrip = () => el("div", {className: "subtabs"}, ...[["comportamenti", "Comportamenti e sequenze"], ["regole_comp", "Regole di comportamento"], ["risultati", "Cadenza e ripetizioni (avanzato)"]].map(([t, label]) =>
  el("button", {className: t === lvState.patternTab ? "active" : "", textContent: label, onclick: () => { lvState.patternTab = t; draw(); }})));
async function lvPatternsPage() {
  const id = state.job.id;
  if (lvState.patternTab === "comportamenti" || lvState.patternTab === "regole_comp") {
    bhState.tab = lvState.patternTab === "comportamenti" ? "linea" : "regole";
    return [lvPatternStrip(), ...await bhPage(false)];
  }
  const [res, rules] = await Promise.all([api(`${lvApi(id)}/patterns`), api(`${lvApi(id)}/patterns/rules`)]);
  const strip = lvPatternStrip();
  const out = [strip];
  out.push(el("p", {className: "note", textContent: "Pagina di supporto: cerca ripetizioni nei log (DNS, HTTP, TLS, flussi, payload) a cadenza regolare o condivise fra host. Le sequenze di azioni sono in «Comportamenti e sequenze»."}));
  if (res.message) out.push(el("p", {textContent: res.message}));
  const ran = res.patterns.filter(p => p.status === "eseguito"), skipped = res.patterns.filter(p => p.status !== "eseguito");
  if (ran.length && res.span) {
    const overlay = {};
    for (const p of ran) if (p.hits.length) overlay[p.title] = res.series[p.id];
    out.push(el("div", {className: "card"}, el("h3", {textContent: "Pattern nel tempo (sovrapposti)"}), Object.keys(overlay).length ? lvLine({start: res.span.start, step: res.span.step, series: overlay}, 200) : el("p", {textContent: "Nessun pattern ripetuto trovato nei dati caricati."}),
      el("small", {textContent: "Ogni linea è un pattern: quante occorrenze ripetute cadono in ciascun intervallo."})));
    if (res.heat.rows.length) out.push(el("div", {className: "card"}, el("h3", {textContent: "Host × pattern"}), lvHeat(res.heat)));
  }
  for (const p of ran) {
    const card = el("details", {className: `card lvpat ${p.hits.length ? p.severity : ""}`, open: false}, el("summary", {}, el("b", {textContent: p.title}), el("span", {className: "tag", textContent: p.hits.length ? `${p.total ?? p.hits.length} trovati` : "nessuno"}), ...(p.custom ? [el("span", {className: "tag", textContent: "mia"})] : [])),
      el("small", {textContent: p.meaning || ""}));
    if (p.hits.length) card.append(lvTable({columns: ["host", "verso", "chiave", "eventi", "periodo (s)", "regolarità (cv)", "primo", "ultimo"], rows: p.hits.slice(0, 100).map(h => [h.src, h.dst, h.key, h.n, h.period ?? "", h.cv ?? "", lvTime(h.first), lvTime(h.last)])}));
    out.push(card);
  }
  out.push(el("details", {className: "card report"}, el("summary", {textContent: "Regole di cadenza (aggiungi o modifica)"}), ...lvRulesEditor(id, rules)));
  if (skipped.length) out.push(el("h2", {textContent: "Pattern non eseguiti"}), el("div", {className: "card"}, el("p", {textContent: "Mancano i dati richiesti: non significa che non ci siano."}),
    ...skipped.map(p => el("div", {textContent: `• ${p.title}: ${p.status === "errore" ? p.error : `serve ${p.needs === "flows" ? "L3 e L4 (flussi)" : p.needs === "l7" ? "L7" : p.needs === "tshark_pkts" ? "tshark" : p.needs === "l3" ? "L3" : p.needs === "webhits" ? "L7 (attacchi web)" : "Zeek (" + p.needs + ")"}`}`}))));
  return out;
}

function lvRulesEditor(id, data) {
  const msg = lvMsg();
  const out = [el("div", {className: "card"}, el("h3", {textContent: "Regole incluse"}), ...data.builtin.map(b => el("div", {}, el("b", {textContent: b.title}), el("small", {textContent: ` — ${b.meaning}`}))))];
  const custom = data.custom.slice();
  const title = el("input", {placeholder: "Titolo", size: 28}), source = el("select", {}, ...Object.keys(data.sources).map(s => el("option", {value: s, textContent: s})));
  const key = el("select", {}), mode = el("select", {}, ...Object.entries(data.modes).map(([k, v]) => el("option", {value: k, textContent: k.replace("_", " "), title: v})));
  const syncKeys = () => key.replaceChildren(...data.sources[source.value].map(k => el("option", {value: k, textContent: k})));
  source.onchange = syncKeys; syncKeys();
  const n = (ph, v) => el("input", {type: "number", placeholder: ph, title: ph, value: v, style: "width:7em"});
  const events = n("eventi minimi", 8), cv = n("regolarità max (cv)", 0.25), hosts = n("host minimi", 3), match = el("input", {placeholder: "la chiave contiene… (opz.)", size: 20});
  const save = async rules => { try { await put(`${lvApi(id)}/patterns/rules`, {rules}); msg.set("Regole salvate."); draw(); } catch (e) { msg.set(e.message, true); } };
  out.push(el("div", {className: "card"}, el("h3", {textContent: "Aggiungi una regola"}),
    el("p", {textContent: "Scegli una fonte di dati, cosa guardare e come misurare la ripetizione. Niente SQL: solo i campi ammessi."}),
    el("div", {className: "row2"}, title, source, key, mode), el("div", {className: "row2"}, events, cv, hosts, match),
    el("small", {textContent: "regolare: stessi mittente/destinatario/chiave a intervalli costanti · piu host: la stessa chiave su molti host · raffica: ondate che si ripetono"}),
    el("div", {className: "row2"}, btn("Salva regola", () => save([...custom, {title: title.value || "Regola personale", source: source.value, key: key.value, mode: mode.value, min_events: +events.value, max_cv: +cv.value, min_hosts: +hosts.value, match: match.value}]), "primary")), msg.node));
  out.push(el("div", {className: "card"}, el("h3", {textContent: "Le mie regole"}), ...(custom.length ? custom.map(r => el("div", {className: "row2"}, el("b", {textContent: r.title}), el("small", {textContent: ` ${r.source} · ${r.key} · ${r.mode}`}),
    btn("Elimina", () => save(custom.filter(x => x.id !== r.id))))) : [el("p", {textContent: "Nessuna regola personale."})])));
  return out;
}

window.lvDraw = lvDraw;
