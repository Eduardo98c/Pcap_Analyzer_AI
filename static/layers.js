"use strict";
// Modalità «a livelli»: schede Livelli, Grafici e Pattern. Script classico che condivide i globali di app.js (el, btn, api, post, put, state, hbars, donut, columns, human, num, COLORS).
// Tutto il testo che arriva dalla cattura si scrive con textContent, mai con innerHTML.
const LV_TABS = ["Livelli", "Grafici", "Pattern", "Suricata"];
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
  const hub = HUB_INNER[state.tab] ? state.tab : null;  // «Rilevamenti» e «Dati»: la scheda interna decide quale pagina mostrare
  const r = await lvDrawCore(hub ? HUB_INNER[hub]() : state.tab);
  return r && hub ? [hubBar(hub), ...r] : r;
}
async function lvDrawCore(t) {
  const job = state.job;
  if (!state.findings && ["Livelli", "Grafici", "Pattern", "Suricata"].includes(t) && job.index === "pronto" && !lvState.fetching) {
    // il numero accanto a «Problemi» si aggiorna anche restando su queste schede (prima restava quello vecchio o spariva)
    lvState.fetching = true;
    api(`/api/jobs/${job.id}/findings`).then(f => { if (state.job?.id === job.id && !state.findings) { state.findings = f; menu(); } }).catch(() => {}).finally(() => { lvState.fetching = false; });
  }
  if (t === "Livelli") return lvLevelsPage();
  if (t === "Grafici") return lvChartsPage();
  if (t === "Pattern") return lvPatternsPage();
  if (t === "Suricata") return lvSuricataPage();
  if (t === "YARA") return yaraPage();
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
        if (state.tab === "Dati" && hubDataView() === "livelli") draw(); else lvWatch(id);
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
  if (t.id === "suricata") {
    const ri = t.rules_info || {};
    box.append(el("small", {className: ri.present ? "" : "warn", textContent: ri.present ? `Regole ET Open: ${num(ri.n)} · scaricate il ${when(ri.updated)}` : "Regole ET Open non ancora scaricate: al primo avvio le scarico io (serve internet solo per quel passaggio). Senza regole Suricata non genera allarmi."}));
    f.update_rules = el("input", {type: "checkbox"});
    box.append(el("label", {className: "inline"}, f.update_rules, " scarica/aggiorna le regole prima di avviare"));
  }
  if (t.id === "yara") box.append(el("small", {textContent: `Regole YARA attive: ${num(t.rules || 0)}. `}), btn("Scegli le regole (scheda YARA)", () => go("YARA")));
  else row.append(field("host", "solo host (IP, richiede L3)", {size: 18}), field("start", "da (epoch)", {size: 12}), field("end", "a (epoch)", {size: 12}));
  if (t.id === "tshark") row.append(field("filter", "filtro tshark (es. http)", {size: 18}), field("limit", "righe max", {size: 8, value: "200000"}));
  box.append(row);
  const status = t.status === "pronto" ? `✓ applicato · ${num(t.rows)} ${t.id === "suricata" ? "allarmi" : t.id === "yara" ? "riscontri" : "righe"} · ${lvSecs(t.secs)}${t.id === "suricata" && t.rules ? ` · ${num(t.rules)} regole` : ""}${t.scope && Object.values(t.scope).some(Boolean) ? " · su una parte" : ""}` : t.status === "in corso" ? "in corso…" : t.status === "errore" ? `errore: ${t.error}` : "non applicato";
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
    if (f.update_rules?.checked) body.update_rules = true;
    try { await post(`${lvApi(id)}/tools/${t.id}/run`, body); draw(); } catch (e) { msg.set(e.message, true); }
  }, "primary"), ...(t.status === "pronto" ? [btn("Rimuovi", async () => { try { await api(`${lvApi(id)}/tools/${t.id}`, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}}); draw(); } catch (e) { msg.set(e.message, true); } })] : []),
    el("label", {className: "inline"}, pers, " persistente")));
  const apply = box.querySelector(".btn.primary");
  if (apply) apply.disabled = busy || !t.available || missing.length > 0;
  return box;
}

// ---- grafici
const LVCOLORS = ["#2563eb", "#ea580c", "#16a34a", "#9333ea", "#ca8a04", "#0891b2", "#dc2626", "#8394b0"];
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
    color: v => v.severity ? SEVCOL[v.severity] : v.internal ? "#2563eb" : "#8394b0",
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


// ---- scheda «Suricata»: allarmi a firma per gravità, firma e coppia di host, con elenco filtrabile
const lvSuri = {tab: "allarmi", sig: "", ip: "", sev: 0, limit: 200};
const lvSuriR = {q: "", classtype: "", action: "", offset: 0, limit: 100};
const SURI_SEV = {1: ["alta", "#dc2626"], 2: ["media", "#ea580c"], 3: ["bassa", "#ca8a04"]};
async function lvSuriAlerts() {
  const id = state.job.id, q = new URLSearchParams({sig: lvSuri.sig, ip: lvSuri.ip, sev: lvSuri.sev, limit: lvSuri.limit});
  const d = await api(`${lvApi(id)}/suricata?${q}`);
  const out = [el("p", {className: "muted", textContent: "Allarmi a firma di Suricata (regole ET Open) sul traffico IP caricato. Sono segnalazioni da verificare, non prove: una firma può scattare su traffico lecito."})];
  if (!d.ready) {
    const why = d.status === "errore" ? `Suricata è finito in errore: ${d.error}` : d.status === "in corso" ? "Suricata è in esecuzione…"
      : "Suricata non è ancora stato applicato a questa analisi.";
    out.push(el("div", {className: "card"}, el("h3", {textContent: "Nessun risultato"}), el("p", {textContent: why}),
      el("p", {className: "muted", textContent: d.rules_info?.present ? `Regole ET Open pronte: ${num(d.rules_info.n)}.` : "Le regole ET Open si scaricano da sole al primo avvio (serve internet solo per quel passaggio)."}),
      btn("Apri «Livelli» per applicare Suricata", () => { state.tab = "Livelli"; draw(); }, "primary")));
    return out;
  }
  const sevName = n => (SURI_SEV[n] || ["?", "#8394b0"])[0];
  const badge = n => el("span", {textContent: sevName(n), style: `background:${(SURI_SEV[n] || ["", "#8394b0"])[1]};color:#fff;border-radius:8px;padding:1px 8px;font-size:12px`});
  const tbl = (heads, rows) => el("div", {className: "scroll", style: "max-height:380px"}, el("table", {}, el("thead", {}, el("tr", {}, ...heads.map(h => el("th", {textContent: h})))), el("tbody", {}, ...rows)));
  const filt = (k, v) => () => { lvSuri[k] = v; draw(); };
  out.push(el("div", {className: "cards"},
    el("div", {className: "card"}, el("h3", {textContent: `${num(d.total)} allarmi`}), el("p", {textContent: `${num(d.n_signatures)} firme · regole usate: ${num(d.rules || d.rules_info?.n || 0)} · ${lvSecs(d.secs)}${d.scope && Object.values(d.scope).some(Boolean) ? " · su una parte del file" : ""}`}),
      ...d.by_severity.map(x => el("div", {}, badge(x.severity), el("span", {textContent: ` ${num(x.n)}`}), " ", btn("filtra", filt("sev", x.severity))))),
    el("div", {className: "card"}, el("h3", {textContent: "Cosa farne"}), el("p", {textContent: "Clicca una firma o una coppia di host per filtrare l'elenco. «Chiedi all'IA» manda all'assistente le firme più gravi con i dati, perché le spieghi e dica cosa controllare."}),
      btn("Chiedi all'IA di commentarle", () => askAssistant("Commenta gli allarmi di Suricata di questa analisi: quali sono più credibili, quali probabili falsi positivi, e cosa controllare per ciascuno. Usa interroga_dati sulla tabella suricata_alerts."), "primary"))));
  if (lvSuri.sig || lvSuri.ip || lvSuri.sev) out.push(el("div", {className: "toolbar"}, el("span", {textContent: `Filtro: ${[lvSuri.sig && `firma «${lvSuri.sig}»`, lvSuri.ip && `host ${lvSuri.ip}`, lvSuri.sev && `gravità ${sevName(lvSuri.sev)}`].filter(Boolean).join(", ")} · ${num(d.filtered)} allarmi `}),
    btn("Azzera filtro", () => { lvSuri.sig = ""; lvSuri.ip = ""; lvSuri.sev = 0; draw(); })));
  out.push(el("h2", {textContent: "Firme"}), tbl(["Gravità", "Firma", "Categoria", "Allarmi", "Origini", "Bersagli", "Primo", "Ultimo", "Esempio", ""],
    d.signatures.map(x => el("tr", {}, el("td", {}, badge(x.severity)), el("td", {textContent: x.signature}), el("td", {textContent: x.category || ""}), el("td", {textContent: num(x.n)}),
      el("td", {textContent: num(x.sources)}), el("td", {textContent: num(x.targets)}), el("td", {textContent: x.first ? when(x.first) : ""}), el("td", {textContent: x.last ? when(x.last) : ""}),
      el("td", {textContent: `${x.src} → ${x.dst}${x.port ? ":" + x.port : ""}`}), el("td", {}, btn("Elenco", filt("sig", x.signature)))))));
  out.push(el("h2", {textContent: "Coppie di host"}), tbl(["Gravità", "Origine", "Bersaglio", "Allarmi", "Firme diverse", ""],
    d.pairs.map(x => el("tr", {}, el("td", {}, badge(x.severity)), el("td", {textContent: x.src}), el("td", {textContent: x.dst}), el("td", {textContent: num(x.n)}), el("td", {textContent: num(x.signatures)}),
      el("td", {}, btn("Elenco", filt("ip", x.src), ""), " ", btn("Pacchetti", () => { state.pk = {page: 0, ip: x.src, peer: x.dst}; go("Pacchetti"); }))))));
  out.push(el("h2", {textContent: `Elenco allarmi (${num(d.alerts.length)} di ${num(d.filtered)})`}), tbl(["Ora", "Gravità", "Origine", "Bersaglio", "Proto", "Applicazione", "Firma"],
    d.alerts.map(x => el("tr", {className: "click", title: "Clicca per i dettagli e per aprire il pacchetto che ha fatto scattare l'allarme", onclick: () => lvSuriDetail(x)}, el("td", {textContent: x.ts ? when(x.ts) : ""}), el("td", {}, badge(x.severity)), el("td", {textContent: `${x.src}${x.src_port ? ":" + x.src_port : ""}`}),
      el("td", {textContent: `${x.dst}${x.dst_port ? ":" + x.dst_port : ""}`}), el("td", {textContent: x.proto || ""}), el("td", {textContent: x.app_proto || ""}), el("td", {textContent: x.signature})))));
  if (d.filtered > d.alerts.length) out.push(btn("Mostra altri 500", () => { lvSuri.limit += 500; draw(); }));
  return out;
}


// Dettaglio di un allarme: campi di Suricata, regola e collegamento al pacchetto (e alla conversazione) che l'ha fatto scattare.
async function lvSuriDetail(x) {
  const pre = $("#detail pre"), tools = $("#detail-tools");
  pre.textContent = "Carico…";
  tools.replaceChildren();
  $("#detail").showModal();
  try {
    const d = await api(`${lvApi(state.job.id)}/suricata/alert/${x.id}`), a = d.alert, e = d.extra || {};
    const L = [`Allarme Suricata · SID ${a.sid ?? "?"}${a.rev != null ? ` rev ${a.rev}` : ""}`, "", a.signature || "", ""];
    const row = (k, v) => { if (v !== null && v !== undefined && v !== "") L.push(`${k.padEnd(18)}${v}`); };
    row("Ora (UTC)", a.ts ? when(a.ts) : "");
    row("Gravità", `${a.severity ?? "?"} (1 = alta, 3 = bassa)`);
    row("Azione", a.action);
    row("Categoria", a.category);
    row("Protocollo", [a.proto, a.app_proto].filter(Boolean).join(" / "));
    row("Origine", `${a.src_ip}${a.src_port != null ? ":" + a.src_port : ""}`);
    row("Bersaglio", `${a.dst_ip}${a.dst_port != null ? ":" + a.dst_port : ""}`);
    row("Flusso (Suricata)", a.flow_id);
    row("Direzione", e.direction);
    for (const k of ["http", "dns", "tls", "smtp", "ssh", "fileinfo", "flow", "metadata"]) if (e[k]) { L.push("", `— ${k} —`); for (const [kk, vv] of Object.entries(e[k])) row("  " + kk, typeof vv === "object" ? JSON.stringify(vv) : vv); }
    if (a.payload_text) L.push("", "— Contenuto che ha fatto scattare la regola —", a.payload_text);
    if (d.rule) L.push("", "— Regola —", d.rule);
    L.push("", d.frame != null ? `Pacchetto nel file: n. ${d.frame}${d.frame_exact ? "" : " (il più vicino per orario)"}.` : "Pacchetto non trovato nell'indice: carica i livelli 3 e 4 per poterlo aprire (puoi comunque vedere la conversazione).");
    pre.textContent = L.join("\n");
    const flow = {ip: d.packet_filter.ip, peer: d.packet_filter.peer, proto: d.packet_filter.proto || "", ...(d.packet_filter.port != null ? {port: d.packet_filter.port} : {})};
    tools.replaceChildren(el("div", {className: "toolbar"},
      ...(d.frame != null ? [btn(`Apri il pacchetto n. ${d.frame}`, () => showPacket(d.frame), "primary")] : []),
      btn("Conversazione (pacchetti)", () => { $("#detail").close(); state.pk = {page: 0, ...d.packet_filter}; go("Pacchetti"); }, d.frame != null ? "" : "primary"),
      btn("Tutti gli allarmi di questo host", () => { $("#detail").close(); lvSuri.sig = ""; lvSuri.sev = 0; lvSuri.ip = a.src_ip; draw(); }),
      btn("Segnala come problema", () => { $("#detail").close(); openProblemForm(flow); }),
      pin("Aggiungi l'allarme al fascicolo", "nota", `Suricata ${a.sid ?? ""}: ${a.signature || ""}`.slice(0, 120), () => L.join("\n").slice(0, 2500), "", [a.src_ip, a.dst_ip].filter(Boolean))));
  } catch (err) { pre.textContent = err.message; }
}

async function lvSuricataPage() {
  const strip = el("div", {className: "subtabs"}, ...[["allarmi", "Allarmi"], ["regole", "Regole (scarica, sfoglia, elimina)"]].map(([k, l]) =>
    el("button", {className: k === lvSuri.tab ? "active" : "", textContent: l, onclick: () => { lvSuri.tab = k; draw(); }})));
  return [strip, ...(lvSuri.tab === "regole" ? await lvSuriRules() : await lvSuriAlerts())];
}

// segue l'operazione in background sulle regole (download, ricostruzione) e ridisegna a fine lavoro
function lvSuriWatch(box, pre) {
  const tick = async () => {
    if (state.tab !== "Rilevamenti" || hubDetView() !== "suricata" || lvSuri.tab !== "regole") return;
    let o;
    try { o = await api("/api/suricata/op"); } catch (e) { return; }
    box.textContent = o.status === "in corso" ? `${o.what}… (${Math.round(Date.now() / 1000 - o.started)} s: la prima volta può richiedere qualche minuto)` : o.status === "errore" ? `Errore: ${o.error}` : o.status === "pronto" ? `${o.what}: fatto (${o.secs} s).` : "";
    box.className = o.status === "errore" ? "warn" : "note";
    if (o.log && pre) pre.textContent = o.log;
    if (o.status === "in corso") setTimeout(tick, 2000); else if (o.status === "pronto" && !box.dataset.done) { box.dataset.done = "1"; draw(); }
  };
  tick();
}

async function lvSuriRules() {
  const [src, rl] = await Promise.all([api("/api/suricata/sources"), api(`/api/suricata/rules?${new URLSearchParams(lvSuriR)}`)]);
  const out = [], msg = msgLine(), opBox = el("p", {className: "note"}), logBox = el("pre", {style: "max-height:160px;overflow:auto;font-size:12px"});
  const ri = src.rules_info, sel = new Set(src.items.filter(x => x.enabled).map(x => x.id)), busy = src.op.status === "in corso";
  const startOp = async (url, body) => { try { await post(url, body); opBox.dataset.done = ""; lvSuriWatch(opBox, logBox); } catch (e) { opBox.className = "warn"; opBox.textContent = e.message; } };
  out.push(el("div", {className: "card"}, el("h3", {textContent: ri.present ? `${num(ri.n)} regole attive` : "Nessuna regola scaricata"}),
    el("p", {textContent: ri.present ? `Ultimo aggiornamento: ${when(ri.updated).slice(0, 16)} UTC · eliminate da te: ${num(rl.deleted)} (restano fuori anche dopo gli aggiornamenti).` : "Scegli le fonti qui sotto e premi «Scarica / aggiorna le selezionate»: serve internet solo per questo passaggio. L'analisi vera gira sempre senza rete."}),
    src.docker ? "" : el("p", {className: "warn", textContent: "Docker non risponde: serve Docker Desktop acceso per scaricare le regole."}),
    src.applied ? el("small", {textContent: `Fonti dell'ultimo scaricamento: ${[...(src.applied.enabled || []), ...(src.applied.custom || [])].join(", ")}${src.applied.offline ? " (ricostruite dalla cache)" : ""}`}) : ""));
  // fonti
  const boxes = new Map();
  const rows = src.items.map(x => { const b = el("input", {type: "checkbox", checked: sel.has(x.id)}); boxes.set(x.id, b);
    return el("tr", {}, el("td", {}, b), el("td", {}, el("b", {textContent: x.id}), el("br"), el("small", {textContent: x.vendor})), el("td", {textContent: x.summary}), el("td", {textContent: x.license})); });
  const chosen = () => [...boxes].filter(([, b]) => b.checked).map(([k]) => k);
  const cname = el("input", {placeholder: "nome (es. mia-fonte)", size: 16}), curl = el("input", {placeholder: "https://…/regole.rules o .tar.gz", size: 40});
  out.push(el("div", {className: "card"}, el("h3", {textContent: "Fonti di regole"}),
    el("p", {textContent: `Elenco: ${src.catalog_source}${src.catalog_at ? " · " + when(src.catalog_at).slice(0, 10) : ""}. Spunta quelle che vuoi: «Scarica» le installa e le unisce; togliere la spunta e riapplicare le toglie (anche senza internet, dalla cache). Più fonti = più allarmi e più falsi positivi.`}),
    el("div", {className: "scroll", style: "max-height:340px"}, el("table", {}, el("thead", {}, el("tr", {}, ...["", "Fonte", "Cosa contiene", "Licenza"].map(h => el("th", {textContent: h})))), el("tbody", {}, ...rows))),
    ...(src.custom.length ? [el("div", {}, el("b", {textContent: "Fonti personalizzate: "}), ...src.custom.map(c => el("span", {}, el("code", {textContent: `${c.name} → ${c.url}`}), " ",
      btn("Rimuovi", () => startOp("/api/suricata/sources/apply", {enabled: chosen(), custom: src.custom.filter(x => x.name !== c.name), offline: true})), " ")))] : []),
    el("div", {className: "toolbar"}, btn("Scarica / aggiorna le selezionate", () => startOp("/api/suricata/sources/apply", {enabled: chosen(), custom: src.custom}), "primary"),
      btn("Ricostruisci dalla cache (senza internet)", () => startOp("/api/suricata/sources/apply", {enabled: chosen(), custom: src.custom, offline: true})),
      btn("Aggiorna l'elenco delle fonti", () => startOp("/api/suricata/sources/refresh"))),
    el("div", {className: "toolbar"}, el("label", {textContent: "Fonte personalizzata (URL): "}), cname, curl, btn("Aggiungi e scarica", () => {
      if (!cname.value.trim() || !curl.value.trim()) { opBox.className = "warn"; opBox.textContent = "Scrivi nome e indirizzo"; return; }
      startOp("/api/suricata/sources/apply", {enabled: chosen(), custom: [...src.custom, {name: cname.value.trim(), url: curl.value.trim()}]});
    })), opBox, logBox));
  if (busy) lvSuriWatch(opBox, logBox);
  // elenco e eliminazione
  if (ri.present) {
    const q = el("input", {type: "search", placeholder: "testo, SID o classtype", value: lvSuriR.q, size: 28});
    const cls = el("select", {}, el("option", {value: "", textContent: "tutte le categorie"}), ...rl.classtypes.map(([c, n]) => el("option", {value: c, textContent: `${c} (${num(n)})`, selected: c === lvSuriR.classtype})));
    const act = el("select", {}, ...[["", "ogni azione"], ["alert", "alert"], ["drop", "drop"]].map(([v, t]) => el("option", {value: v, textContent: t, selected: v === lvSuriR.action})));
    const go1 = () => { lvSuriR.q = q.value.trim(); lvSuriR.classtype = cls.value; lvSuriR.action = act.value; lvSuriR.offset = 0; draw(); };
    q.onkeydown = ev => { if (ev.key === "Enter") go1(); };
    const filtered = lvSuriR.q || lvSuriR.classtype || lvSuriR.action;
    const del = async (body, what) => { if (!confirm(`${what}\n\nLe regole eliminate restano fuori anche dopo i prossimi aggiornamenti (puoi ripristinarle).`)) return; await msg.run(() => post("/api/suricata/rules/delete", body), r => `${num(r.removed)} regole eliminate.`); draw(); };
    const tr = rl.items.map(r => el("tr", {title: r.rule}, el("td", {textContent: r.sid}), el("td", {textContent: r.action}), el("td", {textContent: r.proto}), el("td", {textContent: r.classtype}), el("td", {textContent: r.msg}),
      el("td", {}, btn("Elimina", () => del({sids: [r.sid]}, `Eliminare la regola ${r.sid}?\n${r.msg}`)))));
    out.push(el("div", {className: "card"}, el("h3", {textContent: `Regole (${num(rl.filtered)}${filtered ? " col filtro" : ""} su ${num(rl.total)})`}),
      el("div", {className: "toolbar"}, q, cls, act, btn("Cerca", go1, "primary"), btn("Azzera", () => { Object.assign(lvSuriR, {q: "", classtype: "", action: "", offset: 0}); draw(); }),
        ...(filtered && rl.filtered ? [btn(`Elimina le ${num(rl.filtered)} regole del filtro`, () => del({filter: {q: lvSuriR.q, classtype: lvSuriR.classtype, action: lvSuriR.action}}, `Eliminare TUTTE le ${num(rl.filtered)} regole che corrispondono al filtro?`))] : []),
        ...(rl.deleted ? [btn(`Ripristina le ${num(rl.deleted)} eliminate`, () => startOp("/api/suricata/rules/restore"))] : [])),
      el("div", {className: "scroll", style: "max-height:460px"}, el("table", {}, el("thead", {}, el("tr", {}, ...["SID", "Azione", "Proto", "Categoria", "Messaggio", ""].map(h => el("th", {textContent: h})))), el("tbody", {}, ...tr))),
      el("div", {className: "toolbar"}, btn("← Precedenti", () => { lvSuriR.offset = Math.max(0, lvSuriR.offset - lvSuriR.limit); draw(); }), el("span", {textContent: ` ${num(rl.offset + 1)}–${num(rl.offset + rl.items.length)} `}),
        btn("Successive →", () => { if (rl.offset + rl.items.length < rl.filtered) { lvSuriR.offset += lvSuriR.limit; draw(); } })),
      el("small", {textContent: "Passa il mouse su una riga per leggere la regola intera."}), msg));
  }
  return out;
}
