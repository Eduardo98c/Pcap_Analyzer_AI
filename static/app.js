"use strict";
// I dati del PCAP sono ostili: si scrivono solo con textContent, mai innerHTML.
const $ = s => document.querySelector(s);
const el = (tag, props = {}, ...kids) => {
  const n = Object.assign(document.createElement(tag), props);
  n.append(...kids);
  return n;
};
const num = n => Number(n || 0).toLocaleString("it-IT");
const api = async (url, opts) => {
  const r = await fetch(url, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.detail || r.statusText);
  return body;
};
const SEV = ["critica", "alta", "media", "bassa"];
const MENU = [["Analisi", ["Riepilogo", "Problemi", "Fascicolo"]],
  ["Traffico", ["Rete", "Host", "Livello 2", "Wi-Fi", "Flussi", "Log Zeek", "Pacchetti"]],
  ["Strumenti", ["Assistente IA", "Report", "Perimetro"]]];
const freshLog = (table = "zeek_conn", q = "") => ({table, q, page: 0, sort: "", desc: false, dir: ""});
const state = {job: null, tab: "Riepilogo", log: freshLog(), pk: {page: 0}, timer: null, seen: "", render: 0,
               findings: null, filter: "", chats: {}, draft: "", net: {limit: 100, problems: false, host: ""}, host: {ip: "", types: [], desc: false, offset: 0}, status: "attivi", caseIp: ""};
// Memoria dei campi: ciò che si scrive resta anche cambiando scheda o ricaricando la pagina (per analisi).
const inputsKey = () => `pcap-inputs:${state.job?.id || ""}`;
const inputs = () => {
  if (!state.inputs || state.inputsJob !== state.job?.id) {
    state.inputsJob = state.job?.id;
    try { state.inputs = JSON.parse(localStorage.getItem(inputsKey()) || "{}"); } catch { state.inputs = {}; }
  }
  return state.inputs;
};
const persistInputs = () => { try { localStorage.setItem(inputsKey(), JSON.stringify(state.inputs)); } catch { /* spazio non disponibile: resta in memoria */ } };
const keep = (key, node, override = false) => {
  const store = inputs(), prop = node.type === "checkbox" ? "checked" : "value";
  if (override) store[key] = node[prop];
  else if (store[key] !== undefined && (prop === "checked" || node.tagName !== "SELECT" || [...node.options].some(o => o.value === store[key]))) node[prop] = store[key];
  const save = () => { store[key] = node[prop]; persistInputs(); };
  node.addEventListener("input", save);
  node.addEventListener("change", save);
  return node;
};
const forget = prefix => {
  const store = inputs();
  for (const k of Object.keys(store)) if (k.startsWith(prefix)) delete store[k];
  persistInputs();
};
const btn = (text, onclick, cls = "") => el("button", {textContent: text, onclick, className: `btn ${cls}`, type: "button"});
const pin = (label, kind, title, text, ref = "", ips = []) => {
  const b = btn(label, async () => {
    b.disabled = true;
    try {
      await post(`/api/jobs/${state.job.id}/case/evidence`, {kind, title, text: typeof text === "function" ? text() : text, ref, ips});
      b.textContent = "Aggiunto al fascicolo ✓";
    } catch (e) { b.disabled = false; alert(e.message); }
  });
  return b;
};
const savedModelName = () => { try { return localStorage.getItem("model") || ""; } catch { return ""; } };

async function sendChat(text, focus = "") {
  const id = state.job.id, history = state.chats[id] ||= [];
  if (state.busy === id) return alert("Attendi la risposta precedente");
  history.push({role: "user", content: text, focus});
  state.draft = "";
  state.busy = id;
  draw();
  try {
    const r = await post(`/api/jobs/${id}/chat`, {model: savedModelName(), focus,
      messages: history.map(m => ({role: m.role, content: m.content}))});
    history.push({role: "assistant", content: r.answer, queries: r.queries});
  } catch (e) { history.pop(); alert(e.message); }
  state.busy = null;
  if (state.job.id === id && state.tab === "Assistente IA") {
    await draw();
    const msgs = document.querySelectorAll("#view .msg");
    if (msgs.length) msgs[msgs.length - 1].scrollIntoView({block: "center"});
  }
}

const go = tab => { state.tab = tab; draw(); };
const post = (url, body) => api(url, {method: "POST", headers: {"x-pcap-analyzer": "1", "Content-Type": "application/json"}, body: JSON.stringify(body || {})});

async function refreshList() {
  const jobs = await api("/api/jobs");
  $("#jobs").replaceChildren(...jobs.map(j => el("li", {},
    el("button", {textContent: j.name, title: j.name, className: state.job?.id === j.id ? "active" : "", onclick: () => openJob(j.id)}),
    el("button", {textContent: "✕", title: "Elimina analisi", disabled: j.status === "in corso", onclick: async () => {
      if (!confirm("Eliminare l'analisi e il PCAP copiato?")) return;
      await api(`/api/jobs/${j.id}`, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}});
      if (state.job?.id === j.id) location.reload(); else refreshList();
    }}))));
}

async function openJob(id) {
  clearTimeout(state.timer);
  Object.assign(state, {job: {id}, tab: "Riepilogo", seen: "", pk: {page: 0}, log: freshLog(), findings: null, filter: "", draft: "", net: {limit: 100, problems: false, host: ""}, host: {ip: "", types: [], desc: false, offset: 0}, status: "attivi", caseIp: "", problemDraft: null});
  await poll(id);
  refreshList();
}

async function poll(id) {
  const job = await api(`/api/jobs/${id}`);
  if (state.job.id !== id) return;
  state.job = job;
  $("#title").textContent = job.name;
  $("#sub").textContent = `${(job.size / 1e6).toFixed(1)} MB` + (job.packets ? ` · ${num(job.packets)} pacchetti` : "");
  const chip = (label, v, extra = "") => el("span", {className: `chip ${v || ""}`, textContent: `${label}: ${v || "in attesa"}${extra}`});
  const secs = s => s ? ` (${s.toFixed(0)} s)` : "";
  $("#status").replaceChildren(
    chip("Zeek", job.zeek, secs(job.zeek_s) + ((job.zeek_info || {}).parts > 1 ? ` · ${job.zeek_info.parts} parti` : "")+ ((job.zeek_info || {}).fallback ? " · parallelo non riuscito, usato Zeek singolo" : "")),
    chip("Pacchetti", job.index, job.index === "in corso" ? ` ${job.progress || 0}%` : secs(job.index_s)),
    ...(job.warnings || []).map(w => el("div", {className: "warn", textContent: w})));
  const ready = `${job.zeek}|${job.index}`;
  if (ready !== state.seen) { state.seen = ready; state.findings = null; draw(); }
  if (job.status === "in corso") state.timer = setTimeout(() => poll(id).catch(showError), 1500);
  else refreshList();
}

const showError = e => $("#view").replaceChildren(el("p", {className: "warn", textContent: e.message}));

function menu() {
  const total = state.findings?.items.filter(f => !(((f.triage || {}).status === "falso_positivo") || (!(f.triage || {}).status && f.trusted))).length;
  const wifi = state.job?.index_info?.wifi_frames;
  $("#menu").replaceChildren(...MENU.flatMap(([group, tabs]) => [el("h4", {textContent: group}),
    ...tabs.filter(t => t !== "Wi-Fi" || wifi).map(t => el("button", {className: t === state.tab ? "active" : "",
      onclick: () => { if (t === "Flussi") state.log = freshLog(); go(t); }},
      el("span", {textContent: t}), el("span", {className: "count", textContent: t === "Problemi" && total != null ? total : t === "Wi-Fi" ? num(wifi) : ""})))]));
}

async function draw() {
  const ticket = ++state.render;
  menu();
  const need = state.tab === "Perimetro" ? "pronto" : ["Pacchetti", "Livello 2", "Wi-Fi"].includes(state.tab) ? state.job.index : state.job.zeek;
  if (need !== "pronto") return $("#view").replaceChildren(el("p", {textContent: need === "errore" ? "Questa fase è fallita: vedi gli avvisi." : "Analisi in corso: la sezione compare appena pronta."}));
  try {
    if (!state.findings && state.tab !== "Perimetro") {
      const id = state.job.id, found = await api(`/api/jobs/${id}/findings`);
      if (state.job.id !== id) return;
      state.findings = found;
      menu();
    }
    const pages = {"Riepilogo": summary, "Problemi": problems, "Flussi": logs, "Log Zeek": logs, "Pacchetti": packets, "Rete": network, "Fascicolo": caseView, "Host": hostView, "Livello 2": layer2, "Wi-Fi": wifiView, "Assistente IA": assistant, "Report": reports, "Perimetro": perimeter};
    const nodes = await pages[state.tab]();
    if (ticket === state.render) $("#view").replaceChildren(...nodes);
  } catch (e) { if (ticket === state.render) showError(e); }
}

const excluded = f => { const st = (f.triage || {}).status; return st === "falso_positivo" || (!st && !!f.trusted); };
const TRIAGE = {confermato: "Confermato", falso_positivo: "Falso positivo", da_verificare: "Da verificare"};

async function saveTriage(f, status, note) {
  const r = await api(`/api/jobs/${state.job.id}/triage/${f.key}`, {method: "PUT",
    headers: {"x-pcap-analyzer": "1", "content-type": "application/json"}, body: JSON.stringify({status, note})});
  f.triage = r.triage;
  state.findings = await api(`/api/jobs/${state.job.id}/findings`);
  return r;
}

function triageBox(f) {
  const t = f.triage || {};
  const pick = el("select", {}, el("option", {value: "", textContent: "Da valutare"}),
    ...Object.entries(TRIAGE).map(([k, v]) => el("option", {value: k, textContent: v, selected: t.status === k})));
  const note = keep(`triage.${f.key}`, el("textarea", {value: t.note || "", placeholder: "Nota (visibile nel PDF)", rows: 2, maxLength: 2000}));
  const msg = el("small", {});
  const save = btn("Salva valutazione", async () => {
    try { await saveTriage(f, pick.value, note.value); msg.textContent = "Salvato"; draw(); } catch (e) { msg.textContent = e.message; }
  });
  const same = el("input", {type: "checkbox", checked: true});
  const similar = btn("Applica a tutti i simili", async () => {
    try {
      const r = await api(`/api/jobs/${state.job.id}/triage-similar`, {method: "POST",
        headers: {"x-pcap-analyzer": "1", "content-type": "application/json"},
        body: JSON.stringify({key: f.key, status: pick.value, note: note.value, same_source: same.checked})});
      state.findings = await api(`/api/jobs/${state.job.id}/findings`);
      msg.textContent = `Applicato a ${r.changed} problemi di tipo «${r.kind}»`; draw();
    } catch (e) { msg.textContent = e.message; }
  });
  const scope = el("select", {title: "A chi si applica la regola"},
    el("option", {value: "tipo", textContent: "tutti i problemi di questo tipo"}),
    ...(f.src ? [el("option", {value: "sorgente", textContent: `solo da ${f.src}`}), el("option", {value: "rete", textContent: `da tutta la sua rete (/24)`})] : []));
  const rule = btn("Salva come regola", async () => {
    if (!pick.value) { msg.textContent = "Scegli prima uno stato"; return; }
    try {
      const r = await api(`/api/jobs/${state.job.id}/rule`, {method: "POST", headers: {"x-pcap-analyzer": "1", "content-type": "application/json"},
        body: JSON.stringify({key: f.key, scope: scope.value, status: pick.value, note: note.value})});
      state.findings = await api(`/api/jobs/${state.job.id}/findings`);
      msg.textContent = `Regola salvata (${r.kind}${r.src ? " da " + r.src : ""}): vale anche per le prossime analisi`; draw();
    } catch (e) { msg.textContent = e.message; }
  });
  return el("div", {className: "triage"}, el("b", {textContent: "Valutazione: "}), pick, note, save,
    el("span", {className: "similar"}, similar, el("label", {}, same, " solo stessa sorgente")),
    el("span", {className: "similar"}, rule, scope),
    ...(t.rule ? [el("small", {textContent: "Valutazione data da una regola di gruppo (la trovi in Perimetro): salvandola qui la sostituisci per questo problema."})] : []), msg);
}

const hostBtn = ip => ip ? btn(`Host ${ip}`, () => openHost(ip)) : null;

function problemCard(f) {
  const st = (f.triage || {}).status;
  const trusted = !st && f.trusted;
  const card = el("details", {className: `${f.severity}${st ? " t-" + st : trusted ? " t-falso_positivo" : ""}`},
    el("summary", {}, el("span", {className: "sev", textContent: f.severity}), el("b", {textContent: f.title}),
      ...(st ? [el("span", {className: `tag t-${st}`, textContent: TRIAGE[st]})] : f.triage ? [el("span", {className: "tag", textContent: "Nota"})] : []),
      ...(trusted ? [el("span", {className: "tag t-falso_positivo", textContent: "Host fidato"})] : []),
      ...(f.manual ? [el("span", {className: "tag", textContent: f.origin === "ia" ? "Manuale (bozza IA)" : "Manuale"})] : []),
      el("span", {className: "who", textContent: [f.src, f.dst].filter(Boolean).join(" → ")})),
    el("p", {textContent: f.meaning}),
    el("p", {}, el("b", {textContent: "Cosa fare: "}), f.action),
    ...(f.triage && f.triage.note ? [el("p", {className: "note", textContent: "Nota: " + f.triage.note})] : []),
    el("small", {textContent: `${f.id} · ${f.category} · dal ${when(f.first)} al ${when(f.last)} UTC`}),
    el("div", {className: "toolbar"},
      ...(f.uids.length || (f.packet_filter?.ip && f.packet_filter?.peer) ? [btn("Analizza payload", () => showPayload(f.id), "primary")] : []),
      btn("Vedi le evidenze", () => {
        if (f.table === "packets") { state.pk = {page: 0, ...f.packet_filter}; go("Pacchetti"); }
        else { state.log = freshLog(f.table, f.search); go("Log Zeek"); }
      }),
      btn("Chiedi all'IA", () => {
        state.tab = "Assistente IA";
        sendChat(`Analizza il problema ${f.id}: ${f.title}. Cosa è successo, quanto è plausibile un falso positivo e cosa verificare?`, f.id);
      }),
      ...[hostBtn(f.src), f.dst !== f.src ? hostBtn(f.dst) : null].filter(Boolean),
      ...(f.manual ? [btn("Elimina problema manuale", async () => {
        if (!confirm(`Eliminare ${f.id}?`)) return;
        await api(`/api/jobs/${state.job.id}/problems/${f.id}`, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}});
        state.findings = await api(`/api/jobs/${state.job.id}/findings`); draw();
      })] : [])),
    triageBox(f));
  return card;
}

const COLORS = ["#2563eb", "#ea580c", "#16a34a", "#9333ea", "#0891b2", "#db2777", "#a16207", "#64748b"];
const SEVCOL = {critica: "#b3002d", alta: "#d9480f", media: "#a87b00", bassa: "#2b6cb0"};
const human = n => { n = Number(n || 0); let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return `${n.toFixed(i ? 1 : 0)} ${["B", "KB", "MB", "GB", "TB"][i]}`; };
const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

function hbars(items, fmt = num) {
  const max = Math.max(...items.map(i => i.value), 1);
  return items.map(i => {
    const row = el("div", {className: "bar"}, el("span", {textContent: i.label}), el("span", {textContent: fmt(i.value)}));
    row.style.background = `linear-gradient(90deg,#2563eb22 ${100 * i.value / max}%,transparent 0)`;
    return row;
  });
}

function donut(items, fmt = num) {
  const total = items.reduce((a, i) => a + i.value, 0) || 1;
  let acc = 0;
  const stops = items.map((i, k) => { const from = acc; acc += 100 * i.value / total; return `${COLORS[k % 8]} ${from}% ${acc}%`; });
  const ring = el("div", {className: "donut", title: items.map(i => `${i.label}: ${fmt(i.value)}`).join("\n")});
  ring.style.background = `conic-gradient(${stops.join(",")})`;
  return el("div", {className: "donutbox"}, ring, el("div", {style: "flex:1;min-width:150px"}, ...items.map((i, k) => {
    const dot = el("i", {className: "dot"});
    dot.style.background = COLORS[k % 8];
    return el("div", {className: "legend"}, dot, el("span", {textContent: i.label}), el("span", {textContent: `${(100 * i.value / total).toFixed(1)}%`}));
  })));
}

function columns(items) {
  const max = Math.max(...items.map(i => i.n), 1);
  return el("div", {className: "cols"}, ...items.map(i => {
    const bar = el("i", {title: `${i.label}: ${num(i.n)}`});
    bar.style.height = `${88 * i.n / max}%`;
    return el("div", {}, el("span", {textContent: i.n ? num(i.n) : ""}), bar, el("span", {textContent: i.label}));
  }));
}

function timelineCard(tl, items) {
  const card = el("div", {className: "card"}), view = el("div");
  const step = Math.max((tl.end - tl.start) / 60, 1);
  const marks = Array.from({length: 60}, () => ({sev: 4, titles: []}));
  for (const f of items) {
    const first = f.first, last = f.last ?? f.first;
    if (first == null || last < tl.start || first > tl.end + step) continue;
    for (let i = clamp(Math.floor((first - tl.start) / step), 0, 59); i <= clamp(Math.floor((last - tl.start) / step), 0, 59); i++) {
      marks[i].sev = Math.min(marks[i].sev, SEV.indexOf(f.severity));
      if (marks[i].titles.length < 3) marks[i].titles.push(`${f.id} ${f.title}`);
    }
  }
  let mode = tl.bytes ? "bytes" : "values";
  const paint = () => {
    const values = tl[mode], max = Math.max(...values, 1);
    const bars = el("div", {className: "timeline"}, ...values.map((v, i) => {
      const b = el("i", {title: `${when(tl.start + i * step)} · ${mode === "bytes" ? human(v) : num(v)}`});
      b.style.height = `${100 * v / max}%`;
      return b;
    }));
    const strip = el("div", {className: "markers"}, ...marks.map(m => {
      const c = el("i", {title: m.titles.join("\n")});
      if (m.sev < 4) c.style.background = SEVCOL[SEV[m.sev]];
      return c;
    }));
    const toggle = tl.bytes ? el("div", {className: "toolbar"}, btn("Connessioni", () => { mode = "values"; paint(); }, mode === "values" ? "primary" : ""),
      btn("Byte", () => { mode = "bytes"; paint(); }, mode === "bytes" ? "primary" : "")) : "";
    view.replaceChildren(toggle, bars, strip, el("small", {textContent: `${when(tl.start)} → ${when(tl.end)} UTC · sotto le barre: periodi con problemi (colore = gravità peggiore)`}));
  };
  paint();
  card.append(view);
  return card;
}

async function summary() {
  const id = state.job.id, f = state.findings;
  const [o, c] = await Promise.all([api(`/api/jobs/${id}/overview`), api(`/api/jobs/${id}/charts`)]);
  const kpis = el("div", {className: "kpis"}, ...SEV.map(s => el("button", {className: `kpi ${s}`,
    onclick: () => { state.filter = s; go("Problemi"); }}, el("b", {textContent: f.counts[s]}), `Gravità ${s}`)));
  const list = key => el("div", {className: "card"}, el("h3", {textContent: {sources: "Sorgenti più attive", destinations: "Destinazioni", ports: "Porte di destinazione"}[key]}),
    ...hbars((o[key] || []).map(r => ({label: String(r.value), value: r.n}))));
  const out = [kpis, el("h2", {textContent: "Da guardare per primi"}),
    ...(f.items.length ? f.items.slice(0, 5).map(problemCard) : [el("p", {textContent: "Nessuna regola ha segnalato problemi. Non significa che il traffico sia sicuro."})])];
  if (f.items.length > 5) out.push(btn(`Tutti i ${f.items.length} problemi`, () => { state.filter = ""; go("Problemi"); }));
  if (o.timeline) out.push(el("h2", {textContent: "Traffico nel tempo"}), timelineCard(o.timeline, f.items));
  const cards = [];
  if (c.hosts.length) {
    const max = Math.max(...c.hosts.map(h => Number(h.sent) + Number(h.received)), 1);
    cards.push(el("div", {className: "card"}, el("h3", {textContent: "Host con più traffico (byte)"}),
      ...c.hosts.map(h => {
        const sent = Number(h.sent), recv = Number(h.received);
        const a = el("i", {title: `inviati ${human(sent)}`}), b = el("i", {title: `ricevuti ${human(recv)}`});
        a.style.cssText = `width:${100 * sent / max}%;background:#2563eb`;
        b.style.cssText = `width:${100 * recv / max}%;background:#ea580c`;
        return el("div", {className: "hostbar"}, el("div", {}, el("span", {textContent: h.host}), el("span", {textContent: human(sent + recv)})), el("div", {className: "track"}, a, b));
      }), el("small", {textContent: "blu = inviati dall'host, arancione = ricevuti"})));
  }
  if (c.services.length) cards.push(el("div", {className: "card"}, el("h3", {textContent: "Servizi (connessioni)"}), donut(c.services.map(r => ({label: r.label, value: r.conns})))));
  if (c.services.length && c.bytes) cards.push(el("div", {className: "card"}, el("h3", {textContent: "Servizi (byte)"}),
    donut(c.services.map(r => ({label: r.label, value: Number(r.bytes)})).filter(r => r.value > 0).sort((x, y) => y.value - x.value), human)));
  if (c.protocols.length) cards.push(el("div", {className: "card"}, el("h3", {textContent: "Protocolli di trasporto"}), donut(c.protocols.map(r => ({label: r.label, value: r.conns})))));
  if (c.durations.length) cards.push(el("div", {className: "card"}, el("h3", {textContent: "Durata delle connessioni"}), columns(c.durations)));
  if (c.sizes.length) cards.push(el("div", {className: "card"}, el("h3", {textContent: "Byte per connessione"}), columns(c.sizes)));
  if (o.states) cards.push(el("div", {className: "card"}, el("h3", {textContent: "Stati delle connessioni"}), ...hbars(o.states.map(r => ({label: String(r.value), value: r.n})))));
  out.push(el("h2", {textContent: "Statistiche"}), el("div", {className: "cards"}, ...cards, list("sources"), list("destinations"), list("ports"),
    el("div", {className: "card"}, el("h3", {textContent: "Log disponibili"}), ...o.tables.map(t => {
      const n = (state.job.zeek_tables || {})[t];
      return el("button", {className: "btn", textContent: `${t.slice(5)} · ${num(n)}`, onclick: () => { state.tab = "Log Zeek"; state.log = freshLog(t); draw(); }});
    }))));
  return out;
}

const SVGNS = "http://www.w3.org/2000/svg";
const sv = (tag, attrs = {}, ...kids) => {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  n.append(...kids);
  return n;
};

// Disposizione "a molle" (Fruchterman-Reingold): ripetibile, nessuna libreria.
function layout(nodes, edges, W, H) {
  const n = nodes.length, byId = new Map(nodes.map(v => [v.id, v]));
  nodes.forEach((v, i) => { const a = 2 * Math.PI * i / n; v.x = W / 2 + Math.cos(a) * W / 3; v.y = H / 2 + Math.sin(a) * H / 3; });
  const k = Math.sqrt(W * H / n) * 0.7;
  let t = W / 8;
  for (let it = 0; it < 250; it++) {
    for (const v of nodes) { v.dx = 0; v.dy = 0; }
    for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) {
      const a = nodes[i], b = nodes[j];
      let dx = a.x - b.x, dy = a.y - b.y, d = Math.hypot(dx, dy) || 0.01;
      const f = k * k / d / d;
      a.dx += dx * f; a.dy += dy * f; b.dx -= dx * f; b.dy -= dy * f;
    }
    for (const e of edges) {
      const a = byId.get(e.source), b = byId.get(e.target);
      const dx = a.x - b.x, dy = a.y - b.y, d = Math.hypot(dx, dy) || 0.01, f = d / k;
      a.dx -= dx * f; a.dy -= dy * f; b.dx += dx * f; b.dy += dy * f;
    }
    for (const v of nodes) {
      v.dx += (W / 2 - v.x) * 0.01; v.dy += (H / 2 - v.y) * 0.01;
      const d = Math.hypot(v.dx, v.dy) || 0.01, m = Math.min(d, t);
      v.x = clamp(v.x + v.dx / d * m, 20, W - 20); v.y = clamp(v.y + v.dy / d * m, 20, H - 20);
    }
    t *= 0.98;
  }
}

// o: size(n), weight(e), color(n), label(n), always(n), edgeTitle(e), nodeTitle(n), panel(n)
function graphView(nodes, edges, o) {
  if (!nodes.length) return el("p", {textContent: "Nessun dato da mostrare con questi filtri."});
  const W = 900, H = 600;
  layout(nodes, edges, W, H);
  const maxSize = Math.max(...nodes.map(o.size), 1), maxWeight = Math.max(...edges.map(o.weight), 1);
  const byId = new Map(nodes.map(v => [v.id, v]));
  const svg = sv("svg", {viewBox: `0 0 ${W} ${H}`, class: "graph", role: "img"});
  const lines = edges.map(e => {
    const a = byId.get(e.source), b = byId.get(e.target);
    return sv("line", {x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: "#94a3b8", "stroke-opacity": "0.55",
      "stroke-width": (0.6 + 3.2 * Math.log1p(o.weight(e)) / Math.log1p(maxWeight)).toFixed(2)}, sv("title", {}, o.edgeTitle(e)));
  });
  const panel = el("div", {className: "card"}, el("p", {textContent: "Clicca un nodo per i dettagli. Rotella per ingrandire, trascina per spostare."}));
  const top = new Set([...nodes].sort((a, b) => o.size(b) - o.size(a)).slice(0, 12).map(v => v.id));
  let selected = null;
  const circles = nodes.map(v => {
    const c = sv("circle", {cx: v.x, cy: v.y, r: (5 + 9 * Math.sqrt(o.size(v) / maxSize)).toFixed(1), style: `fill:${o.color(v)};stroke:#fff;stroke-width:1.5`}, sv("title", {}, o.nodeTitle(v)));
    c.addEventListener("click", () => {
      selected?.setAttribute("style", selected.dataset.base);
      selected = c;
      c.dataset.base = c.getAttribute("style");
      c.setAttribute("style", `fill:${o.color(v)};stroke:#111;stroke-width:3`);
      panel.replaceChildren(...o.panel(v));
    });
    c.dataset.base = c.getAttribute("style");
    return c;
  });
  const labels = nodes.filter(v => top.has(v.id) || o.always(v)).map(v => sv("text", {x: v.x + 9, y: v.y - 8}, o.label(v)));
  svg.append(...lines, ...circles, ...labels);
  // Vista iniziale adattata ai nodi, con lo stesso rapporto d'aspetto dell'area.
  const xs = nodes.map(v => v.x), ys = nodes.map(v => v.y);
  let bw = Math.max(Math.max(...xs) - Math.min(...xs) + 120, 240), bh = Math.max(Math.max(...ys) - Math.min(...ys) + 120, 160);
  if (bw / bh > W / H) bh = bw * H / W; else bw = bh * W / H;
  const vb = {x: (Math.max(...xs) + Math.min(...xs)) / 2 - bw / 2, y: (Math.max(...ys) + Math.min(...ys)) / 2 - bh / 2, w: bw, h: bh};
  const apply = () => svg.setAttribute("viewBox", `${vb.x} ${vb.y} ${vb.w} ${vb.h}`);
  apply();
  svg.addEventListener("wheel", e => {
    e.preventDefault();
    const r = svg.getBoundingClientRect(), f = e.deltaY > 0 ? 1.15 : 1 / 1.15;
    const mx = vb.x + (e.clientX - r.left) / r.width * vb.w, my = vb.y + (e.clientY - r.top) / r.height * vb.h;
    vb.x = mx - (mx - vb.x) * f; vb.y = my - (my - vb.y) * f; vb.w *= f; vb.h *= f;
    apply();
  }, {passive: false});
  let drag = null;
  svg.addEventListener("pointerdown", e => { if (e.target.tagName === "circle") return; drag = {x: e.clientX, y: e.clientY}; svg.setPointerCapture(e.pointerId); });
  svg.addEventListener("pointermove", e => {
    if (!drag) return;
    const r = svg.getBoundingClientRect();
    vb.x -= (e.clientX - drag.x) / r.width * vb.w; vb.y -= (e.clientY - drag.y) / r.height * vb.h;
    drag = {x: e.clientX, y: e.clientY};
    apply();
  });
  svg.addEventListener("pointerup", () => { drag = null; });
  return el("div", {className: "graphbox"}, svg, panel);
}

async function network() {
  const id = state.job.id, s = state.net;
  const query = new URLSearchParams({limit: s.limit, problems: s.problems, host: s.host});
  const [data, mx] = await Promise.all([api(`/api/jobs/${id}/network?${query}`), api(`/api/jobs/${id}/matrix`)]);
  const limit = el("select", {onchange: () => { s.limit = Number(limit.value); draw(); }},
    ...[50, 100, 150, 300].map(n => el("option", {value: n, textContent: `primi ${n} collegamenti`, selected: n === s.limit})));
  const only = el("input", {type: "checkbox", checked: s.problems, onchange: () => { s.problems = only.checked; s.host = ""; draw(); }});
  const host = el("input", {value: s.host, placeholder: "Solo i vicini di un IP", size: 20, onkeydown: e => { if (e.key === "Enter") { s.host = host.value.trim(); draw(); } }});
  const bar = el("div", {className: "toolbar"}, limit, el("label", {}, only, " solo host con problemi"), host,
    btn("Mostra", () => { s.host = host.value.trim(); draw(); }), btn("Azzera", () => { state.net = {limit: 100, problems: false, host: ""}; draw(); }));
  const legend = el("div", {className: "legend2"}, ...[["#2563eb", "rete locale/privata"], ["#64748b", "esterno"], ["#b3002d", "problema critico"], ["#d9480f", "alto"], ["#a87b00", "medio"], ["#2b6cb0", "basso"]]
    .map(([c, t]) => { const dot = el("i", {className: "dot"}); dot.style.background = c; return el("span", {className: "legend"}, dot, el("span", {textContent: t})); }));
  const weight = e => data.bytes ? e.bytes : e.conns;
  const graph = graphView(data.nodes, data.edges, {
    size: v => data.bytes ? v.bytes : v.conns, weight,
    color: v => v.severity ? SEVCOL[v.severity] : v.internal ? "#2563eb" : "#64748b",
    label: v => v.id, always: v => !!v.severity,
    edgeTitle: e => `${e.source} ↔ ${e.target} · ${num(e.conns)} connessioni${data.bytes ? " · " + human(e.bytes) : ""}`,
    nodeTitle: v => `${v.id} · ${num(v.conns)} connessioni`,
    panel: v => [el("h3", {textContent: v.id}),
      el("p", {textContent: `${v.internal ? "Indirizzo locale o privato" : "Indirizzo esterno"} · ${num(v.conns)} connessioni${data.bytes ? " · " + human(v.bytes) : ""}`}),
      ...(v.severity ? [el("p", {}, el("span", {className: `sev ${v.severity}`, textContent: v.severity}), " ha almeno un problema")] : []),
      el("div", {className: "toolbar"},
        btn("Vedi i flussi", () => { state.log = freshLog("zeek_conn", v.id); go("Flussi"); }),
        btn("Cronologia host", () => openHost(v.id), "primary"),
        btn("Solo i vicini", () => { s.host = v.id; draw(); }),
        ...(state.job.index === "pronto" ? [btn("Pacchetti", () => { state.pk = {page: 0, ip: v.id}; go("Pacchetti"); })] : []))],
  });
  const note = el("small", {textContent: `Mostrati ${num(data.edges.length)} collegamenti su ${num(data.total)} coppie di host${data.bytes ? ", i più voluminosi" : ", i più frequenti"}.`});
  return [bar, legend, graph, note, el("h2", {textContent: "Matrice tra sottoreti (/24)"}), matrixTable(mx)];
}

function matrixTable(m) {
  if (!m.labels.length) return el("p", {textContent: "Nessun dato."});
  const cell = new Map(m.cells.map(c => [`${c.src}|${c.dst}`, c])), max = Math.log1p(Math.max(...m.cells.map(c => c.conns), 1));
  const head = el("tr", {}, el("th", {textContent: "origine ↓ / destinazione →"}), ...m.labels.map(l => el("th", {textContent: l})));
  const body = m.labels.map(a => el("tr", {}, el("th", {textContent: a}), ...m.labels.map(b => {
    const c = cell.get(`${a}|${b}`), td = el("td", {textContent: c ? num(c.conns) : "", title: c ? `${num(c.conns)} connessioni${m.bytes ? " · " + human(c.bytes) : ""}` : ""});
    if (c) td.style.background = `rgba(37,99,235,${(0.08 + 0.6 * Math.log1p(c.conns) / max).toFixed(2)})`;
    return td;
  })));
  return el("div", {className: "scroll"}, el("table", {className: "matrix"}, el("thead", {}, head), el("tbody", {}, ...body)));
}

async function layer2() {
  const data = await api(`/api/jobs/${state.job.id}/l2`);
  const note = el("p", {textContent: "Mappa dei dispositivi per indirizzo MAC. I MAC con molti IP sono tipicamente router o gateway: il loro MAC compare per tutto il traffico che attraversano."});
  const graph = graphView(data.nodes, data.edges, {
    size: v => v.bytes, weight: e => e.bytes,
    color: v => v.special ? "#94a3b8" : v.ip_count >= 10 ? "#ea580c" : "#2563eb",
    label: v => v.special ? "broadcast/multicast" : v.ip_count >= 10 ? `router? (${num(v.ip_count)} IP)` : (v.ips[0]?.ip || v.id), always: v => v.ip_count >= 10,
    edgeTitle: e => `${e.source} ↔ ${e.target} · ${num(e.packets)} pacchetti · ${human(e.bytes)}`,
    nodeTitle: v => `${v.id}${v.ips[0] ? " · " + v.ips[0].ip : ""}`,
    panel: v => [el("h3", {textContent: v.id}),
      el("p", {textContent: v.special ? "Indirizzo di broadcast o multicast." : v.ip_count >= 10 ? `Probabile router o gateway (${num(v.ip_count)} IP).` : `${num(v.ip_count)} IP associati.`}),
      ...v.ips.map(i => el("small", {textContent: `${i.ip} · ${num(i.n)} pacchetti`})),
      el("div", {className: "toolbar"}, btn("Vedi i pacchetti", () => { state.pk = {page: 0, mac: v.id}; go("Pacchetti"); }))],
  });
  const cells = (arr, fn) => arr.map(x => el("tr", {}, ...fn(x).map(v => el("td", {textContent: v ?? ""}))));
  const table = (heads, rowsList) => el("div", {className: "scroll", style: "max-height:360px"}, el("table", {}, el("thead", {}, el("tr", {}, ...heads.map(h => el("th", {textContent: h})))), el("tbody", {}, ...rowsList)));
  return [note, el("div", {className: "legend2"}, el("span", {textContent: "blu = dispositivo · arancione = probabile router · grigio = broadcast/multicast"})), graph,
    el("small", {textContent: `Mostrati ${num(data.edges.length)} collegamenti su ${num(data.total)} coppie di MAC.`}),
    el("h2", {textContent: "IP privati visti con più MAC"}),
    data.multi.length ? table(["IP", "MAC (pacchetti)"], cells(data.multi, x => [x.ip, x.macs.map(m => `${m.mac} (${num(m.n)})`).join(" · ")]))
      : el("p", {textContent: "Nessuno. Un IP con più MAC può essere normale (router, failover) oppure ARP spoofing."}),
    el("h2", {textContent: "Dispositivi"}),
    table(["MAC", "IP associati", "N. IP", "Pacchetti", "Nota"], cells(data.macs, m => [m.mac, m.ips.map(i => i.ip).join(", "), m.ip_count, num(m.packets),
      m.special ? "broadcast/multicast" : m.ip_count >= 10 ? "probabile router" : ""]))];
}

async function problems() {
  const f = state.findings, tc = f.triage_counts || {};
  const bar = el("div", {className: "toolbar"}, ...["", ...SEV].map(s => btn(s ? `${s} (${f.counts[s]})` : `tutti (${f.items.filter(x => !excluded(x)).length})`,
    () => { state.filter = s; draw(); }, state.filter === s ? "primary" : "")));
  const views = [["attivi", "Attivi"], ["da_valutare", "Da valutare"], ...(tc.fidato ? [["fidato", `Host fidati (${tc.fidato})`]] : []), ["confermato", `Confermati (${tc.confermato || 0})`],
    ["da_verificare", `Da verificare (${tc.da_verificare || 0})`], ["falso_positivo", `Falsi positivi (${tc.falso_positivo || 0})`]];
  const statusBar = el("div", {className: "toolbar"}, ...views.map(([k, label]) => btn(label, () => { state.status = k; draw(); }, state.status === k ? "primary" : "")));
  const status = x => (x.triage || {}).status || "";
  const show = x => ({attivi: !excluded(x), da_valutare: !status(x) && !x.trusted, fidato: !status(x) && !!x.trusted, confermato: status(x) === "confermato",
    da_verificare: status(x) === "da_verificare", falso_positivo: status(x) === "falso_positivo"})[state.status];
  const list = f.items.filter(x => (!state.filter || x.severity === state.filter) && show(x));
  const prefill = state.problemDraft, notice = state.notice; state.problemDraft = null; state.notice = "";
  const form = problemForm(prefill);
  const report = el("details", {className: "card report", open: !!(prefill || notice || inputs()["problema.open"])}, el("summary", {textContent: "Segnala un problema non rilevato (a mano o con l'IA)"}), form);
  report.addEventListener("toggle", () => { inputs()["problema.open"] = report.open; persistInputs(); });
  if (prefill) setTimeout(() => form.querySelector("button")?.click(), 0);  // da una conversazione: si prepara subito la bozza
  return [...(notice ? [el("p", {className: "note", textContent: notice})] : []), report, el("p", {textContent: "La gravità è assegnata dalle regole dell'app (log Zeek e pacchetti): ogni voce va confermata. I falsi positivi non contano nei riepiloghi, nell'IA e nei grafici; restano consultabili e compaiono nel PDF."}), bar, statusBar,
    ...(list.length ? list.slice(0, 300).map(problemCard) : [el("p", {textContent: "Nessun problema in questa categoria."})]),
    ...f.skipped.map(x => el("small", {textContent: `Regola non eseguita: ${x}`}))];
}

function savedModel() {
  try { const m = localStorage.getItem("model"); return m ? "?model=" + encodeURIComponent(m) : ""; } catch { return ""; }
}

async function assistant() {
  const id = state.job.id;
  const [status, analysis] = await Promise.all([api("/api/ai" + savedModel()), api(`/api/jobs/${id}/ai`)]);
  const out = [el("div", {className: "card"},
    el("b", {className: status.online ? "pronto" : "errore", textContent: status.online ? `IA collegata: ${status.model}` : "IA non collegata (opzionale)"}),
    el("small", {textContent: status.online ? status.endpoint : `Avvia il server di LM Studio su ${status.endpoint} e riapri questa sezione.`}))];
  let picked = "";
  try { picked = localStorage.getItem("model") || ""; } catch {}
  const names = (status.models || []).map(m => m.id);
  if (!names.includes(picked)) picked = status.model || "";
  const chooser = status.online && names.length ? el("select", {title: "Modello di LM Studio",
    onchange: () => { picked = chooser.value; try { localStorage.setItem("model", picked); } catch {} draw(); }},
    ...(status.models || []).map(m => el("option", {value: m.id, selected: m.id === picked,
      textContent: m.id + (m.loaded ? "" : " (non caricato)")}))) : null;
  if (chooser) out[0].append(chooser);
  const deep = el("input", {type: "checkbox", id: "deep", checked: state.deep});
  deep.onchange = () => { state.deep = deep.checked; };
  const deepLabel = el("label", {htmlFor: "deep", title: "Aggiunge ai log i pacchetti reali e i payload di ogni problema: più lento"},
    deep, " Approfondisci anche con i pacchetti (più lento)");
  const run = btn(analysis.status === "pronto" ? "Rigenera analisi IA" : "Analizza con IA", async () => { await post(`/api/jobs/${id}/ai`, {model: picked, deep: !!state.deep}); draw(); }, "primary");
  run.disabled = !status.online || analysis.status === "in corso";
  out.push(run, deepLabel);
  if (analysis.status === "in corso") {
    out.push(el("p", {textContent: `Analisi in corso: passo ${analysis.done + 1} di ${analysis.total || "…"}`}));
    const ticket = state.render;
    setTimeout(() => { if (ticket === state.render && state.job.id === id && state.tab === "Assistente IA" && !state.typing) draw(); }, 3000);
  }
  if (analysis.status === "errore") out.push(el("p", {className: "warn", textContent: analysis.error}));
  if (analysis.status === "pronto") out.push(el("h2", {textContent: "Sintesi"}),
    el("div", {className: "card pre", textContent: analysis.summary}),
    ...analysis.details.map(d => el("div", {className: "card"}, el("h3", {textContent: `${d.id} · ${d.title}`}), el("div", {className: "pre", textContent: d.text}),
      pin("Aggiungi al fascicolo", "ia", `${d.id} · ${d.title}`, d.text, d.id))));
  const [quickList, ideas] = await Promise.all([api(`/api/jobs/${id}/quick`).catch(() => []),
                                                api(`/api/jobs/${id}/suggestions`).catch(() => [])]);
  const quickOut = el("div", {className: "quick-result"});
  const showQuick = async q => {
    const r = await api(`/api/jobs/${id}/quick/${q.key}`);
    const table = r.rows.length ? el("table", {}, el("tr", {}, ...r.columns.map(c => el("th", {textContent: c}))),
      ...r.rows.map(row => el("tr", {}, ...row.map(v => el("td", {textContent: v == null ? "" : String(v), title: v == null ? "" : String(v)}))))) :
      el("p", {textContent: r.note || "Nessun risultato."});
    const ask = status.online && r.rows.length ? btn("Fai commentare all'IA", () => {
      const text = r.rows.slice(0, 15).map(row => row.join(" | ")).join("\n");
      sendChat(`Commenta questi risultati (${r.title}), colonne: ${r.columns.join(" | ")}\n${text}`.slice(0, 3500));
    }, "primary") : null;
    quickOut.replaceChildren(el("h4", {textContent: r.title}), el("div", {className: "tablewrap"}, table), ...(ask ? [ask] : []));
  };
  const groups = {};
  for (const q of quickList.filter(q => q.available)) (groups[q.group || "Altro"] ||= []).push(q);
  out.push(el("div", {className: "card"}, el("h3", {textContent: "Domande rapide (risposte esatte, senza IA)"}),
    ...Object.entries(groups).flatMap(([name, list]) => [el("small", {textContent: name}),
      el("div", {className: "quick"}, ...list.map(q => el("button", {textContent: q.label, onclick: () => showQuick(q)})))]),
    quickOut));
  out.push(el("div", {className: "card"}, el("h3", {textContent: "Domande da fare all'IA (con prove dai pacchetti)"}),
    el("div", {className: "quick"}, ...ideas.map(i => el("button", {textContent: i.text, disabled: !status.online || state.busy === id,
      title: i.focus ? `Allega log, pacchetti e payload del problema ${i.focus}` : "L'IA può cercare nei log, nei pacchetti e nelle statistiche",
      onclick: () => sendChat(i.text, i.focus || "")}))),
    status.online ? "" : el("small", {textContent: "Collega LM Studio per usare queste domande."})));
  const history = state.chats[id] ||= [];
  const box = el("textarea", {placeholder: "Scrivi una domanda, es. quali host hanno generato più traffico verso Internet?", value: state.draft,
    oninput: () => { state.draft = box.value; }, onfocus: () => { state.typing = true; }, onblur: () => { state.typing = false; }});
  const send = btn("Invia", () => { const text = box.value.trim(); if (text) sendChat(text); }, "primary");
  send.disabled = !status.online || state.busy === id;
  const log = el("div", {}, ...history.map((m, i) => el("div", {className: `msg ${m.role}`}, m.content,
    ...(m.queries?.length ? [el("small", {textContent: `Consultato: ${m.queries.join("; ")}`})] : []),
    ...(m.role === "assistant" ? [pin("Aggiungi al fascicolo", "ia", (history[i - 1]?.content || "Risposta dell'IA").slice(0, 120), m.content, history[i - 1]?.focus || "")] : []))),
    ...(state.busy === id ? [el("div", {className: "msg", textContent: "Sto analizzando log e pacchetti…"})] : []));
  out.push(el("h2", {textContent: "Chat"}), log, box, send);
  return out;
}

async function reports() {
  const id = state.job.id, analysis = await api(`/api/jobs/${id}/ai`);
  const link = (text, url) => el("a", {className: "btn primary", textContent: text, href: url});
  return [el("div", {className: "cards"},
    el("div", {className: "card"}, el("h3", {textContent: "Report tecnico"}),
      el("p", {textContent: "Problemi per gravità, evidenze e statistiche. Non usa l'IA."}), link("Scarica PDF", `/api/jobs/${id}/report`)),
    el("div", {className: "card"}, el("h3", {textContent: "Report con IA"}),
      el("p", {textContent: "Aggiunge la sintesi e l'approfondimento del modello locale."}),
      analysis.status === "pronto" ? link("Scarica PDF", `/api/jobs/${id}/report?with_ai=true`) : btn("Prima esegui l'analisi IA", () => go("Assistente IA"))))];
}

function pager(s, data) {
  const pages = Math.max(1, Math.ceil(data.total / data.page_size));
  return [el("button", {textContent: "‹", disabled: s.page === 0, onclick: () => { s.page--; draw(); }}),
    el("span", {textContent: `pagina ${num(s.page + 1)} di ${num(pages)} · ${num(data.total)} righe`}),
    el("button", {textContent: "›", disabled: s.page + 1 >= pages, onclick: () => { s.page++; draw(); }})];
}

const when = ts => ts ? new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 23) : "";
const FIRST = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "conn_state", "direzione"];


const HOST_TYPES = {conn: "connessioni", dns: "DNS", http: "HTTP", ssl: "TLS", ssh: "SSH", ftp: "FTP", files: "file", weird: "anomalie", notice: "avvisi", problema: "problemi"};

function openHost(ip) {
  state.host = {ip, types: [], desc: false, offset: 0};
  state.tab = "Host";
  draw();
}

async function hostView() {
  const h = state.host;
  const input = el("input", {value: h.ip, placeholder: "Indirizzo IP (es. 192.168.1.10)", size: 24,
    onkeydown: e => { if (e.key === "Enter") openHost(input.value.trim()); }});
  const top = el("div", {className: "toolbar"}, input, btn("Mostra cronologia", () => openHost(input.value.trim()), "primary"));
  if (!h.ip) {
    const seen = [...new Set(state.findings.items.filter(f => !excluded(f)).flatMap(f => [f.src, f.dst]).filter(Boolean))].slice(0, 20);
    return [top, el("p", {textContent: "Tutto ciò che un host ha fatto, in ordine di tempo: connessioni, DNS, HTTP, TLS, problemi. Scrivi un IP, oppure clicca un indirizzo in Problemi, Rete o Flussi."}),
      ...(seen.length ? [el("h3", {textContent: "Host con problemi"}), el("div", {className: "toolbar"}, ...seen.map(ip => btn(ip, () => openHost(ip))))] : [])];
  }
  const q = new URLSearchParams({types: h.types.join(","), offset: h.offset, limit: 200, desc: h.desc});
  const d = await api(`/api/jobs/${state.job.id}/host/${encodeURIComponent(h.ip)}?${q}`);
  const c = d.summary.connections, p = d.summary.packets;
  const facts = [];
  if (c) facts.push(`${num(c.outgoing)} connessioni in uscita, ${num(c.incoming)} in entrata, ${num(c.peers)} host diversi`,
    ...(c.bytes_sent != null ? [`byte IP: ${human(c.bytes_sent)} inviati, ${human(c.bytes_received)} ricevuti`] : []),
    ...(c.ports_used.length ? [`porte contattate: ${c.ports_used.map(x => `${x.port}/${x.proto} (${num(x.n)})`).join(", ")}`] : []),
    ...(c.ports_served.length ? [`porte offerte: ${c.ports_served.map(x => `${x.port}/${x.proto} (${num(x.n)})`).join(", ")}`] : []));
  if (p) facts.push(`${num(p.packets)} pacchetti (${num(p.sent)} inviati, ${num(p.received)} ricevuti)${p.macs.length ? " · MAC: " + p.macs.join(", ") : ""}`);
  if (c && c.first) facts.push(`visto dal ${when(c.first)} al ${when(c.last)} UTC`);
  const summary = el("div", {className: "card"}, el("h3", {textContent: d.ip}),
    ...(facts.length ? facts.map(t => el("p", {textContent: t})) : [el("p", {textContent: "Nessuna attività trovata per questo indirizzo."})]),
    ...(d.problems.length ? [el("p", {}, el("b", {textContent: "Problemi: "}),
      ...d.problems.map(x => el("span", {className: `sev ${x.severity}`, textContent: x.id, title: x.title, style: "margin-right:6px"})))] : []),
    el("div", {className: "toolbar"},
      ...(state.job.index === "pronto" ? [btn("Pacchetti", () => { state.pk = {page: 0, ip: d.ip}; go("Pacchetti"); })] : []),
      btn("Rete", () => { state.net.host = d.ip; go("Rete"); }),
      btn("Dossier", () => openDossier(d.ip), "primary"),
      btn("Chiedi all'IA", () => {
        state.tab = "Assistente IA";
        sendChat(`Analizza l'host ${d.ip}: cosa ha fatto, è coerente con un comportamento normale e cosa verificare? Usa i log e i pacchetti.`);
      })));
  const chips = el("div", {className: "toolbar"}, ...Object.entries(HOST_TYPES).filter(([k]) => d.counts[k]).map(([k, label]) => {
    const on = !h.types.length || h.types.includes(k);
    return btn(`${label} (${num(d.counts[k])})`, () => {
      const set = new Set(h.types.length ? h.types : Object.keys(d.counts));
      set.has(k) ? set.delete(k) : set.add(k);
      h.types = set.size === Object.keys(d.counts).length ? [] : [...set]; h.offset = 0; draw();
    }, on ? "primary" : "");
  }), btn(h.desc ? "▼ dal più recente" : "▲ dal più vecchio", () => { h.desc = !h.desc; h.offset = 0; draw(); }));
  const rows = d.events.map(e => {
    const tr = el("tr", {className: e.type === "problema" ? "problem-row " + e.severity : e.uid ? "click" : ""},
      el("td", {textContent: when(e.ts)}), el("td", {textContent: HOST_TYPES[e.type] || e.type}), el("td", {textContent: e.text, title: e.text}),
      el("td", {}, ...(e.peer && e.peer !== d.ip ? [el("a", {href: "#", textContent: e.peer, onclick: ev => { ev.preventDefault(); ev.stopPropagation(); openHost(e.peer); }})] : [])));
    if (e.type === "problema") tr.onclick = () => { state.filter = ""; state.status = "attivi"; go("Problemi"); };
    else if (e.uid && state.job.index === "pronto") tr.onclick = async () => {
      const r = await api(`/api/jobs/${state.job.id}/logs/zeek_conn?${new URLSearchParams({q: e.uid})}`).catch(() => null);
      if (r && r.rows[0]) openFlow(r.rows[0]);
    };
    return tr;
  });
  const end = h.offset + d.events.length;
  const pager2 = el("div", {className: "toolbar"},
    el("button", {textContent: "‹", disabled: h.offset === 0, onclick: () => { h.offset = Math.max(0, h.offset - 200); draw(); }}),
    el("span", {textContent: `${num(d.total ? h.offset + 1 : 0)}–${num(end)} di ${num(d.total)} eventi`}),
    el("button", {textContent: "›", disabled: end >= d.total, onclick: () => { h.offset += 200; draw(); }}));
  return [top, summary, chips, ...(d.truncated ? [el("small", {textContent: "Cronologia limitata ai primi 5000 eventi per tipo: restringi con i filtri."})] : []), pager2,
    el("div", {className: "scroll"}, el("table", {}, el("thead", {}, el("tr", {}, ...["Ora (UTC)", "Tipo", "Evento", "Altro host"].map(t => el("th", {textContent: t})))), el("tbody", {}, ...rows))),
    el("small", {textContent: "Clicca un evento per aprire i suoi pacchetti; un problema porta alla lista; clicca un IP per spostarti su quell'host."})];
}


const linesOf = text => text.split("\n").map(l => l.trim()).filter(l => l && !l.startsWith("#")).map(l => {
  const i = l.search(/\s/);
  return i < 0 ? {net: l, name: ""} : {net: l.slice(0, i), name: l.slice(i).trim()};
});
const toText = entries => entries.map(e => `${e.net}${(e.name || e.note) ? "  " + (e.name || e.note) : ""}`).join("\n");

async function perimeter() {
  const cfg = await api("/api/settings");
  const mine = keep("perimetro.mio", el("textarea", {rows: 8, value: toText(cfg.perimeter), spellcheck: false,
    placeholder: "192.168.1.0/24  uffici\n10.20.0.0/16  server\n203.0.113.7  sito web"}));
  const trusted = keep("perimetro.fidati", el("textarea", {rows: 5, value: toText(cfg.trusted.map(e => ({net: e.net, name: e.note}))), spellcheck: false,
    placeholder: "192.168.1.5  scanner di vulnerabilità"}));
  const msg = el("p", {});
  const scanMin = keep("perimetro.scan", el("input", {type: "number", min: 20, max: 65535, value: cfg.scan_min, style: "width:110px"}));
  const save = btn("Salva e rianalizza", async () => {
    try {
      await api("/api/settings", {method: "PUT", headers: {"x-pcap-analyzer": "1", "content-type": "application/json"},
        body: JSON.stringify({perimeter: linesOf(mine.value), trusted: linesOf(trusted.value).map(e => ({net: e.net, note: e.name})), scan_min: scanMin.value})});
      forget("perimetro."); state.findings = null; msg.textContent = "Salvato: problemi e mappe ricalcolati sui dati già caricati.";
      await draw();
    } catch (e) { msg.textContent = e.message; msg.className = "warn"; }
  }, "primary");
  let effect = [];
  if (state.job && state.job.zeek === "pronto") {
    const d = await api(`/api/jobs/${state.job.id}/directions`).catch(() => null);
    if (d && d.total) effect = [el("h3", {textContent: "Effetto su questa analisi"}),
      el("p", {textContent: `${num(d.total)} connessioni: ` + Object.entries(d.counts).map(([k, v]) => `${k} ${num(v)}`).join(" · ") +
        ` · direzione incerta ${num(d.uncertain)}`}),
      el("small", {textContent: "Il verso è quello del primo pacchetto visto (originatore Zeek). Le connessioni TCP che non iniziano con un SYN (cattura partita a metà) sono marcate «incerte»: il verso potrebbe essere invertito."})];
  }
  return [el("h2", {textContent: "Perimetro e host fidati"}),
    el("p", {textContent: cfg.custom ? "Perimetro personalizzato attivo: «mio» è solo ciò che è in lista; «esterno» è tutto il resto (esclusi loopback, link-local, multicast, broadcast)."
      : "Nessun perimetro impostato: si usano le reti private standard (10.x, 172.16-31.x, 192.168.x) come «mie»."}),
    el("h3", {textContent: "I miei IP e reti"}),
    el("small", {textContent: "Uno per riga: IP o rete CIDR, poi un nome facoltativo. Righe che iniziano con # ignorate. Inbound = parte da fuori verso di te, outbound = parte da un tuo IP."}),
    mine,
    el("h3", {textContent: "Host fidati"}),
    el("small", {textContent: "I problemi che hanno come sorgente questi IP (es. il tuo scanner) sono messi da parte: non contano nei riepiloghi, nell'IA e nel PDF finché non li valuti tu."}),
    trusted,
    el("h3", {textContent: "Soglia delle scansioni"}),
    el("small", {textContent: "Una sorgente viene segnalata come scansione solo se prova almeno questo numero di porte (o host) diversi senza riuscire a connettersi. "
      + "Consigliato 100–200: sotto, di solito sono scanner di vulnerabilità o controlli veloci. La gravità cresce con la dimensione: sotto 500 bassa, da 500 media, da 1000 alta, da 10000 critica."}),
    el("div", {className: "toolbar"}, el("label", {}, "Soglia minima ", scanMin)),
    el("div", {className: "toolbar"}, save), msg, ...effect, ...(await rulesCard()),
    el("small", {textContent: "Le liste sono globali (file settings.json accanto all'app) e valgono per tutte le analisi. L'analisi IA già eseguita non viene rifatta."})];
}

async function logs() {
  const s = state.log;
  if (state.tab === "Flussi") s.table = "zeek_conn";
  const tables = Object.keys(state.job.zeek_tables || {});
  if (!tables.length || (state.tab === "Flussi" && !tables.includes("zeek_conn")))  // es. cattura Wi-Fi: Zeek non produce log
    return [el("h2", {textContent: state.tab}), el("p", {className: "note", textContent: "Zeek non ha prodotto log di connessione per questa cattura "
      + "(succede con il solo Wi-Fi 802.11 o con traffico senza IP). Usa le schede Wi-Fi, Livello 2 e Pacchetti, che leggono direttamente i pacchetti."})];
  if (!tables.includes(s.table)) s.table = tables.includes("zeek_conn") ? "zeek_conn" : tables[0];
  const query = new URLSearchParams({q: s.q, page: s.page, sort: s.sort, desc: s.desc, direction: s.table === "zeek_conn" ? s.dir || "" : ""});
  const data = await api(`/api/jobs/${state.job.id}/logs/${s.table}?${query}`);
  const cols = [...FIRST.filter(c => data.columns.includes(c)), ...data.columns.filter(c => !FIRST.includes(c))];
  const search = el("input", {value: s.q, placeholder: "Cerca (es. 10.0.0.1 S0) e premi Invio", size: 36,
    onkeydown: e => { if (e.key === "Enter") { s.q = search.value; s.page = 0; draw(); } }});
  const bar = el("div", {className: "toolbar"}, search, ...pager(s, data));
  if (s.table === "zeek_conn") {
    const dirs = [["", "tutte le direzioni"], ["inbound", "inbound (da fuori)"], ["outbound", "outbound (dal mio perimetro)"], ["interna", "interne"], ["esterna", "solo esterne"], ["altro", "altro (multicast...)"], ["incerta", "direzione incerta"]];
    bar.prepend(el("select", {title: "Direzione rispetto al perimetro (scheda Perimetro)", onchange: ev => { s.dir = ev.target.value; s.page = 0; draw(); }},
      ...dirs.map(([v, t]) => el("option", {value: v, textContent: t, selected: (s.dir || "") === v}))));
  }
  if (state.tab === "Log Zeek") {
    const pick = el("select", {onchange: () => { Object.assign(s, {table: pick.value, page: 0, sort: ""}); draw(); }},
      ...Object.keys(state.job.zeek_tables).map(t => el("option", {value: t, textContent: t.slice(5), selected: t === s.table})));
    bar.prepend(pick);
  }
  const head = el("tr", {}, ...cols.map(c => el("th", {textContent: c + (s.sort === c ? (s.desc ? " ▼" : " ▲") : ""),
    onclick: () => { s.desc = s.sort === c && !s.desc; s.sort = c; s.page = 0; draw(); }})));
  const body = data.rows.map(r => {
    const tr = el("tr", {}, ...cols.map(c => {
      const v = r[c] == null ? "" : c === "ts" ? when(r[c]) : typeof r[c] === "object" ? JSON.stringify(r[c]) : String(r[c]);
      const td = el("td", {textContent: v, title: v});
      if ((c === "id.orig_h" || c === "id.resp_h") && v) {
        td.className = "ipcell";
        td.title = `${v}: apri la cronologia dell'host`;
        td.onclick = ev => { ev.stopPropagation(); openHost(v); };
      }
      return td;
    }));
    if (r["id.orig_h"] && r["id.resp_h"]) {
      tr.className = "click";
      tr.onclick = () => openFlow(r);
    }
    return tr;
  });
  return [bar, el("p", {}, el("small", {textContent: "Clicca una riga per vedere i suoi pacchetti. Orari in UTC."})),
    el("div", {className: "scroll"}, el("table", {}, el("thead", {}, head), el("tbody", {}, ...body)))];
}

function openFlow(r) {
  // Per ICMP le "porte" di Zeek sono tipo e codice: si filtra solo per host.
  const proto = ["tcp", "udp"].includes(r.proto) ? r.proto : "";
  const pk = {page: 0, ip: r["id.orig_h"], peer: r["id.resp_h"], uid: r.uid || ""};
  if (proto) Object.assign(pk, {proto, sport: r["id.orig_p"], port: r["id.resp_p"]});
  if (r.ts && r.duration != null) Object.assign(pk, {start: r.ts - 0.001, end: r.ts + r.duration + 1});
  else if (r.ts) Object.assign(pk, {start: r.ts - 60, end: r.ts + 60});
  state.pk = pk;
  state.tab = "Pacchetti";
  draw();
}

const FLAGS = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];
const ICMP = {0: "echo reply", 3: "destinazione irraggiungibile", 5: "redirect", 8: "echo request", 11: "TTL scaduto"};
const info = p => p.transport === "arp" ? ({1: "ARP richiesta", 2: "ARP risposta"}[p.arp_op] || "ARP")
  : p.transport === "icmp" ? (p.icmp_type == null ? "ICMP: frammento IP (senza intestazione ICMP)" : (ICMP[p.icmp_type] ?? `ICMP tipo ${p.icmp_type}`))
  : p.tcp_flags == null ? "" : FLAGS.filter((_, i) => p.tcp_flags >> i & 1).join(" ");

async function packets() {
  const s = state.pk;
  const data = await api(`/api/jobs/${state.job.id}/packets?${new URLSearchParams(s)}`);
  const ip = el("input", {value: s.ip || "", placeholder: "IP"});
  const port = el("input", {value: s.port ?? "", placeholder: "Porta", type: "number", min: 0, max: 65535});
  const peer = el("input", {value: s.peer || "", placeholder: "Altro host"});
  const mac = el("input", {value: s.mac || "", placeholder: "MAC A", size: 17}), macPeer = el("input", {value: s.mac_peer || "", placeholder: "MAC B", size: 17});
  const proto = el("select", {title: "Protocollo"}, ...["", "icmp", "tcp", "udp", "arp"].map(p => el("option", {value: p, textContent: p || "tutti i protocolli", selected: (s.proto || "") === p})));
  const apply = () => {
    state.pk = {page: 0};
    if (ip.value) state.pk.ip = ip.value;
    if (peer.value) state.pk.peer = peer.value;
    if (proto.value) state.pk.proto = proto.value;
    if (port.value) state.pk.port = port.value;
    if (mac.value) state.pk.mac = mac.value.trim();
    if (macPeer.value) state.pk.mac_peer = macPeer.value.trim();
    draw();
  };
  ip.onkeydown = peer.onkeydown = port.onkeydown = mac.onkeydown = macPeer.onkeydown = e => { if (e.key === "Enter") apply(); };
  const flow = s.ip && s.peer ? {ip: s.ip, peer: s.peer, proto: s.proto || "", port: s.port ?? ""} : null;
  const l2flow = !flow && (s.mac || s.mac_peer) ? {proto: s.proto || "", mac: s.mac || "", mac_peer: s.mac_peer || ""} : null;
  const bar = el("div", {className: "toolbar"}, ip, peer, mac, macPeer, proto, port, el("button", {textContent: "Filtra", onclick: apply}),
    el("button", {textContent: "Azzera", onclick: () => { state.pk = {page: 0}; draw(); }}), ...pager(s, data));
  const note = s.peer ? el("p", {textContent: `Conversazione ${s.ip}${s.sport != null ? ":" + s.sport : ""} ↔ ${s.peer}${s.port != null ? ":" + s.port : ""}`})
    : s.mac && s.mac_peer ? el("p", {textContent: `Conversazione tra le interfacce ${s.mac} ↔ ${s.mac_peer}`})
    : s.mac || s.mac_peer ? el("p", {textContent: `Pacchetti del MAC ${s.mac || s.mac_peer}`}) : "";
  if (s.uid) bar.append(btn("Analizza payload", () => showPayload(s.uid), "primary"));
  else if (flow) bar.append(btn("Payload della conversazione", () => showPayload({flow}), "primary"),
    btn("Segnala come problema", () => openProblemForm(flow)));
  else if (l2flow) bar.append(btn("Segnala come problema", () => openProblemForm(l2flow)));
  const body = data.rows.map(p => el("tr", {className: "click", onclick: () => showPacket(p.frame)},
    ...[p.frame, when(p.ts), p.src_ip || p.eth_src, p.src_port, p.dst_ip || p.eth_dst, p.dst_port, p.transport,
        info(p), p.length]
      .map(v => el("td", {textContent: v ?? ""}))));
  const head = el("tr", {}, ...["#", "Orario (UTC)", "Sorgente", "Porta", "Destinazione", "Porta", "Proto", "Info", "Byte"].map(t => el("th", {textContent: t})));
  return [bar, note, el("div", {className: "scroll"}, el("table", {}, el("thead", {}, head), el("tbody", {}, ...body)))];
}

async function showPacket(frame) {
  const pre = $("#detail pre"), tools = $("#detail-tools");
  pre.textContent = "Carico…";
  tools.replaceChildren();
  $("#detail").showModal();
  try {
    const d = await api(`/api/jobs/${state.job.id}/packets/${frame}`), i = d.info || {};
    pre.textContent = `Pacchetto ${frame}\n\n` + d.text;
    const ips = [i.src_ip, i.dst_ip].filter(Boolean);
    const answer = el("div", {className: "pre note"}), pinned = el("span");
    const explain = btn("Spiega con l'IA", async () => {
      explain.disabled = true; answer.textContent = "L'IA sta leggendo il pacchetto…";
      try {
        answer.textContent = (await post(`/api/jobs/${state.job.id}/packets/${frame}/explain`, {model: savedModelName()})).answer;
        pinned.replaceChildren(pin("Aggiungi la spiegazione al fascicolo", "ia", `Pacchetto ${frame}`, answer.textContent, "", ips));
      } catch (e) { answer.textContent = e.message; }
      explain.disabled = false;
    }, "primary");
    const flow = ips.length === 2 ? {ip: i.src_ip, peer: i.dst_ip, proto: ["icmp", "tcp", "udp"].includes(i.transport) ? i.transport : ""}
      : i.eth_src || i.eth_dst ? {mac: i.eth_src || "", mac_peer: i.eth_dst || ""} : null;
    tools.replaceChildren(el("div", {className: "toolbar"}, explain,
      pin("Aggiungi il pacchetto al fascicolo", "nota", `Pacchetto ${frame}`, () => d.text.split("\n").filter(l => !/^[0-9a-f]{4}  /.test(l) && (l.length - l.trimStart().length) <= 8).join("\n").slice(0, 2500), "", ips),
      ...(flow ? [btn("Segnala come problema", () => { $("#detail").close(); openProblemForm(flow); })] : []),
      ...(flow?.mac ? [btn("Pacchetti di questi MAC", () => { $("#detail").close(); state.pk = {page: 0, mac: flow.mac, ...(flow.mac_peer ? {mac_peer: flow.mac_peer} : {})}; go("Pacchetti"); })] : [])),
      answer, pinned);
  } catch (e) { pre.textContent = e.message; }
}

async function showPayload(target) {
  const id = state.job.id, box = $("#payload"), body = $("#payload div");
  const flow = typeof target === "object" ? target.flow : null;  // conversazione tra due host, anche senza problema o sessione
  const ref = flow ? "" : target, label = flow ? `${flow.ip} ↔ ${flow.peer}${flow.proto ? " " + flow.proto : ""}` : ref;
  const pid = /^[PM]\d+$/i.test(ref) ? ref : "";
  body.replaceChildren(el("p", {textContent: "Estraggo i payload…"}));
  box.showModal();
  try {
    const flowQuery = () => new URLSearchParams(Object.fromEntries(Object.entries(flow).filter(([, v]) => v !== undefined && v !== "")));
    const sessions = await api(flow ? `/api/jobs/${id}/flow-payload?${flowQuery()}` : `/api/jobs/${id}/payload?${new URLSearchParams({ref})}`);
    const answer = el("div", {className: "pre"}), pinned = el("span", {});
    const ask = btn("Spiega con l'IA", async () => {
      ask.disabled = true;
      answer.textContent = "L'IA sta leggendo…";
      try {
        answer.textContent = (await post(flow ? `/api/jobs/${id}/flow-payload/explain` : `/api/jobs/${id}/payload/explain`,
          flow ? {...flow, model: savedModelName()} : {model: savedModelName(), ref})).answer;
        pinned.replaceChildren(pin("Aggiungi al fascicolo", "payload", `Payload ${label}`, answer.textContent, pid, flow ? [flow.ip, flow.peer] : []));
      }
      catch (e) { answer.textContent = e.message; }
      ask.disabled = false;
    }, "primary");
    const plain = (pin("Salva i payload nel fascicolo", "payload", `Payload ${label}`, () => sessions.map(s =>
      `${s.client || s.uid} → ${s.server || ""} ${s.proto || ""}\n` + s.streams.map(st => `[${st.direction}] ${st.text}`.slice(0, 500)).join("\n")).join("\n\n"), pid, flow ? [flow.ip, flow.peer] : []));
    const report = flow ? btn("Segnala come problema", () => { box.close(); openProblemForm(flow); }) : "";
    body.replaceChildren(ask, plain, ...(report ? [report] : []), pinned, answer, ...sessions.flatMap(s => [
      el("h2", {textContent: `${s.client || s.uid} → ${s.server || ""} ${s.proto || ""}`}),
      ...s.streams.flatMap(st => [
        el("h3", {textContent: `Dal ${st.direction} · ${num(st.bytes)} byte · frame ${st.frames.slice(0, 8).join(", ")}`}),
        ...(st.indicators.length ? [el("p", {className: "warn", textContent: `Indicatori: ${st.indicators.join("; ")}`})] : []),
        el("pre", {className: "pre", textContent: st.text + (st.truncated ? "\n[troncato]" : "")})]),
      ...(s.industrial.length ? [el("h3", {textContent: "Messaggi industriali"}),
        el("pre", {textContent: s.industrial.map(m => Object.entries(m).map(([k, v]) => `${k}=${v}`).join("  ")).join("\n")})] : []),
      ...s.notes.map(n => el("small", {textContent: n}))]));
  } catch (e) { body.replaceChildren(el("p", {className: "warn", textContent: e.message})); }
}


// ---------------- Fascicolo, dossier e regole di gruppo ----------------
const PHASE_COL = {"Ricognizione": "#2563eb", "Accesso": "#ea580c", "Controllo e dati": "#9333ea", "Impatto": "#b3002d", "Altro": "#64748b"};
const phaseChips = phases => el("span", {}, ...Object.entries(phases).map(([p, ids]) =>
  el("span", {className: "phase", style: `background:${PHASE_COL[p] || "#64748b"}`, title: ids.join(", "), textContent: `${p} ${ids.length}`})));
const roleSelect = (a, roles, after) => {
  const sel = el("select", {title: a.manual ? "Deciso da te" : "Calcolato dall'app"},
    el("option", {value: "", textContent: `${roles[a.auto_role]} (auto)`, selected: !a.manual}),
    ...["attaccante", "sospetto", "bersaglio", "normale"].map(r => el("option", {value: r, textContent: roles[r], selected: a.manual && a.role === r})));
  sel.onchange = async () => {
    await api(`/api/jobs/${state.job.id}/case/role`, {method: "PUT", headers: {"x-pcap-analyzer": "1", "content-type": "application/json"},
      body: JSON.stringify({ip: a.ip, role: sel.value, note: a.note || ""})});
    after();
  };
  return sel;
};
const ipLink = ip => el("a", {href: "#", textContent: ip, onclick: ev => { ev.preventDefault(); openDossier(ip); }});

function openDossier(ip) {
  state.caseIp = ip;
  state.tab = "Fascicolo";
  draw();
}

const stepsBox = (a, again) => el("div", {}, ...a.steps.map(st => {
  const box = el("input", {type: "checkbox", checked: st.done, onchange: async () => {
    await api(`/api/jobs/${state.job.id}/case/step`, {method: "PUT", headers: {"x-pcap-analyzer": "1", "content-type": "application/json"},
      body: JSON.stringify({ip: a.ip, step: st.key, done: box.checked})});
    again && again();
  }});
  return el("label", {className: "step"}, box, " " + st.text);
}));

const CATEGORIES = ["Ricognizione", "Accessi", "Wi-Fi", "Credenziali", "Protocolli insicuri", "Possibile C2", "Esfiltrazione", "DNS", "File",
  "Denial of service", "Industriale (OT)", "Livello 2", "Anomalie"];

function openProblemForm(flow) {
  state.problemDraft = flow;
  state.tab = "Problemi";
  draw();
}

function problemForm(prefill) {
  const f = prefill || {};
  const a = el("input", {placeholder: "IP sorgente / host A", value: f.ip || "", size: 18}), b = el("input", {placeholder: "IP destinazione / host B", value: f.peer || "", size: 18});
  const proto = el("select", {}, ...["", "icmp", "tcp", "udp", "arp"].map(p => el("option", {value: p, textContent: p || "tutti i protocolli", selected: (f.proto || "") === p})));
  const port = el("input", {placeholder: "Porta", type: "number", min: 1, max: 65535, value: f.port ?? "", style: "width:90px"});
  const ma = el("input", {placeholder: "MAC A (aa:bb:cc:dd:ee:ff)", value: f.mac || "", size: 22}), mb = el("input", {placeholder: "MAC B (facoltativo)", value: f.mac_peer || "", size: 22});
  const sev = el("select", {}, ...["critica", "alta", "media", "bassa"].map(x => el("option", {value: x, textContent: x, selected: x === "media"})));
  const cat = el("select", {}, ...CATEGORIES.map(x => el("option", {value: x, textContent: x, selected: x === "Anomalie"})));
  const title = el("input", {placeholder: "Titolo del problema", size: 60, maxLength: 200});
  const meaning = el("textarea", {rows: 3, placeholder: "Cosa significa, cosa hai visto", maxLength: 1500});
  const action = el("textarea", {rows: 2, placeholder: "Cosa fare", maxLength: 800});
  const hint = el("input", {placeholder: "Indicazione per l'IA (facoltativa): cosa sospetti?", size: 50});
  const msg = el("p", {className: "note"});
  const over = !!prefill;  // aperto da una conversazione: i valori passati sostituiscono quelli ricordati
  [["a", a], ["b", b], ["proto", proto], ["port", port], ["ma", ma], ["mb", mb], ["sev", sev], ["cat", cat], ["title", title], ["meaning", meaning], ["action", action], ["hint", hint]]
    .forEach(([k, n]) => keep(`problema.${k}`, n, over && ["a", "b", "proto", "port", "ma", "mb"].includes(k)));
  let source = inputs()["problema.source"] || "analista";
  const setSource = v => { source = v; inputs()["problema.source"] = v; persistInputs(); };
  const l2 = () => !a.value.trim() && !b.value.trim() && (ma.value.trim() || mb.value.trim());  // solo interfacce/MAC, senza IP
  const macs = () => ({mac: ma.value.trim(), mac_peer: mb.value.trim()});
  const flowArgs = () => ({ip: a.value.trim(), peer: b.value.trim(), proto: proto.value, port: port.value});
  const draft = async useAi => {
    if (!l2() && (!a.value.trim() || !b.value.trim())) { msg.textContent = "Servono i due indirizzi IP della conversazione, oppure almeno un MAC"; return; }
    msg.textContent = useAi ? "L'IA sta leggendo i pacchetti e il payload…" : "Preparo la bozza…";
    try {
      const r = await post(`/api/jobs/${state.job.id}/problem-draft`, {...(l2() ? {proto: proto.value, ...macs()} : flowArgs()), ai: useAi, hint: hint.value, model: savedModelName()});
      const d = r.draft;
      sev.value = d.severity; cat.value = d.category; title.value = d.title; meaning.value = d.meaning; action.value = d.action;
      setSource(r.source === "ia" ? "ia" : "analista");
      [sev, cat, title, meaning, action].forEach(n => n.dispatchEvent(new Event("change")));
      msg.textContent = `Bozza ${r.source === "ia" ? "scritta dall'IA" : "preparata dalle regole"}: rivedila prima di salvare.` + (r.ai_error ? ` (IA non utilizzabile: ${r.ai_error})` : "");
    } catch (e) { msg.textContent = e.message; }
  };
  const save = btn("Salva come problema", async () => {
    try {
      const flt = l2() ? {proto: proto.value, ...macs()} : {ip: a.value.trim(), peer: b.value.trim(), proto: proto.value, port: port.value, ...macs()};
      const made = await post(`/api/jobs/${state.job.id}/problems`, {severity: sev.value, category: cat.value, title: title.value,
        meaning: meaning.value, action: action.value, src: l2() ? "" : a.value.trim(), dst: l2() ? "" : b.value.trim(), filter: flt, origin: source});
      state.findings = await api(`/api/jobs/${state.job.id}/findings`);
      state.status = "attivi";
      forget("problema.");
      state.notice = `Problema salvato come ${made.id}: è in elenco qui sotto e tra gli attori del fascicolo.`;
      draw();
    } catch (e) { msg.textContent = e.message; }
  }, "primary");
  return el("div", {className: "card"}, el("h3", {textContent: "Segnala un problema non rilevato"}),
    el("small", {textContent: "Indica la conversazione (due host, protocollo e porta facoltativi): la bozza usa pacchetti e payload; l'IA è facoltativa. Il problema compare con id M1, M2… e si valuta come gli altri."}),
    el("div", {className: "toolbar"}, a, b, proto, port),
    el("div", {className: "toolbar"}, ma, mb, el("small", {textContent: "Per traffico senza IP (livello 2): bastano uno o due MAC."})),
    el("div", {className: "toolbar"},
      btn("Bozza automatica", () => draft(false)), btn("Bozza con IA", () => draft(true)),
      btn("Leggi il payload", () => { if (a.value.trim() && b.value.trim()) showPayload({flow: flowArgs()}); else msg.textContent = "Il payload si legge solo tra due indirizzi IP"; }),
      btn("Vedi i pacchetti", () => { state.pk = {page: 0, ...(a.value.trim() ? {ip: a.value.trim()} : {}), ...(b.value.trim() ? {peer: b.value.trim()} : {}),
        ...(proto.value ? {proto: proto.value} : {}), ...(ma.value.trim() ? {mac: ma.value.trim()} : {}), ...(mb.value.trim() ? {mac_peer: mb.value.trim()} : {})}; go("Pacchetti"); })),
    el("div", {className: "toolbar"}, hint),
    el("div", {className: "toolbar"}, el("label", {}, "Gravità ", sev), el("label", {}, "Categoria ", cat)),
    title, meaning, action, el("div", {className: "toolbar"}, save), msg);
}

const WEAK_WIFI = {"aperta": "critica", "WEP": "critica", "WPA": "alta"};
async function wifiView() {
  const w = await api(`/api/jobs/${state.job.id}/wifi`);
  const sec = n => {
    const weak = WEAK_WIFI[n.security] || ((n.ciphers || "").includes("TKIP") || n.group_cipher === "TKIP" ? "media" : "");
    return el("span", {className: `tag ${weak ? "w-" + weak : "t-falso_positivo"}`, textContent: n.security || "-"});
  };
  const rows = w.networks.map(n => el("tr", {className: "click", onclick: () => { state.pk = {page: 0, mac: n.bssid}; go("Pacchetti"); }},
    el("td", {textContent: n.ssid || "(nascosto)"}), el("td", {textContent: n.bssid}), el("td", {textContent: n.channel ?? ""}), el("td", {}, sec(n)),
    el("td", {textContent: n.ciphers || ""}), el("td", {textContent: n.group_cipher || ""}), el("td", {textContent: n.akm || ""}),
    el("td", {textContent: n.pmf ? "sì" : "no"}), el("td", {textContent: n.wps ? "sì" : ""}), el("td", {textContent: num(n.frames)}),
    el("td", {textContent: n.first ? when(n.first) : ""})));
  const ev = Object.entries(w.events).sort((a, b) => b[1] - a[1]).map(([k, n]) => el("span", {className: "tag", textContent: `${k}: ${num(n)}`}));
  const probes = w.probes.map(p => el("tr", {className: "click", onclick: () => { state.pk = {page: 0, mac: p.sa}; go("Pacchetti"); }},
    el("td", {textContent: p.sa}), el("td", {textContent: (p.ssids || []).join(", ")}), el("td", {textContent: num(p.frames)})));
  return [el("h2", {textContent: "Reti Wi-Fi (802.11)"}),
    el("p", {textContent: "Reti annunciate nella cattura, con la sicurezza letta dai beacon e dalle probe response. I problemi (cifratura debole, deautenticazioni, reti aperte, handshake) sono in Problemi, categoria Wi-Fi. Clic su una riga per vedere i suoi pacchetti."}),
    el("div", {className: "toolbar"}, ...ev),
    el("div", {className: "scroll"}, el("table", {}, el("thead", {}, el("tr", {}, ...["SSID", "BSSID", "Canale", "Sicurezza", "Cifrari", "Gruppo", "AKM", "PMF", "WPS", "Frame", "Primo (UTC)"].map(t => el("th", {textContent: t})))),
      el("tbody", {}, ...(rows.length ? rows : [el("tr", {}, el("td", {colSpan: 11, textContent: "Nessun beacon o probe response nella cattura."}))])))),
    ...(probes.length ? [el("h3", {textContent: "SSID cercati dai client (probe request)"}), el("div", {className: "scroll"}, el("table", {}, el("thead", {}, el("tr", {},
      ...["Client", "SSID cercati", "Frame"].map(t => el("th", {textContent: t})))), el("tbody", {}, ...probes)))] : [])];
}

async function caseView() {
  if (state.caseIp) return dossierView(state.caseIp);
  const id = state.job.id, c = await api(`/api/jobs/${id}/case`);
  const open = keep("dossier.ip", el("input", {placeholder: "IP di cui aprire il dossier", size: 20}));
  const out = [el("h2", {textContent: "Fascicolo dell'indagine"}),
    el("p", {textContent: "Mappa costruita dai problemi attivi, senza IA: chi sembra attaccare, chi è il bersaglio, in quale fase si trova ciascuno e cosa resta da verificare. "
      + "Puoi correggere i ruoli, completare i passi, aggiungere prove (note, risposte dell'IA, payload): la chat dell'IA le conosce e le usa."}),
    el("div", {className: "toolbar"}, open, btn("Apri il dossier", () => { if (open.value.trim()) openDossier(open.value.trim()); }))];
  if (!c.actors.length) out.push(el("p", {textContent: "Nessun attore: non ci sono problemi attivi. Se ne manca uno, segnalalo dalla scheda Problemi; oppure apri il dossier di un IP."}));
  else {
    if (c.clusters.length) out.push(el("div", {className: "card"}, el("h3", {textContent: "Host con lo stesso comportamento"}),
      ...c.clusters.map(k => el("p", {}, el("b", {textContent: `${c.roles[k.role]} (${k.ips.length}): `}), `${k.kinds.join(", ")} — `,
        ...k.ips.flatMap(ip => [ipLink(ip), " "])))));
    const rows = c.actors.slice(0, 60).map(a => el("tr", {className: a.role === "normale" ? "muted" : ""},
      el("td", {}, ipLink(a.ip)), el("td", {}, roleSelect(a, c.roles, draw)), el("td", {textContent: a.score}),
      el("td", {}, phaseChips(a.phases)), el("td", {textContent: a.problems.slice(0, 8).join(", ") + (a.problems.length > 8 ? "…" : "")}),
      el("td", {textContent: a.first ? when(a.first) : ""}), el("td", {textContent: a.evidence || ""})));
    out.push(el("h3", {textContent: "Attori"}), el("div", {className: "scroll"}, el("table", {},
      el("thead", {}, el("tr", {}, ...["IP", "Ruolo", "Punti", "Fasi", "Problemi", "Primo evento (UTC)", "Prove"].map(t => el("th", {textContent: t})))),
      el("tbody", {}, ...rows))));
    out.push(el("h3", {textContent: "Roadmap: cosa verificare"}));
    for (const a of c.actors.filter(x => x.role !== "normale").slice(0, 6))
      out.push(el("div", {className: "card"}, el("h4", {}, ipLink(a.ip), ` · ${c.roles[a.role]}`),
        el("small", {textContent: Object.entries(a.kinds).map(([k, n]) => `${k} x${n}`).join(" · ") + (a.targets.length ? ` → ${a.targets.slice(0, 3).join(", ")}` : "")}),
        stepsBox(a), el("div", {className: "toolbar"}, btn("Apri il dossier", () => openDossier(a.ip), "primary"))));
  }
  const title = keep("nota.titolo", el("input", {placeholder: "Titolo della nota", size: 40, maxLength: 200}));
  const text = keep("nota.testo", el("textarea", {rows: 3, placeholder: "Cosa hai dedotto (gli IP citati collegano la nota agli attori)", maxLength: 3000}));
  const add = btn("Aggiungi nota", async () => {
    try { await post(`/api/jobs/${id}/case/evidence`, {kind: "nota", title: title.value, text: text.value}); forget("nota."); draw(); } catch (e) { alert(e.message); }
  }, "primary");
  out.push(el("h3", {textContent: `Prove e note (${c.evidence.length})`}), el("div", {className: "card"}, title, text, add),
    ...c.evidence.map(e => el("div", {className: "card"}, el("b", {textContent: e.title || e.kind}), " ", el("span", {className: "tag", textContent: e.kind}),
      el("small", {textContent: `  ${when(e.ts)} UTC${e.ref ? " · " + e.ref : ""}`}),
      el("div", {className: "pre", textContent: e.text}),
      el("div", {className: "toolbar"}, ...e.ips.slice(0, 6).map(ip => ipLink(ip)),
        btn("Elimina", async () => { await api(`/api/jobs/${id}/case/evidence/${e.id}`, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}}); draw(); })))));
  if (c.qa.length) out.push(el("h3", {textContent: "Ultime domande alla chat (la chat le ricorda)"}),
    ...c.qa.slice().reverse().map(q => el("p", {}, el("b", {textContent: q.q}), el("br"), q.a.slice(0, 200))));
  return out;
}

async function dossierView(ip) {
  const id = state.job.id, d = await api(`/api/jobs/${id}/dossier/${encodeURIComponent(ip)}`);
  const c = await api(`/api/jobs/${id}/case`), a = c.actors.find(x => x.ip === ip);
  const back = btn("← Fascicolo", () => { state.caseIp = ""; draw(); });
  const section = (title, ...kids) => el("div", {className: "card"}, el("h3", {textContent: title}), ...kids);
  const out = [el("div", {className: "toolbar"}, back, btn("Cronologia completa", () => openHost(ip)),
    ...(state.job.index === "pronto" ? [btn("Pacchetti", () => { state.pk = {page: 0, ip}; go("Pacchetti"); })] : [])),
    el("h2", {textContent: `Dossier ${ip}`})];
  const cs = d.connections, facts = [];
  if (cs) facts.push(`${num(cs.outgoing)} connessioni in uscita, ${num(cs.incoming)} in entrata, ${num(cs.peers)} host diversi`
    + (cs.first ? ` · visto dal ${when(cs.first)} al ${when(cs.last)} UTC` : ""));
  if (cs?.ports_used.length) facts.push("Porte contattate: " + cs.ports_used.map(x => `${x.port}/${x.proto} (${num(x.n)})`).join(", "));
  if (cs?.ports_served.length) facts.push("Porte offerte: " + cs.ports_served.map(x => `${x.port}/${x.proto} (${num(x.n)})`).join(", "));
  if (d.packets) facts.push(`${num(d.packets.packets)} pacchetti${d.packets.macs.length ? " · MAC: " + d.packets.macs.join(", ") : ""}`);
  const counts = Object.entries(d.counts).filter(([k]) => k !== "problema").map(([k, v]) => `${k} ${num(v)}`).join(" · ");
  out.push(section("1. Chi è", a ? el("p", {}, "Ruolo: ", roleSelect(a, c.roles, draw), ` · punti ${d.score}`) : el("p", {textContent: "Nessun problema attivo coinvolge questo host."}),
    ...(a?.note ? [el("p", {textContent: "Nota: " + a.note})] : []), ...facts.map(t => el("p", {textContent: t})),
    ...(counts ? [el("small", {textContent: "Eventi nei log: " + counts})] : [])));
  out.push(section("2. Cosa ha fatto, in ordine di tempo", d.chronology.length ? el("div", {className: "scroll"}, el("table", {},
    el("thead", {}, el("tr", {}, ...["Ora (UTC)", "Fase", "Problema", "Ruolo", "Altro host"].map(t => el("th", {textContent: t})))),
    el("tbody", {}, ...d.chronology.map(x => el("tr", {className: "problem-row " + x.severity},
      el("td", {textContent: when(x.ts)}), el("td", {textContent: x.phase || ""}), el("td", {textContent: `${x.id} · ${x.title}`}),
      el("td", {textContent: x.role}), el("td", {}, ...(x.other ? [ipLink(x.other)] : []))))))) : el("p", {textContent: "Nessun problema attivo."})));
  const peers = (rows, none) => rows?.length ? el("div", {className: "scroll"}, el("table", {},
    el("thead", {}, el("tr", {}, ...["Host", "Connessioni", "Riuscite", "Fallite", "Porte diverse", "Porta più usata"].map(t => el("th", {textContent: t})))),
    el("tbody", {}, ...rows.map(p => el("tr", {}, el("td", {}, ipLink(p.peer)), el("td", {textContent: num(p.conns)}),
      el("td", {textContent: p.ok == null ? "?" : num(p.ok)}), el("td", {textContent: p.failed == null ? "?" : num(p.failed)}),
      el("td", {textContent: num(p.ports)}), el("td", {textContent: p.top_port ?? ""})))))) : el("p", {textContent: none});
  out.push(section("3. Chi ha contattato e chi lo ha contattato", el("h4", {textContent: "Ha contattato"}), peers(d.contacted, "Nessuna connessione in uscita."),
    el("h4", {textContent: "È stato contattato da"}), peers(d.contacted_by, "Nessuna connessione in entrata.")));
  const o = d.outcome;
  out.push(section("4. Cosa è riuscito", el("p", {textContent: o ? `Connessioni in uscita: ${num(o.established)} riuscite, ${num(o.failed)} fallite o respinte, su ${num(o.total)}. `
    + (o.failed > o.established * 5 && o.failed > 20 ? "Molti tentativi respinti: tipico di una scansione che non ha trovato porte aperte." : o.established ? "Almeno una connessione è andata a buon fine: verifica cosa è passato." : "") : "Lo stato delle connessioni non è disponibile."})));
  const payloadBox = el("div", {});
  out.push(section("5. Payload dei casi più gravi", payloadBox, btn("Carica i payload", async () => {
    payloadBox.textContent = "Estraggo i payload…";
    try {
      const p = await api(`/api/jobs/${id}/dossier/${encodeURIComponent(ip)}?payload=true`);
      payloadBox.replaceChildren(...(p.payload.length ? p.payload.flatMap(x => [el("h4", {textContent: `${x.id} · ${x.title}`}), el("pre", {className: "pre", textContent: x.text})]) : [el("p", {textContent: "Nessun problema con sessioni da leggere."})]));
    } catch (e) { payloadBox.textContent = e.message; }
  })));
  out.push(section("6. Prove salvate", ...(d.evidence.length ? d.evidence.map(e => el("p", {}, el("b", {textContent: e.title || e.kind}), ": " + e.text.slice(0, 300))) : [el("p", {textContent: "Nessuna: usa «Aggiungi al fascicolo» sulle risposte dell'IA e sui payload."})])));
  if (a) out.push(section("7. Prossimi passi", stepsBox(a)));
  const answer = el("div", {className: "pre"}), pinned = el("span", {});
  const ask = btn("Conclusione dell'IA", async () => {
    ask.disabled = true; answer.textContent = "L'IA sta leggendo il dossier (con i payload)…";
    try {
      answer.textContent = (await post(`/api/jobs/${id}/dossier/${encodeURIComponent(ip)}/ai`, {model: savedModelName()})).answer;
      pinned.replaceChildren(pin("Aggiungi al fascicolo", "dossier", `Conclusione su ${ip}`, answer.textContent));
    } catch (e) { answer.textContent = e.message; }
    ask.disabled = false;
  }, "primary");
  out.push(section("8. Conclusione", el("p", {textContent: "L'IA scrive la conclusione partendo da questi dati già raccolti; senza IA le sezioni qui sopra bastano."}), ask, pinned, answer));
  return out;
}

async function rulesCard() {
  const data = await api("/api/rules").catch(() => ({rules: []}));
  const save = async list => { await api("/api/rules", {method: "PUT", headers: {"x-pcap-analyzer": "1", "content-type": "application/json"}, body: JSON.stringify({rules: list})}); state.findings = null; draw(); };
  return [el("h3", {textContent: "Regole di valutazione di gruppo"}),
    el("small", {textContent: "Si creano dal pulsante «Salva come regola» in un problema: tipo di problema (e sorgente o rete) → stato + nota. Valgono per tutte le analisi; una valutazione fatta a mano su un singolo problema prevale."}),
    ...(data.rules.length ? data.rules.map(r => el("div", {className: "card"},
      el("b", {textContent: r.kind}), " ", el("span", {className: `tag t-${r.status}`, textContent: TRIAGE[r.status]}),
      el("small", {textContent: r.src ? `  solo da ${r.src}` : "  tutte le sorgenti"}),
      ...(r.note ? [el("p", {textContent: r.note})] : []),
      btn("Elimina regola", () => save(data.rules.filter(x => x.id !== r.id))))) : [el("p", {textContent: "Nessuna regola."})])];
}

async function upload(file) {
  if (!file) return;
  $("#upload").textContent = "Caricamento e avvio…";
  try {
    const job = await api(`/api/jobs?name=${encodeURIComponent(file.name)}`, {method: "POST", headers: {"x-pcap-analyzer": "1"}, body: file});
    $("#upload").textContent = "";
    await openJob(job.id);
  } catch (e) { $("#upload").textContent = e.message; }
}

const drop = $("#drop");
$("#file").onchange = e => { upload(e.target.files[0]); e.target.value = ""; };
drop.ondragover = e => { e.preventDefault(); drop.classList.add("over"); };
drop.ondragleave = () => drop.classList.remove("over");
drop.ondrop = e => { e.preventDefault(); drop.classList.remove("over"); upload(e.dataTransfer.files[0]); };
refreshList();

// Le finestre si chiudono anche con un clic fuori dal riquadro (Esc già funziona): non serve risalire al pulsante.
document.querySelectorAll("dialog").forEach(d => d.addEventListener("click", e => {
  const r = d.getBoundingClientRect();
  if (e.target === d && (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom)) d.close();  // solo fuori dal riquadro
}));
