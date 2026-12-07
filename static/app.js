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
const MENU = [["Riepilogo"], ["Problemi"], ["Rete"], ["Livello 2"], ["Flussi"], ["Log Zeek"], ["Pacchetti"], ["Assistente IA"], ["Report"]];
const freshLog = (table = "zeek_conn", q = "") => ({table, q, page: 0, sort: "", desc: false});
const state = {job: null, tab: "Riepilogo", log: freshLog(), pk: {page: 0}, timer: null, seen: "", render: 0,
               findings: null, filter: "", chats: {}, draft: "", net: {limit: 100, problems: false, host: ""}};
const btn = (text, onclick, cls = "") => el("button", {textContent: text, onclick, className: `btn ${cls}`, type: "button"});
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
  Object.assign(state, {job: {id}, tab: "Riepilogo", seen: "", pk: {page: 0}, log: freshLog(), findings: null, filter: "", draft: "", net: {limit: 100, problems: false, host: ""}});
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
  const total = state.findings?.items.length;
  $("#menu").replaceChildren(...MENU.map(([t]) => el("button", {className: t === state.tab ? "active" : "",
    onclick: () => { if (t === "Flussi") state.log = freshLog(); go(t); }},
    el("span", {textContent: t}), el("span", {textContent: t === "Problemi" && total != null ? total : ""}))));
}

async function draw() {
  const ticket = ++state.render;
  menu();
  const need = ["Pacchetti", "Livello 2"].includes(state.tab) ? state.job.index : state.job.zeek;
  if (need !== "pronto") return $("#view").replaceChildren(el("p", {textContent: need === "errore" ? "Questa fase è fallita: vedi gli avvisi." : "Analisi in corso: la sezione compare appena pronta."}));
  try {
    if (!state.findings) {
      const id = state.job.id, found = await api(`/api/jobs/${id}/findings`);
      if (state.job.id !== id) return;
      state.findings = found;
      menu();
    }
    const pages = {"Riepilogo": summary, "Problemi": problems, "Flussi": logs, "Log Zeek": logs, "Pacchetti": packets, "Rete": network, "Livello 2": layer2, "Assistente IA": assistant, "Report": reports};
    const nodes = await pages[state.tab]();
    if (ticket === state.render) $("#view").replaceChildren(...nodes);
  } catch (e) { if (ticket === state.render) showError(e); }
}

function problemCard(f) {
  return el("details", {className: f.severity},
    el("summary", {}, el("span", {className: "sev", textContent: f.severity}), el("b", {textContent: f.title}),
      el("span", {className: "who", textContent: [f.src, f.dst].filter(Boolean).join(" → ")})),
    el("p", {textContent: f.meaning}),
    el("p", {}, el("b", {textContent: "Cosa fare: "}), f.action),
    el("small", {textContent: `${f.id} · ${f.category} · dal ${when(f.first)} al ${when(f.last)} UTC`}),
    el("div", {className: "toolbar"},
      ...(f.uids.length ? [btn("Analizza payload", () => showPayload(f.id), "primary")] : []),
      btn("Vedi le evidenze", () => {
        if (f.table === "packets") { state.pk = {page: 0, ...f.packet_filter}; go("Pacchetti"); }
        else { state.log = freshLog(f.table, f.search); go("Log Zeek"); }
      }),
      btn("Chiedi all'IA", () => {
        state.tab = "Assistente IA";
        sendChat(`Analizza il problema ${f.id}: ${f.title}. Cosa è successo, quanto è plausibile un falso positivo e cosa verificare?`, f.id);
      })));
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
  const f = state.findings;
  const bar = el("div", {className: "toolbar"}, ...["", ...SEV].map(s => btn(s ? `${s} (${f.counts[s]})` : `tutti (${f.items.length})`,
    () => { state.filter = s; draw(); }, state.filter === s ? "primary" : "")));
  const list = f.items.filter(x => !state.filter || x.severity === state.filter);
  return [el("p", {textContent: "La gravità è assegnata dalle regole dell'app (log Zeek e pacchetti): ogni voce va confermata."}), bar,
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
    ...analysis.details.map(d => el("div", {className: "card"}, el("h3", {textContent: `${d.id} · ${d.title}`}), el("div", {className: "pre", textContent: d.text}))));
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
  const box = el("textarea", {placeholder: "Scrivi una domanda, es. quali host scrivono via Modbus?", value: state.draft,
    oninput: () => { state.draft = box.value; }, onfocus: () => { state.typing = true; }, onblur: () => { state.typing = false; }});
  const send = btn("Invia", () => { const text = box.value.trim(); if (text) sendChat(text); }, "primary");
  send.disabled = !status.online || state.busy === id;
  const log = el("div", {}, ...history.map(m => el("div", {className: `msg ${m.role}`}, m.content,
    ...(m.queries?.length ? [el("small", {textContent: `Consultato: ${m.queries.join("; ")}`})] : []))),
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
const FIRST = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "conn_state"];

async function logs() {
  const s = state.log;
  if (state.tab === "Flussi") s.table = "zeek_conn";
  const query = new URLSearchParams({q: s.q, page: s.page, sort: s.sort, desc: s.desc});
  const data = await api(`/api/jobs/${state.job.id}/logs/${s.table}?${query}`);
  const cols = [...FIRST.filter(c => data.columns.includes(c)), ...data.columns.filter(c => !FIRST.includes(c))];
  const search = el("input", {value: s.q, placeholder: "Cerca (es. 10.0.0.1 S0) e premi Invio", size: 36,
    onkeydown: e => { if (e.key === "Enter") { s.q = search.value; s.page = 0; draw(); } }});
  const bar = el("div", {className: "toolbar"}, search, ...pager(s, data));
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
      return el("td", {textContent: v, title: v});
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
  : p.transport === "icmp" ? (ICMP[p.icmp_type] ?? `ICMP tipo ${p.icmp_type}`)
  : p.tcp_flags == null ? "" : FLAGS.filter((_, i) => p.tcp_flags >> i & 1).join(" ");

async function packets() {
  const s = state.pk;
  const data = await api(`/api/jobs/${state.job.id}/packets?${new URLSearchParams(s)}`);
  const ip = el("input", {value: s.ip || "", placeholder: "IP"});
  const port = el("input", {value: s.port ?? "", placeholder: "Porta", type: "number", min: 0, max: 65535});
  const apply = () => { state.pk = {page: 0}; if (ip.value) state.pk.ip = ip.value; if (port.value) state.pk.port = port.value; draw(); };
  ip.onkeydown = port.onkeydown = e => { if (e.key === "Enter") apply(); };
  const bar = el("div", {className: "toolbar"}, ip, port, el("button", {textContent: "Filtra", onclick: apply}),
    el("button", {textContent: "Azzera", onclick: () => { state.pk = {page: 0}; draw(); }}), ...pager(s, data));
  const note = s.peer ? el("p", {textContent: `Conversazione ${s.ip}${s.sport != null ? ":" + s.sport : ""} ↔ ${s.peer}${s.port != null ? ":" + s.port : ""}`})
    : s.mac ? el("p", {textContent: `Pacchetti del MAC ${s.mac}`}) : "";
  if (s.uid) bar.append(btn("Analizza payload", () => showPayload(s.uid), "primary"));
  const body = data.rows.map(p => el("tr", {className: "click", onclick: () => showPacket(p.frame)},
    ...[p.frame, when(p.ts), p.src_ip, p.src_port, p.dst_ip, p.dst_port, p.transport,
        info(p), p.length]
      .map(v => el("td", {textContent: v ?? ""}))));
  const head = el("tr", {}, ...["#", "Orario (UTC)", "Sorgente", "Porta", "Destinazione", "Porta", "Proto", "Info", "Byte"].map(t => el("th", {textContent: t})));
  return [bar, note, el("div", {className: "scroll"}, el("table", {}, el("thead", {}, head), el("tbody", {}, ...body)))];
}

async function showPacket(frame) {
  const pre = $("#detail pre");
  pre.textContent = "Carico…";
  $("#detail").showModal();
  try { pre.textContent = `Pacchetto ${frame}\n\n` + (await api(`/api/jobs/${state.job.id}/packets/${frame}`)).text; }
  catch (e) { pre.textContent = e.message; }
}

async function showPayload(ref) {
  const id = state.job.id, box = $("#payload"), body = $("#payload div");
  body.replaceChildren(el("p", {textContent: "Estraggo i payload…"}));
  box.showModal();
  try {
    const sessions = await api(`/api/jobs/${id}/payload?${new URLSearchParams({ref})}`);
    const answer = el("div", {className: "pre"});
    const ask = btn("Spiega con l'IA", async () => {
      ask.disabled = true;
      answer.textContent = "L'IA sta leggendo…";
      try { answer.textContent = (await post(`/api/jobs/${id}/payload/explain`, {ref})).answer; }
      catch (e) { answer.textContent = e.message; }
      ask.disabled = false;
    }, "primary");
    body.replaceChildren(ask, answer, ...sessions.flatMap(s => [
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
