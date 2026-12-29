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
// Tema grafico: i colori stanno nelle variabili CSS (style.css); il canvas non capisce var(), quindi li risolve con cv().
const cv = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || "#888";
// Icone: tratto sottile, colore del testo (currentColor), così seguono il tema. Uso: ico("nome", 16)
const ICONS = {
  dashboard: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
  alert: '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
  case: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>',
  activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
  layers: '<path d="m12 2 10 5-10 5L2 7z"/><path d="m2 17 10 5 10-5M2 12l10 5 10-5"/>',
  host: '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/>',
  network: '<circle cx="12" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M12 7v4M12 11l-7 6M12 11l7 6"/>',
  chip: '<rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"/>',
  wifi: '<path d="M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M2 9a15 15 0 0 1 20 0"/><path d="M12 20h.01"/>',
  package: '<path d="M21 8 12 3 3 8v8l9 5 9-5z"/><path d="m3 8 9 5 9-5M12 13v8"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4M12 16h.01"/>',
  sparkles: '<path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z"/><path d="M19 17v4M17 19h4"/>',
  report: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M9 17v-3M12 17v-6M15 17v-2"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  scan: '<path d="M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2"/><rect x="8" y="8" width="8" height="8" rx="1"/>',
  database: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
  traffic: '<path d="M17 3l4 4-4 4M21 7H8M7 21l-4-4 4-4M3 17h13"/>',
  tools: '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
  half: '<circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"/>',
  laptop: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M2 20h20"/>',
  cloud: '<path d="M17.5 19a4.5 4.5 0 1 0-1-8.9A6 6 0 0 0 4.5 12 3.5 3.5 0 0 0 6 19z"/>',
  back: '<path d="M19 12H5M12 19l-7-7 7-7"/>',
  upload: '<path d="M12 16V4M6 10l6-6 6 6M4 20h16"/>',
  dot: '<circle cx="12" cy="12" r="2.5"/>'
};
function ico(name, size = 16) {
  const s = document.createElement("span");
  s.className = "ico";
  s.innerHTML = `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ICONS.dot}</svg>`;
  return s;
}
const THEMES = [["chiaro", "Chiaro", "sun"], ["medio", "Medio", "half"], ["scuro", "Scuro", "moon"]];
function themeButtons() {
  const box = document.getElementById("theme");
  if (!box) return;
  const cur = document.documentElement.dataset.theme || "medio";
  box.replaceChildren(...THEMES.map(([k, label, ic]) => {
    const b = document.createElement("button");
    b.type = "button"; b.className = "seg" + (k === cur ? " on" : ""); b.title = `Tema ${label.toLowerCase()}`; b.setAttribute("aria-label", `Tema ${label.toLowerCase()}`);
    b.append(ico(ic, 15), document.createTextNode(label));
    b.onclick = () => { document.documentElement.dataset.theme = k; try { localStorage.setItem("pcap-theme", k); } catch (e) {} themeButtons(); if (typeof draw === "function" && state.job) draw(); };
    return b;
  }));
}
document.addEventListener("DOMContentLoaded", themeButtons);
const MENU = [["Panoramica", ["Riepilogo", "Problemi"]],
  ["Indagine", ["Caso", "Comportamento", "Analisi livelli"]],
  ["Traffico", ["Host", "Rete", "Livello 2", "Wi-Fi", "Pacchetti", "Log Zeek"]],
  ["Rilevamenti", ["Rilevamenti"]],
  ["Strumenti", ["Assistente IA", "Report", "Threat intelligence", "Perimetro"]]];
const MENU_ICON = {"Panoramica": "dashboard", "Indagine": "search", "Traffico": "traffic", "Rilevamenti": "shield", "Strumenti": "tools", "Dati": "database",
  "Riepilogo": "dashboard", "Problemi": "alert", "Caso": "case", "Comportamento": "activity", "Analisi livelli": "layers", "Host": "host", "Rete": "network", "Livello 2": "chip", "Wi-Fi": "wifi",
  "Pacchetti": "package", "Log Zeek": "list", "Assistente IA": "sparkles", "Report": "report", "Threat intelligence": "globe", "Perimetro": "scan"};
const menuClosed = new Set(JSON.parse(localStorage.getItem("pcap-menu-closed") || "[]"));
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

// la chat si salva sul PC (cartella dell'analisi, una per motore) e si ricarica alla riapertura
const chatSaveTimers = {}, chatPending = {};
function chatPut(id, engine, keepalive = false) {
  const key = id + ":" + engine;
  delete chatPending[key];
  return fetch(`/api/jobs/${id}/chat-history?engine=${engine}`, {method: "PUT", keepalive,
    headers: {"x-pcap-analyzer": "1", "content-type": "application/json"}, body: JSON.stringify({messages: state.chats[key] || []})}).catch(() => {});
}
function saveChat(id, engine) {
  const key = id + ":" + engine;
  clearTimeout(chatSaveTimers[key]);
  chatPending[key] = [id, engine];
  chatSaveTimers[key] = setTimeout(() => chatPut(id, engine), 300);
}
// chiudendo o ricaricando la pagina subito dopo una risposta, il salvataggio ancora in attesa parte comunque
addEventListener("pagehide", () => { for (const [id, engine] of Object.values(chatPending)) chatPut(id, engine, true); });
async function loadChat(id, engine) {
  const key = id + ":" + engine, done = state.chatLoaded ||= {};
  if (done[key]) return;
  done[key] = true;
  try {
    const r = await api(`/api/jobs/${id}/chat-history?engine=${engine}`);
    if (!(state.chats[key] || []).length) state.chats[key] = r.messages;
  } catch { done[key] = false; }
}

// Domande all'IA da pulsanti fuori dall'Assistente: usano il motore scelto in alto («Locale / Cloud») e aprono la scheda corrispondente.
function askAssistant(text, focus = "") {
  const cloud = state.aiDefault === "cloud" && state.cloudReady;
  state.aiEngine = cloud ? "cloud" : "locale";
  state.aiTab = cloud ? "IA cloud" : "IA locale";
  state.tab = "Assistente IA";
  return sendChat(text, focus);
}

async function sendChat(text, focus = "") {
  const id = state.job.id, engine = state.aiEngine || "locale", history = state.chats[id + ":" + engine] ||= [];
  if (state.busy === id) return alert("Attendi la risposta precedente");
  history.push({role: "user", content: text, focus});
  saveChat(id, engine);
  state.draft = "";
  state.busy = id;
  draw();
  try {
    const r = await post(`/api/jobs/${id}/chat`, {model: engine === "locale" ? savedModelName() : "", focus, engine,
      messages: history.filter(m => m.role === "user" || m.role === "assistant").map(m => ({role: m.role, content: m.content}))});
    history.push({role: "assistant", content: r.answer, queries: r.queries, timings: r.timings});
  } catch (e) { history.pop(); alert(e.message); }
  saveChat(id, engine);
  state.busy = null;
  if (state.job.id === id && state.tab === "Assistente IA") {
    await draw();
    const log = document.querySelector("#view .chatlog");
    if (log) log.scrollTop = log.scrollHeight;
  }
}

const noWait = t => ["Perimetro", "Threat intelligence", "Analisi livelli"].includes(t) || (t === "Rilevamenti" && hubDetView() === "yara");
const go = tab => { state.tab = tab; draw(); };
const put = (url, body) => api(url, {method: "PUT", headers: {"x-pcap-analyzer": "1", "Content-Type": "application/json"}, body: JSON.stringify(body || {})});
const post = (url, body) => api(url, {method: "POST", headers: {"x-pcap-analyzer": "1", "Content-Type": "application/json"}, body: JSON.stringify(body || {})});

async function refreshList() {
  const jobs = await api("/api/jobs");
  $("#jobs").replaceChildren(...jobs.map(j => el("li", {},
    el("button", {textContent: j.name, title: j.name, className: state.job?.id === j.id ? "active" : "", onclick: () => openJob(j.id)}),
    el("button", {textContent: "✕", title: "Elimina analisi", disabled: j.status === "in corso", onclick: async () => {
      if (!confirm("Eliminare l'analisi e il PCAP copiato?")) return;
      try { await api(`/api/jobs/${j.id}`, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}}); }
      catch (e) { alert("Eliminazione non riuscita: " + (e.message || e)); refreshList(); return; }
      if (state.job?.id === j.id) location.reload(); else refreshList();
    }}))));
}

async function openJob(id) {
  clearTimeout(state.timer);
  Object.assign(state, {job: {id}, tab: "Riepilogo", seen: "", pk: {page: 0}, log: freshLog(), findings: null, filter: "", draft: "", net: {limit: 100, problems: false, host: ""}, host: {ip: "", types: [], desc: false, offset: 0}, status: "attivi", caseIp: "", problemDraft: null, lvInit: ""});
  await poll(id);
  refreshList();
}

async function poll(id) {
  const job = await api(`/api/jobs/${id}`);
  if (state.job.id !== id) return;
  state.job = job;
  if (job.mode === "livelli" && state.lvInit !== id) { state.lvInit = id; if (state.tab === "Riepilogo") state.tab = "Livelli"; }
  $("#title").textContent = job.name;
  $("#sub").textContent = `${(job.size / 1e6).toFixed(1)} MB` + (job.packets ? ` · ${num(job.packets)} pacchetti` : "");
  const chip = (label, v, extra = "") => el("span", {className: `chip ${v || ""}`, textContent: `${label}: ${v || "in attesa"}${extra}`});
  const secs = s => s ? ` (${s.toFixed(0)} s)` : "";
  $("#status").replaceChildren(
    ...(job.mode === "livelli" ? [chip("Modalità", "pronto", " a livelli")] : []),
    chip("Zeek", job.zeek, secs(job.zeek_s) + ((job.zeek_info || {}).parts > 1 ? ` · ${job.zeek_info.parts} parti` : "")+ ((job.zeek_info || {}).fallback ? " · parallelo non riuscito, usato Zeek singolo" : "")),
    chip("Pacchetti", job.index, job.index === "in corso" ? ` ${job.progress || 0}%` : secs(job.index_s)),
    ...(job.warnings || []).map(w => el("div", {className: "warn", textContent: w})),
    ...(job.status === "in corso" || job.zeek === "in corso" ? [el("button", {className: "btn mini", type: "button", textContent: "Annulla", title: "Ferma l'analisi in corso",
      onclick: () => post(`/api/jobs/${job.id}/cancel`).catch(e => alert(e.message))})] : []),
    job.mode === "livelli"
      ? ""
      : el("button", {className: "btn mini", type: "button", disabled: job.status === "in corso", textContent: "Passa a «a livelli»",
        title: "Questo file usa la vecchia modalità completa: convertilo (il pcap resta, i dati calcolati si rifanno)", onclick: () => switchMode(job)}));
  if (typeof hypoWatch === "function" && job.mode === "livelli" && state.hypoSeen !== id) { state.hypoSeen = id; hypoUI.started = false; hypoWatch(id); }  // una richiesta di ipotesi in corso riappare come indicatore
  const ready = `${job.zeek}|${job.index}|${job.layers_rev || ""}`;
  if (ready !== state.seen) { state.seen = ready; state.findings = null; draw(); }
  if (job.status === "in corso") state.timer = setTimeout(() => poll(id).catch(showError), 1500);
  else refreshList();
}

async function switchMode(job, confirmed = false) {
  const toLevels = job.mode !== "livelli";
  const warn = toLevels
    ? "Passare alla modalità a livelli scarta l'indice e l'analisi Zeek già calcolati di questo file (si possono rifare da «Livelli»). Il pcap, le valutazioni e il fascicolo restano. Continuare?"
    : "Passare alla modalità completa scarta i livelli caricati e avvia l'analisi completa (Zeek + indice), che può richiedere tempo. Il pcap resta. Continuare?";
  if (!confirmed && !confirm(warn)) return;
  try {
    state.job = await post(`/api/jobs/${job.id}/mode`, {mode: toLevels ? "livelli" : "completa"});
    state.findings = null; state.seen = ""; state.tab = toLevels ? "Livelli" : "Riepilogo"; state.lvInit = job.id;
    await openJob(job.id);
  } catch (e) { alert(e.message); }
}

const showError = e => $("#view").replaceChildren(el("p", {className: "warn", textContent: e.message}));

function menu() {
  const total = state.findings?.items.filter(f => !(((f.triage || {}).status === "falso_positivo") || (!(f.triage || {}).status && f.trusted))).length;
  const wifi = state.job?.index_info?.wifi_frames;
  // a livelli: la mappa dei MAC e la mappa di rete stanno in Grafici (L2 e L3)
  const groups = state.job?.mode === "livelli"
    ? [["Dati", ["Dati"]], ...MENU.map(([g, tabs]) => [g, tabs.filter(t => !["Livello 2", "Wi-Fi"].includes(t))])] : MENU;
  $("#menu").replaceChildren(...groups.flatMap(([group, tabs]) => {
    const vis = tabs.filter(t => t !== "Wi-Fi" || wifi);
    const single = vis.length === 1 && vis[0] === group;  // gruppo con una sola voce omonima: solo il pulsante
    const open = !menuClosed.has(group) || vis.includes(state.tab);
    const item = t => el("button", {className: t === state.tab ? "active" : "", title: t,
      onclick: () => { if (t === "Problemi") { state.only = ""; state.range = null; } go(t); }},
      ico(MENU_ICON[t] || "dot", 17), el("span", {textContent: t}),
      el("span", {className: "count", textContent: t === "Problemi" && total != null ? total : t === "Wi-Fi" ? num(wifi) : ""}));
    if (single) return [item(vis[0])];
    return [el("h4", {className: "mgroup" + (open ? "" : " closed"), title: "Comprimi / espandi", onclick: () => {
      if (menuClosed.has(group)) menuClosed.delete(group); else menuClosed.add(group);
      try { localStorage.setItem("pcap-menu-closed", JSON.stringify([...menuClosed])); } catch {}
      menu();
    }}, ico(MENU_ICON[group] || "dot", 14), el("span", {textContent: group}), el("span", {className: "chev", textContent: open ? "▾" : "▸"})),
      ...(open ? vis.map(item) : [])];
  }));
}

// ---------- Cronologia di navigazione: «Indietro» (pulsante, Alt+←, tasto indietro del mouse o del browser) ----------
const nav = {stack: [], cur: null, job: null, restoring: false};
const NAV_KEYS = ["hub", "tab", "log", "pk", "filter", "status", "caseIp", "host", "net", "only", "range"];
function navSig() {
  const t = state.tab, base = [t, state.caseIp, state.only, state.range];
  if (t === "Caso" || t === "Comportamento") base.push(state.hub.caseView, state.hub.behView);
  if (t === "Rilevamenti") base.push(state.hub.detView);
  if (t === "Dati") base.push(state.hub.dataView);
  if (t === "Problemi") base.push(state.filter, state.status);
  if (t === "Log Zeek") { const l = state.log; base.push(l.table, l.q, l.start, l.end, l.dir); }
  if (t === "Pacchetti") { const {page, ...rest} = state.pk; base.push(rest); }
  if (t === "Host") base.push(state.host.ip);
  if (t === "Rete") base.push(state.net.host, state.net.problems);
  return JSON.stringify(base);
}
const navSnap = () => ({...JSON.parse(JSON.stringify(Object.fromEntries(NAV_KEYS.map(k => [k, state[k]])))), scroll: $("main")?.scrollTop || 0});
function navTrack() {
  if (nav.job !== state.job?.id) { Object.assign(nav, {stack: [], cur: null, job: state.job?.id}); }
  if (!nav.restoring) {
    const sig = navSig();
    if (nav.cur && nav.cur.sig !== sig) {
      nav.stack.push(nav.cur.snap);
      if (nav.stack.length > 60) nav.stack.shift();
      try { history.pushState({nav: nav.stack.length}, ""); } catch {}
    }
    if (!nav.cur || nav.cur.sig !== sig) nav.cur = {sig, snap: navSnap()};
    else nav.cur.snap = navSnap();
  }
  const back = $("#back");
  if (back) back.hidden = !nav.stack.length;
}
async function navBack() {
  const snap = nav.stack.pop();
  if (!snap) return;
  nav.restoring = true;
  const {scroll, ...fields} = snap;
  Object.assign(state, fields);
  nav.cur = {sig: navSig(), snap};
  try { await draw(); } finally { nav.restoring = false; }
  $("main").scrollTop = scroll || 0;
  $("#back").hidden = !nav.stack.length;
}
$("#back").onclick = () => (history.state?.nav ? history.back() : navBack());
window.addEventListener("popstate", () => { if (nav.stack.length) navBack(); });
window.addEventListener("keydown", ev => {
  if (ev.altKey && ev.key === "ArrowLeft" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName || "")) { ev.preventDefault(); history.back(); }
});

async function draw() {
  const ticket = ++state.render;
  state.tab = hubResolve(state.tab);  // vecchi nomi (Fascicolo, Mappa d'attacco, Anomalie, Evoluzione, Pattern) → Caso / Comportamento
  await refreshEngine();
  document.body.classList.toggle("ai-compact", state.tab === "Assistente IA");  // intestazione ridotta: più spazio alla chat
  if (state.job) navTrack();
  menu();
  if (window.lvDraw && state.job?.mode === "livelli") {  // modalità a livelli: schede proprie e messaggi per i dati non ancora caricati
    try {
      const nodes = await lvDraw();
      if (nodes) { if (ticket === state.render) $("#view").replaceChildren(...nodes); return; }
    } catch (e) { if (ticket === state.render) showError(e); return; }
  }
  const layered = state.job.mode === "livelli";
  const need = noWait(state.tab) ? "pronto" : ["Pacchetti", "Livello 2", "Wi-Fi", "Pattern", "Comportamento"].includes(state.tab) ? (layered ? "pronto" : state.job.index) : layered ? "pronto" : state.job.zeek;
  if (need !== "pronto") return $("#view").replaceChildren(el("p", {textContent: need === "errore" ? "Questa fase è fallita: vedi gli avvisi." : "Analisi in corso: la sezione compare appena pronta."}));
  try {
    if (!state.findings && !noWait(state.tab)) {
      const id = state.job.id, found = await api(`/api/jobs/${id}/findings`);
      if (state.job.id !== id) return;
      state.findings = found;
      menu();
    }
    const pages = {"Riepilogo": summary, "Problemi": problems, "Log Zeek": logs, "Pacchetti": packets, "Rete": network, "Caso": hubCase, "Comportamento": hubBehavior, "Fascicolo": caseView, "Pattern": bhPage, "Host": hostView, "Livello 2": layer2, "Wi-Fi": wifiView, "File": filesView, "Assistente IA": assistant, "Report": reports, "Perimetro": perimeter, "Threat intelligence": tiPage, "Analisi livelli": lrPage, "Rilevamenti": hubDetect};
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
      ...(f.direction ? [el("span", {className: "tag", textContent: f.direction, title: "Direzione secondo il perimetro: inbound = da fuori verso di te, outbound = da te verso fuori"})]
        : f.src_zone ? [el("span", {className: "tag", textContent: `origine ${f.src_zone}`, title: "L'IP di origine è dentro (mio) o fuori (esterno) dal perimetro attuale"})] : []),
      ...[[f.src, f.src_role, "origine"], [f.dst, f.dst_role, "destinazione"]].filter(([ip, role]) => ip && role).map(([ip, role, side]) =>
        el("span", {className: "tag", textContent: `${side}: ${{uscita: "host in uscita", server: "server esposto", fidato: "host fidato", sospetto: "IP sospetto"}[role] || role}`,
          title: `${ip} ha questo ruolo nella scheda Perimetro`})),
      ...(f.manual ? [el("span", {className: "tag", textContent: f.origin === "ia" ? "Manuale (bozza IA)" : "Manuale"})] : []),
      el("span", {className: "who", textContent: [f.src, f.dst].filter(Boolean).join(" → ")})),
    el("p", {textContent: f.meaning}),
    el("p", {}, el("b", {textContent: "Cosa fare: "}), f.action),
    ...(f.intel || []).map(n => el("p", {className: n.bad ? "warn" : "note", textContent: `Reputazione di ${n.ip}: ${n.source}: ${n.text}`})),
    ...(f.triage && f.triage.note ? [el("p", {className: "note", textContent: "Nota: " + f.triage.note})] : []),
    el("small", {textContent: `${f.id} · ${f.category} · dal ${when(f.first)} al ${when(f.last)} UTC`}),
    el("div", {className: "toolbar"},
      ...(f.uids.length || (f.packet_filter?.ip && f.packet_filter?.peer) ? [btn("Analizza payload", () => showPayload(f.id), "primary")] : []),
      btn("Vedi le evidenze", () => {
        if (f.table === "packets") { state.pk = {page: 0, ...f.packet_filter}; go("Pacchetti"); }
        else { state.log = freshLog(f.table, f.search); go("Log Zeek"); }
      }),
      btn(aiText("Chiedi all'IA"), () => {
        askAssistant(`Analizza il problema ${f.id}: ${f.title}. Cosa è successo, quanto è plausibile un falso positivo e cosa verificare?`, f.id);
      }),
      ...[hostBtn(f.src), f.dst !== f.src ? hostBtn(f.dst) : null].filter(Boolean),
      ...(f.src && !trusted && !f.manual && /^[0-9a-fA-F:.]+$/.test(f.src) ? [btn("Autorizza questo IP", async () => {
        if (!confirm(`${f.src} verrà aggiunto agli host fidati (scanner o strumenti autorizzati): i suoi problemi saranno messi da parte, non cancellati.`)) return;
        try {
          const cfg = await api("/api/settings");
          if (!(cfg.trusted || []).some(e => e.net === f.src || e.net === f.src + "/32" || e.net === f.src + "/128"))
            cfg.trusted = [...(cfg.trusted || []), {net: f.src, note: `autorizzato da ${f.id}`}];
          await api("/api/settings", {method: "PUT", headers: {"x-pcap-analyzer": "1", "content-type": "application/json"}, body: JSON.stringify(cfg)});
          state.findings = await api(`/api/jobs/${state.job.id}/findings`); draw();
        } catch (e) { alert(e.message); }
      })] : []),
      ...(f.manual ? [btn("Elimina problema manuale", async () => {
        if (!confirm(`Eliminare ${f.id}?`)) return;
        await api(`/api/jobs/${state.job.id}/problems/${f.id}`, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}});
        state.findings = await api(`/api/jobs/${state.job.id}/findings`); draw();
      })] : [])),
    triageBox(f));
  return card;
}

const COLORS = ["#2563eb", "#ea580c", "#16a34a", "#9333ea", "#0891b2", "#db2777", "#a16207", "#8394b0"];
const SEVCOL = {critica: "#e5383b", alta: "#f2711c", media: "#d9a406", bassa: "#4a90e2"};
const human = n => { n = Number(n || 0); let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return `${n.toFixed(i ? 1 : 0)} ${["B", "KB", "MB", "GB", "TB"][i]}`; };
const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

// Stati di conn.log di Zeek: nome breve, cosa è successo e se di solito è normale
const CONN_STATE_INFO = {
  S0: ["Nessuna risposta", "SYN inviato, nessuna risposta: porta filtrata o host spento. Tanti = scansione."],
  S1: ["Aperta, mai chiusa", "Connessione stabilita ma non vista chiudersi (cattura interrotta o traffico lungo)."],
  SF: ["Normale", "Connessione completa: apertura e chiusura regolari."],
  REJ: ["Rifiutata", "Il server ha risposto con RST al SYN: porta chiusa. Tanti = scansione di porte."],
  S2: ["Chiusa dal client (parziale)", "Aperta e poi chiusa solo dal client; il server non ha confermato."],
  S3: ["Chiusa dal server (parziale)", "Aperta e poi chiusa solo dal server; il client non ha confermato."],
  RSTO: ["Interrotta dal client", "Il client ha chiuso di colpo con RST (dopo aver stabilito la connessione)."],
  RSTR: ["Interrotta dal server", "Il server ha chiuso di colpo con RST."],
  RSTOS0: ["Client: SYN poi RST", "Il client ha mandato SYN e poi RST senza risposta: tipico di scansioni."],
  RSTRH: ["Server: SYN-ACK poi RST", "Solo risposta del server vista, poi RST: scansione o traffico asimmetrico."],
  SH: ["Client: SYN poi FIN", "Visto solo SYN seguito da FIN, senza risposta: scansione «half-open»."],
  SHR: ["Server: SYN-ACK poi FIN", "Il server ha risposto e chiuso, senza che si veda il client: traffico asimmetrico."],
  OTH: ["Altro / a metà", "Nessun SYN visto: la cattura è partita a connessione già in corso."],
};
const connStateItem = r => { const k = String(r.value), i = CONN_STATE_INFO[k]; return {label: k, value: r.n, hint: i ? i[0] : "", title: i ? `${k} · ${i[0]}\n${i[1]}` : k}; };

function hbars(items, fmt = num) {
  const max = Math.max(...items.map(i => i.value), 1);
  return items.map(i => {
    const row = el("div", {className: "bar"}, el("span", {}, i.label, ...(i.hint ? [el("small", {className: "barhint", textContent: i.hint})] : [])), el("span", {textContent: fmt(i.value)}));
    if (i.title) row.title = i.title;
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
    const pct = 100 * i.value / total;
    return el("div", {className: "legend", title: `${i.label}: ${fmt(i.value)}`}, dot, el("span", {textContent: i.label}),
      el("span", {textContent: `${fmt(i.value)} · ${pct >= 0.1 ? pct.toFixed(1) : i.value > 0 ? "<0.1" : "0"}%`}));
  })));
}

function columns(items) {
  // molte colonne (es. TTL): numeri compatti, etichette dell'asse diradate, valori solo sulle colonne alte; il resto è nel suggerimento al passaggio del mouse
  const max = Math.max(...items.map(i => i.n), 1), many = items.length > 14, dense = items.length > 24;
  const short = n => n >= 1e6 ? `${(n / 1e6).toFixed(1).replace(".", ",")} M` : n >= 1e4 ? `${Math.round(n / 1e3)} k` : n >= 1e3 ? `${(n / 1e3).toFixed(1).replace(".", ",")} k` : String(n);
  const step = dense ? Math.ceil(items.length / 14) : 1;
  return el("div", {className: "cols" + (many ? " many" : "")}, ...items.map((i, k) => {
    const bar = el("i", {title: `${i.label}: ${num(i.n)}`});
    bar.style.height = `${88 * i.n / max}%`;
    const showVal = i.n && (!dense || i.n >= max * 0.25);
    const showLab = k % step === 0 || k === items.length - 1;
    return el("div", {}, el("span", {textContent: showVal ? (many ? short(i.n) : num(i.n)) : ""}), bar, el("span", {textContent: showLab ? i.label : "", title: i.label}));
  }));
}

// «Cosa è questa porta?»: nome e descrizione (elenco integrato/IANA), link di ricerca e spiegazione dell'IA locale con i dati della cattura.
function portPanel(proto, port) {
  const box = el("div", {className: "portpanel"}, el("small", {textContent: "Cerco…"}));
  const answer = el("div", {className: "pre", hidden: true}), msg = el("small", {});
  api(`/api/ports/${proto}/${port}`).then(info => {
    const ask = btn(aiText("Spiega con l'IA (usa i dati di questa cattura)"), async () => {
      ask.disabled = true; answer.hidden = false; answer.textContent = "L'IA sta ragionando…";
      try { answer.textContent = (await post(`/api/jobs/${state.job.id}/port-explain`, {proto, port, model: savedModelName()})).answer; }
      catch (e) { answer.textContent = e.message; }
      ask.disabled = false;
    }, "primary");
    const upd = btn("Scarica l'elenco ufficiale IANA", async () => {
      upd.disabled = true; msg.textContent = "Scarico da iana.org…";
      try { const r = await post("/api/ports/update", {}); msg.textContent = `Caricate ${num(r.ports)} porte: riapri questo pannello.`; }
      catch (e) { msg.textContent = e.message; }
      upd.disabled = false;
    });
    box.replaceChildren(
      el("p", {}, el("b", {textContent: `${proto}/${port}`}), info.name ? ` · ${info.name}` : " · nessun nome noto", el("br"),
        el("span", {textContent: info.description || "Non è nell'elenco integrato."}), info.source ? el("small", {textContent: ` (fonte: ${info.source})`}) : ""),
      el("div", {className: "toolbar"}, ask, ...info.links.map(l => el("a", {className: "btn", href: l.url, target: "_blank", rel: "noopener noreferrer", textContent: l.label + " ↗"})),
        ...(info.iana_loaded ? [] : [upd]), msg), answer,
      el("small", {textContent: "I link si aprono nel browser: l'app non invia nulla a internet da sola. L'IA usa il motore scelto in alto («Motore IA»): locale o cloud con dati anonimizzati."}));
  }).catch(e => { box.textContent = e.message; });
  return box;
}

// Pulsante che apre/chiude sotto una riga di tabella il pannello della porta.
function portButton(proto, port, columns) {
  const b = btn("Cosa è?", () => {
    const row = b.closest("tr"), next = row.nextElementSibling;
    if (next?.classList.contains("portrow")) { next.remove(); return; }
    row.after(el("tr", {className: "portrow"}, el("td", {colSpan: columns}, portPanel(proto, port))));
  });
  return b;
}

function unknownCard() {
  const result = el("pre", {className: "pre", hidden: true}), msg = el("small", {}), table = el("div", {});
  const run = btn("Esegui la diagnostica", async () => {
    run.disabled = true; msg.textContent = "Analizzo le connessioni…";
    try {
      const r = await api(`/api/jobs/${state.job.id}/unknown`);
      result.textContent = r.text; result.hidden = false; msg.textContent = "";
      copy.hidden = false;
      const rows = r.data.ports_data.filter(x => x.proto === "tcp" || x.proto === "udp");
      table.replaceChildren(...(rows.length ? [el("h4", {textContent: "Porte con dati senza servizio: clicca «Cosa è?»"}), el("div", {className: "scroll"}, el("table", {},
        el("thead", {}, el("tr", {}, ...["Porta", "Nome noto", "Connessioni", "Byte", "Sorgenti", ""].map(t => el("th", {textContent: t})))),
        el("tbody", {}, ...rows.map(x => el("tr", {}, el("td", {textContent: `${x.proto}/${x.port}`}), el("td", {textContent: x.name || "—"}), el("td", {textContent: num(x.conns)}),
          el("td", {textContent: human(x.bytes)}), el("td", {textContent: num(x.sources)}), el("td", {}, portButton(x.proto, x.port, 6)))))))] : []));
    } catch (e) { msg.textContent = e.message; }
    run.disabled = false;
  }, "primary");
  const copy = btn("Copia il rapporto", async () => {
    try { await navigator.clipboard.writeText(result.textContent); msg.textContent = "Copiato"; }
    catch { const range = document.createRange(); range.selectNodeContents(result); getSelection().removeAllRanges(); getSelection().addRange(range); msg.textContent = "Selezionato: premi Ctrl+C"; }
  });
  copy.hidden = true;
  return el("div", {className: "card"}, el("p", {className: "note", textContent: "Mostra di che cosa è fatto il traffico senza servizio riconosciuto da Zeek: "
    + "quanto sono semplici tentativi/scansioni, quali porte hanno dati, quali sorgenti lo producono e quali log di protocollo Zeek ha creato. "
    + "Puoi copiare il rapporto e incollarlo in una chat."}), el("div", {className: "toolbar"}, run, copy, msg), result, table);
}

function industrialCard(all, tables) {
  const rows = all.filter(r => r.detected + r.inferred > 0), tries = all.filter(r => r.detected + r.inferred === 0);
  const scans = tries.length ? el("p", {className: "note", textContent: "Solo tentativi, senza dati scambiati (probabili scansioni, non protocolli in uso): "
    + tries.map(r => `${r.name} ${num(r.attempts)} su porta ${r.port}`).join(" · ")}) : "";
  if (!rows.length) return el("div", {className: "card"}, el("p", {textContent: "Nessun protocollo industriale riconosciuto o con dati scambiati in questa cattura."}), scans);
  const head = ["Protocollo", "Azioni", "Connessioni", "Byte", "Client", "Server", "Da Zeek", "Dedotte (con dati)", "Solo tentativi", "Visto dal / al (UTC)"];
  const body = rows.map(r => {
    const log = tables.find(t => r.key && t.startsWith("zeek_" + r.key));
    const q = r.detected ? r.key : String(r.port);
    return el("tr", {}, el("td", {}, el("b", {textContent: r.name})),
      el("td", {}, el("div", {className: "actions"}, portButton("tcp", r.port, head.length),
        btn("Connessioni", () => { state.log = Object.assign(freshLog("zeek_conn", q)); go("Log Zeek"); }),
        ...(log ? [btn(`Log ${log.slice(5)}`, () => { state.log = freshLog(log); go("Log Zeek"); })] : []))),
      el("td", {textContent: num(r.conns)}), el("td", {textContent: human(r.bytes)}), el("td", {textContent: num(r.clients)}), el("td", {textContent: num(r.servers)}),
      el("td", {textContent: num(r.detected)}), el("td", {textContent: num(r.inferred)}), el("td", {textContent: num(r.attempts)}),
      el("td", {textContent: `${when(r.first)} → ${when(r.last)}`}));
  });
  return el("div", {className: "card"}, el("p", {className: "note", textContent: "Zeek riconosce il protocollo solo se vede un traffico valido. «Da Zeek»: connessioni classificate da Zeek. "
    + "«Dedotte»: connessioni con dati su una porta industriale che Zeek non ha classificato (un indizio, da controllare nei pacchetti). «Solo tentativi»: nessun dato scambiato "
    + "(scansioni, porte chiuse): non prova che il protocollo sia in uso."}),
    el("div", {className: "scroll"}, el("table", {}, el("thead", {}, el("tr", {}, ...head.map(t => el("th", {textContent: t})))), el("tbody", {}, ...body))), scans);
}

// ---------- Timeline interattiva (SVG, senza librerie): zoom a trascinamento, tooltip, serie a strati, problemi ----------
const TL = {start: null, end: null, metric: "conns", split: "none", log: false, host: "", hidden: new Set()};
const tlShort = (ts, span) => {
  const d = new Date(ts * 1000).toISOString();
  return span > 2 * 86400 ? d.slice(5, 16).replace("T", " ") : span > 3600 ? d.slice(5, 16).replace("T", " ") : d.slice(11, 23);
};
const tlNice = v => v >= 1e6 ? `${(v / 1e6).toFixed(v >= 1e7 ? 0 : 1)}M` : v >= 1e3 ? `${(v / 1e3).toFixed(v >= 1e4 ? 0 : 1)}k` : String(Math.round(v));

function timelinePanel(items) {
  if (TL.job !== state.job.id) Object.assign(TL, {job: state.job.id, start: null, end: null, metric: "conns", split: "none", host: "", hidden: new Set()});
  const box = el("div", {className: "card tl"});
  let data = null, token = 0;
  const metrics = [["conns", "Connessioni"], ["bytes", "Byte"], ["packets", "Pacchetti"], ["pkt_bytes", "Byte (pacchetti)"]];
  const splits = [["none", "Nessuna divisione"], ["service", "Per servizio"], ["proto", "Per protocollo"], ["state", "Per stato"]];
  const query = () => {
    const q = new URLSearchParams({metric: TL.metric, split: TL.split, buckets: 90});
    if (TL.start != null) { q.set("start", TL.start); q.set("end", TL.end); }
    if (TL.host) q.set("host", TL.host);
    return q;
  };
  async function load() {
    const mine = ++token;
    box.classList.add("busy");
    try {
      const d = await api(`/api/jobs/${state.job.id}/timeline?${query()}`);
      if (mine !== token) return;
      if (!d.available && TL.metric === "conns" && state.job.index === "pronto") { TL.metric = "packets"; return load(); }  // es. Wi-Fi: nessun log di connessione
      data = d; paint();
    } catch (e) {
      if (mine !== token) return;
      box.replaceChildren(el("p", {className: "note", textContent: e.message}), btn("Torna alle connessioni", () => { TL.metric = "conns"; TL.split = "none"; load(); }));
    }
    box.classList.remove("busy");
  }
  function paint() {
    box.classList.remove("busy");
    if (!data?.available) { box.replaceChildren(el("p", {textContent: "Nessun dato nel tempo."})); return; }
    const W = 940, H = 250, L = 52, R = 10, T = 8, B = 22, LANE = 56, pw = W - L - R, ph = H - T - B;
    const n = data.buckets, bw = pw / n, span = data.end - data.start;
    const colors = new Map(data.series.map((s, k) => [s.name, s.name === "altri" ? "#94a3b8" : COLORS[k % 8]]));
    const live = data.series.filter(s => !TL.hidden.has(s.name));
    const tot = Array.from({length: n}, (_, i) => live.reduce((a, s) => a + s.values[i], 0));
    const max = Math.max(...tot, 1);
    const yOf = v => TL.log ? ph * Math.log10(1 + v) / Math.log10(1 + max) : ph * v / max;
    const svg = sv("svg", {viewBox: `0 0 ${W} ${H + LANE}`, class: "tlsvg", role: "img", "aria-label": "Traffico nel tempo"});
    const small = !TL.log && !TL.metric.endsWith("bytes") && max <= 4, ticks = small ? max : 4;  // pochi valori: tacche intere
    for (let k = 0; k <= ticks; k++) {  // griglia e asse Y
      const v = TL.log ? Math.pow(10, Math.log10(1 + max) * k / 4) - 1 : max * k / ticks, y = T + ph - yOf(v);
      svg.append(sv("line", {x1: L, x2: W - R, y1: y, y2: y, class: "grid"}), sv("text", {x: L - 6, y: y + 3, class: "axis", "text-anchor": "end"},
        document.createTextNode(TL.metric.endsWith("bytes") ? human(v) : tlNice(v))));
    }
    for (let k = 0; k <= 5; k++) {  // asse X
      const x = L + pw * k / 5;
      svg.append(sv("text", {x, y: H - 6, class: "axis", "text-anchor": k === 0 ? "start" : k === 5 ? "end" : "middle"}, document.createTextNode(tlShort(data.start + span * k / 5, span))));
    }
    for (let i = 0; i < n; i++) {  // barre a strati
      if (!tot[i]) continue;
      let y = T + ph;
      const h = yOf(tot[i]);
      for (const s of live) {
        const hs = h * s.values[i] / tot[i];
        if (hs <= 0) continue;
        y -= hs;
        svg.append(sv("rect", {x: L + i * bw + 0.5, y, width: Math.max(bw - 1, 1), height: Math.max(hs, 0.6), fill: colors.get(s.name), class: "bar"}));
      }
    }
    // problemi: una riga per gravità, sotto il grafico
    svg.append(sv("text", {x: L - 6, y: H + 10, class: "axis", "text-anchor": "end"}, document.createTextNode("problemi")));
    const lane = [];
    SEV.forEach((sev, row) => {
      const y = H + 4 + row * 12;
      svg.append(sv("line", {x1: L, x2: W - R, y1: y + 5, y2: y + 5, class: "grid"}));
      for (const f of items) {
        if (f.severity !== sev || f.first == null) continue;
        const last = f.last ?? f.first;
        if (last < data.start || f.first > data.end) continue;
        const x1 = L + pw * clamp((f.first - data.start) / span, 0, 1), x2 = L + pw * clamp((last - data.start) / span, 0, 1);
        const r = sv("rect", {x: x1, y, width: Math.max(x2 - x1, 4), height: 9, rx: 2, fill: SEVCOL[sev], class: "mk"});
        r.append(sv("title", {}, document.createTextNode(`${f.id} [${sev}] ${f.title}`)));
        r.onclick = ev => { ev.stopPropagation(); state.only = f.id; state.filter = ""; state.status = "attivi"; go("Problemi"); };
        r.onpointerdown = ev => ev.stopPropagation();
        svg.append(r); lane.push(f);
      }
    });
    // selezione per lo zoom e cursore con tooltip
    const sel = sv("rect", {y: T, height: ph, class: "sel", visibility: "hidden"}), cur = sv("line", {y1: T, y2: T + ph, class: "cursor", visibility: "hidden"});
    const hit = sv("rect", {x: L, y: T, width: pw, height: ph, fill: "transparent", style: "cursor:crosshair"});
    svg.append(sel, cur, hit);
    const tip = el("div", {className: "tltip", hidden: true});
    const px = ev => { const r = svg.getBoundingClientRect(); return clamp((ev.clientX - r.left) * W / r.width - L, 0, pw); };
    let drag = null;
    hit.onpointerdown = ev => { drag = px(ev); hit.setPointerCapture(ev.pointerId); sel.setAttribute("visibility", "visible"); sel.setAttribute("x", L + drag); sel.setAttribute("width", 0); };
    hit.onpointermove = ev => {
      const x = px(ev), i = clamp(Math.floor(x / bw), 0, n - 1);
      cur.setAttribute("x1", L + x); cur.setAttribute("x2", L + x); cur.setAttribute("visibility", "visible");
      if (drag != null) { sel.setAttribute("x", L + Math.min(drag, x)); sel.setAttribute("width", Math.abs(x - drag)); }
      const t0 = data.start + i * data.step;
      const lines = [el("b", {textContent: `${when(t0)} → ${when(t0 + data.step)}`}), ...live.filter(s => s.values[i]).map(s => {
        const dot = el("i", {className: "dot"}); dot.style.background = colors.get(s.name);
        return el("div", {}, dot, ` ${s.name === "tutto" ? "totale" : s.name}: `, TL.metric.endsWith("bytes") ? human(s.values[i]) : num(s.values[i]));
      })];
      if (live.length > 1 && tot[i]) lines.push(el("div", {textContent: `Totale: ${TL.metric.endsWith("bytes") ? human(tot[i]) : num(tot[i])}`}));
      const here = lane.filter(f => f.first <= t0 + data.step && (f.last ?? f.first) >= t0);
      if (here.length) lines.push(el("div", {className: "note", textContent: `${here.length} problemi in questo periodo (es. ${here[0].id} ${here[0].title.slice(0, 50)})`}));
      tip.replaceChildren(...lines); tip.hidden = false;
      const r = svg.getBoundingClientRect(), left = (L + x) * r.width / W;
      tip.style.left = `${Math.min(left + 14, r.width - 250)}px`; tip.style.top = "10px";
    };
    hit.onpointerleave = () => { if (drag == null) { cur.setAttribute("visibility", "hidden"); tip.hidden = true; } };
    hit.onpointerup = ev => {
      const x = px(ev), a = Math.min(drag ?? x, x), b = Math.max(drag ?? x, x);
      drag = null; sel.setAttribute("visibility", "hidden");
      if (b - a < 6) return;  // un clic semplice non fa zoom
      TL.start = data.start + span * a / pw; TL.end = data.start + span * b / pw; load();
    };
    hit.ondblclick = () => { TL.start = TL.end = null; load(); };
    // barra degli strumenti
    const pick = (opts, key, after) => el("select", {onchange: ev => { TL[key] = ev.target.value; if (after) after(); load(); }},
      ...opts.map(([v, t]) => el("option", {value: v, textContent: t, selected: TL[key] === v})));
    const zoomBy = f => { const mid = (data.start + data.end) / 2, half = span / 2 * f; TL.start = Math.max(data.full_start, mid - half); TL.end = Math.min(data.full_end, mid + half); load(); };
    const pan = dir => { const d = span * 0.5 * dir; TL.start = clamp(data.start + d, data.full_start, data.full_end - span); TL.end = TL.start + span; load(); };
    const host = el("input", {value: TL.host, placeholder: "IP (opz.)", size: 12, title: "Mostra solo il traffico di questo host",
      onkeydown: ev => { if (ev.key === "Enter") { TL.host = host.value.trim(); load(); } }});
    const zoomed = data.start > data.full_start + 1 || data.end < data.full_end - 1;
    const bar = el("div", {className: "toolbar tlbar"},
      pick(metrics.filter(([k]) => data.has_packets || !k.includes("p")), "metric", () => { if (TL.metric.includes("p") && ["service", "state"].includes(TL.split)) TL.split = "proto"; }),
      pick(splits, "split"), host,
      el("label", {className: "inline"}, el("input", {type: "checkbox", checked: TL.log, onchange: ev => { TL.log = ev.target.checked; paint(); }}), " scala log"),
      btn("−", () => zoomBy(2)), btn("+", () => zoomBy(0.5)), btn("‹", () => pan(-1)), btn("›", () => pan(1)),
      ...(zoomed ? [btn("Tutto il periodo", () => { TL.start = TL.end = null; load(); }, "primary")] : []));
    const legend = el("div", {className: "legend2"}, ...data.series.filter(s => data.series.length > 1 || s.name !== "tutto").map(s => {
      const dot = el("i", {className: "dot"}); dot.style.background = colors.get(s.name);
      const on = !TL.hidden.has(s.name);
      return el("button", {className: "chipbtn" + (on ? "" : " off"), title: "Clic per mostrare o nascondere", onclick: () => { on ? TL.hidden.add(s.name) : TL.hidden.delete(s.name); paint(); }}, dot, s.name);
    }));
    const a = Math.floor(data.start), b = Math.ceil(data.end);
    const go2 = (tab, fn) => btn(tab.label, () => { fn(); go(tab.go); });
    const actions = el("div", {className: "toolbar"}, el("small", {textContent: `${when(data.start)} → ${when(data.end)} UTC${zoomed ? " (zoom)" : ""} · ogni barra ${data.step >= 1 ? data.step.toFixed(data.step < 10 ? 1 : 0) : data.step.toFixed(3)} s · trascina sul grafico per ingrandire, doppio clic per tornare indietro`}),
      go2({label: "Problemi in questo intervallo", go: "Problemi"}, () => { state.range = {start: a, end: b}; state.filter = ""; state.only = ""; state.status = "attivi"; }),
      ...(state.job.zeek_tables?.zeek_conn ? [go2({label: "Log di questo intervallo", go: "Log Zeek"}, () => { state.log = Object.assign(freshLog("zeek_conn"), {start: a, end: b}); })] : []),
      ...(state.job.index === "pronto" ? [go2({label: "Pacchetti di questo intervallo", go: "Pacchetti"}, () => { state.pk = {page: 0, start: data.start, end: data.end, ...(TL.host ? {ip: TL.host} : {})}; })] : []));
    const wrap = el("div", {className: "tlwrap"}, svg, tip);
    box.replaceChildren(bar, wrap, legend, actions);
  }
  load();
  return box;
}

async function summary() {
  const id = state.job.id, f = state.findings;
  const [o, c] = await Promise.all([api(`/api/jobs/${id}/overview`), api(`/api/jobs/${id}/charts`)]);
  const zeek = state.job.zeek === "pronto" && o.unit !== "pacchetti", unit = o.unit || "connessioni";  // senza Zeek: stesso riepilogo, calcolato dai pacchetti
  const kpis = el("div", {className: "kpis"}, ...SEV.map(s => el("button", {className: `kpi ${s}`,
    onclick: () => { state.filter = s; go("Problemi"); }}, el("b", {textContent: f.counts[s]}), `Gravità ${s}`)));
  const list = key => el("div", {className: "card"}, el("h3", {textContent: {sources: "Sorgenti più attive", destinations: "Destinazioni", ports: "Porte di destinazione"}[key]}),
    ...hbars((o[key] || []).map(r => ({label: String(r.value), value: r.n}))));
  const live = f.items.filter(x => !excluded(x));  // niente falsi positivi o host fidati tra i primi
  const out = [kpis, el("h2", {textContent: "Da guardare per primi"}),
    ...(live.length ? live.slice(0, 5).map(problemCard) : [el("p", {textContent: "Nessuna regola ha segnalato problemi. Non significa che il traffico sia sicuro."})])];
  if (live.length > 5) out.push(btn(`Tutti i ${live.length} problemi`, () => { state.filter = ""; go("Problemi"); }));
  if (!zeek && TL.job !== state.job.id) { TL.job = state.job.id; Object.assign(TL, {start: null, end: null, metric: "packets", split: "none", host: "", hidden: new Set()}); }
  if (o.timeline || state.job.index === "pronto") out.push(el("h2", {textContent: "Traffico nel tempo"}), timelinePanel(f.items),
    el("div", {className: "toolbar"}, btn("Evoluzione animata e calore ▸", () => { hubH().behView = "animata"; go("Comportamento"); })));
  if (!zeek) out.push(el("p", {className: "note", textContent: "Riepilogo calcolato dai pacchetti caricati (conteggi in pacchetti, non in connessioni). Applicando Zeek compaiono anche connessioni, durate, stati, servizi riconosciuti e log."}));
  const cards = [];
  if (c.hosts.length) {
    const max = Math.max(...c.hosts.map(h => Number(h.sent) + Number(h.received)), 1);
    cards.push(el("div", {className: "card"}, el("h3", {textContent: "Host con più traffico (byte)"}),
      ...c.hosts.map(h => {
        const sent = Number(h.sent), recv = Number(h.received);
        const a = el("i", {title: `inviati ${human(sent)}`}), b = el("i", {title: `ricevuti ${human(recv)}`});
        a.style.cssText = `width:${100 * sent / max}%;background:#2563eb`;
        b.style.cssText = `width:${100 * recv / max}%;background:#ea580c`;
        return el("div", {className: "hostbar"}, el("div", {}, el("span", {textContent: h.host + (h.zone ? ` · ${h.zone}` : "") + (h.role ? ` · ${h.role}` : ""), title: "mio / esterno secondo il perimetro attuale"}), el("span", {textContent: human(sent + recv)})), el("div", {className: "track"}, a, b));
      }), el("small", {textContent: "blu = inviati dall'host, arancione = ricevuti"})));
  }
  const unk = r => r.label === "(non riconosciuto)";
  const hide = !!state.hideUnknown, svc = c.services.filter(r => !(hide && unk(r)));
  const toggle = () => el("label", {className: "inline"}, el("input", {type: "checkbox", checked: hide, onchange: ev => { state.hideUnknown = ev.target.checked; draw(); }}), " nascondi «non riconosciuto»");
  if (c.services.length) cards.push(el("div", {className: "card"}, el("h3", {textContent: `Servizi (${unit}${zeek ? "" : ", dalla porta"})`}), donut(svc.map(r => ({label: r.label, value: r.conns}))), toggle()));
  if (c.services.length && c.bytes) cards.push(el("div", {className: "card"}, el("h3", {textContent: "Servizi (byte)"}),
    donut(svc.map(r => ({label: r.label, value: Number(r.bytes)})).filter(r => r.value > 0).sort((x, y) => y.value - x.value), human), toggle()));
  const dirs = (c.directions?.items || []).filter(r => r.conns > 0);
  if (dirs.length) cards.push(el("div", {className: "card"}, el("h3", {textContent: `Direzione del traffico (${c.directions.unit})`}), donut(dirs.map(r => ({label: r.label, value: r.conns}))),
    ...(dirs.some(r => r.bytes > 0) ? [el("small", {textContent: "Byte: " + dirs.map(r => `${r.label} ${human(r.bytes)}`).join(" · ")})] : []),
    el("small", {textContent: c.directions.custom ? "Secondo il perimetro che hai impostato (scheda Perimetro)." : "Perimetro non impostato: «mio» = reti private standard. Impostalo nella scheda Perimetro."})));
  if (c.protocols.length) cards.push(el("div", {className: "card"}, el("h3", {textContent: "Protocolli di trasporto"}), donut(c.protocols.map(r => ({label: r.label, value: r.conns})))));
  if (c.durations.length) cards.push(el("div", {className: "card"}, el("h3", {textContent: "Durata delle connessioni"}), columns(c.durations)));
  if (c.sizes.length) cards.push(el("div", {className: "card"}, el("h3", {textContent: "Byte per connessione"}), columns(c.sizes)));
  if (o.states) cards.push(el("div", {className: "card"}, el("h3", {textContent: "Stati delle connessioni"}), ...hbars(o.states.map(connStateItem))));
  if (state.job.mode === "livelli" && cards.length > 3) {  // un solo posto per tema: qui i tre grafici principali, il resto per livello sta in Dati ▸ Grafici
    cards.length = 3;
    cards.push(el("div", {className: "card"}, el("h3", {textContent: "Altri grafici"}), el("p", {className: "note", textContent: "Protocolli, durate, dimensioni e stati delle connessioni sono nei grafici per livello."}),
      btn("Apri «Dati ▸ Grafici»", () => go("Grafici"), "primary")));
  }
  if (zeek) out.push(el("h2", {textContent: "Traffico non riconosciuto"}), unknownCard());
  if (c.industrial?.length) out.push(el("h2", {textContent: "Protocolli industriali"}), industrialCard(c.industrial, o.tables));
  out.push(el("h2", {textContent: "Statistiche"}), el("div", {className: "cards"}, ...cards, list("sources"), list("destinations"), list("ports"),
    ...(o.tables.length ? [el("div", {className: "card"}, el("h3", {textContent: "Log disponibili"}), ...o.tables.map(t => {
      const n = (state.job.zeek_tables || {})[t];
      return el("button", {className: "btn", textContent: `${t.slice(5)} · ${num(n)}`, onclick: () => { state.tab = "Log Zeek"; state.log = freshLog(t); draw(); }});
    }))] : [])));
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
  const rOf = v => 5 + 9 * Math.sqrt(o.size(v) / maxSize);
  // Dopo la disposizione a molle i cerchi vicini possono sovrapporsi: li si allontana finché non si toccano più (nodi molto vicini restano comunque leggibili).
  for (let it = 0; it < 60; it++) { let moved = false;
    for (let i = 0; i < nodes.length; i++) for (let k = i + 1; k < nodes.length; k++) {
      const a = nodes[i], b = nodes[k]; let dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy);
      const min = rOf(a) + rOf(b) + 5; if (d >= min) continue;
      if (d < 0.01) { dx = Math.cos(i + k); dy = Math.sin(i + k); d = 1; }
      const p = (min - d) / 2 / d; a.x -= dx * p; a.y -= dy * p; b.x += dx * p; b.y += dy * p; moved = true; }
    if (!moved) break; }
  const svg = sv("svg", {viewBox: `0 0 ${W} ${H}`, class: "graph", role: "img"});
  const lines = edges.map(e => {
    const a = byId.get(e.source), b = byId.get(e.target);
    return sv("line", {x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: "#94a3b8", "stroke-opacity": "0.55",
      "stroke-width": (0.6 + 3.2 * Math.log1p(o.weight(e)) / Math.log1p(maxWeight)).toFixed(2), style: o.edgePanel ? "cursor:pointer" : ""}, sv("title", {}, o.edgeTitle(e)));
  });
  const panel = el("div", {className: "card"}, el("p", {textContent: "Clicca un nodo per i dettagli; trascina un nodo per spostarlo; trascina lo sfondo per muovere la vista; rotella per ingrandire."}));
  const top = new Set([...nodes].sort((a, b) => o.size(b) - o.size(a)).slice(0, 12).map(v => v.id));
  let selected = null;
  const circles = nodes.map(v => {
    const c = sv("circle", {cx: v.x, cy: v.y, r: rOf(v).toFixed(1), style: `fill:${o.color(v)};stroke:var(--paper);stroke-width:1.5;cursor:grab`}, sv("title", {}, o.nodeTitle(v)));
    c.addEventListener("click", () => {
      if (v.dragged) { v.dragged = false; return; }
      selected?.setAttribute("style", selected.dataset.base);
      selected = c;
      c.dataset.base = c.getAttribute("style");
      c.setAttribute("style", `fill:${o.color(v)};stroke:var(--ink);stroke-width:3`);
      panel.replaceChildren(...o.panel(v));
    });
    c.dataset.base = c.getAttribute("style");
    return c;
  });
  if (o.edgePanel) lines.forEach((ln, i) => ln.addEventListener("click", () => panel.replaceChildren(...o.edgePanel(edges[i]))));
  const labels = nodes.filter(v => top.has(v.id) || o.always(v)).map(v => sv("text", {x: v.x + 9, y: v.y - 8}, o.label(v)));
  svg.append(...lines, ...circles, ...labels);
  // Trascinamento dei singoli nodi: si muovono cerchio, etichetta e linee collegate.
  const labelOf = new Map(nodes.filter(v => top.has(v.id) || o.always(v)).map((v, i) => [v.id, labels[i]]));
  const ends = new Map(); edges.forEach((e, i) => { for (const [id, k] of [[e.source, "1"], [e.target, "2"]]) (ends.get(id) || ends.set(id, []).get(id)).push([lines[i], k]); });
  const place = (v, i) => { circles[i].setAttribute("cx", v.x); circles[i].setAttribute("cy", v.y); const t = labelOf.get(v.id); if (t) { t.setAttribute("x", v.x + 9); t.setAttribute("y", v.y - 8); }
    for (const [ln, k] of ends.get(v.id) || []) { ln.setAttribute("x" + k, v.x); ln.setAttribute("y" + k, v.y); } };
  nodes.forEach((v, i) => circles[i].addEventListener("pointerdown", e => {
    e.stopPropagation(); circles[i].setPointerCapture(e.pointerId); let last = {x: e.clientX, y: e.clientY}, total = 0; v.dragged = false;
    const move = ev => { const r = svg.getBoundingClientRect(), dx = (ev.clientX - last.x) / r.width * vb.w, dy = (ev.clientY - last.y) / r.height * vb.h; total += Math.abs(ev.clientX - last.x) + Math.abs(ev.clientY - last.y);
      last = {x: ev.clientX, y: ev.clientY}; if (total < 4) return; v.dragged = true; v.x += dx; v.y += dy; place(v, i); };
    const up = () => { circles[i].removeEventListener("pointermove", move); circles[i].removeEventListener("pointerup", up); circles[i].removeEventListener("pointercancel", up); };
    circles[i].addEventListener("pointermove", move); circles[i].addEventListener("pointerup", up); circles[i].addEventListener("pointercancel", up);
  }));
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
  const legend = el("div", {className: "legend2"}, ...[["#2563eb", "rete locale/privata"], ["#8394b0", "esterno"], ["#e5383b", "problema critico"], ["#f2711c", "alto"], ["#d9a406", "medio"], ["#4a90e2", "basso"]]
    .map(([c, t]) => { const dot = el("i", {className: "dot"}); dot.style.background = c; return el("span", {className: "legend"}, dot, el("span", {textContent: t})); }));
  const weight = e => data.bytes ? e.bytes : e.conns;
  const graph = graphView(data.nodes, data.edges, {
    size: v => data.bytes ? v.bytes : v.conns, weight,
    color: v => v.severity ? SEVCOL[v.severity] : v.internal ? "#2563eb" : "#8394b0",
    label: v => v.id, always: v => !!v.severity,
    edgeTitle: e => `${e.source} ↔ ${e.target} · ${num(e.conns)} connessioni${data.bytes ? " · " + human(e.bytes) : ""}`,
    nodeTitle: v => `${v.id} · ${num(v.conns)} connessioni`,
    panel: v => [el("h3", {textContent: v.id}),
      el("p", {textContent: `${v.internal ? "Indirizzo locale o privato" : "Indirizzo esterno"} · ${num(v.conns)} connessioni${data.bytes ? " · " + human(v.bytes) : ""}`}),
      ...(v.severity ? [el("p", {}, el("span", {className: `sev ${v.severity}`, textContent: v.severity}), " ha almeno un problema")] : []),
      el("div", {className: "toolbar"},
        btn("Vedi i flussi", () => { state.log = freshLog("zeek_conn", v.id); go("Log Zeek"); }),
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

async function discoverCard() {
  const id = state.job.id;
  const r = await api(`/api/jobs/${id}/discover`).catch(() => ({status: "assente", proposals: []}));
  const run = ai => btn(ai ? aiText("Cerca con l'IA") : "Cerca senza IA", async () => {
    await post(`/api/jobs/${id}/discover`, {ai, model: savedModelName()}); draw();
  }, ai ? "primary" : "");
  const body = [el("small", {textContent: "L'app cerca da sola le conversazioni che le regole non hanno segnalato (molti dati verso l'esterno, porte insolite, "
    + "User-Agent da strumento, DNS casuali, certificati non validi…) e prepara una bozza per ciascuna, con l'IA se la scegli. Niente viene salvato finché non confermi."}),
    el("div", {className: "toolbar"}, run(true), run(false))];
  if (r.status === "in corso") {
    body.push(el("p", {className: "note", textContent: `Ricerca in corso… ${r.done || 0}/${r.total || "?"} bozze preparate`}));
    setTimeout(() => { if (state.tab === "Problemi") draw(); }, 2500);
  } else if (r.status === "errore") body.push(el("p", {className: "warn", textContent: r.error}));
  else if (r.status === "pronto") {
    if (r.note) body.push(el("small", {textContent: r.note}));
    if (!r.proposals.length) body.push(el("p", {textContent: r.total ? "Hai già valutato tutte le proposte." : "Nessun candidato: le regole sembrano aver già coperto ciò che è sospetto in questa cattura."}));
    for (const p of r.proposals) {
      const d = p.draft, who = p.ip ? `${p.ip}${p.peer ? " → " + p.peer : ""}${p.port ? ":" + p.port : ""}` : `${p.mac} ↔ ${p.mac_peer}`;
      const msg = el("small", {});
      body.push(el("div", {className: "card"},
        el("h4", {}, el("span", {className: `sev ${d.severity}`, textContent: d.severity}), " ", d.title, p.normal ? "  (l'IA lo ritiene probabilmente normale)" : ""),
        el("small", {textContent: `${who} · ${p.source === "ia" ? "bozza dell'IA" : "bozza a regole"}`}),
        el("p", {}, el("b", {textContent: "Perché è stato scelto: "}), p.reasons.join("; ")),
        el("p", {textContent: d.meaning}), ...(d.action ? [el("small", {textContent: "Cosa fare: " + d.action})] : []),
        ...p.facts.map(f => el("small", {textContent: "• " + f})),
        el("div", {className: "toolbar"},
          btn("Conferma come problema", async () => {
            try {
              const made = await post(`/api/jobs/${id}/problems`, {...d, origin: p.source === "ia" ? "ia" : "analista"});
              await api(`/api/jobs/${id}/discover/${p.id}`, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}});
              state.findings = await api(`/api/jobs/${id}/findings`); state.status = "attivi";
              state.notice = `Problema salvato come ${made.id}.`; draw();
            } catch (e) { msg.textContent = e.message; }
          }, "primary"),
          btn("Modifica nel modulo", () => { state.problemDraft = {ip: p.ip, peer: p.peer, proto: p.proto, port: p.port, mac: p.mac, mac_peer: p.mac_peer}; draw(); }),
          ...(p.ip && p.peer ? [btn("Leggi il payload", () => showPayload({flow: {ip: p.ip, peer: p.peer, proto: p.proto, port: p.port}}))] : []),
          btn("Scarta", async () => { await api(`/api/jobs/${id}/discover/${p.id}`, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}}); draw(); }),
          msg)));
    }
  }
  return el("details", {className: "card report", open: !!inputs()["scopri.open"], ontoggle: ev => { inputs()["scopri.open"] = ev.target.open; }},
    el("summary", {textContent: "Cerca problemi non rilevati (automatico, con l'IA)"}), ...body);
}

// Problemi dello stesso tipo (3 o più): una tendina con tutti i singoli problemi elencati sotto, dal più grave; nessun riassunto al posto loro.
const GROUP_MIN = 3;
function groupedProblems(list) {
  const byKind = new Map();
  for (const x of list) { const k = x.kind || x.title; if (!byKind.has(k)) byKind.set(k, []); byKind.get(k).push(x); }
  const sevIdx = s => { const i = SEV.indexOf(s); return i < 0 ? 9 : i; };
  const out = [];
  let shown = 0;
  for (const [k, items] of byKind) {
    if (items.length < GROUP_MIN) { items.forEach(x => { out.push([sevIdx(x.severity), -(x.count || 0), problemCard(x)]); shown++; }); continue; }
    const rows = [...items].sort((a, b) => sevIdx(a.severity) - sevIdx(b.severity) || (b.count || 0) - (a.count || 0));
    const top = rows[0].severity, key = "gruppo." + k;
    const det = el("details", {className: "card report problemgroup", open: !!inputs()[key]},
      el("summary", {}, el("span", {className: `sev ${top}`, textContent: top}), " ", el("b", {textContent: `${k} — ${items.length} problemi`})),
      el("div", {}, ...rows.slice(0, 300).map(problemCard)));
    det.addEventListener("toggle", () => { inputs()[key] = det.open; persistInputs(); });
    out.push([sevIdx(top), -items.length, det]); shown += items.length;
  }
  out.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  return out.map(o => o[2]);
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
  const inRange = x => !state.range || (x.first != null && (x.last ?? x.first) >= state.range.start && x.first <= state.range.end);
  const list = f.items.filter(x => state.only ? x.id === state.only : (!state.filter || x.severity === state.filter) && show(x) && inRange(x));
  const chips = [...(state.only ? [[`Solo ${state.only}`, () => { state.only = ""; }]] : []),
    ...(state.range ? [[`Intervallo ${when(state.range.start)} → ${when(state.range.end)}`, () => { state.range = null; }]] : [])]
    .map(([t, fn]) => btn(`${t} ✕`, () => { fn(); draw(); }, "primary"));
  const prefill = state.problemDraft, notice = state.notice; state.problemDraft = null; state.notice = "";
  const form = problemForm(prefill);
  const report = el("details", {className: "card report", open: !!(prefill || notice || inputs()["problema.open"])}, el("summary", {textContent: "Segnala un problema non rilevato (a mano o con l'IA)"}), form);
  report.addEventListener("toggle", () => { inputs()["problema.open"] = report.open; persistInputs(); });
  if (prefill) {
    setTimeout(() => form.querySelector("button")?.click(), 0);
    setTimeout(() => report.scrollIntoView({behavior: "smooth", block: "start"}), 300);  // il modulo è sotto le proposte: lo si porta in vista
  }  // da una conversazione: bozza subito e si va al modulo
  const found = await discoverCard();
  return [...(notice ? [el("p", {className: "note", textContent: notice})] : []), ...(chips.length ? [el("div", {className: "toolbar"}, ...chips)] : []), found, report, el("p", {textContent: "La gravità è assegnata dalle regole dell'app (log Zeek e pacchetti): ogni voce va confermata. I falsi positivi non contano nei riepiloghi, nell'IA e nei grafici; restano consultabili e compaiono nel PDF."}), bar, statusBar,
    ...(list.length ? groupedProblems(list) : [el("p", {textContent: "Nessun problema in questa categoria."})]),
    ...f.skipped.map(x => el("small", {textContent: `Regola non eseguita: ${x}`})),
    ...((f.not_run || []).length ? [el("div", {className: "card lverr"}, el("b", {textContent: "Attenzione: alcune regole NON sono state eseguite (modalità a livelli)"}),
      el("p", {textContent: "L'assenza di problemi qui sopra non vale per queste regole: mancano i dati. Carica il livello o applica lo strumento da «Livelli»."}),
      ...f.not_run.map(n => el("div", {textContent: `• ${n.rule}: serve ${n.needs}`, title: n.detail || ""})))] : [])];
}

function savedModel() {
  try { const m = localStorage.getItem("model"); return m ? "?model=" + encodeURIComponent(m) : ""; } catch { return ""; }
}

// ---------------------------------------------------------------- Assistente IA: tre schede
const AI_TABS = ["IA locale", "IA cloud", "Impostazioni"];

const field = (label, input, hint) => el("div", {className: "field"}, el("label", {textContent: label}), input, hint ? el("small", {textContent: hint}) : "");

function msgLine() {
  const line = el("p", {className: "note"});
  line.run = async (fn, ok) => {
    line.className = "note"; line.textContent = "…";
    try { const r = await fn(); line.textContent = ok ? ok(r) : "Fatto."; return r; }
    catch (e) { line.className = "warn"; line.textContent = e.message; }
  };
  return line;
}

async function assistant() {
  const cfg = await api("/api/ai/cloud");
  state.aiTab ||= cfg.enabled ? "IA cloud" : "IA locale";
  const bar = el("div", {className: "subtabs"}, ...AI_TABS.map(t => el("button", {textContent: t, className: t === state.aiTab ? "active" : "",
    onclick: () => { state.aiTab = t; draw(); }})));
  const body = state.aiTab === "Impostazioni" ? await aiSettings(cfg) : await aiPanel(state.aiTab === "IA cloud" ? "cloud" : "locale", cfg);
  if (state.aiTab === "Impostazioni") return [bar, ...body];
  return [el("div", {className: "aihead"}, bar, body[0]), ...body.slice(1)];  // schede e stato del motore sulla stessa riga
}

// ---- Impostazioni: motore predefinito, IA locale, collegamento al servizio cloud
async function aiSettings(cfg) {
  const [local, mode] = await Promise.all([api("/api/ai?engine=locale" + savedModel().replace("?", "&")), api("/api/ai/mode")]);
  const out = [];
  const msg = msgLine();
  const def = el("select", {onchange: async () => { await msg.run(() => put("/api/ai/cloud", {enabled: def.value === "cloud"}), () => "Motore predefinito cambiato."); await refreshEngine(true); draw(); }},
    el("option", {value: "locale", selected: !cfg.enabled, textContent: "IA locale (LM Studio)"}),
    el("option", {value: "cloud", selected: cfg.enabled, textContent: "IA cloud con dati anonimizzati"}));
  out.push(el("div", {className: "card"}, el("h3", {textContent: "Motore predefinito"}),
    el("p", {textContent: "Lo usano le funzioni fuori da queste schede: «Spiega» nei problemi, bozze e ricerca di problemi, conclusioni sugli host, spiegazione delle porte. Le schede «IA locale» e «IA cloud» usano sempre il proprio motore."}),
    field("Motore", def, cfg.ready ? "" : "Per scegliere il cloud completa prima il collegamento qui sotto (chiave e consenso).")));

  const light = el("input", {type: "checkbox", id: "light", checked: mode.light});
  light.onchange = async () => { try { await put("/api/ai/mode", {light: light.checked}); } catch (e) { alert(e.message); } draw(); };
  let picked = ""; try { picked = localStorage.getItem("model") || ""; } catch {}
  const names = (local.models || []).map(m => m.id);
  if (!names.includes(picked)) picked = local.model || "";
  const chooser = local.online && names.length ? el("select", {title: "Modello di LM Studio",
    onchange: () => { try { localStorage.setItem("model", chooser.value); } catch {} draw(); }},
    ...local.models.map(m => el("option", {value: m.id, selected: m.id === picked, textContent: m.id + (m.loaded ? "" : " (non caricato)")}))) : null;
  out.push(el("div", {className: "card"}, el("h3", {textContent: "IA locale (LM Studio)"}),
    el("b", {className: local.online ? "pronto" : "errore", textContent: local.online ? `Collegata: ${local.model}` : "Non collegata (opzionale)"}),
    el("small", {textContent: local.online ? local.endpoint : `Avvia il server di LM Studio su ${local.endpoint} e riapri questa scheda.`}),
    ...(chooser ? [field("Modello", chooser)] : []),
    el("div", {}, el("label", {htmlFor: "light", title: "Per PC senza scheda video o con modelli lenti"}, light, " Modalità leggera (PC senza GPU)"),
      el("small", {textContent: mode.light ? ` attiva: prompt più corti, risposte brevi, meno passaggi, attesa fino a ${Math.round(mode.timeout / 60)} minuti per risposta. Usa un modello piccolo (es. granite-4.0-h-tiny o un 1-3B).`
        : " prompt più corti, risposte brevi e attesa lunga: da attivare se l'IA va in errore o è troppo lenta."}))));

  const provider = el("select", {}, ...Object.entries(cfg.providers).map(([k, v]) => el("option", {value: k, selected: k === cfg.provider, textContent: v.label})));
  const list = el("datalist", {id: "cloud-models"}, ...cfg.providers[cfg.provider].models.map(m => el("option", {value: m})));
  const model = el("input", {type: "text", value: cfg.model}); model.setAttribute("list", "cloud-models");
  const base = el("input", {type: "text", value: cfg.base, placeholder: cfg.providers[cfg.provider].base});
  const key = el("input", {type: "password", autocomplete: "off", placeholder: cfg.key_set ? `chiave salvata (…${cfg.key_tail})` : "incolla qui la chiave API"});
  const consent = el("input", {type: "checkbox", id: "cloud-consent", checked: cfg.consent});
  const link = msgLine();
  const body = () => ({provider: provider.value, model: model.value, base: base.value, ...(key.value ? {key: key.value} : {}), consent: consent.checked});
  provider.onchange = async () => { await put("/api/ai/cloud", {provider: provider.value}); draw(); };
  out.push(el("div", {className: "card"}, el("h3", {textContent: "IA cloud: collegamento"}),
    el("p", {textContent: "Gemini, Claude, GPT o servizi compatibili OpenAI con la tua chiave API. I dati escono SOLO anonimizzati (filtri e sessioni nella scheda «IA cloud»); le ricerche nei log restano in locale."}),
    el("p", {className: "warn", textContent: "Escono comunque porte, protocolli, quantità, orari e il testo dei payload (l'anonimizzazione è a regole: non è perfetta). Usalo solo su catture che puoi condividere con il servizio scelto."}),
    field("Servizio", provider), field("Modello", model, "Scrivi un nome o premi «Elenca modelli»."), list,
    cfg.provider === "openai" ? field("Indirizzo (solo servizi compatibili)", base, "Solo https. Vuoto = OpenAI.") : "",
    field("Chiave API", key, "Salvata solo in ai_cloud.json su questo PC (mai nello zip, mai restituita dall'app). In alternativa variabile d'ambiente AI_CLOUD_KEY."),
    el("div", {}, el("label", {htmlFor: "cloud-consent"}, consent, " Ho capito che i dati anonimizzati verranno inviati a un servizio esterno e accetto.")),
    el("div", {className: "toolbar"},
      btn("Salva", async () => { await link.run(() => put("/api/ai/cloud", body()), () => "Salvato."); draw(); }, "primary"),
      btn("Elenca modelli", () => link.run(async () => {
        await put("/api/ai/cloud", body());
        const r = await post("/api/ai/cloud/models", {}); list.replaceChildren(...r.models.map(m => el("option", {value: m}))); return r;
      }, r => `${r.models.length} modelli disponibili: scegli dal campo «Modello».`)),
      btn("Prova connessione", () => link.run(async () => { await put("/api/ai/cloud", body()); return post("/api/ai/cloud/test", {}); },
        r => `Funziona. Risposta ripristinata: «${r.reply}» (deve essere 192.168.77.31)`))),
    link, msg));
  return out;
}

// anonPanel, aiPanel e le finestre dell'Assistente IA sono in aiui.js

async function reports() {
  const id = state.job.id, analysis = await api(`/api/jobs/${id}/ai`);
  const link = (text, url) => el("a", {className: "btn primary", textContent: text, href: url});
  return [el("div", {className: "cards"},
    el("div", {className: "card"}, el("h3", {textContent: "Report tecnico"}),
      el("p", {textContent: "Panoramica, incidenti ricostruiti (cronologia unica di log, pacchetti e payload), collegamenti, problemi ed evidenze. Non usa l'IA."}), link("Scarica PDF", `/api/jobs/${id}/report`)),
    el("div", {className: "card"}, el("h3", {textContent: "Report con IA"}),
      el("p", {textContent: "Aggiunge la ricostruzione di ogni incidente, l'approfondimento dei problemi principali e la sintesi del modello locale."}),
      analysis.status === "pronto" ? link("Scarica PDF", `/api/jobs/${id}/report?with_ai=true`) : btn("Prima esegui l'analisi IA", () => go("Assistente IA"))),
    el("div", {className: "card"}, el("h3", {textContent: "Analisi per livello e IA a livelli"}),
      el("p", {textContent: "Analisi approfondita di un livello alla volta (2, 3, 4, 7, Zeek), anche senza averlo caricato, e report IA a livelli con correlazione. Si scarica in PDF o Markdown."}),
      btn("Apri «Analisi livelli»", () => go("Analisi livelli"), "primary")),
    el("div", {className: "card"}, el("h3", {textContent: "Traccia dell'IA"}),
      el("p", {textContent: "File Markdown con tutto ciò che l'IA ha ricevuto, cercato e risposto (chat e analisi), con i tempi di ogni chiamata e una diagnosi automatica. Serve a rivedere perché una risposta è lenta o povera."}),
      el("a", {className: "btn", textContent: "Scarica ultima esecuzione", href: `/api/jobs/${id}/ai-trace?run=ultima`}),
      el("a", {className: "btn", textContent: "Scarica le ultime 12", href: `/api/jobs/${id}/ai-trace?run=tutte`})))];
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
    return [top, el("p", {textContent: "Tutto ciò che un host ha fatto, in ordine di tempo: connessioni, DNS, HTTP, TLS, problemi. Scrivi un IP, oppure clicca un indirizzo in Problemi, Rete o Log Zeek."}),
      ...(seen.length ? [el("h3", {textContent: "Host con problemi"}), el("div", {className: "toolbar"}, ...seen.map(ip => btn(ip, () => openHost(ip))))] : [])];
  }
  const q = new URLSearchParams({types: h.types.join(","), offset: h.offset, limit: 200, desc: h.desc});
  const d = await api(`/api/jobs/${state.job.id}/host/${encodeURIComponent(h.ip)}?${q}`);
  const c = d.summary.connections, p = d.summary.packets;
  const facts = [];
  const cu = c?.unit === "pacchetti" ? "pacchetti" : "connessioni";  // senza Zeek i conteggi sono in pacchetti
  if (c) facts.push(`${num(c.outgoing)} ${cu} in uscita, ${num(c.incoming)} in entrata, ${num(c.peers)} host diversi`,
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
      btn("Threat intel", ev => { const r = ev.target.getBoundingClientRect(); tiOpen(d.ip, r.left, r.bottom + 6); }),
      btn(aiText("Chiedi all'IA"), () => {
        askAssistant(`Analizza l'host ${d.ip}: cosa ha fatto, è coerente con un comportamento normale e cosa verificare? Usa i log e i pacchetti.`);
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
const plainNet = net => net.replace(/\/(32|128)$/, "");  // un IP singolo si mostra come IP: «/32» a vista fa credere che le reti siano state cambiate
const toText = entries => entries.map(e => `${plainNet(e.net)}${(e.name || e.note) ? "  " + (e.name || e.note) : ""}`).join("\n");
// Server esposti: «IP o rete  [porte]  nome»; le porte sono facoltative («80,443» o «8000-8100»), senza porte vale per tutte.
const PORTS_RE = /^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$/;
const exposedOf = text => linesOf(text).map(e => {
  const [first, ...rest] = e.name.split(/\s+/);
  return PORTS_RE.test(first || "") ? {net: e.net, ports: first, note: rest.join(" ")} : {net: e.net, ports: "", note: e.name};
});
const exposedText = entries => entries.map(e => [plainNet(e.net), e.ports, e.note].filter(Boolean).join("  ")).join("\n");

// Indicatori di compromissione: feed locali (nessuna quota), liste proprie, e verifica a richiesta su AbuseIPDB/VirusTotal (chiavi, quote, cache: vedi intel.py)
// Pagina «Threat intelligence» (prima era il punto 6 della scheda Perimetro): feed, liste proprie, chiavi e verifica degli IP.
async function tiPage() {
  const tabs = hubTabs([["trovati", "Indicatori nel pcap"], ["feed", "Feed e aggiornamenti"]], tiState.tab, v => { tiState.tab = v; draw(); });
  return [el("h2", {textContent: "Threat intelligence"}), tabs,
    ...(tiState.tab === "feed"
      ? [el("p", {className: "note", textContent: "Qui gestisci le fonti di indicatori. I feed valgono per tutte le analisi; dopo un aggiornamento i problemi e l'elenco «Indicatori nel pcap» si ricalcolano da soli."}), await intelCard()]
      : [el("p", {className: "note", textContent: "Gli IP di questa cattura che compaiono nei feed, dal più critico. La criticità tiene conto della fonte (un C2 noto pesa più di una lista di attaccanti), del traffico reale con i tuoi host (comunicazione avvenuta o solo tentativo), delle reputazioni già verificate e dei problemi collegati."}),
        ...(await tiFoundView())])];
}

async function intelCard() {
  const card = el("div", {className: "card perim"}), msg = el("p", {className: "note", textContent: ""});
  const say = (t, bad = false) => { msg.textContent = t; msg.className = bad ? "warn" : "note"; };
  const hdr = {"x-pcap-analyzer": "1", "content-type": "application/json"}, post = (u, b) => api(u, {method: "POST", headers: hdr, body: JSON.stringify(b)});
  const day = t => t ? new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC" : "mai";
  const build = async () => {
    const d = await api("/api/intel" + (state.job ? `?job_id=${state.job.id}` : ""));
    const feeds = el("div", {}, ...d.feeds.map(f => el("div", {className: "row2"}, el("b", {textContent: f.name}),
      el("small", {textContent: ` ${num(f.count)} indicatori · aggiornato ${day(f.updated)}`}),
      ...(f.error ? [el("small", {className: "warn", textContent: ` · ultimo scarico non riuscito: ${f.error}` + (f.needs_key && !d.abusech ? " (abuse.ch può richiedere una chiave gratuita: vedi sotto)" : "")})] : []),
      ...(f.custom ? [] : [btn("Aggiorna", async () => { say("Scarico…"); try { const r = await post("/api/intel/update", {feed: f.id}); say(r.errors.length ? r.errors.join("\n") : `${f.name}: aggiornato.`, !!r.errors.length); card.replaceWith(await intelCard()); } catch (e) { say(e.message, true); } })]),
      ...(f.count ? [btn("Rimuovi", async () => { await post("/api/intel/remove", {feed: f.id}); card.replaceWith(await intelCard()); })] : []))));
    const name = el("input", {placeholder: "Nome della lista", size: 24}), text = el("textarea", {rows: 3, spellcheck: false, placeholder: "203.0.113.9  C2 del SOC\n198.51.100.0/24  rete segnalata"});
    const file = el("input", {type: "file", accept: ".txt,.csv,.list,text/plain", onchange: async () => { const f = file.files[0]; if (f) { text.value = await f.text(); if (!name.value) name.value = f.name.replace(/\.[^.]+$/, ""); } }});
    const keyBox = (id, label) => el("input", {type: "password", placeholder: d.keys[id] ? `${label}: chiave salvata (scrivi per cambiarla)` : `${label}: incolla la chiave`, size: 36, autocomplete: "off"});
    const kA = keyBox("abuseipdb", "AbuseIPDB"), kV = keyBox("virustotal", "VirusTotal");
    const kX = el("input", {type: "password", placeholder: d.abusech ? "abuse.ch: chiave salvata (scrivi per cambiarla)" : "abuse.ch Auth-Key (facoltativa, gratuita)", size: 36, autocomplete: "off"});
    const auto = el("select", {onchange: async () => { try { await api("/api/intel/auto", {method: "PUT", headers: hdr, body: JSON.stringify({hours: Number(auto.value)})}); say(Number(auto.value) ? "Aggiornamento automatico attivo." : "Aggiornamento automatico disattivato."); } catch (e) { say(e.message, true); } }},
      ...[[0, "mai (solo a mano)"], [6, "ogni 6 ore"], [24, "ogni giorno"], [72, "ogni 3 giorni"], [168, "ogni settimana"]].map(([v, t]) => el("option", {value: v, textContent: t, selected: v === d.auto_hours})));
    const q = Object.values(d.usage).map(u => `${u.name} ${u.used}/${u.limit} richieste oggi`).join(" · ");
    const out = el("div", {});
    const show = r => out.replaceChildren(...(r.message ? [el("p", {className: "warn", textContent: r.message})] : []),
      el("p", {className: "note", textContent: r.running ? `Verifica in corso: ${r.done}/${r.total} (VirusTotal ammette 4 richieste al minuto)…` : r.total ? `Verificati ${r.done} IP.` : ""}),
      ...(r.results || []).length ? [el("div", {className: "lvscroll"}, el("table", {className: "lvtbl"}, el("tr", {}, el("th", {textContent: "IP"}), el("th", {textContent: "Esito"})),
        ...r.results.map(x => el("tr", {style: x.checks.some(c => c.bad) ? "color:var(--critica);font-weight:700" : ""}, el("td", {textContent: x.ip}), el("td", {textContent: x.checks.map(c => `${c.source}: ${c.text}`).join(" · ")})))))] : []);
    show(d.run);
    const poll = async () => { const r = await api("/api/intel"); show(r.run); if (r.run.running) setTimeout(poll, 3000); else state.findings = null; };
    if (d.run.running) setTimeout(poll, 3000);
    const ready = Object.values(d.keys).some(Boolean);
    return [el("h3", {textContent: "Feed di indicatori di compromissione (IOC) e reputazione degli IP"}),
      el("p", {textContent: "Gli IP della cattura vengono confrontati con liste di indicatori scaricate sul tuo PC (nessuna quota, nessun IP esce): un tuo host che comunica con un C2 noto diventa un problema «Indicatori di compromissione». "
        + "Serve internet solo per scaricare: se sei offline importa un file. I feed pronti sono abuse.ch (Feodo, ThreatFox, SSLBL), Spamhaus DROP, Emerging Threats, blocklist.de, CINS, GreenSnow e i nodi di uscita Tor (questi ultimi non sono per forza malevoli). "
        + "Su qualunque IP, in qualsiasi finestra, il tasto destro apre la scheda «Threat intelligence»: feed locali, reputazione già in cache e collegamenti a VirusTotal, AbuseIPDB, OTX, GreyNoise, Shodan e altri."}),
      feeds, el("div", {className: "row2"}, el("label", {}, "Scarico automatico dei feed in background (anche all'avvio dell'app): ", auto)),
      btn("Aggiorna tutti i feed", async () => { say("Scarico…"); try { const r = await post("/api/intel/update", {feed: "all"}); say(r.errors.length ? r.errors.join("\n") : "Feed aggiornati.", !!r.errors.length); card.replaceWith(await intelCard()); } catch (e) { say(e.message, true); } }, "primary"),
      el("h4", {textContent: "Importa una lista (testo o file)"}), el("div", {className: "row2"}, name, file), text,
      btn("Importa", async () => { try { const r = await post("/api/intel/import", {name: name.value, text: text.value}); say(`Importati ${r.count} indicatori.`); card.replaceWith(await intelCard()); } catch (e) { say(e.message, true); } }),
      el("h4", {textContent: "Verifica a richiesta (AbuseIPDB, VirusTotal)"}),
      el("small", {textContent: "Limiti dei piani gratuiti: VirusTotal 4 richieste al minuto e 500 al giorno (solo uso non commerciale); AbuseIPDB 1.000 al giorno. Si verificano solo i principali IP esterni dei problemi, con cache di 7 giorni. "
        + "Attenzione: l'IP viene comunicato al servizio (non si può anonimizzare). Le chiavi restano nel file intel_config.json accanto all'app, fuori dallo zip e dal repository."}),
      el("div", {className: "row2"}, kA), el("div", {className: "row2"}, kV), el("div", {className: "row2"}, kX),
      btn("Salva chiavi", async () => { try { await api("/api/intel/keys", {method: "PUT", headers: hdr, body: JSON.stringify({abuseipdb: kA.value || null, virustotal: kV.value || null, abusech: kX.value || null})}); say("Chiavi salvate."); card.replaceWith(await intelCard()); } catch (e) { say(e.message, true); } }),
      el("small", {textContent: " " + q}),
      el("div", {className: "row2"}, btn(state.job ? `Verifica i principali IP esterni di questa analisi (${(d.candidates || []).length})` : "Apri un'analisi per verificarne gli IP", async () => {
        if (!state.job) return;
        try { await post(`/api/jobs/${state.job.id}/intel/check`, {limit: 30}); say("Verifica avviata."); setTimeout(poll, 1500); } catch (e) { say(e.message, true); }
      }, ready && state.job ? "primary" : "")), out, msg];
  };
  card.replaceChildren(...await build());
  return card;
}

async function perimeter() {
  const cfg = await api("/api/settings");
  const area = (key, value, rows, placeholder) => keep(key, el("textarea", {rows, value, spellcheck: false, placeholder}));
  const mine = area("perimetro.mio", toText(cfg.perimeter), 5, "192.168.88.0/23  uffici\n10.20.0.0 255.255.0.0  server\n10.30.0.10-10.30.0.50  laboratorio\n203.0.113.7  sito web");
  const exposed = area("perimetro.esposti", exposedText(cfg.exposed || []), 4, "203.0.113.7  80,443  sito web\n10.20.0.5  22  bastion SSH\n10.20.0.9  sistema SCADA (tutte le porte)");
  const outbound = area("perimetro.uscita", toText((cfg.outbound || []).map(e => ({net: e.net, name: e.note}))), 4, "192.168.1.0/24  postazioni degli uffici\n10.20.0.30  server aggiornamenti");
  const watch = area("perimetro.sospetti", toText((cfg.watch || []).map(e => ({net: e.net, name: e.note}))), 3, "203.0.113.50  server C2 noto\n198.51.100.0/24  rete segnalata dal SOC");
  const trusted = area("perimetro.fidati", toText(cfg.trusted.map(e => ({net: e.net, name: e.note}))), 4, "198.51.100.20  scanner di vulnerabilità del fornitore\n192.168.1.5  scanner interno");
  const msg = el("p", {className: state.perimWarn ? "warn" : "note", textContent: state.perimMsg || "", style: "white-space:pre-line"});
  const scanMin = keep("perimetro.scan", el("input", {type: "number", min: 20, max: 65535, value: cfg.scan_min, style: "width:110px"}));
  const scanOut = keep("perimetro.scanout", el("select", {}, ...[["normal", "Come le altre scansioni"], ["lower", "Gravità ridotta di un livello"], ["ignore", "Non segnalarle"]]
    .map(([v, t]) => el("option", {value: v, textContent: t, selected: (cfg.scan_out || "lower") === v}))));
  const save = label => btn(label, async () => {
    const id = state.job?.id, total = f => f ? SEV.reduce((n, k) => n + (f.counts[k] || 0), 0) : 0;
    try {
      msg.textContent = "Salvo e rianalizzo…"; msg.className = "note";
      const before = id ? await api(`/api/jobs/${id}/findings`).catch(() => null) : null;
      const saved = await api("/api/settings", {method: "PUT", headers: {"x-pcap-analyzer": "1", "content-type": "application/json"},
        body: JSON.stringify({perimeter: linesOf(mine.value), trusted: linesOf(trusted.value).map(e => ({net: e.net, note: e.name})), scan_min: scanMin.value,
          scan_out: scanOut.value, exposed: exposedOf(exposed.value), outbound: linesOf(outbound.value).map(e => ({net: e.net, note: e.name})),
          watch: linesOf(watch.value).map(e => ({net: e.net, note: e.name}))})});
      forget("perimetro."); state.findings = null;
      const after = id ? await api(`/api/jobs/${id}/findings`).catch(() => null) : null;
      const lines = ["Salvato."];
      if (before && after) lines[0] = `Salvato e rianalizzato: problemi ${total(before)} → ${total(after)} (` + SEV.map(k => `${k} ${before.counts[k]} → ${after.counts[k]}`).join(", ") + ").";
      else if (id) lines[0] = "Salvato. I problemi di questa analisi si ricalcolano alla prossima lettura.";
      if ((saved.notes || []).length) lines.push("Righe lette così: " + saved.notes.join("; "));
      state.perimMsg = lines.join("\n"); state.perimWarn = false;
      await draw();
    } catch (e) { state.perimMsg = e.message; state.perimWarn = true; msg.textContent = e.message; msg.className = "warn"; }
  }, "primary");
  const sug = state.job ? await api(`/api/jobs/${state.job.id}/perimeter-suggestions`).catch(() => null) : null;
  // «Suggeriti da questa analisi»: un clic aggiunge la riga alla lista (se non c'è già).
  const chips = (rows, box, text, label) => {
    const fresh = (rows || []).filter(r => !r.listed);
    if (!fresh.length) return [];
    return [el("div", {className: "sugg"}, el("small", {textContent: "Da questa analisi (clic per aggiungere): "}),
      ...fresh.map(r => el("button", {type: "button", className: "chipbtn", title: label(r), onclick: ev => {
        const line = text(r);
        if (!box.value.split("\n").some(l => l.trim() === line)) box.value = (box.value.trim() ? box.value.trim() + "\n" : "") + line;
        box.dispatchEvent(new Event("input", {bubbles: true})); ev.target.disabled = true;
      }}, `+ ${text(r)}`)))];
  };
  // «Aggiungi tutti»: un solo clic per tutti i server rilevati, con le porte raggruppate per IP («IP  80,443,8443»)
  const addAllServers = (rows, box) => {
    const fresh = (rows || []).filter(r => !r.listed), byIp = new Map();
    fresh.forEach(r => byIp.set(r.ip, [...(byIp.get(r.ip) || []), r.port]));
    if (!fresh.length) return [];
    return [el("div", {className: "sugg"}, btn(`Aggiungi tutti i server rilevati (${byIp.size} IP, ${fresh.length} porte)`, () => {
      const have = box.value.split("\n").map(l => l.trim());
      const lines = [...byIp].map(([ip, ports]) => `${ip}  ${[...new Set(ports)].sort((a, b) => a - b).join(",")}`).filter(l => !have.includes(l));
      box.value = (box.value.trim() ? box.value.trim() + "\n" : "") + lines.join("\n");
      box.dispatchEvent(new Event("input", {bubbles: true}));
      state.perimMsg = `Aggiunte ${lines.length} righe all'elenco: controllale e premi «Salva e rianalizza».`; state.perimWarn = false;
      msg.textContent = state.perimMsg; msg.className = "note";
    }, "primary"), el("small", {textContent: " Elenca solo IP del tuo perimetro che hanno risposto (non con un RST) a sessioni iniziate da IP esterni; le porte chiuse e le scansioni non compaiono."}))];
  };
  const section = (n, title, what, effect, example, box, extra = []) => el("div", {className: "card perim"},
    el("h3", {}, el("span", {className: "stepnum", textContent: n}), title), el("p", {textContent: what}), el("small", {textContent: effect}), box, ...extra);
  let effect = [];
  if (state.job) {
    const d = await api(`/api/jobs/${state.job.id}/directions`).catch(() => null);
    if (d && d.total) effect = [el("h3", {textContent: "Effetto su questa analisi"}),
      el("p", {textContent: `${num(d.total)} ${d.unit || "connessioni"}: ` + Object.entries(d.counts).map(([k, v]) => `${k} ${num(v)}`).join(" · ") +
        (d.unit ? "" : ` · direzione incerta ${num(d.uncertain)}`)}),
      el("small", {textContent: "Il verso è quello del primo pacchetto visto (originatore Zeek). Le connessioni TCP che non iniziano con un SYN (cattura partita a metà) sono marcate «incerte»: il verso potrebbe essere invertito."})];
  }
  if (state.job) {
    const q = await api(`/api/jobs/${state.job.id}/direction-quality`).catch(() => null);
    if (q && q.flows) effect.push(el("h3", {textContent: "Quanto è sicuro il verso delle sessioni (pacchetti)"}),
      el("p", {textContent: `${num(q.flows)} sessioni TCP/UDP: ` + q.evidence.filter(e => e.flows).map(e => `${num(e.flows)} da ${e.name}`).join(" · ")}),
      el("small", {textContent: `Il verso di una sessione è quello client → server, non quello del singolo pacchetto: si decide dall'handshake TCP, poi dalle tue indicazioni (host in uscita, server esposti con porte), poi dalle porte (53, 80, 443… contro porte alte), infine dal primo pacchetto. `
        + (q.weak_share > 20 ? `Attenzione: il ${q.weak_share}% delle sessioni ha una prova debole. Aggiungi i server esposti e gli host in uscita per renderle sicure.` : `Prove deboli: ${q.weak_share}%.`)}));
  }
  return [el("h2", {textContent: "Perimetro, server esposti, host in uscita e scanner"}),
    el("div", {className: "card"}, el("p", {textContent: "Qui dici all'app com'è fatta la tua rete, così capisce cosa è normale. Quattro elenchi, tutti facoltativi, uno per riga: «IP o rete  nome». "
      + "Le righe che iniziano con # sono ignorate. Dopo aver salvato, i problemi si ricalcolano da soli (Zeek non si rifà). "
      + "Scrivi le reti come 192.168.88.0/23, oppure «192.168.88.0 /23», «192.168.88.0 255.255.254.0» o un intervallo «192.168.88.10-192.168.88.50»: "
      + "un IP scritto da solo vale solo per quell'IP, quindi per una rete serve il prefisso o la maschera."}),
      el("pre", {className: "pre", textContent: "   INTERNET  ──(inbound)──▶  [ server esposti ]  ┐\n"
        + "   scanner noti ─(inbound)─▶                     ├─ il TUO perimetro\n"
        + "   INTERNET  ◀─(outbound)──  [ host in uscita ]  ┘"}),
      el("small", {textContent: cfg.custom ? "Perimetro personalizzato attivo: «mio» è solo ciò che è nel primo elenco; «esterno» è tutto il resto (esclusi loopback, link-local, multicast, broadcast)."
        : "Nessun perimetro impostato: si usano le reti private standard (10.x, 172.16-31.x, 192.168.x) come «mie»."}),
      el("div", {className: "toolbar"}, save("Salva e rianalizza"), msg)),
    section("1", "I miei IP e reti", "Tutto ciò che è tuo: reti interne e IP pubblici che ti appartengono.",
      "Serve a distinguere inbound (da fuori verso di te), outbound (da te verso fuori) e traffico interno.", "", mine),
    section("2", "Server raggiungibili da fuori (inbound attesi)", "I tuoi IP che devono ricevere sessioni da internet, con le porte se vuoi limitarle: «IP  80,443  nome». "
      + "Senza porte vale per tutte.",
      "Se compili questo elenco, ogni sessione dall'esterno verso un IP o una porta che NON c'è diventa un problema («Esposizione»). Vuoto = nessun controllo.", "", exposed,
      [...addAllServers(sug?.exposed, exposed), ...chips(sug?.exposed, exposed, r => `${r.ip}  ${r.port}`,
        r => `${r.proto}/${r.port}: ${num(r.n)} sessioni da ${num(r.sources)} IP esterni (da ${r.from || "Zeek"})`)]),
    section("3", "Host che escono verso internet (outbound normali)", "I tuoi IP che è normale vedere connettersi all'esterno (postazioni, server di aggiornamento…).",
      "Se uno di questi prova molti bersagli esterni non viene segnalato come scanner. Le scansioni verso la rete interna restano segnalate.", "", outbound,
      [...(sug?.outbound || []).some(r => !r.listed) ? [el("div", {className: "sugg"}, btn("Aggiungi tutti gli host in uscita rilevati", () => {
        const have = outbound.value.split("\n").map(l => l.trim()), lines = sug.outbound.filter(r => !r.listed).map(r => r.ip).filter(l => !have.includes(l));
        outbound.value = (outbound.value.trim() ? outbound.value.trim() + "\n" : "") + lines.join("\n");
        outbound.dispatchEvent(new Event("input", {bubbles: true}));
        state.perimMsg = `Aggiunti ${lines.length} host: controllali e premi «Salva e rianalizza».`; msg.textContent = state.perimMsg; msg.className = "note";
      }, "primary"))] : [], ...chips(sug?.outbound, outbound, r => r.ip, r => `${num(r.n)} sessioni verso ${num(r.targets)} host esterni`)]),
    section("4", "Scanner autorizzati e host fidati", "IP che possono scansionare o fare cose che sembrano attacchi perché è il loro lavoro (scanner di vulnerabilità, monitoraggio). "
      + "Di solito sono esterni e arrivano come inbound.",
      "I problemi che hanno questi IP come sorgente sono messi da parte: non contano nei riepiloghi, nell'IA e nel PDF finché non li valuti tu. "
      + "Il perimetro (punto 1) NON nasconde i problemi di un tuo host che fa scansioni dentro la rete locale (es. una scansione ARP da un IP interno): per quelli usa questo elenco o il pulsante «Autorizza questo IP» sul problema.", "", trusted,
      chips(sug?.scanners, trusted, r => r.ip, r => `prova ${num(r.ports)} porte su ${num(r.hosts)} host (${num(r.n)} tentativi falliti): aggiungilo solo se è uno scanner tuo`)),
    section("4b", "IP sospetti (facoltativo)", "IP o reti che consideri malevoli (indicatori del SOC, blocklist, C2 noti). Oltre a questi, l'app considera sospetti gli IP esterni che nell'analisi scansionano o attaccano.",
      "Gli host con un ruolo (host in uscita, server esposti, fidati) sono di base affidabili, ma se scambiano traffico con un IP sospetto compare un problema «Contatto con IP sospetto» e l'host diventa rosso nei grafici di comportamento.", "", watch),
    el("div", {className: "card perim"}, el("h3", {}, el("span", {className: "stepnum", textContent: "5"}), "Quando segnalare una scansione"),
      el("small", {textContent: "Soglia: una sorgente è una scansione solo se prova almeno questo numero di porte (o host) diversi senza riuscire a connettersi. "
        + "Consigliato 100–200. La gravità cresce con la dimensione: sotto 500 bassa, da 500 media, da 1000 alta, da 10000 critica; conta anche il numero di host e di tentativi."}),
      el("div", {className: "toolbar"}, el("label", {}, "Soglia minima ", scanMin)),
      el("small", {textContent: "Un tuo IP che prova solo bersagli esterni di solito non è uno scanner. Per gli host non elencati al punto 3:"}),
      el("div", {className: "toolbar"}, scanOut)),
    el("div", {className: "toolbar"}, save("Salva e rianalizza"), msg), ...effect, ...(await rulesCard()),
    el("small", {textContent: "Le liste sono globali (file settings.json accanto all'app) e valgono per tutte le analisi. L'analisi IA già eseguita non viene rifatta."})];
}

async function logs() {
  const s = state.log;
  const tables = Object.keys(state.job.zeek_tables || {});
  if (!tables.length)  // es. cattura Wi-Fi: Zeek non produce log
    return [el("h2", {textContent: state.tab}), el("p", {className: "note", textContent: "Zeek non ha prodotto log di connessione per questa cattura "
      + "(succede con il solo Wi-Fi 802.11 o con traffico senza IP). Usa le schede Wi-Fi, Livello 2 e Pacchetti, che leggono direttamente i pacchetti."})];
  if (!tables.includes(s.table)) s.table = tables.includes("zeek_conn") ? "zeek_conn" : tables[0];
  const query = new URLSearchParams({q: s.q, page: s.page, sort: s.sort, desc: s.desc, direction: s.table === "zeek_conn" ? s.dir || "" : ""});
  if (s.start != null) { query.set("start", s.start); query.set("end", s.end); }
  let data;
  try { data = await api(`/api/jobs/${state.job.id}/logs/${s.table}?${query}`); }
  catch (e) {  // es. modalità a livelli con Zeek rimosso o scartato: il log non c'è più
    return [el("h2", {textContent: state.tab}), el("p", {className: "note", textContent: `Il log «${s.table}» non è disponibile (${e.message}). ${state.job.mode === "livelli" ? "In modalità a livelli applica Zeek da «Livelli»." : ""}`})];
  }
  const cols = [...FIRST.filter(c => data.columns.includes(c)), ...data.columns.filter(c => !FIRST.includes(c))];
  const search = el("input", {value: s.q, placeholder: "Cerca (es. 10.0.0.1 S0) e premi Invio", size: 36,
    onkeydown: e => { if (e.key === "Enter") { s.q = search.value; s.page = 0; draw(); } }});
  const bar = el("div", {className: "toolbar"}, search, ...pager(s, data),
    ...(s.start != null ? [btn(`Intervallo ${when(s.start)} → ${when(s.end)} ✕`, () => { s.start = s.end = null; s.page = 0; draw(); }, "primary")] : []));
  if (s.table === "zeek_conn") {
    const dirs = [["", "tutte le direzioni"], ["inbound", "inbound (da fuori)"], ["outbound", "outbound (dal mio perimetro)"], ["interna", "interne"], ["esterna", "solo esterne"], ["altro", "altro (multicast...)"], ["incerta", "direzione incerta"]];
    bar.prepend(el("select", {title: "Direzione rispetto al perimetro (scheda Perimetro)", onchange: ev => { s.dir = ev.target.value; s.page = 0; draw(); }},
      ...dirs.map(([v, t]) => el("option", {value: v, textContent: t, selected: (s.dir || "") === v}))));
  }
  {
    const pick = el("select", {onchange: () => { Object.assign(s, {table: pick.value, page: 0, sort: ""}); draw(); }},
      ...Object.keys(state.job.zeek_tables).map(t => el("option", {value: t, textContent: t === "zeek_conn" ? "conn (flussi)" : t.slice(5), selected: t === s.table})));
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
  const svc = el("select", {title: "Protocolli trovati con la scansione normale (porte e contenuto del livello 7): «?» = dedotto dalla porta, non dal contenuto"}, el("option", {value: "", textContent: "tutti i protocolli (scansione)"}));
  const zsvc = el("select", {title: "Protocolli classificati da Zeek (conn.log)", style: "display:none"}, el("option", {value: "", textContent: "tutti i protocolli (Zeek)"}));
  api(`/api/jobs/${state.job.id}/services-found`).then(r => {
    for (const x of r.scan) svc.append(el("option", {value: x.value, textContent: `${x.label} · ${num(x.n)}`, selected: s.service === x.value}));
    if (r.zeek) { zsvc.style.display = ""; for (const x of r.zeek) zsvc.append(el("option", {value: x.value, textContent: `${x.label} · ${num(x.n)}`, selected: s.zeek_service === x.value})); }
  }).catch(() => {});
  const apply = () => {
    state.pk = {page: 0};
    if (svc.value) state.pk.service = svc.value;
    if (zsvc.value) state.pk.zeek_service = zsvc.value;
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
  const bar = el("div", {className: "toolbar"}, ip, peer, mac, macPeer, proto, svc, zsvc, port, el("button", {textContent: "Filtra", onclick: apply}),
    el("button", {textContent: "Azzera", onclick: () => { state.pk = {page: 0}; draw(); }}), ...pager(s, data));
  const note = s.peer ? el("p", {textContent: `Conversazione ${s.ip}${s.sport != null ? ":" + s.sport : ""} ↔ ${s.peer}${s.port != null ? ":" + s.port : ""}`})
    : s.mac && s.mac_peer ? el("p", {textContent: `Conversazione tra le interfacce ${s.mac} ↔ ${s.mac_peer}`})
    : s.mac || s.mac_peer ? el("p", {textContent: `Pacchetti del MAC ${s.mac || s.mac_peer}`}) : "";
  const empty = !data.rows.length && data.present && Object.keys(data.present).length
    ? el("p", {className: "note", textContent: `Nessun pacchetto corrisponde ai filtri. Nel file ci sono: ${Object.entries(data.present).map(([k, n]) => `${k} ${num(n)}`).join(", ")}`
      + (state.job.mode === "livelli" ? ". In modalità a livelli le porte e i flag compaiono solo se il file contiene TCP/UDP e il livello 4 è caricato." : ".")}) : "";
  if (s.uid) bar.append(btn("Analizza payload", () => showPayload(s.uid), "primary"));
  else if (flow) bar.append(btn("Payload della conversazione", () => showPayload({flow}), "primary"),
    btn("Segnala come problema", () => openProblemForm(flow)));
  else if (l2flow) bar.append(btn("Segnala come problema", () => openProblemForm(l2flow)));
  const body = data.rows.map(p => el("tr", {className: "click", onclick: () => showPacket(p.frame)},
    ...[p.frame, when(p.ts), p.src_ip || p.eth_src, p.src_port, p.dst_ip || p.eth_dst, p.dst_port, p.transport,
        p.l7, info(p), p.ttl, p.length]
      .map(v => el("td", {textContent: v ?? ""}))));
  const head = el("tr", {}, ...["#", "Orario (UTC)", "Sorgente", "Porta", "Destinazione", "Porta", "Proto", "Protocollo L7", "Info", "TTL", "Byte"].map(t => el("th", {textContent: t})));
  return [bar, note, empty, el("div", {className: "scroll"}, el("table", {}, el("thead", {}, head), el("tbody", {}, ...body)))];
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
    const explain = btn(aiText("Spiega con l'IA"), () => {}, "primary");
    aiSlot(`pacchetto|${frame}`, `pacchetto ${frame}`, () => showPacket(frame), explain, answer,
      async () => (await post(`/api/jobs/${state.job.id}/packets/${frame}/explain`, {model: savedModelName()})).answer,
      text => pinned.replaceChildren(pin("Aggiungi la spiegazione al fascicolo", "ia", `Pacchetto ${frame}`, text, "", ips)));
    const flow = ips.length === 2 ? {ip: i.src_ip, peer: i.dst_ip, proto: ["icmp", "tcp", "udp"].includes(i.transport) ? i.transport : ""}
      : i.eth_src || i.eth_dst ? {mac: i.eth_src || "", mac_peer: i.eth_dst || ""} : null;
    tools.replaceChildren(el("div", {className: "toolbar"}, explain,
      pin("Aggiungi il pacchetto al fascicolo", "nota", `Pacchetto ${frame}`, () => d.text.split("\n").filter(l => !/^[0-9a-f]{4}  /.test(l) && (l.length - l.trimStart().length) <= 8).join("\n").slice(0, 2500), "", ips),
      ...(flow ? [btn("Segnala come problema", () => { $("#detail").close(); openProblemForm(flow); })] : []),
      ...[i.eth_src, i.eth_dst].filter(Boolean).filter((m, n, a) => a.indexOf(m) === n).map(m => btn("Dossier " + m, () => { $("#detail").close(); openDossier(m); })),
      ...(flow?.mac ? [btn("Pacchetti di questi MAC", () => { $("#detail").close(); state.pk = {page: 0, mac: flow.mac, ...(flow.mac_peer ? {mac_peer: flow.mac_peer} : {})}; go("Pacchetti"); })] : [])),
      answer, pinned);
  } catch (e) { pre.textContent = e.message; }
}

async function showPayload(target, depth = 0) {
  const id = state.job.id, box = $("#payload"), body = $("#payload div");
  const flow = typeof target === "object" ? target.flow : null;  // conversazione tra due host, anche senza problema o sessione
  const ref = flow ? "" : target, label = flow ? `${flow.ip} ↔ ${flow.peer}${flow.proto ? " " + flow.proto : ""}` : ref;
  const pid = /^[PMY]\d+$/i.test(ref) ? ref : "";
  body.replaceChildren(el("p", {textContent: depth ? "Carico altri dati…" : "Estraggo i payload…"}));
  box.showModal();
  try {
    const flowQuery = () => new URLSearchParams({...Object.fromEntries(Object.entries(flow).filter(([, v]) => v !== undefined && v !== "")), depth});
    const sessions = await api(flow ? `/api/jobs/${id}/flow-payload?${flowQuery()}` : `/api/jobs/${id}/payload?${new URLSearchParams({ref, depth})}`);
    const answer = el("div", {className: "pre"}), pinned = el("span", {});
    const ask = btn(aiText("Spiega con l'IA"), () => {}, "primary");
    aiSlot(`payload|${flow ? JSON.stringify(flow) : ref}`, `payload ${label}`, () => showPayload(target, depth), ask, answer,
      async () => (await post(flow ? `/api/jobs/${id}/flow-payload/explain` : `/api/jobs/${id}/payload/explain`,
        flow ? {...flow, model: savedModelName()} : {model: savedModelName(), ref})).answer,
      text => pinned.replaceChildren(pin("Aggiungi al fascicolo", "payload", `Payload ${label}`, text, pid, flow ? [flow.ip, flow.peer] : [])));
    const plain = (pin("Salva i payload nel fascicolo", "payload", `Payload ${label}`, () => sessions.map(s =>
      `${s.client || s.uid} → ${s.server || ""} ${s.proto || ""}\n` + s.streams.map(st => `[${st.direction}] ${st.text}`.slice(0, 500)).join("\n")).join("\n\n"), pid, flow ? [flow.ip, flow.peer] : []));
    const report = flow ? btn("Segnala come problema", () => { box.close(); openProblemForm(flow); }) : "";
    body.replaceChildren(ask, plain, ...(report ? [report] : []), pinned, answer, ...sessions.flatMap(s => [
      el("h2", {textContent: `${s.client || s.uid} → ${s.server || ""} ${s.proto || ""}`}),
      ...s.streams.flatMap(st => payloadStream(st, target, depth)),
      ...(s.industrial.length ? [el("h3", {textContent: "Messaggi industriali"}),
        el("pre", {textContent: s.industrial.map(m => Object.entries(m).map(([k, v]) => `${k}=${v}`).join("  ")).join("\n")})] : []),
      ...s.notes.map(n => el("small", {textContent: n}))]));
  } catch (e) { body.replaceChildren(el("p", {className: "warn", textContent: e.message})); }
}

// Un flusso di payload: testo, indicatori, base64 decodificabile e pulsanti per caricarne altro a mano a mano (livelli 0-4, il 4 è «tutto»).
const PAYLOAD_STEPS = ["primi 1.500 caratteri", "8.000", "40.000", "200.000", "tutto (fino a 2 milioni)"];
function payloadStream(st, target, depth) {
  const out = [el("h3", {textContent: `Dal ${st.direction} · ${num(st.bytes)} byte · frame ${st.frames.slice(0, 8).join(", ")}`}),
    ...(st.indicators.length ? [el("p", {className: "warn", textContent: `Indicatori: ${st.indicators.join("; ")}`})] : []),
    el("pre", {className: "pre", textContent: st.text + (st.more ? "\n[altri dati non caricati]" : "")})];
  const bar = [];
  if (st.more && depth < PAYLOAD_STEPS.length - 1) {
    bar.push(btn(`Carica altri dati (${PAYLOAD_STEPS[depth + 1]})`, () => showPayload(target, depth + 1)),
      ...(depth < PAYLOAD_STEPS.length - 2 ? [btn("Carica tutto", () => showPayload(target, PAYLOAD_STEPS.length - 1))] : []));
    bar.push(el("small", {textContent: ` mostrati ${num(st.text.length)} di ${num(st.text_len)} caratteri`}));
  } else if (st.more) bar.push(el("small", {textContent: "Limite massimo raggiunto per questa conversazione: per il resto usa il pcap in Wireshark."}));
  if (bar.length) out.push(el("div", {className: "toolbar"}, ...bar));
  if (st.b64?.length) {
    const box = el("div", {className: "b64box"});
    const toggle = btn(`Decodifica base64 (${st.b64.length} ${st.b64.length === 1 ? "blocco" : "blocchi"})`, () => {
      if (box.childElementCount) { box.replaceChildren(); return; }
      box.append(...st.b64.map((b, i) => el("div", {className: "b64item"},
        el("b", {textContent: `Blocco ${i + 1} · posizione ${num(b.offset)} · ${num(b.encoded)} caratteri → ${num(b.bytes)} byte · ${b.kind}${b.repeat > 1 ? ` · ripetuto ${b.repeat} volte` : ""}`}),
        el("pre", {className: "pre", textContent: b.text}),
        ...(b.kind === "binario" ? [el("small", {textContent: "primi byte (hex): " + b.hex})] : []))));
    });
    out.push(el("div", {className: "toolbar"}, toggle), box);
  }
  return out;
}


// ---------------- Fascicolo, dossier e regole di gruppo ----------------
const PHASE_COL = {"Ricognizione": "#2563eb", "Accesso": "#ea580c", "Controllo e dati": "#9333ea", "Impatto": "#e5383b", "Altro": "#8394b0"};
const phaseChips = phases => el("span", {}, ...Object.entries(phases).map(([p, ids]) =>
  el("span", {className: "phase", style: `background:${PHASE_COL[p] || "#8394b0"}`, title: ids.join(", "), textContent: `${p} ${ids.length}`})));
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
const macRe = /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i;
const ipLink = ip => el("a", {href: "#", textContent: ip, onclick: ev => { ev.preventDefault(); openDossier(ip); }});

const macLink = mac => el("a", {href: "#", textContent: mac, onclick: ev => { ev.preventDefault(); openDossier(mac); }});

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
      btn("Bozza automatica", () => draft(false)), btn(aiText("Bozza con IA"), () => draft(true)),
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
  const open = keep("dossier.ip", el("input", {placeholder: "IP o MAC di cui aprire il dossier", size: 20}));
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
      el("td", {className: "why"}, ...(a.why || []).map(w => el("div", {textContent: w}))),
      el("td", {}, phaseChips(a.phases)), el("td", {textContent: a.problems.slice(0, 8).join(", ") + (a.problems.length > 8 ? "…" : "")}),
      el("td", {textContent: a.first ? when(a.first) : ""}), el("td", {textContent: a.evidence || ""})));
    out.push(el("h3", {textContent: "Attori"}), el("div", {className: "scroll"}, el("table", {},
      el("thead", {}, el("tr", {}, ...["IP", "Ruolo", "Punti", "Perché", "Fasi", "Problemi", "Primo evento (UTC)", "Prove"].map(t => el("th", {textContent: t})))),
      el("tbody", {}, ...rows))));
    out.push(el("h3", {textContent: "Roadmap: cosa verificare"}));
    for (const a of c.actors.filter(x => x.role !== "normale").slice(0, 6))
      out.push(el("div", {className: "card"}, el("h4", {}, ipLink(a.ip), ` · ${c.roles[a.role]}`),
        ...(a.why || []).map(w => el("p", {textContent: "• " + w})),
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

async function macDossierView(ip, d) {
  const id = state.job.id, section = (title, ...kids) => el("div", {className: "card"}, el("h3", {textContent: title}), ...kids);
  const table = (heads, rows) => el("div", {className: "scroll"}, el("table", {}, el("thead", {}, el("tr", {}, ...heads.map(t => el("th", {textContent: t})))),
    el("tbody", {}, ...rows.map(r => el("tr", {}, ...r.map(c => el("td", {}, c instanceof Node ? c : document.createTextNode(String(c)))))))));
  const out = [el("div", {className: "toolbar"}, btn("← Fascicolo", () => { state.caseIp = ""; draw(); }),
    ...(state.job.index === "pronto" ? [btn("Pacchetti di questo MAC", () => { state.pk = {page: 0, mac: ip}; go("Pacchetti"); })] : [])),
    el("h2", {textContent: `Dossier MAC ${ip}`})];
  const l2 = d.l2, w = d.wifi;
  out.push(section("1. Chi è", l2 ? el("p", {textContent: `${num(l2.packets)} pacchetti (${num(l2.sent)} inviati, ${num(l2.received)} ricevuti), ${num(l2.bytes)} byte · visto dal ${when(l2.first)} al ${when(l2.last)} UTC`})
      : el("p", {textContent: "Nessun pacchetto con questo MAC nell'indice (o l'indice non è pronto)."}),
    ...(l2?.ips.length ? [el("p", {}, "IP visti con questo MAC: ", ...l2.ips.flatMap(x => [ipLink(x.ip), ` (${num(x.n)}) `]))] : []),
    ...(l2?.protocols.length ? [el("small", {textContent: "Protocolli: " + l2.protocols.map(x => `${x.name} ${num(x.n)}`).join(" · ")})] : [])));
  out.push(section("2. Con chi parla", l2?.peers.length ? table(["MAC", "Pacchetti"], l2.peers.map(x => [macLink(x.mac), num(x.n)])) : el("p", {textContent: "Nessun vicino."})));
  out.push(section("3. Wi-Fi", w ? el("div", {},
    el("p", {textContent: `${num(w.frames)} frame · ${num(w.deauth)} deauth/disassoc · ${num(w.eapol)} EAPOL · ${num(w.probes)} probe request`}),
    ...(w.networks.length ? [el("h4", {textContent: "Reti annunciate da questo BSSID"}), table(["SSID", "Sicurezza", "Cifrari", "Canale", "Frame"],
      w.networks.map(n => [n.ssid, n.security || "", n.ciphers || "", n.channel ?? "", num(n.frames)]))] : []),
    ...(w.clients.length ? [el("h4", {textContent: "Client / AP in contatto"}), table(["MAC", "Frame"], w.clients.map(x => [macLink(x.mac), num(x.n)]))] : []),
    ...(w.probed_ssids.length ? [el("p", {textContent: "Reti cercate (probe request): " + w.probed_ssids.join(", ")})] : [])) : el("p", {textContent: "Nessun frame Wi-Fi per questo MAC."})));
  out.push(section("4. Problemi, in ordine di tempo", d.chronology.length ? table(["Ora (UTC)", "Problema", "Ruolo", "Altro MAC"],
    d.chronology.map(x => [when(x.ts), `${x.id} · ${x.title} [${x.severity}]`, x.role, x.other ? macLink(x.other) : ""])) : el("p", {textContent: "Nessun problema collegato a questo MAC."})));
  const payloadBox = el("div", {});
  out.push(section("5. Payload", payloadBox, btn("Carica i payload", async () => {
    payloadBox.textContent = "Estraggo i payload…";
    try {
      const p = await api(`/api/jobs/${id}/dossier/${encodeURIComponent(ip)}?payload=true`);
      payloadBox.replaceChildren(...(p.payload.length ? p.payload.flatMap(x => [el("h4", {textContent: `${x.id} · ${x.title}`}), el("pre", {className: "pre", textContent: x.text}), btn("Apri il payload e carica altri dati", () => showPayload(x.id))]) : [el("p", {textContent: "Nessun problema con pacchetti da leggere."})]));
    } catch (e) { payloadBox.textContent = e.message; }
  })));
  out.push(section("6. Prove salvate", ...(d.evidence.length ? d.evidence.map(e => el("p", {}, el("b", {textContent: e.title || e.kind}), ": " + e.text.slice(0, 300))) : [el("p", {textContent: "Nessuna."})])));
  const answer = el("div", {className: "pre"}), pinned = el("span", {});
  const ask = btn(aiText("Conclusione dell'IA"), async () => {
    ask.disabled = true; answer.textContent = "L'IA sta leggendo il dossier…";
    try {
      answer.textContent = (await post(`/api/jobs/${id}/dossier/${encodeURIComponent(ip)}/ai`, {model: savedModelName()})).answer;
      pinned.replaceChildren(pin("Aggiungi al fascicolo", "dossier", `Conclusione su ${ip}`, answer.textContent));
    } catch (e) { answer.textContent = e.message; }
    ask.disabled = false;
  }, "primary");
  out.push(section("7. Conclusione", ask, pinned, answer));
  return out;
}

async function dossierView(ip) {
  const id = state.job.id, d = await api(`/api/jobs/${id}/dossier/${encodeURIComponent(ip)}`);
  if (d.kind === "mac") return macDossierView(ip, d);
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
      payloadBox.replaceChildren(...(p.payload.length ? p.payload.flatMap(x => [el("h4", {textContent: `${x.id} · ${x.title}`}), el("pre", {className: "pre", textContent: x.text}), btn("Apri il payload e carica altri dati", () => showPayload(x.id))]) : [el("p", {textContent: "Nessun problema con sessioni da leggere."})]));
    } catch (e) { payloadBox.textContent = e.message; }
  })));
  out.push(section("6. Prove salvate", ...(d.evidence.length ? d.evidence.map(e => el("p", {}, el("b", {textContent: e.title || e.kind}), ": " + e.text.slice(0, 300))) : [el("p", {textContent: "Nessuna: usa «Aggiungi al fascicolo» sulle risposte dell'IA e sui payload."})])));
  if (a) out.push(section("7. Prossimi passi", stepsBox(a)));
  const answer = el("div", {className: "pre"}), pinned = el("span", {});
  const ask = btn(aiText("Conclusione dell'IA"), async () => {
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

function sendFile(url, file, onProgress, onRequest) {
  // XMLHttpRequest: è l'unico modo del browser per avere l'avanzamento dell'invio (fetch non lo dà)
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    if (onRequest) onRequest(x);
    x.onabort = () => reject(new Error("Invio annullato"));
    x.open("POST", url);
    x.setRequestHeader("x-pcap-analyzer", "1");
    x.upload.onprogress = e => e.lengthComputable && onProgress(e.loaded, e.total);
    x.onload = () => {
      let body = {};
      try { body = JSON.parse(x.responseText); } catch (_) {}
      x.status >= 200 && x.status < 300 ? resolve(body) : reject(new Error(body.detail || `Errore ${x.status}`));
    };
    x.onerror = () => reject(new Error("Invio interrotto: l'app è in esecuzione?"));
    x.send(file);
  });
}

async function upload(file) {
  if (!file) return;
  const box = $("#upload");
  box.replaceChildren();
  const bar = el("progress", {max: 100, value: 0}), txt = el("span", {textContent: "Invio del file…"});
  let req = null;
  const stop = btn("Annulla invio", () => { if (req) req.abort(); });
  box.append(bar, txt, " ", stop);
  const t0 = performance.now();
  const mb = n => (n / 1e6).toFixed(n > 1e8 ? 0 : 1);
  try {
    const mode = "&mode=livelli";  // un'unica modalità: i livelli (con «Carica tutto + Zeek» nella scheda Livelli)
    const job = await sendFile(`/api/jobs?name=${encodeURIComponent(file.name)}${mode}`, file, (done, total) => {
      bar.value = 100 * done / total;
      const secs = Math.max((performance.now() - t0) / 1000, 0.1), rate = done / secs;
      if (done >= total) stop.disabled = true;  // l'invio è finito: resta solo il salvataggio
      txt.textContent = done >= total ? "Salvataggio e controllo del file…"
        : `${Math.round(100 * done / total)}% · ${mb(done)} di ${mb(total)} MB · ${mb(rate)} MB/s · ancora ~${Math.ceil((total - done) / rate)} s`;
    }, x => { req = x; });
    box.textContent = "";
    await openJob(job.id);
  } catch (e) { box.textContent = e.message; }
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


// ---- File trasferiti e analisi YARA (opzionale)
const fmtSize = n => n == null || n === "" ? "?" : n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : n >= 1024 ? (n / 1024).toFixed(1) + " KB" : n + " B";
async function filesView() {
  const id = state.job.id;
  const d = await api(`/api/jobs/${id}/files`);
  const y = d.yara, out = [];
  const msg = msgLine();
  const maxmb = el("input", {type: "number", value: y.max_mb, min: 1, max: 512, style: "width:5em"});
  const totmb = el("input", {type: "number", value: y.total_mb, min: 64, max: 8192, style: "width:6em"});
  const saveLimits = btn("Salva limiti", () => msg.run(() => put("/api/yara", {max_mb: +maxmb.value, total_mb: +totmb.value}), () => "Limiti salvati."));
  out.push(el("div", {className: "card"}, el("h3", {textContent: "Analisi dei file con YARA"}),
    el("p", {textContent: "Opzionale: parte solo quando la avvii (qui o dalla scheda «YARA», dove scegli anche le regole e scarichi i set). I file vengono estratti dal pcap, scansionati e subito cancellati: restano solo nome, hash e regole scattate. Mai inviati all'IA cloud."}),
    y.installed ? "" : el("p", {className: "warn", textContent: "Modulo yara-python non installato: esegui «pip install yara-python» e riavvia l'app."}),
    el("div", {}, btn("Apri la scheda «YARA»", () => go("YARA"))),
    el("div", {className: "row2"}, el("label", {textContent: "Massimo per file (MB) "}), maxmb, el("label", {textContent: " Tetto totale per scansione (MB) "}), totmb, saveLimits),
    el("small", {textContent: "Oltre il massimo per file si scansionano comunque i primi MB e il file è segnato «parziale» (l'hash è sempre del file intero): nessun file viene saltato in silenzio. I malware tipici pesano meno di 5 MB."}),
    ...y.errors.map(e => el("small", {className: "warn", textContent: e})), msg));
  if (y.installed) {
    const st = el("span", {className: "note"});
    const all = btn("Scansiona tutti i file", async () => {
      await post(`/api/jobs/${id}/files/scan`);
      const tick = async () => {
        const s = await api(`/api/jobs/${id}/files/scan`);
        st.textContent = s.status === "in corso" ? `Scansione… ${s.done}/${s.total}` : s.status === "pronto" ? `Fatto. ${s.note || ""}` : s.error || "";
        if (s.status === "in corso") setTimeout(tick, 1500); else if (s.status === "pronto") draw();
      };
      tick();
    });
    out.push(el("div", {className: "toolbar"}, all, btn("Cancella risultati", async () => { await api(`/api/jobs/${id}/files/scan`, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}}); draw(); }), st,
      el("span", {className: "note", textContent: `${d.scanned_flows} flussi già scansionati; i riscontri compaiono tra i Problemi (id Y…).`})));
  }
  const open = async uid => { try { openFlow(await api(`/api/jobs/${id}/flow/${uid}`)); } catch (e) { alert(e.message); } };
  const head = ["Rischio", "Nome", "Tipo", "Dimensione", "SHA-256", "Flusso", "YARA", ""];
  const trs = d.files.map(f => {
    const uid = f.uids[0];
    const res = el("td", {});
    if (uid && y.installed) res.append(btn(f.scanned ? "Riscansiona" : "Scansiona", async ev => {
      ev.target.textContent = "…"; try { await post(`/api/jobs/${id}/files/scan/${uid}`); } catch (e) { alert(e.message); } draw(); }));
    return el("tr", {}, el("td", {}, f.risk ? el("span", {className: "tag w-alta", textContent: f.risk}) : ""),
      el("td", {textContent: f.filename || "-"}), el("td", {textContent: f.mime_type || "-"}), el("td", {textContent: fmtSize(f.total_bytes)}),
      el("td", {title: f.sha256 || "", textContent: (f.sha256 || "-").slice(0, 16)}),
      el("td", {}, uid ? el("a", {href: "#", textContent: uid, onclick: ev => { ev.preventDefault(); open(uid); }}) : "-"),
      el("td", {}, f.matches.length ? el("span", {className: "tag w-critica", textContent: f.matches.join(", ")}) : f.scanned ? "nessun riscontro" : ""), res);
  });
  if (!d.files.length && (d.from_packets || []).length) {  // senza Zeek: file riconosciuti dalla firma all'inizio del payload (L7)
    const rows = d.from_packets.map(r => el("tr", {className: "click", onclick: () => { state.pk = {page: 0, ip: r.src, peer: r.dst}; go("Pacchetti"); }},
      ...[r.kind, r.src + (r.sport != null ? ":" + r.sport : ""), r.dst + (r.dport != null ? ":" + r.dport : ""), r.proto, num(r.packets), when(r.first)].map(v => el("td", {textContent: v ?? ""}))));
    out.push(el("h3", {textContent: "File riconosciuti dai pacchetti (senza Zeek)"}),
      el("p", {className: "note", textContent: "Riconosciuti dalla firma all'inizio del payload (livello 7): è un indizio, non un file estratto né verificato. Clic su una riga per vedere i pacchetti. Con Zeek compaiono nome, tipo, dimensione e hash."}),
      el("div", {className: "tablewrap"}, el("table", {}, el("thead", {}, el("tr", {}, ...["Tipo", "Da", "A", "Proto", "Pacchetti", "Primo visto (UTC)"].map(t => el("th", {textContent: t})))), el("tbody", {}, ...rows))));
  }
  out.push(d.files.length ? el("div", {className: "tablewrap"}, el("table", {}, el("thead", {}, el("tr", {}, ...head.map(t => el("th", {textContent: t})))), el("tbody", {}, ...trs)))
    : (d.from_packets || []).length ? "" : el("p", {className: "note", textContent: state.job.mode === "livelli" && state.job.zeek !== "pronto"
        ? "Nessun file riconosciuto dai pacchetti (servono insieme i livelli 3, 4 e 7; i file in chiaro si riconoscono dalla firma iniziale). Con Zeek compaiono anche i file di files.log."
        : "Nessun file registrato da Zeek (files.log) in questa analisi."}));
  return out;
}


// ---- Risposte dell'IA che non si perdono: restano associate al loro pannello (anche se lo chiudi e lo riapri mentre l'IA lavora)
// e, se arrivano a pannello chiuso, compare un avviso con «Apri».
const aiAnswers = {};
function toast(text, onOpen) {
  document.querySelectorAll(".toast").forEach(t => t.remove());
  const t = el("div", {className: "toast"}, el("span", {textContent: text}), ...(onOpen ? [btn("Apri", () => { t.remove(); onOpen(); }, "primary")] : []),
    btn("✕", () => t.remove()));
  document.body.append(t);
  setTimeout(() => t.remove(), 60000);
}
function aiSlot(key, label, reopen, ask, answer, run, done) {
  key = `${state.job.id}|${key}`;
  const slot = aiAnswers[key] ||= {status: "", text: ""};
  slot.view = {ask, answer, done};
  const paint = () => {
    const v = slot.view;
    v.ask.disabled = slot.status === "run";
    v.answer.textContent = slot.status === "run" ? "L'IA sta leggendo… (puoi chiudere questo pannello: ti avviso quando la risposta è pronta)" : slot.text;
    if (slot.status === "ok" && v.done) v.done(slot.text);
  };
  ask.onclick = async () => {
    if (slot.status === "run") return;
    slot.status = "run"; paint();
    try { slot.text = await run(); slot.status = "ok"; } catch (e) { slot.text = e.message; slot.status = "err"; }
    paint();
    const a = slot.view.answer, dlg = a.closest("dialog");
    if (!a.isConnected || (dlg && !dlg.open)) toast(`Risposta dell'IA pronta: ${label}`, reopen);
  };
  if (slot.status) paint();
}
