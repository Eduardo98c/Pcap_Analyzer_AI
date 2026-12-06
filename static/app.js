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
const MENU = [["Riepilogo"], ["Problemi"], ["Flussi"], ["Log Zeek"], ["Pacchetti"], ["Assistente IA"], ["Report"]];
const freshLog = (table = "zeek_conn", q = "") => ({table, q, page: 0, sort: "", desc: false});
const state = {job: null, tab: "Riepilogo", log: freshLog(), pk: {page: 0}, timer: null, seen: "", render: 0,
               findings: null, filter: "", chats: {}, draft: ""};
const btn = (text, onclick, cls = "") => el("button", {textContent: text, onclick, className: `btn ${cls}`, type: "button"});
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
  Object.assign(state, {job: {id}, tab: "Riepilogo", seen: "", pk: {page: 0}, log: freshLog(), findings: null, filter: "", draft: ""});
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
    chip("Zeek", job.zeek, secs(job.zeek_s)),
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
  const need = state.tab === "Pacchetti" ? state.job.index : state.job.zeek;
  if (need !== "pronto") return $("#view").replaceChildren(el("p", {textContent: need === "errore" ? "Questa fase è fallita: vedi gli avvisi." : "Analisi in corso: la sezione compare appena pronta."}));
  try {
    if (!state.findings) {
      const id = state.job.id, found = await api(`/api/jobs/${id}/findings`);
      if (state.job.id !== id) return;
      state.findings = found;
      menu();
    }
    const pages = {"Riepilogo": summary, "Problemi": problems, "Flussi": logs, "Log Zeek": logs, "Pacchetti": packets, "Assistente IA": assistant, "Report": reports};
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
      btn("Chiedi all'IA", () => { state.draft = `Approfondisci il problema ${f.id}: ${f.title} (${f.src || ""} ${f.dst || ""})`; go("Assistente IA"); })));
}

async function summary() {
  const o = await api(`/api/jobs/${state.job.id}/overview`), f = state.findings;
  const kpis = el("div", {className: "kpis"}, ...SEV.map(s => el("button", {className: `kpi ${s}`,
    onclick: () => { state.filter = s; go("Problemi"); }}, el("b", {textContent: f.counts[s]}), `Gravità ${s}`)));
  const card = (title, key) => el("div", {className: "card"}, el("h3", {textContent: title}),
    ...(o[key] || []).map(r => {
      const row = el("div", {className: "bar"}, el("span", {textContent: r.value}), el("span", {textContent: num(r.n)}));
      row.style.background = `linear-gradient(90deg,#2563eb22 ${100 * r.n / o[key][0].n}%,transparent 0)`;
      return row;
    }));
  const out = [kpis, el("h2", {textContent: "Da guardare per primi"}),
    ...(f.items.length ? f.items.slice(0, 5).map(problemCard) : [el("p", {textContent: "Nessuna regola ha segnalato problemi. Non significa che il traffico sia sicuro."})])];
  if (f.items.length > 5) out.push(btn(`Tutti i ${f.items.length} problemi`, () => { state.filter = ""; go("Problemi"); }));
  if (o.timeline) {
    const max = Math.max(...o.timeline.values, 1);
    out.push(el("h2", {textContent: "Connessioni nel tempo"}), el("div", {className: "card"},
      el("div", {className: "timeline"}, ...o.timeline.values.map(v => { const b = el("i", {title: num(v)}); b.style.height = `${100 * v / max}%`; return b; })),
      el("small", {textContent: `${when(o.timeline.start)} → ${when(o.timeline.end)} UTC`})));
  }
  out.push(el("h2", {textContent: "Traffico"}), el("div", {className: "cards"}, card("Sorgenti più attive", "sources"),
    card("Destinazioni", "destinations"), card("Porte di destinazione", "ports"), card("Servizi", "services"), card("Stati connessione", "states")));
  return out;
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

async function assistant() {
  const id = state.job.id;
  const [status, analysis] = await Promise.all([api("/api/ai"), api(`/api/jobs/${id}/ai`)]);
  const out = [el("div", {className: "card"},
    el("b", {className: status.online ? "pronto" : "errore", textContent: status.online ? `IA collegata: ${status.model}` : "IA non collegata (opzionale)"}),
    el("small", {textContent: status.online ? status.endpoint : `Avvia il server di LM Studio su ${status.endpoint} e riapri questa sezione.`}))];
  const run = btn(analysis.status === "pronto" ? "Rigenera analisi IA" : "Analizza con IA", async () => { await post(`/api/jobs/${id}/ai`); draw(); }, "primary");
  run.disabled = !status.online || analysis.status === "in corso";
  out.push(run);
  if (analysis.status === "in corso") {
    out.push(el("p", {textContent: `Analisi in corso: passo ${analysis.done + 1} di ${analysis.total || "…"}`}));
    const ticket = state.render;
    setTimeout(() => { if (ticket === state.render && state.job.id === id && state.tab === "Assistente IA" && !state.typing) draw(); }, 3000);
  }
  if (analysis.status === "errore") out.push(el("p", {className: "warn", textContent: analysis.error}));
  if (analysis.status === "pronto") out.push(el("h2", {textContent: "Sintesi"}),
    el("div", {className: "card pre", textContent: analysis.summary}),
    ...analysis.details.map(d => el("div", {className: "card"}, el("h3", {textContent: `${d.id} · ${d.title}`}), el("div", {className: "pre", textContent: d.text}))));
  const history = state.chats[id] ||= [];
  const box = el("textarea", {placeholder: "Es. quali host scrivono via Modbus?", value: state.draft,
    oninput: () => { state.draft = box.value; }, onfocus: () => { state.typing = true; }, onblur: () => { state.typing = false; }});
  const send = btn("Invia", async () => {
    const text = box.value.trim();
    if (!text) return;
    history.push({role: "user", content: text});
    state.draft = "";
    send.disabled = true;
    log.append(el("div", {className: "msg user", textContent: text}), el("div", {className: "msg", textContent: "Sto analizzando…"}));
    try {
      const r = await post(`/api/jobs/${id}/chat`, {messages: history.map(m => ({role: m.role, content: m.content}))});
      history.push({role: "assistant", content: r.answer, queries: r.queries});
    } catch (e) { history.pop(); state.draft = text; alert(e.message); }
    if (state.job.id === id && state.tab === "Assistente IA") draw();
  }, "primary");
  send.disabled = !status.online;
  const log = el("div", {}, ...history.map(m => el("div", {className: `msg ${m.role}`}, m.content,
    ...(m.queries?.length ? [el("small", {textContent: `Log consultati: ${m.queries.join("; ")}`})] : []))));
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
  const note = s.peer ? el("p", {textContent: `Conversazione ${s.ip}${s.sport != null ? ":" + s.sport : ""} ↔ ${s.peer}${s.port != null ? ":" + s.port : ""}`}) : "";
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
