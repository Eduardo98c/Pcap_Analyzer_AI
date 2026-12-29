"use strict";
// Pattern comportamentali sulla linea del tempo (vedi behaviors.py), uguali in modalità completa e a livelli.
// Script classico: condivide i globali di app.js (el, btn, api, put, state, sv, num, draw, openDossier, human). Nomi con prefisso «bh».

const bhState = {tab: "linea", hidden: new Set(), pick: null, model: null, seq: "", view: null, exHosts: new Set(), exSeqs: new Set(), hostPer: 25, hostPage: 0, seqOpen: false, hideExpected: false};
// Livelli di attenzione degli episodi (calcolati dal server con perimetro, ruoli e verso client → server): colore e sigla accanto all'host.
const BH_LEVEL_COLOR = {alert: "#b91c1c", watch: "#c2410c", outward: "#8394b0", expected: "#94a3b8"};
const BH_ROLE_SHORT = {uscita: "USC", server: "SRV", fidato: "FID", sospetto: "SUSP"};
const BH_ROLE_NAME = {uscita: "host in uscita", server: "server esposto", fidato: "host fidato", sospetto: "IP sospetto"};
const bhHost = (res, ip) => (res.hosts || {})[ip] || {};
const bhBadge = (res, ip) => { const h = bhHost(res, ip); return h.role ? BH_ROLE_SHORT[h.role] : h.zone === "esterno" ? "EST" : h.zone === "mio" ? "MIO" : ""; };
const bhHostText = (res, ip) => { const h = bhHost(res, ip); return [h.zone ? (h.zone === "esterno" ? "esterno" : h.zone === "mio" ? "tuo perimetro" : "altro") : "", h.role ? BH_ROLE_NAME[h.role] : ""].filter(Boolean).join(" · "); };
const BH_SEQ_COLORS = ["#38bdf8", "#fb7185", "#047857", "#6d28d9", "#b45309", "#1d4ed8", "#a21caf", "#0e7490", "#4d7c0f", "#9f1239", "#a3b1c6", "#f97316"];
const bhSeqColor = (res, id) => BH_SEQ_COLORS[Math.max(0, (res.sequences?.sequences || []).findIndex(q => q.id === id)) % BH_SEQ_COLORS.length];
const bhSeqShort = (res, id) => {  // sigla breve: P1, P2… per le ricorrenti, I1, I2… per le insolite (il codice stabile Q-xxxx resta nei dettagli)
  const all = res.sequences?.sequences || [], q = all.find(x => x.id === id);
  if (!q) return "P?";
  const same = all.filter(x => (x.kind === "insolita") === (q.kind === "insolita"));
  return (q.kind === "insolita" ? "I" : "P") + (1 + same.findIndex(x => x.id === id));
};
const bhSeqName = q => q.custom_name || q.name;
const BH_PALETTE = ["#2563eb", "#ea580c", "#16a34a", "#9333ea", "#0891b2", "#db2777", "#a16207", "#8b9bb4", "#ef4444", "#0d9488", "#7c3aed", "#65a30d", "#c026d3", "#0369a1", "#b45309", "#be123c"];
const bhColor = (patterns, id) => BH_PALETTE[Math.max(0, patterns.findIndex(p => p.id === id)) % BH_PALETTE.length];
const bhTime = t => { try { return new Date(t * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC"; } catch { return ""; } };
const bhDur = s => s < 1 ? "meno di 1 s" : s < 90 ? `${Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;
const bhMsg = () => { const p = el("p", {className: "lvmsg"}); return {node: p, set(t, bad = false) { p.textContent = t; p.className = "lvmsg" + (bad ? " warn" : ""); }}; };

async function bhPage(withStrip = true) {
  const id = state.job.id;
  const strip = el("div", {className: "subtabs"}, ...[["linea", "Comportamenti nel tempo"], ["regole", "Regole di comportamento"]].map(([t, label]) =>
    el("button", {className: t === bhState.tab ? "active" : "", textContent: label, onclick: () => { bhState.tab = t; draw(); }})));
  const head = withStrip ? [strip] : [];
  if (bhState.tab === "regole") return [...head, ...await bhRules(id)];
  const res = await api(`/api/jobs/${id}/behaviors`);
  const out = [...head];
  if (res.message) out.push(el("p", {textContent: res.message}));
  const ran = res.patterns.filter(p => p.status === "eseguito"), skipped = res.patterns.filter(p => p.status !== "eseguito");
  const found = ran.filter(p => p.episodes > 0);
  out.push(el("p", {textContent: "Ogni tratto colorato è un episodio: il periodo in cui un host ha tenuto un certo comportamento (per esempio «molti SYN e poi RST»). Lo stesso comportamento che si ripete nel tempo o da host diversi dà più tratti dello stesso colore."}));
  if (res.span && found.length) {
    out.push(bhWho(res), bhFilters(res), bhSeqChart(res), bhLegend(res, found), bhTimeline(res, found), bhDetail(res));
    out.push(bhSummary(res, found));
  } else if (res.span) out.push(el("div", {className: "card"}, el("p", {textContent: `Nessun comportamento sopra soglia nei dati caricati (${ran.length} regole eseguite). Le soglie si cambiano in «Regole di comportamento».`})));
  if (skipped.length) {
    const label = p => p.status === "errore" ? p.error : `servono ${p.missing.join(", ")}`;
    out.push(el("h2", {textContent: "Regole non eseguite"}), el("div", {className: "card"}, el("p", {textContent: "Mancano dati: non significa che quei comportamenti non ci siano."}),
      ...skipped.map(p => el("div", {textContent: `• ${p.title}: ${label(p)}`}))));
  }
  if (res.span && found.length) out.push(bhSequences(res));  // in fondo, a tendina chiusa
  return out;
}

// «Chi è chi»: gli host che attaccano o scansionano, con zona e ruolo. Rosso = da guardare subito (esterni, soprattutto inbound; host con ruolo in contatto con IP sospetti).
function bhWho(res) {
  const by = new Map();
  for (const e of res.episodes) {
    if (!["alert", "watch"].includes(e.level)) continue;
    const ip = (e.attackers || [])[0]; if (!ip) continue;
    const r = by.get(ip) || {ip, level: e.level, n: 0, pats: new Set(), why: e.why, victims: new Set(), direction: e.direction};
    r.n++; r.pats.add(res.patterns.find(p => p.id === e.pattern)?.title || e.pattern); (e.victims || []).forEach(v => r.victims.add(v));
    if (e.level === "alert") { r.level = "alert"; r.why = e.why; }
    by.set(ip, r);
  }
  const roleHosts = Object.entries(res.hosts || {}).filter(([, h]) => h.role).map(([ip, h]) => ({ip, ...h}));
  const rows = [...by.values()].sort((a, b) => (a.level === b.level ? 0 : a.level === "alert" ? -1 : 1) || b.n - a.n);
  const exp = res.episodes.filter(e => e.level === "expected").length;
  const hide = el("input", {type: "checkbox", checked: bhState.hideExpected, onchange: () => { bhState.hideExpected = hide.checked; draw(); }});
  const head = el("div", {className: "row2"}, el("b", {textContent: "Chi attacca e chi è sotto controllo"}),
    ...(exp ? [el("label", {className: "inline", title: "Episodi di host in uscita, server esposti o fidati che fanno ciò che ci si aspetta da loro"}, hide, ` nascondi i comportamenti attesi di host con ruolo (${exp})`)] : []));
  const list = rows.length ? el("div", {className: "lvscroll"}, el("table", {className: "lvtbl"}, el("tr", {}, ...["host", "dove", "cosa fa", "verso", "perché"].map(c => el("th", {textContent: c}))),
    ...rows.slice(0, 40).map(r => el("tr", {style: `color:${BH_LEVEL_COLOR[r.level]};font-weight:${r.level === "alert" ? 700 : 400}`},
      el("td", {}, el("a", {href: "#", textContent: r.ip, onclick: ev => { ev.preventDefault(); openDossier(r.ip); }})), el("td", {textContent: bhHostText(res, r.ip) || "-"}),
      el("td", {textContent: [...r.pats].slice(0, 3).join(", ") + (r.pats.size > 3 ? "…" : "") + ` (${r.n})`}), el("td", {textContent: [...r.victims].slice(0, 3).join(", ")}),
      el("td", {textContent: r.why || ""}))))) : el("p", {className: "note", textContent: "Nessun host esterno o con ruolo che attacca o scansiona in questi episodi."});
  return el("div", {className: "card"}, head, list,
    ...(roleHosts.length ? [el("small", {textContent: "Tuoi host con ruolo: " + roleHosts.slice(0, 12).map(h => `${h.ip} (${BH_ROLE_NAME[h.role]})`).join(", ") + (roleHosts.length > 12 ? "…" : "")
      + ". Sono di base affidabili: i loro comportamenti normali sono attenuati, ma diventano rossi se parlano con un IP sospetto."})] : []),
    el("small", {textContent: "Il verso è client → server (chi apre la sessione), non quello del singolo pacchetto: le risposte di un server non contano come scansioni." + (res.oriented ? "" : " Orientamento non disponibile con i livelli caricati: servono L3 e L4.")}));
}

function bhLegend(res, found) {
  return el("div", {className: "card"}, el("div", {className: "bhlegend"}, ...found.map(p => {
    const box = el("input", {type: "checkbox", checked: !bhState.hidden.has(p.id), onchange: () => { box.checked ? bhState.hidden.delete(p.id) : bhState.hidden.add(p.id); draw(); }});
    return el("label", {className: "bhchip", title: p.meaning || p.described}, box, el("i", {style: `background:${bhColor(res.patterns, p.id)}`}), el("span", {textContent: `${p.title} · ${p.episodes}`}));
  })));
}

// Esclusioni valide per entrambi i grafici: host (IP) e sequenze; i comportamenti si escludono dalla legenda. Servono a dare spazio a ciò che interessa.
function bhFilters(res) {
  const allHosts = [...new Set([...res.episodes.map(e => e.actor), ...(res.sequences?.sequences || []).flatMap(q => q.hosts)])].sort();
  const list = el("datalist", {id: "bh-hosts"}, ...allHosts.map(h => el("option", {value: h})));
  const input = el("input", {placeholder: "Escludi un IP…", size: 18}); input.setAttribute("list", "bh-hosts");
  const add = () => { const v = input.value.trim(); if (v) { bhState.exHosts.add(v); bhState.hostPage = 0; draw(); } };
  input.onkeydown = ev => { if (ev.key === "Enter") add(); };
  input.onchange = add;
  const seqs = res.sequences?.sequences || [];
  const chips = [...[...bhState.exHosts].map(h => btn(`${h} ✕`, () => { bhState.exHosts.delete(h); draw(); }, "primary")),
    ...[...bhState.exSeqs].filter(id => seqs.some(q => q.id === id)).map(id => btn(`${bhSeqShort(res, id)} ✕`, () => { bhState.exSeqs.delete(id); draw(); }, "primary")),
    ...[...bhState.hidden].filter(id => res.patterns.some(p => p.id === id)).map(id => btn(`${res.patterns.find(p => p.id === id).title} ✕`, () => { bhState.hidden.delete(id); draw(); }, "primary"))];
  return el("div", {className: "card"}, el("div", {className: "row2"}, el("b", {textContent: "Escludi dai grafici"}), input, list, btn("Escludi", add),
    ...(chips.length ? [btn("Ripristina tutto", () => { bhState.exHosts.clear(); bhState.exSeqs.clear(); bhState.hidden.clear(); draw(); })] : [])),
    el("small", {textContent: chips.length ? "Esclusi (clic per rimettere):" : "Puoi anche cliccare ✕ accanto a un host o a una sequenza nei grafici, o togliere la spunta a un comportamento nella legenda."}),
    ...(chips.length ? [el("div", {className: "row2"}, ...chips)] : []));
}

// Finestra di tempo mostrata: all'apertura è la zona con attività (con un margine), non tutta la cattura; si cambia dalla barra in alto.
function bhWindow(res) {
  if (bhState.viewJob !== state.job.id) { bhState.viewJob = state.job.id; bhState.view = null; bhState.seq = ""; }
  const full = [res.span.start, Math.max(res.span.end, res.span.start + 1)];
  if (bhState.view) return [Math.max(full[0], bhState.view[0]), Math.min(full[1], bhState.view[1])];
  const eps = res.episodes;
  if (!eps.length) return full;
  const a = Math.min(...eps.map(e => e.start)), z = Math.max(...eps.map(e => e.end)), pad = Math.max((z - a) * 0.04, 5);
  return [Math.max(full[0], a - pad), Math.min(full[1], z + pad)];
}

// Barra dell'intero periodo: si trascina per scegliere cosa vedere sotto.
function bhOverview(res) {
  const [f0, f1] = [res.span.start, Math.max(res.span.end, res.span.start + 1)], W = 960, left = 150, right = 12, H = 44;
  const x = t => left + (W - left - right) * (t - f0) / (f1 - f0), tAt = px => f0 + (f1 - f0) * Math.min(1, Math.max(0, (px - left) / (W - left - right)));
  const svg = sv("svg", {viewBox: `0 0 ${W} ${H}`, class: "bhsvg", role: "img", "aria-label": "Intero periodo: trascina per scegliere la finestra"});
  svg.append(sv("text", {x: 4, y: 26, "font-size": 11, "font-weight": 700}, "Tutto il periodo"), sv("rect", {x: left, y: 10, width: W - left - right, height: 22, rx: 3, fill: "var(--track)"}));
  for (const e of res.episodes) svg.append(sv("rect", {x: x(e.start), y: 12, width: Math.max(1.5, x(e.end) - x(e.start)), height: 18, fill: bhColor(res.patterns, e.pattern), opacity: 0.55}));
  const [a, z] = bhWindow(res);
  const win = sv("rect", {x: x(a), y: 7, width: Math.max(4, x(z) - x(a)), height: 28, rx: 3, fill: "rgba(79,70,229,.12)", stroke: "#4f46e5", "stroke-width": 1.5});
  svg.append(win, sv("text", {x: left, y: H - 1, "font-size": 9, fill: "var(--mute)"}, bhTime(f0).slice(0, 16)), sv("text", {x: W - right, y: H - 1, "font-size": 9, "text-anchor": "end", fill: "var(--mute)"}, bhTime(f1).slice(0, 16)));
  let drag = null;
  const point = ev => { const r = svg.getBoundingClientRect(); return (ev.clientX - r.left) * W / r.width; };
  svg.addEventListener("pointerdown", ev => { drag = point(ev); svg.setPointerCapture(ev.pointerId); });
  svg.addEventListener("pointermove", ev => { if (drag == null) return; const p = point(ev); win.setAttribute("x", Math.min(drag, p)); win.setAttribute("width", Math.max(4, Math.abs(p - drag))); });
  svg.addEventListener("pointerup", ev => {
    if (drag == null) return;
    const p = point(ev), lo = tAt(Math.min(drag, p)), hi = tAt(Math.max(drag, p)); drag = null;
    if (hi - lo > (f1 - f0) * 0.002) { bhState.view = [lo, hi]; draw(); }
  });
  return el("div", {}, el("div", {className: "lvscroll"}, svg), el("div", {className: "row2"},
    btn("Zoom sull'attività", () => { bhState.view = null; draw(); }), btn("Mostra tutto il periodo", () => { bhState.view = [f0, f1]; draw(); }),
    el("small", {textContent: `Finestra: ${bhTime(a).slice(0, 16)} → ${bhTime(z).slice(0, 16)} · trascina sulla barra per sceglierne un'altra`})));
}

function bhTimeline(res, found) {
  const [t0, t1] = bhWindow(res), W = 960, left = 150, right = 12, top = 6, sub = 8;
  const x = t => left + (W - left - right) * (Math.min(t1, Math.max(t0, t)) - t0) / (t1 - t0);
  const inWin = e => e.end >= t0 && e.start <= t1;
  const eps = res.episodes.filter(e => !bhState.hidden.has(e.pattern) && !bhState.exHosts.has(e.actor) && inWin(e) && !(bhState.hideExpected && e.level === "expected"));
  const info = el("small", {className: "note", textContent: "Clic su un tratto o su un indirizzo IP: i dettagli si aprono nel pannello a destra e restano lì finché non lo chiudi."});
  const byActor = new Map();
  for (const e of eps) { const a = byActor.get(e.actor) || {n: 0, pats: new Map(), eps: []}; a.n += e.packets; a.eps.push(e); if (!a.pats.has(e.pattern)) a.pats.set(e.pattern, a.pats.size); byActor.set(e.actor, a); }
  const urgency = a => Math.min(...a.eps.map(e => e.level === "alert" ? 0 : e.level === "watch" ? 1 : 2));
  const ranked = [...byActor.entries()].sort((a, b) => urgency(a[1]) - urgency(b[1]) || b[1].n - a[1].n);  // prima chi va guardato subito
  const per = bhState.hostPer, pages = Math.max(1, Math.ceil(ranked.length / per));
  bhState.hostPage = Math.min(bhState.hostPage, pages - 1);
  const actors = ranked.slice(bhState.hostPage * per, (bhState.hostPage + 1) * per);
  const heights = actors.map(([, a]) => Math.max(22, a.pats.size * sub + 12));
  const axis = sv("svg", {viewBox: `0 0 ${W} 34`, class: "bhsvg bhaxis", role: "img", "aria-label": "Asse del tempo", style: "position:sticky;top:0;background:var(--paper);z-index:2;display:block"});
  axis.append(sv("line", {x1: left, y1: 28, x2: W - right, y2: 28, stroke: "#94a3b8"}));
  for (let i = 0; i <= 5; i++) {
    const t = t0 + (t1 - t0) * i / 5;
    axis.append(sv("line", {x1: x(t), y1: 24, x2: x(t), y2: 32, stroke: "#94a3b8"}),
      sv("text", {x: x(t), y: 16, "font-size": 10, "text-anchor": i === 0 ? "start" : i === 5 ? "end" : "middle", fill: "var(--mute)"}, bhTime(t).slice(5, 16)));
  }
  const H = top + 26 + heights.reduce((s, h) => s + h, 0) + 8;
  const svg = sv("svg", {viewBox: `0 0 ${W} ${H}`, class: "bhsvg", role: "img", "aria-label": "Episodi dei comportamenti per host"});
  const seg = (e, y, h) => {
    const x0 = x(e.start), w = Math.max(5, x(e.end) - x0), picked = bhState.pick === e;
    const text = `${res.patterns.find(p => p.id === e.pattern)?.title} · ${e.actor}${e.peers?.length ? " → " + e.peers[0] : ""}\n${bhTime(e.start)} → ${bhTime(e.end)} (${bhDur(e.end - e.start)}) · ${num(e.packets)} pacchetti`
      + (e.level ? `\n${(res.level_text || {})[e.level] || e.level}: ${e.why}${e.direction ? " · " + e.direction : ""}` : "");
    const g = sv("g", {class: "bhseg", tabindex: 0, style: "cursor:pointer"});
    // area sensibile più grande del tratto visibile: i pallini piccoli si colpiscono senza precisione
    g.append(sv("rect", {x: x0 - 2, y: y - 2, width: w + 4, height: h + 4, fill: "transparent"}),
      sv("rect", {x: x0, y, width: w, height: h, rx: 2, fill: bhColor(res.patterns, e.pattern), opacity: picked ? 1 : e.level === "expected" ? 0.35 : 0.9, stroke: picked ? "var(--ink)" : e.level === "alert" ? "#b91c1c" : e.level === "watch" ? "#c2410c" : "none", "stroke-width": picked || e.level === "alert" ? 1.5 : 1}));
    g.append(sv("title", {}, text));  // descrizione rapida del browser; i dettagli veri sono nel pannello laterale
    g.onclick = () => { bhState.pick = e; bhDrawerEpisode(res, e); draw(); };
    g.onkeydown = ev => { if (ev.key === "Enter") g.onclick(); };
    return g;
  };
  let y = top;
  svg.append(sv("text", {x: 4, y: y + 14, "font-size": 11, "font-weight": 700}, "Tutto il traffico"), sv("rect", {x: left, y: y + 4, width: W - left - right, height: 14, rx: 3, fill: "var(--track)"}));
  for (const e of eps) svg.append(seg(e, y + 4, 14));
  y += 26;
  const chosen = (res.sequences?.sequences || []).find(q => q.id === bhState.seq);
  for (const [i, [actor, a]] of actors.entries()) {
    const h = heights[i];
    svg.append(sv("line", {x1: 0, y1: y - 2, x2: W, y2: y - 2, stroke: "var(--grid)"}));
    // sequenza scelta: una banda sfumata dietro gli episodi, dall'inizio alla fine di ogni occorrenza su questo host
    if (chosen) for (const o of chosen.occurrences) if (o.actor === actor && o.end >= t0 && o.start <= t1)
      svg.append(sv("rect", {x: x(o.start) - 2, y: y - 1, width: Math.max(8, x(o.end) - x(o.start) + 4), height: h - 2, rx: 4, fill: bhSeqColor(res, chosen.id), opacity: 0.16, stroke: bhSeqColor(res, chosen.id), "stroke-dasharray": "3 2"}));
    const lvl = a.eps.some(e => e.level === "alert") ? "alert" : a.eps.some(e => e.level === "watch") ? "watch" : a.eps.every(e => e.level === "expected") ? "expected" : "";
    const label = sv("text", {x: 4, y: y + 12, "font-size": 11, class: "bhhost", fill: BH_LEVEL_COLOR[lvl] || "currentColor", "font-weight": lvl === "alert" ? 700 : 400}, actor);
    label.append(sv("title", {}, `${actor}${bhHostText(res, actor) ? " · " + bhHostText(res, actor) : ""}${lvl ? " · " + (res.level_text || {})[lvl] : ""}`));
    label.onclick = () => hubSelect(actor);
    const badge = bhBadge(res, actor);
    if (badge) svg.append(sv("rect", {x: 96, y: y + 3, width: 30, height: 12, rx: 3, fill: BH_LEVEL_COLOR[lvl] || "var(--line2)", opacity: 0.9}),
      sv("text", {x: 111, y: y + 12, "font-size": 8, "text-anchor": "middle", fill: lvl ? "#fff" : "var(--ink)", "font-weight": 700, style: "pointer-events:none"}, badge));
    const off = sv("text", {x: left - 14, y: y + 12, "font-size": 12, fill: "#94a3b8", style: "cursor:pointer"}, "✕");
    off.append(sv("title", {}, `Escludi ${actor} dai grafici`));
    off.onclick = () => { bhState.exHosts.add(actor); draw(); };
    svg.append(label, off, sv("rect", {x: left, y: y + 3, width: W - left - right, height: 2, fill: "var(--track)"}));
    for (const e of a.eps) svg.append(seg(e, y + 6 + a.pats.get(e.pattern) * sub, sub - 1));
    y += h;
  }
  const more = ranked.length > per || bhState.hostPage > 0 ? el("div", {className: "row2"},
    btn("‹ Precedenti", () => { bhState.hostPage = Math.max(0, bhState.hostPage - 1); draw(); }), btn("Successivi ›", () => { bhState.hostPage = Math.min(pages - 1, bhState.hostPage + 1); draw(); }),
    el("small", {textContent: `host ${bhState.hostPage * per + 1}–${Math.min(ranked.length, (bhState.hostPage + 1) * per)} di ${ranked.length} (ordinati per attività nella finestra)`})) : "";
  const perSel = el("select", {title: "Host per pagina", onchange: () => { bhState.hostPer = +perSel.value; bhState.hostPage = 0; draw(); }},
    ...[10, 25, 50, 100, 500].map(n => el("option", {value: n, selected: n === bhState.hostPer, textContent: `${n} host per pagina`})));
  const none = !actors.length ? el("p", {textContent: "Nessun episodio in questa finestra: allarga la finestra dalla barra in alto."}) : "";
  return el("div", {className: "card"}, el("h3", {textContent: "Comportamenti per host"}), bhOverview(res), info, el("div", {className: "row2"}, perSel),
    el("div", {className: "lvscroll", style: "max-height:560px;overflow-y:auto"}, axis, svg), none, more,
    el("small", {textContent: chosen ? `Sequenza evidenziata: ${bhSeqShort(res, chosen.id)} (bande tratteggiate). ` : "Una corsia per host (clic sul nome per il fascicolo), un colore per comportamento; clic su un tratto per i dettagli. "}));
}

// Dove si ripetono le sequenze: una riga per sequenza, una barra per ogni occorrenza (colore = host).
function bhSeqChart(res) {
  const all = res.sequences?.sequences || [];
  if (!all.length) return "";
  const vis = o => !bhState.exHosts.has(o.actor);
  const sq = all.filter(q => !bhState.exSeqs.has(q.id) && q.occurrences.some(vis));
  const [t0, t1] = bhWindow(res), W = 960, left = 200, right = 12, row = 26;
  const x = t => left + (W - left - right) * (Math.min(t1, Math.max(t0, t)) - t0) / (t1 - t0);
  const hosts = [...new Set(sq.flatMap(q => q.occurrences.filter(vis).map(o => o.actor)))];
  const hostColor = h => BH_PALETTE[hosts.indexOf(h) % BH_PALETTE.length];
  const info = el("small", {className: "note", textContent: "Clic su una riga o su una barra: evidenzia la sequenza e ne apre i dettagli nel pannello a destra."});
  const H = 24 + sq.length * row + 8;
  const svg = sv("svg", {viewBox: `0 0 ${W} ${H}`, class: "bhsvg", role: "img", "aria-label": "Occorrenze delle sequenze nel tempo"});
  for (let i = 0; i <= 5; i++) { const t = t0 + (t1 - t0) * i / 5;
    svg.append(sv("line", {x1: x(t), y1: 14, x2: x(t), y2: H - 4, stroke: "var(--grid)"}), sv("text", {x: x(t), y: 10, "font-size": 9, "text-anchor": i === 0 ? "start" : i === 5 ? "end" : "middle", fill: "var(--mute)"}, bhTime(t).slice(5, 16))); }
  const pick = q => { bhState.seq = bhState.seq === q.id ? "" : q.id; if (bhState.seq) bhDrawerSeq(res, q); draw(); };
  sq.forEach((q, i) => {
    const y = 20 + i * row, on = !bhState.seq || bhState.seq === q.id, short = bhSeqShort(res, q.id);
    const rowText = `${short} · ${bhSeqName(q)}\n${q.story}${q.why ? "\nInsolita: " + q.why : ""}`;
    const lab = sv("text", {x: 18, y: y + 15, "font-size": 11, "font-weight": 700, fill: q.kind === "insolita" ? "var(--critica)" : "var(--ink)", style: "cursor:pointer"}, `${short} ${bhSeqName(q).slice(0, 26)}${bhSeqName(q).length > 26 ? "…" : ""}`);
    lab.onclick = () => pick(q);
    lab.append(sv("title", {}, rowText));
    const off = sv("text", {x: 3, y: y + 15, "font-size": 12, fill: "#94a3b8", style: "cursor:pointer"}, "✕");
    off.append(sv("title", {}, `Escludi ${short} dal grafico`));
    off.onclick = () => { bhState.exSeqs.add(q.id); if (bhState.seq === q.id) bhState.seq = ""; draw(); };
    svg.append(sv("line", {x1: left, y1: y + 11, x2: W - right, y2: y + 11, stroke: "var(--grid)"}), off, lab);
    for (const o of q.occurrences.filter(vis)) {
      if (o.end < t0 || o.start > t1) continue;
      const w = Math.max(8, x(o.end) - x(o.start)), x0 = x(o.start);
      const g = sv("g", {style: "cursor:pointer", opacity: on ? 1 : 0.2, tabindex: 0});
      g.append(sv("rect", {x: x0 - 2, y: y - 1, width: w + 4, height: 24, fill: "transparent"}), sv("rect", {x: x0, y: y + 3, width: w, height: 16, rx: 3, fill: hostColor(o.actor), opacity: 0.92}));
      const text = `${short} · ${bhSeqName(q)} · ${o.actor}\n${o.steps.map(st => `${st.code}${st.n > 1 ? "×" + st.n : ""} ${bhTime(st.start).slice(11, 19)}`).join(" → ")} (${bhDur(o.end - o.start)})`;
      g.append(sv("title", {}, text));
      g.onclick = () => pick(q);
      svg.append(g);
    }
  });
  const legend = el("div", {className: "bhlegend"}, ...hosts.slice(0, 16).map(h => el("span", {className: "bhchip"}, el("i", {style: `background:${hostColor(h)}`}), el("span", {textContent: h}),
    el("a", {href: "#", textContent: " ✕", title: `Escludi ${h}`, onclick: ev => { ev.preventDefault(); bhState.exHosts.add(h); draw(); }}))));
  return el("div", {className: "card"}, el("h3", {textContent: "Dove si ripetono le sequenze"}),
    el("p", {textContent: "Una riga per sequenza, una barra ogni volta che accade; il colore è l'host. Clic su una riga per evidenziarla anche nel grafico per host; ✕ per escluderla."}),
    info, el("div", {className: "lvscroll"}, svg), legend);
}

// Sequenze: serie di comportamenti che un host compie uno dopo l'altro. Due elenchi: insolite (da guardare) e ricorrenti (rumore di fondo noto).
function bhSequences(res) {
  const sq = res.sequences || {sequences: [], alphabet: {}};
  if (!sq.sequences.length) return el("div", {className: "card"}, el("h3", {textContent: "Sequenze di comportamenti"}),
    el("p", {textContent: "Nessuna sequenza: servono comportamenti che si ripetono in successione, oppure un passaggio raro rispetto al resto della cattura (pausa massima fra i passi " + Math.round((sq.gap || 900) / 60) + " min)."}));
  const msg = bhMsg();
  const rename = async q => {
    const v = prompt(`Nome per ${bhSeqShort(res, q.id)} (vuoto = nome automatico)`, bhSeqName(q));
    if (v === null) return;
    try { await put(`/api/jobs/${state.job.id}/behaviors/sequences/${q.id}/name`, {name: v}); draw(); } catch (e) { msg.set(e.message, true); }
  };
  const card = q => el("div", {className: `bhseqcard ${q.kind}${bhState.seq === q.id ? " picked" : ""}`, style: `border-left:5px solid ${bhSeqColor(res, q.id)}`},
    el("div", {className: "row2"}, el("b", {textContent: `${bhSeqShort(res, q.id)} · ${bhSeqName(q)}`}), el("span", {className: "tag", textContent: `${q.count} ${q.count === 1 ? "volta" : "volte"} · ${q.hosts.length} host`}),
      ...(q.kind === "insolita" ? [el("span", {className: "tag warn", textContent: "insolita"})] : [])),
    el("p", {textContent: q.story}), ...(q.why ? [el("p", {className: "warn", textContent: "Perché è insolita: " + q.why})] : []),
    el("div", {className: "row2"}, btn(bhState.seq === q.id ? "Togli evidenza" : "Evidenzia nei grafici", () => { bhState.seq = bhState.seq === q.id ? "" : q.id; draw(); }), btn("Rinomina", () => rename(q)),
      el("small", {textContent: `formula ${q.formula} · codice ${q.id}`})));
  const odd = sq.sequences.filter(q => q.kind === "insolita"), usual = sq.sequences.filter(q => q.kind !== "insolita");
  const alpha = Object.entries(sq.alphabet).map(([c, a]) => `${c} = ${a.title}`).join(" · ");
  const box = el("details", {className: "card report", open: bhState.seqOpen}, el("summary", {textContent: `Sequenze di comportamenti: descrizioni (${sq.sequences.length})`}));
  box.addEventListener("toggle", () => { bhState.seqOpen = box.open; });
  box.append(
    el("p", {textContent: "Una sequenza è una serie di comportamenti che un host compie uno dopo l'altro (per esempio: raffica di SYN, poi scansione di porte). Le insolite contengono un passaggio raro nel resto della cattura o eventi rari; le ricorrenti sono schemi che si ripetono."}),
    ...(odd.length ? [el("h4", {textContent: `Insolite (${odd.length}): da guardare per prime`}), ...odd.map(card)] : [el("p", {className: "note", textContent: "Nessuna sequenza insolita."})]),
    ...(usual.length ? [el("h4", {textContent: `Ricorrenti (${usual.length})`}), ...usual.map(card)] : []), msg.node,
    ...(bhState.seq ? [btn("Mostra tutte le sequenze", () => { bhState.seq = ""; draw(); })] : []),
    el("details", {}, el("summary", {textContent: "Dettagli tecnici (lettere e frasi per host)"}), el("small", {textContent: "Alfabeto: " + alpha}),
      el("p", {textContent: "Frase di ogni host (×n = ripetuto n volte, | = pausa lunga): " + Object.entries(sq.strings).slice(0, 10).map(([a, t]) => `${a}: ${t}`).join(" · ")})));
  return box;
}

function bhDetail(res) { return el("div"); }  // i dettagli di un episodio sono nel pannello laterale (bhDrawerEpisode)

function bhDrawerOpen(...nodes) {
  const d = hubDrawer();
  hubH().open = true; hubH().sel = "bh"; document.body.classList.add("hub-open");
  d.replaceChildren(el("div", {className: "toolbar"}, el("span", {style: "flex:1"}), btn("✕", hubClose)), ...nodes);
  d.scrollTop = 0;
}
const bhIpLink = (res, ip) => el("a", {href: "#", textContent: ip, title: "Apri la scheda dell'host", onclick: ev => { ev.preventDefault(); hubSelect(ip); }});

function bhDrawerEpisode(res, e) {
  const p = res.patterns.find(x => x.id === e.pattern) || {title: e.pattern, meaning: ""};
  const same = res.episodes.filter(x => x.pattern === e.pattern), mine = res.episodes.filter(x => x.actor === e.actor).sort((a, b) => a.start - b.start);
  const title = x => res.patterns.find(q => q.id === x.pattern)?.title || x.pattern;
  const show = (ep, peer) => { state.pk = {page: 0, ip: ep.actor, ...(peer ? {peer} : {}), start: String(ep.start - 1), end: String(ep.end + 1)}; go("Pacchetti"); };
  const sevCol = {alta: "#ea580c", media: "#ca8a04", bassa: "#2563eb"};
  bhDrawerOpen(
    el("h3", {style: `margin:0 0 6px;border-left:6px solid ${bhColor(res.patterns, p.id)};padding-left:8px`, textContent: p.title}),
    el("p", {}, el("span", {className: "tag", style: `background:${sevCol[p.severity] || "#8394b0"};color:#fff`, textContent: p.severity || ""}), ` ${p.episodes ?? same.length} episodi · ${p.actors ?? new Set(same.map(x => x.actor)).size} host`),
    el("p", {textContent: p.meaning || ""}),
    ...(p.described ? [el("p", {}, el("b", {textContent: "Cosa guarda: "}), p.described)] : []),
    el("h4", {textContent: "Questo episodio"}),
    el("p", {}, bhIpLink(res, e.actor), bhHostText(res, e.actor) ? ` (${bhHostText(res, e.actor)})` : "", e.peers.length ? " → " : "", ...e.peers.flatMap((ip, i) => [i ? ", " : "", bhIpLink(res, ip)])),
    el("p", {textContent: `Dal ${bhTime(e.start)} al ${bhTime(e.end)} (${bhDur(e.end - e.start)}) · ${num(e.packets)} pacchetti` + (e.peak != null ? ` · picco ${num(e.peak)}` : "")}),
    ...(e.level ? [el("p", {style: `color:${BH_LEVEL_COLOR[e.level]};font-weight:700`, textContent: `${(res.level_text || {})[e.level] || e.level}: ${e.why}${e.direction ? " (direzione " + e.direction + ")" : ""}`})] : []),
    el("div", {className: "toolbar", style: "flex-wrap:wrap"}, btn("Pacchetti di questo episodio", () => show(e, e.peers[0]), "primary"), btn("Scheda host", () => hubSelect(e.actor)), btn("Dossier", () => openDossier(e.actor))),
    el("h4", {textContent: `Altri comportamenti di ${e.actor} (${mine.length})`}),
    el("ul", {className: "hubprob"}, ...mine.slice(0, 30).map(x => el("li", {}, el("i", {className: "bhdot", style: `background:${bhColor(res.patterns, x.pattern)}`}),
      el("a", {href: "#", textContent: `${title(x)}`, style: x === e || (x.pattern === e.pattern && x.start === e.start) ? "font-weight:700" : "", onclick: ev => { ev.preventDefault(); bhState.pick = x; bhDrawerEpisode(res, x); draw(); }}),
      el("small", {textContent: ` · ${bhTime(x.start).slice(5, 16)} · ${num(x.packets)} pacchetti`})))),
    ...(mine.length > 30 ? [el("small", {textContent: `…e altri ${mine.length - 30}`})] : []),
    ...(same.length > 1 ? [el("h4", {textContent: `Stesso comportamento su altri host (${new Set(same.map(x => x.actor)).size})`}),
      el("p", {}, ...[...new Set(same.map(x => x.actor))].slice(0, 20).flatMap((ip, i) => [i ? ", " : "", bhIpLink(res, ip)]))] : []));
}

function bhDrawerSeq(res, q) {
  bhDrawerOpen(
    el("h3", {style: `margin:0 0 6px;border-left:6px solid ${bhSeqColor(res, q.id)};padding-left:8px`, textContent: `${bhSeqShort(res, q.id)} · ${bhSeqName(q)}`}),
    el("p", {}, el("span", {className: "tag", textContent: `${q.count} ${q.count === 1 ? "volta" : "volte"} · ${q.hosts.length} host`}), ...(q.kind === "insolita" ? [" ", el("span", {className: "tag warn", textContent: "insolita"})] : [])),
    el("p", {textContent: q.story}), ...(q.why ? [el("p", {className: "warn", textContent: "Perché è insolita: " + q.why})] : []),
    el("small", {textContent: `formula ${q.formula} · codice ${q.id}`}),
    el("h4", {textContent: "Occorrenze"}),
    el("ul", {className: "hubprob"}, ...q.occurrences.slice(0, 40).map(o => el("li", {}, bhIpLink(res, o.actor),
      el("small", {textContent: ` · ${bhTime(o.start).slice(5, 16)} (${bhDur(o.end - o.start)}) · ${o.steps.map(st => st.code + (st.n > 1 ? "×" + st.n : "")).join(" → ")}`})))),
    ...(q.occurrences.length > 40 ? [el("small", {textContent: `…e altre ${q.occurrences.length - 40}`})] : []));
}

function bhSummary(res, found) {
  const rows = found.map(p => {
    const eps = res.episodes.filter(e => e.pattern === p.id);
    const first = Math.min(...eps.map(e => e.start)), last = Math.max(...eps.map(e => e.end));
    return [el("span", {}, el("i", {className: "bhdot", style: `background:${bhColor(res.patterns, p.id)}`}), p.title), p.severity, `${p.episodes}${p.truncated ? "+" : ""}`, p.actors,
      eps.length > 1 ? `ripetuto, dal ${bhTime(first).slice(11, 19)} al ${bhTime(last).slice(11, 19)}` : "una volta", p.described];
  });
  const head = ["comportamento", "gravità", "episodi", "host", "ripetizione", "cosa guarda"];
  return el("div", {className: "card"}, el("h3", {textContent: "Riepilogo"}), el("div", {className: "lvscroll"}, el("table", {className: "lvtbl"}, el("tr", {}, ...head.map(c => el("th", {textContent: c}))),
    ...rows.map(r => el("tr", {}, ...r.map(v => el("td", {}, v instanceof Node ? v : String(v ?? ""))))))));
}

async function bhRules(id) {
  const data = await api(`/api/jobs/${id}/behaviors/rules`);
  const msg = bhMsg();
  const custom = data.custom.slice();
  const save = async rules => { try { await put(`/api/jobs/${id}/behaviors/rules`, {rules}); msg.set("Regole salvate."); draw(); } catch (e) { msg.set(e.message, true); } };
  const sel = (opts, value) => el("select", {}, ...Object.entries(opts).map(([k, v]) => el("option", {value: k, textContent: typeof v === "string" ? v : v.label, selected: k === value})));
  const num_ = (ph, v) => el("input", {type: "number", placeholder: ph, title: ph, value: v, style: "width:8em"});
  const f = {title: el("input", {placeholder: "Titolo", size: 30}), kind: sel(data.kinds, "burst"), filter: sel(data.filters, "syn"), then: sel(data.filters, "rst"), group: sel(data.groups, "src"),
    metric: sel(data.metrics, "count"), min: num_("soglia", 50), minThen: num_("risposte minime", 10), window: num_("finestra (s)", 5), gap: num_("pause tollerate (finestre)", 3),
    severity: sel({alta: "alta", media: "media", bassa: "bassa"}, "media"), meaning: el("input", {placeholder: "Cosa significa (facoltativo)", size: 50})};
  const sync = () => { const seq = f.kind.value === "sequence"; for (const k of ["then", "minThen"]) f[k].style.display = seq ? "" : "none"; for (const k of ["group", "metric"]) f[k].style.display = seq ? "none" : ""; };
  f.kind.onchange = sync; sync();
  const fromRule = r => {
    f.title.value = r.custom ? r.title : r.title + " (mia)"; f.kind.value = r.kind; f.filter.value = r.filter; if (r.then) f.then.value = r.then; if (r.group) f.group.value = r.group; if (r.metric) f.metric.value = r.metric;
    f.min.value = r.min; f.minThen.value = r.min_then ?? 10; f.window.value = r.window; f.gap.value = r.gap ?? 3; f.severity.value = r.severity; f.meaning.value = r.meaning || ""; sync();
    msg.set("Modello caricato nel modulo: cambia le soglie e salva.");
    f.title.scrollIntoView({block: "center"});
  };
  const build = () => ({title: f.title.value || "Regola personale", kind: f.kind.value, filter: f.filter.value, then: f.then.value, group: f.group.value, metric: f.metric.value, min: +f.min.value, min_then: +f.minThen.value,
    window: +f.window.value, gap: +f.gap.value, severity: f.severity.value, meaning: f.meaning.value});
  const out = [el("div", {className: "card"}, el("h3", {textContent: "Regole incluse"}), el("p", {textContent: "Scegli «Usa come modello» per copiarne una nel modulo e cambiare soglie e finestre."}),
    ...data.builtin.map(b => el("div", {className: "row2"}, el("b", {textContent: b.title}), el("small", {textContent: ` — ${b.meaning}`}), btn("Usa come modello", () => fromRule(b)))))];
  out.push(el("div", {className: "card"}, el("h3", {textContent: "Crea o modifica una regola"}),
    el("p", {textContent: "Una regola guarda un tipo di pacchetti, divide il tempo in finestre e segna un episodio quando una finestra supera la soglia. Non serve SQL."}),
    el("div", {className: "row2"}, f.title, f.kind, f.severity), el("div", {className: "row2"}, el("span", {textContent: "quando "}), f.group, el("span", {textContent: " manda/riceve"}), f.filter, el("span", {textContent: "e poi riceve"}), f.then),
    el("div", {className: "row2"}, f.metric, f.min, f.minThen, f.window, f.gap), f.meaning,
    el("small", {textContent: "burst: la misura (pacchetti, host o porte diverse, byte) supera la soglia in una finestra · sequence: l'host manda il primo tipo (≥ soglia) e riceve il secondo (≥ risposte minime) nella stessa finestra o nella successiva · le finestre vicine si uniscono in un solo episodio"}),
    el("div", {className: "row2"}, btn("Salva regola", () => { const r = build(); save([...custom.filter(x => x.title !== r.title), r]); }, "primary")), msg.node));
  out.push(el("div", {className: "card"}, el("h3", {textContent: "Le mie regole"}), ...(custom.length ? custom.map(r => el("div", {className: "row2"}, el("b", {textContent: r.title}),
    el("small", {textContent: ` ${r.kind} · ${data.filters[r.filter]?.label || r.filter} · soglia ${r.min} · finestra ${r.window} s`}), btn("Modifica", () => fromRule(r)), btn("Elimina", () => save(custom.filter(x => x.id !== r.id)))))
    : [el("p", {textContent: "Nessuna regola personale."})])));
  return out;
}

window.bhPage = bhPage;
