"use strict";
// Anomalie statistiche: andamento aggregato nel tempo, mappa di calore host × finestre (scarto dalla base dell'host),
// raggruppamento degli host per comportamento (cluster, proiezione 2D) e riproduzione nel tempo. Testo della cattura solo con textContent.
// Chi è chi (server: /anomalies → who): zona, ruolo dichiarato e «attaccante» (IP esterno che nei problemi scansiona o attacca, o IP sospetto)
const ANX_ROLE = {uscita: "host in uscita", server: "server esposto", fidato: "host fidato", sospetto: "IP sospetto"};
const anxWho = (d, ip) => (d.who || {})[ip] || {};
const anxWhoText = (d, ip) => { const w = anxWho(d, ip); return [w.zone === "esterno" ? "esterno" : w.zone === "mio" ? "tuo perimetro" : "", w.role ? ANX_ROLE[w.role] : "", w.attacker ? "ATTACCANTE: " + (w.why || "") : ""].filter(Boolean).join(" · "); };
const anxTag = (d, ip) => { const w = anxWho(d, ip); return w.attacker ? " ⚠EST" : w.role ? " " + {uscita: "USC", server: "SRV", fidato: "FID", sospetto: "SUSP"}[w.role] : w.zone === "esterno" ? " EST" : ""; };
const anxState = {feature: "pk", only: false, cluster: null, t: null, timer: null, job: "", host: ""};
const ANX_COLORS = ["#2563eb", "#16a34a", "#ea580c", "#9333ea", "#0891b2", "#be123c"];

function anxZColor(z) {
  if (z < 1) return "var(--track)";
  const lerp = (a, b, k) => Math.round(a + (b - a) * k), mix = (c1, c2, k) => `rgb(${lerp(c1[0], c2[0], k)},${lerp(c1[1], c2[1], k)},${lerp(c1[2], c2[2], k)})`;
  return z < 4 ? mix([226, 240, 240], [13, 148, 136], (z - 1) / 3) : mix([13, 148, 136], [220, 38, 38], Math.min((z - 4) / 8, 1));
}

function anxTimeline(d, info, getT, setT) {
  const W = 1000, H = 150, L = 46, R = 10, T = 14, B = 22, nb = d.buckets, tl = d.timeline;
  const svg = sv("svg", {viewBox: `0 0 ${W} ${H}`, style: "width:100%;background:var(--paper);border:1px solid var(--line);border-radius:8px;cursor:crosshair"});
  const x = b => L + (b + 0.5) / nb * (W - L - R), y = (v, m) => H - B - (v / (m || 1)) * (H - B - T);
  const mp = Math.max(...tl.pk, 1), mh = Math.max(...tl.hosts, 1);
  const line = (arr, m, color) => sv("polyline", {points: arr.map((v, b) => `${x(b).toFixed(1)},${y(v, m).toFixed(1)}`).join(" "), fill: "none", stroke: color, "stroke-width": 1.8});
  svg.append(sv("polygon", {points: `${x(0)},${H - B} ` + tl.pk.map((v, b) => `${x(b).toFixed(1)},${y(v, mp).toFixed(1)}`).join(" ") + ` ${x(nb - 1)},${H - B}`, fill: "color-mix(in srgb,var(--bassa) 28%,transparent)", opacity: .7}),
    line(tl.pk, mp, "#2563eb"), line(tl.hosts, mh, "#94a3b8"));
  const lab = (txt, px, py, anchor = "start", color = "var(--mute)") => { const t = sv("text", {x: px, y: py, "text-anchor": anchor, style: `font-size:10px;fill:${color}`}); t.textContent = txt; return t; };
  svg.append(lab(`${mp} pacchetti/finestra`, L + 4, T - 3, "start", "#2563eb"), lab(`${mh} host attivi`, W - R, T - 3, "end", "var(--mute)"),
    lab(when(d.t0).slice(11, 19), L, H - 6), lab(when(d.t1).slice(11, 19), W - R, H - 6, "end"), lab(`finestre da ${d.bucket} s`, W / 2, H - 6, "middle"));
  for (const e of d.episodes) { const b = Math.min(nb - 1, Math.max(0, Math.round((e.first - d.t0) / d.bucket))); if (e.scope === "popolazione") continue;
    const m = sv("path", {d: `M${x(b) - 4} ${T + 8} L${x(b) + 4} ${T + 8} L${x(b)} ${T + 1}z`, fill: e.z >= 8 ? "#dc2626" : "#d97706", style: "cursor:pointer"});
    m.addEventListener("mouseenter", () => info.show(`${e.ip}\n${e.text}\n${when(e.first).slice(11, 19)} UTC`)); m.addEventListener("mouseleave", () => info.reset());
    m.addEventListener("click", ev => { ev.stopPropagation(); anxState.host = e.ip; info.pin(`${e.ip}\n${e.text}`); setT(null, true); });
    svg.append(m); }
  const head = sv("line", {y1: T, y2: H - B, stroke: "var(--ink)", "stroke-width": 1.5, "stroke-dasharray": "3 2"}); svg.append(head);
  svg.amHead = () => { const t = getT(); head.setAttribute("x1", x(t == null ? nb - 1 : t)); head.setAttribute("x2", x(t == null ? nb - 1 : t)); };
  svg.addEventListener("click", ev => { const r = svg.getBoundingClientRect(), px = (ev.clientX - r.left) / r.width * W; setT(Math.max(0, Math.min(nb - 1, Math.round((px - L) / (W - L - R) * nb - 0.5)))); });
  svg.addEventListener("mousemove", ev => { const r = svg.getBoundingClientRect(), px = (ev.clientX - r.left) / r.width * W, b = Math.max(0, Math.min(nb - 1, Math.round((px - L) / (W - L - R) * nb - 0.5)));
    info.show(`${when(d.t0 + b * d.bucket).slice(11, 19)} UTC · ${tl.pk[b]} pacchetti · ${tl.hosts[b]} host attivi · ${tl.nov[b]} nuovi interlocutori\nclic: sposta qui la riproduzione`); });
  svg.addEventListener("mouseleave", () => info.reset());
  return svg;
}

function anxHeat(d, hosts, info, getT, onPick) {
  const f = anxState.feature, nb = d.buckets, L = 150, W = 1000, rowH = 15, H = hosts.length * rowH + 8, cw = (W - L - 10) / nb;
  const svg = sv("svg", {viewBox: `0 0 ${W} ${H}`, style: "width:100%;background:var(--paper);border:1px solid var(--line);border-radius:8px"});
  const cells = [];
  const epi = new Set(d.episodes.filter(e => e.scope === "host" && e.feature === f).map(e => e.ip + "|" + Math.round((e.first - d.t0) / d.bucket)));
  hosts.forEach(([ip, row], i) => {
    const t = sv("text", {x: 4, y: i * rowH + 12, style: `font-size:11px;cursor:pointer;fill:${anxWho(d, ip).attacker || row.score >= 40 ? "var(--critica)" : anxWho(d, ip).role ? "#2563eb" : "var(--ink)"};font-weight:${anxState.host === ip || anxWho(d, ip).attacker ? 700 : 400}`});
    t.textContent = `${ip}${anxTag(d, ip)}${row.score ? "  σ" + row.score : ""}`; t.append(sv("title", {}, `${ip}${anxWhoText(d, ip) ? "\n" + anxWhoText(d, ip) : ""}`));
    t.addEventListener("click", () => onPick(ip)); svg.append(t);
    for (let b = 0; b < nb; b++) {
      const z = row[f + "_z"][b], v = row[f][b], c = sv("rect", {x: L + b * cw, y: i * rowH + 2, width: Math.max(cw - 0.6, 1), height: rowH - 2, fill: v ? anxZColor(z) : "var(--paper)", stroke: epi.has(ip + "|" + b) ? "var(--ink)" : "none", "stroke-width": 1.2});
      c.addEventListener("mouseenter", () => info.show(`${ip} · ${when(d.t0 + b * d.bucket).slice(11, 19)} UTC\n${d.labels[f]}: ${v} (base ${row[f + "_base"]}, scarto ${z})`)); c.addEventListener("mouseleave", () => info.reset());
      c.addEventListener("click", () => onPick(ip)); cells.push([c, b]); svg.append(c);
    }
  });
  const head = sv("rect", {y: 0, height: H, fill: "var(--paper)", opacity: .55, style: "pointer-events:none"}); svg.append(head);
  svg.amHead = () => { const t = getT(); const x0 = L + (t == null ? nb : t + 1) * cw; head.setAttribute("x", x0); head.setAttribute("width", Math.max(W - x0, 0)); };
  return svg;
}

function anxScatter(d, info, getT, onPick) {
  const W = 520, H = 380, pts = d.clusters.points, xs = pts.map(p => p.x), ys = pts.map(p => p.y), pad = 30;
  const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys);
  const X = v => pad + (v - x0) / ((x1 - x0) || 1) * (W - 2 * pad), Y = v => H - pad - (v - y0) / ((y1 - y0) || 1) * (H - 2 * pad);
  const svg = sv("svg", {viewBox: `0 0 ${W} ${H}`, style: "width:100%;background:var(--paper);border:1px solid var(--line);border-radius:8px"});
  const firstEp = {}; for (const e of d.episodes) { const b = Math.round((e.first - d.t0) / d.bucket); firstEp[e.ip] = Math.min(firstEp[e.ip] ?? 1e9, b); }
  const cum = ip => { const s = d.series[ip]; return s ? s.pk : null; };
  const maxPk = Math.max(...Object.values(d.series).map(s => s.pk.reduce((a, b) => a + b, 0)), 1);
  const els = pts.map(p => {
    const c = sv("circle", {cx: X(p.x), cy: Y(p.y), r: 5, fill: ANX_COLORS[p.cluster % ANX_COLORS.length], "fill-opacity": .75, stroke: "var(--paper)", "stroke-width": 1, style: "cursor:pointer"});
    const ring = sv("circle", {cx: X(p.x), cy: Y(p.y), r: 9, fill: "none", stroke: "#dc2626", "stroke-width": 2, style: "pointer-events:none", display: "none"});
    const hs = d.hosts.find(h => h.ip === p.ip);
    c.addEventListener("mouseenter", () => info.show(`${p.ip} · gruppo ${p.cluster + 1}: ${(d.clusters.groups.find(g => g.id === p.cluster) || {}).label || ""}${hs ? `\nanomalia ${hs.score} (${hs.level})` : ""}`));
    c.addEventListener("mouseleave", () => info.reset()); c.addEventListener("click", () => onPick(p.ip));
    svg.append(c, ring); return {p, c, ring};
  });
  const lab = (txt, px, py, anchor) => { const t = sv("text", {x: px, y: py, "text-anchor": anchor, style: "font-size:10px;fill:var(--mute)"}); t.textContent = txt; return t; };
  svg.append(lab("profilo di comportamento (proiezione 2D)", W / 2, H - 8, "middle"));
  svg.amHead = () => { const t = getT();
    for (const {p, c, ring} of els) {
      const s = cum(p.ip), tot = s ? s.slice(0, t == null ? s.length : t + 1).reduce((a, b) => a + b, 0) : 0;
      c.setAttribute("r", s ? 4 + 9 * Math.sqrt(tot / maxPk) : 4);
      const ep = firstEp[p.ip]; ring.setAttribute("display", ep != null && (t == null || ep <= t) ? "" : "none");
      ring.setAttribute("r", +c.getAttribute("r") + 4);
      c.style.opacity = anxState.cluster == null || anxState.cluster === p.cluster ? 1 : .15;
    } };
  return svg;
}

function anxSpark(d, ip) {
  const s = d.series[ip], nb = d.buckets, W = 300, H = 38, wrap = el("div", {style: "display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:8px"});
  for (const f of d.features) {
    const arr = s[f], m = Math.max(...arr, 1), base = s[f + "_base"];
    const svg = sv("svg", {viewBox: `0 0 ${W} ${H + 14}`, style: "width:100%;background:var(--paper);border:1px solid var(--line);border-radius:6px"});
    const xx = b => 4 + b / Math.max(nb - 1, 1) * (W - 8), yy = v => H - (v / m) * (H - 6);
    svg.append(sv("polyline", {points: arr.map((v, b) => `${xx(b).toFixed(1)},${yy(v).toFixed(1)}`).join(" "), fill: "none", stroke: "#2563eb", "stroke-width": 1.5}),
      sv("line", {x1: 4, x2: W - 4, y1: yy(base), y2: yy(base), stroke: "#94a3b8", "stroke-dasharray": "3 3"}));
    s[f + "_z"].forEach((z, b) => { if (z >= 4) svg.append(sv("circle", {cx: xx(b), cy: yy(arr[b]), r: 3.5, fill: "#dc2626"})); });
    const t = sv("text", {x: 4, y: H + 11, style: "font-size:10px;fill:var(--mute)"}); t.textContent = `${d.labels[f]} · max ${m} · base ${base}`; svg.append(t);
    wrap.append(svg);
  }
  return wrap;
}

async function anxPage() {
  const id = state.job.id, d = await api(`/api/jobs/${id}/anomalies`);
  if (anxState.job !== id) { Object.assign(anxState, {job: id, t: null, host: "", cluster: null, feature: "pk"}); clearInterval(anxState.timer); }
  if (!d.available) return [el("h2", {textContent: "Anomalie statistiche"}), el("p", {className: "note", textContent: "Non disponibili: " + d.reason + ". Carica il livello 3 (meglio con il 4) dalla pagina «Livelli»."})];
  const info = amInfo(), hostPanel = el("div", {className: "card"}, el("p", {textContent: "Clicca un host (mappa di calore o gruppi) per vedere l'andamento di ogni caratteristica."}));
  const nb = d.buckets, getT = () => anxState.t, parts = {};
  const refresh = () => { for (const k of Object.values(parts)) k.amHead && k.amHead(); lab.textContent = anxState.t == null ? "tutto il periodo" : when(d.t0 + anxState.t * d.bucket).slice(11, 19) + " UTC"; range.value = anxState.t ?? nb - 1; };
  const setT = (t, keep) => { if (!keep) anxState.t = t; refresh(); };
  const onPick = ip => { anxState.host = ip; const h = d.hosts.find(x => x.ip === ip);
    hostPanel.replaceChildren(el("h3", {textContent: ip}), ...(anxWhoText(d, ip) ? [el("p", {style: anxWho(d, ip).attacker ? "color:var(--critica);font-weight:700" : "", textContent: anxWhoText(d, ip)})] : []), ...(h ? [el("p", {textContent: `Punteggio ${h.score} (${h.level}) · ${when(h.first)} → ${when(h.last)}`}), el("ul", {}, ...h.reasons.map(r => el("li", {textContent: r})))] : [el("p", {textContent: "Nessuna anomalia rilevata per questo host."})]),
      ...(d.series[ip] ? [anxSpark(d, ip)] : [el("p", {className: "note", textContent: "Serie temporale non mostrata (host fuori dai primi 60 per attività)."})]),
      el("span"));
    hubSelect(ip); info.pin(`${ip}${h ? "\n" + h.reasons.join("\n") : ""}`); };
  const lab = el("span", {className: "note"}), range = el("input", {type: "range", min: 0, max: nb - 1, step: 1, style: "width:360px"});
  range.oninput = () => setT(Number(range.value));
  const play = btn("▶ Riproduci", () => { clearInterval(anxState.timer);
    if (play.dataset.on) { delete play.dataset.on; play.textContent = "▶ Riproduci"; return; }
    play.dataset.on = "1"; play.textContent = "❚❚ Ferma"; let t = anxState.t == null || anxState.t >= nb - 1 ? 0 : anxState.t;
    anxState.timer = setInterval(() => { setT(t); t++; if (t >= nb) { clearInterval(anxState.timer); delete play.dataset.on; play.textContent = "▶ Riproduci"; anxState.t = null; refresh(); } }, 400); });
  const ft = el("select", {onchange: () => { anxState.feature = ft.value; draw(); }}, ...d.features.map(f => el("option", {value: f, textContent: "Mappa di calore: " + d.labels[f], selected: f === anxState.feature})));
  const only = el("label", {className: "inline"}, el("input", {type: "checkbox", checked: anxState.only, onchange: e => { anxState.only = e.target.checked; draw(); }}), " solo host con anomalie");
  let rows = Object.entries(d.series).filter(([ip, r]) => (!anxState.only || r.score > 0) && (anxState.cluster == null || (d.clusters.points.find(p => p.ip === ip) || {}).cluster === anxState.cluster));
  parts.tl = anxTimeline(d, info, getT, setT); parts.heat = rows.length ? anxHeat(d, rows, info, getT, onPick) : el("p", {textContent: "Nessun host con questi filtri."});
  const legend = el("div", {className: "toolbar"}, ...d.clusters.groups.map(g => btn(`${g.id + 1}. ${g.label} (${g.size})`, () => { anxState.cluster = anxState.cluster === g.id ? null : g.id; draw(); }, anxState.cluster === g.id ? "primary" : "")));
  parts.sc = d.clusters.points.length ? anxScatter(d, info, getT, onPick) : el("p", {className: "note", textContent: "Troppo pochi host per raggrupparli."});
  const out = [el("h2", {textContent: "Anomalie statistiche"}),
    el("p", {className: "note", textContent: `Ogni host è confrontato con il proprio comportamento abituale e con quello degli altri (finestre di ${d.bucket} s, ${d.n_hosts} host). In alto l'andamento aggregato (▲ = episodi anomali); sotto la mappa di calore (celle più scure = scarto maggiore dalla base dell'host, bordo nero = episodio) e i gruppi di host con profilo simile. La riproduzione mostra come i dati si accumulano: le celle future sono attenuate, i cerchi crescono con il traffico e si cerchiano di rosso quando l'host diventa anomalo. Funziona anche senza Zeek.`}),
    ...(d.limits || []).map(t => el("p", {className: "note", textContent: t})),
    el("div", {className: "toolbar"}, play, range, lab, btn("Tutto", () => setT(null)), ft, only), info.node, parts.tl,
    el("h3", {textContent: "Mappa di calore host × tempo"}), parts.heat, el("h3", {textContent: "Gruppi di host per comportamento"}), legend, parts.sc, hostPanel];
  setTimeout(() => { refresh(); if (anxState.host) onPick(anxState.host); }, 0);
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------------
// Evoluzione nel tempo: i punti sono gli host e si muovono mentre la cattura avanza; le frecce compaiono quando due host iniziano a parlare.
// Gli host che interagiscono si avvicinano (simulazione a molle), quelli con comportamento simile sono attratti verso lo stesso gruppo.
const anxEvo = {job: "", t: -1, playing: false, speed: 1200, trails: false, anchor: true, names: true, sel: -1, group: true, layout: "zone", expanded: new Set()};

// Per leggere la mappa: gli host del tuo perimetro stanno al centro, quelli esterni su un anello; gli esterni dello stesso blocco di rete (/16) si fondono in un solo nodo,
// tranne attaccanti, host con ruolo e host anomali, che restano singoli. Le relazioni tra i nodi sono sommate per finestra.
const anxIsPrivate = ip => /^(10\.|192\.168\.|169\.254\.|127\.)/.test(ip) || /^172\.(1[6-9]|2\d|3[01])\./.test(ip);
const anxGroupKey = ip => ip.includes(":") ? (/^fe80/i.test(ip) ? "fe80::/10 (locale)" : /^ff/i.test(ip) ? "ff00::/8 (multicast)" : ip.split(":").slice(0, 3).join(":") + "::/48")
  : /^2(2[4-9]|3\d)\./.test(ip) ? "224.0.0.0/4 (multicast)" : ip.split(".").slice(0, 2).join(".") + ".0.0/16";
function anxPrep(d, group) {
  const e = d.evolution, n = e.hosts.length, isInt = ip => { const z = anxWho(d, ip).zone; return z === "mio" || (z !== "esterno" && anxIsPrivate(ip)); };
  const groupable = i => { const ip = e.hosts[i], w = anxWho(d, ip); return group && !isInt(ip) && !w.attacker && !w.role && !(e.score[i] > 0); };
  const cnt = {}; for (let i = 0; i < n; i++) if (groupable(i)) cnt[anxGroupKey(e.hosts[i])] = (cnt[anxGroupKey(e.hosts[i])] || 0) + 1;
  const nodes = [], byKey = new Map(), nodeIdx = new Array(n);
  for (let i = 0; i < n; i++) {
    const ip = e.hosts[i], gk0 = groupable(i) ? anxGroupKey(ip) : null, opened = gk0 && cnt[gk0] >= 2 && anxEvo.expanded.has(gk0), k = gk0 && cnt[gk0] >= 2 && !opened ? gk0 : null;
    if (k && byKey.has(k)) { const g = nodes[byKey.get(k)]; g.members.push(i); g.first = Math.min(g.first, e.first[i]); nodeIdx[i] = byKey.get(k); continue; }
    const g = {members: [i], first: e.first[i], cluster: e.cluster[i], score: e.score[i], ext: !isInt(ip), key: k, opened: opened ? gk0 : null};
    nodeIdx[i] = nodes.length; if (k) byKey.set(k, nodes.length); nodes.push(g);
  }
  const label = g => g.members.length > 1 ? `${g.key} ×${g.members.length}` : e.hosts[g.members[0]];
  const agg = new Map();
  for (const [b, s_, d_, pk, by, nw, tr] of e.edges) { const a = nodeIdx[s_], c = nodeIdx[d_]; if (a === c) continue; const k = (b * nodes.length + a) * nodes.length + c, r = agg.get(k);
    if (r) { r[3] += pk; r[4] += by; r[5] = r[5] || nw; } else agg.set(k, [b, a, c, pk, by, nw, tr]); }
  const nodeOf = new Map(e.hosts.map((ip, i) => [ip, nodeIdx[i]]));
  return {hosts: nodes.map(label), members: nodes.map(g => g.members.map(i => e.hosts[i])), first: nodes.map(g => g.first), cluster: nodes.map(g => g.cluster), score: nodes.map(g => g.score),
    ext: nodes.map(g => g.ext), keys: nodes.map(g => g.key), opened: nodes.map(g => g.opened), edges: [...agg.values()], transports: e.transports, events: e.events, buckets: e.buckets, nodeOf, total: n};
}


function anxEvoSim(d, ev, canvas, info, hostBox, feedBox) {
  const N = ev.hosts.length, nb = ev.buckets, W = 1100, H = 640;
  const x = new Float32Array(N), y = new Float32Array(N), vx = new Float32Array(N), vy = new Float32Array(N), alive = new Uint8Array(N), cum = new Float64Array(N);
  const trail = Array.from({length: N}, () => []), peers = Array.from({length: N}, () => new Set()), anomAt = new Array(N).fill(1e9);
  const idx = ev.nodeOf, whoOf = i => ev.members[i].length === 1 ? anxWho(d, ev.hosts[i]) : {}, pairs = new Map();
  const pin = new Uint8Array(N), born = new Float64Array(N).fill(-1e9);  // pin: nodo fissato dall'utente; born: quando è comparso (dissolvenza in ingresso)
  let fadeIn = true, maxC = 1, dragMoved = false;
  for (const e of d.episodes) if (e.scope === "host" && idx.has(e.ip)) anomAt[idx.get(e.ip)] = Math.min(anomAt[idx.get(e.ip)], Math.round((e.first - d.t0) / d.bucket));
  const byB = Array.from({length: nb}, () => []); for (const e of ev.edges) byB[e[0]].push(e);
  const weight = new Map(), lastSeen = new Map(), newAt = new Map();
  const groups = d.clusters.groups, K = Math.max(groups.length, 1), anchors = groups.map((g, i) => ({id: g.id, x: W / 2 + Math.cos(i / K * 6.283) * W * 0.34, y: H / 2 + Math.sin(i / K * 6.283) * H * 0.34, r: Math.min(150, 45 + 13 * Math.sqrt((g.ips || g.members || []).length || g.size || g.n || 4))}));
  const anchorOf = c => anchors.find(a => a.id === c);
  // disposizione per zona: interni al centro, esterni su un anello (ordinati per blocco di rete, così i vicini restano vicini)
  const CX = W / 2, CY = H / 2, RX = W * 0.43, RY = H * 0.41, ang = new Float32Array(N), extOrder = [...ev.hosts.keys()].filter(i => ev.ext[i]).sort((a, b) => ev.hosts[a].localeCompare(ev.hosts[b], undefined, {numeric: true}));
  extOrder.forEach((i, k) => { ang[i] = -Math.PI / 2 + 2 * Math.PI * (k + 0.5) / Math.max(extOrder.length, 1); });
  const zoneLayout = () => anxEvo.layout === "zone";
  const colorOf = i => ev.cluster[i] >= 0 ? ANX_COLORS[ev.cluster[i] % ANX_COLORS.length] : "var(--mute)";
  let t = -1, hover = -1, lastFrame = performance.now(), acc = 0, frame = 0, feedFor = -2;
  const maxCum = () => maxC;  // calcolato una volta per fotogramma (prima si ricalcolava ad ogni nodo: era la causa dello scatto)
  const spawn = i => { const first = byB[ev.first[i]].find(e => (e[1] === i || e[2] === i) && alive[e[1] === i ? e[2] : e[1]]); const o = first ? (e => e[1] === i ? e[2] : e[1])(first) : -1;
    x[i] = (o >= 0 ? x[o] : W / 2) + (Math.random() - .5) * 60; y[i] = (o >= 0 ? y[o] : H / 2) + (Math.random() - .5) * 60; alive[i] = 1; born[i] = fadeIn ? performance.now() : -1e9; };
  function apply(b) {
    for (let i = 0; i < N; i++) if (!alive[i] && ev.first[i] <= b) spawn(i);
    for (const [, s, dd, pk, by, nw, tr] of byB[b]) {
      const pr = pairs.get(s * N + dd); if (pr) { pr.pk += pk; pr.by += by; pr.last = b; } else pairs.set(s * N + dd, {pk, by, first: b, last: b, tr: ev.transports[tr] || "?"});
      const k = Math.min(s, dd) * N + Math.max(s, dd);
      weight.set(k, (weight.get(k) || 0) + pk); lastSeen.set(s * N + dd, b); if (nw && !newAt.has(s * N + dd)) newAt.set(s * N + dd, b);
      cum[s] += pk; cum[dd] += pk; peers[s].add(dd); peers[dd].add(s);
    }
  }
  function step() {
    const act = []; for (let i = 0; i < N; i++) if (alive[i]) act.push(i);
    for (let a = 0; a < act.length; a++) { const i = act[a];
      for (let c = a + 1; c < act.length; c++) { const j = act[c]; let dx = x[i] - x[j], dy = y[i] - y[j], d2 = dx * dx + dy * dy + 40; const f = 3200 / d2, dd = Math.sqrt(d2); dx /= dd; dy /= dd;
        vx[i] += dx * f; vy[i] += dy * f; vx[j] -= dx * f; vy[j] -= dy * f;
        const gap = rad(i) + rad(j) + 16 - dd;  // i cerchi non devono sovrapporsi: si spingono via subito, senza aspettare la repulsione
        if (gap > 0) { const m = gap * 0.35, mi = pin[i] ? 0 : pin[j] ? 1 : .5, mj = pin[j] ? 0 : pin[i] ? 1 : .5; x[i] += dx * m * mi * 2; y[i] += dy * m * mi * 2; x[j] -= dx * m * mj * 2; y[j] -= dy * m * mj * 2; } } }
    for (const [k, w] of weight) { const i = Math.floor(k / N), j = k % N; if (!alive[i] || !alive[j]) continue;
      const dx = x[j] - x[i], dy = y[j] - y[i], dist = Math.hypot(dx, dy) + 0.01, want = 75 + 110 / (1 + Math.log10(1 + w)), f = zoneLayout() ? (ev.ext[i] !== ev.ext[j] ? (dist - want) * 0.0003 : (dist - want) * 0.006) : (dist - want) * 0.008;
      vx[i] += dx / dist * f; vy[i] += dy / dist * f; vx[j] -= dx / dist * f; vy[j] -= dy / dist * f; }
    for (const i of act) { if (pin[i]) { vx[i] = vy[i] = 0; continue; } vx[i] += (W / 2 - x[i]) * 0.0004; vy[i] += (H / 2 - y[i]) * 0.0004;
      if (zoneLayout()) { if (ev.ext[i]) { vx[i] += (CX + RX * Math.cos(ang[i]) - x[i]) * 0.06; vy[i] += (CY + RY * Math.sin(ang[i]) - y[i]) * 0.06; } else { vx[i] += (CX - x[i]) * 0.006; vy[i] += (CY - y[i]) * 0.006; } }
      else if (anxEvo.anchor) { const a = anchorOf(ev.cluster[i]); if (a) { vx[i] += (a.x - x[i]) * 0.007; vy[i] += (a.y - y[i]) * 0.007; } }
      vx[i] *= 0.82; vy[i] *= 0.82; const sp = Math.hypot(vx[i], vy[i]); if (sp > 8) { vx[i] *= 8 / sp; vy[i] *= 8 / sp; }
      x[i] = Math.max(20, Math.min(W - 20, x[i] + vx[i])); y[i] = Math.max(20, Math.min(H - 20, y[i] + vy[i])); }
  }
  function seek(target) {  // salta a una finestra: in avanti (di poco) aggiunge solo le finestre mancanti, altrimenti ricostruisce lo stato
    if (target > t && t >= 0 && target - t <= 40) {
      fadeIn = true;  // i nodi che compaiono entrano in dissolvenza, non di colpo
      for (let b = t + 1; b <= target; b++) apply(b);
      for (let k = 0; k < 6; k++) step();
    } else {
      fadeIn = false;
      weight.clear(); lastSeen.clear(); newAt.clear(); pairs.clear(); cum.fill(0); alive.fill(0); peers.forEach(s => s.clear()); trail.forEach(a => { a.length = 0; });
      for (let b = 0; b <= target; b++) { apply(b); if (b % 4 === 0) for (let k = 0; k < 3; k++) step(); }
      for (let k = 0; k < 70; k++) step();
      fadeIn = true;
    }
    maxC = Math.max(1, ...cum);
    t = target; anxEvo.t = t; feedFor = -2;
  }
  const ctx = canvas.getContext("2d");
  function resize() { const w = canvas.clientWidth || W, r = window.devicePixelRatio || 1; canvas.width = w * r; canvas.height = (w * H / W) * r; canvas.style.height = (w * H / W) + "px"; }
  function arrow(x1, y1, x2, y2, r2) { const a = Math.atan2(y2 - y1, x2 - x1), ex = x2 - Math.cos(a) * (r2 + 2), ey = y2 - Math.sin(a) * (r2 + 2);
    ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(ex, ey); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(ex, ey); ctx.lineTo(ex - Math.cos(a - .4) * 8, ey - Math.sin(a - .4) * 8); ctx.lineTo(ex - Math.cos(a + .4) * 8, ey - Math.sin(a + .4) * 8); ctx.closePath(); ctx.fill(); }
  const rad = i => 4 + 8 * Math.sqrt(cum[i] / maxCum());
  function edgeLine(s_, d_, off) { const dx = x[d_] - x[s_], dy = y[d_] - y[s_], L = Math.hypot(dx, dy) || 1, ox = -dy / L * off, oy = dx / L * off;
    return [x[s_] + ox, y[s_] + oy, x[d_] + ox, y[d_] + oy]; }
  function draw() {
    const sc = canvas.width / W; ctx.setTransform(sc, 0, 0, sc, 0, 0); ctx.clearRect(0, 0, W, H);
    ctx.font = "11px system-ui, sans-serif"; ctx.textAlign = "center";
    const focus = anxEvo.sel >= 0 ? anxEvo.sel : hover, near = focus >= 0 ? peers[focus] : null, dim = i => focus >= 0 && i !== focus && !near.has(i);
    if (zoneLayout()) {
      ctx.strokeStyle = "rgba(148,163,184,.35)"; ctx.lineWidth = 1; ctx.setLineDash([3, 7]); ctx.beginPath(); ctx.ellipse(CX, CY, RX, RY, 0, 0, 6.283); ctx.stroke(); ctx.setLineDash([]);
      ctx.fillStyle = "rgba(148,163,184,.9)"; ctx.fillText("host esterni (blocchi di rete /16 fusi)", CX, 13 + (H / 2 - RY) / 2); ctx.fillText("il tuo perimetro", CX, CY + 4 - 0 * RY);
    } else for (const a of anchors) { ctx.fillStyle = ANX_COLORS[a.id % ANX_COLORS.length] + "14"; ctx.beginPath(); ctx.arc(a.x, a.y, a.r, 0, 6.283); ctx.fill(); }
    // relazioni: poche e leggibili. Spessore = traffico; arancione = primo contatto recente; verde = traffico recente; grigio = relazioni passate (solo le principali).
    const all = []; let maxW = 1;
    for (const [k, p] of pairs) { const s_ = Math.floor(k / N), d_ = k % N; if (!alive[s_] || !alive[d_]) continue; all.push([s_, d_, p]); if (p.pk > maxW) maxW = p.pk; }
    const wid = p => 0.8 + 3.4 * Math.sqrt(p.pk / maxW), isNew = p => t - p.first <= 1, isRecent = p => t - p.last <= 1;
    const top = (list, n) => list.sort((a, b) => b[2].pk - a[2].pk).slice(0, n);
    const stroke = (s_, d_, p, color, alpha, arrowHead) => { const [x1, y1, x2, y2] = edgeLine(s_, d_, 2); ctx.strokeStyle = color; ctx.fillStyle = color; ctx.globalAlpha = alpha; ctx.lineWidth = wid(p);
      if (arrowHead) arrow(x1, y1, x2, y2, rad(d_)); else { ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke(); } ctx.globalAlpha = 1; };
    if (focus >= 0) {
      for (const [s_, d_, p] of top(all.filter(([s_, d_]) => s_ !== focus && d_ !== focus), 40)) stroke(s_, d_, p, "#94a3b8", .07, false);
      const mine = top(all.filter(([s_, d_]) => s_ === focus || d_ === focus), 40);
      for (const [s_, d_, p] of mine) stroke(s_, d_, p, isNew(p) ? "#ea580c" : isRecent(p) ? "#0d9488" : cv("--mute"), isRecent(p) || isNew(p) ? .95 : .6, true);
      ctx.fillStyle = cv("--ink"); ctx.font = "10px system-ui, sans-serif";
      for (const [s_, d_, p] of mine.slice(0, 10)) { const mx = (x[s_] + x[d_]) / 2, my = (y[s_] + y[d_]) / 2, txt = `${p.pk} pkt`, tw = ctx.measureText(txt).width + 4;
        ctx.fillStyle = cv("--halo"); ctx.fillRect(mx - tw / 2, my - 8, tw, 12); ctx.fillStyle = cv("--ink"); ctx.fillText(txt, mx, my + 1); }
      ctx.font = "11px system-ui, sans-serif";
    } else {
      for (const [s_, d_, p] of top(all.filter(([, , p]) => !isRecent(p) && !isNew(p)), 60)) stroke(s_, d_, p, "#8394b0", .28, false);
      for (const [s_, d_, p] of top(all.filter(([, , p]) => isRecent(p) && !isNew(p)), 60)) stroke(s_, d_, p, "#0d9488", .75, false);
      for (const [s_, d_, p] of top(all.filter(([, , p]) => isNew(p)), 40)) stroke(s_, d_, p, "#ea580c", .95, true);
    }
    if (anxEvo.trails) for (let i = 0; i < N; i++) { const tr = trail[i]; if (tr.length < 2) continue; ctx.beginPath(); ctx.moveTo(tr[0][0], tr[0][1]); for (const p of tr) ctx.lineTo(p[0], p[1]); ctx.lineTo(x[i], y[i]);
      ctx.strokeStyle = colorOf(i) + "55"; ctx.lineWidth = 1.2; ctx.stroke(); }
    const degree = i => peers[i].size, cand = [], nowMs = performance.now();
    for (let i = 0; i < N; i++) { if (!alive[i]) continue; const age = Math.min(1, (nowMs - born[i]) / 700), grow = age * (2 - age), isG = ev.members[i].length > 1, r0 = rad(i), r = (isG ? Math.max(r0, 9) : r0) * (0.35 + 0.65 * grow), sel = i === anxEvo.sel || i === hover;
      ctx.globalAlpha = (dim(i) ? .14 : 1) * age;
      ctx.beginPath(); ctx.arc(x[i], y[i], r, 0, 6.283); ctx.fillStyle = isG ? "#94a3b8" : colorOf(i); ctx.fill();
      if (isG) { ctx.strokeStyle = cv("--mute"); ctx.lineWidth = 1.5; ctx.setLineDash([3, 2]); ctx.stroke(); ctx.setLineDash([]); ctx.fillStyle = "#fff"; ctx.font = "bold 10px system-ui, sans-serif"; ctx.fillText(String(ev.members[i].length), x[i], y[i] + 3.5); ctx.font = "11px system-ui, sans-serif"; }
      if (pin[i]) { ctx.beginPath(); ctx.arc(x[i], y[i], r + 2, 0, 6.283); ctx.strokeStyle = cv("--ink"); ctx.lineWidth = 1; ctx.setLineDash([2, 2]); ctx.stroke(); ctx.setLineDash([]); }
      if (anomAt[i] <= t) { ctx.beginPath(); ctx.arc(x[i], y[i], r + 4, 0, 6.283); ctx.strokeStyle = "#dc2626"; ctx.lineWidth = 2; ctx.stroke(); }
      const w = whoOf(i);
      if (w.attacker) { ctx.beginPath(); ctx.arc(x[i], y[i], r + 8, 0, 6.283); ctx.strokeStyle = cv("--critica"); ctx.lineWidth = 3; ctx.setLineDash([4, 3]); ctx.stroke(); ctx.setLineDash([]); }
      else if (w.role) { ctx.beginPath(); ctx.arc(x[i], y[i], r + 3, 0, 6.283); ctx.strokeStyle = "#2563eb"; ctx.lineWidth = 1.5; ctx.stroke(); }
      if (sel) { ctx.beginPath(); ctx.arc(x[i], y[i], r + 7, 0, 6.283); ctx.strokeStyle = cv("--ink"); ctx.lineWidth = 1.5; ctx.stroke(); }
      ctx.globalAlpha = 1;
      const tag = ev.members[i].length === 1 ? anxTag(d, ev.hosts[i]) : "";
      if (sel || (focus >= 0 && near.has(i)) || (focus < 0 && (w.attacker || (anxEvo.names && (anomAt[i] <= t || degree(i) >= 12 || w.role || (isG && degree(i) >= 2))))))
        cand.push({prio: sel ? 0 : focus >= 0 ? 1 : w.attacker ? 1 : anomAt[i] <= t ? 2 : 3, i, r, text: ev.hosts[i] + tag, color: w.attacker ? cv("--critica") : w.role ? cv("--bassa") : cv("--ink")}); }
    // nomi senza sovrapposizioni: i più importanti per primi, ognuno nella prima posizione libera; alone bianco per leggerli sopra le linee
    cand.sort((a, b) => a.prio - b.prio || degree(b.i) - degree(a.i));
    const taken = [], clash = (bx, by, bw) => taken.some(q => bx < q[0] + q[2] && bx + bw > q[0] && by < q[1] + 14 && by + 14 > q[1]);
    ctx.lineJoin = "round";
    for (const c of cand.slice(0, focus >= 0 ? 70 : 55)) {
      const tw = ctx.measureText(c.text).width + 4, spots = [[0, -c.r - 7], [0, c.r + 15], [c.r + 6 + tw / 2, 4], [-c.r - 6 - tw / 2, 4]];
      const free = spots.find(([sx, sy]) => !clash(x[c.i] + sx - tw / 2, y[c.i] + sy - 11, tw)) || (c.prio === 0 ? spots[0] : null);
      if (!free) continue;
      const [sx, sy] = free; taken.push([x[c.i] + sx - tw / 2, y[c.i] + sy - 11, tw]);
      ctx.lineWidth = 3.5; ctx.strokeStyle = cv("--halo"); ctx.strokeText(c.text, x[c.i] + sx, y[c.i] + sy); ctx.fillStyle = c.color; ctx.fillText(c.text, x[c.i] + sx, y[c.i] + sy);
    }
    ctx.textAlign = "left"; ctx.fillStyle = cv("--ink"); ctx.font = "13px system-ui, sans-serif";
    const act = alive.reduce((a, b) => a + b, 0);
    ctx.fillText(`${t >= 0 ? when(d.t0 + t * d.bucket).slice(11, 19) + " UTC" : "—"} · finestra ${Math.max(t, 0) + 1}/${nb} · ${act} nodi (${ev.total} host) · ${weight.size} relazioni`, 12, 20);
    if (focus >= 0) { ctx.fillStyle = cv("--mute"); ctx.fillText(`In evidenza: ${ev.hosts[focus]} · ${peers[focus].size} interlocutori (clic nel vuoto per tornare alla vista generale)`, 12, 38); }
    ctx.font = "12px system-ui, sans-serif"; ctx.fillStyle = "#ea580c"; ctx.fillText("━ primo contatto", 12, H - 12); ctx.fillStyle = "#0d9488"; ctx.fillText("━ traffico recente", 120, H - 12);
    ctx.fillStyle = "#8394b0"; ctx.fillText("━ relazioni passate (le principali)", 240, H - 12); ctx.fillStyle = cv("--ink"); ctx.fillText("spessore = traffico", 430, H - 12);
    ctx.strokeStyle = "#dc2626"; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(555, H - 16, 6, 0, 6.283); ctx.stroke(); ctx.fillStyle = cv("--ink"); ctx.fillText("anomalo", 567, H - 12);
    ctx.strokeStyle = cv("--critica"); ctx.setLineDash([4, 3]); ctx.lineWidth = 3; ctx.beginPath(); ctx.arc(640, H - 16, 6, 0, 6.283); ctx.stroke(); ctx.setLineDash([]); ctx.fillStyle = cv("--critica"); ctx.fillText("IP esterno che attacca", 652, H - 12);
    ctx.strokeStyle = "#2563eb"; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(800, H - 16, 6, 0, 6.283); ctx.stroke(); ctx.fillStyle = cv("--bassa"); ctx.fillText("host con ruolo", 812, H - 12);
    ctx.fillStyle = "#94a3b8"; ctx.beginPath(); ctx.arc(912, H - 16, 7, 0, 6.283); ctx.fill(); ctx.fillStyle = cv("--ink"); ctx.fillText("= più host esterni", 924, H - 12);
  }
  function relRows(i) {  // relazioni del nodo, in ordine di primo contatto: chi, in che verso, quando è iniziata, quanto traffico
    const rows = [];
    for (const [k, p] of pairs) { const s_ = Math.floor(k / N), d_ = k % N; if (s_ === i) rows.push({o: d_, dir: "→", p}); else if (d_ === i) rows.push({o: s_, dir: "←", p}); }
    const merged = new Map();
    for (const r of rows) { const m = merged.get(r.o); if (m) { m.dir = "⇄"; m.pk += r.p.pk; m.by += r.p.by; m.first = Math.min(m.first, r.p.first); m.last = Math.max(m.last, r.p.last); } else merged.set(r.o, {o: r.o, dir: r.dir, pk: r.p.pk, by: r.p.by, first: r.p.first, last: r.p.last, tr: r.p.tr}); }
    return [...merged.values()].sort((a, b) => a.first - b.first || b.pk - a.pk);
  }
  const expand = key => { anxEvo.expanded.add(key); anxEvo.sel = -1; api_.onExpand && api_.onExpand(); }, collapse = key => { anxEvo.expanded.delete(key); anxEvo.sel = -1; api_.onExpand && api_.onExpand(); };
  let relFor = "";
  function renderRel() {
    const i = anxEvo.sel; if (i < 0) { if (relFor) { hostBox.replaceChildren(); relFor = ""; } return; }
    const sig = i + ":" + t; if (sig === relFor) return; relFor = sig;
    const rows = relRows(i), fmtB = v => v > 1e9 ? (v / 1e9).toFixed(1) + " GB" : v > 1e6 ? (v / 1e6).toFixed(1) + " MB" : v > 1e3 ? (v / 1e3).toFixed(1) + " kB" : v + " B";
    const tm = b => when(d.t0 + b * d.bucket).slice(11, 19), maxPk = Math.max(1, ...rows.map(r => r.pk));
    hostBox.replaceChildren(el("h3", {textContent: `Relazioni di ${ev.hosts[i]} fino alle ${t >= 0 ? tm(t) : "—"} UTC (${rows.length}, in ordine di primo contatto)`}),
      ...(ev.keys[i] ? [btn(`Espandi il gruppo (${ev.members[i].length} host)`, () => expand(ev.keys[i]), "primary")] : []),
      ...(ev.opened[i] ? [btn(`Ricomprimi il gruppo ${ev.opened[i]}`, () => collapse(ev.opened[i]))] : []),
      ...(ev.members[i].length > 1 ? [el("p", {className: "note", textContent: "Host nel gruppo: " + ev.members[i].slice(0, 30).join(", ") + (ev.members[i].length > 30 ? ` … (+${ev.members[i].length - 30})` : "")})] : []),
      rows.length ? el("div", {className: "tablewrap"}, el("table", {}, el("tr", {}, ...["", "con chi", "primo contatto", "ultimo", "pacchetti", "byte", "protocollo"].map(h => el("th", {textContent: h}))),
        ...rows.slice(0, 60).map(r => el("tr", {style: "cursor:pointer", onclick: () => pick(r.o)}, el("td", {textContent: r.dir, title: r.dir === "→" ? "questo nodo contatta l'altro" : r.dir === "←" ? "l'altro contatta questo nodo" : "traffico in entrambe le direzioni"}),
          el("td", {textContent: ev.hosts[r.o]}), el("td", {textContent: tm(r.first), style: r.first >= t - 1 ? "color:#ea580c;font-weight:600" : ""}), el("td", {textContent: tm(r.last)}),
          el("td", {}, el("span", {style: `display:inline-block;height:8px;background:#93c5fd;width:${Math.round(70 * r.pk / maxPk)}px;margin-right:6px`}), String(r.pk)), el("td", {textContent: fmtB(r.by)}), el("td", {textContent: r.tr})))))
        : el("p", {className: "note", textContent: "Nessuna relazione ancora in questa finestra."}));
  }
  function feed() {
    renderRel();
    if (feedFor === t) return; feedFor = t;
    const list = ev.events.filter(e => e.b <= t).slice(-60).reverse();
    feedBox.replaceChildren(...list.map(e => el("li", {style: "cursor:pointer;" + (e.b === t ? "font-weight:600" : ""), onclick: () => { const i = idx.get(e.ip); if (i !== undefined) pick(i); },
      textContent: `${when(d.t0 + e.b * d.bucket).slice(11, 19)} ${e.text}`})));
  }
  function pick(i) {
    anxEvo.sel = i; relFor = ""; const ip = ev.hosts[i], g = groups.find(x => x.id === ev.cluster[i]), h = d.hosts.find(q => q.ip === ip);
    const txt = `${ip}${anxWhoText(d, ip) ? " · " + anxWhoText(d, ip) : ""}\ngruppo: ${g ? g.label : "-"}\nprima apparizione ${when(d.t0 + ev.first[i] * d.bucket).slice(11, 19)} UTC · ${peers[i].size} interlocutori finora · ${Math.round(cum[i])} pacchetti (inviati e ricevuti)${h ? "\nanomalia " + h.score + ": " + h.reasons.slice(0, 2).join("; ") : ""}`;
    info.pin(txt);
    renderRel(); if (ev.members[i].length === 1) hubSelect(ip);
  }
  canvas.addEventListener("mousemove", e => { const r = canvas.getBoundingClientRect(), px = (e.clientX - r.left) / r.width * W, py = (e.clientY - r.top) / r.height * H; let best = -1, bd = 14 * 14;
    for (let i = 0; i < N; i++) if (alive[i]) { const dd = (x[i] - px) ** 2 + (y[i] - py) ** 2; if (dd < bd) { bd = dd; best = i; } }
    hover = best; if (best >= 0) info.show(`${ev.hosts[best]}${ev.members[best].length > 1 ? " (" + ev.members[best].slice(0, 6).join(", ") + (ev.members[best].length > 6 ? "…" : "") + ") · doppio clic per espandere" : ""} · ${peers[best].size} interlocutori · ${Math.round(cum[best])} pacchetti (inviati e ricevuti)\nclic per i dettagli`); else info.reset(); });
  canvas.addEventListener("mouseleave", () => { hover = -1; info.reset(); });
  canvas.addEventListener("click", () => { if (dragMoved) { dragMoved = false; return; } if (hover >= 0) pick(hover); else { anxEvo.sel = -1; info.unpin(); renderRel(); } });
  // Trascinamento: afferra un nodo e spostalo; resta fissato dove lo lasci (anello tratteggiato). Doppio clic su un nodo lo libera.
  const at = e => { const r = canvas.getBoundingClientRect(), px = (e.clientX - r.left) / r.width * W, py = (e.clientY - r.top) / r.height * H; return [px, py]; };
  const hit = (px, py) => { let best = -1, bd = 1e9; for (let i = 0; i < N; i++) if (alive[i]) { const dd = (x[i] - px) ** 2 + (y[i] - py) ** 2, lim = (rad(i) + 6) ** 2; if (dd < lim && dd < bd) { bd = dd; best = i; } } return best; };
  let grab = -1, from = null;
  canvas.addEventListener("pointerdown", e => { const [px, py] = at(e), i = hit(px, py); if (i < 0) return; grab = i; from = [e.clientX, e.clientY]; dragMoved = false; canvas.setPointerCapture(e.pointerId); canvas.style.cursor = "grabbing"; });
  canvas.addEventListener("pointermove", e => { if (grab < 0) { canvas.style.cursor = hover >= 0 ? "grab" : "default"; return; }
    if (!dragMoved && Math.hypot(e.clientX - from[0], e.clientY - from[1]) < 4) return;
    dragMoved = true; pin[grab] = 1; const [px, py] = at(e); x[grab] = Math.max(15, Math.min(W - 15, px)); y[grab] = Math.max(15, Math.min(H - 15, py)); vx[grab] = vy[grab] = 0; trail[grab].length = 0; });
  const release = () => { grab = -1; canvas.style.cursor = "default"; };
  canvas.addEventListener("pointerup", release); canvas.addEventListener("pointercancel", release);
  canvas.addEventListener("dblclick", e => { const i = hit(...at(e)); if (i < 0) return; if (ev.keys[i]) { expand(ev.keys[i]); return; } pin[i] = 0; });
  const api_ = {
    seek, resize, pick, expand, collapse,
    unpinAll() { pin.fill(0); },
    where: i => [x[i], y[i], alive[i]],
    count: () => N,
    isGroup: i => ev.members[i].length > 1,
    pinned: () => pin.reduce((a, b) => a + b, 0),
    tick(now) {
      if (!canvas.isConnected) return false;
      const dt = now - lastFrame; lastFrame = now; frame++;
      if (anxEvo.playing) { acc += dt; if (acc >= anxEvo.speed) { acc = 0; if (t < nb - 1) { t++; anxEvo.t = t; apply(t); api_.onT && api_.onT(t); } else { anxEvo.playing = false; api_.onEnd && api_.onEnd(); } } }
      if (frame % 3 === 0) maxC = Math.max(1, ...cum);
      step(); step();
      if (frame % 5 === 0) for (let i = 0; i < N; i++) if (alive[i]) { const tr = trail[i]; tr.push([x[i], y[i]]); if (tr.length > 14) tr.shift(); }
      draw(); feed(); return true;
    },
  };
  return api_;
}


// Mappa temporale delle relazioni: una riga per relazione (mittente → destinatario), una colonna per finestra; l'intensità è il traffico, il triangolo il primo contatto.
function anxGantt(d, ev, info, onPick) {
  const nb = ev.buckets, N = ev.hosts.length, rel = new Map();
  for (const [b, s_, d_, pk, , , tr] of ev.edges) { const k = s_ * N + d_; let r = rel.get(k); if (!r) { r = {s: s_, d: d_, v: new Array(nb).fill(0), tot: 0, first: b, tr: ev.transports[tr] || "?"}; rel.set(k, r); }
    r.v[b] += pk; r.tot += pk; r.first = Math.min(r.first, b); }
  const rank = r => r.tot * (1 + 2 * ((ev.score[r.s] > 0 || ev.score[r.d] > 0) ? 1 : 0)) * (1 + (r.first > 0 ? 0.5 : 0)), rows = [...rel.values()].sort((a, b) => rank(b) - rank(a)).slice(0, 40).sort((a, b) => a.first - b.first || b.tot - a.tot);
  const L = 330, W = 1000, rowH = 16, H = rows.length * rowH + 26, cw = (W - L - 8) / nb;
  const svg = sv("svg", {viewBox: `0 0 ${W} ${H}`, style: "width:100%;background:var(--paper);border:1px solid var(--line);border-radius:8px"});
  const tm = b => when(d.t0 + b * d.bucket).slice(11, 19);
  rows.forEach((r, i) => {
    const mx = Math.max(...r.v, 1), y0 = 22 + i * rowH, bad = ev.score[r.s] > 0 || ev.score[r.d] > 0;
    const t = sv("text", {x: 4, y: y0 + 11, style: `font-size:11px;cursor:pointer;fill:${bad ? "var(--critica)" : "var(--ink)"}`}); const lab = `${ev.hosts[r.s]} → ${ev.hosts[r.d]}`; t.textContent = lab.length > 52 ? lab.slice(0, 51) + "…" : lab;
    t.append(sv("title", {}, `${lab}\n${r.tr} · ${r.tot} pacchetti\nprimo contatto ${tm(r.first)} UTC`)); t.addEventListener("click", () => onPick(r.s)); svg.append(t);
    for (let b = 0; b < nb; b++) if (r.v[b]) { const k = Math.log1p(r.v[b]) / Math.log1p(mx), c = sv("rect", {x: L + b * cw, y: y0 + 1, width: Math.max(cw - 0.5, 1), height: rowH - 3, fill: `rgba(37,99,235,${(0.2 + 0.8 * k).toFixed(2)})`});
      c.addEventListener("mouseenter", () => info.show(`${lab}\n${tm(b)} UTC · ${r.v[b]} pacchetti (${r.tr})`)); c.addEventListener("mouseleave", () => info.reset()); c.addEventListener("click", () => onPick(r.s)); svg.append(c); }
    svg.append(sv("path", {d: `M${L + r.first * cw - 3} ${y0 + 1} L${L + r.first * cw + 3} ${y0 + 1} L${L + r.first * cw} ${y0 + 7}z`, fill: "#ea580c"}));
  });
  const lab2 = (txt, px, anchor) => { const t = sv("text", {x: px, y: 12, "text-anchor": anchor, style: "font-size:10px;fill:var(--mute)"}); t.textContent = txt; return t; };
  svg.append(lab2(tm(0) + " UTC", L, "start"), lab2(tm(nb - 1) + " UTC", W - 8, "end"));
  const head = sv("line", {y1: 16, y2: H - 2, stroke: "var(--ink)", "stroke-width": 1.5, "stroke-dasharray": "3 2"}); svg.append(head);
  return {node: rows.length ? svg : el("p", {className: "note", textContent: "Nessuna relazione da mostrare."}), amHead: t => { const xx = L + ((t < 0 ? 0 : t) + 0.5) * cw; head.setAttribute("x1", xx); head.setAttribute("x2", xx); }};
}

async function anxEvolutionPage() {
  const id = state.job.id, d = await api(`/api/jobs/${id}/anomalies`);
  if (!d.available || !d.evolution || !d.evolution.edges.length) return [el("h2", {textContent: "Evoluzione nel tempo"}), el("p", {className: "note", textContent: "Non disponibile: servono il livello 3 e almeno qualche relazione tra host. " + (d.reason || "")})];
  if (anxEvo.job !== id) Object.assign(anxEvo, {job: id, t: -1, playing: false, sel: -1, expanded: new Set()});
  const nb = d.evolution.buckets, info = amInfo(), hostBox = el("div"), feedBox = el("ul", {style: "max-height:240px;overflow:auto;margin:6px 0;padding-left:18px;font-size:13px"});
  const canvas = el("canvas", {style: "width:100%;background:var(--paper);border:1px solid var(--line);border-radius:8px;display:block"});
  const lab = el("span", {className: "note"}), range = el("input", {type: "range", min: 0, max: nb - 1, step: 1, style: "width:340px", value: Math.max(anxEvo.t, 0)});
  const ev = anxPrep(d, anxEvo.group), sim = anxEvoSim(d, ev, canvas, info, hostBox, feedBox); anxEvo.sim = sim;
  const gantt = anxGantt(d, ev, info, i => sim.pick(i)); sim.onExpand = () => draw();
  const show = t => { gantt.amHead(t); range.value = Math.max(t, 0); lab.textContent = t < 0 ? "" : when(d.t0 + t * d.bucket).slice(11, 19) + " UTC"; };
  sim.onT = show; sim.onEnd = () => { play.textContent = "▶ Riproduci"; };
  const play = btn(anxEvo.playing ? "❚❚ Ferma" : "▶ Riproduci", () => { if (anxEvo.playing) { anxEvo.playing = false; play.textContent = "▶ Riproduci"; return; }
    if (anxEvo.t >= nb - 1 || anxEvo.t < 0) { sim.seek(0); show(0); } anxEvo.playing = true; play.textContent = "❚❚ Ferma"; });
  let want = null, queued = 0;  // gli spostamenti del cursore si raccolgono: uno al massimo per fotogramma, così non si accumulano ricostruzioni
  range.oninput = () => { want = Number(range.value); show(want); if (!queued) queued = requestAnimationFrame(() => { queued = 0; sim.seek(want); }); };
  const opt = (label, key, extra) => el("label", {className: "inline"}, el("input", {type: "checkbox", checked: anxEvo[key], onchange: e => { anxEvo[key] = e.target.checked; extra && extra(); }}), " " + label);
  const speed = el("select", {onchange: e => { anxEvo.speed = Number(e.target.value); }}, ...[[2500, "lenta"], [1200, "normale"], [500, "veloce"]].map(([v, l]) => el("option", {value: v, textContent: "velocità: " + l, selected: v === anxEvo.speed})));
  const layoutSel = el("select", {onchange: e => { anxEvo.layout = e.target.value; }}, ...[["zone", "disposizione: interni al centro, esterni attorno"], ["gruppo", "disposizione: per gruppo di comportamento"]].map(([v, l]) => el("option", {value: v, textContent: l, selected: v === anxEvo.layout})));
  const legend = el("div", {className: "toolbar"}, ...d.clusters.groups.map(g => el("span", {className: "note", style: `border-left:10px solid ${ANX_COLORS[g.id % ANX_COLORS.length]};padding-left:6px`, textContent: `${g.label} (${g.size})`})));
  const out = [el("h2", {textContent: "Evoluzione nel tempo"}),
    el("p", {className: "note", textContent: "Gli host del tuo perimetro sono al centro, quelli esterni su un anello (i blocchi di rete /16 sono fusi in un nodo grigio con il numero di host; attaccanti, host con ruolo e host anomali restano separati). Lo spessore delle linee è il traffico: arancione = primo contatto, verde = traffico recente, grigio = le relazioni principali già avvenute. Clicca un nodo per isolare le sue relazioni (doppio clic su un nodo grigio, o il pulsante nel pannello, per espandere il gruppo solo se vuoi) e vederle in tabella in ordine di primo contatto; sotto, la mappa temporale mostra quando ogni relazione è nata e quanto è stata attiva. Anello rosso = host anomalo."}),
    el("div", {className: "toolbar"}, play, range, lab, speed, opt("scie", "trails"), opt("nomi", "names"),
      opt("raggruppa host esterni", "group", () => draw()), ...(anxEvo.expanded.size ? [btn(`Ricomprimi i gruppi (${anxEvo.expanded.size})`, () => { anxEvo.expanded.clear(); anxEvo.sel = -1; draw(); })] : []), layoutSel, btn("Libera i nodi fissati", () => sim.unpinAll()), el("small", {textContent: "Trascina un nodo per spostarlo (resta fissato); doppio clic lo libera."})),
    info.node, canvas, legend, hostBox, el("h3", {textContent: "Relazioni nel tempo (le più importanti)"}), el("p", {className: "note", textContent: "Una riga per relazione: l'intensità è il traffico in ogni finestra, il triangolo arancione è il primo contatto. Clic su una riga per isolare l'host di partenza."}), gantt.node, el("h3", {textContent: "Cosa succede (più recenti in alto)"}), feedBox];
  setTimeout(() => { sim.resize(); sim.seek(anxEvo.t >= 0 ? anxEvo.t : 0); show(anxEvo.t); const loop = now => { if (sim.tick(now)) requestAnimationFrame(loop); }; requestAnimationFrame(loop);
    window.addEventListener("resize", sim.resize, {once: true}); }, 0);
  return out;
}
