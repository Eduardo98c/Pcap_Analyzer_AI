"use strict";
// Mappa d'attacco: host in riquadri (sottorete/VLAN/comportamento/ruolo), una freccia per coppia con puntini che ne mostrano il verso,
// nodi e riquadri trascinabili, zoom, schermo intero, livello 2 (MAC) opzionale. Il testo che viene dalla cattura usa solo textContent.
const amState = {group: "subnet", collapsed: new Set(), hidden: new Set(), minSev: "bassa", src: {regola: true, ia: true, anomalia: true, altro: true}, phase: "", t: null, timer: null,
  job: "", anim: "lenta", l2: false, pos: new Map(), sel: "", view: null};
const AM_ROLE_COLOR = {attaccante: "#dc2626", sospetto: "#f97316", bersaglio: "#2563eb", coinvolto: "#64748b", normale: "#94a3b8"};
const AM_ROLE_ORDER = ["attaccante", "sospetto", "bersaglio", "coinvolto", "normale"];
const AM_SEV_COLOR = {critica: "#991b1b", alta: "#ea580c", media: "#ca8a04", bassa: "#2563eb"};
const AM_SEV_RANK = {bassa: 0, media: 1, alta: 2, critica: 3};
const AM_GROUPS = [["subnet", "Riquadri: sottorete"], ["vlan", "Riquadri: VLAN"], ["cluster", "Riquadri: comportamento"], ["role", "Riquadri: ruolo"], ["none", "Nessun riquadro"]];
const AM_CELL = {w: 126, h: 92};

function amPrivate(ip) {
  if (ip.includes(":")) return /^(fe80|fc|fd)/i.test(ip);
  const p = ip.split(".").map(Number);
  return p[0] === 10 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || p[0] === 127 || p[0] >= 224;
}

function amBoxOf(n, d) {
  const g = amState.group;
  if (g === "subnet") {
    if (!amPrivate(n.id)) return ["ext", "Esterni (Internet)"];
    return ["net:" + n.subnet, n.subnet + (n.vlans.length ? " · VLAN " + n.vlans.join(",") : "")];
  }
  if (g === "vlan") return n.vlans.length ? ["vlan:" + n.vlans[0], "VLAN " + n.vlans.join(",")] : ["vlan:-", "Senza VLAN nota"];
  if (g === "cluster") return n.cluster ? ["c:" + n.cluster.id, n.cluster.label] : ["c:-", "Senza un gruppo simile"];
  if (g === "role") return ["r:" + n.role, d.roles[n.role] || n.role];
  return ["all", ""];
}

// Modello: host visibili, riquadri (aperti o compressi in un solo nodo), una freccia per coppia ordinata.
function amModel(d) {
  const keep = e => !amState.hidden.has(e.source) && !amState.hidden.has(e.target) && AM_SEV_RANK[e.severity] >= AM_SEV_RANK[amState.minSev]
    && (!amState.phase || e.phase === amState.phase) && (e.origin === "regola" ? amState.src.regola : e.origin === "ia" ? amState.src.ia : e.origin === "anomalia" ? amState.src.anomalia : amState.src.altro);
  const edges = d.edges.filter(keep), used = new Set(edges.flatMap(e => [e.source, e.target]));
  const lone = n => !used.has(n.id) && !amState.hidden.has(n.id) && (amState.src.regola || amState.src.anomalia) && !amState.phase
    && n.alone.some(a => AM_SEV_RANK[a.severity || "bassa"] >= AM_SEV_RANK[amState.minSev]);
  const ips = d.nodes.filter(n => used.has(n.id) || lone(n)), boxes = new Map(), of = new Map();
  for (const n of ips) {
    const [key, label] = amBoxOf(n, d);
    (boxes.get(key) || boxes.set(key, {key, label, label_full: n.cluster && n.cluster.label_full, members: [], collapsed: false}).get(key)).members.push(n);
  }
  const nodes = [];
  for (const b of boxes.values()) {
    b.members.sort((x, y) => AM_ROLE_ORDER.indexOf(x.role) - AM_ROLE_ORDER.indexOf(y.role) || y.score - x.score);
    b.collapsed = b.key !== "all" && amState.collapsed.has(b.key) && b.members.length > 0;
    if (b.collapsed) {
      const role = AM_ROLE_ORDER.find(r => b.members.some(m => m.role === r)), id = "g:" + b.key;
      b.nodes = [{id, label: `${b.label} (${b.members.length})`, group: true, members: b.members, key: b.key, role, score: b.members.reduce((s, x) => s + x.score, 0)}];
    } else b.nodes = b.members.map(m => ({id: m.id, label: m.id, members: [m], role: m.role, score: m.score, key: b.key}));
    b.nodes.forEach(n => nodes.push(n));
    b.nodes.forEach(n => n.members.forEach(m => of.set(m.id, n.id)));
  }
  const merged = new Map();
  for (const e of edges) {
    const s = of.get(e.source), t = of.get(e.target);
    if (!s || !t || s === t) continue;
    const g = merged.get(s + "|" + t) || merged.set(s + "|" + t, {source: s, target: t, severity: "bassa", count: 0, refs: [], parts: [], first: null, last: null, hypothesis: true, phase: "", origins: new Set()}).get(s + "|" + t);
    g.parts.push(e); g.count += e.count; g.refs.push(...e.refs); g.origins.add(e.origin);
    if (AM_SEV_RANK[e.severity] > AM_SEV_RANK[g.severity]) g.severity = e.severity;
    if (!e.hypothesis) g.hypothesis = false;
    if (e.first != null && (g.first == null || e.first < g.first)) g.first = e.first;
    if (e.last != null && (g.last == null || e.last > g.last)) g.last = e.last;
    g.phase = g.phase || e.phase;
  }
  for (const g of merged.values()) { // elenco dei tipi, ordinato per gravità
    const k = new Map();
    for (const e of g.parts) { const c = k.get(e.kind) || k.set(e.kind, {kind: e.kind, count: 0, sev: e.severity, origin: e.origin_label}).get(e.kind); c.count += e.count; if (AM_SEV_RANK[e.severity] > AM_SEV_RANK[c.sev]) c.sev = e.severity; }
    g.kinds = [...k.values()].sort((a, b) => AM_SEV_RANK[b.sev] - AM_SEV_RANK[a.sev] || b.count - a.count);
    g.titles = [...new Set(g.parts.flatMap(p => p.titles))].slice(0, 8);
  }
  return {nodes, boxes: [...boxes.values()], edges: [...merged.values()], total: d.nodes.length, shown: ips.length};
}

// Posizioni iniziali: riquadri impacchettati a righe, host in griglia (gli attaccanti per primi).
function amPlace(model, d) {
  const pos = amState.pos, order = [...model.boxes].sort((a, b) => {
    const ra = Math.min(...a.nodes.map(n => AM_ROLE_ORDER.indexOf(n.role))), rb = Math.min(...b.nodes.map(n => AM_ROLE_ORDER.indexOf(n.role)));
    return ra - rb || b.nodes.length - a.nodes.length;
  });
  const total = order.reduce((s, b) => s + b.nodes.length, 0), maxW = Math.max(1000, Math.min(2000, Math.sqrt(total) * AM_CELL.w * 1.9));
  let x = 20, y = 20, rowH = 0;
  for (const b of order) {
    const n = b.nodes.length, cols = Math.max(2, Math.ceil(Math.sqrt(n * 1.3))), rows = Math.ceil(n / cols), w = cols * AM_CELL.w + 24, h = rows * AM_CELL.h + (b.label ? 40 : 14);
    if (x + w > maxW && x > 20) { x = 20; y += rowH + 60; rowH = 0; }
    b.nodes.forEach((nd, i) => { if (!pos.has(nd.id)) pos.set(nd.id, {x: x + 12 + (i % cols) * AM_CELL.w + AM_CELL.w / 2, y: y + (b.label ? 34 : 8) + Math.floor(i / cols) * AM_CELL.h + AM_CELL.h / 2 - 8}); });
    x += w + 60; rowH = Math.max(rowH, h);
  }
  // MAC (livello 2): un riquadro a parte sotto gli host
  if (amState.l2 && d.l2.available) {
    const macs = d.l2.macs, cols = Math.max(2, Math.ceil(Math.sqrt(macs.length * 2))), top = y + rowH + 50;
    macs.forEach((m, i) => { const id = "mac:" + m.mac; if (!pos.has(id)) pos.set(id, {x: 20 + 12 + (i % cols) * 96 + 48, y: top + 34 + Math.floor(i / cols) * 58 + 24}); });
  }
}

function amInfo() {
  const hint = "Passa il mouse per evidenziare e vedere un riepilogo; clicca un host o una freccia per fissare qui i dettagli (si possono scorrere); clic sullo sfondo per sbloccare. Trascina host e riquadri per riordinarli.";
  const bar = el("div", {className: "bhinfo", style: "height:6.5em;min-height:3em;resize:vertical;overflow:auto;box-sizing:border-box;padding:6px 10px;border:1px solid var(--line);border-radius:6px;background:#f8fafc;font-size:13px;white-space:pre-line", textContent: hint});
  let pinned = "";
  const set = t => { bar.textContent = t; bar.style.borderColor = pinned ? "#4f46e5" : ""; };
  return {node: bar, show: t => { if (!pinned) set(t); }, reset: () => { if (!pinned) set(hint); },
    pin: t => { pinned = t; set(t); bar.scrollTop = 0; }, unpin: () => { pinned = ""; set(hint); }};
}

function amGraph(d, model, info, panel, wrap) {
  const nodes = model.nodes, edges = model.edges;
  if (!nodes.length && !(amState.l2 && d.l2.available && d.l2.macs.length)) return el("p", {textContent: "Nessun host da mostrare con questi filtri."});
  amPlace(model, d);
  const pos = amState.pos, byId = new Map(nodes.map(n => [n.id, n])), maxScore = Math.max(...nodes.map(x => x.score), 1);
  const radius = n => n.group ? 20 : 9 + 8 * Math.sqrt(n.score / maxScore);
  const showL2 = amState.l2 && d.l2.available, macs = showL2 ? d.l2.macs : [];
  const svg = sv("svg", {class: "graph", role: "img", style: "width:100%;height:100%;background:#fff;touch-action:none;cursor:grab;user-select:none"});
  const defs = sv("defs");
  for (const [k, c] of Object.entries({...AM_SEV_COLOR, ipo: "#7c3aed", an: "#0d9488", l2: "#94a3b8"}))
    defs.append(sv("marker", {id: "amarr-" + k, viewBox: "0 0 10 10", refX: "9", refY: "5", markerWidth: "6", markerHeight: "6", orient: "auto-start-reverse"}, sv("path", {d: "M0 0L10 5L0 10z", fill: c})));
  svg.append(defs);
  const gFrames = sv("g"), gEdges = sv("g"), gDots = sv("g"), gNodes = sv("g"), gLabels = sv("g");
  svg.append(gFrames, gEdges, gDots, gNodes, gLabels);
  const reverse = new Set(edges.map(e => e.source + "|" + e.target));
  const els = [], nodeEls = new Map(), frameEls = [];
  const onlyAn = e => e.origins.size === 1 && e.origins.has("anomalia"), color = e => e.hypothesis ? "#7c3aed" : onlyAn(e) ? "#0d9488" : AM_SEV_COLOR[e.severity];
  const eText = (e, full) => `${e.source} → ${e.target}\n${e.kinds.slice(0, full ? 99 : 3).map(k => `${full ? "• " : ""}${k.kind} (${k.count})`).join(full ? "\n" : " · ")}${!full && e.kinds.length > 3 ? " …" : ""}\n${e.severity} · ${e.count} evidenze${e.hypothesis ? " · ipotesi non confermata" : ""}${e.first != null ? " · " + when(e.first) + " UTC" : ""}`;
  const speed = {lenta: 8, normale: 3.5}[amState.anim], dotted = new Set([...edges].sort((a, b) => AM_SEV_RANK[b.severity] - AM_SEV_RANK[a.severity] || b.count - a.count).slice(0, 160));
  edges.forEach((e, i) => {
    const id = "amp" + i, vis = sv("path", {id, fill: "none", stroke: color(e), "stroke-width": (1.4 + Math.min(2.6, Math.log1p(e.count) / 1.4)).toFixed(1), "marker-end": `url(#amarr-${e.hypothesis ? "ipo" : onlyAn(e) ? "an" : e.severity})`,
      "stroke-dasharray": e.hypothesis ? "6 4" : onlyAn(e) ? "2 4" : "", style: "opacity:.8"});
    const hit = sv("path", {fill: "none", stroke: "transparent", "stroke-width": "14", style: "cursor:pointer"});
    gEdges.append(vis, hit);
    let dot = null;
    if (speed && dotted.has(e)) {
      dot = sv("circle", {r: 3.2, fill: color(e)}, sv("animateMotion", {dur: speed * (0.8 + (i % 5) * 0.1) + "s", repeatCount: "indefinite", begin: `-${(i * 1.3) % speed}s`}, sv("mpath", {href: "#" + id})));
      dot.style.pointerEvents = "none"; gDots.append(dot);
    }
    for (const t of [hit]) {
      t.addEventListener("mouseenter", () => { info.show(eText(e)); focus(e.source, e.target); }); t.addEventListener("mouseleave", () => { info.reset(); focus(); });
      t.addEventListener("click", ev => { ev.stopPropagation(); info.pin(eText(e, true) + (e.titles.length ? "\n\n" + e.titles.join("\n") : "")); panel.replaceChildren(...amEdgePanel(d, e)); });
    }
    els.push({e, vis, hit, dot, bidir: reverse.has(e.target + "|" + e.source), sgn: i % 2 ? 1 : -1});
  });
  // livello 2: collegamenti IP–MAC (tratteggiati) e MAC–MAC
  const l2els = [];
  if (showL2) {
    const ipNode = new Map(); for (const n of nodes) n.members.forEach(m => ipNode.set(m.id, n.id));
    for (const m of macs) for (const ip of m.ips) if (ipNode.has(ip)) { const p = sv("line", {stroke: "#94a3b8", "stroke-width": 1, "stroke-dasharray": "2 3"}); gEdges.prepend(p); l2els.push({a: ipNode.get(ip), b: "mac:" + m.mac, p}); }
    for (const l of d.l2.links) { const p = sv("line", {stroke: "#cbd5e1", "stroke-width": (1 + Math.min(2, Math.log10(1 + l.packets) / 2)).toFixed(1)}); p.addEventListener("mouseenter", () => info.show(`${l.source} ↔ ${l.target}\n${l.packets} pacchetti · ${l.bytes} byte (livello 2)`)); p.addEventListener("mouseleave", () => info.reset()); gEdges.prepend(p); l2els.push({a: "mac:" + l.source, b: "mac:" + l.target, p}); }
  }
  const dragNode = (id, dx, dy) => { const p = pos.get(id); if (p) { p.x += dx; p.y += dy; } };
  const mkDrag = (target, ids, onClick) => {
    target.addEventListener("pointerdown", ev => {
      ev.stopPropagation(); target.setPointerCapture(ev.pointerId);
      let last = {x: ev.clientX, y: ev.clientY}, moved = 0;
      const mv = e2 => { const k = svgScale(); const dx = (e2.clientX - last.x) * k, dy = (e2.clientY - last.y) * k; moved += Math.abs(dx) + Math.abs(dy); last = {x: e2.clientX, y: e2.clientY}; ids().forEach(i => dragNode(i, dx, dy)); update(); };
      const up = () => { target.removeEventListener("pointermove", mv); target.removeEventListener("pointerup", up); if (moved < 4 && onClick) onClick(); };
      target.addEventListener("pointermove", mv); target.addEventListener("pointerup", up);
    });
  };
  const svgScale = () => vb.w / (svg.getBoundingClientRect().width || 1);
  for (const n of nodes) {
    const r = radius(n), c = n.group ? sv("rect", {width: 2 * r, height: 2 * r, rx: 6}) : sv("circle", {r});
    c.setAttribute("style", `fill:${AM_ROLE_COLOR[n.role] || "#64748b"};stroke:${n.group ? "#111" : "#fff"};stroke-width:${n.group ? 2 : 1.5};stroke-dasharray:${n.group ? "4 2" : ""};cursor:pointer`);
    const nodeText = n => { const m = n.members[0]; return n.group ? `${n.label}\n${n.members.map(x => x.id).join(", ")}` : `${m.id} · ${m.where ? m.where + " · " : ""}${d.roles[m.role] || m.role} · punteggio ${m.score}\nProblemi: ${m.problems.join(", ") || "-"}${m.alone.length ? "\n" + m.alone.map(a => `• ${a.title}`).join("\n") : ""}${m.anomaly ? "\nAnomalia statistica " + m.anomaly.score + " (" + m.anomaly.level + "):\n" + m.anomaly.reasons.map(r => "• " + r).join("\n") : ""}${m.macs.length ? "\nMAC: " + m.macs.join(", ") : ""}${m.vlans.length ? " · VLAN " + m.vlans.join(",") : ""}`; };
    c.addEventListener("mouseenter", () => { info.show(`${n.group ? n.label : n.id}\n${!n.group && n.members[0].where ? n.members[0].where + " · " : ""}${d.roles[n.role] || n.role} · punteggio ${n.score.toFixed(1)}${n.group ? "\nclic per espandere" : n.members[0].alone.length ? "\n" + n.members[0].alone.map(a => a.title).join("\n").slice(0, 220) : n.members[0].macs.length ? "\nMAC " + n.members[0].macs.join(", ") : ""}`); focus(n.id); });
    c.addEventListener("mouseleave", () => { info.reset(); focus(); });
    mkDrag(c, () => [n.id], () => { amState.sel = n.id; info.pin(nodeText(n)); if (n.group) panel.replaceChildren(...amNodePanel(d, n)); else { hubSelect(n.id); panel.replaceChildren(el("p", {className: "note", textContent: "Dettagli di " + n.id + " nel pannello a destra."})); } focus(); });
    const t = sv("text", {"text-anchor": "middle", style: "font-size:11px;paint-order:stroke;stroke:#fff;stroke-width:3px;pointer-events:none"}); t.textContent = n.label.length > 22 ? n.label.slice(0, 21) + "…" : n.label;
    const na = n.members.reduce((k, m) => k + m.alone.length, 0), bd = sv("text", {"text-anchor": "middle", style: "font-size:10px;font-weight:700;fill:#b91c1c;paint-order:stroke;stroke:#fff;stroke-width:3px;pointer-events:none"});
    const an = n.members.reduce((k, m) => Math.max(k, m.anomaly ? m.anomaly.score : 0), 0);
    bd.textContent = [na ? "⚠ " + na : "", an ? "σ " + an : ""].filter(Boolean).join(" "); gLabels.append(bd);
    gNodes.append(c); gLabels.append(t); nodeEls.set(n.id, {n, c, t, r, bd});
  }
  for (const m of macs) {
    const id = "mac:" + m.mac, c = sv("rect", {width: 16, height: 16, rx: 3, style: `fill:${m.special ? "#e2e8f0" : "#cbd5e1"};stroke:#64748b;cursor:pointer`});
    c.addEventListener("mouseenter", () => info.show(`MAC ${m.mac}${m.special ? " (broadcast/multicast)" : ""}\n${m.packets} pacchetti${m.vlans.length ? " · VLAN " + m.vlans.join(",") : ""}\nIP: ${m.ips.join(", ") || "-"}`));
    c.addEventListener("mouseleave", () => info.reset());
    mkDrag(c, () => [id], () => panel.replaceChildren(el("h3", {textContent: "MAC " + m.mac}), el("p", {textContent: `IP: ${m.ips.join(", ") || "-"} · ${m.packets} pacchetti${m.vlans.length ? " · VLAN " + m.vlans.join(",") : ""}`}), ...m.ips.slice(0, 1).map(ip => btn("Pacchetti di " + ip, () => { state.pk = {page: 0, ip}; go("Pacchetti"); }))));
    const t = sv("text", {"text-anchor": "middle", style: "font-size:9px;fill:#475569;pointer-events:none"}); t.textContent = m.mac.slice(-8);
    gNodes.append(c); gLabels.append(t); nodeEls.set(id, {n: {id}, c, t, r: 8, mac: true});
  }
  // riquadri: rettangolo attorno ai membri, titolo cliccabile per comprimere/espandere, trascinabile con tutti gli host
  const frames = model.boxes.filter(b => b.label && !b.collapsed).map(b => ({b, ids: b.nodes.map(n => n.id)}));
  if (showL2) frames.push({b: {key: "l2", label: "Livello 2 · MAC", l2: true}, ids: macs.map(m => "mac:" + m.mac)});
  for (const f of frames) {
    const r = sv("rect", {rx: 10, fill: "#f8fafc", stroke: "#94a3b8", "stroke-dasharray": "6 4", "stroke-width": 1.4}), t = sv("text", {style: "font-size:12px;font-weight:600;fill:#334155;cursor:pointer"});
    t.full = (f.b.l2 ? "" : "▾ ") + f.b.label + (f.b.l2 ? "" : `  (${f.b.members.length})`); t.textContent = t.full;
    t.append(sv("title", {}, f.b.label_full || f.b.label));
    mkDrag(t, () => f.ids, f.b.l2 ? null : () => { amState.collapsed.add(f.b.key); draw(); });
    gFrames.append(r, t); frameEls.push({f, r, t});
  }
  const dim = (node, on) => { node.c.style.opacity = on ? 1 : .15; node.t.style.opacity = on ? 1 : .15; if (node.bd) node.bd.style.opacity = on ? 1 : .15; };
  function focus(a, b) {
    const f = a || amState.sel; if (!f) { nodeEls.forEach(x => dim(x, true)); els.forEach(x => { x.vis.style.opacity = .8; if (x.dot) x.dot.style.opacity = 1; }); return; }
    const near = new Set([f, b].filter(Boolean));
    if (!b) edges.forEach(e => { if (e.source === f || e.target === f) { near.add(e.source); near.add(e.target); } });
    nodeEls.forEach((x, id) => dim(x, near.has(id) || x.mac));
    els.forEach(x => { const on = b ? (x.e.source === a && x.e.target === b) : (x.e.source === f || x.e.target === f); x.vis.style.opacity = on ? 1 : .08; if (x.dot) x.dot.style.opacity = on ? 1 : 0; });
  }
  function update() {
    for (const [id, x] of nodeEls) { const p = pos.get(id); if (!p) continue;
      if (x.mac) { x.c.setAttribute("x", p.x - 8); x.c.setAttribute("y", p.y - 8); x.t.setAttribute("x", p.x); x.t.setAttribute("y", p.y + 22); }
      else if (x.n.group) { x.c.setAttribute("x", p.x - x.r); x.c.setAttribute("y", p.y - x.r); x.t.setAttribute("x", p.x); x.t.setAttribute("y", p.y + x.r + 13); }
      else { x.c.setAttribute("cx", p.x); x.c.setAttribute("cy", p.y); x.t.setAttribute("x", p.x); x.t.setAttribute("y", p.y + x.r + 13); }
      if (x.bd) { x.bd.setAttribute("x", p.x + x.r + 8); x.bd.setAttribute("y", p.y - x.r + 2); } }
    for (const x of els) {
      const a = pos.get(x.e.source), b = pos.get(x.e.target), ra = nodeEls.get(x.e.source).r, rb = nodeEls.get(x.e.target).r;
      const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1, ux = dx / len, uy = dy / len, off = x.bidir ? 24 + len * 0.05 : len * 0.07 * (x.sgn);
      const x1 = a.x + ux * ra, y1 = a.y + uy * ra, x2 = b.x - ux * (rb + 4), y2 = b.y - uy * (rb + 4);
      const dd = `M${x1.toFixed(1)} ${y1.toFixed(1)} Q${((x1 + x2) / 2 - uy * off).toFixed(1)} ${((y1 + y2) / 2 + ux * off).toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`;
      x.vis.setAttribute("d", dd); x.hit.setAttribute("d", dd);
    }
    for (const l of l2els) { const a = pos.get(l.a), b = pos.get(l.b); if (a && b) { l.p.setAttribute("x1", a.x); l.p.setAttribute("y1", a.y); l.p.setAttribute("x2", b.x); l.p.setAttribute("y2", b.y); } }
    for (const {f, r, t} of frameEls) {
      const ps = f.ids.map(i => pos.get(i)).filter(Boolean); if (!ps.length) continue;
      const x0 = Math.min(...ps.map(p => p.x)) - 52, y0 = Math.min(...ps.map(p => p.y)) - 42, x1 = Math.max(...ps.map(p => p.x)) + 52, y1 = Math.max(...ps.map(p => p.y)) + 40;
      r.setAttribute("x", x0); r.setAttribute("y", y0); r.setAttribute("width", x1 - x0); r.setAttribute("height", y1 - y0); t.setAttribute("x", x0 + 12); t.setAttribute("y", y0 + 20);
      const room = Math.max(8, Math.floor((x1 - x0 - 24) / 6.6)), full = t.full || "";  // titolo lungo: si taglia alla larghezza del riquadro (il testo intero resta nel suggerimento)
      const shown = full.length > room ? full.slice(0, room - 1) + "…" : full;
      if (t.firstChild && t.firstChild.nodeType === 3) t.firstChild.nodeValue = shown;
    }
  }
  // zoom e spostamento (rotella, trascinamento dello sfondo); la vista si adatta al contenuto solo la prima volta
  const all = () => [...pos.values()], vb = {x: 0, y: 0, w: 1000, h: 600};
  const fit = () => { const ps = all(), x0 = Math.min(...ps.map(p => p.x)) - 90, y0 = Math.min(...ps.map(p => p.y)) - 80, x1 = Math.max(...ps.map(p => p.x)) + 90, y1 = Math.max(...ps.map(p => p.y)) + 80;
    const r = svg.getBoundingClientRect(), ar = (r.width || 1000) / (r.height || 600); let w = Math.max(x1 - x0, 760), h = Math.max(y1 - y0, 760 / ar);
    if (w / h < ar) w = h * ar; else h = w / ar;
    vb.x = (x0 + x1) / 2 - w / 2; vb.y = (y0 + y1) / 2 - h / 2; vb.w = w; vb.h = h; apply(); };
  const apply = () => svg.setAttribute("viewBox", `${vb.x} ${vb.y} ${vb.w} ${vb.h}`);
  const zoom = (f, cx = 0.5, cy = 0.5) => { const mx = vb.x + cx * vb.w, my = vb.y + cy * vb.h; vb.x = mx - (mx - vb.x) * f; vb.y = my - (my - vb.y) * f; vb.w *= f; vb.h *= f; apply(); };
  svg.addEventListener("wheel", e => { e.preventDefault(); const r = svg.getBoundingClientRect(); zoom(e.deltaY > 0 ? 1.15 : 1 / 1.15, (e.clientX - r.left) / r.width, (e.clientY - r.top) / r.height); }, {passive: false});
  let drag = null;
  svg.addEventListener("pointerdown", e => { drag = {x: e.clientX, y: e.clientY, moved: 0}; svg.setPointerCapture(e.pointerId); });
  svg.addEventListener("pointermove", e => { if (!drag) return; const k = svgScale(); vb.x -= (e.clientX - drag.x) * k; vb.y -= (e.clientY - drag.y) * k; drag.moved += Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y); drag.x = e.clientX; drag.y = e.clientY; apply(); });
  svg.addEventListener("pointerup", () => { if (drag && drag.moved < 4) { amState.sel = ""; focus(); info.unpin(); } drag = null; });
  svg.amTime = t => { for (const x of els) { const on = t == null || x.e.first == null || x.e.first <= t; x.vis.style.display = on ? "" : "none"; x.hit.style.display = on ? "" : "none"; if (x.dot) x.dot.style.display = on ? "" : "none"; } };
  svg.amFit = () => { if (amState.view) Object.assign(vb, amState.view); else fit(); apply(); };
  svg.amZoom = zoom; svg.amReset = () => { amState.view = null; fit(); };
  svg.amFocus = id => { const p = pos.get(id); if (!p) return false; vb.x = p.x - vb.w / 2; vb.y = p.y - vb.h / 2; apply(); return true; };
  svg.addEventListener("pointerup", () => { amState.view = {...vb}; });
  svg.addEventListener("wheel", () => { amState.view = {...vb}; }, {passive: true});
  update(); svg.amTime(amState.t); focus();
  requestAnimationFrame(() => { svg.amFit(); });
  return svg;
}

function amActions(ip, peer) {
  return [btn("Dossier " + ip, () => openDossier(ip)), btn("Pacchetti", () => { state.pk = peer ? {page: 0, ip, peer} : {page: 0, ip}; go("Pacchetti"); }),
    ...(peer ? [btn("Payload", () => showPayload({flow: {ip, peer, proto: "", port: ""}}))] : []),
    btn("Problemi di " + ip, () => { state.only = ""; state.filter = ""; state.status = "attivi"; state.caseIp = ip; go("Problemi"); })];
}

function amNodePanel(d, n) {
  if (n.group) return [el("h3", {textContent: n.label}), el("p", {textContent: n.members.map(m => m.id).join(", ")}),
    btn("Espandi il riquadro", () => { amState.collapsed.delete(n.key); amState.pos.delete(n.id); draw(); }, "primary")];
  const m = n.members[0];
  return [el("h3", {textContent: m.id}), el("p", {textContent: `${m.where ? m.where + " · " : ""}${d.roles[m.role] || m.role} · punteggio ${m.score} · ${m.first ? when(m.first) : ""}${m.last ? " → " + when(m.last) : ""}`}),
    el("p", {textContent: "Problemi: " + (m.problems.join(", ") || "-") + (m.phases.length ? " · fasi: " + m.phases.join(", ") : "")}),
    ...(m.anomaly ? [el("p", {textContent: `Anomalia statistica ${m.anomaly.score} (${m.anomaly.level}): ` + m.anomaly.reasons.join("; ")})] : []),
    ...(m.macs.length ? [el("p", {textContent: "MAC: " + m.macs.join(", ") + (m.vlans.length ? " · VLAN " + m.vlans.join(",") : "")})] : []),
    ...(m.alone.length ? [el("p", {textContent: "Senza bersaglio noto: " + m.alone.map(a => `${a.id} ${a.title}`).join("; ").slice(0, 300)})] : []),
    ...(m.note ? [el("p", {textContent: "Nota: " + m.note})] : []),
    el("div", {className: "toolbar"}, ...amActions(m.id), btn("Escludi dalla mappa", () => { amState.hidden.add(m.id); draw(); }))];
}

function amEdgePanel(d, e) {
  const ev = e.refs.map(r => d.evidence[r]).filter(Boolean);
  return [el("h3", {textContent: `${e.source} → ${e.target}`}), el("p", {textContent: `${e.severity} · ${e.count} evidenze${e.hypothesis ? " · ipotesi dell'IA non confermata" : ""} · ${[...e.origins].join(", ")}`}),
    el("p", {textContent: (e.first != null ? when(e.first) : "") + (e.last != null && e.last !== e.first ? " → " + when(e.last) : "")}),
    el("ul", {}, ...e.kinds.slice(0, 12).map(k => el("li", {textContent: `${k.kind} · ${k.sev} · ${k.count}`}))),
    ...ev.slice(0, 3).map(x => el("p", {className: "note", textContent: `${x.title}: ${x.text}`.slice(0, 400)})),
    el("div", {className: "toolbar"}, ...e.refs.filter(r => /^[A-Z]\d+$/i.test(r) && !(d.evidence[r] && d.evidence[r].kind === "anomalia")).slice(0, 6).map(r => btn(r, () => { state.only = r; state.filter = ""; state.status = "attivi"; go("Problemi"); })),
      ...amActions(e.source, e.target))];
}

async function amPage() {
  const id = state.job.id, d = await api(`/api/jobs/${id}/attack-map`);
  if (d.empty) return [el("h2", {textContent: "Mappa d'attacco"}), el("p", {className: "note", textContent: d.reason}), btn("Apri «Livelli»", () => go("Livelli"), "primary")];
  if (amState.job !== id) { amState.job = id; Object.assign(amState, {collapsed: new Set(), hidden: new Set(), t: null, phase: "", pos: new Map(), sel: "", view: null}); clearInterval(amState.timer); }
  const model = amModel(d), info = amInfo(), panel = el("div", {className: "card"}, el("p", {textContent: "Clicca un host o una freccia per i dettagli."}));
  const reset = () => { amState.pos = new Map(); amState.view = null; };
  const sel = (opts, cur, on) => { const s = el("select", {onchange: () => on(s.value)}, ...opts.map(([v, t]) => el("option", {value: v, textContent: t, selected: v === cur}))); return s; };
  const chk = (label, ok, on) => el("label", {className: "inline"}, el("input", {type: "checkbox", checked: ok, onchange: ev => on(ev.target.checked)}), " " + label);
  const ex = el("input", {placeholder: "Escludi un IP", size: 14, onkeydown: e => { if (e.key === "Enter" && ex.value.trim()) { amState.hidden.add(ex.value.trim()); draw(); } }});
  const find = el("input", {placeholder: "Cerca un IP", size: 14});
  const chips = [...amState.hidden].map(ip => btn(`${ip} ✕`, () => { amState.hidden.delete(ip); draw(); }));
  const wrap = el("div", {style: "height:72vh;min-height:420px;resize:vertical;overflow:hidden;border:1px solid var(--line);border-radius:8px;background:#fff;position:relative"});
  const svg = amGraph(d, model, info, panel, wrap);
  wrap.append(svg);
  const tools = el("div", {style: "position:absolute;top:8px;right:8px;display:flex;gap:4px"}, btn("+", () => svg.amZoom && svg.amZoom(1 / 1.3)), btn("−", () => svg.amZoom && svg.amZoom(1.3)),
    btn("Adatta", () => svg.amReset && svg.amReset()), btn("⛶ Schermo intero", () => { if (document.fullscreenElement) document.exitFullscreen(); else wrap.requestFullscreen && wrap.requestFullscreen(); }));
  wrap.append(tools);
  find.onkeydown = e => { if (e.key !== "Enter") return; const q = find.value.trim(), n = model.nodes.find(x => x.members.some(m => m.id.includes(q))); if (n && svg.amFocus) { amState.sel = n.id; svg.amFocus(n.id); panel.replaceChildren(...amNodePanel(d, n)); } };
  const anyCollapsed = amState.collapsed.size, hasL2 = d.l2 && d.l2.available;
  const bar = el("div", {className: "toolbar"}, sel(AM_GROUPS, amState.group, v => { amState.group = v; amState.collapsed = new Set(); reset(); draw(); }),
    sel([["bassa", "gravità: tutte"], ["media", "da media"], ["alta", "da alta"], ["critica", "solo critica"]], amState.minSev, v => { amState.minSev = v; reset(); draw(); }),
    sel([["", "tutte le fasi"], ...d.phases.map(p => [p, p])], amState.phase, v => { amState.phase = v; reset(); draw(); }),
    sel([["lenta", "frecce: puntini lenti"], ["normale", "frecce: puntini normali"], ["ferma", "frecce: ferme"]], amState.anim, v => { amState.anim = v; draw(); }),
    chk("regole", amState.src.regola, v => { amState.src.regola = v; reset(); draw(); }), chk("ipotesi IA", amState.src.ia, v => { amState.src.ia = v; reset(); draw(); }), chk("anomalie statistiche", amState.src.anomalia, v => { amState.src.anomalia = v; reset(); draw(); }), chk("note e prove", amState.src.altro, v => { amState.src.altro = v; reset(); draw(); }),
    chk(hasL2 ? "livello 2 (MAC)" : "livello 2 (non caricato)", amState.l2 && hasL2, v => { if (!hasL2) { toast && toast("Carica il livello 2 dalla pagina «Livelli»"); draw(); return; } amState.l2 = v; amState.view = null; draw(); }),
    ex, find, ...chips, ...(chips.length || anyCollapsed ? [btn("Ripristina", () => { amState.hidden = new Set(); amState.collapsed = new Set(); reset(); draw(); })] : []));
  const note = el("details", {}, el("summary", {textContent: "Come si legge"}), el("p", {className: "note", textContent: "Host in riquadri (clic sul titolo per comprimerli), una freccia per coppia: i puntini scorrono nel verso sorgente → destinazione. Rosso = attaccante, arancione = sospetto, blu = bersaglio. Frecce viola tratteggiate = ipotesi dell'IA non confermate. Frecce verde acqua a puntini = anomalie statistiche (host che si discostano dal proprio comportamento abituale o da quello degli altri; funzionano anche senza Zeek); «σ n» = punteggio di anomalia dell'host. Trascina host e riquadri, rotella per zoomare, trascina lo sfondo per spostarti; il bordo in basso del grafico si può tirare per ingrandirlo. ⚠ n = problemi che riguardano un solo host (es. ARP spoofing, scansioni senza bersaglio noto). Con il livello 2 caricato compaiono i MAC e le VLAN."}));
  const an = d.anomalies, anTable = el("details", {open: !!(an.available && an.hosts.length)}, el("summary", {textContent: an.available ? `Anomalie statistiche (${an.hosts.length} host, finestre di ${an.bucket} s)` : "Anomalie statistiche non disponibili"}),
    ...(an.available ? [el("table", {className: "tbl"}, el("tr", {}, ...["IP", "Punteggio", "Perché"].map(h => el("th", {textContent: h}))),
      ...an.hosts.map(h => el("tr", {style: "cursor:pointer", onclick: () => { amState.sel = h.ip; if (svg.amFocus) svg.amFocus(h.ip); const n = model.nodes.find(x => x.members.some(m => m.id === h.ip)); if (n) panel.replaceChildren(...amNodePanel(d, n)); }},
        el("td", {textContent: h.ip}), el("td", {textContent: `${h.score} (${h.level})`}), el("td", {textContent: h.reasons.join(" · ")}))))] : [el("p", {className: "note", textContent: an.reason})]),
    ...(an.limits || []).map(t => el("p", {className: "note", textContent: t})));
  const out = [el("h2", {textContent: "Mappa d'attacco"}), note, bar, info.node, wrap, panel, anTable,
    el("small", {textContent: `${model.shown} host (con relazioni o problemi propri) su ${model.total} coinvolti.`}),
    ...(d.hidden && d.hidden.length ? [el("p", {className: "note", textContent: "Non mostrati perché mancano i dati da cui derivano: " + d.hidden.join(", ") + ". Ricompaiono caricando i livelli necessari (3 per gli IP; 3, 4 e 7 insieme, oppure Zeek, per i file e YARA)."})] : [])];
  if (d.tmin != null && d.tmax != null && d.tmax > d.tmin && svg.amTime) {
    const lab = el("span", {className: "note"}), range = el("input", {type: "range", min: d.tmin, max: d.tmax, step: Math.max((d.tmax - d.tmin) / 200, 0.001), style: "width:360px", value: amState.t ?? d.tmax});
    const set = t => { amState.t = t >= d.tmax ? null : t; range.value = t; lab.textContent = amState.t == null ? "tutto il periodo" : when(t) + " UTC"; svg.amTime(amState.t); };
    range.oninput = () => set(Number(range.value));
    const play = btn("▶ Riproduci", () => {
      clearInterval(amState.timer);
      if (play.dataset.on) { delete play.dataset.on; play.textContent = "▶ Riproduci"; return; }
      play.dataset.on = "1"; play.textContent = "❚❚ Ferma";
      let t = amState.t == null || amState.t >= d.tmax ? d.tmin : amState.t;
      amState.timer = setInterval(() => { t += (d.tmax - d.tmin) / 80; set(t); if (t >= d.tmax) { clearInterval(amState.timer); delete play.dataset.on; play.textContent = "▶ Riproduci"; } }, 300);
    });
    set(amState.t ?? d.tmax);
    out.splice(3, 0, el("div", {className: "toolbar"}, play, range, lab, btn("Tutto", () => set(d.tmax))));
  }
  return out;
}
