"use strict";
// Pagine contenitore e pannello laterale unico. «Caso» = elenco (fascicolo) + mappa d'attacco; «Comportamento» = evoluzione animata, calore e gruppi (anomalie), pattern.
// I vecchi nomi (Fascicolo, Mappa d'attacco, Anomalie, Evoluzione, Pattern) continuano a funzionare: portano alla scheda giusta.
state.hub = state.hub || {caseView: "mappa", behView: "animata", sel: "", open: false, job: ""};
const hubH = () => state.hub;
const HUB_ALIAS = {"Fascicolo": ["Caso", "caseView", "elenco"], "Mappa d'attacco": ["Caso", "caseView", "mappa"], "Anomalie": ["Comportamento", "behView", "calore"],
  "Evoluzione": ["Comportamento", "behView", "animata"], "Pattern": ["Comportamento", "behView", "pattern"],
  "Suricata": ["Rilevamenti", "detView", "suricata"], "YARA": ["Rilevamenti", "detView", "yara"], "File": ["Rilevamenti", "detView", "file"],
  "Livelli": ["Dati", "dataView", "livelli"], "Grafici": ["Dati", "dataView", "grafici"]};
// «Rilevamenti» (Suricata · YARA · File) e «Dati» (Livelli · Grafici, solo modalità a livelli): schede interne che riusano le pagine esistenti.
const HUB_DET = [["suricata", "Suricata"], ["yara", "YARA"], ["file", "File"]];
const hubDetItems = () => HUB_DET.filter(([k]) => k !== "suricata" || state.job?.mode === "livelli");
const hubDetView = () => { const h = hubH(), it = hubDetItems(); if (!it.some(([k]) => k === h.detView)) h.detView = it[0][0]; return h.detView; };
const hubDataView = () => hubH().dataView === "grafici" ? "grafici" : "livelli";
const HUB_INNER = {Rilevamenti: () => ({suricata: "Suricata", yara: "YARA", file: "File"}[hubDetView()]), Dati: () => hubDataView() === "grafici" ? "Grafici" : "Livelli"};
function hubBar(tab) {
  const h = hubH();
  if (tab === "Dati") return hubTabs([["livelli", "Livelli e strumenti"], ["grafici", "Grafici"]], hubDataView(), v => { h.dataView = v; draw(); });
  return hubTabs(hubDetItems(), hubDetView(), v => { h.detView = v; draw(); });
}
async function hubDetect() {
  const v = hubDetView();
  return [hubBar("Rilevamenti"), ...(v === "suricata" ? await lvSuricataPage() : v === "yara" ? await yaraPage() : await filesView())];
}

function hubResolve(tab) {
  if (state.job && hubH().job !== state.job.id) { hubH().job = state.job.id; hubClose(); }  // il pannello non resta aperto su un'altra analisi
  const a = HUB_ALIAS[tab];
  if (!a) return tab;
  hubH()[a[1]] = a[2];
  return a[0];
}

function hubTabs(items, cur, on, extra = []) {
  return el("div", {className: "toolbar hubtabs"}, ...items.map(([k, label]) => btn(label, () => on(k), k === cur ? "primary" : "")), el("span", {style: "flex:1"}), ...extra);
}

async function hubCase() {
  const h = hubH(), bar = hubTabs([["elenco", "Elenco (fascicolo)"], ["mappa", "Mappa d'attacco"]], h.caseView, v => { h.caseView = v; draw(); },
    [btn("Tabella dei problemi ▸", () => go("Problemi"))]);
  return [bar, ...(h.caseView === "mappa" ? await amPage() : await caseView())];
}

async function hubBehavior() {
  const h = hubH(), prev = hubBehavior.last;
  if (prev && prev !== h.behView && typeof anxEvo !== "undefined") {  // il tempo scelto in una vista vale anche nell'altra
    if (prev === "animata" && h.behView === "calore") anxState.t = anxEvo.t >= 0 ? anxEvo.t : null;
    if (prev === "calore" && h.behView === "animata") anxEvo.t = anxState.t == null ? -1 : anxState.t;
  }
  hubBehavior.last = h.behView;
  const bar = hubTabs([["animata", "Animata (evoluzione)"], ["calore", "Calore e gruppi"], ["pattern", "Pattern e sequenze"]], h.behView, v => { h.behView = v; draw(); },
    [btn("Pacchetti ▸", () => go("Pacchetti")), btn("Host ▸", () => go("Host"))]);
  const body = h.behView === "animata" ? await anxEvolutionPage() : h.behView === "calore" ? await anxPage()
    : (state.job.mode === "livelli" && window.lvPatternsPage ? await lvPatternsPage() : await bhPage());
  return [bar, ...body];
}

// ---------- pannello laterale unico: un clic su un host, ovunque, apre la stessa scheda ----------
function hubDrawer() {
  let d = document.getElementById("hubDrawer");
  if (!d) { d = el("aside", {id: "hubDrawer"}); document.body.append(d); }
  return d;
}

function hubClose() { hubH().open = false; hubH().sel = ""; document.body.classList.remove("hub-open"); hubDrawer().replaceChildren(); }

async function hubSelect(ip) {
  const h = hubH(), d = hubDrawer();
  h.sel = ip; h.open = true; document.body.classList.add("hub-open");
  d.replaceChildren(el("p", {className: "note", textContent: "Carico " + ip + "…"}));
  try {
    const c = await api(`/api/jobs/${state.job.id}/host-card?ip=${encodeURIComponent(ip)}`);
    if (hubH().sel !== ip) return;
    const sev = {critica: "#e5383b", alta: "#ea580c", media: "#ca8a04", bassa: "#2563eb"};
    d.replaceChildren(
      el("div", {className: "toolbar"}, el("h3", {textContent: c.ip, style: "margin:0;flex:1"}), btn("✕", hubClose)),
      el("p", {textContent: `${[c.where ? ({mio: "tuo perimetro", esterno: "esterno", altro: "altro"}[c.zone] || c.zone) + (c.net_role ? " · " + ({uscita: "host in uscita", server: "server esposto", fidato: "host fidato", sospetto: "IP sospetto"}[c.net_role] || c.net_role) : "") : "", c.role || (c.net_role ? "" : "nessun problema collegato")].filter(Boolean).join(" · ")}${c.score ? " · punteggio " + c.score : ""}${c.first ? " · " + when(c.first).slice(11, 19) + (c.last ? "–" + when(c.last).slice(11, 19) : "") + " UTC" : ""}`}),
      ...(c.ti ? [el("p", {className: "warn", textContent: "Threat intelligence: presente in " + c.ti})] : []),
      ...(c.phases.length ? [el("p", {className: "note", textContent: "Fasi: " + c.phases.join(", ")})] : []),
      ...(c.anomaly ? [el("div", {className: "card"}, el("b", {textContent: `Anomalia statistica ${c.anomaly.score} (${c.anomaly.level})`}), el("ul", {}, ...c.anomaly.reasons.slice(0, 4).map(r => el("li", {textContent: r}))))] : []),
      el("h4", {textContent: `Problemi (${c.problem_count})`}),
      ...(c.problems.length ? [el("ul", {className: "hubprob"}, ...c.problems.map(p => el("li", {}, el("span", {className: "dot", style: `background:${sev[p.severity] || "#8394b0"}`}),
        el("a", {href: "#", textContent: `${p.id} ${p.title}`, onclick: ev => { ev.preventDefault(); state.only = p.id; state.filter = ""; state.status = "attivi"; go("Problemi"); }}),
        el("small", {textContent: ` · come ${p.as}${p.first ? " · " + when(p.first).slice(11, 19) : ""}`}))))] : [el("p", {className: "note", textContent: "Nessun problema attivo."})]),
      ...(c.macs.length ? [el("h4", {textContent: "Livello 2"}), el("p", {textContent: c.macs.map(m => m.mac + (m.vlans.length ? " (VLAN " + m.vlans.join(",") + ")" : "")).join(" · ")})] : []),
      ...(c.note ? [el("p", {className: "note", textContent: "Nota: " + c.note})] : []),
      el("div", {className: "toolbar", style: "flex-wrap:wrap"}, btn("Dossier", () => openDossier(ip), "primary"), btn("Threat intel", ev => { const r = ev.target.getBoundingClientRect(); tiOpen(ip, r.left - 330, r.bottom + 6); }), btn("Pacchetti", () => { state.pk = {page: 0, ip}; go("Pacchetti"); }),
        btn("Nella mappa", () => { amState.sel = ip; hubH().caseView = "mappa"; go("Caso"); }), btn("Comportamento", () => { anxState.host = ip; hubH().behView = "calore"; go("Comportamento"); }),
        btn("Chiedi all'IA", () => { state.draft = `Analizza l'host ${ip}: cosa ha fatto, è coerente con un comportamento normale e cosa verificare?`; go("Assistente IA"); })));
  } catch (e) { d.replaceChildren(el("div", {className: "toolbar"}, el("h3", {textContent: ip, style: "margin:0;flex:1"}), btn("✕", hubClose)), el("p", {className: "warn", textContent: e.message})); }
}
