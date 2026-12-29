"use strict";
// Threat intelligence su qualunque IP: tasto destro su un indirizzo (in tabelle, mappe, pannelli, log) oppure pulsante «Threat intel».
// Mostra feed scaricati e reputazioni in cache (nessuna richiesta di rete); la verifica online e i collegamenti ai servizi partono solo con un clic.
const TI_IP = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b|\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b/gi;

function tiIpAt(ev) {
  const sel = String(window.getSelection() || "").trim();
  if (sel && sel.length <= 45) { const m = sel.match(TI_IP); if (m && m[0] === sel) return sel; }
  const t = ev.target, near = (t.closest && t.closest("td,th,li,a,span,text,tspan,p,button,b,small,h3,h4,pre,div")) || t;
  const text = (near.textContent || "").slice(0, 400), found = [...new Set(text.match(TI_IP) || [])];
  if (found.length === 1) return found[0];
  if (found.length > 1) {  // più IP nella stessa riga: quello sotto il cursore
    let node = null, off = 0;
    if (document.caretPositionFromPoint) { const p = document.caretPositionFromPoint(ev.clientX, ev.clientY); if (p) { node = p.offsetNode; off = p.offset; } }
    else if (document.caretRangeFromPoint) { const r = document.caretRangeFromPoint(ev.clientX, ev.clientY); if (r) { node = r.startContainer; off = r.startOffset; } }
    if (node && node.nodeType === 3) for (const m of node.textContent.matchAll(TI_IP)) if (off >= m.index && off <= m.index + m[0].length) return m[0];
  }
  return "";
}

// ---------------------------------------------------------------------------------------------------------------------------
// Schede per fonte (stile VirusTotal): dove è stato trovato l'IP, cosa significa quella lista, e cosa dicono i servizi già interrogati.
const TI_C2 = new Set(["feodo", "threatfox", "sslbl", "spamhaus"]), TI_INFO = new Set(["tor"]);
const tiDate = v => String(v || "").replace("T", " ").slice(0, 16);
const tiShort = n => String(n || "").split(":")[0];

function tiFeedCard(f) {
  const cls = TI_C2.has(f.feed) ? "c2" : (TI_INFO.has(f.feed) || f.feed.startsWith("custom_")) ? "info" : "att";
  const bits = [["Malware", f.malware], ["Tipo di minaccia", f.threat_type], ["Stato del C2", f.status], ["Porta", f.port], ["Visto la prima volta", tiDate(f.first_seen)],
    ["Ultima volta", tiDate(f.last_seen)], ["Confidenza", f.confidence ? f.confidence + "%" : ""], ["Nota della lista", f.label]].filter(b => b[1]);
  return el("div", {className: "ticard " + cls}, el("h5", {textContent: `${tiShort(f.name)} · ${f.kind || "lista"}`}),
    el("div", {className: "about", textContent: f.about || ""}),
    ...(bits.length ? [el("div", {className: "tigrid"}, ...bits.map(([k, v]) => el("div", {}, el("span", {textContent: k}), document.createTextNode(v))))] : []),
    ...(f.ref ? [el("div", {className: "about"}, document.createTextNode("Riferimento: "), el("a", {href: f.ref, target: "_blank", rel: "noopener noreferrer", textContent: f.ref.slice(0, 80)}))] : []),
    ...(f.link ? [el("div", {style: "margin-top:4px"}, el("a", {href: f.link, target: "_blank", rel: "noopener noreferrer", textContent: "Cerca questo IP nella fonte ↗"}))] : []));
}

function tiRepCard(r) {
  const d = r.detail || {}, kids = [];
  if (r.provider === "virustotal") {
    const total = (d.malicious || 0) + (d.suspicious || 0) + (d.harmless || 0) + (d.undetected || 0);
    kids.push(el("h5", {style: r.bad ? "color:var(--critica)" : "", textContent: `VirusTotal · ${d.malicious || 0} motori malevoli, ${d.suspicious || 0} sospetti` + (total ? ` su ${total}` : "")}));
    const info = [d.owner, d.asn ? "AS " + d.asn : "", d.network, d.country, d.last_analysis ? "ultima analisi " + d.last_analysis : "", d.reputation != null ? "punteggio community " + d.reputation : ""].filter(Boolean);
    if (info.length) kids.push(el("div", {className: "about", textContent: info.join(" · ")}));
    if ((d.tags || []).length) kids.push(el("div", {className: "tichips"}, ...d.tags.map(t => el("b", {textContent: t}))));
    if ((d.engines || []).length) kids.push(el("div", {className: "tieng"}, ...d.engines.map(([n, c, res]) => el("div", {}, el("span", {textContent: n}), el("span", {className: c === "malicious" ? "m" : "s", textContent: (c === "malicious" ? "Malevolo" : "Sospetto") + (res && !["malicious", "suspicious"].includes(res.toLowerCase()) ? ` · ${res}` : "")})))));
    else if (d.malicious || d.suspicious) kids.push(el("div", {className: "about", textContent: "L'elenco dei motori non è stato salvato (verifica fatta con una versione precedente): ripeti la verifica per averlo."}));
  } else if (r.provider === "otx") {
    kids.push(el("h5", {style: r.bad ? "color:var(--critica)" : "", textContent: `AlienVault OTX · compare in ${d.pulses || 0} pulse (report di threat intelligence)`}));
    const info = [d.asn, d.country, d.reputation ? "reputazione " + d.reputation : ""].filter(Boolean);
    if (info.length) kids.push(el("div", {className: "about", textContent: info.join(" · ")}));
    if ((d.families || []).length) kids.push(el("div", {className: "about", textContent: "Famiglie di malware: " + d.families.join(", ")}));
    if ((d.tags || []).length) kids.push(el("div", {className: "tichips"}, ...d.tags.map(t => el("b", {textContent: t}))));
    if ((d.recent || []).length) kids.push(el("div", {className: "tieng", style: "grid-template-columns:1fr"}, ...d.recent.map(([n, dt, adv]) => el("div", {}, el("span", {textContent: n}), el("span", {textContent: [dt, adv].filter(Boolean).join(" · ")})))));
  } else if (r.provider === "greynoise") {
    kids.push(el("h5", {style: r.bad ? "color:var(--critica)" : "", textContent: d.seen ? `GreyNoise · classificazione: ${d.classification || "sconosciuta"}` : "GreyNoise · mai osservato mentre scansiona Internet"}));
    if (d.seen) kids.push(el("div", {className: "about", textContent: [d.name, d.noise ? "rumore di fondo di Internet (scansioni di massa)" : "", d.riot ? "servizio comune e noto (RIOT)" : "", d.last_seen ? "ultima volta " + d.last_seen : "", d.message].filter(Boolean).join(" · ")}));
    else kids.push(el("div", {className: "about", textContent: "Un IP non visto da GreyNoise può essere mirato (non una scansione di massa) oppure semplicemente poco attivo."}));
  } else {
    kids.push(el("h5", {style: r.bad ? "color:var(--critica)" : "", textContent: `AbuseIPDB · confidenza di abuso ${d.score ?? "?"}/100 · ${d.reports ?? 0} segnalazioni negli ultimi 90 giorni` + (d.users ? ` da ${d.users} utenti` : "")}));
    const info = [d.isp, d.usage, d.domain, d.country, d.tor ? "nodo Tor" : "", d.whitelisted ? "in whitelist" : "", d.last_reported ? "ultima segnalazione " + tiDate(d.last_reported) : ""].filter(Boolean);
    if (info.length) kids.push(el("div", {className: "about", textContent: info.join(" · ")}));
    if ((d.categories || []).length) kids.push(el("div", {className: "tichips"}, ...d.categories.map(([n, k]) => el("b", {textContent: `${n} ×${k}`}))));
  }
  return el("div", {className: "ticard " + (r.bad ? "c2" : "info")}, ...kids);
}

const TI_PIVOT = ip => [["VirusTotal", `https://www.virustotal.com/gui/ip-address/${ip}`], ["AbuseIPDB", `https://www.abuseipdb.com/check/${ip}`], ["AlienVault OTX", `https://otx.alienvault.com/indicator/ip/${ip}`], ["GreyNoise", `https://viz.greynoise.io/ip/${ip}`]];

// feeds/reputation come da /api/intel/lookup o /api/jobs/<id>/intel/found; onFetch(provider) interroga il servizio e restituisce la nuova scheda {feeds, reputation}
const TI_SERVICES = [["virustotal", "VirusTotal"], ["abuseipdb", "AbuseIPDB"], ["otx", "AlienVault OTX"], ["greynoise", "GreyNoise"]];
function tiSources(ip, feeds, rep, extra, onFetch) {
  const out = [el("h4", {textContent: `Liste in cui compare (${feeds.length})`, style: "margin:8px 0 2px"}), ...(feeds.length ? feeds.map(tiFeedCard) : [el("p", {className: "note", textContent: "Non compare in nessuno dei feed scaricati."})])];
  out.push(el("h4", {textContent: "Reputazione dei servizi interrogati", style: "margin:10px 0 2px"}));
  out.push(...(rep.length ? rep.map(tiRepCard) : [el("p", {className: "note", textContent: "Non ancora verificata."})]));
  if (onFetch) {
    const have = new Set(rep.map(r => r.provider)), msg = el("p", {className: "warn"});
    out.push(el("div", {className: "toolbar", style: "margin-top:6px"}, el("small", {textContent: "Mostra qui le informazioni di:"}),
      ...TI_SERVICES.map(([p, n]) => btn((have.has(p) ? "✓ " : "") + n, async ev => {
        const b = ev.target; b.disabled = true; msg.textContent = "";
        try { await onFetch(p); } catch (e) { msg.textContent = n + ": " + e.message; b.disabled = false; }
      }))), msg, el("small", {className: "note", style: "display:block", textContent: "Il clic comunica l'IP al servizio scelto. VirusTotal e AbuseIPDB richiedono una chiave API (gratuita) salvata in «Feed e aggiornamenti»; la risposta resta in cache una settimana."}));
  }
  if (extra) out.push(...extra);
  out.push(el("div", {className: "tilinks", style: "margin-top:6px"}, el("small", {textContent: "Apri il sito: "}), ...TI_PIVOT(ip).map(([n, u]) => el("a", {href: u, target: "_blank", rel: "noopener noreferrer", textContent: n + " ↗"}))));
  return out;
}

function tiClose() { const o = document.getElementById("tiPanel"); if (o) o.remove(); }

async function tiOpen(ip, x, y) {
  tiClose();
  const hdr = {"x-pcap-analyzer": "1", "content-type": "application/json"}, box = el("div", {id: "tiPanel", className: "tipanel"});
  document.body.append(box);
  box.style.left = Math.max(8, Math.min(x ?? 80, innerWidth - 400)) + "px"; box.style.top = Math.max(8, Math.min(y ?? 80, innerHeight - 320)) + "px";
  const head = el("div", {className: "toolbar", style: "margin-bottom:6px"}, el("b", {textContent: "Threat intelligence · " + ip, style: "flex:1"}), btn("✕", tiClose));
  const body = el("div", {}); box.replaceChildren(head, body);
  const draw = r => {
    const kids = [];
    kids.push(...tiSources(ip, r.feeds, r.reputation, null, async p => draw(await api("/api/intel/lookup", {method: "POST", headers: hdr, body: JSON.stringify({ip, provider: p})}))));
    if (!r.public) kids.push(el("p", {className: "note", textContent: "Indirizzo privato o riservato: i servizi pubblici non lo conoscono."}));
    else {
      const err = el("p", {className: "warn"});
      kids.push(btn(r.can_check && r.can_check.length ? "Verifica ora su " + r.can_check.map(p => ({abuseipdb: "AbuseIPDB", virustotal: "VirusTotal"}[p])).join(" e ") : "Verifica online (serve una chiave API)", async ev => {
        if (!(r.can_check && r.can_check.length)) { err.textContent = "Salva una chiave AbuseIPDB o VirusTotal in Threat intelligence."; return; }
        ev.target.disabled = true; ev.target.textContent = "Interrogo…";
        try { draw(await api("/api/intel/lookup", {method: "POST", headers: hdr, body: JSON.stringify({ip})})); } catch (e) { err.textContent = e.message; ev.target.disabled = false; ev.target.textContent = "Riprova"; }
      }), el("small", {textContent: " l'IP viene comunicato al servizio"}), err);
      kids.push(el("h4", {textContent: "Cerca anche su (nuova scheda)", style: "margin:10px 0 4px"}),
        el("div", {className: "tilinks"}, ...r.links.map(l => el("a", {href: l.url, target: "_blank", rel: "noopener noreferrer", textContent: l.name}))));
    }
    kids.push(el("div", {className: "toolbar", style: "margin-top:10px"}, btn("Copia IP", () => navigator.clipboard && navigator.clipboard.writeText(ip)),
      ...(state.job ? [btn("Dossier", () => { tiClose(); openDossier(ip); }), btn("Pannello", () => { tiClose(); hubSelect(ip); })] : [])));
    body.replaceChildren(...kids);
  };
  try { draw(await api("/api/intel/lookup?ip=" + encodeURIComponent(ip))); } catch (e) { body.replaceChildren(el("p", {className: "warn", textContent: e.message})); }
}

document.addEventListener("contextmenu", ev => {
  if (ev.target.closest && ev.target.closest("input,textarea,#tiPanel")) return;
  const ip = tiIpAt(ev);
  if (!ip) return;
  ev.preventDefault();
  tiOpen(ip, ev.clientX, ev.clientY);
});
document.addEventListener("keydown", ev => { if (ev.key === "Escape") tiClose(); });
document.addEventListener("pointerdown", ev => { if (!(ev.target.closest && ev.target.closest("#tiPanel"))) tiClose(); }, true);

// ---------------------------------------------------------------------------------------------------------------------------
// Pagina «Threat intelligence» → scheda «Indicatori nel pcap»: gli IP della cattura che compaiono nei feed, dal più critico, a pagine.
const tiState = {tab: "trovati", page: 0, size: 25, q: "", level: "", feed: "", links: 0, job: ""};
const TI_LEVEL = {critico: ["color-mix(in srgb,var(--critica) 20%,transparent)", "var(--critica)"], alto: ["color-mix(in srgb,var(--alta) 20%,transparent)", "var(--alta)"],
  medio: ["color-mix(in srgb,var(--media) 20%,transparent)", "var(--media)"], basso: ["var(--hover)", "var(--dim)"]};
const tiBadge = lv => { const [bg, fg] = TI_LEVEL[lv] || TI_LEVEL.basso; return el("span", {style: `background:${bg};color:${fg};padding:1px 8px;border-radius:10px;font-weight:700;font-size:12px`, textContent: lv}); };

async function tiFoundView() {
  const id = state.job.id;
  if (tiState.job !== id) Object.assign(tiState, {job: id, page: 0, q: "", level: "", feed: "", links: 0});
  const qs = () => new URLSearchParams({page: tiState.page, size: tiState.size, q: tiState.q, level: tiState.level, feed: tiState.feed, links: tiState.links}).toString();
  const d = await api(`/api/jobs/${id}/intel/found?${qs()}`);
  if (!d.available) return [el("p", {className: "note", textContent: "Non disponibile: " + (d.reason || "servono i pacchetti (livello 3) o i log di Zeek") + "."})];
  const out = [];
  if (!d.feeds_loaded) out.push(el("div", {className: "card"}, el("p", {textContent: "Nessun feed è stato ancora scaricato, quindi non c'è nulla con cui confrontare gli IP della cattura."}),
    btn("Vai a «Feed e aggiornamenti»", () => { tiState.tab = "feed"; draw(); }, "primary")));
  if (d.links_pending) out.push(el("div", {className: "card"}, el("small", {textContent: "I problemi collegati non sono ancora calcolati: punteggi e colonna «Problemi» non ne tengono conto. "}),
    btn("Calcola ora", () => { tiState.links = 1; draw(); })));
  const reload = () => { tiState.page = 0; draw(); };
  const chips = el("div", {className: "toolbar"}, btn(`Tutti (${Object.values(d.counts).reduce((a, b) => a + b, 0)})`, () => { tiState.level = ""; reload(); }, tiState.level ? "" : "primary"),
    ...["critico", "alto", "medio", "basso"].map(l => btn(`${l} (${d.counts[l] || 0})`, () => { tiState.level = tiState.level === l ? "" : l; reload(); }, tiState.level === l ? "primary" : "")));
  const search = el("input", {type: "search", placeholder: "cerca IP, lista o problema…", value: tiState.q, style: "min-width:230px", onkeydown: e => { if (e.key === "Enter") { tiState.q = search.value; reload(); } }});
  const feedSel = el("select", {onchange: e => { tiState.feed = e.target.value; reload(); }}, el("option", {value: "", textContent: "tutte le liste"}),
    ...d.feeds.map(f => el("option", {value: f.feed, textContent: `${f.name} (${f.n})`, selected: f.feed === tiState.feed})));
  const sizeSel = el("select", {onchange: e => { tiState.size = Number(e.target.value); reload(); }}, ...[25, 50, 100].map(n => el("option", {value: n, textContent: `${n} per pagina`, selected: n === tiState.size})));
  const csv = el("a", {className: "btn", textContent: "⬇ CSV", href: `/api/jobs/${id}/intel/found?${new URLSearchParams({q: tiState.q, level: tiState.level, feed: tiState.feed, fmt: "csv"})}`, title: "Tutti gli indicatori con questi filtri"});
  out.push(chips, el("div", {className: "toolbar"}, search, btn("Cerca", () => { tiState.q = search.value; reload(); }), feedSel, sizeSel, csv,
    el("small", {textContent: `${num(d.total)} indicatori · ${num(d.ips_seen)} IP pubblici letti nella cattura${d.with_packets ? "" : " (solo dai log Zeek: senza i pacchetti manca il traffico)"}`})));
  if (!d.items.length) { out.push(el("p", {className: "note", textContent: d.feeds_loaded ? "Nessun IP della cattura compare nei feed con questi filtri." : ""})); return out; }
  const rows = [];
  for (const x of d.items) {
    const more = el("a", {href: "#", textContent: "fonti e dettagli ▾", style: "font-weight:600"});
    const body = el("td", {colSpan: 7, style: "background:var(--panel2)"}), detail = el("tr", {hidden: true}, body);
    const fill = (feeds, rep) => body.replaceChildren(...tiSources(x.ip, feeds, rep, null, async p => {
      const r = await api("/api/intel/lookup", {method: "POST", headers: {"x-pcap-analyzer": "1", "content-type": "application/json"}, body: JSON.stringify({ip: x.ip, provider: p})});
      fill(r.feeds, r.reputation);
    }), el("h4", {textContent: "Perché questo punteggio", style: "margin:10px 0 2px"}), el("ul", {}, ...x.why.map(w => el("li", {textContent: w}))),
      el("h4", {textContent: `Interlocutori (${x.n_peers})`, style: "margin:6px 0 2px"}), el("ul", {}, ...x.peers.map(p => el("li", {textContent: `${p.dir} ${p.ip}${p.mine ? " (tuo host)" : ""} · ${num(p.packets)} pacchetti`}))),
      ...(x.linked.length ? [el("h4", {textContent: "Problemi collegati", style: "margin:6px 0 2px"}), el("ul", {}, ...x.linked.map(f => el("li", {textContent: `${f.id} (${f.severity}): ${f.title}`})))] : []));
    fill(x.feeds, x.reputation);
    more.onclick = e => { e.preventDefault(); detail.hidden = !detail.hidden; more.textContent = detail.hidden ? "fonti e dettagli ▾" : "chiudi dettagli ▴"; };
    rows.push(el("tr", {style: "vertical-align:top"},
      el("td", {title: x.why.join("\n")}, tiBadge(x.level), el("small", {textContent: `${x.score}/100`, style: "display:block;color:var(--dim)"})),
      el("td", {}, el("a", {href: "#", textContent: x.ip, title: "Threat intelligence di questo IP", onclick: e => { e.preventDefault(); tiOpen(x.ip, e.clientX, e.clientY); }}), el("div", {}, more)),
      el("td", {style: "white-space:normal"}, ...x.feeds.map(f => el("div", {title: f.about || f.name}, el("b", {textContent: tiShort(f.name)}), document.createTextNode(" · " + (f.malware || f.label || f.kind || "")),
        ...(f.first_seen ? [el("small", {style: "display:block;color:var(--dim)", textContent: "dal " + tiDate(f.first_seen) + (f.port ? " · porta " + f.port : "")})] : [])))),
      el("td", {style: "white-space:normal;min-width:180px"}, ...(x.reputation.length ? x.reputation.map(r => el("div", {style: r.bad ? "color:var(--critica);font-weight:600" : "", textContent: r.text})) : [el("small", {textContent: "non verificata", style: "color:var(--dim)"})])),
      el("td", {style: "white-space:normal;min-width:230px"}, el("div", {textContent: x.traffic}), ...x.peers.slice(0, 3).map(p => el("small", {style: "display:block", textContent: `${p.dir} ${p.ip}${p.mine ? " (tuo)" : ""} · ${num(p.packets)} pkt`}))),
      el("td", {}, el("div", {textContent: `${num(x.packets)} pkt · ${tiBytes(x.bytes)}`}), el("small", {textContent: x.first ? `${when(x.first).slice(11, 19)} → ${when(x.last).slice(11, 19)} UTC` : ""})),
      el("td", {}, ...(x.linked.length ? x.linked.slice(0, 4).map(f => el("div", {}, el("a", {href: "#", textContent: `${f.id} · ${f.severity}`, title: f.title, onclick: e => { e.preventDefault(); go("Problemi"); }}))) : [el("small", {textContent: "nessuno", style: "color:var(--dim)"})]))), detail);
  }
  out.push(el("div", {className: "tablewrap"}, el("table", {}, el("tr", {}, ...["Criticità", "IP", "Liste", "Reputazione", "Traffico con i tuoi host", "Traffico e periodo", "Problemi"].map(h => el("th", {textContent: h}))), ...rows)));
  const prev = btn("‹ Precedente", () => { tiState.page = d.page - 1; draw(); }), next = btn("Successivo ›", () => { tiState.page = d.page + 1; draw(); });
  prev.disabled = d.page <= 0; next.disabled = d.page >= d.pages - 1;
  out.push(el("div", {className: "toolbar"}, prev, el("span", {className: "note", textContent: `pagina ${d.page + 1} di ${d.pages}`}), next));
  return out;
}
