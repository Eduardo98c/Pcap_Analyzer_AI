"use strict";
// Scheda «YARA»: avvio per analisi (come Zeek e Suricata), set di regole scaricabili da GitHub e libreria delle regole (attiva/disattiva, elimina, carica).
// Script classico: usa i globali di app.js (el, btn, api, post, put, num, when, msgLine, state, draw, go). Il testo che arriva da file esterni si scrive con textContent.
const yaraUI = {tab: "allarmi"};
const yDel = url => api(url, {method: "DELETE", headers: {"x-pcap-analyzer": "1"}});

// segue un'operazione in background (download di set) e ridisegna a fine lavoro
function yaraWatch(box) {
  const tick = async () => {
    if (state.tab !== "Rilevamenti" || hubDetView() !== "yara" || yaraUI.tab !== "scarica") return;
    let o;
    try { o = await api("/api/yara/op"); } catch (e) { return; }
    box.textContent = o.status === "in corso" ? `${o.what}… (${Math.round(Date.now() / 1000 - o.started)} s)` : o.status === "errore" ? `Errore: ${o.error}` : o.status === "pronto" ? `${o.what}: fatto (${o.secs} s).` : "";
    box.className = o.status === "errore" ? "warn" : "note";
    if (o.status === "in corso") setTimeout(tick, 1500); else if (o.status === "pronto" || o.status === "errore") { if (!box.dataset.done) { box.dataset.done = "1"; if (o.status === "pronto") draw(); } }
  };
  tick();
}

async function yaraPage() {
  const strip = el("div", {className: "subtabs"}, ...[["allarmi", "Allarmi"], ["scarica", "Scarica regole"]].map(([k, l]) =>
    el("button", {className: k === yaraUI.tab ? "active" : "", textContent: l, onclick: () => { yaraUI.tab = k; draw(); }})));
  return [strip, ...(yaraUI.tab === "scarica" ? await yaraDownloadPage() : await yaraAlertsPage())];
}

// Dettaglio di un riscontro: file, hash, regole scattate con descrizione e stringhe trovate, collegamento ai pacchetti del flusso.
function yaraDetail(x) {
  const pre = $("#detail pre"), tools = $("#detail-tools"), c = x.conn || {};
  const L = [`File ${x.name || "(senza nome)"}`, ""];
  const row = (k, v) => { if (v !== null && v !== undefined && v !== "") L.push(`${k.padEnd(14)}${v}`); };
  row("Dimensione", x.size != null ? `${num(x.size)} byte${x.partial ? " (scansione parziale: file molto grande)" : ""}` : "");
  row("Tipo", x.type); row("Protocollo", x.protocol); row("SHA-256", x.sha256);
  row("Flusso (Zeek)", x.uid);
  row("Origine", c.orig_h ? `${c.orig_h}:${c.orig_p}` : x.src); row("Destinazione", c.resp_h ? `${c.resp_h}:${c.resp_p}` : x.dst);
  row("Orario (UTC)", x.first ? when(x.first) : "");
  for (const m of x.matches) {
    L.push("", `— ${m.rule} [${m.severity}]${m.namespace ? " · " + m.namespace : ""}`);
    if (m.description) L.push(m.description);
    for (const t of m.strings) L.push("  riscontro: " + t);
  }
  pre.textContent = L.join("\n");
  const flow = {ip: c.orig_h || x.src, peer: c.resp_h || x.dst, proto: ["tcp", "udp"].includes(c.proto) ? c.proto : "", ...(c.resp_p != null && ["tcp", "udp"].includes(c.proto) ? {port: c.resp_p, sport: c.orig_p} : {})};
  tools.replaceChildren(el("div", {className: "toolbar"},
    ...(flow.ip && flow.peer ? [btn("Pacchetti del flusso", () => { $("#detail").close(); state.pk = {page: 0, ...flow}; go("Pacchetti"); }, "primary")] : []),
    btn("Flusso nei log Zeek", () => { $("#detail").close(); state.log = freshLog("zeek_conn", x.uid); go("Log Zeek"); }),
    btn("Elenco dei file", () => { $("#detail").close(); go("File"); }),
    ...(flow.ip && flow.peer ? [btn("Segnala come problema", () => { $("#detail").close(); openProblemForm(flow); })] : []),
    pin("Aggiungi al fascicolo", "nota", `YARA: ${x.name || x.sha256}`.slice(0, 120), () => L.join("\n").slice(0, 2500), "", [flow.ip, flow.peer].filter(Boolean))));
  $("#detail").showModal();
}

async function yaraAlertsPage() {
  const id = state.job.id, layered = state.job.mode === "livelli";
  const [sets, files, scan, al] = await Promise.all([api("/api/yara/sets"), api(`/api/jobs/${id}/files`), api(`/api/jobs/${id}/files/scan`), api(`/api/jobs/${id}/yara/alerts`)]);
  const y = sets.yara, msg = msgLine(), out = [];
  const zeekOk = state.job.zeek === "pronto";
  const hasFiles = files.files.length > 0;
  // 1) avvio sull'analisi aperta
  const st = el("span", {className: "note"});
  const run = btn(files.scanned_flows ? "Avvia di nuovo" : "Avvia YARA su questa analisi", async () => {
    try { await (layered ? post(`/api/jobs/${id}/tools/yara/run`, {}) : post(`/api/jobs/${id}/files/scan`)); } catch (e) { msg.className = "warn"; msg.textContent = e.message; return; }
    const tick = async () => {
      const s = await api(`/api/jobs/${id}/files/scan`);
      st.textContent = s.status === "in corso" ? `Scansione… ${s.done}/${s.total}` : s.status === "errore" ? s.error : s.status === "pronto" ? `Fatto. ${s.note || ""}` : "";
      if (s.status === "in corso") setTimeout(tick, 1500); else if (s.status === "pronto") draw();
    };
    tick();
  }, "primary");
  run.disabled = !y.installed || !zeekOk || !hasFiles || !y.rules_active || scan.status === "in corso";
  const why = !y.installed ? "yara-python non è installato (pip install yara-python, poi riavvia l'app)." : !zeekOk ? "Serve prima Zeek: YARA scansiona i file registrati in files.log." :
    !hasFiles ? "Zeek non ha registrato file trasferiti in questa analisi: non c'è nulla da scansionare." : !y.rules_active ? "Nessuna regola attiva: scarica un set o attiva delle regole qui sotto." : "";
  out.push(el("div", {className: "card"}, el("h3", {textContent: "YARA su questa analisi"}),
    el("p", {textContent: "Non parte da solo: la avvii tu, come Zeek e Suricata. Estrae dal pcap i file trasferiti, li scansiona con le regole attive e li cancella subito; restano solo nome, hash e regole scattate. Nulla va all'IA cloud."}),
    el("p", {textContent: `Regole attive: ${num(y.rules_active)} su ${num(y.rules_total)} · flussi già scansionati: ${num(files.scanned_flows)} · file trasferiti noti: ${num(files.files.length)}`}),
    why ? el("p", {className: "warn", textContent: why}) : "",
    el("div", {className: "toolbar"}, run,
      ...(files.scanned_flows ? [btn("Rimuovi i risultati", async () => { await yDel(layered ? `/api/jobs/${id}/tools/yara` : `/api/jobs/${id}/files/scan`); draw(); }), btn("Apri «File»", () => go("File"))] : []), st),
    el("small", {textContent: "I riscontri compaiono qui sotto, tra i Problemi (id Y…) e nella scheda «File». Limiti per file e totale: scheda «File»."}), msg));
  // elenco dei riscontri
  const SEVC = {critica: "var(--critica)", alta: "var(--alta)", media: "var(--media)", bassa: "var(--bassa)", info: "var(--dim)"};
  const top = x => x.matches[0].severity;
  if (!al.items.length) out.push(el("p", {className: "note", textContent: files.scanned_flows ? "Nessuna regola YARA è scattata sui file scansionati." : "Nessun riscontro: avvia YARA per scansionare i file trasferiti."}));
  else out.push(el("h2", {textContent: `Riscontri (${num(al.items.length)} file)`}),
    el("div", {className: "scroll", style: "max-height:460px"}, el("table", {}, el("thead", {}, el("tr", {}, ...["Gravità", "File", "Dimensione", "Regole scattate", "Origine → destinazione", "Protocollo"].map(h => el("th", {textContent: h})))),
      el("tbody", {}, ...al.items.map(x => el("tr", {className: "click", title: "Clicca per i dettagli e per aprire i pacchetti del flusso", onclick: () => yaraDetail(x)},
        el("td", {}, el("span", {className: `tag w-${top(x)}`, textContent: top(x)})), el("td", {textContent: x.name || ""}), el("td", {textContent: x.size != null ? num(x.size) + " B" : ""}),
        el("td", {textContent: x.matches.map(m => m.rule).slice(0, 4).join(", ") + (x.matches.length > 4 ? `… (+${x.matches.length - 4})` : "")}),
        el("td", {textContent: `${x.conn?.orig_h || x.src || ""} → ${x.conn?.resp_h || x.dst || ""}${x.conn?.resp_p != null ? ":" + x.conn.resp_p : ""}`}), el("td", {textContent: x.protocol || ""})))))));
  return out;
}

async function yaraDownloadPage() {
  const sets = await api("/api/yara/sets"), y = sets.yara, out = [];
  // 2) set scaricabili
  const opBox = el("p", {className: "note"});
  const rows = sets.sets.map(s => {
    const i = s.installed;
    return el("tr", {}, el("td", {}, el("b", {textContent: s.name}), el("br"), el("small", {textContent: s.summary})),
      el("td", {textContent: s.license}), el("td", {textContent: s.size}),
      el("td", {textContent: i ? `${num(i.files)} file · ${when(i.at).slice(0, 10)}${i.skipped ? ` · ${i.skipped} scartati (non compilano)` : ""}` : "non scaricato", title: (i?.errors || []).join("\n")}),
      el("td", {}, btn(i ? "Aggiorna" : "Scarica", async () => {
        try { await post(`/api/yara/sets/${s.id}/install`); opBox.dataset.done = ""; yaraWatch(opBox); } catch (e) { opBox.className = "warn"; opBox.textContent = e.message; }
      }, i ? "" : "primary"), " ", i ? btn("Elimina", async () => {
        if (!confirm(`Eliminare il set «${s.name}» (${i.files} file) dalla cartella delle regole?`)) return;
        try { await yDel(`/api/yara/sets/${s.id}`); draw(); } catch (e) { opBox.className = "warn"; opBox.textContent = e.message; }
      }) : ""));
  });
  out.push(el("div", {className: "card"}, el("h3", {textContent: "Set di regole scaricabili"}),
    el("p", {textContent: "Si scaricano da GitHub (serve internet solo per questo passaggio) e si salvano in yara_rules/set-…; i file che non compilano si scartano e si contano. Rispetta la licenza di ciascun set. Dopo il download controlla le regole attive qui sotto: i set grandi possono dare falsi positivi."}),
    el("div", {className: "scroll", style: "max-height:420px"}, el("table", {}, el("thead", {}, el("tr", {}, ...["Set", "Licenza", "Dimensione", "Stato", ""].map(h => el("th", {textContent: h})))), el("tbody", {}, ...rows))),
    opBox));
  if (sets.op.status === "in corso") yaraWatch(opBox);

  // 3) libreria
  y.sets_names = Object.fromEntries(sets.sets.map(x => [x.id, x.name]));
  if (y.installed) out.push(yaraRulesCard(y));
  else out.push(el("p", {className: "warn", textContent: "Modulo yara-python non installato: esegui «pip install yara-python» e riavvia l'app."}));
  return out;
}

// Libreria delle regole: raggruppata per set; le righe delle singole regole si creano solo quando apri un file (i set hanno migliaia di regole).
function yaraRulesCard(y) {
  const msg = msgLine();
  const S = new Map(y.files.map(f => [f.file, {f, on: f.on && !f.error, off: new Set(f.rules.filter(r => !r.on).map(r => r.name))}]));
  const groups = new Map();
  for (const f of y.files) (groups.get(f.set || "") || groups.set(f.set || "", []).get(f.set || "")).push(f);
  const search = el("input", {type: "search", placeholder: "Filtra per nome, descrizione, gravità o file", size: 34});
  const count = el("b", {}), list = el("div", {className: "yararules"});
  let q = "";
  const matchRule = (f, r) => !q || `${r.name} ${r.description} ${r.severity} ${f.file}`.toLowerCase().includes(q);
  const active = f => { const s = S.get(f.file); return s.on && !f.error ? f.rules.length - s.off.size : 0; };
  const total = () => y.files.reduce((n, f) => n + active(f), 0);
  const refresh = () => { count.textContent = `${num(total())} regole attive su ${num(y.rules_total)}`; };
  const setFile = (f, on) => { const s = S.get(f.file); if (f.error) return; s.on = on; s.off = on ? new Set() : new Set(f.rules.map(r => r.name)); };
  const fileEl = f => {
    const s = S.get(f.file), fbox = el("input", {type: "checkbox", checked: s.on && !f.error, disabled: !!f.error});
    const info = el("small", {});
    const upd = () => { info.textContent = ` ${num(active(f))}/${num(f.rules.length)} attive`; };
    const body = el("div", {className: "yarafile-body"});
    const det = el("details", {className: "yarafile"}, el("summary", {}, fbox, el("b", {textContent: " " + (f.set ? f.file.split("/").slice(1).join("/") : f.file)}), info,
      ...(f.error ? [el("small", {className: "warn", textContent: " errore: " + f.error})] : []),
      f.file === "esempi.yar" ? "" : btn("Elimina file", async ev => {
        ev.preventDefault();
        if (!confirm(`Eliminare ${f.file}?`)) return;
        await msg.run(() => yDel(`/api/yara/rules?name=${encodeURIComponent(f.file)}`), () => "File eliminato."); draw();
      })), body);
    const fill = () => {
      body.replaceChildren(...f.rules.filter(r => matchRule(f, r)).slice(0, 300).map(r => {
        const box = el("input", {type: "checkbox", checked: !s.off.has(r.name)});
        box.onchange = () => { if (box.checked) { s.off.delete(r.name); s.on = true; fbox.checked = true; } else s.off.add(r.name); upd(); refresh(); };
        return el("label", {className: "yararule", title: r.description}, box, el("b", {textContent: " " + r.name}), el("span", {className: `tag w-${r.severity}`, textContent: r.severity}), el("small", {textContent: " " + r.description}));
      }));
      if (f.rules.length > 300 && !q) body.append(el("small", {textContent: `…altre ${f.rules.length - 300} regole: usa il filtro per trovarle.`}));
    };
    det.addEventListener("toggle", () => { if (det.open && !body.childElementCount) fill(); });
    fbox.onclick = ev => ev.stopPropagation();
    fbox.onchange = () => { setFile(f, fbox.checked); if (body.childElementCount) fill(); upd(); refresh(); };
    upd();
    if (q) { det.open = true; fill(); }
    return det;
  };
  const build = () => {
    list.replaceChildren();
    for (const [setId, fs] of groups) {
      const shown = fs.filter(f => !q || f.file.toLowerCase().includes(q) || f.rules.some(r => matchRule(f, r)));
      if (!shown.length) continue;
      const body = el("div", {className: "yarafile-body"});
      if (setId === "") { for (const f of shown.slice(0, 200)) body.append(fileEl(f)); list.append(el("h4", {textContent: "Regole caricate a mano"}), body); continue; }
      const name = (y.sets_names || {})[setId] || setId;
      const sbox = el("input", {type: "checkbox", checked: fs.some(f => S.get(f.file).on)});
      const info = el("small", {textContent: ` ${num(fs.length)} file · ${num(fs.reduce((n, f) => n + f.rules.length, 0))} regole`});
      const det = el("details", {className: "yarafile", open: !!q}, el("summary", {}, sbox, el("b", {textContent: " Set " + name}), info,
        btn("Elimina set", async ev => {
          ev.preventDefault();
          if (!confirm(`Eliminare l'intero set «${name}» (${fs.length} file)?`)) return;
          await msg.run(() => yDel(`/api/yara/sets/${setId}`), () => "Set eliminato."); draw();
        })), body);
      const fill = () => { if (!body.childElementCount) for (const f of shown.slice(0, 200)) body.append(fileEl(f)); };
      det.addEventListener("toggle", () => { if (det.open) fill(); });
      sbox.onclick = ev => ev.stopPropagation();
      sbox.onchange = () => { for (const f of fs) setFile(f, sbox.checked); body.replaceChildren(); if (det.open) fill(); refresh(); };
      if (q) fill();
      if (shown.length > 200) body.after(el("small", {textContent: `Mostrati 200 file su ${shown.length}: usa il filtro.`}));
      list.append(det);
    }
    refresh();
  };
  search.oninput = () => { q = search.value.trim().toLowerCase(); clearTimeout(search.t); search.t = setTimeout(build, 250); };
  const all = v => { for (const f of y.files) setFile(f, v); build(); };
  const visible = v => { for (const f of y.files) { const s = S.get(f.file); if (f.error) continue; for (const r of f.rules) if (matchRule(f, r)) { if (v) s.off.delete(r.name); else s.off.add(r.name); } s.on = f.rules.some(r => !s.off.has(r.name)); } build(); };
  const save = btn("Salva selezione", () => msg.run(() => {
    const off_files = [], off_rules = [];
    for (const [name, s] of S) {
      if (s.f.error) continue;
      if (!s.on || s.off.size >= s.f.rules.length) { off_files.push(name); continue; }
      for (const r of s.off) off_rules.push(`${name}::${r}`);
    }
    return put("/api/yara", {off_files, off_rules});
  }, () => "Selezione salvata."), "primary");
  const up = el("input", {type: "file", accept: ".yar,.yara", multiple: true});
  up.onchange = async () => {
    for (const f of up.files) await msg.run(async () => api(`/api/yara/rules?name=${encodeURIComponent(f.name)}`, {method: "POST", headers: {"x-pcap-analyzer": "1", "Content-Type": "text/plain"}, body: await f.text()}), r => `${f.name}: ${r.rules} regole caricate.`);
    draw();
  };
  build();
  return el("div", {className: "card"}, el("h3", {textContent: "Regole installate"}),
    el("p", {textContent: `Cartella: ${y.rules_dir}. Spunta set, file o singole regole da usare e premi «Salva selezione»: la scelta resta salvata. Le regole che non compilano sono segnalate e non bloccano le altre.`}),
    ...(y.errors.length ? [el("details", {}, el("summary", {className: "warn", textContent: `${y.errors.length} file con errori di compilazione`}), el("small", {textContent: y.errors.slice(0, 40).join("\n"), style: "white-space:pre-wrap"}))] : []),
    el("div", {className: "toolbar"}, search, btn("Seleziona visibili", () => visible(true)), btn("Deseleziona visibili", () => visible(false)), btn("Tutte", () => all(true)), btn("Nessuna", () => all(false)), save, count),
    el("div", {className: "toolbar"}, el("label", {textContent: "Carica file .yar/.yara: "}, up)), list, msg);
}
