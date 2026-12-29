// Assistente IA: chat a tutta larghezza, strumenti in elenchi a comparsa e finestre a pagine (niente colonne da scorrere).
// Usa le funzioni di app.js (el, btn, api, post, put, draw, state, pin, sendChat, field, msgLine, savedModel).

const EXPLAIN = {
  names: ["Nomi e cognomi", "Mario Rossi → Luca Bianchi"],
  spacy: ["Nomi riconosciuti con spaCy (se installato)", "più preciso, ma richiede il modulo spaCy"],
  email: ["Indirizzi email", "m.rossi@acme.it → anna.neri@example.com"],
  phone: ["Numeri di telefono", "+39 333 1234567 → altro numero finto"],
  address: ["Indirizzi stradali", "Via Roma 12 → Via Verdi 7"],
  fiscal: ["Codice fiscale e partita IVA", "RSSMRA80A01H501U → codice finto"],
  ip: ["Indirizzi IP", "192.168.1.10 → 10.48.139.7 (lo stesso IP ha sempre lo stesso falso)"],
  ip_mask: ["IP parziali", "192.168.x.x → 10.48.x.x"],
  mac: ["Indirizzi MAC", "aa:bb:cc:dd:ee:01 → 02:87:db:1c:d5:b3"],
  hosts: ["Nomi di host e domini", "pc-contabilita.acme.local → host743.example.com"],
  keep_known_hosts: ["Lascia visibili i domini pubblici noti", "google.com resta google.com: l'IA li riconosce e ragiona meglio"],
  paths: ["Nomi utente nei percorsi", "C:\\Users\\mario → C:\\Users\\utente1"],
  secrets: ["Chiavi API, token e JWT", "sk-abc123… → chiave finta"],
  kv: ["Valori dopo parole come password= o token=", "password=Segreta123 → password=Extejih355"],
  urlcred: ["URL con utente e password", "postgres://admin:pw@db → credenziali finte"],
  sql: ["Valori dentro le query SQL", "WHERE nome='Rossi' → valore finto"],
  sqlall: ["Tutti i testi tra apici nell'SQL (aggressivo)", "nasconde anche valori innocui"],
  iban: ["IBAN e carte di credito", "IT60X0542811101… → numero finto"],
  blobs: ["Dati codificati (base64, esadecimale)", "blocchi lunghi che potrebbero nascondere dati"],
  blob_decode: ["Apri il base64 e nascondi anche il contenuto", "Basic auth, JSON o XML codificati"],
  ids: ["UUID e hash (MD5, SHA)", "più privacy, ma niente confronto con liste di malware"],
  codes: ["Codici in MAIUSCOLO", "AB12CD34 → codice finto"],
  entropy: ["Stringhe casuali sconosciute (token, uid)", "l'IA non potrà citare gli uid di Zeek"],
  dates: ["Date", "15/03/2024 → un'altra data (i confronti temporali diventano meno chiari)"],
  dates_compact: ["Date compatte e timestamp Unix", "20240315, 1700000000"],
  dates_time: ["Orari isolati", "10:30:15"],
  dates_years: ["Anni isolati", "1987"],
  numbers: ["Numeri (sconsigliato)", "cambia anche porte e contatori: l'analisi diventa poco affidabile"],
  placeholders: ["Segnaposto al posto dei falsi", "[IP_1], [NOME_2]: più leggibili per te, meno naturali per l'IA"],
};

// ---------------------------------------------------------------- anonimizzazione (cloud)
function anonPages() {
  const detect = cfg => {
    const on = Object.fromEntries(cfg.groups.flatMap(g => g.choices.map(c => [c.key, c.on])));
    const hit = Object.entries(cfg.preset_values).find(([, v]) => Object.entries(v).every(([k, b]) => on[k] === b));
    return hit ? cfg.presets.find(p => p.key === hit[0]).label.split(":")[0].replace(" (consigliato)", "") : "Personalizzato";
  };
  const load = async () => { const [cfg, sess] = await Promise.all([api("/api/ai/cloud"), api("/api/ai/cloud/session")]); return {cfg, sess}; };

  const stato = async rerender => {
    const {cfg, sess} = await load(), msg = msgLine();
    const active = cfg.groups.reduce((n, g) => n + g.choices.filter(c => c.on).length, 0);
    const words = (cfg.custom || "").split("\n").filter(Boolean).length;
    return [
      el("h3", {textContent: "Come funziona"}),
      el("p", {textContent: "Prima di ogni invio al servizio cloud, i dati sensibili (IP, MAC, email, nomi, host, password...) vengono sostituiti con valori falsi ma coerenti. Quando l'IA risponde, i valori falsi tornano ai valori veri. Le ricerche nei log restano sul tuo PC."}),
      el("div", {className: "facts"},
        el("div", {}, el("small", {textContent: "Profilo"}), el("b", {textContent: detect(cfg)})),
        el("div", {}, el("small", {textContent: "Filtri attivi"}), el("b", {textContent: String(active)})),
        el("div", {}, el("small", {textContent: "Parole tue"}), el("b", {textContent: String(words)})),
        el("div", {}, el("small", {textContent: "Sessione"}), el("b", {textContent: `${sess.active}${sess.locked ? " 🔒" : ""} · ${sess.entries} valori`}))),
      el("h3", {textContent: "Scegli un profilo"}),
      el("div", {className: "profiles"}, ...cfg.presets.map(p => { const [name, desc] = p.label.split(": ");
        const isOn = detect(cfg) === name.replace(" (consigliato)", "");
        return el("button", {className: "profile" + (isOn ? " on" : ""), onclick: async () => { await msg.run(() => put("/api/ai/cloud", {preset: p.key}), () => "Profilo applicato."); rerender(); }},
          el("b", {textContent: name}), el("small", {textContent: desc || ""}), isOn ? el("span", {className: "tag", textContent: "attivo"}) : "");
      })),
      el("p", {className: "note", textContent: "Per ritoccare i singoli filtri vai su «Cosa nascondere». Prima di ogni invio vedrai comunque una conferma con il testo che esce (si può disattivare in «Controllo invii»)."}), msg];
  };

  const filtri = async rerender => {
    const {cfg} = await load(), msg = msgLine();
    const names = cfg.groups.map(g => g.name);
    state.wizGroup = names.includes(state.wizGroup) ? state.wizGroup : names[0];
    const group = cfg.groups.find(g => g.name === state.wizGroup);
    const rows = group.choices.map(c => { const [label, example] = EXPLAIN[c.key] || [c.label, ""];
      const box = el("input", {type: "checkbox", checked: c.on});
      box.onchange = () => msg.run(() => put("/api/ai/cloud", {options: {[c.key]: box.checked}}), () => "✓ Salvato (vale dalla prossima richiesta)");
      return el("label", {className: "opt"}, box, el("span", {}, el("b", {textContent: label}), cfg.recommended[c.key] ? el("span", {className: "tag", textContent: "consigliato"}) : "",
        el("small", {textContent: example})));
    });
    const numbersOn = cfg.groups.some(g => g.choices.some(c => c.key === "numbers" && c.on));
    const num = cfg.num;
    const numBox = group.choices.some(c => c.key === "numbers") && numbersOn ? [el("div", {className: "facts"},
      field("Numeri: decimali", el("select", {onchange: e => put("/api/ai/cloud", {num: {decimals: e.target.value}})}, ...cfg.num_choices.decimals.map(([k, t]) => el("option", {value: k, selected: k === num.decimals, textContent: t})))),
      field("Numeri: come cambiarli", el("select", {onchange: e => put("/api/ai/cloud", {num: {mode: e.target.value}})}, ...cfg.num_choices.mode.map(([k, t]) => el("option", {value: k, selected: k === num.mode, textContent: t})))))] : [];
    return [el("p", {textContent: "Spunta cosa nascondere. Ogni modifica si salva da sola."}),
      el("div", {className: "subtabs mini"}, ...names.map(n => el("button", {textContent: n, className: n === state.wizGroup ? "active" : "", onclick: () => { state.wizGroup = n; rerender(); }}))),
      ...rows, ...numBox, msg];
  };

  const parole = async rerender => {
    const {cfg} = await load(), msg = msgLine();
    const custom = el("textarea", {rows: 7, value: cfg.custom, placeholder: "ACME Srl\nprogetto-fenice\nword:Rossi\nname:Mario Bianchi\nid:AB####\nregex:CL-\\d{6}"});
    const ignore = el("textarea", {rows: 3, value: cfg.ignore, placeholder: "parole che NON vanno mai toccate"});
    const file = el("input", {type: "file", accept: ".txt,.csv,.tsv"});
    const mode = el("select", {}, el("option", {value: "word", textContent: "parola intera"}), el("option", {value: "name", textContent: "nome di persona"}), el("option", {value: "plain", textContent: "testo semplice"}));
    file.onchange = () => msg.run(async () => { const r = await post("/api/ai/cloud/import", {existing: custom.value, text: await file.files[0].text(), mode: mode.value}); custom.value = r.text; return r; },
      r => `Aggiunte ${r.aggiunte} voci (${r.gia_presenti} già presenti). Premi «Salva».`);
    return [el("p", {textContent: "Aggiungi ciò che deve essere nascosto SEMPRE, anche dentro i payload: aziende, persone, progetti, host interni, codici. Una voce per riga."}),
      field("Da nascondere sempre", custom, "Prefissi facoltativi: word: parola intera · name: sostituita con un nome di persona · id: modello matricola (# = cifra) · regex: espressione regolare"),
      el("div", {className: "toolbar"}, el("label", {}, "Importa da CSV/TXT come ", mode), file),
      field("Da non toccare mai", ignore, "Parole che l'anonimizzatore non deve cambiare (es. il nome di un protocollo)"),
      btn("Salva", () => msg.run(() => put("/api/ai/cloud", {custom: custom.value, ignore: ignore.value}), () => "Salvato."), "primary"), msg];
  };

  const sessione = async rerender => {
    const {cfg, sess} = await load(), msg = msgLine();
    const name = el("input", {type: "text", placeholder: "nome della nuova sessione"}), pass = el("input", {type: "password", autocomplete: "off", placeholder: "password (facoltativa)"});
    const pick = el("select", {}, ...sess.sessions.map(s => el("option", {value: s.name, selected: s.active, textContent: `${s.name} · ${s.entries} valori${s.encrypted ? " 🔒" : ""}`})));
    const act = (action, ok, nameFn) => async () => { await msg.run(() => post("/api/ai/cloud/session", {action, name: nameFn ? nameFn() : pick.value, password: pass.value}), ok); rerender(); };
    const autos = el("input", {type: "checkbox", checked: cfg.session_auto}), perJob = el("input", {type: "checkbox", checked: cfg.per_job});
    autos.onchange = () => put("/api/ai/cloud", {session_auto: autos.checked});
    perJob.onchange = () => put("/api/ai/cloud", {per_job: perJob.checked});
    return [el("p", {textContent: "La sessione ricorda quale falso corrisponde a ogni dato vero. Con la stessa sessione, anche domande fatte in momenti diversi o dopo un riavvio vedono gli stessi falsi: l'IA ha un contesto unico."}),
      sess.locked ? el("p", {className: "warn", textContent: "Questa sessione è protetta da password: inseriscila e premi «Usa / sblocca». Finché è bloccata non parte nessuna richiesta."}) : "",
      el("div", {className: "facts"}, el("div", {}, el("small", {textContent: "Sessione attiva"}), el("b", {textContent: sess.active})), el("div", {}, el("small", {textContent: "Valori memorizzati"}), el("b", {textContent: String(sess.entries)}))),
      el("h4", {textContent: "Cambia sessione"}),
      el("div", {className: "toolbar"}, pick, pass, btn("Usa / sblocca", act("use", () => "Sessione attiva.", null), "primary")),
      el("h4", {textContent: "Crea una nuova sessione dalla attuale"}),
      el("div", {className: "toolbar"}, name, btn("Salva come nuova", act("save", () => "Salvata e attivata.", () => name.value || "sessione"))),
      el("label", {}, autos, " Salva automaticamente"), el("br"),
      el("label", {}, perJob, " Una sessione per ogni analisi (stessi falsi ogni volta che riapri la cattura)"),
      el("details", {className: "sec"}, el("summary", {textContent: "Avanzate: password, unione, eliminazione, azzeramento"}),
        el("div", {className: "toolbar"}, btn("Metti/togli la password (campo qui sopra)", act("password", () => pass.value ? "Sessione cifrata." : "Cifratura tolta.")),
          btn("Unisci la sessione scelta in quella attiva", act("merge", r => `Aggiunte ${r.aggiunte} voci, ${r.conflitti} conflitti.`)),
          btn("Elimina la sessione scelta", async () => { if (confirm(`Eliminare «${pick.value}»?`)) await act("delete", () => "Eliminata.")(); }),
          btn("Azzera la sessione attiva", async () => { if (confirm("Gli stessi dati avranno falsi diversi. Continuare?")) { await msg.run(() => post("/api/ai/cloud/reset", {}), () => "Azzerata."); rerender(); } }))),
      el("small", {textContent: "I file sessione contengono i dati VERI abbinati ai falsi: stanno in cloud_sessions su questo PC (esclusa dallo zip). La password resta solo in memoria."}), msg];
  };

  const verifica = async () => {
    const msg = msgLine();
    const section = (title, text, ...kids) => el("div", {className: "card"}, el("b", {textContent: title}), el("p", {className: "note", textContent: text}), ...kids);
    const cfg = await api("/api/ai/cloud");
    const toggle = (key, text, hint) => { const box = el("input", {type: "checkbox", checked: !!cfg[key], onchange: () => msg.run(() => put("/api/ai/cloud", {[key]: box.checked}), () => "Salvato.")});
      return el("div", {}, el("label", {}, box, " " + text), el("small", {className: "note", textContent: " " + hint})); };
    return [el("p", {textContent: "Il controllo di ogni invio avviene al momento: prima di mandare qualcosa al cloud compare una finestra con il testo anonimizzato e gli eventuali avvisi. Qui scegli come."}),
      section("Controllo prima dell'invio", "Usa il pulsante «🛡 Controlla» nella chat per vedere in anticipo la domanda anonimizzata; il pannello «🛰 Invii» mostra il registro.",
        toggle("confirm", "Chiedi conferma prima di ogni invio", "Una domanda può generare più invii (l'IA cerca nei log, negli host...)."),
        toggle("confirm_each", "Chiedi conferma per OGNI singolo invio", "Se la spegni, chiede solo per il primo di ogni richiesta e poi di nuovo se trova avvisi."),
        toggle("log", "Tieni il registro degli invii", "Solo in memoria, si svuota alla chiusura del programma.")),
      msg];
  };

  return [
    ["Stato", stato, "profilo e riepilogo"], ["Cosa nascondere", filtri, "filtri a spunta"], ["Parole tue", parole, "nomi e codici da nascondere"],
    ["Sessione", sessione, "contesto unico"], ["Controllo invii", verifica, "conferma e registro"]];
}

// ---------------------------------------------------------------- analisi IA (pannello)
function analysisEl(engine) {
  const id = state.job.id, root = el("div", {className: "panelbody"});
  const render = async () => {
    const a = await api(`/api/jobs/${id}/ai`);
    const deep = el("input", {type: "checkbox", id: "deep", checked: state.deep});
    deep.onchange = () => { state.deep = deep.checked; };
    const run = btn(a.status === "pronto" ? "Rigenera analisi" : "Avvia analisi", async () => {
      try { await post(`/api/jobs/${id}/ai`, {model: state.aiPicked || "", deep: !!state.deep, engine}); } catch (e) { alert(e.message); }
      render();
    }, "primary");
    run.disabled = !state.aiOnline || a.status === "in corso";
    const out = [el("p", {textContent: "L'IA legge tutti i problemi con le prove, li correla e scrive una sintesi e un approfondimento per ciascuno. Può richiedere alcuni minuti."}),
      el("div", {className: "toolbar"}, run, el("label", {title: "Aggiunge ai log i pacchetti reali e i payload di ogni problema: più lento"}, deep, " Approfondisci anche con i pacchetti (più lento)"),
        el("a", {className: "btn", textContent: "⬇ Traccia dell'IA", href: `/api/jobs/${id}/ai-trace?run=tutte`, title: "Cosa ha ricevuto e risposto il modello in ogni fase, con i tempi"}))];
    if (!state.aiOnline) out.push(el("p", {className: "warn", textContent: "Il motore non è collegato: controlla le Impostazioni."}));
    if (a.status === "in corso") out.push(el("p", {textContent: `Analisi in corso: passo ${a.done + 1} di ${a.total || "…"}`}));
    if (a.status === "errore") out.push(el("p", {className: "warn", textContent: a.error}));
    if (a.status === "pronto") out.push(el("h4", {textContent: "Sintesi"}), el("div", {className: "pre sum", textContent: a.summary}),
      el("h4", {textContent: `Dettaglio per problema (${a.details.length})`}),
      ...a.details.map(d => el("details", {className: "sec"}, el("summary", {textContent: `${d.id} · ${d.title}`}), el("div", {className: "pre", textContent: d.text}),
        pin("Aggiungi al fascicolo", "ia", `${d.id} · ${d.title}`, d.text, d.id))));
    root.replaceChildren(...out);
    if (a.status === "in corso") setTimeout(() => { if (root.isConnected) render(); }, 3000);
  };
  root.refresh = render;
  render();
  return root;
}

// ---------------------------------------------------------------- pannelli dell'assistente
const PANELS = {
  chat: {title: "💬 Chat"},
  ideas: {title: "💡 Domande"},
  quick: {title: "📊 Dati rapidi"},
  analysis: {title: "🧠 Analisi IA"},
  levels: {title: "🧱 Analisi a livelli"},
  anon: {title: "🛡 Anonimizzazione", cloudOnly: true},
  outbox: {title: "🛰 Invii", cloudOnly: true},
};
const ROWS = ["main", "bottom"];

// disposizione: due righe («main» e «bottom»); ogni riga contiene colonne (gruppi) affiancate, ognuna con le sue schede
const defaultLayout = () => ({rows: {main: [{tabs: ["chat"], active: "chat", size: 600}], bottom: []}, bottomH: 240, height: 0, home: {}});

let layoutTimer = null;
const layoutKey = engine => `ai-layout-${engine}`;
const saveLayout = () => {
  const engine = state.layoutEngine, L = state.layout;
  try { localStorage.setItem(layoutKey(engine), JSON.stringify(L)); } catch {}
  clearTimeout(layoutTimer);
  layoutTimer = setTimeout(() => put(`/api/ui/layout?engine=${engine}`, L).catch(() => {}), 400);
};

// ogni motore (IA locale / IA cloud) ha la sua disposizione
async function loadLayout(engine) {
  const all = state.layouts ||= {};
  if (!all[engine]) {
    let saved = {};
    try { saved = await api(`/api/ui/layout?engine=${engine}`); } catch {}
    if (!saved.rows) {
      try { saved = JSON.parse(localStorage.getItem(layoutKey(engine)) || localStorage.getItem("ai-layout") || "{}"); } catch { saved = {}; }
      if (saved.rows || saved.zones) { try { saved = await put(`/api/ui/layout?engine=${engine}`, saved); } catch { saved = {}; } }
    }
    all[engine] = saved.rows ? saved : defaultLayout();
    if (!findPanel(all[engine], "chat")) all[engine].rows.main.unshift({tabs: ["chat"], active: "chat", size: 600});
  }
  state.layoutEngine = engine;
  return state.layout = all[engine];
}

function findPanel(L, id) {
  for (const row of ROWS) {
    const g = L.rows[row].find(x => x.tabs.includes(id));
    if (g) return {row, g};
  }
  return null;
}
function detach(L, id) {
  const f = findPanel(L, id);
  if (!f) return;
  f.g.tabs = f.g.tabs.filter(p => p !== id);
  if (!f.g.tabs.length) L.rows[f.row] = L.rows[f.row].filter(g => g !== f.g);
  else if (f.g.active === id) f.g.active = f.g.tabs[f.g.tabs.length - 1];
  L.home[id] = f.row;
}
// mode: "tab" (come scheda del gruppo target), "before"/"after" (nuova colonna accanto al target), altrimenti nuova colonna in fondo alla riga
function place(L, id, row, mode, target) {
  if (target && target.tabs.length === 1 && target.tabs[0] === id) return;
  detach(L, id);
  const list = L.rows[row], at = target ? list.indexOf(target) : -1;
  if (at >= 0 && (mode === "tab" || list.length >= 6)) { target.tabs.push(id); target.active = id; }
  else {
    const g = {tabs: [id], active: id, size: 440};
    if (mode === "before" && at >= 0) list.splice(at, 0, g);
    else if (mode === "after" && at >= 0) list.splice(at + 1, 0, g);
    else if (list.length >= 6) { list[list.length - 1].tabs.push(id); list[list.length - 1].active = id; }
    else list.push(g);
  }
  L.home[id] = row;
}
const closePanel = detach;
// sposta una scheda dentro un gruppo (anche da un altro) nella posizione indicata (indice tra le schede del gruppo)
function moveTab(L, id, g, index) {
  let at = index;
  if (g.tabs.includes(id)) { const from = g.tabs.indexOf(id); g.tabs.splice(from, 1); if (from < at) at--; }
  else detach(L, id);
  g.tabs.splice(Math.max(0, Math.min(at, g.tabs.length)), 0, id);
  g.active = id;
  const f = findPanel(L, id);
  if (f) L.home[id] = f.row;
}
function togglePanel(L, id) {
  const f = findPanel(L, id);
  if (f && f.g.active === id) return detach(L, id);
  if (f) { f.g.active = id; return; }
  const row = L.home[id] === "bottom" ? "bottom" : "main", list = L.rows[row];
  if (!list.length || (row === "main" && list.length === 1)) place(L, id, row, "after", list[list.length - 1]);
  else place(L, id, row, "tab", list[list.length - 1]);
}
function presetLayout(L, name) {
  const open = ROWS.flatMap(r => L.rows[r].flatMap(g => g.tabs)).filter(p => p !== "chat");
  const chat = {tabs: ["chat"], active: "chat", size: 600}, group = tabs => ({tabs, active: tabs[0], size: 440});
  L.rows = {main: [chat], bottom: []};
  open.forEach(p => { L.home[p] = "main"; });
  if (!open.length || name === "solo") return;
  if (name === "destra") L.rows.main.push(group(open));
  else if (name === "sinistra") L.rows.main.unshift(group(open));
  else if (name === "sotto") { L.rows.bottom = [group(open)]; open.forEach(p => { L.home[p] = "bottom"; }); }
  else if (name === "colonne") open.slice(0, 5).forEach(p => L.rows.main.push(group([p])));
}

// costruisce (una volta per analisi e motore) il contenuto di un pannello: così lo stato interno sopravvive agli aggiornamenti della pagina
function panelEl(id, ctx) {
  const key = `${ctx.job}:${ctx.engine}:${id}`;
  const cache = state.aiEls ||= {};
  if (cache[key]) return cache[key];
  const {engine, job} = ctx;
  const hist = () => state.chats[job + ":" + engine] ||= [];
  let node;
  if (id === "ideas") {
    const general = ctx.ideas.filter(i => !i.focus), onProblems = ctx.ideas.filter(i => i.focus);
    let tab = general.length ? "Generali" : "Sui problemi";
    const search = el("input", {type: "search", placeholder: "Cerca una domanda…"}), tabs = el("div", {className: "subtabs mini"}), list = el("div", {className: "poplist"});
    const render = () => {
      tabs.replaceChildren(...[["Generali", general], ["Sui problemi", onProblems]].filter(x => x[1].length).map(([t, l]) =>
        el("button", {textContent: `${t} (${l.length})`, className: t === tab ? "active" : "", onclick: () => { tab = t; render(); }})));
      const q = search.value.trim().toLowerCase();
      const src = q ? ctx.ideas.filter(i => i.text.toLowerCase().includes(q)) : (tab === "Generali" ? general : onProblems);
      list.replaceChildren(...src.map(i => el("button", {className: "row btn", textContent: i.text,
        title: i.focus ? `Allega log, pacchetti e payload del problema ${i.focus}` : "L'IA può cercare nei log, nei pacchetti e nelle statistiche",
        onclick: () => { if (!state.aiOnline) return alert("Il motore non è collegato: controlla le Impostazioni."); sendChat(i.text, i.focus || ""); }})),
        ...(src.length ? [] : [el("p", {className: "note", textContent: "Nessuna domanda."})]));
    };
    search.oninput = render; render();
    node = el("div", {className: "panelbody"}, el("small", {textContent: "Un clic invia la domanda all'IA nella chat."}), search, tabs, list);
  } else if (id === "quick") {
    const groups = {};
    for (const q of ctx.quick.filter(q => q.available)) (groups[q.group || "Altro"] ||= []).push(q);
    const names = Object.keys(groups);
    let tab = names[0];
    const tabs = el("div", {className: "subtabs mini"}), list = el("div", {className: "quick"});
    const render = () => {
      tabs.replaceChildren(...names.map(n => el("button", {textContent: n, className: n === tab ? "active" : "", onclick: () => { tab = n; render(); }})));
      list.replaceChildren(...(groups[tab] || []).map(q => el("button", {textContent: q.label, onclick: async () => {
        try { const r = await api(`/api/jobs/${job}/quick/${q.key}`); hist().push({role: "info", title: r.title, columns: r.columns, rows: r.rows.slice(0, 200), note: r.note}); saveChat(job, engine); }
        catch (e) { alert(e.message); }
        draw();
      }})));
    };
    render();
    node = el("div", {className: "panelbody"}, el("small", {textContent: "Risposte esatte, senza IA: compaiono nella chat."}), tabs, list);
  } else if (id === "analysis") {
    node = analysisEl(engine);
  } else if (id === "levels") {
    node = levelsEl(engine);
  } else if (id === "anon") {
    node = wizardEl(anonPages(), "anon");
  } else if (id === "outbox") {
    node = outboxEl();
  }
  cache[key] = node;
  return node;
}

function wizardEl(pages, key) {
  const nav = el("div", {className: "subtabs mini"}), pane = el("div", {className: "wizpane"});
  state.wiz ||= {};
  const render = async () => {
    const current = pages.some(p => p[0] === state.wiz[key]) ? state.wiz[key] : pages[0][0];
    nav.replaceChildren(...pages.map(([name, , hint]) => el("button", {textContent: name, title: hint || "", className: name === current ? "active" : "",
      onclick: () => { state.wiz[key] = name; render(); }})));
    pane.replaceChildren(el("p", {className: "note", textContent: "Carico…"}));
    try { pane.replaceChildren(...await pages.find(p => p[0] === current)[1](render)); } catch (e) { pane.replaceChildren(el("p", {className: "warn", textContent: e.message})); }
  };
  render();
  return el("div", {className: "panelbody wiz"}, nav, pane);
}

// ---------------------------------------------------------------- disposizione stile editor
function dockEl(L, ctx, chatEl, avail, toolbar) {
  const wrap = el("div", {className: "dockwrap" + (state.dockMax ? " max" : "")});
  const dock = el("div", {className: "dock"});
  const shown = row => L.rows[row].filter(g => g.tabs.some(avail));
  const rendered = [];   // {row, g, node}
  const change = () => { saveLayout(); draw(); };
  const menu = (anchor, items) => {
    document.querySelectorAll(".ctxmenu").forEach(m => m.remove());
    const m = el("div", {className: "ctxmenu"}, ...items.map(([text, fn]) => el("button", {textContent: text, onclick: () => { m.remove(); fn(); }})));
    document.body.append(m);
    const r = anchor.getBoundingClientRect();
    m.style.top = `${r.bottom + 4 + scrollY}px`; m.style.left = `${Math.max(8, Math.min(r.left, innerWidth - 230))}px`;
    setTimeout(() => document.addEventListener("click", () => m.remove(), {once: true}), 0);
  };
  const fit = () => {
    if (!dock.isConnected) return;
    let h;
    if (state.dockMax) h = innerHeight - dock.getBoundingClientRect().top - 24;
    else if (L.height) h = L.height;
    else h = innerHeight - dock.getBoundingClientRect().top - 30;
    dock.style.height = `${Math.max(state.dockMax || L.height ? 300 : 420, h)}px`;
  };
  state.fitDock = fit;
  const applyRows = () => { dock.style.gridTemplateRows = shown("bottom").length ? `minmax(0,1fr) 6px ${L.bottomH}px` : "minmax(0,1fr)"; };
  const applyCols = (rowEl, groups) => { rowEl.style.gridTemplateColumns = groups.map(g => `minmax(0,${g.size}fr)`).join(" 6px "); };

  const overlay = id => {
    dock.querySelector(".dropover")?.remove();
    const o = el("div", {className: "dropover"}), box = dock.getBoundingClientRect();
    const zone = (cls, label, r, fn) => {
      const t = el("div", {className: `drop ${cls}`, textContent: label});
      Object.assign(t.style, {left: `${r.x}px`, top: `${r.y}px`, width: `${r.w}px`, height: `${r.h}px`});
      t.ondragover = e => { e.preventDefault(); t.classList.add("hot"); }; t.ondragleave = () => t.classList.remove("hot");
      t.ondrop = e => { e.preventDefault(); o.remove(); fn(); change(); };
      o.append(t);
    };
    const hasBottom = shown("bottom").length > 0;
    for (const {row, g, node} of rendered) {
      const r = node.getBoundingClientRect(), strip = node.querySelector(".tabstrip").getBoundingClientRect().height;
      const x = r.left - box.left, y = r.top - box.top + strip;   // la riga delle schede resta libera: lì si riordinano
      const h = (row === "main" && !hasBottom ? r.height * 0.68 : r.height) - strip, q = Math.min(r.width * 0.28, 160);
      zone("side", "◀ Nuova colonna", {x, y, w: q, h}, () => place(L, id, row, "before", g));
      zone("mid", "Scheda qui", {x: x + q + 4, y, w: r.width - 2 * q - 8, h}, () => place(L, id, row, "tab", g));
      zone("side", "Nuova colonna ▶", {x: x + r.width - q, y, w: q, h}, () => place(L, id, row, "after", g));
    }
    if (!rendered.length) zone("mid", "Trascina qui", {x: 0, y: 0, w: box.width, h: box.height}, () => place(L, id, "main", "new"));
    if (!hasBottom) zone("bottom", "▼ In basso", {x: 0, y: box.height * 0.7, w: box.width, h: box.height * 0.3}, () => place(L, id, "bottom", "new"));
    dock.append(o);
  };

  const colSplitter = (rowEl, groups, i) => {
    const s = el("div", {className: "splitter v"});
    s.onpointerdown = e => {
      e.preventDefault(); s.setPointerCapture(e.pointerId);
      const nodes = groups.map(g => rendered.find(r => r.g === g).node);
      groups.forEach((g, k) => { g.size = nodes[k].getBoundingClientRect().width; });
      const x0 = e.clientX, a = groups[i].size, b = groups[i + 1].size;
      s.onpointermove = ev => {
        const d = Math.max(-(a - 160), Math.min(b - 160, ev.clientX - x0));
        groups[i].size = a + d; groups[i + 1].size = b - d; applyCols(rowEl, groups);
      };
      s.onpointerup = () => { s.onpointermove = null; saveLayout(); };
    };
    return s;
  };
  const rowSplitter = () => {
    const s = el("div", {className: "splitter h"});
    s.onpointerdown = e => {
      e.preventDefault(); s.setPointerCapture(e.pointerId);
      const y0 = e.clientY, h0 = L.bottomH, max = Math.max(140, dock.getBoundingClientRect().height - 180);
      s.onpointermove = ev => { L.bottomH = Math.round(Math.max(140, Math.min(max, h0 - (ev.clientY - y0)))); applyRows(); };
      s.onpointerup = () => { s.onpointermove = null; saveLayout(); };
    };
    return s;
  };

  const groupEl = (row, g) => {
    const ids = g.tabs.filter(avail), active = ids.includes(g.active) ? g.active : ids[ids.length - 1];
    const strip = el("div", {className: "tabstrip"}, ...ids.map(id => {
      const tab = el("div", {className: "dtab" + (id === active ? " on" : ""), draggable: true, title: "Trascina per spostare o riordinare"},
        el("span", {textContent: PANELS[id].title, onclick: () => { g.active = id; change(); }}),
        el("button", {textContent: "⋮", title: "Sposta o chiudi", onclick: e => { e.stopPropagation(); menu(e.target, [
          ...(ids.length > 1 ? [
            ...(ids.indexOf(id) > 0 ? [["◀ Sposta la scheda a sinistra", () => { moveTab(L, id, g, g.tabs.indexOf(ids[ids.indexOf(id) - 1])); change(); }]] : []),
            ...(ids.indexOf(id) < ids.length - 1 ? [["Sposta la scheda a destra ▶", () => { moveTab(L, id, g, g.tabs.indexOf(ids[ids.indexOf(id) + 1]) + 1); change(); }]] : [])] : []),
          ["Nuova colonna a sinistra", () => { place(L, id, row, "before", g); change(); }],
          ["Nuova colonna a destra", () => { place(L, id, row, "after", g); change(); }],
          ...(row === "main" ? [["Sposta in basso", () => { place(L, id, "bottom", "new"); change(); }]] : [["Sposta in alto", () => { place(L, id, "main", "new"); change(); }]]),
          ...(id !== "chat" && findPanel(L, "chat") ? [["Come scheda nella chat", () => { place(L, id, findPanel(L, "chat").row, "tab", findPanel(L, "chat").g); change(); }]] : []),
          ...(id !== "chat" ? [["Chiudi", () => { closePanel(L, id); change(); }]] : [])]); }}));
      tab.ondragstart = e => { e.dataTransfer.setData("text/plain", id); e.dataTransfer.effectAllowed = "move"; tab.classList.add("dragging"); setTimeout(() => overlay(id), 0); };
      tab.ondragend = () => { tab.classList.remove("dragging"); dock.querySelector(".dropover")?.remove(); dock.querySelectorAll(".ins-before,.ins-after,.over").forEach(n => n.classList.remove("ins-before", "ins-after", "over")); };
      return tab;
    }));
    // riordino: si rilascia una scheda tra le altre (o nello spazio vuoto della barra, per metterla in fondo)
    const slot = e => { const tabs = [...strip.querySelectorAll(".dtab")];
      const k = tabs.findIndex(t => { const r = t.getBoundingClientRect(); return e.clientX < r.left + r.width / 2; });
      return k < 0 ? ids.length : k; };
    const mark = e => { strip.classList.add("over"); const k = slot(e), tabs = [...strip.querySelectorAll(".dtab")];
      tabs.forEach(t => t.classList.remove("ins-before", "ins-after"));
      if (k < tabs.length) tabs[k].classList.add("ins-before"); else if (tabs.length) tabs[tabs.length - 1].classList.add("ins-after"); };
    strip.ondragover = e => { e.preventDefault(); e.dataTransfer.dropEffect = "move"; mark(e); };
    strip.ondragleave = e => { if (!strip.contains(e.relatedTarget)) { strip.classList.remove("over"); strip.querySelectorAll(".dtab").forEach(t => t.classList.remove("ins-before", "ins-after")); } };
    strip.ondrop = e => { e.preventDefault(); const dragged = e.dataTransfer.getData("text/plain"), k = slot(e);
      if (!PANELS[dragged]) return;
      const target = k < ids.length ? g.tabs.indexOf(ids[k]) : g.tabs.length;
      dock.querySelector(".dropover")?.remove();
      moveTab(L, dragged, g, target); change(); };
    strip.onwheel = e => { if (strip.scrollWidth > strip.clientWidth && Math.abs(e.deltaY) > Math.abs(e.deltaX)) { strip.scrollLeft += e.deltaY; e.preventDefault(); } };
    const body = el("div", {className: "zonebody"}), pos = state.scrollPos ||= {};
    const content = active === "chat" ? chatEl : panelEl(active, ctx);
    body.replaceChildren(content);
    body.onscroll = () => { pos[active] = body.scrollTop; };
    requestAnimationFrame(() => { if (pos[active]) body.scrollTop = pos[active]; });
    if (content.refresh) content.refresh();
    const node = el("section", {className: "group"}, strip, body);
    rendered.push({row, g, node});
    return node;
  };
  const rowEl = (row, n) => {
    const groups = shown(row), r = el("div", {className: "drow"});
    r.style.gridRow = String(n);
    groups.forEach((g, i) => { if (i) r.append(colSplitter(r, groups, i - 1)); r.append(groupEl(row, g)); });
    applyCols(r, groups);
    return r;
  };

  if (shown("main").length) dock.append(rowEl("main", 1));
  else dock.append(el("p", {className: "note", textContent: "Nessun pannello aperto."}));
  if (shown("bottom").length) { const s = rowSplitter(); s.style.gridRow = "2"; dock.append(s, rowEl("bottom", 3)); }
  applyRows();

  const grip = el("div", {className: "grip", title: "Trascina per ridimensionare l'altezza · doppio clic: adatta alla finestra"});
  grip.onpointerdown = e => {
    e.preventDefault(); grip.setPointerCapture(e.pointerId);
    const y0 = e.clientY, h0 = dock.getBoundingClientRect().height;
    grip.onpointermove = ev => { L.height = Math.round(Math.max(300, Math.min(3000, h0 + ev.clientY - y0))); fit(); };
    grip.onpointerup = () => { grip.onpointermove = null; saveLayout(); };
  };
  grip.ondblclick = () => { L.height = 0; saveLayout(); fit(); };
  wrap.append(toolbar, dock, ...(state.dockMax ? [] : [grip]));
  requestAnimationFrame(fit);
  return wrap;
}
if (!window.__dockKeys) {
  window.__dockKeys = true;
  addEventListener("resize", () => state.fitDock && state.fitDock());
  addEventListener("keydown", e => { if (e.key === "Escape" && state.dockMax) { state.dockMax = false; draw(); } });
}


// ---------------------------------------------------------------- controllo prima dell'invio al cloud

// testo con i valori censurati evidenziati (colore per categoria); i valori ancora in chiaro, in rosso
const CAT_COLORS = ["#ffd54f", "#81d4fa", "#a5d6a7", "#f48fb1", "#ce93d8", "#ffab91", "#80cbc4", "#c5e1a5", "#b0bec5"];
function markedEl(text, subs = [], warns = []) {
  const cats = [...new Set(subs.map(x => x.categoria))], color = c => CAT_COLORS[cats.indexOf(c) % CAT_COLORS.length];
  const terms = new Map();
  for (const x of subs) if (x.falso) terms.set(x.falso, {css: `background:${color(x.categoria)}`, tip: `${x.categoria} · originale: ${x.vero}`});
  for (const w of warns) if (w.valore) terms.set(w.valore, {css: "background:#e53935;color:#fff;outline:2px solid #b71c1c", tip: `⚠ ${w.tipo}: ancora in chiaro`});
  const node = el("div", {className: "pre marked"});
  const keys = [...terms.keys()].sort((a, b) => b.length - a.length).slice(0, 400);
  if (!keys.length) { node.textContent = text; return node; }
  const re = new RegExp(keys.map(k => k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "g");
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) node.append(text.slice(last, m.index));
    const t = terms.get(m[0]);
    node.append(el("mark", {textContent: m[0], title: t.tip})); node.lastChild.style.cssText = t.css;
    last = m.index + m[0].length;
    if (!m[0].length) re.lastIndex++;
  }
  node.append(text.slice(last));
  return node;
}
function legendEl(subs, warns) {
  const cats = [...new Set(subs.map(x => x.categoria))];
  if (!cats.length && !warns.length) return "";
  const chip = (text, css) => { const c = el("span", {className: "chip", textContent: text}); c.style.cssText = css; return c; };
  return el("div", {className: "legend"}, el("small", {textContent: "Evidenziato: "}),
    ...cats.map((c, i) => chip(c, `background:${CAT_COLORS[i % CAT_COLORS.length]}`)),
    ...(warns.length ? [chip("ancora in chiaro", "background:#e53935;color:#fff")] : []),
    el("small", {textContent: " (passa il mouse su un valore per vedere l'originale)"}));
}

function sendDialog({title, note, warnings = [], texts = [], subs = [], actions, onHide}) {
  document.querySelectorAll(".sendgate").forEach(d => d.remove());
  const warn = warnings.length
    ? el("div", {className: "gate-warn"}, el("b", {textContent: `⚠ Possibili dati non nascosti (${warnings.length})`}),
        ...warnings.map(w => el("div", {className: "gate-w"}, el("span", {className: "tag", textContent: w.tipo}), el("b", {textContent: " " + w.valore}),
          el("small", {textContent: w.contesto || ""}),
          onHide ? btn("Nascondi sempre e annulla", () => onHide(w.valore)) : "")))
    : el("p", {className: "pronto", textContent: "✔ Nessun dato riconoscibile rimasto in chiaro."});
  const dlg = el("dialog", {className: "sendgate"}, el("div", {className: "gate-box"},
    el("h3", {textContent: title}), note ? el("p", {className: "note", textContent: note}) : "", warn,
    el("b", {textContent: "Testo che uscirebbe dal PC (già anonimizzato)"}),
    legendEl(subs, warnings),
    ...texts.map(t => { const body = markedEl(t.testo, subs, warnings);
      return t.ruolo === "system" ? el("details", {className: "sec"}, el("summary", {textContent: `Istruzioni fisse all'IA (${t.testo.length} caratteri)`}), body)
        : el("div", {className: "gate-msg"}, el("small", {textContent: t.ruolo}), body); }),
    subs.length ? el("details", {className: "sec"}, el("summary", {textContent: `Cosa è stato sostituito (${subs.length}) — valori veri visibili solo qui`}),
      ...subs.map(x => el("div", {className: "pre", textContent: `${x.categoria}: ${x.vero}  →  ${x.falso}`}))) : "",
    el("div", {className: "gate-actions"}, ...actions)));
  dlg.addEventListener("cancel", ev => ev.preventDefault());  // Esc non deve chiudere senza una decisione
  document.body.append(dlg);
  dlg.showModal();  // finestra modale: sta sopra anche ai pannelli già aperti (payload, pacchetto…), che con un semplice div la coprivano
  return dlg;
}

let gateId = "";
function openGate(e) {
  gateId = e.id;
  const decide = async (action, hide, rest) => { gateId = ""; document.querySelectorAll(".sendgate").forEach(d => d.remove());
    try { await post(`/api/ai/cloud/outbox/${e.id}`, {action, hide, rest}); } catch (err) { alert(err.message); } };
  sendDialog({title: `Invio a ${e.servizio} · ${e.modello}` + (e.passo > 1 ? ` · passo ${e.passo}` : ""),
    note: (e.richiesta ? e.richiesta + " — " : "") + (e.passo > 1 ? "L'IA ha chiesto altri dati dell'analisi: questo è il testo NUOVO. " : "") + "Controlla: nulla parte finché non confermi.",
    warnings: e.avvisi, texts: e.messaggi, subs: e.sostituzioni,
    onHide: w => decide("reject", [w]),
    actions: [btn("✖ Annulla invio", () => decide("reject")), Object.assign(btn("Invia anche i prossimi passi", () => decide("approve", null, true)), {title: "Per il resto di questa richiesta chiede ancora solo se trova avvisi"}), btn("✔ Invia", () => decide("approve"), "primary")]});
}
async function pollGate() {
  if (document.hidden) return;
  try {
    const r = await api("/api/ai/cloud/outbox?light=true");
    if (r.pending.length && gateId !== r.pending[0]) openGate(await api(`/api/ai/cloud/outbox/${r.pending[0]}`));
    else if (!r.pending.length && gateId) { gateId = ""; document.querySelectorAll(".sendgate").forEach(d => d.remove()); }
  } catch {}
}
if (!window.__gatePoll) { window.__gatePoll = true; setInterval(pollGate, 1500); }

async function previewSend(text, online) {
  const r = await post("/api/ai/cloud/preview", {text});
  sendDialog({title: "Controllo della domanda", note: "Mostra solo la domanda che hai scritto. Quando la invii, al servizio arrivano anche i dati dell'analisi che l'IA cerca nei log: li vedrai nella finestra di conferma.",
    warnings: r.avvisi, texts: [{ruolo: "domanda", testo: r.anonymized}], subs: r.sostituzioni,
    actions: [btn("Chiudi", () => document.querySelectorAll(".sendgate").forEach(d => d.remove())),
      ...(online ? [btn("Invia questa domanda", () => { document.querySelectorAll(".sendgate").forEach(d => d.remove()); sendChat(text); }, "primary")] : [])]});
}

function outboxEl() {
  const list = el("div", {className: "outlist"}), top = el("div", {className: "toolbar"});
  const node = el("div", {className: "panelbody"}, top, list);
  const open = new Set();
  const render = async () => {
    if (!node.isConnected) return;
    let r;
    try { r = await api("/api/ai/cloud/outbox"); } catch { return; }
    const sig = JSON.stringify(r);
    if (sig === node.sig) return;   // niente cambiato: non toccare la lista (altrimenti lo scorrimento torna in cima)
    node.sig = sig;
    const scroller = node.closest(".zonebody"), keep = scroller ? scroller.scrollTop : 0;
    const flag = (key, text) => { const box = el("input", {type: "checkbox", checked: key === "confirm" ? r.confirm : key === "confirm_each" ? r.confirm_each : r.log_on,
      onchange: () => put("/api/ai/cloud", {[key]: box.checked}).then(render).catch(e => alert(e.message))}); return el("label", {}, box, " " + text); };
    top.replaceChildren(flag("confirm", "Chiedi conferma"), flag("confirm_each", "Ogni passo"), flag("log", "Registro"), el("span", {className: "grow"}),
      btn("Svuota", async () => { await post("/api/ai/cloud/outbox/clear", {}); render(); }));
    list.replaceChildren(...(r.pending.length ? [el("b", {textContent: "In attesa di conferma"}), ...r.pending.map(e => el("div", {className: "outrow wait"},
      el("span", {textContent: `${e.quando} · ${e.richiesta || "richiesta"}`}), btn("Apri", () => openGate(e), "primary")))] : []),
      ...(r.log_on ? [] : [el("p", {className: "note", textContent: "Registro disattivato: gli invii non vengono ricordati."})]),
      ...(r.log_on && !r.log.length ? [el("p", {className: "note", textContent: "Nessun invio finora."})] : []),
      ...r.log.map(e => {
        const row = el("div", {className: "outrow"}), head = el("div", {className: "outhead", onclick: async () => {
          if (open.has(e.id)) { open.delete(e.id); body.replaceChildren(); return; }
          open.add(e.id); await fill(); }},
          el("span", {className: `tag st-${e.stato}`, textContent: e.stato}), el("span", {textContent: ` ${e.quando} · ${e.richiesta || "richiesta"}`}),
          el("small", {textContent: ` · ${e.caratteri} car.` + (e.n_avvisi ? ` · ⚠ ${e.n_avvisi}` : "")})), body = el("div", {});
        const fill = async () => { try { const d = await api(`/api/ai/cloud/outbox/${e.id}`);
          body.replaceChildren(...(d.avvisi.length ? [el("div", {className: "gate-warn"}, ...d.avvisi.map(w => el("div", {textContent: `⚠ [${w.tipo}] ${w.valore}`})))] : []),
            legendEl(d.sostituzioni, d.avvisi),
            ...d.messaggi.map(m => el("div", {className: "gate-msg"}, el("small", {textContent: m.ruolo}), markedEl(m.testo, d.sostituzioni, d.avvisi))),
            ...(d.errore ? [el("p", {className: "warn", textContent: d.errore})] : [])); } catch (err) { body.replaceChildren(el("p", {className: "warn", textContent: err.message})); } };
        row.append(head, body);
        if (open.has(e.id)) fill();
        return row;
      }));
    if (scroller) scroller.scrollTop = keep;
  };
  node.refresh = render;
  render();
  setInterval(render, 2500);
  return node;
}


// ---------------------------------------------------------------- riferimenti cliccabili nelle risposte dell'IA
function richText(text) {
  const id = () => state.job.id;
  const known = new Set((state.findings?.items || []).map(f => f.id));
  const chip = (label, title, fn) => { const b = el("button", {type: "button", className: "refchip", textContent: label, title}); b.onclick = fn; return b; };
  const open = {
    flusso: uid => async () => { try { openFlow(await api(`/api/jobs/${id()}/flow/${encodeURIComponent(uid)}`)); } catch (e) { alert(e.message); } },
    payload: ref => () => showPayload(ref),
    pacchetto: n => () => showPacket(Number(n)),
    host: ip => () => openDossier(ip),
    problema: pid => () => { state.only = pid; state.filter = ""; state.status = "attivi"; go("Problemi"); },
  };
  const make = (kind, value) => {
    if (kind === "flusso") return [chip(`🔗 flusso ${value.slice(0, 8)}…`, `Apri i pacchetti del flusso ${value}`, open.flusso(value)),
                                   chip("📄 payload", `Leggi il payload del flusso ${value}`, open.payload(value))];
    if (kind === "payload") return [chip(`📄 payload ${value.length > 12 ? value.slice(0, 8) + "…" : value}`, `Leggi il payload di ${value}`, open.payload(value))];
    if (kind === "pacchetto") return [chip(`📦 pacchetto ${value}`, `Apri il dettaglio del pacchetto ${value}`, open.pacchetto(value))];
    if (kind === "host") return [el("a", {href: "#", className: "reflink", textContent: value, title: "Apri il dossier dell'host", onclick: e => { e.preventDefault(); open.host(value)(); }})];
    if (kind === "problema") return [chip(`⚠ ${value}`, `Apri il problema ${value}`, open.problema(value))];
    return [value];
  };
  const re = /\[\[(flusso|pacchetto|payload|host|problema):([^\]\s]{1,80})\]\]|\b([CF][A-Za-z0-9]{14,17})\b|\b(?:[Ff]rame|[Pp]acchetto)\s+(?:n\.?\s*)?(\d{1,10})\b|\b([PMY]\d{1,4})\b|\b((?:\d{1,3}\.){3}\d{1,3})\b/g;
  const out = [];
  let last = 0, m;
  while ((m = re.exec(text))) {
    let nodes = null;
    if (m[1]) nodes = make(m[1], m[2]);
    else if (m[3] && /\d/.test(m[3]) && /[a-z]/.test(m[3])) nodes = make("flusso", m[3]);
    else if (m[4]) nodes = make("pacchetto", m[4]);
    else if (m[5] && known.has(m[5])) nodes = make("problema", m[5]);
    else if (m[6] && m[6].split(".").every(o => Number(o) <= 255)) nodes = make("host", m[6]);
    if (!nodes) continue;
    if (m.index > last) out.push(text.slice(last, m.index));
    // il testo originale resta leggibile: «frame 123» e gli IP rimangono, i link si aggiungono accanto
    if (m[1]) out.push(...nodes);
    else if (m[6]) out.push(...nodes);
    else out.push(m[0], " ", ...nodes);
    last = m.index + m[0].length;
  }
  out.push(text.slice(last));
  return out;
}

// ---------------------------------------------------------------- scheda di chat
async function aiPanel(engine, cfg) {
  const id = state.job.id;
  state.aiEngine = engine;
  if (engine === "cloud" && cfg.ready && cfg.per_job && state.sessJob !== id) {
    try { await post(`/api/jobs/${id}/ai/cloud/session`, {}); state.sessJob = id; } catch (e) { /* si vede nelle impostazioni */ }
  }
  const [status, quickList, ideas, L] = await Promise.all([api(`/api/ai?engine=${engine}` + savedModel().replace("?", "&")),
    api(`/api/jobs/${id}/quick`).catch(() => []), api(`/api/jobs/${id}/suggestions`).catch(() => []), loadLayout(engine), loadChat(id, engine)]);
  const online = status.online, label = engine === "cloud" ? "IA cloud" : "IA locale";
  state.aiOnline = online;
  state.aiPicked = engine === "locale" ? (() => { try { return localStorage.getItem("model") || status.model || ""; } catch { return status.model || ""; } })() : (status.model || "");
  const history = state.chats[id + ":" + engine] ||= [];
  const avail = p => !!PANELS[p] && (!PANELS[p].cloudOnly || (engine === "cloud" && cfg.ready));

  const bar = el("div", {className: "aibar"},
    el("b", {className: online ? "pronto" : "errore", textContent: online ? `${label}: ${status.model}` : `${label} non collegata`}),
    el("small", {textContent: online ? status.endpoint : (engine === "cloud" ? status.error : `Avvia il server di LM Studio su ${status.endpoint}`)}),
    ...(online ? [] : [btn("Impostazioni", () => { state.aiTab = "Impostazioni"; draw(); })]));
  const toolbar = el("div", {className: "dockbar"},
    ...Object.keys(PANELS).filter(p => p !== "chat" && avail(p)).map(p => { const f = findPanel(L, p), on = f && f.g.active === p;
      return el("button", {className: "btn" + (on ? " on" : ""), textContent: PANELS[p].title,
        title: on ? "Clic per chiudere" : "Clic per aprire (trascina la scheda per spostarla)",
        onclick: () => { togglePanel(L, p); saveLayout(); draw(); }}); }),
    el("span", {className: "grow"}),
    btn(state.dockMax ? "⤡ Riduci" : "⤢ Ingrandisci", () => { state.dockMax = !state.dockMax; draw(); }),
    btn("▦ Disposizione", e => { const a = e.target; document.querySelectorAll(".ctxmenu").forEach(m => m.remove());
      const items = [["Pannelli a destra della chat", "destra"], ["Pannelli a sinistra della chat", "sinistra"], ["Pannelli sotto la chat", "sotto"], ["Ogni pannello in una colonna", "colonne"], ["Solo chat (chiudi i pannelli)", "solo"]];
      const m = el("div", {className: "ctxmenu"}, ...items.map(([t, n]) => el("button", {textContent: t, onclick: () => { m.remove(); presetLayout(L, n); saveLayout(); draw(); }})),
        el("button", {textContent: "Ripristina predefinita", onclick: () => { m.remove(); state.layout = state.layouts[engine] = defaultLayout(); saveLayout(); draw(); }}));
      document.body.append(m); const r = a.getBoundingClientRect(); m.style.top = `${r.bottom + 4 + scrollY}px`; m.style.left = `${Math.max(8, r.right - 260)}px`;
      setTimeout(() => document.addEventListener("click", () => m.remove(), {once: true}), 0); }));

  // chat: si ricostruisce a ogni aggiornamento, i pannelli no
  const box = el("textarea", {placeholder: "Scrivi una domanda (Invio per inviare, Maiusc+Invio per andare a capo)", value: state.draft, rows: 2,
    oninput: () => { state.draft = box.value; }, onfocus: () => { state.typing = true; }, onblur: () => { state.typing = false; },
    onkeydown: e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); const t = box.value.trim(); if (t && online && state.busy !== id) sendChat(t); } }});
  const send = btn("Invia", () => { const text = box.value.trim(); if (text) sendChat(text); }, "primary");
  send.disabled = !online || state.busy === id;
  const check = engine === "cloud" ? btn("🛡 Controlla", async () => { const t = box.value.trim(); if (!t) return alert("Scrivi prima la domanda da controllare."); try { await previewSend(t, online && state.busy !== id); } catch (e) { alert(e.message); } }) : "";
  if (check) check.title = "Mostra la domanda anonimizzata e gli eventuali dati rimasti in chiaro, senza inviare nulla";
  const infoCard = m => el("div", {className: "msg info"}, el("b", {textContent: m.title}),
    m.rows.length ? el("div", {className: "tablewrap"}, el("table", {}, el("tr", {}, ...m.columns.map(c => el("th", {textContent: c}))),
      ...m.rows.slice(0, 40).map(row => el("tr", {}, ...row.map(v => el("td", {textContent: v == null ? "" : String(v), title: v == null ? "" : String(v)})))))) : el("p", {textContent: m.note || "Nessun risultato."}),
    m.rows.length > 40 ? el("small", {textContent: `Mostrate 40 righe su ${m.rows.length}: la tabella completa è nelle pagine Rete, Host e Log Zeek.`}) : "",
    online && m.rows.length ? btn("Fai commentare all'IA", () => sendChat(`Commenta questi risultati (${m.title}), colonne: ${m.columns.join(" | ")}\n${m.rows.slice(0, 15).map(r => r.join(" | ")).join("\n")}`.slice(0, 3500)), "primary") : "");
  const userBefore = i => history.slice(0, i).reverse().find(x => x.role === "user");
  const log = el("div", {className: "chatlog"},
    ...(history.length ? [] : [el("p", {className: "note", textContent: "Nessuna domanda ancora. Scrivi qui sotto, oppure apri «Domande» e «Dati rapidi» dalla barra in alto."})]),
    ...history.map((m, i) => m.role === "info" ? infoCard(m) : el("div", {className: `msg ${m.role}`}, ...(m.role === "assistant" ? richText(m.content) : [m.content]),
      ...(m.queries?.length ? [el("details", {className: "consulted"}, el("summary", {textContent: `Consultato (${m.queries.length})` + (m.timings ? ` · ${m.timings.totale} s (modello ${m.timings.modello} s in ${m.timings.chiamate} chiamate, app ${m.timings.strumenti} s)` : "")}), el("small", {textContent: m.queries.join("; ")}))] : []),
      ...(m.role === "assistant" ? [pin("Aggiungi al fascicolo", "ia", (userBefore(i)?.content || "Risposta dell'IA").slice(0, 120), m.content, userBefore(i)?.focus || "")] : []))),
    ...(state.busy === id ? [el("div", {className: "msg", textContent: "Sto analizzando log e pacchetti…"})] : []));
  requestAnimationFrame(() => { log.scrollTop = log.scrollHeight; });
  const clear = btn("Svuota chat", () => { state.chats[id + ":" + engine] = []; saveChat(id, engine); draw(); });
  clear.disabled = !history.length || state.busy === id;
  const traceLink = (text, run, title) => el("a", {className: "btn", textContent: text, href: `/api/jobs/${id}/ai-trace?run=${run}`, title});
  const chatEl = el("div", {className: "chatpanel"}, el("div", {className: "chatbar"}, el("small", {textContent: `${history.filter(m => m.role !== "info").length} messaggi`}),
    traceLink("⬇ Traccia ultima", "ultima", "File Markdown con i dati raccolti, gli strumenti usati, i tempi e la risposta dell'ultima domanda: consegnalo a chi deve rivedere il sistema"),
    traceLink("⬇ Traccia completa", "tutte", "Le ultime 12 esecuzioni (domande e analisi IA)"), clear), log, el("div", {className: "aichat-input"}, box, check ? el("div", {className: "sendcol"}, send, check) : send));

  return [bar, dockEl(L, {job: id, engine, ideas, quick: quickList}, chatEl, avail, toolbar)];
}

// ---------------------------------------------------------------- motore IA per le altre sezioni (visibile ovunque)
async function refreshEngine(force) {
  if (state.aiDefault !== undefined && !force) return;
  try {
    const c = await api("/api/ai/cloud");
    Object.assign(state, {aiDefault: c.enabled ? "cloud" : "locale", cloudReady: c.ready, cloudModel: c.model});
  } catch { state.aiDefault ||= "locale"; }
  renderEngine();
}
const engineTag = () => state.aiDefault === "cloud" ? "☁ cloud" : "💻 locale";
const aiText = text => `${text} · ${engineTag()}`;
function renderEngine() {
  const box = document.getElementById("engine");
  if (!box) return;
  const pick = (key, label, title) => { const b = el("button", {type: "button", className: "seg" + (state.aiDefault === key ? " on" : ""), title,
    onclick: async () => {
      if (state.aiDefault === key) return;
      if (key === "cloud" && !state.cloudReady) { alert("L'IA cloud non è configurata: servono chiave API e consenso in Assistente IA → Impostazioni."); state.tab = "Assistente IA"; state.aiTab = "Impostazioni"; return draw(); }
      try { await put("/api/ai/cloud", {enabled: key === "cloud"}); } catch (e) { return alert(e.message); }
      await refreshEngine(true); draw();
    }}); b.append(ico(key === "cloud" ? "cloud" : "laptop", 15), document.createTextNode(label)); return b; };
  box.replaceChildren(el("small", {textContent: "Motore IA delle altre sezioni"}),
    el("div", {className: "segs"}, pick("locale", "Locale", "LM Studio sul tuo PC: nulla esce"),
      pick("cloud", "Cloud", state.cloudReady ? `${state.cloudModel}: i dati escono solo anonimizzati, con conferma prima di ogni invio` : "Non configurato: servono chiave API e consenso")));
  box.title = "Vale per «Spiega», «Chiedi all'IA», bozze, conclusioni sugli host… Le schede «IA locale» e «IA cloud» dell'Assistente usano sempre il proprio motore.";
}
