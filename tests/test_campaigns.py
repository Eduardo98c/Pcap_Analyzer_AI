import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import campaigns  # noqa: E402

T = 1_700_000_000.0


def node(ip, role="coinvolto", zone="mio", cluster=None):
    return {"id": ip, "role": role, "zone": zone, "cluster": cluster}


def edge(a, b, kind, phase, t, sev="media", last=None):
    return {"source": a, "target": b, "kind": kind, "origin": "regola", "phase": phase, "severity": sev, "first": t, "last": last if last is not None else t + 60,
            "count": 1, "refs": ["P1"], "hypothesis": False}


class Camp(unittest.TestCase):
    def data(self):
        nodes = [node("172.16.0.1", "attaccante", "esterno"), node("172.16.0.2", "attaccante", "esterno"), node("203.0.113.9", "attaccante", "esterno"),
                 node("192.168.10.50", "bersaglio"), node("192.168.10.5"), node("192.168.10.8"), node("198.51.100.7", "coinvolto", "esterno")]
        edges = [edge("172.16.0.1", "192.168.10.50", "Scansione di porte", "Ricognizione", T),
                 edge("172.16.0.2", "192.168.10.50", "DDoS", "Impatto", T + 900),
                 edge("203.0.113.9", "192.168.10.8", "Scansione", "Ricognizione", T + 99999)]
        return {"nodes": nodes, "edges": edges}

    def test_shared_victim_same_period_links_and_gives_reason(self):
        r = campaigns.build(self.data())
        by = {frozenset(c["attackers"]): c for c in r["campaigns"]}
        c = by[frozenset(("172.16.0.1", "172.16.0.2"))]
        self.assertTrue(any(l["kind"] == "vittima_comune" and "192.168.10.50" in l["reason"] and "172.16.0.2" in l["hosts"] for l in c["links"]))
        self.assertEqual(c["victims"], ["192.168.10.50"])
        self.assertEqual(c["phases"], ["Ricognizione", "Impatto"])  # ordine di tempo
        self.assertEqual([x["phase"] for x in c["steps"]], ["Ricognizione", "Impatto"])
        self.assertEqual(c["steps"][1]["sources"], ["172.16.0.2"])
        self.assertEqual((c["steps"][1]["first"], c["steps"][1]["n"]), (T + 900, 1))
        self.assertIn(frozenset(("203.0.113.9",)), by)  # l'altro attaccante resta da solo
        self.assertTrue(by[frozenset(("203.0.113.9",))]["isolated"])
        self.assertEqual(r["of"]["172.16.0.1"], r["of"]["172.16.0.2"])
        self.assertNotEqual(r["of"]["172.16.0.1"], r["of"]["203.0.113.9"])

    def test_same_victim_far_apart_is_not_enough_alone(self):
        d = self.data()
        d["edges"][1]["first"] = T + 10 * 86400
        d["edges"][1]["last"] = T + 10 * 86400 + 60
        r = campaigns.build(d)
        self.assertNotEqual(r["of"]["172.16.0.1"], r["of"]["172.16.0.2"])

    def test_weak_evidence_alone_does_not_link(self):
        cl = {"id": "c0", "label": "Attaccante: scansione"}
        d = {"nodes": [node("1.1.1.1", "attaccante", "esterno", cl), node("2.2.2.2", "attaccante", "esterno", cl), node("10.0.0.1"), node("10.0.0.2")],
             "edges": [edge("1.1.1.1", "10.0.0.1", "Scan", "Ricognizione", T), edge("2.2.2.2", "10.0.0.2", "Scan", "Ricognizione", T)]}
        r = campaigns.build(d)
        self.assertEqual(len(r["campaigns"]), 2)

    def test_two_different_evidences_link(self):
        cl = {"id": "c0", "label": "Attaccante: scansione"}
        d = {"nodes": [node("1.1.1.1", "attaccante", "esterno", cl), node("2.2.2.2", "attaccante", "esterno", cl), node("10.0.0.1")],
             "edges": [edge("1.1.1.1", "10.0.0.1", "Scan", "Ricognizione", T), edge("2.2.2.2", "10.0.0.1", "Scan", "Ricognizione", T + 5 * 86400)]}
        r = campaigns.build(d)  # stessa vittima ma lontana (media) + stesso comportamento (debole) = due prove diverse
        self.assertEqual(len(r["campaigns"]), 1)
        self.assertEqual({l["kind"] for l in r["campaigns"][0]["links"]}, {"vittima_comune_lontana", "stesso_comportamento"})

    def test_pivot_victim_becomes_member(self):
        d = {"nodes": [node("9.9.9.9", "attaccante", "esterno"), node("10.0.0.5"), node("10.0.0.9")],
             "edges": [edge("9.9.9.9", "10.0.0.5", "Forza bruta SSH", "Accesso", T),
                       edge("10.0.0.5", "10.0.0.9", "Scansione di porte", "Ricognizione", T + 600)]}
        r = campaigns.build(d)
        self.assertEqual(len(r["campaigns"]), 1)
        c = r["campaigns"][0]
        self.assertEqual(c["pivots"], ["10.0.0.5"])
        self.assertIn("10.0.0.9", c["victims"])
        self.assertTrue(any(l["kind"] == "pivot" for l in c["links"]))

    def test_c2_shared_external_destination(self):
        d = {"nodes": [node("192.168.10.15", "sospetto"), node("192.168.10.14", "sospetto"), node("205.174.165.73", "coinvolto", "esterno")],
             "edges": [edge("192.168.10.15", "205.174.165.73", "Traffico periodico", "Controllo e dati", T, last=T + 5000),
                       edge("192.168.10.14", "205.174.165.73", "Traffico periodico", "Controllo e dati", T + 100, last=T + 5000)]}
        c = campaigns.build(d)["campaigns"][0]
        self.assertEqual(len(c["attackers"]), 2)
        self.assertTrue(any(l["kind"] == "infrastruttura" for l in c["links"]))

    def test_hypotheses_and_empty(self):
        d = self.data()
        for e in d["edges"]:
            e["hypothesis"] = True
        self.assertEqual(campaigns.build(d)["campaigns"], [])
        self.assertEqual(campaigns.build({"nodes": [], "edges": []})["campaigns"], [])

    def test_undated_makes_no_time_claims(self):
        d = self.data()
        for e in d["edges"]:
            e["first"] = e["last"] = None
        r = campaigns.build(d)
        self.assertNotEqual(r["of"]["172.16.0.1"], r["of"]["172.16.0.2"])  # senza orari non si afferma la contemporaneità
        self.assertFalse(r["campaigns"][0]["dated"])

    def test_text_for_ai(self):
        t = campaigns.all_text(campaigns.build(self.data()))
        self.assertIn("CAMPAGNE D'ATTACCO", t)
        self.assertIn("192.168.10.50", t)

    def test_many_attackers_one_victim_is_fast_and_grouped(self):
        import time
        n = 3000
        d = {"nodes": [node(f"45.{i // 250}.{i % 250}.1", "attaccante", "esterno") for i in range(n)] + [node("10.0.0.1")],
             "edges": [edge(f"45.{i // 250}.{i % 250}.1", "10.0.0.1", "SYN flood", "Impatto", T + i) for i in range(n)]}
        t0 = time.time()
        r = campaigns.build(d)
        self.assertLess(time.time() - t0, 5)
        self.assertEqual(len(r["campaigns"]), 1)
        c = r["campaigns"][0]
        self.assertEqual(len(c["attackers"]), n)
        self.assertLessEqual(len(c["links"]), 2)  # un solo collegamento riassuntivo, non migliaia di coppie
        self.assertIn("e altri", c["links"][0]["reason"])

    def test_briefing_recognizes_campaign_questions(self):
        import briefing
        for q in ("Ricostruisci le fasi dell'attacco", "quali attaccanti sono collegati tra loro?", "c'è stato movimento laterale?", "descrivi la campagna K1"):
            self.assertTrue(briefing.CAMPAIGN_RE.search(q), q)
        self.assertFalse(briefing.CAMPAIGN_RE.search("che porte ha aperto 10.0.0.5?"))
        self.assertTrue(briefing.intents("collegamenti tra attaccanti")["campagne"])


class Hypo(unittest.TestCase):
    ANS = ("10.0.0.5 -> 10.0.0.9 | host forse compromesso | riceve forza bruta SSH e poi scansiona | media\n"
           "10.0.0.5 → 203.0.113.99 | C2 inventato | non c'è nei dati | alta\n"
           "1.1.1.1 -> 10.0.0.9 | già noto | già mostrato | alta\n"
           "testo libero che non è una riga\n"
           "10.0.0.5 -> 10.0.0.5 | stesso host | no | bassa\n"
           "10.0.0.9 -> 10.0.0.5 | host forse compromesso | riceve forza bruta SSH e poi scansiona | media\n")

    def test_parse_validates_ips_and_known_pairs(self):
        import hypo
        r = hypo.parse(self.ANS, {"10.0.0.5", "10.0.0.9", "1.1.1.1"}, {("1.1.1.1", "10.0.0.9")})
        self.assertEqual([(h["src"], h["dst"], h["confidence"]) for h in r["hypotheses"]],
                         [("10.0.0.5", "10.0.0.9", "media"), ("1.1.1.1", "10.0.0.9", "alta"), ("10.0.0.9", "10.0.0.5", "media")])  # la coppia già nota si tiene: è una lettura
        self.assertEqual(len(r["invented"]), 1)
        self.assertEqual(r["already_shown"], 1)
        self.assertEqual(r["parsed"], 5)  # righe nel formato giusto (anche se poi scartate): serve a non dire «formato sbagliato» quando il formato era giusto

    def test_all_known_pairs_is_not_a_format_error(self):
        import hypo
        r = hypo.parse("1.1.1.1 -> 10.0.0.9 | già noto | già mostrato | alta\n", {"1.1.1.1", "10.0.0.9"}, {("1.1.1.1", "10.0.0.9")})
        self.assertEqual((len(r["hypotheses"]), r["already_shown"], r["parsed"]), (1, 1, 1))
        self.assertTrue(r["hypotheses"][0]["on_rule_edge"])
        self.assertEqual(hypo.parse("Ecco le ipotesi: nessuna riga", set(), set())["parsed"], 0)

    def test_tolerates_missing_fields_and_markdown(self):
        """Risposta reale con 3 campi (senza confidenza) e varianti che i modelli piccoli producono: elenchi, grassetto, tabella, confidenza in inglese."""
        import hypo
        ips = {"192.168.2.166", "192.168.88.60", "10.0.0.1"}
        cases = {"192.168.2.166 -> 192.168.88.60 | Comando Modbus di scrittura | 2 comandi di scrittura Modbus registrati su 192.168.88.60": ("media", False),
                 "1. **192.168.2.166 → 192.168.88.60** | Scrittura Modbus | 2 comandi | Alta.": ("alta", True),
                 "- `192.168.2.166 -> 192.168.88.60`: possibile C2": ("media", False),
                 "| 192.168.2.166 -> 10.0.0.1 | cosa fa | perché | High |": ("alta", True)}
        for line, (conf, stated) in cases.items():
            r = hypo.parse(line, ips, set())
            self.assertEqual(len(r["hypotheses"]), 1, line)
            self.assertEqual((r["hypotheses"][0]["confidence"], r["hypotheses"][0]["confidence_stated"]), (conf, stated), line)
        self.assertEqual(hypo.parse("Ecco le ipotesi:\n192.168.2.166 -> 10.0.0.1", ips, set())["parsed"], 0)  # senza descrizione non è un'ipotesi
        self.assertEqual(hypo.parse("192.168.2.166 -> 192.168.88.60 | x | y | alta", ips, set())["parsed"], 0)  # «cosa» troppo corto

    def test_real_qwen_answer_is_accepted(self):
        """Risposta reale di qwen3-4b (righe con spazi finali, coppie già mostrate dalle regole): tutte e 6 diventano ipotesi."""
        import hypo
        ans = "\n".join(f"{a} -> 192.168.10.50 | Comando e controllo sospetto | Scansione di porte e forza bruta con alta attività | alta  " for a in
                        ("172.16.0.1", "192.168.10.14", "192.168.10.15", "192.168.10.12", "192.168.10.8", "192.168.10.5"))
        ips = {"172.16.0.1", "192.168.10.50", "192.168.10.14", "192.168.10.15", "192.168.10.12", "192.168.10.8", "192.168.10.5"}
        r = hypo.parse(ans, ips, {(a, "192.168.10.50") for a in ips - {"192.168.10.50"}})
        self.assertEqual((len(r["hypotheses"]), r["parsed"], r["already_shown"]), (6, 6, 6))

    def test_evidence_edges_have_no_wall_clock_time(self):
        import attackmap
        case = {"roles": {}, "phases": [], "clusters": [], "actors": [], "evidence": [{"id": "e1", "kind": "ia", "title": "ipotesi", "text": "t", "ips": ["10.0.0.5", "10.0.0.9"], "ts": 1_800_000_000}]}
        try:
            d = attackmap.build([], case, None, None)
        except Exception as exc:  # il modello minimo può non bastare: il test deve dirlo, non passare a vuoto
            self.fail(f"build non accetta il caso minimo: {exc!r}")
        e = [x for x in d["edges"] if x["origin"] == "ia"]
        self.assertEqual(len(e), 1)
        self.assertTrue(e[0]["hypothesis"])
        self.assertIsNone(e[0]["first"])
        self.assertIsNone(d["tmin"])  # il tempo di salvataggio non allarga l'asse del tempo

    def test_hypothesis_gets_derived_time_and_support(self):
        import attackmap
        items = [{"id": "P1", "title": "Scansione TCP SYN", "severity": "media", "src": "10.0.0.5", "dst": "10.0.0.9", "first": 1_700_000_100.0, "last": 1_700_000_200.0, "category": "scan"},
                 {"id": "P2", "title": "Forza bruta SSH", "severity": "alta", "src": "10.0.0.9", "dst": "10.0.0.7", "first": 1_700_000_500.0, "last": 1_700_000_600.0, "category": "brute"}]
        case = {"roles": {}, "phases": [], "clusters": [], "actors": [], "evidence": [
            {"id": "e1", "kind": "ia", "title": "host forse compromesso (media)", "text": "riceve scansioni e poi attacca\nIpotesi dell'IA, non confermata.", "ips": ["10.0.0.5", "10.0.0.9"], "ts": 1_800_000_000},
            {"id": "e2", "kind": "ia", "title": "pivot (alta)", "text": "motivo", "ips": ["10.0.0.5", "10.0.0.7"], "ts": 1_800_000_000},
            {"id": "e3", "kind": "ia", "title": "senza dati (bassa)", "text": "m", "ips": ["8.8.8.8", "9.9.9.9"], "ts": 1_800_000_000}]}
        try:
            d = attackmap.build(items, case, None, None)
        except KeyError as exc:  # il modello dei problemi minimo può chiedere altri campi: non nascondere il motivo
            self.fail(f"build: {exc!r}")
        h = {x["id"]: x for x in d["hypotheses"]}
        self.assertEqual((h["e1"]["first"], h["e1"]["last"]), (1_700_000_100.0, 1_700_000_200.0))  # dalla freccia delle regole tra i due host
        self.assertEqual(h["e1"]["what"], "host forse compromesso")
        self.assertEqual((h["e1"]["confidence"], h["e1"]["why"]), ("media", "riceve scansioni e poi attacca"))
        self.assertEqual([f["id"] for f in h["e1"]["support"]][0], "P2")  # prima i problemi più gravi sui due host
        self.assertEqual(h["e2"]["first"], 1_700_000_500.0)  # nessuna freccia tra i due: da quando sono attivi entrambi
        self.assertIsNone(h["e3"]["first"])  # nessuna attività nota: niente orario inventato
        self.assertLess(d["tmax"], 1_700_001_000)  # l'ora di salvataggio (2027) non entra nell'asse del tempo


if __name__ == "__main__":
    unittest.main()
