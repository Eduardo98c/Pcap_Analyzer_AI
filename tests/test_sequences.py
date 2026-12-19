import unittest

import behaviors


def ep(actor, pattern, start, end=None, packets=100):
    return {"actor": actor, "pattern": pattern, "start": start, "end": end or start + 10, "packets": packets, "peak": packets, "peers": []}


PATS = [{"id": i, "title": t} for i, t in (("syn_burst", "Raffica di SYN"), ("port_scan", "Scansione di porte"), ("dns_burst", "Raffica DNS"))]


class Seq(unittest.TestCase):
    def test_same_sequence_on_two_hosts_and_repeated(self):
        eps = [ep("10.0.0.1", "syn_burst", 0), ep("10.0.0.1", "syn_burst", 20), ep("10.0.0.1", "port_scan", 60), ep("10.0.0.1", "dns_burst", 100),
               ep("10.0.0.2", "syn_burst", 5000), ep("10.0.0.2", "port_scan", 5050), ep("10.0.0.2", "dns_burst", 5100),
               ep("10.0.0.1", "syn_burst", 9000), ep("10.0.0.1", "port_scan", 9040)]
        out = behaviors.find_sequences(eps, PATS)
        top = out["sequences"][0]
        self.assertEqual(top["formula"], "S → P → D")
        self.assertEqual(top["count"], 2)
        self.assertEqual(top["hosts"], ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(top["id"], behaviors.sequence_id("S → P → D"))  # il codice dipende solo dalla formula
        self.assertEqual(out["strings"]["10.0.0.2"], "S → P → D")
        self.assertTrue(out["strings"]["10.0.0.1"].startswith("S×2 → P → D"))
        self.assertEqual(out["alphabet"]["S"]["title"], "Raffica di SYN")

    def test_long_pause_breaks_the_chain_and_single_runs_are_not_sequences(self):
        eps = [ep("a", "syn_burst", 0), ep("a", "port_scan", 5000)]
        self.assertEqual(behaviors.find_sequences(eps, PATS)["sequences"], [])

    def test_unusual_transition_is_flagged_and_rotations_are_merged(self):
        eps = []
        t = 0
        for h in range(12):  # 12 host con il ciclo normale S -> P -> D ripetuto: S->P, P->D, D->S sono «normali»
            for k in range(4):
                for pat in ("syn_burst", "port_scan", "dns_burst"):
                    eps.append(ep(f"10.1.0.{h}", pat, t, t + 5)); t += 20
        eps += [ep("10.9.9.9", "syn_burst", t), ep("10.9.9.9", "dns_burst", t + 40)]  # S -> D avviene quasi mai
        out = behaviors.find_sequences(eps, PATS)
        kinds = {q["formula"]: q["kind"] for q in out["sequences"]}
        self.assertEqual(kinds.get("S → D"), "insolita", kinds)
        odd = next(q for q in out["sequences"] if q["formula"] == "S → D")
        self.assertIn("solo nel", odd["why"])
        self.assertEqual(odd["hosts"], ["10.9.9.9"])
        usual = [q for q in out["sequences"] if q["kind"] == "ricorrente"]
        loops = {tuple(sorted(q["steps"])) for q in usual if len(q["steps"]) == 3}
        self.assertLessEqual(len([q for q in usual if len(q["steps"]) == 3]), 1)  # S P D, P D S, D S P: un solo ciclo
        self.assertTrue(all(q["story"] for q in out["sequences"]))
        self.assertTrue(loops <= {("D", "P", "S")})
        self.assertTrue(all(len(q["steps"]) <= 3 for q in usual), [q["formula"] for q in usual])  # niente «D S P D S» (il ciclo ripetuto)


if __name__ == "__main__":
    unittest.main()
