import json, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ai
import app
import cloud
from fastapi.testclient import TestClient

SECRETS = ["192.168.10.3", "aa:bb:cc:dd:ee:01", "mario.rossi@acme-srl.it", "Segreta123", "intranet.acme-srl.local"]
TEXT = ("Host 192.168.10.3 (MAC aa:bb:cc:dd:ee:01) ha scritto a mario.rossi@acme-srl.it con password=Segreta123 "
        "verso intranet.acme-srl.local porta 445, 8.8.8.8")


class Cloud(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.real = cloud.CONFIG_FILE
        cloud.CONFIG_FILE = Path(self.tmp.name) / "ai_cloud.json"
        cloud.reset()
        cloud.update({"key": "SEGRETISSIMA-CHIAVE-1234", "consent": True, "enabled": True, "provider": "openai", "confirm": False})
        self.sent = []
        self.real_callers = dict(cloud.CALLERS)

    def tearDown(self):
        cloud.CALLERS.update(self.real_callers)
        cloud._engine = None  # niente salvataggio automatico fuori dalla cartella di prova
        cloud.CONFIG_FILE = self.real
        cloud.reset()
        self.tmp.cleanup()

    def fake(self, reply):
        def caller(cfg, messages, tools, max_tokens, temperature):
            self.sent.append(json.dumps(messages, ensure_ascii=False))
            return reply(messages) if callable(reply) else reply
        cloud.CALLERS["openai"] = caller

    def test_nothing_leaves_in_clear_and_reply_is_restored(self):
        def reply(messages):  # il "servizio" riusa i valori falsi che ha ricevuto
            fake_ip = next(w for w in messages[-1]["content"].split() if w.count(".") == 3 and w[0].isdigit())
            return {"content": f"L'host {fake_ip} è sospetto", "tool_calls": None}
        self.fake(reply)
        msg = cloud.complete([{"role": "system", "content": "Sei un analista"}, {"role": "user", "content": TEXT}])
        for secret in SECRETS:
            self.assertNotIn(secret, self.sent[0])
        self.assertIn("445", self.sent[0])  # porte e numeri restano
        self.assertIn("L'host 192.168.10.3 è sospetto", msg["content"])

    def test_tool_call_arguments_are_restored_and_results_anonymized(self):
        state = {"n": 0}

        def reply(messages):
            state["n"] += 1
            if state["n"] == 1:
                fake_ip = next(w for w in messages[-1]["content"].split() if w.count(".") == 3 and w[0].isdigit())
                return {"content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {
                    "name": "cerca_log", "arguments": json.dumps({"testo": fake_ip})}}]}
            return {"content": "ok", "tool_calls": None}
        self.fake(reply)
        history = [{"role": "user", "content": TEXT}]
        msg = cloud.complete(history)
        args = json.loads(msg["tool_calls"][0]["function"]["arguments"])
        self.assertEqual(args["testo"], "192.168.10.3")  # la funzione locale riceve il valore vero
        history += [msg, {"role": "tool", "tool_call_id": "c1", "content": json.dumps({"src": "192.168.10.3", "user": "mario.rossi@acme-srl.it"})}]
        cloud.complete(history)
        for secret in SECRETS[:3]:
            self.assertNotIn(secret, self.sent[1])  # né negli argomenti né nei risultati rimandati

    def test_same_value_same_fake(self):
        a, b = cloud.anon("IP 192.168.10.3"), cloud.anon("altro 192.168.10.3 ancora")
        fake = a.split()[1]
        self.assertIn(fake, b)
        self.assertEqual(cloud.restore(b), "altro 192.168.10.3 ancora")

    def test_fail_closed(self):
        self.fake({"content": "x", "tool_calls": None})
        real = cloud.anonymizer.Anonymizer.run
        cloud.anonymizer.Anonymizer.run = lambda *a, **k: (_ for _ in ()).throw(ValueError("boom"))
        try:
            cloud.reset()
            with self.assertRaises(cloud.CloudError):
                cloud.complete([{"role": "user", "content": TEXT}])
            self.assertEqual(self.sent, [])
        finally:
            cloud.anonymizer.Anonymizer.run = real

    def test_config_is_safe(self):
        pub = cloud.public()
        self.assertNotIn("SEGRETISSIMA", json.dumps(pub))
        self.assertEqual(pub["key_tail"], "1234")
        with self.assertRaises(cloud.CloudError):
            cloud.update({"base": "http://example.com/v1"})  # niente connessioni non cifrate
        with self.assertRaises(cloud.CloudError):
            cloud.update({"provider": "boh"})
        cloud.update({"consent": False})
        self.assertFalse(cloud.active())
        with self.assertRaises(cloud.CloudError):
            cloud.update({"enabled": True})  # senza consenso non si attiva

    def test_ai_complete_routes_to_cloud_and_light_is_ignored(self):
        self.fake({"content": "ciao", "tool_calls": None})
        self.assertFalse(ai.light())
        self.assertEqual(ai.model("qualsiasi"), "gpt-4.1-mini")
        self.assertEqual(ai.complete("x", [{"role": "user", "content": TEXT}], max_tokens=50)["content"], "ciao")
        self.assertNotIn("192.168.10.3", self.sent[0])

    def test_provider_formats(self):
        captured = {}
        real_post = cloud._post

        def fake_post(url, headers, body, key):
            captured.update(url=url, headers=headers, body=body)
            if "anthropic" in url:
                return {"content": [{"type": "text", "text": "ciao"}, {"type": "tool_use", "id": "t1", "name": "cerca_log", "input": {"testo": "x"}}]}
            return {"candidates": [{"content": {"parts": [{"text": "ciao"}, {"functionCall": {"name": "cerca_log", "args": {"testo": "x"}}, "thoughtSignature": "SIG"}]}}]}
        cloud._post = fake_post
        try:
            tools = [{"type": "function", "function": {"name": "cerca_log", "description": "d", "parameters": {
                "type": "object", "properties": {"testo": {"type": "string"}}, "additionalProperties": False}}}]
            msgs = [{"role": "system", "content": "S"}, {"role": "user", "content": "domanda"},
                    {"role": "assistant", "content": "", "tool_calls": [{"id": "a", "type": "function", "function": {"name": "cerca_log", "arguments": "{\"testo\": \"y\"}"}, "signature": "S0"}]},
                    {"role": "tool", "tool_call_id": "a", "content": "risultato"}]
            out = cloud._call_anthropic({"provider": "anthropic", "model": "m", "key": "k", "base": ""}, msgs, tools, 100, 0.2)
            self.assertEqual(captured["headers"]["x-api-key"], "k")
            self.assertEqual(captured["body"]["system"], "S")
            self.assertEqual(captured["body"]["messages"][-1]["content"][0]["type"], "tool_result")
            self.assertEqual(captured["body"]["tools"][0]["input_schema"]["type"], "object")
            self.assertEqual(out["content"], "ciao")
            self.assertEqual(json.loads(out["tool_calls"][0]["function"]["arguments"]), {"testo": "x"})
            out = cloud._call_gemini({"provider": "gemini", "model": "gemini-x", "key": "k", "base": ""}, msgs, tools, 100, 0.2)
            self.assertTrue(captured["url"].endswith("/models/gemini-x:generateContent"))
            self.assertNotIn("k", captured["url"].split("?")[-1] if "?" in captured["url"] else "")  # chiave solo nell'intestazione
            self.assertEqual(captured["headers"]["x-goog-api-key"], "k")
            decl = captured["body"]["tools"][0]["functionDeclarations"][0]
            self.assertNotIn("additionalProperties", json.dumps(decl))
            contents = captured["body"]["contents"]
            self.assertEqual(contents[1]["parts"][0]["thoughtSignature"], "S0")
            self.assertEqual(contents[2]["parts"][0]["functionResponse"]["name"], "cerca_log")
            self.assertEqual(out["tool_calls"][0]["signature"], "SIG")
        finally:
            cloud._post = real_post

    def test_endpoints(self):
        client = TestClient(app.app, base_url="http://127.0.0.1")
        head = {"x-pcap-analyzer": "1"}
        self.assertEqual(client.put("/api/ai/cloud", json={"model": "x"}).status_code, 403)
        body = client.get("/api/ai/cloud").json()
        self.assertTrue(body["active"])
        self.assertNotIn("SEGRETISSIMA", json.dumps(body))
        self.assertTrue(client.get("/api/ai").json()["cloud"])
        self.assertEqual(client.put("/api/ai/cloud", json={"base": "http://x.it"}, headers=head).status_code, 400)
        out = client.post("/api/ai/cloud/preview", json={"text": TEXT}, headers=head).json()
        self.assertNotIn("192.168.10.3", out["anonymized"])
        self.assertEqual(out["restored"], TEXT)
        self.assertEqual(client.put("/api/ai/cloud", json={"enabled": False}, headers=head).json()["active"], False)
        self.assertFalse(client.get("/api/ai").json().get("cloud"))


if __name__ == "__main__":
    unittest.main()


class Words(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.real = cloud.CONFIG_FILE
        cloud.CONFIG_FILE = Path(self.tmp.name) / "ai_cloud.json"
        cloud.reset()

    def tearDown(self):
        cloud._engine = None
        cloud.CONFIG_FILE = self.real
        cloud.reset()
        self.tmp.cleanup()

    def test_custom_words_always_anonymized_and_restored(self):
        cloud.update({"custom": "progetto-fenice\nword:Zanardi\nregex:CL-\\d{6}", "ignore": "SCADA"})
        text = "Il progetto-fenice di Zanardi usa CL-123456 nel payload; SCADA ok"
        out = cloud.anon(text)
        for secret in ("progetto-fenice", "Zanardi", "CL-123456"):
            self.assertNotIn(secret, out)
        self.assertIn("SCADA", out)
        self.assertEqual(cloud.restore(out), text)
        self.assertEqual(cloud.public()["custom"].splitlines()[0], "progetto-fenice")
        with self.assertRaises(cloud.CloudError):
            cloud.update({"custom": "x" * 30000})


class Sessions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.real = cloud.CONFIG_FILE
        cloud.CONFIG_FILE = Path(self.tmp.name) / "ai_cloud.json"
        cloud._passwords.clear()
        cloud._engine = None
        cloud._memo.clear()
        cloud.update({"key": "UNA-CHIAVE-LUNGA-1234", "consent": True, "provider": "openai"})

    def tearDown(self):
        cloud.CONFIG_FILE = self.real
        cloud._engine = None
        cloud._memo.clear()
        cloud._passwords.clear()
        self.tmp.cleanup()

    def restart(self):
        cloud.autosave()
        cloud._engine = None
        cloud._memo.clear()

    def test_same_fakes_after_restart(self):
        first = cloud.anon("host 192.168.10.3 e mario.rossi@acme-srl.it")
        cloud.autosave()
        self.restart()
        self.assertEqual(cloud.anon("host 192.168.10.3 e mario.rossi@acme-srl.it"), first)
        self.assertEqual(cloud.restore(first), "host 192.168.10.3 e mario.rossi@acme-srl.it")
        self.assertTrue((Path(self.tmp.name) / "cloud_sessions" / "predefinita.json").exists())

    def test_sessions_are_separate_and_mergeable(self):
        a = cloud.anon("IP 10.9.8.7")
        cloud.session_use("caso-b")
        b = cloud.anon("IP 10.9.8.7")
        self.assertNotEqual(a, b)  # sessione nuova: falsi nuovi
        cloud.session_use("predefinita")
        self.assertEqual(cloud.anon("IP 10.9.8.7"), a)
        cloud.session_use("caso-c")
        cloud.anon("altro 172.16.4.4")
        res = cloud.session_merge("predefinita")
        self.assertGreaterEqual(res["aggiunte"], 1)
        self.assertEqual(cloud.anon("IP 10.9.8.7"), a)
        self.assertTrue({"predefinita", "caso-b", "caso-c"} <= {x["name"] for x in cloud.sessions()})
        cloud.session_delete("caso-b")
        self.assertNotIn("caso-b", {x["name"] for x in cloud.sessions() if x["entries"]})

    def test_encrypted_session(self):
        cloud.anon("IP 192.168.55.5")
        cloud.session_save_as("riservata", "pw-segreta")
        raw = (Path(self.tmp.name) / "cloud_sessions" / "riservata.json").read_text()
        self.assertNotIn("192.168.55.5", raw)
        self.assertTrue(next(x for x in cloud.sessions() if x["name"] == "riservata")["encrypted"])
        cloud._passwords.clear()
        cloud._engine = None
        with self.assertRaises(cloud.CloudError):
            cloud.session_use("riservata", "sbagliata")
        cloud._engine = None
        cloud.session_use("riservata", "pw-segreta")
        self.assertFalse(cloud._locked)
        self.assertEqual(cloud.restore(cloud.anon("IP 192.168.55.5")).strip(), "IP 192.168.55.5")
        cloud._passwords.clear()  # riavvio senza password: bloccata, non invia nulla
        cloud._engine = None
        cloud._memo.clear()
        with self.assertRaises(cloud.CloudError):
            cloud.anon("IP 192.168.55.9")

    def test_forget_changes_fakes(self):
        a = cloud.anon("IP 10.1.2.3")
        cloud.forget()
        self.assertNotEqual(cloud.anon("IP 10.1.2.3"), a)

    def test_presets_filters_numbers_import(self):
        pub = cloud.public()
        keys = {c["key"] for g in pub["groups"] for c in g["choices"]}
        self.assertTrue({"names", "ip", "dates", "numbers", "entropy", "blobs", "placeholders", "address"} <= keys)
        cloud.update({"preset": "massima"})
        self.assertTrue(cloud.options()["dates"] and not cloud.options()["keep_known_hosts"])
        cloud.update({"preset": "minima"})
        self.assertFalse(cloud.options()["names"])
        self.assertIn("2024-03-15", cloud.anon("data 2024-03-15"))
        cloud.update({"options": {"dates": True}})
        self.assertNotIn("2024-03-15", cloud.anon("data 2024-03-15"))
        cloud.update({"num": {"mode": "keep_first", "scale_pct": 20}})
        self.assertEqual(cloud.public()["num"]["mode"], "keep_first")
        with self.assertRaises(cloud.CloudError):
            cloud.update({"preset": "boh"})
        out = cloud.import_terms("Acme\n", "nome;ruolo\nZanardi Luca;admin\nAcme;x\n", "word")
        self.assertIn("word:Zanardi Luca", out["text"])
        self.assertEqual(out["text"].splitlines().count("Acme"), 1)

    def test_tabs_choose_engine(self):
        import ai
        cloud.update({"consent": True})
        token = ai.use("cloud")
        try:
            self.assertTrue(ai.use_cloud())
            self.assertFalse(ai.light())
            ai.use("locale")
            self.assertFalse(ai.use_cloud())
        finally:
            ai._backend.reset(token)


class Layout(unittest.TestCase):
    def test_layout_is_sanitized(self):
        import app
        out = app.clean_layout({"rows": {"main": [{"tabs": ["chat", "boh", "chat"], "active": "x", "size": 99999}, {"tabs": ["ideas", "chat"]}, {"tabs": ["boh"]}],
                                         "bottom": [{"tabs": ["quick"], "active": "quick", "size": 500}], "altro": [{"tabs": ["anon"]}]},
                                "bottomH": 99999, "height": 10, "home": {"quick": "bottom", "boh": "main", "ideas": "sopra"}})
        self.assertEqual(out["rows"]["main"], [{"tabs": ["chat"], "active": "chat", "size": 400.0}, {"tabs": ["ideas"], "active": "ideas", "size": 400.0}])
        self.assertEqual(out["rows"]["bottom"], [{"tabs": ["quick"], "active": "quick", "size": 500.0}])
        self.assertEqual((out["bottomH"], out["height"], out["home"]), (240, 0, {"quick": "bottom"}))
        self.assertEqual(app.clean_layout("spazzatura")["rows"], {"main": [], "bottom": []})

    def test_every_panel_of_the_ui_is_savable(self):
        import re, app
        js = (Path(app.__file__).parent / "static" / "aiui.js").read_text(encoding="utf-8")
        ids = re.findall(r"^  (\w+): \{title:", js[js.index("const PANELS"):], re.M)
        self.assertGreaterEqual(len(ids), 6)
        out = app.clean_layout({"rows": {"main": [{"tabs": ids}]}})
        self.assertEqual(out["rows"]["main"][0]["tabs"], ids)

    def test_layout_profiles_are_separate_per_engine(self):
        import app, tempfile
        real = app.LAYOUT_FILE
        app.LAYOUT_FILE = Path(tempfile.mkdtemp()) / "ui_layout.json"
        try:
            c = TestClient(app.app, base_url="http://127.0.0.1")
            h = {"x-pcap-analyzer": "1"}
            c.put("/api/ui/layout?engine=cloud", json={"rows": {"main": [{"tabs": ["chat", "outbox"]}]}}, headers=h)
            c.put("/api/ui/layout?engine=locale", json={"rows": {"main": [{"tabs": ["chat"]}, {"tabs": ["ideas"]}]}}, headers=h)
            self.assertEqual(c.get("/api/ui/layout?engine=cloud").json()["rows"]["main"][0]["tabs"], ["chat", "outbox"])
            self.assertEqual(len(c.get("/api/ui/layout?engine=locale").json()["rows"]["main"]), 2)
            app.LAYOUT_FILE.write_text(json.dumps({"rows": {"main": [{"tabs": ["chat", "quick"]}]}}))  # vecchio file a profilo unico
            self.assertEqual(c.get("/api/ui/layout?engine=cloud").json()["rows"]["main"][0]["tabs"], ["chat", "quick"])
            self.assertEqual(c.get("/api/ui/layout?engine=locale").json()["rows"]["main"][0]["tabs"], ["chat", "quick"])
        finally:
            app.LAYOUT_FILE = real

    def test_old_layout_is_migrated(self):
        import app
        out = app.clean_layout({"zones": {"left": ["ideas"], "center": ["chat"], "right": ["quick", "analysis"], "bottom": ["anon"]},
                                "active": {"right": "analysis"}, "sizes": {"left": 300, "right": 500, "bottom": 200}})
        main = out["rows"]["main"]
        self.assertEqual([g["tabs"] for g in main], [["ideas"], ["chat"], ["quick", "analysis"]])
        self.assertEqual(main[2]["active"], "analysis")
        self.assertEqual(out["rows"]["bottom"][0]["tabs"], ["anon"])
        self.assertEqual(out["bottomH"], 200)


class Gate(unittest.TestCase):
    """Conferma prima dell'invio e registro degli invii."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.real = cloud.CONFIG_FILE
        cloud.CONFIG_FILE = Path(self.tmp.name) / "ai_cloud.json"
        cloud.reset(); cloud.clear_log()
        cloud.update({"key": "SEGRETISSIMA-CHIAVE-1234", "consent": True, "enabled": True, "provider": "openai", "custom": "Progetto Aurora"})
        self.sent = []
        self.real_callers = dict(cloud.CALLERS)
        cloud.CALLERS["openai"] = lambda cfg, m, t, mt, te: (self.sent.append(m) or {"role": "assistant", "content": "ok"})

    def tearDown(self):
        cloud.CALLERS.update(self.real_callers)
        cloud._engine = None
        cloud.CONFIG_FILE = self.real
        cloud.reset(); cloud.clear_log()
        self.tmp.cleanup()

    def run_call(self, messages):
        import threading
        out = {}
        def go():
            cloud.begin("prova")
            try:
                out["r"] = cloud.complete(messages)
            except cloud.CloudError as exc:
                out["e"] = str(exc)
        t = threading.Thread(target=go); t.start()
        return t, out

    def wait_pending(self):
        import time
        for _ in range(100):
            ids = cloud.outbox(True)["pending"]
            if ids:
                return ids[0]
            time.sleep(0.05)
        self.fail("nessuna richiesta in attesa")

    def test_nothing_is_sent_until_approved(self):
        t, out = self.run_call([{"role": "user", "content": TEXT}])
        eid = self.wait_pending()
        self.assertEqual(self.sent, [])
        entry = cloud.outbox_entry(eid)
        self.assertEqual(entry["stato"], "in attesa")
        self.assertTrue(all(x not in entry["messaggi"][0]["testo"] for x in SECRETS[:4]))
        self.assertTrue(any(s["vero"] == "192.168.10.3" for s in entry["sostituzioni"]))
        cloud.decide(eid, True); t.join(5)
        self.assertEqual(out["r"]["content"], "ok")
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(cloud.outbox()["log"][0]["stato"], "inviato")

    def test_reject_sends_nothing(self):
        t, out = self.run_call([{"role": "user", "content": TEXT}])
        cloud.decide(self.wait_pending(), False); t.join(5)
        self.assertIn("annullato", out["e"])
        self.assertEqual(self.sent, [])
        self.assertEqual(cloud.outbox()["log"][0]["stato"], "annullato")

    def test_followup_steps_pass_alone_but_warnings_ask_again(self):
        import threading
        cloud.update({"confirm_each": False})
        history = [{"role": "user", "content": "domanda su 192.168.10.3"}]
        res = {}
        def go():
            cloud.begin("catena")
            res["a"] = cloud.complete(history)
            res["b"] = cloud.complete(history + [{"role": "assistant", "content": "ok"}, {"role": "user", "content": "e poi 10.9.9.9"}])
        t = threading.Thread(target=go); t.start()
        cloud.decide(self.wait_pending(), True); t.join(5)
        self.assertEqual(len(self.sent), 2)  # il secondo passo non ha avvisi: parte da solo
        self.assertEqual(cloud.outbox()["log"][0]["stato"], "automatico")

    def test_every_step_asks_by_default_and_rest_can_be_approved(self):
        import threading
        history = [{"role": "user", "content": "domanda"}]
        def go():
            cloud.begin("catena")
            cloud.complete(history)
            cloud.complete(history + [{"role": "assistant", "content": "ok"}, {"role": "user", "content": "dati host"}])
            cloud.complete(history + [{"role": "assistant", "content": "ok"}, {"role": "user", "content": "dati host"}, {"role": "assistant", "content": "ok"}, {"role": "user", "content": "altri dati"}])
        t = threading.Thread(target=go); t.start()
        e1 = self.wait_pending()
        cloud.decide(e1, True)                           # passo 1
        import time
        e2 = None
        for _ in range(100):
            ids = [i for i in cloud.outbox(True)["pending"] if i != e1]
            if ids:
                e2 = ids[0]; break
            time.sleep(0.05)
        self.assertEqual(cloud.outbox_entry(e2)["passo"], 2)   # il secondo passo chiede di nuovo
        self.assertEqual(len(self.sent), 1)
        cloud.decide(e2, True, rest=True)                 # «invia anche i prossimi»
        t.join(5)
        self.assertEqual(len(self.sent), 3)

    def test_custom_word_left_in_clear_is_flagged_and_can_be_hidden(self):
        # una parola tua rimasta in chiaro nel testo in uscita viene segnalata
        check = cloud.check_outgoing("Il Progetto Aurora usa il server")
        self.assertTrue(any(w["tipo"] == "parola tua" for w in check["avvisi"]))
        self.assertEqual(check["esito"], "ATTENZIONE")
        t, out = self.run_call([{"role": "user", "content": "nulla di strano"}])
        eid = self.wait_pending()
        cloud.decide(eid, True, hide=["ClienteX"]); t.join(5)
        self.assertIn("annullato", out["e"])
        self.assertIn("ClienteX", cloud.load()["custom"])

    def test_confirm_off_sends_and_logs(self):
        cloud.update({"confirm": False})
        cloud.begin("x")
        cloud.complete([{"role": "user", "content": TEXT}])
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(cloud.outbox()["log"][0]["stato"], "inviato")
        cloud.update({"log": False}); cloud.clear_log()
        cloud.complete([{"role": "user", "content": TEXT}])
        self.assertEqual(cloud.outbox()["log"], [])

    def test_outbox_api(self):
        c = TestClient(app.app, base_url="http://127.0.0.1")
        self.assertEqual(c.get("/api/ai/cloud/outbox?light=true").json()["pending"], [])
        self.assertEqual(c.post("/api/ai/cloud/outbox/xx", json={"action": "approve"}).status_code, 403)
        self.assertEqual(c.post("/api/ai/cloud/outbox/xx", json={"action": "approve"}, headers={"x-pcap-analyzer": "1"}).status_code, 400)
        r = c.post("/api/ai/cloud/preview", json={"text": TEXT}, headers={"x-pcap-analyzer": "1"}).json()
        self.assertIn("esito", r)
        self.assertNotIn("192.168.10.3", r["anonymized"])


class Links(unittest.TestCase):
    def test_ttl_is_read_from_ipv4_and_ipv6(self):
        import reader
        eth = bytes(12) + b"\x08\x00"
        ip4 = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 57, 6]) + bytes(10)
        self.assertEqual(reader.ip_ttl(eth + ip4, 1), 57)
        ip6 = bytes([0x60, 0, 0, 0, 0, 0, 6, 63]) + bytes(32)
        self.assertEqual(reader.ip_ttl(bytes(12) + b"\x86\xdd" + ip6, 1), 63)
        self.assertIsNone(reader.ip_ttl(b"\x00" * 5, 1))
        self.assertIsNone(reader.ip_ttl(eth + ip4, 999))

    def test_new_tools_exist_only_when_the_app_provides_them(self):
        names = {t["function"]["name"] for t in ai.TOOLS}
        self.assertTrue({"analizza_ttl", "connessioni_host"} <= names)
        self.assertEqual({k for k in ai.TOOL_KEY.values()}, {"incidente", "cronologia", "ovunque", "ttl", "connessioni", "arp", "sequenze", "file", "yara", "catalogo", "query", "payload_l7", "cerca_payload", "cerca_livelli", "riassunto_livello", "comportamenti"})

    def test_flow_endpoint_rejects_bad_uid(self):
        c = TestClient(app.app, base_url="http://127.0.0.1")
        self.assertEqual(c.get("/api/jobs/nessuno/flow/..%2Fx").status_code, 404)


class ChatHistory(unittest.TestCase):
    def test_chat_is_saved_per_engine_and_sanitized(self):
        import tempfile
        real = app.job_dir
        tmp = Path(tempfile.mkdtemp())
        app.job_dir = lambda job_id: tmp
        try:
            c = TestClient(app.app, base_url="http://127.0.0.1")
            h = {"x-pcap-analyzer": "1"}
            msgs = [{"role": "user", "content": "ciao", "focus": "P1"}, {"role": "assistant", "content": "risposta", "queries": ["a"]},
                    {"role": "info", "title": "T", "columns": ["x"], "rows": [[1], ["a"]]}, {"role": "system", "content": "no"}, "spazzatura"]
            self.assertEqual(c.put("/api/jobs/j/chat-history?engine=cloud", json={"messages": msgs}).status_code, 403)
            self.assertEqual(c.put("/api/jobs/j/chat-history?engine=cloud", json={"messages": msgs}, headers=h).json()["saved"], 3)
            self.assertEqual(len(c.get("/api/jobs/j/chat-history?engine=cloud").json()["messages"]), 3)
            self.assertEqual(c.get("/api/jobs/j/chat-history?engine=locale").json()["messages"], [])
        finally:
            app.job_dir = real


class WebEnumeration(unittest.TestCase):
    def test_many_rejected_uris_from_one_client_are_reported(self):
        import duckdb, findings
        db = duckdb.connect()
        db.execute('CREATE TABLE zeek_http ("id.orig_h" VARCHAR, "id.resp_h" VARCHAR, uri VARCHAR, status_code INTEGER, ts DOUBLE, uid VARCHAR)')
        paths = ["/.git/HEAD", "/.ssh", "/.passwd", "/_vti_bin/shtml.dll", "/backup"] + [f"/dir{i}" for i in range(14)]
        for i, p in enumerate(paths):
            db.execute("INSERT INTO zeek_http VALUES ('192.168.10.5', '192.168.10.1', ?, 401, ?, ?)", [p, 100.0 + i, f"C{i}"])
        for i in range(30):  # un client normale: poche pagine, risposte 200
            db.execute("INSERT INTO zeek_http VALUES ('192.168.10.9', '192.168.10.1', ?, 200, ?, 'Cx')", [f"/p{i % 3}", 200.0 + i])
        found = list(findings.http_enumeration(db))
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0]["src"], found[0]["severity"], found[0]["category"]), ("192.168.10.5", "alta", "Ricognizione"))
        self.assertIn("19 URI", found[0]["title"])


class BigCaptureSpeed(unittest.TestCase):
    def test_install_many_hosts_is_fast_and_correct(self):
        import duckdb, time, settings
        db = duckdb.connect()
        db.execute('CREATE TABLE zeek_conn ("id.orig_h" VARCHAR, "id.resp_h" VARCHAR)')
        db.execute("INSERT INTO zeek_conn SELECT '192.168.10.5', '10.' || (i // 65536) || '.' || ((i // 256) % 256) || '.' || (i % 256) FROM range(150000) t(i)")
        st = settings.State(settings.defaults() if hasattr(settings, "defaults") else settings.state().data)
        t = time.time()
        st.install(db)
        self.assertLess(time.time() - t, 10)
        self.assertEqual(db.execute("SELECT count(*) FROM ipclass").fetchone()[0], 150001)
        self.assertTrue(db.execute("SELECT mine FROM ipclass WHERE ip = '192.168.10.5'").fetchone()[0])

    def test_icmp_sweep_rule(self):
        import duckdb, findings
        db = duckdb.connect()
        db.execute("CREATE TABLE packets (frame BIGINT, ts DOUBLE, src_ip VARCHAR, dst_ip VARCHAR, transport VARCHAR, icmp_type INTEGER)")
        db.execute("INSERT INTO packets SELECT i, i * 0.001, '192.168.10.5', '8.' || (i // 250) || '.1.' || (i % 250 + 1), 'icmp', 8 FROM range(300) t(i)")
        db.execute("INSERT INTO packets SELECT 1000 + i, i * 0.001, '192.168.10.9', '192.168.10.1', 'icmp', 8 FROM range(50) t(i)")
        db.execute("ATTACH ':memory:' AS pk")
        db.execute("CREATE TABLE pk.packets AS SELECT * FROM packets")
        found = list(findings.icmp_sweep(db))
        self.assertEqual([(f["src"], f["category"]) for f in found], [("192.168.10.5", "Ricognizione")])

    def test_icmp_sweep_from_zeek_only_without_packet_index(self):
        import duckdb, findings
        db = duckdb.connect()
        db.execute('CREATE TABLE zeek_conn (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, "id.orig_p" INT, "id.resp_h" VARCHAR, "id.resp_p" INT, proto VARCHAR, conn_state VARCHAR)')
        db.execute("INSERT INTO zeek_conn SELECT i, 'C' || i, '192.168.10.5', 8, '9.' || (i // 250) || '.0.' || (i % 250 + 1), 0, 'icmp', 'OTH' FROM range(400) t(i)")
        found = findings.detect(db)["items"]
        self.assertEqual([(f["category"], f["src"]) for f in found], [("Ricognizione", "192.168.10.5")])


class FrontendNames(unittest.TestCase):
    def test_no_duplicate_global_names(self):
        """app.js, aiui.js e layers.js sono script classici: una funzione con lo stesso nome ne sovrascrive un'altra (è successo con rulesCard)."""
        import re
        seen = {}
        for f in ("app.js", "aiui.js", "layers.js", "behaviors.js", "attackmap.js", "anomalyui.js", "hub.js"):
            src = (Path(__file__).resolve().parent.parent / "static" / f).read_text(encoding="utf-8")
            for m in re.finditer(r"^(?:async\s+)?function\s+([A-Za-z0-9_$]+)|^(?:const|let|var)\s+([A-Za-z0-9_$]+)\s*=", src, re.M):
                seen.setdefault(m.group(1) or m.group(2), []).append(f)
        self.assertEqual({k: v for k, v in seen.items() if len(v) > 1}, {})
