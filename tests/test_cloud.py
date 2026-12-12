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
        cloud.update({"key": "SEGRETISSIMA-CHIAVE-1234", "consent": True, "enabled": True, "provider": "openai"})
        self.sent = []
        self.real_callers = dict(cloud.CALLERS)

    def tearDown(self):
        cloud.CALLERS.update(self.real_callers)
        cloud.CONFIG_FILE = self.real
        cloud.reset()
        ai.apply_backend()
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
        ai.apply_backend()
        self.assertFalse(ai.LIGHT)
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
