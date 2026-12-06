import subprocess, sys, tempfile, time, unittest
from pathlib import Path

import duckdb
from scapy.all import (ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Dot1Q, Ether, IPv6,
                       IPv6ExtHdrHopByHop, wrpcap, wrpcapng)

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

    def tearDown(self):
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
        self.assertEqual(found["counts"], {"critica": 1, "alta": 3, "media": 2, "bassa": 1}, found["items"])
        self.assertNotIn("segreto", str(ai.safe_rows(logs["ftp"])))
        return found

    def test_report_and_ai(self):
        import report
        found = self.check_findings()
        def fake(path, payload=None, timeout=0):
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
            self.assertIn("Dst Port: 443", client.get(url + "/packets/4").json()["text"])
            self.assertEqual(client.get(url + "/packets?ip=boh").status_code, 400)
            self.assertEqual(client.get(url + "/findings").json()["skipped"], [])
            self.assertEqual(client.get(url + "/payload?ref=A").json()[0]["uid"], "A")
            self.assertEqual(client.get(url + "/overview").json()["timeline"]["values"][0], 1)
            self.assertTrue(client.get(url + "/report").content.startswith(b"%PDF"))
            self.assertEqual(client.get(url + "/report?with_ai=true").status_code, 409)
            self.assertEqual(client.post(url + "/chat", json={"messages": []}).status_code, 403)
            self.assertEqual(client.delete(url, headers=head).status_code, 200)
        finally:
            engine.run_zeek, app.DATA = real_zeek, real_data


if __name__ == "__main__":
    unittest.main()
