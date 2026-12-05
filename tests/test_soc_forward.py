"""Tests for tools/qg_soc_forward.py (standard library unittest).

    python3 -m unittest discover -s tests -p "test_*.py" -v

The fixture tests/fixtures/events_sample.jsonl is real output of the C
renderer (qg_render_events_json), so the parser is tested against what the
gateway actually emits.

SPDX-License-Identifier: MIT
"""

import hashlib
import hmac
import http.server
import io
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))

import qg_soc_forward as q  # noqa: E402

FIXTURE = os.path.join(HERE, "fixtures", "events_sample.jsonl")
DIGEST = "94455f68ae5882d8aea193dfde182f44555778b61635e89965bd23bc1664066f"


def record(**over):
    rec = {"schema": "qguard.event.v1", "kind": "recent", "ts_s": 1.5, "last_s": 1.5,
           "repeat": 1, "action": "DROP", "reason": "identity", "severity": "high",
           "ecu": 2, "can_id": 160, "pid": 900, "uid": 4004, "policy_sha256": DIGEST}
    rec.update(over)
    return rec


def line(**over):
    return json.dumps(record(**over))


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Args:
    max_queue = 100
    rotate_bytes = 0
    keep = 3
    ca_file = None
    timeout = 2.0
    allow_insecure_http = False


# ---------------------------------------------------------------------------

class TestValidation(unittest.TestCase):
    def test_fixture_from_c_renderer_is_valid(self):
        with open(FIXTURE, encoding="utf-8") as f:
            recs, invalid = q.parse_snapshot(f.read())
        self.assertEqual(invalid, 0)
        self.assertEqual(len(recs), 6)
        self.assertEqual({r["reason"] for r in recs}, {"identity", "policy", "unknown_ecu"})

    def test_valid_record(self):
        rec = q.parse_record(line())
        self.assertEqual(rec["uid"], 4004)
        self.assertIsInstance(rec["ts_s"], float)

    def test_empty_digest_allowed(self):
        q.parse_record(line(policy_sha256=""))

    def assertInvalid(self, text):
        with self.assertRaises(q.InvalidRecord):
            q.parse_record(text)

    def test_rejects_bad_records(self):
        bad = record()
        bad["extra"] = 1
        self.assertInvalid(json.dumps(bad))                               # extra key
        missing = record()
        del missing["uid"]
        self.assertInvalid(json.dumps(missing))                           # missing key
        self.assertInvalid(line(schema="qguard.event.v2"))
        self.assertInvalid(line(reason="identity\nFAKE"))                 # injection
        self.assertInvalid(line(action="ALLOW"))
        self.assertInvalid(line(severity="critical"))
        self.assertInvalid(line(kind="old"))
        self.assertInvalid(line(uid=-1))
        self.assertInvalid(line(uid=2 ** 32))
        self.assertInvalid(line(ecu=True))                                # bool is not int
        self.assertInvalid(line(repeat=0))
        self.assertInvalid(line(can_id="160"))
        self.assertInvalid(line(ts_s=-1.0))
        self.assertInvalid(line(ts_s=2.0, last_s=1.0))                    # time reversed
        self.assertInvalid(line(policy_sha256="ABC"))
        self.assertInvalid(line(policy_sha256=DIGEST.upper()))
        self.assertInvalid(line().replace("1.5,", "NaN,", 1))             # non-finite
        self.assertInvalid(line().replace("1.5,", "Infinity,", 1))
        self.assertInvalid("[1,2,3]")
        self.assertInvalid("not json")
        self.assertInvalid(line()[:-1] + " " * q.MAX_LINE + "}")          # too long

    def test_snapshot_counts_invalid_and_keeps_valid(self):
        text = line() + "\n" + "garbage\n\n" + line(ts_s=2.0, last_s=2.0) + "\n"
        recs, invalid = q.parse_snapshot(text)
        self.assertEqual((len(recs), invalid), (2, 1))


class TestDeduper(unittest.TestCase):
    def setUp(self):
        with open(FIXTURE, encoding="utf-8") as f:
            self.recs, _ = q.parse_snapshot(f.read())

    def test_first_and_ring_copy_merge(self):
        d = q.Deduper()
        out = d.process(self.recs)
        # 6 lines describe 3 events
        self.assertEqual([t for t, _, _ in out], ["event"] * 3)
        policy = [r for t, r, _ in out if r["reason"] == "policy"][0]
        self.assertEqual(policy["repeat"], 5)        # took the coalesced count
        self.assertEqual(policy["kind"], "first")    # kept the first-occurrence marker

    def test_same_snapshot_twice_forwards_nothing(self):
        d = q.Deduper()
        d.process(self.recs)
        self.assertEqual(d.process(self.recs), [])

    def test_repeat_growth_becomes_update_with_delta(self):
        d = q.Deduper()
        d.process([q.parse_record(line(repeat=3, last_s=1.6))])
        out = d.process([q.parse_record(line(repeat=10, last_s=2.0))])
        self.assertEqual(len(out), 1)
        typ, rec, delta = out[0]
        self.assertEqual((typ, delta, rec["repeat"]), ("update", 7, 10))

    def test_ring_eviction_does_not_resend(self):
        d = q.Deduper()
        d.process([q.parse_record(line(repeat=9))])
        # ring copy evicted; only the first-occurrence record (repeat 1) remains
        self.assertEqual(d.process([q.parse_record(line(kind="first"))]), [])

    def test_clock_restart_opens_new_epoch(self):
        d = q.Deduper()
        d.process([q.parse_record(line(ts_s=500.0, last_s=500.0))])
        out = d.process([q.parse_record(line(ts_s=3.0, last_s=3.0))])
        self.assertEqual([t for t, _, _ in out], ["epoch", "event"])
        self.assertEqual(d.epoch, 1)

    def test_memory_is_bounded(self):
        d = q.Deduper(max_seen=10)
        for i in range(50):
            d.process([q.parse_record(line(ts_s=float(i), last_s=float(i)))])
        self.assertEqual(len(d.seen), 10)

    def test_state_round_trip(self):
        d = q.Deduper()
        d.process(self.recs)
        d2 = q.Deduper()
        d2.load_json(json.loads(json.dumps(d.to_json())))
        self.assertEqual(d2.process(self.recs), [])


class TestEnvelope(unittest.TestCase):
    def test_envelope_fields_and_sequence(self):
        e = q.Enveloper("VIN-TEST-1", forwarder="host1")
        rec = q.parse_record(line())
        a = e.wrap("event", rec, 1, 0)
        b = e.wrap("update", rec, 4, 0)
        self.assertEqual((a["seq"], b["seq"]), (1, 2))
        self.assertEqual(a["schema"], "qguard.soc.v1")
        self.assertEqual(a["vehicle_id"], "VIN-TEST-1")
        self.assertEqual(a["severity"], "high")
        self.assertEqual(b["repeat_delta"], 4)
        self.assertTrue(a["received_at"].endswith("+00:00"))


class TestSinkQueue(unittest.TestCase):
    def test_overflow_drops_oldest_and_counts(self):
        s = q.StdoutSink(stream=io.StringIO(), max_queue=3)
        for i in range(5):
            s.enqueue({"seq": i})
        self.assertEqual([e["seq"] for e in s.queue], [2, 3, 4])
        self.assertEqual(s.dropped_overflow, 2)

    def test_backoff_then_recovery(self):
        clock = FakeClock()

        class Flaky(q.Sink):
            fails = 2
            got = []

            def deliver(self, batch):
                if self.fails:
                    self.fails -= 1
                    raise q.DeliveryError("down")
                self.got.extend(batch)

        s = Flaky(clock=clock)
        s.enqueue({"seq": 1})
        self.assertFalse(s.flush())
        self.assertFalse(s.flush())               # still backing off: no attempt
        self.assertEqual(s.failures, 1)
        clock.t += 61
        self.assertFalse(s.flush())               # second failure, longer backoff
        clock.t += 61
        self.assertTrue(s.flush())
        self.assertEqual(s.got, [{"seq": 1}])
        self.assertEqual(s.backoff, 0.0)

    def test_permanent_rejection_drops_batch(self):
        class Rejecting(q.Sink):
            def deliver(self, batch):
                raise q.DeliveryError("HTTP 400", permanent=True)

        s = Rejecting()
        s.enqueue({"seq": 1})
        self.assertTrue(s.flush())
        self.assertEqual(s.dropped_rejected, 1)


class TestFileSink(unittest.TestCase):
    def test_append_permissions_and_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "soc.jsonl")
            s = q.FileSink(path, rotate_bytes=300, keep=2)
            for i in range(10):
                s.enqueue({"seq": i, "pad": "x" * 50})
                self.assertTrue(s.flush())
            self.assertTrue(os.path.exists(path + ".1"))
            self.assertTrue(os.path.exists(path + ".2"))
            self.assertFalse(os.path.exists(path + ".3"))
            with open(path, encoding="utf-8") as f:
                last = [json.loads(x) for x in f.read().splitlines()]
            self.assertEqual(last[-1]["seq"], 9)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        srv = self.server
        body = self.rfile.read(int(self.headers["Content-Length"]))
        srv.requests.append((self.path, self.headers, body))   # case-insensitive
        code = srv.codes.pop(0) if srv.codes else 200
        self.send_response(code)
        if code in (301, 302, 307, 308):
            self.send_header("Location", "http://127.0.0.1:%d/stolen" % srv.server_port)
        self.send_header("Content-Length", "0")
        self.end_headers()


class TestHttpSink(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.srv.requests, self.srv.codes = [], []
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/ingest" % self.srv.server_port

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def sink(self, **kw):
        return q.HttpSink(self.url, allow_insecure_http=True, timeout=2.0, **kw)

    def test_refuses_plain_http_by_default(self):
        with self.assertRaises(ValueError):
            q.HttpSink(self.url)

    def test_refuses_credentials_in_url(self):
        with self.assertRaises(ValueError):
            q.HttpSink("https://user:pw@example.com/x")

    def test_batch_token_and_signature(self):
        s = self.sink(token="t0ken", hmac_key=b"k3y")
        s.enqueue({"seq": 7, "a": 1})
        s.enqueue({"seq": 8, "a": 2})
        self.assertTrue(s.flush())
        path, headers, body = self.srv.requests[0]
        self.assertEqual(path, "/ingest")
        self.assertEqual(headers["Authorization"], "Bearer t0ken")
        self.assertEqual(headers["Content-Type"], "application/x-ndjson")
        self.assertEqual(headers["X-QGuard-Batch-First-Seq"], "7")
        expect = "sha256=" + hmac.new(b"k3y", body, hashlib.sha256).hexdigest()
        self.assertEqual(headers["X-QGuard-Signature"], expect)
        self.assertEqual([json.loads(x)["seq"] for x in body.decode().splitlines()], [7, 8])

    def test_5xx_is_retried(self):
        self.srv.codes = [503]
        s = self.sink()
        s.enqueue({"seq": 1})
        self.assertFalse(s.flush())
        self.assertEqual(len(s.queue), 1)
        s.retry_at = 0
        self.assertTrue(s.flush())
        self.assertEqual(len(self.srv.requests), 2)

    def test_redirect_is_not_followed(self):
        self.srv.codes = [307]
        s = self.sink(token="secret")
        s.enqueue({"seq": 1})
        s.flush()
        self.assertEqual([p for p, _, _ in self.srv.requests], ["/ingest"])
        self.assertEqual(s.dropped_rejected, 1)

    def test_unreachable_server_is_retryable(self):
        self.tearDown()
        s = self.sink()
        s.enqueue({"seq": 1})
        self.assertFalse(s.flush())
        self.assertEqual(len(s.queue), 1)
        self.setUp()


class TestSyslogSink(unittest.TestCase):
    def test_udp_rfc5424(self):
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.bind(("127.0.0.1", 0))
        rx.settimeout(2)
        args = Args()
        s = q.make_sink("syslog+udp://127.0.0.1:%d" % rx.getsockname()[1], args)
        env = q.Enveloper("V1").wrap("event", q.parse_record(line()), 1, 0)
        s.enqueue(env)
        self.assertTrue(s.flush())
        msg = rx.recv(65535).decode()
        rx.close()
        s.close()
        self.assertTrue(msg.startswith("<162>1 "))      # local4 (20) * 8 + crit (2)
        self.assertIn(" qguard ", msg)
        self.assertEqual(json.loads(msg.split(" - ", 1)[1])["vehicle_id"], "V1")

    def test_tcp_octet_counting(self):
        lst = socket.socket()
        lst.bind(("127.0.0.1", 0))
        lst.listen(1)
        lst.settimeout(2)
        s = q.make_sink("syslog+tcp://127.0.0.1:%d" % lst.getsockname()[1], Args())
        env = q.Enveloper("V1").wrap("event", q.parse_record(line(severity="low",
                                                                  reason="unknown_ecu")), 1, 0)
        s.enqueue(env)
        self.assertTrue(s.flush())
        conn, _ = lst.accept()
        conn.settimeout(2)
        data = b""
        while b" " not in data or len(data) < int(data.split(b" ", 1)[0]) + len(data.split(b" ", 1)[0]) + 1:
            chunk = conn.recv(65535)
            if not chunk:
                break
            data += chunk
        conn.close()
        lst.close()
        s.close()
        n, msg = data.split(b" ", 1)
        self.assertEqual(int(n), len(msg))
        self.assertTrue(msg.startswith(b"<165>1 "))      # local4 * 8 + notice (5)

    def test_bad_sink_specs(self):
        for spec in ("ftp://x", "syslog+udp://host", "syslog+udp://h:99999", "file"):
            with self.assertRaises(ValueError):
                q.make_sink(spec, Args())


class TestForwarderEndToEnd(unittest.TestCase):
    def test_poll_dedupe_state_and_once(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "events.json")
            out = os.path.join(d, "soc.jsonl")
            state = os.path.join(d, "state.json")
            with open(FIXTURE, "rb") as f, open(src, "wb") as g:
                g.write(f.read())

            rc = q.main(["--source", src, "--sink", "file:" + out, "--state", state,
                         "--vehicle-id", "VIN-1", "--once"])
            self.assertEqual(rc, 0)
            # a restarted forwarder with the same state sends nothing again
            rc = q.main(["--source", src, "--sink", "file:" + out, "--state", state,
                         "--vehicle-id", "VIN-1", "--once"])
            self.assertEqual(rc, 0)
            with open(out, encoding="utf-8") as f:
                envs = [json.loads(x) for x in f.read().splitlines()]
            self.assertEqual(len(envs), 3)
            self.assertEqual([e["seq"] for e in envs], [1, 2, 3])
            self.assertTrue(all(e["vehicle_id"] == "VIN-1" for e in envs))

            # the gateway coalesces 4 more policy drops: one update, seq continues
            with open(src, encoding="utf-8") as f:
                text = f.read().replace('"last_s":0.505000,"repeat":5',
                                        '"last_s":0.509000,"repeat":9')
            with open(src, "w", encoding="utf-8") as f:
                f.write(text)
            q.main(["--source", src, "--sink", "file:" + out, "--state", state,
                    "--vehicle-id", "VIN-1", "--once"])
            with open(out, encoding="utf-8") as f:
                envs = [json.loads(x) for x in f.read().splitlines()]
            self.assertEqual(envs[-1]["type"], "update")
            self.assertEqual(envs[-1]["repeat_delta"], 4)
            self.assertEqual(envs[-1]["seq"], 4)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(state).st_mode), 0o600)

    def test_missing_source_is_not_fatal(self):
        fwd = q.Forwarder("/nonexistent/events.json", [q.StdoutSink(stream=io.StringIO())],
                          "V")
        self.assertEqual(fwd.poll(), 0)
        self.assertEqual(fwd.read_errors, 1)

    def test_cli_rejects_bad_arguments(self):
        for argv in (["--interval", "0"], ["--vehicle-id", "bad id"],
                     ["--sink", "http://example.com/x"], ["--max-queue", "0"]):
            with self.assertRaises(SystemExit):
                with open(os.devnull, "w") as null:
                    old, sys.stderr = sys.stderr, null
                    try:
                        q.main(argv + ["--once"])
                    finally:
                        sys.stderr = old


if __name__ == "__main__":
    unittest.main()
