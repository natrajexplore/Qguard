#!/usr/bin/env python3
"""qg_soc_forward - ship QGuard security events to a vehicle SOC.

Polls /dev/qguard/events.json (JSON Lines, schema qguard.event.v1), validates
every record strictly, removes duplicates across polls, wraps each event in a
signed-for-transport envelope (schema qguard.soc.v1) and delivers it to one or
more sinks:

    stdout                      JSON Lines on standard output
    file:/var/log/qguard.jsonl  append-only file, mode 0600, size rotation
    https://soc.example/ingest  HTTPS POST of NDJSON batches
    syslog+udp://host:514       RFC 5424 syslog over UDP
    syslog+tcp://host:6514      RFC 5424 syslog over TCP (RFC 6587 framing)

The forwarder sits beside the gateway, never in the frame path: it only reads
the gateway's telemetry file, so a slow or unreachable SOC cannot delay a
single CAN frame.

Security properties
  * Input is validated against the exact schema (key set, types, ranges,
    fixed tokens); anything else is counted and dropped, never forwarded.
  * Secrets come from the environment only (QG_SOC_TOKEN, QG_SOC_HMAC_KEY),
    never from the command line (visible in the process list) and are never
    logged.
  * HTTPS with certificate verification is the default; plain http:// is
    refused unless --allow-insecure-http is given (for lab use).
  * HTTP redirects are not followed, so a token cannot leak to another host.
  * Each HTTP batch carries an HMAC-SHA256 signature when QG_SOC_HMAC_KEY is set.
  * Per-sink bounded queues with exponential backoff: an unreachable SOC costs
    bounded memory, and overflow is counted, not silent.
  * State and log files are created with mode 0600 and written atomically.

Standard library only; Python 3.8 or newer.

SPDX-License-Identifier: MIT
"""

import argparse
import collections
import datetime
import hashlib
import hmac
import json
import math
import os
import random
import re
import signal
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

__version__ = "1.0.0"

EVENT_SCHEMA = "qguard.event.v1"
SOC_SCHEMA = "qguard.soc.v1"

MAX_LINE = 1024            # a valid record is ~300 bytes
MAX_READ = 256 * 1024      # the gateway renders at most 32 KiB
MAX_SEEN = 4096            # dedupe memory (the gateway keeps 64 + 9 events)

REASONS = frozenset(["ok", "unknown_ecu", "identity", "policy", "malformed",
                     "rate", "dup_producer", "timing", "payload"])
ACTIONS = frozenset(["FWD", "ALERT", "DROP"])
SEVERITIES = frozenset(["high", "medium", "low"])
KINDS = frozenset(["recent", "first"])
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")

# key -> (type, minimum, maximum)
_INT_FIELDS = {
    "repeat": (1, 2 ** 32 - 1),
    "ecu": (0, 0xFFFF),
    "can_id": (0, 0xFFFF),
    "pid": (0, 2 ** 32 - 1),
    "uid": (0, 2 ** 32 - 1),
}
_FIELDS = frozenset(["schema", "kind", "ts_s", "last_s", "repeat", "action",
                     "reason", "severity", "ecu", "can_id", "pid", "uid",
                     "policy_sha256"])

# RFC 5424 severities
_SYSLOG_SEVERITY = {"high": 2, "medium": 4, "low": 5}   # crit, warning, notice


class InvalidRecord(ValueError):
    """A line that is not a valid qguard.event.v1 record."""


def log(msg):
    sys.stderr.write("qg_soc_forward: %s\n" % msg)
    sys.stderr.flush()


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


# --------------------------------------------------------------------------
# Parsing and validation
# --------------------------------------------------------------------------

def _reject_constant(name):
    raise InvalidRecord("non-finite number %s" % name)


def parse_record(line):
    """Parse and strictly validate one JSON line. Returns a dict."""
    if len(line) > MAX_LINE:
        raise InvalidRecord("line too long (%d bytes)" % len(line))
    try:
        rec = json.loads(line, parse_constant=_reject_constant)
    except InvalidRecord:
        raise
    except ValueError as exc:
        raise InvalidRecord("not JSON: %s" % exc)
    if not isinstance(rec, dict):
        raise InvalidRecord("not an object")
    keys = set(rec)
    if keys != _FIELDS:
        missing, extra = sorted(_FIELDS - keys), sorted(keys - _FIELDS)
        raise InvalidRecord("bad key set (missing %s, extra %s)" % (missing, extra))
    if rec["schema"] != EVENT_SCHEMA:
        raise InvalidRecord("unsupported schema %r" % (rec["schema"],))
    for name, allowed in (("kind", KINDS), ("action", ACTIONS),
                          ("reason", REASONS), ("severity", SEVERITIES)):
        if not isinstance(rec[name], str) or rec[name] not in allowed:
            raise InvalidRecord("bad %s" % name)
    for name, (lo, hi) in _INT_FIELDS.items():
        v = rec[name]
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            raise InvalidRecord("bad %s" % name)
    for name in ("ts_s", "last_s"):
        v = rec[name]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or \
                not math.isfinite(v) or v < 0:
            raise InvalidRecord("bad %s" % name)
        rec[name] = float(v)
    if rec["last_s"] < rec["ts_s"]:
        raise InvalidRecord("last_s before ts_s")
    digest = rec["policy_sha256"]
    if not isinstance(digest, str) or (digest and not _HEX64.match(digest)):
        raise InvalidRecord("bad policy_sha256")
    return rec


def parse_snapshot(text):
    """Split a snapshot into (valid records, number of invalid lines)."""
    records, invalid = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            records.append(parse_record(line))
        except InvalidRecord as exc:
            invalid += 1
            log("dropped invalid record: %s" % exc)
    return records, invalid


def event_key(rec):
    """Identity of an event across polls.

    `kind`, `repeat` and `last_s` are left out on purpose: the first-occurrence
    record and its ring copy describe the same event, and coalescing changes
    the repeat count and last_s of an event that is still the same event.
    """
    return "%.6f|%s|%s|%d|%d|%d|%d" % (rec["ts_s"], rec["action"], rec["reason"],
                                       rec["ecu"], rec["can_id"], rec["pid"], rec["uid"])


# --------------------------------------------------------------------------
# Deduplication state
# --------------------------------------------------------------------------

class Deduper:
    """Turns successive snapshots into new events and repeat updates."""

    def __init__(self, max_seen=MAX_SEEN):
        self.max_seen = max_seen
        self.seen = collections.OrderedDict()   # key -> highest repeat sent
        self.high_water = 0.0                   # latest last_s seen
        self.epoch = 0                          # bumps when the gateway clock restarts

    def process(self, records):
        """Return a list of (type, record, repeat_delta) to forward."""
        out = []
        if records:
            newest = max(r["last_s"] for r in records)
            # every timestamp went backwards: the target rebooted (monotonic
            # clock restarted), so old keys are meaningless
            if self.seen and newest + 1.0 < self.high_water:
                log("gateway clock restarted (%.3f s < %.3f s); new epoch"
                    % (newest, self.high_water))
                self.seen.clear()
                self.high_water = 0.0
                self.epoch += 1
                out.append(("epoch", None, 0))
        # merge records that describe the same event (first + ring copy)
        merged = collections.OrderedDict()
        for rec in sorted(records, key=lambda r: (r["ts_s"], r["kind"] != "first")):
            k = event_key(rec)
            if k not in merged or rec["repeat"] > merged[k]["repeat"]:
                if k in merged and merged[k]["kind"] == "first":
                    rec = dict(rec, kind="first")   # keep the "first" marker
                merged[k] = rec
        for k, rec in merged.items():
            self.high_water = max(self.high_water, rec["last_s"])
            prev = self.seen.get(k)
            if prev is None:
                out.append(("event", rec, rec["repeat"]))
            elif rec["repeat"] > prev:
                out.append(("update", rec, rec["repeat"] - prev))
            else:
                continue
            self.seen[k] = rec["repeat"] if prev is None else max(prev, rec["repeat"])
            self.seen.move_to_end(k)
        while len(self.seen) > self.max_seen:
            self.seen.popitem(last=False)
        return out

    def to_json(self):
        return {"seen": list(self.seen.items()), "high_water": self.high_water,
                "epoch": self.epoch}

    def load_json(self, data):
        seen = data.get("seen", [])
        self.seen = collections.OrderedDict(
            (str(k), int(v)) for k, v in seen[-self.max_seen:])
        self.high_water = float(data.get("high_water", 0.0))
        self.epoch = int(data.get("epoch", 0))


def write_private_atomic(path, data):
    """Write bytes to path atomically with mode 0600."""
    tmp = "%s.tmp.%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# --------------------------------------------------------------------------
# Envelope
# --------------------------------------------------------------------------

class Enveloper:
    def __init__(self, vehicle_id, forwarder=None):
        self.vehicle_id = vehicle_id
        self.forwarder = forwarder or socket.gethostname()
        self.seq = 0

    def wrap(self, typ, rec, delta, epoch):
        self.seq += 1
        env = collections.OrderedDict()
        env["schema"] = SOC_SCHEMA
        env["seq"] = self.seq
        env["type"] = typ
        env["vehicle_id"] = self.vehicle_id
        env["forwarder"] = self.forwarder
        env["forwarder_version"] = __version__
        env["epoch"] = epoch
        env["received_at"] = utc_now()
        if rec is not None:
            env["severity"] = rec["severity"]
            env["repeat_delta"] = delta
            env["event"] = rec
        else:
            env["severity"] = "low"
        return env


def dumps(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=False)


# --------------------------------------------------------------------------
# Sinks
# --------------------------------------------------------------------------

class DeliveryError(Exception):
    def __init__(self, msg, permanent=False):
        Exception.__init__(self, msg)
        self.permanent = permanent


class Sink:
    """Base sink: bounded queue, batching, exponential backoff."""

    name = "sink"
    batch_size = 100

    def __init__(self, max_queue=10000, clock=time.monotonic):
        self.queue = collections.deque()
        self.max_queue = max_queue
        self.clock = clock
        self.retry_at = 0.0
        self.backoff = 0.0
        self.sent = 0
        self.dropped_overflow = 0
        self.dropped_rejected = 0
        self.failures = 0

    def enqueue(self, env):
        if len(self.queue) >= self.max_queue:
            self.queue.popleft()
            self.dropped_overflow += 1
        self.queue.append(env)

    def flush(self):
        """Deliver queued envelopes. Returns True if the queue is empty."""
        while self.queue:
            if self.clock() < self.retry_at:
                return False
            batch = [self.queue[i] for i in range(min(self.batch_size, len(self.queue)))]
            try:
                self.deliver(batch)
            except DeliveryError as exc:
                self.failures += 1
                if exc.permanent:
                    log("%s rejected a batch of %d permanently: %s"
                        % (self.name, len(batch), exc))
                    for _ in batch:
                        self.queue.popleft()
                    self.dropped_rejected += len(batch)
                    continue
                self.backoff = min(60.0, max(1.0, self.backoff * 2))
                self.retry_at = self.clock() + self.backoff * (0.5 + random.random() / 2)
                log("%s delivery failed (%s); retry in %.1f s, %d queued"
                    % (self.name, exc, self.retry_at - self.clock(), len(self.queue)))
                return False
            for _ in batch:
                self.queue.popleft()
            self.sent += len(batch)
            self.backoff = 0.0
        return True

    def deliver(self, batch):
        raise NotImplementedError

    def close(self):
        pass


class StdoutSink(Sink):
    name = "stdout"

    def __init__(self, stream=None, **kw):
        Sink.__init__(self, **kw)
        self.stream = stream or sys.stdout

    def deliver(self, batch):
        try:
            for env in batch:
                self.stream.write(dumps(env) + "\n")
            self.stream.flush()
        except (OSError, ValueError) as exc:
            raise DeliveryError(str(exc))


class FileSink(Sink):
    name = "file"

    def __init__(self, path, rotate_bytes=10 * 1024 * 1024, keep=5, **kw):
        Sink.__init__(self, **kw)
        self.path = path
        self.rotate_bytes = rotate_bytes
        self.keep = keep

    def _rotate(self):
        for i in range(self.keep - 1, 0, -1):
            src = "%s.%d" % (self.path, i)
            if os.path.exists(src):
                os.replace(src, "%s.%d" % (self.path, i + 1))
        os.replace(self.path, self.path + ".1")

    def deliver(self, batch):
        data = "".join(dumps(env) + "\n" for env in batch).encode("utf-8")
        try:
            if self.rotate_bytes and os.path.exists(self.path) and \
                    os.path.getsize(self.path) + len(data) > self.rotate_bytes:
                self._rotate()
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.path, flags, 0o600)
            try:
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            raise DeliveryError(str(exc))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None     # never follow: the bearer token must not leave the host


class HttpSink(Sink):
    name = "https"

    def __init__(self, url, token=None, hmac_key=None, ca_file=None, timeout=5.0,
                 allow_insecure_http=False, **kw):
        Sink.__init__(self, **kw)
        parts = urllib.parse.urlsplit(url)
        if parts.scheme == "http" and not allow_insecure_http:
            raise ValueError("refusing plain http:// (use https:// or --allow-insecure-http)")
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("bad URL %r" % url)
        if parts.username or parts.password:
            raise ValueError("credentials in the URL are not allowed; use QG_SOC_TOKEN")
        self.url = url
        self.name = parts.scheme
        self.token = token
        self.hmac_key = hmac_key
        self.timeout = timeout
        handlers = [_NoRedirect()]
        if parts.scheme == "https":
            ctx = ssl.create_default_context(cafile=ca_file)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self.opener = urllib.request.build_opener(*handlers)

    def sign(self, body):
        return "sha256=" + hmac.new(self.hmac_key, body, hashlib.sha256).hexdigest()

    def deliver(self, batch):
        body = "".join(dumps(env) + "\n" for env in batch).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, method="POST")
        req.add_header("Content-Type", "application/x-ndjson")
        req.add_header("User-Agent", "qguard-soc-forwarder/" + __version__)
        req.add_header("X-QGuard-Batch-First-Seq", str(batch[0]["seq"]))
        if self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        if self.hmac_key:
            req.add_header("X-QGuard-Signature", self.sign(body))
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                resp.read(4096)
        except urllib.error.HTTPError as exc:
            code = exc.code
            # 3xx (not followed), 4xx: the server will never accept this batch,
            # except timeouts and rate limiting, which are worth retrying
            permanent = 300 <= code < 500 and code not in (408, 425, 429)
            raise DeliveryError("HTTP %d" % code, permanent=permanent)
        except (urllib.error.URLError, OSError, ssl.SSLError) as exc:
            raise DeliveryError(str(getattr(exc, "reason", exc)))


class SyslogSink(Sink):
    """RFC 5424 messages; UDP (one datagram each) or TCP (octet counting)."""

    FACILITY = 20       # local4

    def __init__(self, host, port, transport, timeout=5.0, **kw):
        Sink.__init__(self, **kw)
        self.host, self.port, self.transport = host, port, transport
        self.name = "syslog+" + transport
        self.timeout = timeout
        self.sock = None
        self.hostname = (socket.gethostname() or "-")[:255].replace(" ", "_")

    def format(self, env):
        pri = self.FACILITY * 8 + _SYSLOG_SEVERITY.get(env.get("severity"), 5)
        msgid = env.get("type", "event")
        return ("<%d>1 %s %s qguard %d %s - %s"
                % (pri, env["received_at"], self.hostname, os.getpid(), msgid,
                   dumps(env))).encode("utf-8")

    def _connect(self):
        if self.sock is None:
            kind = socket.SOCK_DGRAM if self.transport == "udp" else socket.SOCK_STREAM
            infos = socket.getaddrinfo(self.host, self.port, 0, kind)
            af, st, proto, _, addr = infos[0]
            s = socket.socket(af, st, proto)
            s.settimeout(self.timeout)
            s.connect(addr)
            self.sock = s
        return self.sock

    def deliver(self, batch):
        try:
            s = self._connect()
            for env in batch:
                msg = self.format(env)
                if self.transport == "udp":
                    s.send(msg)
                else:
                    s.sendall(b"%d %s" % (len(msg), msg))
        except OSError as exc:
            self.close()
            raise DeliveryError(str(exc))

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None


def make_sink(spec, args, env=os.environ):
    kw = {"max_queue": args.max_queue}
    if spec == "stdout":
        return StdoutSink(**kw)
    if spec.startswith("file:"):
        return FileSink(spec[5:], rotate_bytes=args.rotate_bytes, keep=args.keep, **kw)
    if spec.startswith(("https://", "http://")):
        key = env.get("QG_SOC_HMAC_KEY")
        return HttpSink(spec, token=env.get("QG_SOC_TOKEN") or None,
                        hmac_key=key.encode("utf-8") if key else None,
                        ca_file=args.ca_file, timeout=args.timeout,
                        allow_insecure_http=args.allow_insecure_http, **kw)
    m = re.match(r"\Asyslog\+(udp|tcp)://(\[[^\]]+\]|[^:/]+):(\d{1,5})\Z", spec)
    if m:
        port = int(m.group(3))
        if not 0 < port < 65536:
            raise ValueError("bad port in %r" % spec)
        return SyslogSink(m.group(2).strip("[]"), port, m.group(1),
                          timeout=args.timeout, **kw)
    raise ValueError("unknown sink %r" % spec)


# --------------------------------------------------------------------------
# Forwarder
# --------------------------------------------------------------------------

class Forwarder:
    def __init__(self, source, sinks, vehicle_id, state_path=None):
        self.source = source
        self.sinks = sinks
        self.state_path = state_path
        self.dedupe = Deduper()
        self.envelope = Enveloper(vehicle_id)
        self.invalid = 0
        self.read_errors = 0
        if state_path and os.path.exists(state_path):
            try:
                with open(state_path, "rb") as f:
                    data = json.loads(f.read(4 * 1024 * 1024).decode("utf-8"))
                self.dedupe.load_json(data.get("dedupe", {}))
                self.envelope.seq = int(data.get("seq", 0))
            except (OSError, ValueError, TypeError, AttributeError) as exc:
                log("ignoring unreadable state file %s: %s" % (state_path, exc))

    def read_source(self):
        # O_NONBLOCK: a FIFO planted at the path cannot hang the forwarder
        fd = os.open(self.source, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            chunks, total = [], 0
            while total < MAX_READ:
                b = os.read(fd, min(65536, MAX_READ - total))
                if not b:
                    break
                chunks.append(b)
                total += len(b)
        finally:
            os.close(fd)
        return b"".join(chunks).decode("utf-8", errors="replace")

    def poll(self):
        """Read one snapshot and queue what is new. Returns envelopes queued."""
        try:
            text = self.read_source()
        except OSError as exc:
            self.read_errors += 1
            log("cannot read %s: %s" % (self.source, exc))
            return 0
        records, invalid = parse_snapshot(text)
        self.invalid += invalid
        items = self.dedupe.process(records)
        for typ, rec, delta in items:
            env = self.envelope.wrap(typ, rec, delta, self.dedupe.epoch)
            for s in self.sinks:
                s.enqueue(env)
        return len(items)

    def flush(self):
        done = True
        for s in self.sinks:
            done = s.flush() and done
        return done

    def save_state(self):
        if not self.state_path:
            return
        data = {"seq": self.envelope.seq, "dedupe": self.dedupe.to_json()}
        try:
            write_private_atomic(self.state_path, dumps(data).encode("utf-8"))
        except OSError as exc:
            log("cannot save state %s: %s" % (self.state_path, exc))

    def stats_line(self):
        parts = ["seq=%d invalid=%d read_errors=%d"
                 % (self.envelope.seq, self.invalid, self.read_errors)]
        for s in self.sinks:
            parts.append("%s[sent=%d queued=%d overflow=%d rejected=%d]"
                         % (s.name, s.sent, len(s.queue), s.dropped_overflow,
                            s.dropped_rejected))
        return " ".join(parts)

    def close(self):
        for s in self.sinks:
            s.close()


def build_parser():
    p = argparse.ArgumentParser(
        prog="qg_soc_forward",
        description="Forward QGuard security events to a vehicle SOC.",
        epilog="Secrets: QG_SOC_TOKEN (HTTP bearer token) and QG_SOC_HMAC_KEY "
               "(batch signature key) are read from the environment only.")
    p.add_argument("--source", default="/dev/qguard/events.json",
                   help="events file to poll (default: %(default)s)")
    p.add_argument("--sink", action="append", default=[],
                   help="stdout | file:PATH | https://URL | syslog+udp://HOST:PORT | "
                        "syslog+tcp://HOST:PORT (repeatable; default stdout)")
    p.add_argument("--vehicle-id", default=os.environ.get("QG_VEHICLE_ID", "unknown"),
                   help="identifier added to every envelope (or QG_VEHICLE_ID)")
    p.add_argument("--interval", type=float, default=2.0,
                   help="poll interval in seconds (default: %(default)s)")
    p.add_argument("--state", help="file that keeps dedupe state across restarts")
    p.add_argument("--once", action="store_true",
                   help="poll once, deliver, exit (non-zero if anything is undelivered)")
    p.add_argument("--max-queue", type=int, default=10000,
                   help="per-sink queue bound (default: %(default)s)")
    p.add_argument("--timeout", type=float, default=5.0, help="network timeout in seconds")
    p.add_argument("--ca-file", help="CA bundle for the HTTPS sink")
    p.add_argument("--allow-insecure-http", action="store_true",
                   help="permit plain http:// sinks (lab use only)")
    p.add_argument("--rotate-bytes", type=int, default=10 * 1024 * 1024,
                   help="rotate the file sink at this size, 0 = never")
    p.add_argument("--keep", type=int, default=5, help="rotated files to keep")
    p.add_argument("--stats-every", type=float, default=60.0,
                   help="log counters to stderr every N seconds, 0 = never")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return p


def validate_args(p, a):
    if not 0.1 <= a.interval <= 3600:
        p.error("--interval must be in [0.1, 3600]")
    if not 1 <= a.max_queue <= 1000000:
        p.error("--max-queue must be in [1, 1000000]")
    if not 0.1 <= a.timeout <= 300:
        p.error("--timeout must be in [0.1, 300]")
    if a.rotate_bytes < 0 or not 1 <= a.keep <= 100:
        p.error("--rotate-bytes must be >= 0 and --keep in [1, 100]")
    if not re.match(r"\A[A-Za-z0-9._:-]{1,64}\Z", a.vehicle_id):
        p.error("--vehicle-id: 1-64 characters from [A-Za-z0-9._:-]")


def main(argv=None):
    p = build_parser()
    a = p.parse_args(argv)
    validate_args(p, a)
    try:
        sinks = [make_sink(s, a) for s in (a.sink or ["stdout"])]
    except ValueError as exc:
        p.error(str(exc))

    fwd = Forwarder(a.source, sinks, a.vehicle_id, a.state)
    stop = []

    def on_signal(signum, _frame):
        stop.append(signum)

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    log("forwarding %s -> %s (vehicle %s)"
        % (a.source, ", ".join(s.name for s in sinks), a.vehicle_id))
    next_stats = time.monotonic() + a.stats_every
    try:
        while True:
            fwd.poll()
            done = fwd.flush()
            fwd.save_state()
            if a.once:
                log(fwd.stats_line())
                return 0 if done else 1
            if a.stats_every and time.monotonic() >= next_stats:
                log(fwd.stats_line())
                next_stats = time.monotonic() + a.stats_every
            deadline = time.monotonic() + a.interval
            while not stop and time.monotonic() < deadline:
                time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))
            if stop:
                break
        # final best-effort delivery, bounded in time
        end = time.monotonic() + min(10.0, a.timeout * 2)
        while time.monotonic() < end and not fwd.flush():
            time.sleep(0.2)
        log("stopping: " + fwd.stats_line())
        fwd.save_state()
        return 0
    finally:
        fwd.close()


if __name__ == "__main__":
    sys.exit(main())
