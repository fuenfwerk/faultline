#!/usr/bin/env python3
"""Load test for a Faultline instance: sends random error events like a busy (or attacked) application.

    python3 dev/loadtest.py http://<public key>@localhost:8686/<project id> --total 500000 --concurrency 24

The DSN is shown in Project settings → Client keys. Events spread over 100 issues (20 error types × 5 modules)
with a skewed frequency, so a few issues are hot and most are rare. On top of that:

  * every 20–40 s one random issue spikes ×80 for 15–30 s (incident),
  * every 15–25 s a brand-new error type appears (as after a deploy; shows "New issue" toasts),
  * some issues only occur in one environment / release.

429 answers (queue full, backpressure) are counted and not retried, like an SDK that drops events.
Progress is printed every 5 s (or appended to --log). Only standard library, Python 3.8+.
Run it against your own instances only.
"""
import argparse
import http.client
import json
import random
import sys
import threading
import time
import uuid
from urllib.parse import urlsplit

ERRORS = [
    ("DatabaseUnavailableError", "could not connect to db: connection refused (host db:5432)"),
    ("ConnectionTimeoutError", "timeout after {n} ms while connecting to redis"),
    ("TypeError", "Cannot read properties of undefined (reading '{f}')"),
    ("ReferenceError", "{f} is not defined"),
    ("SyntaxError", "Unexpected token '<' in JSON at position {n}"),
    ("ChunkLoadError", "Loading chunk {n} failed."),
    ("PaymentDeclinedError", "card declined: insufficient funds (order {n})"),
    ("AuthenticationError", "invalid token for user {n}"),
    ("PermissionDenied", "user {n} may not access /admin/{f}"),
    ("RateLimitExceeded", "upstream API returned 429 after {n} retries"),
    ("ValidationError", "field '{f}' must not be empty"),
    ("NotFoundError", "product {n} not found"),
    ("OutOfMemoryError", "heap limit reached while rendering {f}"),
    ("DeadlockDetected", "deadlock detected on table orders (tx {n})"),
    ("SMTPError", "mail server unreachable: 421 service not available"),
    ("S3UploadError", "upload of invoice-{n}.pdf failed: 503 SlowDown"),
    ("CacheMissError", "cache key {f}:{n} missing"),
    ("DiskFullError", "no space left on device writing /var/data/{f}"),
    ("WebSocketClosed", "socket closed with code 1006 after {n} ms"),
    ("NullPointerException", "Attempt to invoke method '{f}' on a null object reference"),
]
MODULES = [
    ("checkout", "src/checkout/submitOrder.ts", "submitOrder"),
    ("search", "src/search/runQuery.ts", "runQuery"),
    ("account", "src/account/loadProfile.ts", "loadProfile"),
    ("reports", "src/reports/exportCsv.ts", "exportCsv"),
    ("worker", "src/jobs/syncInventory.ts", "syncInventory"),
]
NOVEL_NAMES = ["FeatureFlagError", "MigrationPendingError", "InvalidStateTransition", "CurrencyMismatchError",
               "WebhookSignatureError", "QuotaExceededError", "StaleCacheError", "ClockSkewError", "SessionReplayError"]
FIELDS = ["id", "price", "email", "items", "address", "token", "sku"]
ENVS = ["production", "production", "production", "staging", "development"]
RELEASES = ["shop@2.4.0", "shop@2.4.1", "shop@2.5.0", "shop@2.5.1"]
BROWSERS = ["Chrome", "Firefox", "Safari", "Edge"]
LEVELS = ["error", "error", "error", "fatal", "warning"]


class LoadTest:
    def __init__(self, args):
        dsn = urlsplit(args.dsn)
        if not dsn.username or not dsn.path.strip("/"):
            sys.exit("DSN must look like http://<public key>@host:port/<project id>")
        self.key, self.project = dsn.username, dsn.path.strip("/").split("/")[-1]
        self.https, self.host, self.port = dsn.scheme == "https", dsn.hostname, dsn.port
        self.total, self.concurrency, self.log = args.total, args.concurrency, args.log
        self.stats = {"sent": 0, "200": 0, "429": 0, "413": 0, "other": 0, "conn": 0}
        self.lock = threading.Lock()
        self.remaining = self.total
        # 100 issues with a skewed (Zipf-like) base frequency in random order.
        self.combos = [(e, m) for e in range(len(ERRORS)) for m in range(len(MODULES))]
        random.shuffle(self.combos)
        self.base = [1.0 / (rank + 1) ** 1.3 for rank in range(len(self.combos))]
        self.weights = list(self.base)
        self.pinned = {i: (random.choice(["staging", "production"]), random.choice(RELEASES))
                       for i in random.sample(range(len(self.combos)), 15)}
        self.novel = []

    def say(self, line):
        if self.log:
            with open(self.log, "a") as f:
                f.write(line + "\n")
        else:
            print(line, flush=True)

    def connection(self):
        cls = http.client.HTTPSConnection if self.https else http.client.HTTPConnection
        return cls(self.host, self.port, timeout=30)

    def incidents(self):
        while True:
            time.sleep(random.uniform(20, 40))
            i = random.randrange(len(self.combos))
            dur = random.uniform(15, 30)
            w = list(self.base)
            w[i] *= 80
            self.weights = w
            e, m = self.combos[i]
            self.say("INCIDENT %s in %s for %.0fs" % (ERRORS[e][0], MODULES[m][0], dur))
            time.sleep(dur)
            self.weights = list(self.base)

    def new_issues(self):
        while True:
            time.sleep(random.uniform(15, 25))
            name = "%s%d" % (random.choice(NOVEL_NAMES), len(self.novel) + 1)
            self.novel.append((name, random.choice(MODULES)))
            self.say("NEW ISSUE %s" % name)

    def envelope(self):
        idx = random.choices(range(len(self.combos)), weights=self.weights)[0]
        e, m = self.combos[idx]
        etype, msg = ERRORS[e]
        mod, file, fn = MODULES[m]
        if self.novel and random.random() < 0.004:
            etype, (mod, file, fn) = random.choice(self.novel[-3:])
            msg = "unexpected condition in {f} ({n})"
        eid = uuid.uuid4().hex
        env, rel = self.pinned.get(idx, (random.choice(ENVS), random.choice(RELEASES)))
        ev = {
            "event_id": eid, "platform": "javascript", "level": random.choice(LEVELS),
            "environment": env, "release": rel,
            "user": {"id": str(random.randint(1, 5000)), "email": "user%d@example.com" % random.randint(1, 5000)},
            "tags": {"browser.name": random.choice(BROWSERS), "module": mod},
            "transaction": "/" + mod,
            "exception": {"values": [{"type": etype, "value": msg.format(n=random.randint(1, 99999), f=random.choice(FIELDS)),
                "stacktrace": {"frames": [
                    {"filename": "src/main.ts", "function": "bootstrap", "lineno": 12, "in_app": True},
                    {"filename": file, "function": fn, "lineno": random.choice([40, 41, 42]), "in_app": True},
                ]}}]},
            "breadcrumbs": {"values": [{"category": "http", "message": "GET /api/%s" % mod, "level": "info"}]},
        }
        body = json.dumps(ev)
        return (json.dumps({"event_id": eid}) + "\n" + json.dumps({"type": "event", "length": len(body)}) + "\n" + body + "\n").encode()

    def sender(self):
        conn = self.connection()
        hdr = {"X-Sentry-Auth": "Sentry sentry_version=7, sentry_key=" + self.key, "Content-Type": "application/x-sentry-envelope"}
        path = "/api/%s/envelope/" % self.project
        while True:
            with self.lock:
                if self.remaining <= 0:
                    return
                self.remaining -= 1
            try:
                conn.request("POST", path, self.envelope(), hdr)
                r = conn.getresponse()
                r.read()
                key = str(r.status) if str(r.status) in self.stats else "other"
            except Exception:
                key = "conn"
                conn.close()
                conn = self.connection()
                time.sleep(0.2)
            with self.lock:
                self.stats["sent"] += 1
                self.stats[key] += 1

    def reporter(self, start, done):
        last = 0
        while not done.wait(5):
            with self.lock:
                s = dict(self.stats)
            el = time.time() - start
            self.say("t=%4.0fs sent=%d (%.0f/s now, %.0f/s avg) ok=%d 429=%d 413=%d other=%d connerr=%d" % (
                el, s["sent"], (s["sent"] - last) / 5, s["sent"] / el, s["200"], s["429"], s["413"], s["other"], s["conn"]))
            last = s["sent"]

    def run(self):
        threading.Thread(target=self.incidents, daemon=True).start()
        threading.Thread(target=self.new_issues, daemon=True).start()
        start, done = time.time(), threading.Event()
        rep = threading.Thread(target=self.reporter, args=(start, done))
        rep.start()
        senders = [threading.Thread(target=self.sender) for _ in range(self.concurrency)]
        for t in senders:
            t.start()
        for t in senders:
            t.join()
        done.set()
        rep.join()
        s = self.stats
        self.say("DONE %d sent in %.0fs: ok=%d 429=%d 413=%d other=%d connerr=%d" % (
            s["sent"], time.time() - start, s["200"], s["429"], s["413"], s["other"], s["conn"]))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("dsn", help="project DSN, e.g. http://<public key>@localhost:8686/1")
    p.add_argument("--total", type=int, default=100000, help="events to send (default 100000)")
    p.add_argument("--concurrency", type=int, default=16, help="parallel connections (default 16)")
    p.add_argument("--log", help="append progress to this file instead of printing it")
    LoadTest(p.parse_args()).run()


if __name__ == "__main__":
    main()
