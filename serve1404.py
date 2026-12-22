# language: Python 3, file: serve14.04.py, runtime: iSH (iOS) / Termux / PC
# Serveur local DEDSEC // CTOS 14.04 (corrigé pour iSH)

import hashlib
import http.server
import socketserver
import socket
import sys
import os
import re
import json
import time
import datetime
import urllib.parse
import queue
import threading

# ============================================================
# CONFIGURATION
# ============================================================
ROOT = os.path.dirname(os.path.abspath(__file__))
SITE_FILE = "index.html"
PORT = 1992
if "--port" in sys.argv:
    try:
        PORT = int(sys.argv[sys.argv.index("--port") + 1])
    except (IndexError, ValueError):
        pass

LOG = os.path.join(ROOT, "zrm_log.txt")

# File d'attente des commandes pour le REPL / JB
CMDQ = queue.Queue()
INFLIGHT = None
INFLIGHT_TS = 0.0
INFLIGHT_TTL = 300
INFLIGHT_TRIES = 0
INFLIGHT_MAX = 1
INFLIGHT_LOCK = threading.Lock()
LAST_POLL = 0.0

FEED = []
FEED_CV = threading.Condition()

# ============================================================
# ÉTAT DU JB (7 étapes)
# ============================================================
JB_LOCK = threading.Lock()
JB = {
    "state": "idle",
    "step": 0,
    "total": 7,
    "phase": "",
    "ok": None,
    "err": None,
    "steps": [],
    "started": None,
}

JB_STAGES = [
    ("kernel chain + .text patches", "stages/01_fire_bh.js", None,
     ('"JLE":true', '"bad":0,"sy_call":true')),
    ("safe-exit gate", None,
     '(function(){return JSON.stringify({safe:window.__SR_SAFE===true,'
     'verdict:(window.__SR&&window.__SR.VERDICT)||null});})()',
     '"safe":true'),
    ("HEN loader", "stages/02_hen_def.js", None, "H4 ready"),
    ("payload allowlist", None, "H4.load()", '"passed":true'),
    ("map RWX + copy", None, "H4.mapit()", '"spotBad":0'),
    ("byte read-back", None, "H4.check()", '"ready":true'),
    ("launch", None, "H4.go('LAUNCH')", '"started":true'),
]

# ============================================================
# COULEURS TERMINAL
# ============================================================
class C:
    if sys.platform == "win32":
        os.system("")
    R, B, D = "\033[0m", "\033[1m", "\033[2m"
    RED = "\033[91m"
    GRN = "\033[92m"
    YEL = "\033[93m"
    BLU = "\033[94m"
    CYN = "\033[96m"
    MAG = "\033[95m"


def now():
    return datetime.datetime.now().strftime("%H:%M:%S")


def feed_add(kind, text):
    with FEED_CV:
        FEED.append({"i": len(FEED), "k": kind, "t": text, "ts": now()})
        FEED_CV.notify_all()


def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def colour_for(tag, detail):
    t = (str(tag) + " " + str(detail)).lower()
    if re.search(r"\bfail|error|abort|refus|denied|bad\b|not found|missing", t):
        return C.RED
    if re.search(r"\bok\b|success|done|achieved|jailbroken|escalat|root|patched", t):
        return C.GRN
    if re.search(r"\bwarn|retry|attempt|slow|skip", t):
        return C.YEL
    return C.CYN


def jb_wait_result(from_index, timeout):
    deadline = time.time() + timeout
    while True:
        with FEED_CV:
            for e in FEED[from_index:]:
                if e["k"] == "res":
                    return e["t"]
            left = deadline - time.time()
            if left <= 0:
                return None
            FEED_CV.wait(timeout=min(left, 1.0))


def jb_cands(raw):
    out = [raw]
    s = raw
    for _ in range(4):
        t = s.strip()
        if len(t) < 2 or t[0] != '"' or t[-1] != '"':
            break
        try:
            s = json.loads(t)
        except Exception:
            break
        if not isinstance(s, str):
            break
        out.append(s)
    return out


def jb_thread(start=1):
    global JB
    for n, (label, path, lit, gate) in enumerate(JB_STAGES, 1):
        if n < start:
            continue
        if path is not None:
            fp = os.path.join(ROOT, path.replace("/", os.sep))
            try:
                body = open(fp, encoding="utf-8").read()
            except Exception as ex:
                with JB_LOCK:
                    JB["state"] = "failed"
                    JB["err"] = "cannot read %s: %s" % (path, ex)
                    JB["ok"] = False
                return
            sent = body
        else:
            sent = lit
        with JB_LOCK:
            JB["step"] = n
            JB["phase"] = label
            JB["state"] = "running"
        feed_add("log", "JB%d-SEND  %s  (%d B)" % (n, label, len(sent)))
        print("%s  %sJB %d/%d%s  %s" % (
            now(), C.MAG + C.B, n, len(JB_STAGES), C.R, label))
        mark = len(FEED)
        CMDQ.put(sent)
        res = jb_wait_result(mark, 600 if path else 180)
        if res is None:
            with JB_LOCK:
                JB["state"] = "failed"
                JB["err"] = "step %d (%s) returned nothing" % (n, label)
                JB["ok"] = False
                JB["steps"].append({"n": n, "label": label, "ok": False, "res": None})
            feed_add("log", "JB%d-TIMEOUT  %s" % (n, label))
            return
        gates = gate if isinstance(gate, tuple) else (gate,)
        cands = jb_cands(res)
        good = all(any(g in c for c in cands) for g in gates)
        with JB_LOCK:
            JB["steps"].append({"n": n, "label": label, "ok": good, "gate": gate, "res": res[:400]})
        feed_add("log", "JB%d-%s  %s  gate %r %s" % (
            n, "OK" if good else "GATE-FAILED", label, gate,
            "present" if good else "ABSENT"))
        print("%s  %sJB %d/%d%s  %s  gate %s" % (
            now(), (C.GRN if good else C.RED) + C.B, n, len(JB_STAGES),
            C.R, label, "OK" if good else "FAILED"))
        if not good:
            with JB_LOCK:
                JB["state"] = "failed"
                JB["ok"] = False
                JB["err"] = ("step %d (%s): the console's answer does not "
                             "contain %r -- stopping before the next step"
                             % (n, label, gate))
            return
    with JB_LOCK:
        JB["state"] = "done"
        JB["ok"] = True
        JB["phase"] = "HEN launched"
    feed_add("log", "JB-DONE  all 7 gates passed; HEN thread started")
    print("%s  %sJB DONE%s  all 7 gates passed" % (now(), C.GRN + C.B, C.R))


# ============================================================
# HANDLER HTTP
# ============================================================
class Handler(http.server.SimpleHTTPRequestHandler):
    NO_STORE = (
        "h.html", "h1_webprocess.html", "repl.html", "go.html",
        "chain_afunix.js", "ps4_offsets.js",
        "index.html", "core.js",
        "01_fire_bh.js", "02_hen_def.js",
    )

    def __init__(self, *a, **kw):
        super().__init__(*a, directory=ROOT, **kw)

    def log_message(self, fmt, *args):
        msg = fmt % args
        if "POST" in msg:
            return
        sys.stdout.write("%s%s  %s%s\n" % (C.D, now(), msg, C.R))

    def guess_type(self, path):
        if path.endswith(".appcache"):
            return "text/cache-manifest"
        return super().guess_type(path)

    def end_headers(self):
        # CORRECTION ICI : self.path peut ne pas exister si la requête est mal formée
        p = getattr(self, "path", "") or ""
        if p.endswith(".appcache"):
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        else:
            name = p.split("?", 1)[0].rsplit("/", 1)[-1]
            if name == "":
                name = SITE_FILE
            if name in self.NO_STORE:
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                self.send_header("Pragma", "no-cache")
                self.send_header("Expires", "0")
        super().end_headers()

    def send_json(self, obj):
        b = json.dumps(obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        try:
            self.wfile.write(b)
        except Exception:
            pass

    def do_GET(self):
        route = self.path.split("?", 1)[0].lstrip("/")

        # Redirection de la racine vers SITE_FILE
        if route == "":
            self.send_response(302)
            self.send_header("Location", "/" + SITE_FILE)
            self.end_headers()
            return

        if route == "out":
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                since = int((q.get("since") or ["0"])[0])
            except ValueError:
                since = 0
            deadline = time.time() + 20
            with FEED_CV:
                if since > len(FEED):
                    since = 0
                while len(FEED) <= since and time.time() < deadline:
                    FEED_CV.wait(timeout=1.0)
                items = FEED[since:]
            self.send_json({"n": since + len(items), "items": items, "pending": CMDQ.qsize()})
            return

        if route == "cmd":
            global INFLIGHT, INFLIGHT_TS, INFLIGHT_TRIES, LAST_POLL
            now_s = time.time()
            LAST_POLL = now_s
            with INFLIGHT_LOCK:
                if (INFLIGHT is not None and now_s - INFLIGHT_TS > INFLIGHT_TTL
                        and INFLIGHT_TRIES >= INFLIGHT_MAX):
                    INFLIGHT = None
                    INFLIGHT_TRIES = 0
                if INFLIGHT is not None and now_s - INFLIGHT_TS > INFLIGHT_TTL:
                    cmd = INFLIGHT
                    INFLIGHT_TS = now_s
                    INFLIGHT_TRIES += 1
                    b = cmd.encode("utf-8", "replace")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    try:
                        self.wfile.write(b)
                    except Exception:
                        pass
                    return
                busy = INFLIGHT is not None
            if busy:
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            try:
                cmd = CMDQ.get(timeout=25)
            except queue.Empty:
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            with INFLIGHT_LOCK:
                INFLIGHT = cmd
                INFLIGHT_TS = time.time()
                INFLIGHT_TRIES = 1
            b = cmd.encode("utf-8", "replace")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            try:
                self.wfile.write(b)
            except Exception:
                pass
            return

        if route == "jb":
            with JB_LOCK:
                busy = JB["state"] == "running"
                done = JB["state"] == "done"
            if busy or done:
                self.send_json({"ok": False, "state": JB["state"], "why": "already " + JB["state"]})
                return
            with JB_LOCK:
                JB["state"] = "running"
                JB["step"] = 0
                JB["phase"] = "starting"
                JB["ok"] = None
                JB["err"] = None
                JB["steps"] = []
                JB["started"] = now()
            start = 1
            q = self.path.split("?", 1)[1] if "?" in self.path else ""
            m = re.search(r"(?:^|&)from=(\d+)", q)
            if m:
                start = max(1, min(len(JB_STAGES), int(m.group(1))))
            with JB_LOCK:
                JB["from"] = start
            threading.Thread(target=jb_thread, args=(start,), daemon=True).start()
            self.send_json({"ok": True, "state": "running", "from": start, "total": len(JB_STAGES)})
            return

        if route == "jbstat":
            with JB_LOCK:
                j = dict(JB)
                j["steps"] = list(JB["steps"])
            with FEED_CV:
                tail = [e["t"] for e in FEED[-14:] if e["k"] == "log"]
            age = (time.time() - LAST_POLL) if LAST_POLL else None
            j["page_alive"] = bool(age is not None and age < 32)
            j["tail"] = tail
            self.send_json(j)
            return

        if route == "stat":
            age = (time.time() - LAST_POLL) if LAST_POLL else None
            self.send_json({
                "ok": True,
                "last_poll_age": age,
                "page_alive": bool(age is not None and age < 32),
                "queued": CMDQ.qsize(),
                "inflight": INFLIGHT[:120] if INFLIGHT else None,
                "inflight_tries": INFLIGHT_TRIES,
                "feed_len": len(FEED),
            })
            return

        if route == "flush":
            n = 0
            while True:
                try:
                    CMDQ.get_nowait()
                    n += 1
                except Exception:
                    break
            with INFLIGHT_LOCK:
                had = INFLIGHT
                INFLIGHT = None
                INFLIGHT_TRIES = 0
            self.send_json({"ok": True, "dropped": n, "inflight_cleared": bool(had)})
            return

        return super().do_GET()

    def body(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
        except ValueError:
            n = 0
        return self.rfile.read(n).decode("utf-8", "replace") if n > 0 else ""

    def do_POST(self):
        route = self.path.split("?", 1)[0].lstrip("/")
        if route == "send":
            cmd = self.body().strip()
            if cmd:
                CMDQ.put(cmd)
                feed_add("cmd", cmd)
            self.send_json({"ok": bool(cmd), "pending": CMDQ.qsize()})
            return
        if route == "result":
            raw = self.body()
            global INFLIGHT, INFLIGHT_TRIES
            with INFLIGHT_LOCK:
                INFLIGHT = None
                INFLIGHT_TRIES = 0
            feed_add("res", raw)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            try:
                self.wfile.write(b"ok")
            except Exception:
                pass
            return
        if route != "t":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        raw = self.body()
        q = urllib.parse.parse_qs(raw, keep_blank_values=True)
        tag = (q.get("tag") or [""])[0]
        detail = (q.get("detail") or [""])[0]
        col = colour_for(tag, detail)
        line = "%s  %s%-28s%s %s" % (now(), col + C.B, tag[:28], C.R, detail)
        print(line)
        feed_add("log", "%-24s %s" % (tag, detail))
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write("%s\t%s\t%s\n" % (now(), tag, detail))
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.end_headers()
        try:
            self.wfile.write(b"ok")
        except Exception:
            pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ============================================================
# MAIN
# ============================================================
def main():
    ip = lan_ip()
    if "--ip" in sys.argv:
        pos = sys.argv.index("--ip")
        if pos + 1 >= len(sys.argv):
            raise SystemExit("--ip requires the PC LAN address reachable from the PS4")
        ip = sys.argv[pos + 1]
    print()
    print(C.CYN + C.B + "=" * 74 + C.R)
    print(C.CYN + C.B + "  DEDSEC // CTOS 14.04 LOCAL SERVER" + C.R)
    print(C.CYN + "=" * 74 + C.R)
    print()
    print("  Ouvre cette adresse sur le navigateur de ta PS4 :")
    print("      " + C.GRN + C.B + "http://%s:%d/%s" % (ip, PORT, SITE_FILE) + C.R)
    print()
    print("  " + C.D + "root: " + ROOT + C.R)
    print("  " + C.D + "site: " + SITE_FILE + C.R)
    print("  " + C.D + "log:  " + LOG + C.R)
    print()
    print(C.D + "  Ctrl+C pour arrêter" + C.R)
    print(C.CYN + "=" * 74 + C.R)
    print()

    def stdin_feeder():
        try:
            for line in sys.stdin:
                line = line.rstrip("\n")
                if line != "":
                    CMDQ.put(line)
                    feed_add("cmd", line)
        except Exception:
            pass
    threading.Thread(target=stdin_feeder, daemon=True).start()

    try:
        with Server(("0.0.0.0", PORT), Handler) as httpd:
            httpd.serve_forever()
    except KeyboardInterrupt:
        print()
        print(C.YEL + "  Arrêté. Log sauvegardé dans %s" % LOG + C.R)
        print()
    except OSError as e:
        print(C.RED + "  Impossible d'écouter sur le port %d : %s" % (PORT, e) + C.R)
        sys.exit(1)


if __name__ == "__main__":
    main()
