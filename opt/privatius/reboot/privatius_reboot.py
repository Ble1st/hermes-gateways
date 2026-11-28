#!/usr/bin/python3 -I -B
"""privatius-reboot — Ziel: /opt/privatius/reboot/privatius_reboot.py (root 0644)  Stand 2026-11-25, v2.2

Reboot von privatius per Signal mit Bestätigungs-Code — OHNE Hermes/KI.
Dieser Dienst liest eingehende Nachrichten über den Nur-Lese-Feed des signal-rpc-filter
(/run/signal-rpc-filter-feed/feed.sock; bis v2.1 direkt am Socket von signal-cli).

  1. Besitzer schreibt "/reboot"          -> Dienst erzeugt Einmal-Code (6 Ziffern, 2 min gültig),
                                            schickt ihn über den Signal-Broker
  2. Besitzer schreibt "/reboot <Code>"   -> Vergleich -> stimmt: Neustart in 10 s (/reboot abbruch)
  Nur Nachrichten mit Absendernummer = Besitzer (aus der Broker-Config), keine Gruppen, max. 90 s alt.
  Jeder Code gilt einmal; 3 falsche Codes -> 15 min Sperre + Alarm. Backup/Update aktiv -> abgelehnt.
  -> schreibt /run/privatius-reboot-go/go -> root-Path-Unit privatius-reboot-go prüft erneut
     (Eigentümer, Alter, max. 3/24 h, Blocker) -> systemctl reboot. Nach dem Boot: "wieder da".

Hermes kann das nicht auslösen: Er kann keine Nachricht mit der Absendernummer des Besitzers erzeugen.
Der Dienst läuft als rebootd ohne Netz und ohne Rechte.

v2.1 (2026-11-24, Sicherheitsreview): NOTAUS aufheben ebenfalls nur hier, mit demselben Code-Verfahren.
  "/an"         -> Einmal-Code;  "/an <Code>" -> schreibt /run/privatius-reboot-go/an -> root
  (privatius-reboot-go) prüft Eigentümer/Alter erneut und ruft `privatius-notaus start`.
  Vorher konnte Hermes den NOTAUS selbst aufheben (Datei "start" in /run/privatius-notaus, die der
  Agent beschreiben darf). Falsche Codes zählen gemeinsam mit /reboot (3 -> 15 min Sperre).

v2.2 (2026-11-25, Übernahme aus Vergleich): Lesen über den Feed des signal-rpc-filter statt über
  /run/signal-cli/socket. Die Gruppe signal-rpc (Vollzugriff auf den Signal-Account: senden an
  beliebige Nummern, Geräte koppeln, abmelden) entfällt. Der Feed liefert nur Nachrichten des
  Besitzers im bisherigen Format ({"jsonrpc":"2.0","method":"receive","params":{"envelope":…}})
  und nimmt nichts an — dieser Dienst schreibt dort auch nie etwas. Standardpfad entsprechend
  geändert (REBOOT_SIGNAL_SOCK überschreibt ihn weiterhin); die eigenen Prüfungen (Absender,
  owner_uuid, keine Gruppen, max. 90 s alt) bleiben unverändert.

v2.3 (2026-11-25, fix-b8): Ruhemodus aufheben ebenfalls nur hier, mit demselben Code-Verfahren.
  "/zurück" (auch "/zurueck") -> Einmal-Code; "/zurück <Code>" -> schreibt /run/privatius-reboot-go/zurueck
  -> root (privatius-reboot-go) prüft erneut und ruft `privatius-notaus wach signal-code`. Den Ruhemodus
  einschalten darf auch Hermes (/ruhe, schränkt nur ein); aufheben kann er ihn nicht. Falsche Codes zählen
  gemeinsam mit /reboot und /an.
"""
import hmac
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time

VERSION = "2.3.0"
# 2026-11-25 (Übernahme aus Vergleich): Lese-Feed des signal-rpc-filter statt signal-cli selbst.
SIGNAL_SOCK = os.environ.get("REBOOT_SIGNAL_SOCK", "/run/signal-rpc-filter-feed/feed.sock")
CONFIG = os.environ.get("REBOOT_CONFIG", "/etc/privatius/privatius-reboot.json")
GO_DIR = os.environ.get("REBOOT_GO_DIR", "/run/privatius-reboot-go")
STATE = os.environ.get("REBOOT_STATE", "/var/lib/privatius-reboot/state.json")
NOTIFY = os.environ.get("REBOOT_NOTIFY", "/run/signal-broker/notify.sock")
COUNTDOWN = int(os.environ.get("REBOOT_COUNTDOWN", "10"))
CODE_TTL = 120
MAX_AGE = 90
MAX_FAILS = 3
LOCK_SECONDS = 900
DIGITS = 6
# Während dieser Units kein Reboot (Backup, Restore-Test, Updates, AIDE)
BLOCKERS = ["privatius-backup.service", "privatius-restoretest.service", "dnf-automatic.service",
            "privatius-pbx-update.service", "aide-check.service", "privatius-update-check.service"]


# --- Hilfen ----------------------------------------------------------------------
def notify(text: str, level: str = "warn") -> bool:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect(NOTIFY)
            s.sendall(json.dumps({"text": "privatius-reboot: " + text, "level": level},
                                 ensure_ascii=False).encode() + b"\n")
            s.recv(512)
        return True
    except OSError:
        return False


def hhmm(ts) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts)) if ts else "?"


def boot_time() -> float:
    return time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)


def log(event: str, **kw):
    print(json.dumps({"event": event, **kw}, ensure_ascii=False), flush=True)


def active_blockers(units=None):
    units = BLOCKERS if units is None else units
    try:
        r = subprocess.run(["/usr/bin/systemctl", "is-active", "--", *units],
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return ["systemctl nicht abfragbar"]
    states = r.stdout.split()
    return [u for u, s in zip(units, states) if s in ("active", "activating", "reloading", "deactivating")]


def new_code() -> str:
    return str(secrets.randbelow(10 ** DIGITS)).zfill(DIGITS)


# --- Dienst ----------------------------------------------------------------------
class Rebooter:
    def __init__(self, blockers=active_blockers, clock=time.time, gen=new_code):
        self.blockers = blockers
        self.clock = clock
        self.gen = gen
        self.lock = threading.RLock()
        self.timer = None
        self.due = None
        self.code = None        # offener Bestätigungs-Code (nur im RAM)
        self.code_until = 0
        self.an_code = None     # offener Code für "NOTAUS aufheben" (getrennt vom Reboot-Code)
        self.an_until = 0
        self.zu_code = None     # 2026-11-25 (fix-b8): offener Code für "Ruhemodus aufheben"
        self.zu_until = 0
        self.hits = []          # Zeitpunkte der Anfragen (Rate-Limit)
        self.st = self.load()

    # Zustand: fails, locked_until, pending (Reboot ausgelöst), last_reboot
    def load(self) -> dict:
        try:
            with open(STATE, encoding="utf-8") as f:
                st = json.load(f)
            return st if isinstance(st, dict) else {}
        except (OSError, ValueError):
            return {}

    def save(self):
        tmp = STATE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.st, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, STATE)

    def after_boot(self):
        """Beim Start: war ein Reboot ausgelöst? -> Meldung 'wieder da' bzw. 'nicht ausgeführt'."""
        p = self.st.get("pending")
        if not p:
            return None
        ts, bt = float(p.get("ts", 0)), boot_time()
        self.st.pop("pending", None)
        if bt > ts:
            self.st["last_reboot"] = {"angefordert": ts, "boot": bt}
            msg, lvl = f"✅ privatius ist wieder da. Neustart ausgelöst {hhmm(ts)}, hochgefahren {hhmm(bt)} " \
                       f"(Dienst bereit nach {int(self.clock() - ts)} s).", "info"
        else:
            msg, lvl = f"⚠️ Reboot wurde um {hhmm(ts)} ausgelöst, aber nicht ausgeführt " \
                       f"(System läuft seit {hhmm(bt)}). Journal: privatius-reboot-go.service", "warn"
        self.save()
        notify(msg, lvl)
        log("after_boot", ok=bt > ts)
        return msg

    def rate_ok(self) -> bool:
        now = self.clock()
        self.hits = [t for t in self.hits if now - t < 60] + [now]
        return len(self.hits) <= 10

    def status_text(self) -> str:
        now = self.clock()
        lines = [f"REBOOT privatius · v{VERSION}"]
        if self.due:
            lines.append(f"Neustart läuft: in {max(0, int(self.due - now))} s — Abbruch: /reboot abbruch")
        elif self.code and self.code_until > now:
            lines.append(f"Code wartet auf Bestätigung (noch {int(self.code_until - now)} s)")
        lu = self.st.get("locked_until", 0)
        if lu > now:
            lines.append(f"GESPERRT bis {hhmm(lu)} (zu viele falsche Codes)")
        elif self.st.get("fails"):
            lines.append(f"Fehlversuche: {self.st['fails']}/{MAX_FAILS}")
        lr = self.st.get("last_reboot")
        lines.append(f"Letzter Reboot per Signal: {time.strftime('%d.%m. %H:%M', time.localtime(lr['boot']))}"
                     if lr else "Letzter Reboot per Signal: noch keiner")
        lines.append(f"System läuft seit {time.strftime('%d.%m. %H:%M', time.localtime(boot_time()))}")
        b = self.blockers()
        if b:
            lines.append("Zurzeit kein Reboot möglich, aktiv: " + ", ".join(b))
        return "\n".join(lines)

    def _gate(self, now):
        """Gemeinsame Sperren für Anfrage und Bestätigung. None = frei, sonst Antwort."""
        if self.due:
            return {"ok": False, "text": f"Neustart läuft schon (in {max(0, int(self.due - now))} s). Abbruch: /reboot abbruch"}
        lu = self.st.get("locked_until", 0)
        if lu > now:
            return {"ok": False, "text": f"Gesperrt bis {hhmm(lu)} nach {MAX_FAILS} falschen Codes."}
        b = self.blockers()
        if b:
            return {"ok": False, "text": "Jetzt nicht — es läuft: " + ", ".join(b) + ". Später erneut versuchen."}
        return None

    def challenge(self) -> dict:
        """Schritt 1: neuen Einmal-Code erzeugen (ersetzt einen offenen)."""
        with self.lock:
            now = self.clock()
            g = self._gate(now)
            if g:
                return g
            self.code, self.code_until = self.gen(), now + CODE_TTL
            log("challenge", until=self.code_until)
            return {"ok": True, "text": f"🔐 privatius neu starten? Zum Bestätigen schicken:\n/reboot {self.code}\n"
                                        f"(gilt {CODE_TTL // 60} min, nur einmal)"}

    def confirm(self, code: str) -> dict:
        """Schritt 2: Code vergleichen; stimmt er -> Neustart in COUNTDOWN s."""
        with self.lock:
            now = self.clock()
            g = self._gate(now)
            if g:
                return g
            if not self.code or self.code_until <= now:
                self.code = None
                return {"ok": False, "text": "Kein gültiger Code offen (abgelaufen?). Erst /reboot schicken."}
            if not (re.fullmatch(r"\d{%d}" % DIGITS, code) and hmac.compare_digest(code, self.code)):
                return self._bad_code(now)
            self.code = None
            self.st["fails"] = 0
            self.save()
            self.due = now + COUNTDOWN
            self.timer = threading.Timer(COUNTDOWN, self.fire)
            self.timer.daemon = True
            self.timer.start()
            log("armed", due=self.due)
            return {"ok": True, "text": f"🔁 Code stimmt. privatius startet in {COUNTDOWN} s neu — Abbruch: /reboot abbruch"}

    def _bad_code(self, now) -> dict:
        """Falscher Code (Reboot oder NOTAUS-Aufhebung): gemeinsamer Zähler, Sperre nach MAX_FAILS."""
        self.st["fails"] = int(self.st.get("fails", 0)) + 1
        n = self.st["fails"]
        if n >= MAX_FAILS:
            self.st["fails"] = 0
            self.st["locked_until"] = now + LOCK_SECONDS
            self.code = self.an_code = self.zu_code = None
            self.save()
            notify(f"🚨 {MAX_FAILS} falsche Codes — Reboot, NOTAUS- und Ruhemodus-Aufhebung gesperrt bis "
                   f"{hhmm(now + LOCK_SECONDS)}.", "alarm")
            log("locked", until=now + LOCK_SECONDS)
            return {"ok": False, "silent": True, "text": "gesperrt"}
        self.save()
        log("bad_code", fails=n)
        return {"ok": False, "text": f"Code falsch ({n}/{MAX_FAILS})."}

    # --- NOTAUS aufheben (2026-11-24) ---------------------------------------------
    def an_challenge(self) -> dict:
        with self.lock:
            now = self.clock()
            lu = self.st.get("locked_until", 0)
            if lu > now:
                return {"ok": False, "text": f"Gesperrt bis {hhmm(lu)} nach {MAX_FAILS} falschen Codes."}
            self.an_code, self.an_until = self.gen(), now + CODE_TTL
            log("an_challenge", until=self.an_until)
            return {"ok": True, "text": f"🔓 NOTAUS aufheben (llmproxy wieder frei)? Zum Bestätigen schicken:\n"
                                        f"/an {self.an_code}\n(gilt {CODE_TTL // 60} min, nur einmal)"}

    def an_confirm(self, code: str) -> dict:
        with self.lock:
            now = self.clock()
            lu = self.st.get("locked_until", 0)
            if lu > now:
                return {"ok": False, "text": f"Gesperrt bis {hhmm(lu)} nach {MAX_FAILS} falschen Codes."}
            if not self.an_code or self.an_until <= now:
                self.an_code = None
                return {"ok": False, "text": "Kein gültiger Code offen (abgelaufen?). Erst /an schicken."}
            if not (re.fullmatch(r"\d{%d}" % DIGITS, code) and hmac.compare_digest(code, self.an_code)):
                return self._bad_code(now)
            self.an_code = None
            self.st["fails"] = 0
            self.save()
            try:
                fd = os.open(os.path.join(GO_DIR, "an"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(json.dumps({"ts": now, "nonce": secrets.token_hex(8)}))
            except OSError as e:
                log("an_failed", error=type(e).__name__)
                return {"ok": False, "text": f"NOTAUS-Aufhebung nicht schreibbar ({type(e).__name__})."}
            log("an_fired", ts=now)
            return {"ok": True, "text": "🔓 Code stimmt. NOTAUS wird aufgehoben — Bestätigung kommt von privatius-notaus."}

    def an_cancel(self) -> dict:
        with self.lock:
            if self.an_code:
                self.an_code = None
                return {"ok": True, "text": "✋ Code verworfen, NOTAUS bleibt."}
            return {"ok": False, "text": "Nichts zum Abbrechen."}

    # --- Ruhemodus aufheben (2026-11-25, fix-b8) — gleiches Verfahren wie /an -----------------------------
    def zu_challenge(self) -> dict:
        with self.lock:
            now = self.clock()
            lu = self.st.get("locked_until", 0)
            if lu > now:
                return {"ok": False, "text": f"Gesperrt bis {hhmm(lu)} nach {MAX_FAILS} falschen Codes."}
            self.zu_code, self.zu_until = self.gen(), now + CODE_TTL
            log("zu_challenge", until=self.zu_until)
            return {"ok": True, "text": f"🌅 Ruhemodus aufheben (Hermes wieder mit allen freigegebenen Werkzeugen)? "
                                        f"Zum Bestätigen schicken:\n/zurück {self.zu_code}\n(gilt {CODE_TTL // 60} min, nur einmal)"}

    def zu_confirm(self, code: str) -> dict:
        with self.lock:
            now = self.clock()
            lu = self.st.get("locked_until", 0)
            if lu > now:
                return {"ok": False, "text": f"Gesperrt bis {hhmm(lu)} nach {MAX_FAILS} falschen Codes."}
            if not self.zu_code or self.zu_until <= now:
                self.zu_code = None
                return {"ok": False, "text": "Kein gültiger Code offen (abgelaufen?). Erst /zurück schicken."}
            if not (re.fullmatch(r"\d{%d}" % DIGITS, code) and hmac.compare_digest(code, self.zu_code)):
                return self._bad_code(now)
            self.zu_code = None
            self.st["fails"] = 0
            self.save()
            try:
                fd = os.open(os.path.join(GO_DIR, "zurueck"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(json.dumps({"ts": now, "nonce": secrets.token_hex(8)}))
            except OSError as e:
                log("zu_failed", error=type(e).__name__)
                return {"ok": False, "text": f"Ruhemodus-Aufhebung nicht schreibbar ({type(e).__name__})."}
            log("zu_fired", ts=now)
            return {"ok": True, "text": "🌅 Code stimmt. Ruhemodus wird aufgehoben — Bestätigung kommt von privatius-notaus."}

    def zu_cancel(self) -> dict:
        with self.lock:
            if self.zu_code:
                self.zu_code = None
                return {"ok": True, "text": "✋ Code verworfen, Ruhemodus bleibt."}
            return {"ok": False, "text": "Nichts zum Abbrechen."}

    def cancel(self) -> dict:
        with self.lock:
            if self.due:
                self.timer.cancel()
                self.timer = self.due = None
                log("cancelled")
                return {"ok": True, "text": "✋ Neustart abgebrochen."}
            if self.code:
                self.code = None
                return {"ok": True, "text": "✋ Code verworfen, kein Neustart."}
            return {"ok": False, "text": "Nichts zum Abbrechen."}

    def fire(self):
        with self.lock:
            if not self.due:
                return
            self.timer = self.due = None
            b = self.blockers()
            if b:
                notify("Reboot NICHT ausgeführt — inzwischen läuft: " + ", ".join(b), "warn")
                log("fire_blocked", units=b)
                return
            now = self.clock()
            self.st["pending"] = {"ts": now}
            self.save()
            try:
                fd = os.open(os.path.join(GO_DIR, "go"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(json.dumps({"ts": now, "nonce": secrets.token_hex(8)}))
                log("fired", ts=now)
            except OSError as e:
                self.st.pop("pending", None)
                self.save()
                notify(f"Reboot NICHT ausgeführt — Anforderung nicht schreibbar ({type(e).__name__}).", "alarm")
                log("fire_failed", error=type(e).__name__)

    def handle(self, req: dict) -> dict:
        op = req.get("op")
        if not self.rate_ok():
            return {"ok": False, "text": "Zu viele Anfragen, bitte kurz warten."}
        if op == "challenge":
            return self.challenge()
        if op == "confirm":
            return self.confirm(str(req.get("code") or ""))
        if op == "cancel":
            return self.cancel()
        if op == "status":
            return {"ok": True, "text": self.status_text()}
        if op == "an_challenge":
            return self.an_challenge()
        if op == "an_confirm":
            return self.an_confirm(str(req.get("code") or ""))
        if op == "an_cancel":
            return self.an_cancel()
        if op == "zu_challenge":
            return self.zu_challenge()
        if op == "zu_confirm":
            return self.zu_confirm(str(req.get("code") or ""))
        if op == "zu_cancel":
            return self.zu_cancel()
        return {"ok": False, "text": "unbekannte Operation"}


# --- Signal ----------------------------------------------------------------------
def parse_command(text: str):
    """'/reboot …', '/an …' bzw. '/zurück …' -> Anfrage-dict; andere Texte -> None."""
    a = str(text or "").strip().split()
    for cmd, pre in (("/an", "an"), ("/zurück", "zu"), ("/zurueck", "zu")):
        if a and a[0].lower() == cmd:
            b = [x.lower() for x in a[1:]]
            if not b:
                return {"op": f"{pre}_challenge"}
            if b[0] in ("abbruch", "abbrechen", "stop", "cancel", "nein"):
                return {"op": f"{pre}_cancel"}
            return {"op": f"{pre}_confirm", "code": b[0] if len(b) == 1 else ""}
    if not a or a[0].lower() != "/reboot":
        return None
    a = [x.lower() for x in a[1:]]
    if a and a[0] == "privatius":
        a = a[1:]
    if not a:
        return {"op": "challenge"}
    if a[0] in ("abbruch", "abbrechen", "stop", "cancel", "nein"):
        return {"op": "cancel"}
    if a[0] in ("status", "?", "hilfe"):
        return {"op": "status"}
    return {"op": "confirm", "code": a[0] if len(a) == 1 else ""}


OWNER_UUID = ""   # optional aus der Config ("owner_uuid"); gesetzt -> sourceUuid muss passen


def handle_envelope(rb: Rebooter, owner: str, env: dict, now=None):
    """Eine signal-cli-Nachricht prüfen. Gibt die Antwort zurück (oder None = ignoriert)."""
    now = time.time() if now is None else now
    dm = env.get("dataMessage") if isinstance(env, dict) else None
    if not isinstance(dm, dict):
        return None                                   # Sync-/Empfangs-/Tipp-Meldungen
    req = parse_command(dm.get("message"))
    if req is None:
        return None
    if dm.get("groupInfo") or dm.get("groupV2"):
        log("ignored_group")
        return None
    src = str(env.get("sourceNumber") or env.get("source") or "")
    if not (owner and hmac.compare_digest(src.encode(), owner.encode())):
        log("ignored_sender")                         # fremde Absender: keine Antwort, keine Nummer im Log
        return None
    # 2026-11-24 (Sicherheitsreview): die Nummer allein ist übertragbar (Neuregistrierung nach SIM-Tausch,
    # wenn die Registrierungssperre verfallen ist). Mit "owner_uuid" in der Config zählt zusätzlich die ACI.
    if OWNER_UUID:
        su = str(env.get("sourceUuid") or "")
        if not hmac.compare_digest(su.encode(), OWNER_UUID.encode()):
            log("ignored_sender_uuid")
            notify("⚠️ privatius-reboot: Befehl von der Besitzernummer, aber mit fremder Signal-Identität "
                   "(UUID) — ignoriert. Nummer neu registriert?", "alarm")
            return None
    ts = env.get("timestamp") or dm.get("timestamp") or 0
    if not isinstance(ts, (int, float)) or abs(now - ts / 1000) > MAX_AGE:
        res = {"ok": False, "text": "Nachricht zu alt (oder Uhrzeit falsch) — bitte neu senden."}
    else:
        res = rb.handle(req)
    log("signal_req", op=req["op"], ok=res.get("ok"))
    if req["op"] == "status":
        res["text"] += "\nNeustart: /reboot  ·  Abbruch: /reboot abbruch"
    return res


def reply(res: dict):
    if res.get("silent"):
        return
    # Uhrzeit anhängen: der Broker unterdrückt gleiche Texte 10 min lang
    notify(res["text"] + f"  [{time.strftime('%H:%M:%S')}]", "info" if res.get("ok") else "warn")


def listen(rb: Rebooter, owner: str):
    """Dauerhaft am Lese-Feed mithören; bei Abbruch neu verbinden.
    2026-11-25 (Übernahme aus Vergleich): nur lesen — auf den Socket wird nie geschrieben
    (der Feed würde die Verbindung sonst trennen)."""
    wait = 2
    while True:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.connect(SIGNAL_SOCK)
                log("signal_connected", sock=SIGNAL_SOCK)
                wait = 2
                for line in s.makefile("rb"):
                    if len(line) > 1 << 20:
                        continue
                    try:
                        msg = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(msg, dict) or msg.get("method") != "receive":
                        continue
                    env = (msg.get("params") or {}).get("envelope")
                    res = handle_envelope(rb, owner, env)
                    if res:
                        reply(res)
            log("signal_closed")
        except OSError as e:
            log("signal_error", error=type(e).__name__)
        time.sleep(wait)
        wait = min(wait * 2, 60)


def load_owner() -> str:
    global OWNER_UUID
    with open(CONFIG, encoding="utf-8") as f:
        cfg = json.load(f)
    owner = str(cfg.get("owner") or "")
    if not re.fullmatch(r"\+[1-9][0-9]{6,15}", owner):
        raise RuntimeError("owner in der Config fehlt/ungültig")
    u = str(cfg.get("owner_uuid") or "").lower()
    if u and not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", u):
        raise RuntimeError("owner_uuid in der Config ungültig")
    OWNER_UUID = u
    return owner


def sd_notify(msg: str):
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.connect(addr)
        s.sendall(msg.encode())


def main() -> int:
    owner = load_owner()
    rb = Rebooter()
    rb.after_boot()
    b = rb.blockers()
    log("start", version=VERSION, systemctl_ok="systemctl nicht abfragbar" not in b)
    sd_notify("READY=1")
    listen(rb, owner)
    return 0


if __name__ == "__main__":
    sys.exit(main())
