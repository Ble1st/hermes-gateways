"""privatius-guard v4.1 (Container-Port) — Ziel: /home/hermes/.hermes/plugins/privatius-guard/ (im Gateway read-only)

Gegenüber v1 (privatus-guard):
  - Kein sudo, kein subprocess mit Root-Rechten. /notaus legt nur eine
    Anforderungsdatei in /run/privatius-notaus/ ab; root (privatius-notaus.path)
    prüft und führt aus. Aufheben (/an) macht seit 2026-11-24 nur noch der Dienst
    privatius-reboot mit Einmal-Code — Hermes kann den Notaus nicht mehr aufheben.
  - Canary und Secret-Schwärzung macht jetzt llmproxy (zentral, vor Mistral) —
    hier entfallen pre_llm_call/transform_* (kein Canary mehr in User-Nachrichten,
    das war 2026-10-31 die Ursache der Moderations-403).
  - Tool-Aufrufe werden protokolliert (nur Name, keine Argumente).

v3 (2026-11-24, Sicherheitsreview): Cron-Policy als Positivliste, Werkzeugsperre per
Präfix, Rückfragen zeigen den vollen Inhalt und „immer erlauben" gilt nur für genau
dieselben Argumente, Skill-/Gedächtnis-Schreibzugriffe brauchen Bestätigung, ohne Mensch
(Cron) werden bestätigungspflichtige Werkzeuge gesperrt statt nachgefragt.

v3.1 (2026-11-25): Positivliste — ein Werkzeug, das weder gesperrt noch freigegeben ist, wird gesperrt
(vorher nur protokolliert). Der Besitzer bekommt einmal pro Name eine Signal-Warnung. Freigaben ohne
Code-Änderung: werkzeuge-erlaubt.txt (root-eigen, im versiegelten Plugin-Ordner).

v3.2 (2026-11-25, fix-b8):
  - Verhaltens-Bremse: Aufrufe pro Werkzeug und Stunde (plus Gesamtzahl und Kurzzeit-Spitze) sind
    begrenzt. Darüber wird gesperrt und der Besitzer gewarnt; ruft das Modell trotzdem weiter
    (Schleife oder ferngesteuert), fordert die Bremse den NOTAUS an.
  - Ruhemodus: existiert /etc/privatius/hermes-ruhemodus (root), sind nur lesende Werkzeuge erlaubt.
    /ruhe beantragt ihn (root führt aus), aufheben nur per /zurück + Einmal-Code (privatius-reboot)
    oder SSH — wie beim NOTAUS kann Hermes ihn nicht selbst aufheben.
  - bild_erzeugen (Plugin privatius-bild) freigegeben.
"""
import hashlib
import json
import os
import stat
import re
import sqlite3
import time
import unicodedata
import urllib.request
from collections import deque

# 2026-11-30 (v4.0, Container-Port): hermes-agent laeuft rootless unter Podman im
# hermes-gateway-Pod. Notaus/Ruhe wirken direkt ueber die eingebundenen Volumes
# (Quadlet hermes-agent.container): killswitch -> llmproxy sperrt sofort, ruhe -> Guard.
# Aufheben nur per SSH (root) — der Agent selbst hebt nichts auf.
KILLSWITCH = "/etc/privatius/killswitch/llmproxy.disabled"
RUHE_FILE = "/etc/privatius/ruhe/hermes-ruhemodus"
LLMPROXY = "http://127.0.0.1:8090"
SIGNAL_FILTER = "http://127.0.0.1:8085"
NOTIFY_SOCK = "/run/sockets/notify.sock"
AUDIT = os.path.join(os.environ.get("HERMES_HOME", "/opt/data"), "logs", "guard-audit.log")


def _audit(msg: str) -> None:
    try:
        os.makedirs(os.path.dirname(AUDIT), exist_ok=True)
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%dT%H:%M:%S ") + msg + "\n")
    except OSError:
        pass


def _request(action: str) -> bool:
    """Container-Port: Direkt ueber die gemounteten Volumes (kein root-Dienst mehr).
    'stop' -> Killswitch-Datei anlegen (llmproxy sperrt jede Anfrage sofort),
    'ruhe' -> Ruhemodus-Datei anlegen. Loeschen kann sie nur root per SSH."""
    try:
        target = KILLSWITCH if action == "stop" else RUHE_FILE
        os.makedirs(os.path.dirname(target), exist_ok=True)
        st = os.lstat(target) if os.path.lexists(target) else None
        if st is not None and stat.S_ISREG(st.st_mode):
            return True                   # schon aktiv (root-eigen nach privatius-seal)
        # Sicherheitsreview 14.12.: nie einem Link folgen (seal entfernt Links sofort)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "w") as f:
            f.write(f"{action} {int(time.time())}\n")
        return True
    except OSError as e:
        _audit(f"notaus request failed: {e}")
        return False


def _http_probe(url, payload=None, tok=None):
    try:
        req = urllib.request.Request(url, method="POST" if payload else "GET",
                                     data=json.dumps(payload).encode() if payload else None,
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": "Bearer " + tok} if tok else {})})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as r:
            return r.status == 200
    except Exception:
        return False


def _services() -> str:
    """Im Container gibt es kein systemd — die Stack-Dienste werden direkt geprueft."""
    tok = os.environ.get("OPENAI_API_KEY", "")
    checks = {
        "llmproxy": _http_probe(LLMPROXY + "/healthz", tok=tok),
        "signal-rpc-filter": _http_probe(SIGNAL_FILTER + "/api/v1/rpc",
                                        payload={"jsonrpc": "2.0", "method": "version", "id": 1}),
        "signal-broker": os.path.exists(NOTIFY_SOCK),
        "email-gateway": os.path.exists("/run/sockets/email-feed.sock"),
    }
    bad = [k for k, ok in checks.items() if not ok]
    return "alle aktiv" if not bad else "NICHT aktiv: " + ", ".join(bad)


def _proxy_health() -> str:
    tok = os.environ.get("OPENAI_API_KEY", "")
    try:
        req = urllib.request.Request(LLMPROXY + "/healthz", headers={"Authorization": "Bearer " + tok})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as r:
            d = json.loads(r.read())
        return f"llmproxy {d.get('version', '?')} {'OK' if d.get('ok') else 'GESPERRT (Notaus/Köder)'}"
    except Exception as e:
        return f"llmproxy nicht erreichbar ({type(e).__name__})"


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _ago(ts) -> str:
    s = max(0, int(time.time()) - int(ts))
    return f"{s // 60} min" if s < 7200 else (f"{s // 3600} h" if s < 172800 else f"{s // 86400} Tagen")


def _health() -> str:
    return "Healthcheck: im Container nicht verfügbar (Host-diagnose per SSH)"


def _dns() -> str:
    return "DNS: im Container nicht verfügbar"


def _updates() -> str:
    return "Updates: im Container nicht verfügbar (Host per SSH)"


def _truenas() -> str:
    return "TrueNAS: nicht angebunden"


def cmd_notaus(raw_args):
    _audit("NOTAUS angefordert")
    if not _request("stop"):
        return "NOTAUS konnte nicht gesetzt werden — bitte per SSH: touch /srv/hermes-stack/run/killswitch/llmproxy.disabled"
    return ("NOTAUS AKTIV: llmproxy ist gesperrt (keine LLM-Aufrufe mehr). Befehle wie /svcstatus "
            "funktionieren weiter. Aufheben kann nur der Besitzer per SSH: "
            "rm /srv/hermes-stack/run/killswitch/llmproxy.disabled")


# 2026-11-24 (Sicherheitsreview): /an schrieb eine "start"-Anforderung — damit konnte alles,
# was als hermes läuft (auch ein manipuliertes Modell über einen Befehl), den Notaus aufheben.
# Aufheben macht jetzt nur privatius-reboot (root-geprüft, Einmal-Code, hört direkt an signal-cli).
# Hier nur noch Platzhalter, damit "/an" bzw. "/an <Code>" nicht beim LLM landet; der Code wird
# weder ausgewertet noch zurückgegeben, und es wird keine Datei geschrieben.
def cmd_an(raw_args):
    _audit("AN: Hinweis auf privatius-reboot gegeben (keine Anforderung geschrieben)")
    return ("↪ Den NOTAUS hebt nur der Besitzer per SSH auf (ohne KI): "
            "rm /srv/hermes-stack/run/killswitch/llmproxy.disabled — danach läuft llmproxy sofort wieder.")


def cmd_ruhe(raw_args):
    # 2026-11-25 (fix-b8): nur beantragen — root (privatius-notaus.path) setzt die Datei. Einschalten ist
    # harmlos (schränkt nur ein), deshalb darf es auch dieser Befehl; aufheben nur mit Einmal-Code.
    _audit("RUHE angefordert")
    if not _request("ruhe"):
        return "Ruhemodus konnte nicht gesetzt werden — bitte per SSH: touch /srv/hermes-stack/run/guard/hermes-ruhemodus"
    return ("RUHEMODUS AN: ab gleich nur noch Auskünfte — kein Web, keine Sandbox, kein Schreiben. "
            "Aufheben kann nur der Besitzer per SSH: rm /srv/hermes-stack/run/guard/hermes-ruhemodus")


def cmd_zurueck(raw_args):
    # Platzhalter wie /an: aufheben macht privatius-reboot (ohne KI, mit Einmal-Code), hier nichts.
    _audit("ZURÜCK: Hinweis auf privatius-reboot gegeben (keine Anforderung geschrieben)")
    return ("↪ Den Ruhemodus hebt nur der Besitzer per SSH auf: "
            "rm /srv/hermes-stack/run/guard/hermes-ruhemodus")


def cmd_weiter(raw_args):
    """2026-11-30 (v4.3): NOTAUS/Ruhemodus aufheben mit Code per Signal.
    /weiter        -> root (privatius-seal) erzeugt einen Code und schickt ihn per signal-broker an den Besitzer
    /weiter <code> -> root prüft den Code (einmalig, 5 Min) und hebt auf.
    Hermes sieht den Code nie (erzeugt/gespeichert als root, Versand direkt über notify.sock). /weiter und
    Terminal laufen im selben Prozess — direktes Löschen der Notaus-Datei ist deshalb bewusst unmöglich."""
    active = [n for n, p in (("NOTAUS", KILLSWITCH), ("RUHEMODUS", RUHE_FILE)) if os.path.exists(p)]
    if not active:
        return "Es war weder NOTAUS noch Ruhemodus aktiv."
    code = (str(raw_args or "").strip().split() or [""])[0]
    if code and not re.fullmatch(r"[A-Za-z0-9-]{4,40}", code):
        return "Code-Format ungültig."
    req = os.path.join(os.path.dirname(KILLSWITCH), "weiter-" + os.urandom(6).hex() + ".req")
    try:
        fd = os.open(req, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, (code or "NEU").encode())
        finally:
            os.close(fd)
    except OSError as e:
        _audit(f"WEITER Anfrage nicht ablegbar: {e}")
        return "⚠️ Anfrage konnte nicht abgelegt werden — bitte per SSH aufheben."
    _audit("WEITER " + ("Code geprüft" if code else "Code angefordert"))
    res = req + ".res"
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline and not os.path.exists(res):
        time.sleep(0.25)
    try:
        with open(res, encoding="utf-8") as f:
            answer = f.read(500).strip()
    except OSError:
        _audit("WEITER keine Antwort von privatius-seal")
        return "⚠️ Keine Antwort vom Prüfdienst — bitte nochmal versuchen oder per SSH aufheben."
    _audit("WEITER Antwort: " + _clean(answer, 80))
    return answer


def cmd_email_freigabe(raw_args):
    """2026-11-30: /jaemail <token> und /neinemail <token> — die Freigabe selbst wertet der email-gateway
    über den Filter-Feed aus (direkt aus Signal). Als Befehl landet die Antwort nicht beim Sprachmodell;
    Hermes quittiert nur."""
    tok = (str(raw_args or "").strip().split() or [""])[0]
    if not re.fullmatch(r"[0-9a-fA-F]{6}", tok):
        return "Bitte mit Token: /jaemail <token> bzw. /neinemail <token> (6 Zeichen aus der Freigabe-Nachricht)."
    _audit(f"EMAIL-Freigabe-Befehl {tok.lower()}")
    return f"📧 Antwort zu {tok.lower()} ist beim email-gateway — die Bestätigung kommt gleich per Signal."


def _zustand() -> str:
    na = "NOTAUS AKTIV" if os.path.exists(KILLSWITCH) else "kein Notaus"
    return na + (" · RUHEMODUS AN" if ruhe_aktiv() else "")


def cmd_svcstatus(raw_args):
    return f"Dienste: {_services()} · {_zustand()}"


def cmd_lage(raw_args):
    return "\n".join([f"LAGE · Dienste: {_services()} · {_zustand()}",
                      _proxy_health(), _health(), _truenas(), _dns(), _updates()])


def security_report(args=None, **kw):
    return json.dumps({"report": cmd_lage("")}, ensure_ascii=False)


# --- Cron-Policy (2026-11-13) -------------------------------------------------
# Ein Cron-Job läuft unbeaufsichtigt und dauerhaft — ideales Ziel für Prompt-Injection
# (z.B. aus Webseiten/Kalendereinträgen). Deshalb hart begrenzt, unabhängig vom Modell:
# 2026-11-24 (Sicherheitsreview): gleich wie platform_toolsets.cron — Kalender (Schreiben ist ohne
# Mensch gesperrt, s. _unattended), Wetter, TrueNAS lesend. Kein web_fetch, keine Sandbox, kein
# Gedächtnis/Skills, kein signal_notify: das Morgenbriefing braucht nur weather, calendar_list,
# tasks_list und truenas_status.
CRON_TOOLSETS = {"privatius-calendar", "privatius-weather", "privatius-ext"}
# 2026-11-24 (Sicherheitsreview): Aktionen als Positivliste. Vorher wurde nur .lower() gemacht und
# alles außer create/update durchgewunken — " create" oder eine neue Upstream-Aktion ging ungeprüft durch.
CRON_ACTIONS = {"list", "pause", "resume", "remove", "run", "cancel", "create", "update"}
# 2026-11-24 (Sicherheitsreview): erlaubte Felder für create/update als Positivliste (abgeglichen mit
# cron/jobs.json). Jedes andere nicht leere Feld blockiert — vorher gab es nur eine Sperrliste, und
# skills/skill/context_from/origin gingen durch (Skills = beliebige Anweisungen im Cron-Kontext).
CRON_FIELDS = {"action", "job_id", "id", "name", "prompt", "schedule", "enabled_toolsets", "deliver",
               "failure_deliver", "timezone", "repeat", "enabled", "catch_up"}
# bei JEDER Aktion gesperrt, sobald nicht leer
CRON_FORBIDDEN_FIELDS = ("script", "monitor", "monitor_script", "monitor_url", "no_agent", "workdir",
                         "model", "provider", "base_url", "skills", "skill", "context_from", "origin")

# 2026-11-24 (Sicherheitsreview): exakte Namen reichten nicht (browser_navigate gesperrt, browser_click
# nicht; search_files, web_extract, mcp_*, image_*, a2a* fehlten ganz). Jetzt Präfixe, Vergleich in
# Kleinschreibung. Kein eigenes Plugin-Werkzeug beginnt mit einem dieser Präfixe (der Test prüft das).
# 2026-11-30 (Entscheidung des Besitzers): terminal + process_manage freigegeben. Absicherung: Plugins,
# hooks, config.yaml und .env sind read-only in den Container gemountet; Notaus-/Ruhe-Dateien werden
# per root-Path-Unit (privatius-seal) sofort root-eigen und sind fuer den Agenten nicht loeschbar.
BLOCKED_PREFIXES = ("execute", "code_exec", "write_file", "read_file", "patch",
                    "search_files", "file_", "web_extract", "web_crawl", "browser", "mcp_", "mcp-",
                    "image_", "vision", "video", "computer", "a2a", "delegate", "send_message",
                    "x_search", "kanban", "discord", "feishu", "desktop_", "bot_room", "connection")
# 2026-11-25 (v3.1, Entscheidung des Besitzers): Positivliste. Was weder gesperrt noch hier (oder in
# werkzeuge-erlaubt.txt) steht, wird GESPERRT — vorher lief es weiter und wurde nur protokolliert. Grund:
# ein künftiges Upstream-Werkzeug mit Shell-/Dateizugriff unter neuem Namen (z. B. "process_manage",
# "manage_connections") wäre sonst sofort nutzbar gewesen. Exakte Namen statt Präfixen, auch für die
# eigenen Plugins (der Test prüft, dass jedes registrierte Plugin-Werkzeug hier steht).
KNOWN_TOOLS = {
    # Platform-Toolset (Antworten/Zustellung im Signal-Chat)
    "send_message",
    # eigene Plugins (Container-Port v4.0)
    "signal_notify", "security_report",
    "web_search", "web_fetch", "weather",  # 2026-12-02: privatius-web (Container web-gateway)
    "web_recherche",  # 2026-12-05: privatius-web 2.2 (Suche + Auszüge in einem Aufruf, Wunsch des Besitzers)
    "wetter_ort_setzen",  # 2026-12-04: Standardort Wetter, Wunsch des Besitzers
    "warnungen",  # 2026-12-14: privatius-web 2.3 (NINA/DWD, nur lesen; Auftrag des Besitzers "Alltag")
    "truenas_status",  # 2026-12-04: privatius-ext 2.0 (ext-gateway-Container, TrueNAS nur lesend)
    # 2026-12-05: privatius-ext 2.1 (Auftrag des Besitzers "Phase 2 SSH auf externe Server", Stufe "Status +
    # feste Aktionen"). server_aktion führt nichts aus: das ext-gateway schickt dem Besitzer einen Code direkt
    # per Signal und führt erst nach /serverok <code> aus — auch ein Socket-Aufruf aus dem Terminal reicht nicht.
    "server_status", "server_logs", "server_aktion",
    # 2026-12-14: privatius-pentest (autorisierte Scans eigener Ziele; Start/Bestätigung per Code wie server_aktion)
    "pentest_ziele", "pentest_start", "pentest_bericht",
    # 2026-12-14: privatius-anruf (Auftrag des Besitzers: auf Wunsch, aus Zeitplänen und wenn dringend; Nummer und
    # Grenzen nur am Server, danach Gespräch nur mit PIN) — bewusst NICHT in NUR_MIT_MENSCH
    "anrufen",
    "muell_termine",  # 2026-12-14: privatius-calendar 2.2, Abfuhrtermine Abfallbetrieb <REGION> (nur lesen)
    "mail_lesen", "mail_senden",  # 2026-12-02: privatius-mail
    "brain_search", "brain_remember", "brain_correct", "brain_forget", "brain_overview",  # privatius-brain
    "bild_erzeugen",  # 2026-12-03: privatius-bild
    # 2026-12-04: privatius-calendar (Radicale-Container im Pod; Auftrag des Besitzers "Kalender und Aufgaben")
    "calendar_list", "calendar_create", "calendar_update", "calendar_delete",
    "tasks_list", "todo_create", "todo_complete", "todo_delete", "contacts_search",
    "document_read",  # 2026-12-02: privatius-docs, nur Dateien aus dem Eingangs-Cache
    "dokument_ablegen", "dokumente_suchen",  # 2026-12-14: privatius-docs 2.1, Archiv (Auftrag "Alltag")
    # Upstream-Toolsets, die in platform_toolsets freigegeben sind
    "memory", "todo", "todo_list", "clarify", "session_search", "cronjob", "cronjob_manage",
    "skills_list", "skill_view", "skill_manage", "text_to_speech",
    # 2026-12-14: Skills sind im Container nur lesbar -> Vorschlag an den Besitzer (privatius-skills, Code per Signal)
    "skill_vorschlagen",
    # 2026-12-14: Python-Pakete für die Sandbox beantragen (privatius-pakete, Freigabe per Code)
    "paket_beantragen",
    # 2026-11-30: Shell im Container (uid 10000, ohne Capabilities)
    "terminal", "process_manage",
    # 2026-12-14 (Entscheidung des Besitzers): Hilfs-Agenten (advanced-delegation), nur mit Mensch im Chat.
    # Geprüft: Hilfs-Agenten laufen durch denselben tool_executor -> dieser Guard prüft auch ihre Werkzeuge.
    "delegate_task",
    # 2026-12-14: Datei-Werkzeuge (Sandbox), siehe DATEI_TOOLS
    "write_file", "patch", "read_file", "search_files",
}
# Ausnahmen von BLOCKED_PREFIXES (exakte Namen, Entscheidung des Besitzers)
# 2026-12-14 (Entscheidung des Besitzers, "autonom freigeben"): Datei-Werkzeuge laufen mit dem dispatch-Backend
# in der Terminal-Sandbox (ShellFileOperations: kein Netz, keine Hermes-Daten; /arbeit = Besitzers Arbeitsordner) —
# nicht im Hermes-Container. Ohne Rückfrage und ohne "nur mit Mensch". execute_code bleibt gesperrt.
DATEI_TOOLS = {"write_file", "patch", "read_file", "search_files"}
PREFIX_AUSNAHMEN = {"delegate_task"} | DATEI_TOOLS
SHELL_TOOLS = {"terminal", "process_manage"}
# 2026-12-02: fremde Webinhalte nur mit Mensch im Chat (Prompt-Injection, Datenabfluss)
NUR_MIT_MENSCH = SHELL_TOOLS | {"delegate_task", "skill_vorschlagen", "paket_beantragen", "web_search", "web_fetch", "web_recherche", "mail_lesen", "bild_erzeugen",
                                "brain_remember", "brain_correct", "brain_forget",
                                # 2026-12-04: Kalender-Schreiben ohne Rückfrage und Kontakte nicht aus Cron
                                # (Termintexte von außen = möglicher Prompt-Injection-Weg)
                                "todo_create", "todo_complete", "contacts_search", "wetter_ort_setzen",
                                # 2026-12-05: Log-Zeilen fremder Server (Injection-Weg), Aktionsanfragen nicht aus Cron
                                "server_logs", "server_aktion",
                                # 2026-12-14: Ablage schreibt Dateien -> nur mit Mensch
                                "dokument_ablegen",
                                # 2026-12-14: Pentest nur mit Mensch; Scan-Berichte sind fremde Daten (Injection-Weg)
                                "pentest_start", "pentest_bericht"}
# Zusätzliche Freigaben ohne Code-Änderung: eine Zeile pro Werkzeugname, "#" für Kommentare. root-eigen
# (liegt im versiegelten Plugin-Ordner), gelesen beim Start des Gateways. Eine Zeile "*" schaltet auf das
# alte Verhalten zurück (unbekannte Werkzeuge nur protokollieren) — Notbehelf nach einem Update.
# Gesperrte Präfixe (BLOCKED_PREFIXES) lassen sich hier NICHT freigeben.
EXTRA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "werkzeuge-erlaubt.txt")
_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_.:-]{0,79}")
_SEEN_UNKNOWN: set = set()
_WARNED_UNKNOWN: set = set()
MAX_UNKNOWN_WARNINGS = 10          # Signal-Warnungen pro Gateway-Lauf (gegen Flut durch erfundene Namen)


def load_extra(path=None):
    """(Freigaben, nur_protokollieren) aus werkzeuge-erlaubt.txt; fehlt die Datei: (leer, False)."""
    names, log_only = set(), False
    try:
        with open(path or EXTRA_FILE, encoding="utf-8") as f:
            for line in f:
                t = line.split("#", 1)[0].strip().lower()
                if not t:
                    continue
                if t == "*":
                    log_only = True
                elif _NAME_RE.fullmatch(t) and not t.startswith(BLOCKED_PREFIXES):
                    names.add(t)
                else:
                    _audit(f"werkzeuge-erlaubt.txt: Eintrag ignoriert ({t[:80]!r})")
    except FileNotFoundError:
        pass
    except (OSError, UnicodeError) as e:          # unlesbar: nur die eingebaute Liste gilt (fail closed)
        _audit(f"werkzeuge-erlaubt.txt nicht lesbar: {type(e).__name__}")
    return names, log_only


EXTRA_TOOLS, UNKNOWN_LOG_ONLY = load_extra()


# --- Ruhemodus (2026-11-25, fix-b8) --------------------------------------------------------------------
# Nur Werkzeuge, die nichts verändern und nichts Fremdes hereinholen. Kein Web (Prompt-Injection-Quelle),
# keine Sandbox, keine Dokumente, kein Schreiben in Kalender/Aufgaben/Gedächtnis/Skills/Cron, keine Bilder.
RUHE_ERLAUBT = {"security_report", "session_search", "clarify",
                "skills_list", "skill_view", "todo", "todo_list", "signal_notify", "text_to_speech"}
_RUHE_CACHE = [0.0, False]


def ruhe_aktiv() -> bool:
    """Ruhemodus an? (Datei von root; 2 s zwischengespeichert). Nicht lesbar/prüfbar -> an (fail closed)."""
    now = time.monotonic()
    if now - _RUHE_CACHE[0] > 2.0:
        try:
            os.stat(RUHE_FILE)
            _RUHE_CACHE[1] = True
        except FileNotFoundError:
            _RUHE_CACHE[1] = False
        except OSError:
            _RUHE_CACHE[1] = True
        _RUHE_CACHE[0] = now
    return _RUHE_CACHE[1]


# --- Verhaltens-Bremse (2026-11-25, fix-b8) ------------------------------------------------------------
# (Höchstzahl, Fenster in s). "*" = alle Werkzeuge zusammen. Ein Mensch im Chat kommt nicht annähernd an
# diese Zahlen; eine Schleife oder ein per Prompt-Injection gesteuerter Massenabruf schon.
BREMSE = {
    "*": (150, 3600), "*kurz": (40, 120),
    "send_message": (60, 3600), "signal_notify": (20, 3600),
    "cronjob": (20, 3600), "cronjob_manage": (20, 3600), "skill_manage": (10, 3600),
    "text_to_speech": (60, 3600), "bild_erzeugen": (10, 3600),
}
# Wird trotz Sperre weiter gerufen: so viele gesperrte Versuche im selben Fenster -> NOTAUS anfordern
BREMSE_NOTAUS_NACH = 20
_BR_OK: dict = {}          # key -> deque der erlaubten Zeitpunkte
_BR_BLOCK: dict = {}       # key -> deque der gesperrten Zeitpunkte
_BR_WARNED: dict = {}      # key -> Zeitpunkt der letzten Warnung
_BR_NOTAUS = [False]


def _bremse_keys(name: str):
    keys = ["*kurz", "*"]
    if name in BREMSE:
        keys.append(name)
    return keys


def _purge(dq, now, win):
    while dq and now - dq[0] >= win:
        dq.popleft()


def bremse(name: str, now: float | None = None):
    """None = frei (und gezählt), sonst Grund. Gesperrte Versuche zählen nicht als Aufruf."""
    now = time.monotonic() if now is None else now
    for k in _bremse_keys(name):
        lim, win = BREMSE[k]
        dq = _BR_OK.setdefault(k, deque())
        _purge(dq, now, win)
        if len(dq) >= lim:
            bq = _BR_BLOCK.setdefault(k, deque())
            _purge(bq, now, win)
            bq.append(now)
            what = "alle Werkzeuge" if k.startswith("*") else k
            span = f"{win // 60} min" if win >= 120 else f"{win} s"
            _audit(f"BREMSE {_clean(name, 80)} {len(dq)}/{span}" + ("" if k == name else f" ({what})"))
            if now - _BR_WARNED.get(k, -1e9) >= win:
                _BR_WARNED[k] = now
                _notify("warn", f"privatius-guard: Bremse — {what} {len(dq)}× in {span}, weitere Aufrufe "
                                "gesperrt. Läuft Hermes in einer Schleife oder wird er gesteuert?")
            if len(bq) >= BREMSE_NOTAUS_NACH and not _BR_NOTAUS[0]:
                _BR_NOTAUS[0] = True
                _audit(f"BREMSE-NOTAUS {_clean(name, 80)}")
                ok = _request("stop")
                _notify("alarm", f"privatius-guard: Bremse — {what} wird trotz Sperre weiter aufgerufen "
                                 f"({len(bq)} gesperrte Versuche). NOTAUS {'angefordert' if ok else 'NICHT anforderbar — bitte /notaus'}.")
            return f"zu viele Aufrufe ({what}: {len(dq)} in {span}) — Pause"
    for k in _bremse_keys(name):
        _BR_OK[k].append(now)
    return None


def _notify(level: str, text: str) -> None:
    try:
        import socket as _s
        with _s.socket(_s.AF_UNIX, _s.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect("/run/sockets/email-notify.sock")  # 2026-12-02: notify.sock ist fuer uid 10000 gesperrt
            s.sendall(json.dumps({"text": text, "level": level}, ensure_ascii=False).encode() + b"\n")
            s.makefile().readline()
    except Exception:
        pass

HERMES_DIR = os.environ.get("HERMES_HOME", os.path.expanduser("~/.hermes"))
JOBS_FILE = os.path.join(HERMES_DIR, "cron", "jobs.json")
BRAIN_DB = os.path.join(HERMES_DIR, "memory", "brain.db")


def _empty(v) -> bool:
    return v is None or v is False or v == "" or v == [] or v == {} or (isinstance(v, str) and not v.strip())


def _as_dict(args) -> dict:
    # 2026-11-24 (Sicherheitsreview): falls Upstream die Argumente als JSON-Text übergibt, trotzdem prüfen
    # (vorher wurde daraus {} — und eine leere Cron-Aktion galt als unkritisch).
    if isinstance(args, dict):
        return args
    if isinstance(args, str):
        try:
            d = json.loads(args)
            return d if isinstance(d, dict) else {}
        except ValueError:
            return {}
    return {}


def _owner() -> str:
    return (os.environ.get("SIGNAL_HOME_CHANNEL") or "").strip()


def _deliver_ok(value) -> bool:
    # 2026-11-24 (Sicherheitsreview): "origin" gestrichen — das ist der Chat, in dem der Job angelegt
    # wurde (kann eine Gruppe sein), nicht zwingend der Besitzer. Nur noch signal (Heimkanal), local
    # oder signal:<Besitzer>. Kein Text = Feld nicht gesetzt (Prüfung auf Pflicht macht cron_policy).
    if value is None or value == "":
        return True
    if not isinstance(value, str):
        return False
    owner = _owner()
    for part in value.split(","):
        t = part.strip()
        if t in ("local", "signal"):
            continue
        if owner and t == f"signal:{owner}":
            continue
        return False
    return True


def cron_policy(args: dict):
    """None = erlaubt, sonst Grund (str)."""
    # 2026-11-24 (Sicherheitsreview): normalisieren (strip) und unbekannte Aktionen blockieren.
    action = str(args.get("action") or "").strip().lower()
    if action not in CRON_ACTIONS:
        return f"Aktion '{_clean(action, 40)}' unbekannt oder fehlt"
    for f in CRON_FORBIDDEN_FIELDS:
        if not _empty(args.get(f)):
            return f"Feld '{f}' ist für Cron-Jobs gesperrt"
    if action not in ("create", "update"):
        return None                       # list/pause/remove/cancel frei; run/resume -> Rückfrage
    extra = sorted(str(k) for k, v in args.items() if k not in CRON_FIELDS and not _empty(v))
    if extra:
        return "Feld(er) für Cron-Jobs nicht erlaubt: " + ", ".join(_clean(k, 40) for k in extra[:5])
    ts = args.get("enabled_toolsets")
    # 2026-12-04: ohne Liste nimmt Hermes platform_toolsets.cron plus automatisch alle Plugin-Toolsets,
    # die dort nicht als "known" stehen -> beim Anlegen immer ausdrücklich angeben.
    if action == "create" and ts is None:
        return "enabled_toolsets fehlt (erlaubt: " + ", ".join(sorted(CRON_TOOLSETS)) + ")"
    if ts is not None:
        if not isinstance(ts, list) or not all(isinstance(x, str) for x in ts):
            return "enabled_toolsets muss eine Liste sein"
        bad = sorted(set(ts) - CRON_TOOLSETS)
        if bad:
            return "Toolsets für Cron nicht erlaubt: " + ", ".join(_clean(b, 40) for b in bad)
    # 2026-11-24 (Sicherheitsreview): ohne deliver setzt Upstream beim Anlegen vermutlich "origin" ein
    # -> beim Anlegen muss das Zustellziel ausdrücklich angegeben sein.
    if action == "create" and _empty(args.get("deliver")):
        return "Zustellziel 'deliver' fehlt (erlaubt: signal oder local)"
    for f in ("deliver", "failure_deliver"):
        if not _deliver_ok(args.get(f)):
            return f"Zustellziel '{f}' nicht erlaubt (nur signal/local bzw. signal an den Besitzer)"
    return None


# --- Bestätigungen (2026-11-13) -----------------------------------------------
# Aktionen mit Folgen gehen über Hermes' Freigabe-Gate: im Signal-Chat kommt eine Rückfrage,
# erst nach Bestätigung des Besitzers läuft das Werkzeug. Das Modell kann das nicht umgehen
# (läuft vor dem Werkzeug).
# 2026-11-24 (Sicherheitsreview): Der frühere Verweis auf "approvals.cron_mode: deny" stimmte nicht
# (Schlüssel weder gesetzt noch dokumentiert). Ohne Mensch wird jetzt hier selbst gesperrt (_unattended),
# zusätzlich security.approval.transport_fallback: deny in config.yaml.
CONFIRM_TOOLS = {"calendar_create": "Termin anlegen", "calendar_update": "Termin ändern",
                 "calendar_delete": "Termin löschen", "todo_delete": "Aufgabe löschen",
                 # 2026-11-24 (Sicherheitsreview): können jede Erinnerung (auch das Kernprofil) überschreiben
                 # bzw. archivieren — per Prompt-Injection ein Weg, das Gedächtnis umzuschreiben.
                 "brain_correct": "Erinnerung berichtigen", "brain_forget": "Erinnerung vergessen"}
CONFIRM_CRON_ACTIONS = {"create": "Automatik (Cron-Job) anlegen", "update": "Automatik (Cron-Job) ändern",
                        "remove": "Automatik (Cron-Job) löschen",
                        # 2026-11-24 (Sicherheitsreview): run/resume setzen einen (evtl. alten, ungeprüften)
                        # Job in Gang — vorher ohne Rückfrage.
                        "run": "Automatik (Cron-Job) jetzt ausführen",
                        "resume": "Automatik (Cron-Job) fortsetzen"}
# 2026-11-24 (Sicherheitsreview): Skills werden in späteren Sitzungen (auch Cron) als Anweisungen geladen
# -> jeder schreibende Skill-Zugriff (skill_manage, Hub-Installation, ...) braucht eine Bestätigung.
SKILL_READONLY = re.compile(r"skills?_(list|view|read|search|get|show|info)")
# Felder, die zuerst bzw. zuletzt (lang, vollständig bis LONG Zeichen) gezeigt werden
FIRST_KEYS = ("action", "name", "job_id", "id", "uid", "title", "start", "end", "duration_min", "schedule",
              "deliver", "failure_deliver", "enabled_toolsets", "category", "file_path", "path")
LONG_KEYS = ("prompt", "description", "text", "content", "file_content", "old_string", "new_string")
SHORT, LONG, MAX_MSG = 300, 1500, 3800


def _clean(v, n: int = SHORT) -> str:
    """Einzeilig, ohne Steuer-/Formatzeichen (Bidi, Zero-Width), Zeilenumbruch sichtbar als ⏎."""
    # 2026-11-24 (Sicherheitsreview): Inhalte dürfen in der Rückfrage keine eigenen Zeilen fälschen
    # (z.B. "\ndeliver: signal") oder per Bidi-Steuerzeichen anders aussehen, als sie sind.
    if isinstance(v, (dict, list, tuple)):
        v = json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
    t = re.sub(r"\r\n?|[\u2028\u2029\x85\x0b\x0c]", "\n", str(v))
    t = "".join(ch if ch == "\n" or not unicodedata.category(ch).startswith("C") else " " for ch in t)
    # 2026-12-16 (Sonar S8786): Leerraum um Zeilenumbrüche ohne Backtracking-Stern vor \n —
    # läuft linear und ist äquivalent (die nächste Zeile normalisiert \s+ sowieso).
    t = " ⏎ ".join(zeile.strip(" \t") for zeile in t.split("\n"))
    t = re.sub(r"\s+", " ", t).strip()
    if len(t) > n:
        t = t[:n] + f" … [gekürzt, insgesamt {len(t)} Zeichen]"
    return t


def _render(what: str, args: dict, extra=()) -> str:
    # 2026-11-24 (Sicherheitsreview): vorher wurde der Cron-Prompt auf 80 Zeichen gekürzt und
    # skills/enabled_toolsets gar nicht gezeigt. Jetzt alle Felder, lange Texte bis 1500 Zeichen.
    keys = [k for k in FIRST_KEYS if k in args]
    keys += sorted(str(k) for k in args if k not in FIRST_KEYS and k not in LONG_KEYS)
    keys += [k for k in LONG_KEYS if k in args]
    lines = [what]
    for k in keys:
        v = args.get(k)
        if v is None or v == "" or v == [] or v == {}:
            continue
        lines.append(f"• {_clean(k, 40)}: {_clean(v, LONG if k in LONG_KEYS else SHORT)}")
    lines += list(extra)
    lines.append("(„Immer erlauben“ gilt nur für genau diese Angaben.)")
    msg = "\n".join(lines)
    return msg if len(msg) <= MAX_MSG else msg[:MAX_MSG] + " … [Rückfrage gekürzt]"


def _stored_job(job_id):
    """Gespeicherter Job aus cron/jobs.json (nur lesen) — damit run/resume/remove zeigen, WAS läuft."""
    d = _read_json(JOBS_FILE)
    jobs = d.get("jobs") if isinstance(d, dict) else None
    if job_id in (None, "") or not isinstance(jobs, list):
        return None
    for j in jobs:
        if isinstance(j, dict) and str(j.get("id")) == str(job_id):
            return j
    return None


def _memory_row(mid):
    """(art, wichtigkeit, text) der Erinnerung aus brain.db, nur lesend; None wenn nicht lesbar."""
    try:
        con = sqlite3.connect(f"file:{BRAIN_DB}?mode=ro", uri=True, timeout=2)
        try:
            return con.execute("SELECT kind, importance, text FROM memories WHERE id=?", (int(mid),)).fetchone()
        finally:
            con.close()
    except (sqlite3.Error, ValueError, TypeError, OverflowError):
        return None


def confirm_message(tool_name: str, args: dict):
    """None = keine Rückfrage nötig, sonst Text der Rückfrage."""
    name = str(tool_name or "").strip().lower()
    extra = []
    if name in CONFIRM_TOOLS:
        what = CONFIRM_TOOLS[name]
        if name in ("brain_correct", "brain_forget"):
            row = _memory_row(args.get("id"))
            extra.append(f"• bisher: [{row[0]}, Wichtigkeit {row[1]}] {_clean(row[2], LONG)}" if row
                         else "• bisher: (Erinnerung nicht lesbar oder nicht vorhanden)")
    elif name.startswith("cronjob") and str(args.get("action") or "").strip().lower() in CONFIRM_CRON_ACTIONS:
        what = CONFIRM_CRON_ACTIONS[str(args.get("action")).strip().lower()]
        job = _stored_job(args.get("job_id") or args.get("id"))
        if job:
            shown = {k: job.get(k) for k in ("name", "schedule_display", "deliver", "enabled_toolsets", "skills",
                                             "skill", "script", "context_from", "prompt") if not _empty(job.get(k))}
            extra.append("• gespeicherter Job: " + "; ".join(
                f"{k}={_clean(v, LONG if k == 'prompt' else SHORT)}" for k, v in shown.items()))
        elif str(args.get("action")).strip().lower() == "create":
            if args.get("enabled_toolsets") is None:
                extra.append("• enabled_toolsets: (Standard für Cron: " + ", ".join(sorted(CRON_TOOLSETS)) + ")")
    elif name.startswith("skill") and not SKILL_READONLY.fullmatch(name) and name != "skill_vorschlagen":
        what = f"Skill ändern/anlegen ({_clean(name, 40)}) — wird in späteren Sitzungen als Anweisung geladen"
    else:
        return None
    return _render(what, args, extra)


def rule_key(tool_name: str, args: dict) -> str:
    # 2026-11-24 (Sicherheitsreview): vorher nur Werkzeug(+Aktion) — „immer erlauben“ galt damit für
    # alle künftigen Argumente. Jetzt mit Prüfsumme der kanonischen Argumente.
    act = re.sub(r"[^a-z0-9_-]", "", str(args.get("action") or "").strip().lower())[:32]
    canon = json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    h = hashlib.sha256(canon.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    return f"privatius:{tool_name}" + (f":{act}" if act else "") + f":{h}"


# 2026-11-24 (Sicherheitsreview): Ohne Mensch (Cron, Hintergrund-Review, Gedächtnis-Flush) darf ein
# bestätigungspflichtiges Werkzeug nicht "approve" bekommen — es wird gesperrt.
# ANNAHME (gegen Upstream prüfen): welche kwargs der pre_tool_call-Hook liefert, ist nicht belegt.
# Geprüft wird defensiv: Kontext-Schlüssel mit Wert cron/…, Sitzungs-IDs "cron_…", Flags, Umgebung.
_UNATTENDED_VALUES = {"cron", "cronjob", "scheduler", "scheduled", "batch", "flush", "background",
                      "background_review", "curator", "webhook"}
_CTX_KEYS = ("platform", "source", "session_source", "session_platform", "agent_context", "context",
             "origin", "session_type", "session_kind", "run_type", "trigger", "invoker", "caller")
_ID_KEYS = ("session_id", "task_id", "session_key", "parent_session_id", "run_id")
_FLAG_KEYS = ("is_cron", "cron", "non_interactive", "unattended", "background", "headless")


def _unattended(kw: dict) -> bool:
    def val(v):
        return v.strip().lower() if isinstance(v, str) else ""
    for k in _CTX_KEYS:
        v = kw.get(k)
        vals = [val(v.get(x)) for x in ("platform", "source", "kind", "type")] if isinstance(v, dict) else [val(v)]
        if any(x in _UNATTENDED_VALUES for x in vals):
            return True
    for k in _ID_KEYS:
        if re.match(r"cron[_:\-]", val(kw.get(k))):
            return True
    if any(kw.get(k) is True for k in _FLAG_KEYS):
        return True
    if val(os.environ.get("HERMES_CRON_SESSION")) in ("1", "true", "yes"):
        return True
    return any(val(os.environ.get(e)) in _UNATTENDED_VALUES
               for e in ("HERMES_SESSION_PLATFORM", "HERMES_PLATFORM", "HERMES_SESSION_SOURCE"))


def is_known(name: str) -> bool:
    return name in KNOWN_TOOLS or name in EXTRA_TOOLS


def _note_unknown(name: str) -> None:
    """Nur im Notbehelf-Modus ("*" in werkzeuge-erlaubt.txt): einmal pro Name protokollieren."""
    if name in _SEEN_UNKNOWN or len(_SEEN_UNKNOWN) >= 1000:
        return
    _SEEN_UNKNOWN.add(name)
    _audit(f"UNBEKANNT tool {_clean(name, 80)} (weder gesperrt noch freigegeben — bitte prüfen)")


def _warn_unknown(name: str) -> None:
    """Besitzer einmal pro Name per Signal informieren, höchstens MAX_UNKNOWN_WARNINGS pro Lauf."""
    if name in _WARNED_UNKNOWN or len(_WARNED_UNKNOWN) >= MAX_UNKNOWN_WARNINGS:
        return
    _WARNED_UNKNOWN.add(name)
    # Der Name kommt vom Modell: nur zeigen, wenn er wie ein Werkzeugname aussieht
    shown = name if _NAME_RE.fullmatch(name) else "(ungültiger Name)"
    _notify("warn",
            f"privatius-guard: unbekanntes Werkzeug '{shown}' gesperrt. Wird es gebraucht: Namen als root "
            f"in {EXTRA_FILE} im Plugin-Ordner eintragen, dann Container neu starten.")


def _decide(tool_name, args, kw):
    name = str(tool_name or "").strip()
    lname = name.lower()
    a = _as_dict(args)
    _audit(f"tool {_clean(name, 80)}")
    if lname.startswith(BLOCKED_PREFIXES) and lname not in PREFIX_AUSNAHMEN:
        _audit(f"BLOCK tool {_clean(name, 80)}")
        return {"action": "block", "message": f"privatius-guard: Werkzeug '{_clean(name, 80)}' ist auf diesem Server gesperrt."}
    if not is_known(lname):
        if UNKNOWN_LOG_ONLY:
            _note_unknown(lname)
        else:
            _audit(f"BLOCK unbekannt {_clean(name, 80)}")
            _warn_unknown(lname)
            return {"action": "block", "message": f"privatius-guard: Werkzeug '{_clean(name, 80)}' ist nicht "
                                                  "freigegeben (unbekannt). Nur der Besitzer kann es freigeben."}
    if lname == "skill_manage":
        # 2026-12-14: skills/ ist read-only gemountet -> klarer Weg statt Schreibfehler
        _audit("BLOCK skill_manage (Skills nur lesbar)")
        return {"action": "block", "message": "privatius-guard: Skills sind auf diesem Server schreibgeschützt. "
                                              "Nutze skill_vorschlagen — der Besitzer übernimmt den Vorschlag per Code."}
    if lname not in RUHE_ERLAUBT and ruhe_aktiv():
        _audit(f"RUHE {_clean(name, 80)}")
        return {"action": "block", "message": f"privatius-guard: Ruhemodus aktiv — '{_clean(name, 80)}' ist gesperrt, "
                                              "nur Auskünfte. Aufheben kann nur der Besitzer (/zurück mit Einmal-Code)."}
    # 2026-11-30: Shell nur mit Mensch im Chat — nicht aus Cron/Hintergrund (Prompt-Injection per Mail o.ae.)
    if lname in NUR_MIT_MENSCH:
        try:
            alone = _unattended(kw)
        except Exception:                 # fail closed
            alone = True
        if alone:
            _audit(f"BLOCK (ohne Mensch) {_clean(name, 80)}")
            return {"action": "block", "message": f"privatius-guard: '{_clean(name, 80)}' ist ohne Mensch "
                                                  "(Cron/Hintergrund) gesperrt."}
    why = bremse(lname)
    if why:
        return {"action": "block", "message": f"privatius-guard: Bremse — {why}."}
    if lname.startswith("cronjob"):   # v0.23: "cronjob_manage"
        try:
            why = cron_policy(a)
        except Exception as e:            # fail closed
            why = f"Prüfung fehlgeschlagen ({type(e).__name__})"
        if why:
            _audit(f"BLOCK cronjob: {why}")
            _notify("warn", f"privatius-guard: Cron-Job blockiert — {why}")
            return {"action": "block", "message": f"privatius-guard: Cron-Job abgelehnt — {why}."}
    try:
        msg = confirm_message(lname, a)
    except Exception as e:                # fail closed: im Zweifel nachfragen
        msg = f"{_clean(name, 80)} (Prüfung fehlgeschlagen: {type(e).__name__})"
    if msg:
        try:
            alone = _unattended(kw)
        except Exception:                 # fail closed
            alone = True
        if alone:
            _audit(f"BLOCK (ohne Mensch) {_clean(name, 80)}")
            return {"action": "block", "message": f"privatius-guard: '{_clean(name, 80)}' braucht die Bestätigung "
                                                  "des Besitzers und ist ohne Mensch (Cron/Hintergrund) gesperrt."}
        _audit(f"CONFIRM {_clean(name, 80)}")
        return {"action": "approve", "message": msg, "rule_key": rule_key(lname, a)}
    return None


def on_pre_tool_call(tool_name=None, args=None, **kw):
    # 2026-11-24 (Sicherheitsreview): jeder unerwartete Fehler sperrt (vorher hätte eine Ausnahme im Hook,
    # je nach Upstream-Behandlung, das Werkzeug ungeprüft durchgelassen).
    try:
        return _decide(tool_name, args, kw)
    except Exception as e:
        try:
            n = _clean(tool_name, 80)
        except Exception:
            n = "?"
        _audit(f"BLOCK (Guard-Fehler {type(e).__name__}) {n}")
        return {"action": "block", "message": f"privatius-guard: Prüfung fehlgeschlagen ({type(e).__name__}) — gesperrt."}


def register(ctx):
    ctx.register_command("notaus", cmd_notaus, description="NOTAUS: sperrt llmproxy (root führt aus)")
    ctx.register_command("an", cmd_an, description="(macht der Signal-Dienst direkt, nicht Hermes) NOTAUS aufheben mit Einmal-Code")
    ctx.register_command("ruhe", cmd_ruhe, description="Ruhemodus: nur noch Auskünfte (aufheben: /zurück mit Code)")
    for n in ("zurueck", "zurück"):
        try:   # Umlaut im Befehlsnamen: falls Upstream das ablehnt, bleibt /zurueck
            ctx.register_command(n, cmd_zurueck, description="(macht der Signal-Dienst direkt) Ruhemodus aufheben mit Einmal-Code")
        except Exception as e:
            _audit(f"Befehl /{n} nicht registrierbar: {type(e).__name__}")
    ctx.register_command("jaemail", cmd_email_freigabe, description="E-Mail-Freigabe: /jaemail <token> sendet die Mail")
    ctx.register_command("neinemail", cmd_email_freigabe, description="E-Mail-Freigabe: /neinemail <token> verwirft die Mail")
    ctx.register_command("weiter", cmd_weiter, description="NOTAUS/Ruhemodus aufheben: /weiter fordert Code per Signal an, /weiter <code> hebt auf")
    ctx.register_command("not-aus", cmd_notaus, description="Alias für /notaus")
    ctx.register_command("svcstatus", cmd_svcstatus, description="Status der privatius-Dienste")
    ctx.register_command("lage", cmd_lage, description="Lagebericht: Dienste, Ressourcen, DNS, Updates, Kosten")
    ctx.register_tool(name="security_report", toolset="privatius-guard",
                      schema={"name": "security_report",
                              "description": "Lagebericht des Servers (nur lesend): Dienste, Notaus, LLM-Kosten, Healthcheck-Fehler, Platte/RAM/Last, DNS und Erreichbarkeit von Mistral, ausstehende Updates.",
                              "parameters": {"type": "object", "properties": {}}},
                      handler=security_report)
    ctx.register_hook("pre_tool_call", on_pre_tool_call)
