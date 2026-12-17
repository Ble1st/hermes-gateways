"""privatius-signal-attach — Ziel: /srv/hermes-stack/data/hermes/plugins/privatius-signal-attach/ (hermes-agent Container)

Problem (2026-11-15): Hermes schickt Anhänge als Dateipfad an signal-cli (JSON-RPC "send",
"attachments": ["/home/hermes/..."]). signal-cli läuft als User signal mit ProtectHome=yes und
kann /home nicht lesen -> "Permission denied", Dateien/Sprachantworten kamen nie an.

Lösung ohne signal-cli zu öffnen: Dieses Plugin hängt sich in httpx.AsyncClient.post ein, aber NUR
für JSON-RPC "send" an signal-cli auf 127.0.0.1 (/api/v1/rpc). Jeder lokale Pfad in "attachments"
wird von hermes selbst gelesen und als data:-URI eingebettet (von signal-cli unterstützt:
data:<MIME>;filename=<NAME>;base64,<DATEN>). Gilt für Adapter (Antworten) und Cron-Zustellung.
Überlebt `hermes update`, weil der Hermes-Code nicht geändert wird.

Schutz vor Ausleitung: nur Dateien aus freigegebenen Ordnern (Caches, Skills, Temp). .env,
config.yaml, Datenbanken, Sitzungen, Logs, Gedächtnis -> nicht eingebettet und aus der Liste entfernt
(seit 2026-11-24: nie mehr als Pfad an signal-cli weitergereicht), Text geht trotzdem raus, Alarm an
den Besitzer bei sensiblen Pfaden.
"""
import base64
import json
import logging
import mimetypes
import os
import socket
from urllib.parse import urlsplit

logger = logging.getLogger("privatius.signal_attach")

H = os.environ.get("HERMES_HOME", "/opt/data")     # Container: Daten liegen unter /opt/data
HH = H
# 2026-11-24 (Sicherheitsreview): image_cache und document_cache entfernt — dort liegen EINGEHENDE
# Fotos/Dokumente des Besitzers (Briefe, Rechnungen); die soll Hermes nicht weiterschicken können.
# 2026-11-25 (fix-b8): generated_images = Bilder von privatius-bild (ausgehend, nur Hermes schreibt dort).
# 2026-12-16 (Sonar S5443): /tmp und /var/tmp bewusst freigegeben — Hermes legt seine Tempdateien
# dort ab; der Zugriff läuft über die ALLOWED/DENY-Prüfung unten (Pfadschutz), gelesen wird nur
# eingebettet, nie als Pfad an signal-cli weitergereicht.
ALLOWED = [os.path.join(HH, d) for d in ("cache", "audio_cache", "skills", "generated_images", "attachments")] + \
          ["/tmp", "/var/tmp",  # NOSONAR # nosec B108
           # 2026-12-14: gemeinsamer Arbeitsordner — nur der Ausgangs-Unterordner (bewusst abgelegte Dateien)
           "/arbeit/ausgang"]
# 2026-11-25 (fix-b8): "cache" ist freigegeben, aber neuere Hermes-Fassungen legen EINGEHENDE Fotos und
# Dokumente unter cache/images bzw. cache/documents ab (privatius-docs liest dort). Die Ausnahme für
# image_cache/document_cache vom 24.11. griff dort nicht — jetzt ausdrücklich gesperrt.
DENY_DIRS = [os.path.join(HH, d) for d in ("cache/images", "cache/documents", "image_cache", "document_cache")]
DENY_NAMES = {".env", "config.yaml", "auth.json", "install_id", "channel_directory.json", "gateway_state.json"}
DENY_SUFFIX = (".db", ".db-wal", ".db-shm", ".sqlite", ".key", ".pem", ".cred", ".lock", ".pid", ".sock")
DENY_PARTS = {"sessions", "logs", "memories", "memory", "state", "pairing", "pending_messages", ".ssh", ".gnupg", ".git"}
MAX_BYTES = 25 * 1024 * 1024
SOCK = "/run/sockets/email-notify.sock"  # 2026-12-03: notify.sock ist nur fuer uid 1000 (Pod-Firewall/Broker)
_EXTRA_MIME = {".md": "text/markdown", ".svg": "image/svg+xml", ".ogg": "audio/ogg", ".opus": "audio/ogg",
               ".m4a": "audio/mp4", ".mp3": "audio/mpeg", ".webp": "image/webp"}


def _alarm(text: str) -> None:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect(SOCK)
            s.sendall(json.dumps({"text": text, "level": "alarm"}, ensure_ascii=False).encode() + b"\n")
            s.makefile().readline()
    except Exception:
        pass


def _check(path: str):
    """-> (realpath, None) wenn erlaubt, sonst (None, Grund)."""
    p = path[7:] if path.startswith("file://") else path
    real = os.path.realpath(p)
    name = os.path.basename(real)
    parts = set(real.split(os.sep))
    if name in DENY_NAMES or name.endswith(DENY_SUFFIX) or parts & DENY_PARTS:
        return None, "sensibel"
    if not any(real.startswith(d + os.sep) for d in ALLOWED) or any(real.startswith(d + os.sep) for d in DENY_DIRS):
        return None, "Ordner nicht freigegeben"
    if not os.path.isfile(real):
        return None, "fehlt"
    if os.path.getsize(real) > MAX_BYTES:
        return None, "größer als 25 MB"
    return real, None


def _to_data_uri(real: str) -> str:
    ext = os.path.splitext(real)[1].lower()
    mime = _EXTRA_MIME.get(ext) or mimetypes.guess_type(real)[0] or "application/octet-stream"
    # 2026-11-24 (Sicherheitsreview): signal-cli liest einen Wert als Dateipfad, sobald er kein gültiger
    # data:-URI ist — auch bei einem "%" ohne zwei Hex-Ziffern. signal-rpc-filter lehnt solche Werte ab;
    # deshalb "%" als %25 kodieren, Zeilenumbrüche und Steuerzeichen ersetzen.
    name = os.path.basename(real).replace("%", "%25").replace(";", "_").replace(",", "_")
    name = "".join(c if c.isprintable() else "_" for c in name)
    with open(real, "rb") as f:
        b64 = base64.b64encode(f.read()).decode()
    return f"data:{mime};filename={name};base64,{b64}"


def _embed(a):
    """-> (data:-URI, None) oder (None, Grund). Wirft nie (fail closed: im Zweifel entfernen)."""
    if isinstance(a, str) and a.startswith("data:"):
        return a, None
    if not isinstance(a, str):
        return None, "kein Pfad"
    try:
        real, why = _check(a)
        if real:
            uri = _to_data_uri(real)
            logger.info("Signal-Anhang eingebettet: %s", os.path.basename(real))
            return uri, None
        return None, why
    except Exception as e:
        return None, f"nicht lesbar ({type(e).__name__})"


def _rewrite(payload) -> None:
    if isinstance(payload, list):           # JSON-RPC-Batch
        for p in payload:
            _rewrite(p)
        return
    if not isinstance(payload, dict) or payload.get("method") != "send":
        return
    params = payload.get("params")
    if not isinstance(params, dict):
        return
    # 2026-11-24 (Sicherheitsreview): abgelehnte Pfade wurden unverändert weitergereicht — signal-cli
    # (uid signal) liest den Pfad dann SELBST, z.B. eigene Schlüssel unter /var/lib/signal-cli. Jetzt
    # wird alles, was nicht data: ist und nicht eingebettet werden kann, aus der Liste entfernt; der
    # Text geht trotzdem raus. Auch die Einzahl "attachment" (nimmt signal-cli ebenfalls an).
    dropped = 0
    for key in ("attachments", "attachment"):
        if key not in params:
            continue
        atts = params[key]
        items = atts if isinstance(atts, list) else [atts]
        out = []
        for a in items:
            uri, why = _embed(a)
            if uri:
                out.append(uri)
                continue
            dropped += 1
            logger.warning("Signal-Anhang abgelehnt und entfernt (%s): %r", why, a)
            if why == "sensibel":
                _alarm(f"privatius-signal-attach: Hermes wollte eine geschützte Datei per Signal senden "
                       f"und wurde blockiert: {a}")
        if out:
            params[key] = out if isinstance(atts, list) else out[0]
        else:
            params.pop(key, None)
    if dropped:
        note = f"[{dropped} Anhang/Anhänge nicht gesendet: Ordner nicht freigegeben oder Datei fehlt]"
        msg = params.get("message")
        params["message"] = f"{msg}\n\n{note}" if isinstance(msg, str) and msg.strip() else note


def _install() -> None:
    import httpx
    orig = httpx.AsyncClient.post
    if getattr(orig, "_privatius_attach", False):
        return

    async def post(self, url, *args, **kwargs):
        try:
            u = urlsplit(str(url))
            if u.path.endswith("/api/v1/rpc") and u.hostname in ("127.0.0.1", "localhost", "::1"):
                _rewrite(kwargs.get("json"))
        except Exception as e:      # nie den Versand selbst kaputt machen
            logger.warning("privatius-signal-attach: %s", type(e).__name__)
        return await orig(self, url, *args, **kwargs)

    post._privatius_attach = True
    httpx.AsyncClient.post = post


def register(ctx):
    try:
        _install()
        logger.info("privatius-signal-attach aktiv (Anhänge als data:-URI)")
    except Exception as e:
        logger.error("privatius-signal-attach konnte sich nicht einhängen: %s", e)
