"""privatius-notify — Ziel: /srv/hermes-stack/data/hermes/plugins/privatius-notify/ (hermes-agent Container)

Ersetzt signal-notify v1. Der alte Weg sprach signal-cli direkt an (ohne Auth) und
erlaubte einen beliebigen "recipient". Jetzt geht alles über den signal-broker:
fester Empfänger aus root-Config, Rate-Limit, Dedup, Secret-Schwärzung.
"""
import json
import socket

SOCK = "/run/sockets/email-notify.sock"  # 2026-12-02: Durchreichung an signal-broker


def signal_notify(args, **kw):
    msg = str((args or {}).get("message", "")).strip()
    level = str((args or {}).get("level", "info"))
    if not msg:
        return json.dumps({"error": "message fehlt"})
    if level not in ("info", "warn", "alarm"):
        level = "info"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(15)
            s.connect(SOCK)
            s.sendall(json.dumps({"text": msg, "level": level}, ensure_ascii=False).encode() + b"\n")
            resp = json.loads(s.makefile().readline() or "{}")
    except Exception as e:  # Tool darf nie werfen
        return json.dumps({"error": f"signal-broker nicht erreichbar: {type(e).__name__}"})
    return json.dumps(resp, ensure_ascii=False)


def register(ctx):
    ctx.register_tool(
        name="signal_notify", toolset="privatius-notify",
        schema={"name": "signal_notify",
                "description": "Signal-Nachricht an den Besitzer senden (fester Empfänger). Für Meldungen aus Cron-Jobs.",
                "parameters": {"type": "object", "properties": {
                    "message": {"type": "string", "description": "Text der Nachricht"},
                    "level": {"type": "string", "enum": ["info", "warn", "alarm"]}},
                    "required": ["message"]}},
        handler=signal_notify)
