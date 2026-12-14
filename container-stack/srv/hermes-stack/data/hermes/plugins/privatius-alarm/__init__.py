"""privatius-alarm 1.0.0 (2026-12-07): GroupAlarm-Alarme beantworten — nur Befehle, keine Tools.

Das groupalarm-gateway (eigener Container, Benutzer galarm) fragt GroupAlarm ab, meldet neue Alarme
direkt per Signal (nicht über Hermes) mit einem 6-stelligen Code und ruft parallel an.
  /alarm         offene und letzte Alarme (ohne Codes, ohne LLM)
  /ja <code>     Zusage an GroupAlarm
  /nein <code>   Absage an GroupAlarm
Befehle laufen nicht durchs Sprachmodell. Der Code steht nur in der Signal-Meldung an den Besitzer;
ohne ihn nimmt das Gateway nichts an (auch nicht über den Socket aus dem Terminal), 5 Fehlversuche
in 10 min sperren für 15 min und lösen einen Alarm aus.
"""
import json
import socket

SOCK = "/run/alarm/alarm.sock"


def _call(req, timeout=40):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(SOCK)
            s.sendall(json.dumps(req, ensure_ascii=False).encode() + b"\n")
            line = s.makefile(encoding="utf-8").readline()
        return json.loads(line) if line else {"ok": False, "error": "keine Antwort vom groupalarm-gateway"}
    except Exception as e:  # Befehl darf nie werfen
        return {"ok": False, "error": f"groupalarm-gateway nicht erreichbar: {type(e).__name__}"}


def _antwort_txt(a):
    if not a.get("antwort"):
        return "⏳ offen" if a.get("offen") else "– beendet, ohne Antwort"
    t = "✅ Zusage" if a["antwort"] == "ja" else "❌ Absage"
    return t + (f" ({a['via']})" if a.get("via") else "")


def cmd_alarm(raw_args):
    r = _call({"op": "status"}, timeout=10)
    if not r.get("ok"):
        return f"ALARM · {r.get('error', '?')}"
    kopf = ["GROUPALARM"]
    if not r.get("token"):
        kopf.append("⚠️ kein Token hinterlegt (sudo privatius-alarm token)")
    elif not r.get("angemeldet"):
        kopf.append("⚠️ nicht angemeldet: " + (r.get("fehler") or "?"))
    elif r.get("fehler"):
        kopf.append("⚠️ " + r["fehler"])
    else:
        s = r.get("letzte_abfrage_s")
        kopf.append(f"✅ verbunden, letzte Abfrage vor {s} s" if s is not None else "…")
    kopf.append("📞 Anruf bei Alarm: " + ("an" if r.get("anruf") else "aus"))
    zeilen = []
    for a in r.get("alarme") or []:
        z = f"{'🚨' if a.get('offen') else '·'} {a.get('start') or '?'} {a.get('event') or 'Alarm'}"
        if a.get("test"):
            z += " (Test)"
        z += f" — {_antwort_txt(a)}"
        rm = a.get("rueckmeldungen") or {}
        if a.get("offen") and not a.get("test"):
            z += f"\n   Rückmeldungen {rm.get('ja', 0)} ja / {rm.get('nein', 0)} nein / {rm.get('offen', 0)} offen"
        if a.get("offen") and a.get("text"):
            z += "\n   " + a["text"].replace("\n", "\n   ")
        zeilen.append(z)
    if not zeilen:
        zeilen = ["keine Alarme in den letzten 7 Tagen"]
    return "\n".join(kopf + [""] + zeilen)


def _antworten(raw_args, ja):
    code = "".join(c for c in (str(raw_args or "").strip().split() or [""])[0] if c.isdigit())
    if len(code) not in (4, 6):
        return f"Bitte mit Code aus der Alarm-Nachricht: /{'ja' if ja else 'nein'} 123456"
    r = _call({"op": "antwort", "code": code, "ja": ja})
    return ("✅ " + r.get("text", "ok")) if r.get("ok") else ("⚠️ " + str(r.get("error", "?")))


def cmd_ja(raw_args):
    return _antworten(raw_args, True)


def cmd_nein(raw_args):
    return _antworten(raw_args, False)


def register(ctx):
    ctx.register_command("alarm", cmd_alarm, description="GroupAlarm: offene und letzte Alarme (ohne LLM)")
    ctx.register_command("ja", cmd_ja, description="GroupAlarm-Zusage: /ja <code> (Code aus der Alarm-Nachricht)")
    ctx.register_command("nein", cmd_nein, description="GroupAlarm-Absage: /nein <code> (Code aus der Alarm-Nachricht)")
