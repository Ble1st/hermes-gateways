#!/usr/bin/python3
"""
voice-bridge — Telefon <-> Hermes. Asterisk (AudioSocket) <-> STT (Voxtral) -> Hermes (Route telefon) -> TTS (Piper).

Ziel: /opt/privatius/voice-bridge/voice_bridge.py (root 0644), User voicebr, systemd voice-bridge.service.
Standardbibliothek + numpy/onnxruntime aus dem venv (Silero-VAD, PCM-Umrechnung, optional Smart Turn);
ohne venv: Energie-VAD und PCM-Umrechnung in reinem Python. Kein Netz außer Loopback.

AudioSocket (TCP 127.0.0.1:9092): Rahmen = Typ (1 Byte) + Länge (2 Byte, big endian) + Daten
  0x00 Ende, 0x01 UUID (16 Byte), 0x03 DTMF (1 Byte ASCII), 0x10 Audio slin 8 kHz mono 16 bit, 0xff Fehler.

Was die Brücke schnell/flüssig macht:
  - Streaming: Hermes-Antwort satzweise -> Piper -> sofort ans Telefon, nächster Satz wird während des
    Abspielens erzeugt.
  - Spekulatives STT: Erkennung startet schon nach kurzer Pause; spricht der Anrufer weiter, wird verworfen.
  - Füllsätze aus dem Phrasen-Cache (vorab erzeugt): bei Werkzeug-Nutzung und wenn die Antwort dauert.
  - Dazwischenreden (Barge-in): Anrufer spricht -> Ausgabe stoppt sofort, laufende Antwort wird abgebrochen.
  - Tasten: 1 Lage, 2 Termine, 3 Wetter, 0 wiederholen, * letzte Antwort per Signal, # abbrechen, 9 auflegen.
  - Sprechbare Ausgabe: Markdown/Emojis/URLs raus, Einheiten und Uhrzeiten vorlesbar.
  - Gesprächsnotiz per Signal (notify) nach dem Anruf.
Zugang: Asterisk lässt nur die Allowlist-Nummer durch; danach PIN per Tasten (Hash in pin_file,
  3 Versuche je Anruf, 5 Fehlversuche in 24 h ODER 10 in 30 Tagen -> gesperrt + Alarm, entsperren nur als root);
  optional danach Einmal-Code per Signal (pin_signal_code). NOTAUS/Ruhemodus werden angesagt, Tageslimits
  für Anrufe und Minuten (ab 1.5.0).
Logs enthalten keine Gesprächsinhalte, nur Zeiten/Zähler.

1.3.0 — 2026-11-24 (Sicherheitsreview):
  - PIN-Sperre: Sperrzustand wird unmittelbar vor JEDEM PIN-Vergleich neu gelesen (unter einem Lock),
    damit ein paralleler zweiter Anruf nach gesetzter Sperre nicht weiter raten und sich auch mit
    richtiger PIN nicht mehr anmelden kann.
  - Eine richtige PIN löscht die Fehlversuche nicht mehr (vorher: ~4 Versuche/Tag dauerhaft ohne Sperre).
    Zusätzlich zum 24-h-Fenster ein langes Fenster: pin_lock_fails_long (10) in pin_lock_window_long
    (30 Tage). Neu: pin_lock_window (86400), pin_lock_fails_long, pin_lock_window_long, pin_min_len (4).
  - Nach jedem Anruf mit mindestens einem PIN-Fehlversuch geht eine warn-Nachricht an den Besitzer,
    auch wenn der Anrufer auflegt.
  - Startwarnung bei schwacher PIN-Konfiguration (pin_min_len < 6, PBKDF2-Iterationen < 100000).
  - Gesprächsnotiz/letzte Antwort gehen per stdin an notify statt als argv (/proc/<pid>/cmdline, Audit).

1.4.0 — 2026-11-25 (Übernahme aus Vergleich, docs/13-vergleich.md Abschnitt 5):
  - audioop ersetzt (in Python 3.13 entfernt, PEP 594): pcm_rms, pcm_tomono, pcm_lin2lin, pcm_ratecv mit
    audioop-Semantik (inkl. ratecv-Zustand über Blöcke); numpy im venv, sonst reines Python. Gegen audioop
    (Python 3.12) bitgleich geprüft.
  - Latenz je Stufe pro Turn (Log "turn", nur Zeiten, Sekunden ab Sprechende): turn_ende (Entscheidung
    Turn-Ende), stt, hermes_erstes (erstes Token), erster_satz (erstes TTS-Audio fertig), wiedergabe (erstes
    Antwort-Audio geht ans Telefon), erstes_audio (erster Ton überhaupt, auch Füllsatz), gesamt. Je Anruf
    p50/p95 der Stufendauern in "anruf_ende": ende, stt, hermes, tts, warte, antwort (= wiedergabe).
  - Smart Turn v3 (pipecat-ai/smart-turn, BSD-2) optional: Turn-Ende nach Satzmelodie und Inhalt statt
    nur fester Pause. Nach smart_turn_min_silence_ms Stille bewertet das Modell die letzten <= 8 s des
    Anrufers; "fertig" (>= smart_turn_threshold) -> Turn endet sofort, sonst spätestens nach
    smart_turn_max_silence_ms. Nur mit gesetztem und ladbarem smart_turn_model; sonst exakt wie bisher
    (feste Pause vad_end_ms). Modell: fix-b7/voice/install-smart-turn.sh.

1.5.0 — 2026-11-25 (fix-b8):
  - Sperr-Ansagen statt Fehlerschleifen: NOTAUS (Datei notaus_file, /etc/privatius/llmproxy.disabled) wird
    nach der Anmeldung und vor JEDER Anfrage an Hermes geprüft (nur stat) -> feste Ansage "notaus", sauber
    auflegen. Ruhemodus (ruhe_file, /etc/privatius/hermes-ruhemodus) -> nach der Begrüßung einmal Hinweis
    "ruhe", Gespräch läuft weiter. stat-Fehler außer "Datei fehlt" gelten als aktiv (fail closed).
  - Optionaler zweiter Faktor (pin_signal_code, Standard aus): nach richtiger PIN schickt die Brücke einen
    Einmal-Code (secrets, pin_signal_code_len Ziffern, pin_signal_code_ttl s gültig) per notify an den
    Besitzer; Eingabe per Tasten. Falscher/abgelaufener/nicht eingegebener Code zählt wie eine falsche PIN
    (pin-state, gleiche Sperrlogik unter demselben Lock, Warnung/Alarm wie bei PIN-Fehlern). Code wird nie
    geloggt. notify nicht erreichbar -> Anmeldung scheitert (fail closed) mit Ansage. Ohne zweiten Faktor
    Startwarnung: die PIN geht als DTMF unverschlüsselt über SIP zum Provider.
  - Tageslimits: max_calls_per_day (20) und max_minutes_per_day (120), Tag = Datum Europe/Berlin, Zähler in
    tag_file (leer = tag.json neben pin_state, also im StateDirectory), atomar und unter Lock geschrieben.
    Limit erreicht -> Ansage "limit", auflegen, einmal je Tag warn. Laufender Anruf überschreitet die
    Minuten -> nach der aktuellen Antwort Ansage "limit_end" und Ende. Zähler nicht les-/schreibbar ->
    Anruf abgewiesen (fail closed); kaputter Inhalt -> Tag gilt als ausgeschöpft (heilt sich am Folgetag).
  - "anruf_ende" zusätzlich: ergebnis (ok|pin_falsch|gesperrt|code_falsch|notaus|limit|abbruch),
    pin_fehler, code_fehler (Anzahl in diesem Anruf), ruhemodus (true|false). Keine Inhalte, keine Nummern.
  - Neue Ansagen stehen in CFG["phrases"] und werden wie alle anderen beim Start vorab erzeugt; die
    2,1-s-Pause zwischen neu erzeugten Ansagen gilt nur noch für tts_backend "mistral" (llmproxy-Burst-Limit),
    Piper ist lokal. Neue Schlüssel werden beim Laden geprüft (check_config), ungültig -> Standardwert.
"""
import asyncio
import array
import base64
import concurrent.futures
import datetime
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
import signal
import struct
import subprocess
import sys
import threading
import time
import uuid
import wave

try:                       # 2026-11-25 (fix-b8): Datum der Tageslimits in Europe/Berlin
    import zoneinfo
except ImportError:        # pragma: no cover  (ab Python 3.9 immer vorhanden)
    zoneinfo = None

# 2026-11-25 (Übernahme aus Vergleich): numpy statt audioop (PCM) — nur im venv vorhanden; ohne numpy
# rechnen die pcm_*-Funktionen in reinem Python (System-Python, z. B. selftest), Ergebnis identisch.
try:
    import numpy as np
except ImportError:
    np = None

VERSION = "1.5.0"
CFG = {
    "listen_host": "127.0.0.1",
    "listen_port": 9092,
    "hermes_host": "127.0.0.1",
    "hermes_port": 8642,
    "hermes_model": "telefon",
    "hermes_timeout": 90,
    "tts_sock": "/run/piper-tts/tts.sock",
    "tts_backend": "piper",          # "piper" (lokal) oder "mistral" (voxtral-stt-Socket)
    "tts_voice": "",                 # nur mistral: z. B. voice_481 (Heidi, de)
    "tts_speed": 1.0,                # 0.8 ruhiger, 1.2 schneller
    "wait_music": "",                # WAV/PCM-Datei fuer die Warteschleife (leer = aus)
    "wait_music_s": 3.0,             # nach so vielen Sekunden Wartezeit startet die Schleife
    "phrase_cache_dir": "/var/lib/voice-bridge/phrases",   # feste Ansagen einmal erzeugen
    "stt_sock": "/run/voxtral-stt/stt.sock",
    "stt_language": "de",
    "max_calls": 2,
    "max_call_seconds": 1800,
    "idle_prompt_s": 45,
    "idle_hangup_s": 75,
    "history_turns": 8,
    "think_filler_s": 2.5,
    "notify": "/usr/local/bin/notify",
    "call_note": True,
    "config_path": "/etc/privatius/voice-bridge.json",
    # VAD (Energie, adaptiver Rauschpegel); Zeiten in ms
    "vad_start_ms": 120,
    "vad_end_ms": 650,
    "vad_spec_ms": 300,
    "vad_min_speech_ms": 250,
    "vad_max_utt_s": 30,
    "vad_min_rms": 250,
    "vad_factor": 3.0,
    # VAD-Motor: "silero" (Sprach-Wahrscheinlichkeit UND Mindestpegel) oder "energy" (nur Pegel)
    "vad_engine": "silero",
    "silero_model": "/opt/privatius/voice-bridge/silero_vad.onnx",
    "silero_start": 0.5,
    "silero_cont": 0.35,
    "barge_ms": 160,
    "barge_factor": 1.6,
    "barge_think_ms": 700,     # Dazwischenreden waehrend Hermes denkt (kein Echo -> hoehere Huerde)
    # 2026-11-25 (Übernahme aus Vergleich): Smart Turn v3 — Turn-Ende per Modell statt nur fester Pause.
    # Leer (Standard) oder Datei nicht ladbar = aus, dann gilt wie bisher vad_end_ms.
    "smart_turn_model": "",                # z. B. /opt/privatius/voice-bridge/models/smart-turn-v3.2-cpu.onnx
    "smart_turn_threshold": 0.5,           # Wahrscheinlichkeit "fertig", ab der der Turn sofort endet
    "smart_turn_min_silence_ms": 250,      # so viel Stille, dann fragt die Brücke das Modell
    "smart_turn_max_silence_ms": 1500,     # "nicht fertig": spätestens nach so viel Stille endet der Turn
    # PIN (Tasten). Datei: pbkdf2_sha256$<iter>$<salt hex>$<hash hex>, root:voicebr 0640
    "pin_required": True,
    "pin_file": "/etc/privatius/voice-bridge-pin",
    "pin_test_file": "/run/voice-bridge-test/pin",   # nur Testanruf: root-eigen, max. 15 min alt
    "pin_test_max_age": 900,
    "pin_state": "/var/lib/voice-bridge/pin-state.json",
    "pin_tries": 3,
    "pin_lock_fails": 5,
    # 2026-11-24 (Sicherheitsreview): bisher fest 24 h und Löschen aller Fehlversuche bei richtiger PIN
    # -> ~4 Rateversuche pro Tag ohne Sperre, auf Dauer. Jetzt zwei Fenster, Fehlversuche bleiben stehen.
    "pin_lock_window": 86400,              # kurzes Fenster (s) für pin_lock_fails
    "pin_lock_fails_long": 10,             # so viele Fehlversuche ...
    "pin_lock_window_long": 30 * 86400,    # ... in diesem langen Fenster (s) -> Sperre
    # 2026-11-24 (Sicherheitsreview): Mindestlänge der eingegebenen PIN (bisher fest 4). Die echte
    # PIN-Länge ist aus dem PBKDF2-Hash nicht ableitbar; < 6 erzeugt beim Start eine Warnung.
    "pin_min_len": 4,
    "pin_first_timeout": 15,
    "pin_digit_timeout": 6,
    # 2026-11-25 (fix-b8): zweiter Faktor. SIP läuft ohne TLS, die PIN-Töne gehen im Klartext zum Provider;
    # ein mitgeschnittener PIN allein soll nicht mehr reichen. Nach richtiger PIN Einmal-Code per notify
    # (Signal), Eingabe per Tasten. Fehlschlag zählt wie eine falsche PIN (gleicher Sperrzähler).
    "pin_signal_code": False,
    "pin_signal_code_len": 6,              # Ziffern (4..10)
    "pin_signal_code_ttl": 120,            # Sekunden gültig (30..600)
    # 2026-11-25 (fix-b8): serverweite Schalter, nur per stat geprüft (Datei vorhanden = aktiv)
    "notaus_file": "/etc/privatius/llmproxy.disabled",     # NOTAUS: kein Modell -> Ansage + auflegen
    "ruhe_file": "/etc/privatius/hermes-ruhemodus",        # Ruhemodus: nur lesende Werkzeuge -> Hinweis
    # 2026-11-25 (fix-b8): Tageslimits gegen Kostenexplosion/Missbrauch (Datum Europe/Berlin)
    "max_calls_per_day": 20,               # angenommene Anrufe (nach Anmeldung) je Tag
    "max_minutes_per_day": 120,            # Gesprächsminuten (ab Anmeldung) je Tag, alle Anrufe zusammen
    "tag_file": "",                        # leer = tag.json neben pin_state (/var/lib/voice-bridge/tag.json)
    "dtmf": {
        "1": "Gib mir eine kurze Lage: das Wichtigste von heute in höchstens drei Sätzen.",
        "2": "Welche Termine habe ich heute und morgen?",
        "3": "Wie wird das Wetter heute hier?",
    },
    "phrases": {
        "hello": "Hallo, hier ist Hermes. Was kann ich für dich tun?",
        "think": "Hm, einen Moment.",
        "tool": "Ich schau kurz nach.",
        "sorry": "Entschuldige, da ist etwas schiefgegangen. Versuch es bitte noch einmal.",
        "unclear": "Das habe ich akustisch nicht verstanden. Sag es bitte noch einmal.",
        "idle": "Bist du noch da?",
        "bye": "Tschüss, bis bald.",
        "busy": "Hermes telefoniert gerade schon. Bitte versuch es gleich noch einmal.",
        "sent": "Ich habe dir die Antwort per Signal geschickt.",
        "nothing": "Es gibt noch keine Antwort zum Wiederholen.",
        "cancel": "Okay, abgebrochen.",
        "pin": "Bitte gib deine PIN ein und drück dann die Raute.",
        "pin_wrong": "Die PIN stimmt nicht. Bitte noch einmal.",
        "pin_fail": "Leider falsch. Auf Wiederhören.",
        "locked": "Der Telefonzugang ist gesperrt. Auf Wiederhören.",
        "nopin": "Der Telefonzugang ist noch nicht eingerichtet. Auf Wiederhören.",
        # 2026-11-25 (fix-b8): feste Ansagen für Code, Notaus, Ruhemodus und Tageslimit. Stehen hier, damit
        # Phrases.load() sie beim Start vorab erzeugt (im Notaus geht ggf. keine Cloud-TTS mehr). Wird vom
        # Cache roh an die TTS gegeben (ohne speakable), deshalb "Schrägstrich an" statt "/an".
        "code": "Ich habe dir einen Code per Signal geschickt. Bitte gib ihn ein und drück dann die Raute.",
        "code_wrong": "Der Code stimmt nicht. Bitte noch einmal.",
        "code_expired": "Der Code ist abgelaufen. Auf Wiederhören.",
        "code_error": "Ich kann dir gerade keinen Code schicken, deshalb ist keine Anmeldung möglich. "
                      "Auf Wiederhören.",
        "notaus": "Hermes ist gerade per Notaus gesperrt. Aufheben kannst du ihn per Signal mit Schrägstrich an. "
                  "Auf Wiederhören.",
        "ruhe": "Ruhemodus ist an, ich kann nur Auskünfte geben.",
        "limit": "Das Tageslimit fürs Telefon ist erreicht. Morgen geht es wieder. Auf Wiederhören.",
        "limit_end": "Das Tageslimit fürs Telefon ist jetzt erreicht, ich beende das Gespräch. Tschüss.",
        "stoerung": "Der Telefonzugang ist gerade gestört. Auf Wiederhören.",
    },
    "system_prompt": (
        "Du führst gerade ein Telefongespräch mit deinem Besitzer. Alles, was du schreibst, wird vorgelesen. "
        "Antworte auf Deutsch, kurz und natürlich gesprochen: meist ein bis drei kurze Sätze. "
        "Keine Listen, keine Aufzählungszeichen, kein Markdown, keine Emojis, keine Links. "
        "Schreibe Zahlen, Uhrzeiten und Einheiten so, dass man sie gut vorlesen kann. "
        "Nutze Werkzeuge ohne lange Ankündigung. Wenn eine Frage akustisch unklar wirkt, frag kurz nach. "
        "Wichtig zu Werkzeugen: Rufe nur Werkzeuge auf, die dir direkt angeboten werden. Kalender, Wetter, Web "
        "und Ähnliches erreichst du über tool_search (Werkzeug finden) und danach tool_call (Werkzeug ausführen); "
        "rufe solche Werkzeugnamen nie direkt auf."
    ),
}

RATE = 8000
FRAME = 320          # 20 ms slin 8 kHz
FRAME_S = 0.02
T_HANGUP, T_UUID, T_DTMF, T_AUDIO, T_ERROR = 0x00, 0x01, 0x03, 0x10, 0xFF


def log(msg, **kw):
    extra = " ".join(f"{k}={v}" for k, v in kw.items())
    print(f"{msg} {extra}".rstrip(), file=sys.stderr, flush=True)


def pctl(sorted_vals: list, p: float) -> float:
    """2026-11-25 (Übernahme aus Vergleich): Perzentil, lineare Interpolation (wie numpy "linear")."""
    k = (len(sorted_vals) - 1) * p / 100.0
    lo = math.floor(k)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _write_bytes(path: str, data: bytes):
    with open(path, "wb") as f:
        f.write(data)


def _read_text(path: str) -> str:
    with open(path) as f:
        return f.read().strip()


def load_config():
    CFG["config_path"] = os.environ.get("VOICE_BRIDGE_CONFIG", CFG["config_path"])
    try:
        with open(CFG["config_path"]) as f:
            o = json.load(f)
    except FileNotFoundError:
        o = {}
    for k, v in o.items():
        if k in CFG and k != "config_path":
            if isinstance(CFG[k], dict) and isinstance(v, dict):
                CFG[k] = {**CFG[k], **v}
            else:
                CFG[k] = v
    check_config()        # 2026-11-25 (fix-b8)


# 2026-11-25 (fix-b8): Prüfung der neuen Schlüssel. Ungültig -> Standardwert + Log "config_ungueltig"
# (Wert selbst wird nicht geloggt). Ausnahme pin_signal_code: unklarer Wert -> an (sichere Seite).
_B8_DEFAULTS = {k: CFG[k] for k in ("pin_signal_code", "pin_signal_code_len", "pin_signal_code_ttl", "notaus_file",
                                    "ruhe_file", "max_calls_per_day", "max_minutes_per_day", "tag_file")}


def _num_ok(v, lo, hi, integer=False) -> bool:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    if integer and not isinstance(v, int):
        return False
    return math.isfinite(v) and lo <= v <= hi


def check_config():
    """2026-11-25 (fix-b8): neue Schlüssel prüfen und notfalls auf den Standard (bzw. die sichere Seite) setzen."""
    def bad(k, fallback):
        log("config_ungueltig", key=k, nutze=fallback)
        CFG[k] = fallback

    v = CFG.get("pin_signal_code")
    if isinstance(v, int) and not isinstance(v, bool) and v in (0, 1):
        CFG["pin_signal_code"] = bool(v)
    elif not isinstance(v, bool):
        bad("pin_signal_code", True)
    if not _num_ok(CFG.get("pin_signal_code_len"), 4, 10, integer=True):
        bad("pin_signal_code_len", _B8_DEFAULTS["pin_signal_code_len"])
    if not _num_ok(CFG.get("pin_signal_code_ttl"), 30, 600):
        bad("pin_signal_code_ttl", _B8_DEFAULTS["pin_signal_code_ttl"])
    for k in ("notaus_file", "ruhe_file"):
        v = CFG.get(k)
        if not (isinstance(v, str) and v.startswith("/") and "\0" not in v):
            bad(k, _B8_DEFAULTS[k])          # leer/relativ würde die Prüfung still abschalten
    v = CFG.get("tag_file")
    if not (isinstance(v, str) and (v == "" or v.startswith("/")) and "\0" not in v):
        bad("tag_file", _B8_DEFAULTS["tag_file"])
    if not _num_ok(CFG.get("max_calls_per_day"), 1, 10000, integer=True):
        bad("max_calls_per_day", _B8_DEFAULTS["max_calls_per_day"])
    if not _num_ok(CFG.get("max_minutes_per_day"), 1, 1440):
        bad("max_minutes_per_day", _B8_DEFAULTS["max_minutes_per_day"])
    # Ansagen müssen Text sein (sonst scheitert der Phrasen-Cache beim Start)
    for k, t in list(CFG["phrases"].items()):
        if not isinstance(t, str) or not t.strip():
            log("config_ungueltig", key=f"phrases.{k}", nutze="standard")
            if k in _PHRASES_DEFAULT:
                CFG["phrases"][k] = _PHRASES_DEFAULT[k]
            else:
                del CFG["phrases"][k]


_PHRASES_DEFAULT = dict(CFG["phrases"])


# --------------------------------------------------------------------------- Text fürs Ohr
_EMOJI = re.compile("[\U0001F000-\U0001FAFF☀-➿️‍]")
_UNITS = [(re.compile(r"(\d)\s*°\s*C\b"), r"\1 Grad"), (re.compile(r"(\d)\s*°"), r"\1 Grad"),
          (re.compile(r"(\d)\s*%"), r"\1 Prozent"), (re.compile(r"(\d)\s*€"), r"\1 Euro"),
          (re.compile(r"€\s*(\d)"), r"\1 Euro"), (re.compile(r"(\d)\s*km/h\b"), r"\1 Kilometer pro Stunde"),
          (re.compile(r"(\d)\s*km\b"), r"\1 Kilometer"), (re.compile(r"(\d)\s*mm\b"), r"\1 Millimeter")]
_ABBR = {"z.B.": "zum Beispiel", "z. B.": "zum Beispiel", "bzw.": "beziehungsweise", "ca.": "circa",
         "u.a.": "unter anderem", "d.h.": "das heißt", "usw.": "und so weiter", "Nr.": "Nummer",
         "inkl.": "inklusive", "evtl.": "eventuell", "min.": "Minuten", "Std.": "Stunden"}


def speakable(t: str) -> str:
    t = re.sub(r"```.*?```", " ", t, flags=re.S)
    t = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", t)          # [text](url)
    t = re.sub(r"https?://\S+", "", t)
    t = re.sub(r"[*_`#>|]+", "", t)
    t = re.sub(r"^\s*[-•]\s+", "", t, flags=re.M)
    t = _EMOJI.sub("", t)
    for a, b in _ABBR.items():
        t = t.replace(a, b)
    for rx, rep in _UNITS:
        t = rx.sub(rep, t)
    t = re.sub(r"\b([01]?\d|2[0-3]):([0-5]\d)\s*Uhr\b", lambda m: f"{int(m[1])} Uhr {int(m[2]) or ''}".strip(), t)
    t = re.sub(r"\b([01]?\d|2[0-3]):([0-5]\d)\b", lambda m: f"{int(m[1])} Uhr {int(m[2]) or ''}".strip(), t)
    t = t.replace("&", " und ").replace("/", " ")
    return re.sub(r"\s+", " ", t).strip()


_SENT = re.compile(r"[.!?…:;](?=\s)|\n+")


def cut_sentences(buf: str, final: bool = False):
    """-> (fertige Sätze, Rest). Kurze Stücke (< 12 Zeichen) werden an den nächsten Satz gehängt."""
    out, start = [], 0
    for m in _SENT.finditer(buf):
        end = m.end()
        piece = buf[start:end].strip()
        if len(piece) >= 12 or (piece and final):
            out.append(piece)
            start = end
    rest = buf[start:]
    if final and rest.strip():
        out.append(rest.strip())
        rest = ""
    return out, rest


# --------------------------------------------------------------------------- Dienste
async def unix_json(path: str, req: dict, timeout: float) -> dict:
    r, w = await asyncio.wait_for(asyncio.open_unix_connection(path, limit=32 * 1024 * 1024), 5)
    try:
        w.write(json.dumps(req, ensure_ascii=False).encode() + b"\n")
        await w.drain()
        line = await asyncio.wait_for(r.readline(), timeout)
        return json.loads(line or b"{}")
    finally:
        w.close()


# --------------------------------------------------------------------------- PCM (Ersatz für audioop)
# 2026-11-25 (Übernahme aus Vergleich): audioop ist in Python 3.13 entfernt (PEP 594). Nachbau der vier
# genutzten Funktionen mit exakt der audioop-Semantik: vorzeichenbehaftete Samples (auch 8 bit),
# little endian, gleiche Rundung (tomono: floor + Begrenzung; ratecv: lineare Interpolation in double,
# Abschneiden Richtung 0, Zustand (d, ((prev, cur), ...)) wie audioop, also auch über Blöcke hinweg).
# Mit numpy vektorisiert und blockweise (Speicher bleibt auch bei langer Wartemusik klein), ohne numpy
# als Schleife nach dem C-Code von audioop. Beide Wege gegen audioop (3.12) bitgleich geprüft.
_PCM_BLOCK = 1 << 16          # Rahmen je numpy-Block
_NP_FMT = {1: "i1", 2: "<i2", 4: "<i4"}


def _pcm_check(pcm, width: int, frame: int = 1):
    if width not in (1, 2, 3, 4):
        raise ValueError("Samplebreite muss 1, 2, 3 oder 4 sein")
    if len(pcm) % (width * frame):
        raise ValueError("keine ganze Zahl von Rahmen")


def _np_read(pcm, width: int):
    """Bytes -> int64-Array mit den rohen Samplewerten."""
    if width == 3:
        b = np.frombuffer(pcm, np.uint8).reshape(-1, 3).astype(np.int64)
        v = b[:, 0] | (b[:, 1] << 8) | (b[:, 2] << 16)
        return v - ((v & 0x800000) << 1)
    return np.frombuffer(pcm, _NP_FMT[width]).astype(np.int64)


def _np_write(v, width: int) -> bytes:
    if width == 3:
        v = v & 0xFFFFFF
        return np.stack([v & 0xFF, (v >> 8) & 0xFF, v >> 16], axis=1).astype(np.uint8).tobytes()
    return v.astype(_NP_FMT[width]).tobytes()


def _py_read(pcm, width: int):
    if width == 2:
        a = array.array("h", bytes(pcm))
        if sys.byteorder == "big":
            a.byteswap()
        return a
    pcm = bytes(pcm)
    return [int.from_bytes(pcm[i:i + width], "little", signed=True) for i in range(0, len(pcm), width)]


def _py_write(vals, width: int) -> bytes:
    if width == 2:
        a = array.array("h", vals)
        if sys.byteorder == "big":
            a.byteswap()
        return a.tobytes()
    return b"".join(int(v).to_bytes(width, "little", signed=True) for v in vals)


def _np_blocks(pcm, step: int):
    mv = memoryview(pcm).cast("B")
    return (mv[i:i + step] for i in range(0, len(mv), step))


def pcm_rms(fr) -> int:
    """Wie audioop.rms(fr, 2): Effektivwert 16 bit, abgeschnitten (Summe der Quadrate ist exakt)."""
    _pcm_check(fr, 2)
    n = len(fr) // 2
    if not n:
        return 0
    if np is not None:
        x = np.frombuffer(fr, "<i2").astype(np.int64)
        s = int(np.dot(x, x))
    else:
        s = sum(v * v for v in _py_read(fr, 2))
    return int(math.sqrt(s / n))


def pcm_tomono(pcm, width: int, lfactor: float, rfactor: float) -> bytes:
    """Wie audioop.tomono: l*lfactor + r*rfactor in double, auf den Wertebereich begrenzt, abgerundet."""
    _pcm_check(pcm, width, 2)
    lo, hi = -(1 << (8 * width - 1)), (1 << (8 * width - 1)) - 1
    if np is not None:
        out = []
        for blk in _np_blocks(pcm, _PCM_BLOCK * 2 * width):
            x = _np_read(blk, width).astype(np.float64)
            v = x[0::2] * lfactor + x[1::2] * rfactor
            out.append(_np_write(np.floor(np.clip(v, lo, hi)).astype(np.int64), width))
        return b"".join(out)
    x, res = _py_read(pcm, width), []
    for k in range(0, len(x), 2):
        v = x[k] * lfactor + x[k + 1] * rfactor
        res.append(hi if v > hi else lo if v < lo + 1.0 else math.floor(v))
    return _py_write(res, width)


def pcm_lin2lin(pcm, width: int, newwidth: int) -> bytes:
    """Wie audioop.lin2lin: über 32 bit (<<) und zurück (arithmetisches >>)."""
    _pcm_check(pcm, width)
    _pcm_check(b"", newwidth)
    up, down = 8 * (4 - width), 8 * (4 - newwidth)
    if np is not None:
        return b"".join(_np_write((_np_read(blk, width) << up) >> down, newwidth)
                        for blk in _np_blocks(pcm, _PCM_BLOCK * width))
    return _py_write([(v << up) >> down for v in _py_read(pcm, width)], newwidth)


def pcm_ratecv(pcm, width: int, nchannels: int, inrate: int, outrate: int, state):
    """Wie audioop.ratecv(pcm, width, nchannels, inrate, outrate, state) mit weightA=1, weightB=0.
    -> (bytes, neuer Zustand). Zustand: (d, ((prev, cur), ...)) mit 32-bit-skalierten Samples wie bei
    audioop; None = Anfang. Aufeinanderfolgende Stücke mit weitergereichtem Zustand ergeben dasselbe wie
    ein einziger Aufruf."""
    if nchannels < 1:
        raise ValueError("mindestens ein Kanal")
    _pcm_check(pcm, width, nchannels)
    if inrate <= 0 or outrate <= 0:
        raise ValueError("Abtastrate nicht > 0")
    g = math.gcd(inrate, outrate)
    inrate, outrate = inrate // g, outrate // g
    if state is None:
        d, prev, cur = -outrate, [0] * nchannels, [0] * nchannels
    else:
        d, samps = state
        if len(samps) != nchannels:
            raise ValueError("ungültiger Zustand")
        d, prev, cur = int(d), [int(p) for p, _ in samps], [int(c) for _, c in samps]
    shift = 8 * (4 - width)
    if np is None:
        data, d, prev, cur = _py_ratecv(pcm, width, nchannels, inrate, outrate, shift, d, prev, cur)
    else:
        out = []
        for blk in (_np_blocks(pcm, _PCM_BLOCK * width * nchannels) if len(pcm) else (b"",)):
            x = (_np_read(blk, width) << shift).reshape(-1, nchannels)
            n_in = x.shape[0]
            total = n_in * outrate + d
            n_out = total // inrate + 1 if total >= 0 else 0
            # ext[j] = prev, ext[j+1] = cur, nachdem j Eingaberahmen verbraucht sind
            ext = np.concatenate((np.array([prev, cur], dtype=np.int64), x))
            if n_out:
                n = np.arange(n_out, dtype=np.int64)
                j = np.maximum(0, -((d - n * inrate) // outrate))     # = ceil((n*inrate - d) / outrate)
                dn = (d + j * outrate - n * inrate).astype(np.float64)[:, None]
                o = (ext[j].astype(np.float64) * dn + ext[j + 1].astype(np.float64) * (outrate - dn)) / outrate
                out.append(_np_write(np.trunc(o).astype(np.int64).reshape(-1) >> shift, width))
            d = d + n_in * outrate - n_out * inrate
            prev, cur = [int(v) for v in ext[n_in]], [int(v) for v in ext[n_in + 1]]
        data = b"".join(out)
    return data, (d, tuple((prev[c], cur[c]) for c in range(nchannels)))


def _py_ratecv(pcm, width, nch, inrate, outrate, shift, d, prev, cur):
    """ratecv ohne numpy: Schleife wie im C-Code von audioop."""
    x = [v << shift for v in _py_read(pcm, width)]
    out, i, n = [], 0, len(x) // nch
    while True:
        while d < 0:
            if n == 0:
                return _py_write(out, width), d, prev, cur
            for c in range(nch):
                prev[c], cur[c] = cur[c], x[i]
                i += 1
            n -= 1
            d += outrate
        while d >= 0:
            for c in range(nch):
                out.append(int((float(prev[c]) * d + float(cur[c]) * (outrate - d)) / outrate) >> shift)
            d -= inrate


def wav_to_pcm8k(data: bytes) -> bytes:
    with wave.open(io.BytesIO(data)) as w:
        ch, width, rate, pcm = w.getnchannels(), w.getsampwidth(), w.getframerate(), w.readframes(w.getnframes())
    # 2026-11-25 (Übernahme aus Vergleich): pcm_* statt audioop (Python 3.13)
    if ch == 2:
        pcm = pcm_tomono(pcm, width, 0.5, 0.5)
    if width != 2:
        pcm = pcm_lin2lin(pcm, width, 2)
    if rate != RATE:
        pcm, _ = pcm_ratecv(pcm, 2, 1, rate, RATE, None)
    return pcm


def mp3_to_pcm8k(data: bytes) -> bytes:
    """MP3/Opus/FLAC -> PCM 16 bit 8 kHz mono (ueber ffmpeg, Host-Pfad)."""
    p = subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-i", "pipe:0",
                        "-f", "s16le", "-acodec", "pcm_s16le", "-ac", "1", "-ar", str(RATE), "pipe:1"],
                       input=data, capture_output=True, timeout=60)
    if p.returncode != 0 or not p.stdout:
        raise RuntimeError("ffmpeg: " + (p.stderr or b"").decode("utf-8", "replace")[:120])
    return p.stdout


def load_wait_music() -> bytes:
    """Wartemusik-Datei als PCM 8 kHz mono laden (einmal beim Start)."""
    path = CFG.get("wait_music") or ""
    if not path:
        return b""
    try:
        with open(path, "rb") as f:
            data = f.read()
        if data[:4] == b"RIFF":
            return wav_to_pcm8k(data)
        return mp3_to_pcm8k(data)
    except Exception as e:
        log("wait_music_fehler", err=str(e)[:80])
        return b""


def pcm8k_to_wav16k(pcm: bytes) -> bytes:
    up, _ = pcm_ratecv(pcm, 2, 1, RATE, 16000, None)      # 2026-11-25 (Übernahme aus Vergleich): statt audioop
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(16000)
        w.writeframes(up)
    return buf.getvalue()


async def tts(text: str) -> bytes:
    """Sprachausgabe. Zwei Backends:
       - piper  : unix-Socket, {"text","format"} -> WAV in audio_b64
       - mistral: voxtral-stt-Socket, {"op":"speech","text","voice","format"} -> Audio in audio_b64
    Konfig: tts_backend in /etc/privatius/voice-bridge.json ("piper" | "mistral").
    """
    speed = float(CFG.get("tts_speed") or 1.0)
    if CFG.get("tts_backend") == "mistral":
        req = {"op": "speech", "text": text, "format": "wav", "voice": CFG.get("tts_voice") or ""}
        j = await unix_json(CFG["tts_sock"], req, 90)
        if not j.get("ok"):
            raise RuntimeError("tts(mistral): " + str(j.get("error"))[:100])
        data = base64.b64decode(j["audio_b64"])
        # Mistral liefert je nach Format WAV oder MP3 -> auf PCM 8 kHz bringen
        if data[:4] == b"RIFF":
            pcm = wav_to_pcm8k(data)
        else:
            pcm = mp3_to_pcm8k(data)
    else:
        j = await unix_json(CFG["tts_sock"], {"text": text, "format": "wav", "speed": speed}, 60)
        if not j.get("ok"):
            raise RuntimeError("tts: " + str(j.get("error"))[:100])
        pcm = wav_to_pcm8k(base64.b64decode(j["audio_b64"]))
    # Geschwindigkeit nachtraeglich anwenden (Mistral kennt kein speed)
    if CFG.get("tts_backend") == "mistral" and abs(speed - 1.0) > 0.01:
        pcm, _ = pcm_ratecv(pcm, 2, 1, int(RATE * speed), RATE, None)   # 2026-11-25: statt audioop
    return pcm


async def stt(pcm: bytes) -> str:
    req = {"audio_b64": base64.b64encode(pcm8k_to_wav16k(pcm)).decode(),
           "filename": "anruf.wav", "language": CFG["stt_language"]}
    for attempt in (1, 2):              # ein Wiederholversuch bei kurzzeitigem Upstream-Fehler (z. B. 503)
        j = await unix_json(CFG["stt_sock"], req, 60)
        if j.get("ok"):
            return (j.get("text") or "").strip()
        err = str(j.get("error"))[:100]
        if attempt == 1 and re.search(r"\b(5\d\d|429)\b", err):
            log("stt_wiederholung", err=err)
            await asyncio.sleep(0.3)
            continue
        raise RuntimeError("stt: " + err)


# --------------------------------------------------------------------------- Silero-VAD
class SileroModel:
    """Silero VAD v5 (ONNX). Eine Sitzung für alle Anrufe; Zustand je Anruf in SileroState."""

    def __init__(self, path):
        import numpy as np            # noqa: E402  (nur im venv vorhanden)
        import onnxruntime as ort     # noqa: E402
        o = ort.SessionOptions()
        o.intra_op_num_threads = 1
        o.inter_op_num_threads = 1
        o.log_severity_level = 3
        self.np = np
        self.sess = ort.InferenceSession(path, sess_options=o, providers=["CPUExecutionProvider"])
        self.sr = np.array(RATE, dtype=np.int64)


class SileroState:
    BLOCK = 512                       # 256 Samples (32 ms) bei 8 kHz, + 32 Samples Kontext

    def __init__(self, m: SileroModel):
        np = m.np
        self.m = m
        self.state = np.zeros((2, 1, 128), dtype=np.float32)
        self.ctx = np.zeros((1, 32), dtype=np.float32)
        self.buf = b""
        self.prob = 0.0

    def feed(self, fr: bytes) -> float:
        np = self.m.np
        self.buf += fr
        while len(self.buf) >= self.BLOCK:
            chunk, self.buf = self.buf[:self.BLOCK], self.buf[self.BLOCK:]
            x = np.frombuffer(chunk, dtype="<i2").astype(np.float32)[None, :] / 32768.0
            inp = np.concatenate([self.ctx, x], axis=1)
            out, self.state = self.m.sess.run(None, {"input": inp, "state": self.state, "sr": self.m.sr})
            self.ctx = inp[:, -32:]
            self.prob = float(out[0][0])
        return self.prob


def load_silero():
    if CFG["vad_engine"] != "silero":
        return None
    try:
        return SileroModel(CFG["silero_model"])
    except Exception as e:
        log("silero_aus", grund=f"{type(e).__name__}: {str(e)[:80]}")
        return None


# --------------------------------------------------------------------------- Smart Turn v3
def _mel_filters_slaney(sr: int, n_fft: int, n_mels: int, fmin: float = 0.0, fmax: float = 8000.0):
    """Dreiecks-Mel-Filterbank (n_fft//2+1, n_mels), Slaney-Skala und -Normierung — gleiche Formeln wie
    transformers.audio_utils.mel_filter_bank(norm="slaney", mel_scale="slaney") (= librosa, Whisper)."""
    logstep = 27.0 / np.log(6.4)

    def hz2mel(f):
        f = np.asarray(f, dtype=np.float64)
        return np.where(f >= 1000.0, 15.0 + np.log(np.maximum(f, 1e-10) / 1000.0) * logstep, 3.0 * f / 200.0)

    def mel2hz(m):
        return np.where(m >= 15.0, 1000.0 * np.exp(np.log(6.4) / 27.0 * (m - 15.0)), 200.0 * m / 3.0)

    filt = mel2hz(np.linspace(hz2mel(fmin), hz2mel(fmax), n_mels + 2))
    fft = np.linspace(0, sr // 2, n_fft // 2 + 1)
    diff = np.diff(filt)
    slopes = filt[None, :] - fft[:, None]
    fb = np.maximum(np.zeros(1), np.minimum(-slopes[:, :-2] / diff[:-1], slopes[:, 2:] / diff[1:]))
    return fb * (2.0 / (filt[2:n_mels + 2] - filt[:n_mels]))[None, :]


class SmartTurnModel:
    """2026-11-25 (Übernahme aus Vergleich): Smart Turn v3 (github.com/pipecat-ai/smart-turn, BSD-2-Clause,
    Copyright (c) 2024–2025 Daily). Whisper-Tiny-Encoder + linearer Klassifikator, ONNX int8, ~8 MB.
    Merkmale genau wie die Referenz (inference.py: WhisperFeatureExtractor(chunk_length=8),
    padding="max_length", do_normalize=True), hier in numpy nachgebaut:
      Audio 16 kHz, letzte 8 s, vorne mit Nullen auf 128000 Samples aufgefüllt -> Mittelwert/Varianz-
      Normierung über alle 8 s (float32, +1e-7) -> STFT n_fft 400, hop 160, periodisches Hann-Fenster,
      center mit reflect-Rand -> |X|^2 -> Slaney-Mel 80 x 201 (0-8 kHz) -> log10(max(1e-10, .)) ->
      letzten Rahmen weg (80 x 800) -> max(x, max-8) -> (x+4)/4. Eingabe "input_features" (1, 80, 800),
      Ausgabe Sigmoid-Wahrscheinlichkeit "Sprecher ist fertig".
    Inferenz in einem eigenen Thread (ein Worker, ONNX mit 1 Thread: 2 vCPU, der Event-Loop bleibt frei)."""
    SR = 16000
    N = 8 * 16000
    N_FFT = 400
    HOP = 160
    MAX_PCM8K = 8 * RATE * 2           # letzte 8 s Telefon-Audio (slin 8 kHz)

    def __init__(self, path: str):
        if np is None:
            raise RuntimeError("numpy fehlt")
        import onnxruntime as ort     # noqa: E402  (nur im venv vorhanden)
        o = ort.SessionOptions()
        o.intra_op_num_threads = 1
        o.inter_op_num_threads = 1
        o.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        o.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        o.log_severity_level = 3
        self.sess = ort.InferenceSession(path, sess_options=o, providers=["CPUExecutionProvider"])
        inp = self.sess.get_inputs()[0]
        if inp.name != "input_features" or list(inp.shape[1:]) != [80, 800]:
            raise RuntimeError(f"unerwartete Modelleingabe {inp.name} {inp.shape}")
        self.window = np.hanning(self.N_FFT + 1)[:-1]                   # periodisch wie torch/transformers
        self.mel_t = np.ascontiguousarray(_mel_filters_slaney(self.SR, self.N_FFT, 80).T)   # (80, 201)
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="smart-turn")

    def features(self, audio16):
        """float-Audio 16 kHz (beliebig lang) -> input_features (1, 80, 800) float32."""
        a = np.asarray(audio16, dtype=np.float32)[-self.N:]
        if a.size < self.N:
            a = np.concatenate((np.zeros(self.N - a.size, dtype=np.float32), a))
        a = (a - a.mean()) / np.sqrt(a.var() + 1e-7)
        a = np.pad(a.astype(np.float64), self.N_FFT // 2, mode="reflect")
        frames = np.lib.stride_tricks.sliding_window_view(a, self.N_FFT)[::self.HOP] * self.window   # (801, 400)
        spec = np.fft.rfft(frames, axis=1).astype(np.complex64)        # complex64 wie transformers
        power = np.abs(spec, dtype=np.float64) ** 2
        logm = np.log10(np.maximum(1e-10, self.mel_t @ power.T)).astype(np.float32)[:, :-1]
        logm = np.maximum(logm, logm.max() - 8.0)
        return ((logm + 4.0) / 4.0)[None, :, :].astype(np.float32)

    def predict(self, pcm8k: bytes):
        """slin 8 kHz (letzte <= 8 s) -> (Wahrscheinlichkeit fertig, Rechenzeit in ms). Läuft im Worker-Thread."""
        t = time.monotonic()
        up, _ = pcm_ratecv(pcm8k[-self.MAX_PCM8K:], 2, 1, RATE, self.SR, None)
        x = self.features(np.frombuffer(up, "<i2").astype(np.float32) / 32768.0)
        p = float(np.asarray(self.sess.run(None, {"input_features": x})[0]).reshape(-1)[0])
        return p, (time.monotonic() - t) * 1000


def load_smart_turn():
    """2026-11-25 (Übernahme aus Vergleich): Smart Turn nur, wenn smart_turn_model gesetzt ist und lädt.
    Sonst None -> Turn-Ende wie bisher nur über vad_end_ms."""
    path = CFG.get("smart_turn_model") or ""
    if not path:
        return None
    try:
        # Zahlen aus der JSON-Config prüfen: ein String würde sonst erst mitten im Anruf (on_audio) scheitern
        for k in ("smart_turn_threshold", "smart_turn_min_silence_ms", "smart_turn_max_silence_ms"):
            CFG[k] = float(CFG[k])
        t = time.monotonic()
        m = SmartTurnModel(path)     # braucht onnxruntime >= 1.18 (Modell: ONNX IR 10, Opset 18)
        _, ms = m.predict(b"\0\0" * RATE)       # Aufwärmen: erster Lauf ist langsamer
        log("smart_turn_geladen", modell=os.path.basename(path), laden_s=f"{time.monotonic() - t:.1f}",
            inferenz_ms=int(ms), schwelle=CFG["smart_turn_threshold"],
            stille_ms=f'{CFG["smart_turn_min_silence_ms"]:.0f}-{CFG["smart_turn_max_silence_ms"]:.0f}')
        return m
    except Exception as e:
        log("smart_turn_aus", grund=f"{type(e).__name__}: {str(e)[:80]}")
        return None


# --------------------------------------------------------------------------- PIN
def pin_hashes() -> list:
    out = []
    try:
        with open(CFG["pin_file"]) as f:
            out.append(f.read().strip())
    except OSError:
        pass
    try:
        st = os.stat(CFG["pin_test_file"])
        if st.st_uid == 0 and time.time() - st.st_mtime < CFG["pin_test_max_age"]:
            with open(CFG["pin_test_file"]) as f:
                out.append(f.read().strip())
    except OSError:
        pass
    return [h for h in out if h.startswith("pbkdf2_sha256$")]


def pin_ok(pin: str, hashes: list) -> bool:
    ok = False
    for h in hashes:
        try:
            _, it, salt, want = h.split("$")
            got = hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt), int(it)).hex()
            ok |= hmac.compare_digest(got, want)
        except ValueError:
            continue
    # 2026-11-24 (Sicherheitsreview): Mindestlänge konfigurierbar (pin_min_len), nie unter 4.
    return ok and len(pin) >= max(4, int(CFG.get("pin_min_len") or 4))


def pin_state(update=None) -> dict:
    try:
        with open(CFG["pin_state"]) as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {}
    if not isinstance(st, dict):
        st = {}
    st.setdefault("fails", [])
    st.setdefault("locked", False)
    # 2026-11-24 (Sicherheitsreview): Fehlversuche bleiben so lange stehen wie das LÄNGSTE Sperrfenster
    # (vorher fest 24 h). Obergrenze der Liste nur gegen unbegrenztes Wachstum.
    keep = max(CFG["pin_lock_window"], CFG["pin_lock_window_long"])
    now = time.time()
    fails = st["fails"] if isinstance(st["fails"], list) else []
    st["fails"] = [t for t in fails if isinstance(t, (int, float)) and now - t < keep][-1000:]
    if update:
        update(st)
        tmp = CFG["pin_state"] + ".tmp"
        with open(tmp, "w") as f:
            json.dump(st, f)
        os.replace(tmp, CFG["pin_state"])
    return st


def pin_lock_reason(st: dict, now: float | None = None):
    """2026-11-24 (Sicherheitsreview): Sperrgrund oder None. Zwei Fenster: pin_lock_fails im kurzen
    (pin_lock_window), pin_lock_fails_long im langen (pin_lock_window_long). Gezählt werden nur
    Fehlversuche NACH der letzten Sperre (locked_at): entsperrt root, ohne die Liste zu leeren, löst
    der nächste Fehlversuch nicht sofort wieder eine Sperre aus — die Historie bleibt trotzdem stehen."""
    now = time.time() if now is None else now
    try:
        since = float(st.get("locked_at") or 0)
    except (TypeError, ValueError):       # kaputter Wert darf die Sperrprüfung nicht aushebeln
        since = 0.0
    fails = [t for t in st.get("fails", []) if t > since]
    short = sum(1 for t in fails if now - t < CFG["pin_lock_window"])
    long_ = sum(1 for t in fails if now - t < CFG["pin_lock_window_long"])
    # 2026-11-25 (fix-b8): gezählt werden falsche PINs UND falsche/abgelaufene Telefon-Codes
    if short >= CFG["pin_lock_fails"]:
        return f"{short} falsche PIN-/Code-Eingaben in {round(CFG['pin_lock_window'] / 3600)} h"
    if long_ >= CFG["pin_lock_fails_long"]:
        return f"{long_} falsche PIN-/Code-Eingaben in {round(CFG['pin_lock_window_long'] / 86400)} Tagen"
    return None


def pin_fail_record(now: float | None = None):
    """2026-11-25 (fix-b8): einen Fehlversuch (falsche PIN oder falscher/abgelaufener Code) in pin-state
    eintragen und die Sperre prüfen. Nur unter Bridge.pin_lock aufrufen. -> (Sperrgrund|None, Anzahl)"""
    now = time.time() if now is None else now
    why = None

    def upd(st):
        nonlocal why
        st["fails"].append(now)
        why = pin_lock_reason(st, now)
        if why:
            st["locked"] = True
            st["locked_at"] = now
    st = pin_state(upd)
    return why, len(st["fails"])


def pin_startup_check():
    """2026-11-24 (Sicherheitsreview): Warnungen beim Start, wenn der PIN-Zugang schwach eingerichtet ist.
    Die PIN-Länge selbst steht nicht im Hash; geprüft wird die erzwungene Mindestlänge (pin_min_len)
    und die PBKDF2-Iterationszahl. Nur Log, kein Abbruch: der Dienst soll erreichbar bleiben."""
    if not CFG["pin_required"]:
        log("pin_warnung", grund="pin_required_aus")
        return
    hashes = pin_hashes()
    if not hashes:
        log("pin_warnung", grund="kein_pin_hash")
    for h in hashes:
        try:
            it = int(h.split("$")[1])
        except (IndexError, ValueError):
            log("pin_warnung", grund="pin_hash_unlesbar")
            continue
        if it < 100_000:
            log("pin_warnung", grund="pbkdf2_iterationen_niedrig", iterationen=it)
    n = max(4, int(CFG.get("pin_min_len") or 4))
    if n < 6:
        log("pin_warnung", grund="pin_kurz_erlaubt", pin_min_len=n,
            hinweis="PIN-Länge ist aus dem Hash nicht ableitbar; PIN mit mind. 6 Ziffern und pin_min_len 6 empfohlen")
    # 2026-11-25 (fix-b8): ohne zweiten Faktor reicht ein mitgeschnittener PIN (SIP ohne TLS)
    if not CFG["pin_signal_code"]:
        log("pin_warnung", grund="kein_zweiter_faktor",
            hinweis="PIN geht unverschlüsselt über SIP (DTMF im Klartext zum Provider); "
                    "pin_signal_code true empfohlen")
    elif not os.access(CFG["notify"], os.X_OK):
        log("pin_warnung", grund="notify_fehlt",
            hinweis="pin_signal_code an, aber notify nicht ausführbar: jede Anmeldung scheitert (fail closed)")


# --------------------------------------------------------------------------- Notaus / Ruhemodus
_FLAG_ERR_LOGGED = set()


def flag_aktiv(path: str) -> bool:
    """2026-11-25 (fix-b8): Schalterdatei vorhanden? NUR stat (kein Öffnen, kein Lesen).
    Fehlt die Datei (oder ein Verzeichnis davor) -> False. Jeder andere Fehler (keine Berechtigung, E/A)
    -> True (fail closed), einmal je Pfad geloggt."""
    try:
        os.stat(path)
        return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (OSError, ValueError, TypeError) as e:
        if path not in _FLAG_ERR_LOGGED:
            _FLAG_ERR_LOGGED.add(path)
            log("schalter_pruefung_fehler", pfad=path, err=type(e).__name__, gilt_als="aktiv")
        return True


def sperr_lage() -> dict:
    """2026-11-25 (fix-b8): Lage der serverweiten Schalter -> {"notaus": bool, "ruhe": bool}.
    notaus -> Ansage "notaus" und auflegen (kein Modell, keine Anfrage an Hermes);
    ruhe   -> einmal Hinweis "ruhe", Gespräch läuft weiter (der Guard erlaubt nur lesende Werkzeuge)."""
    return {"notaus": flag_aktiv(CFG["notaus_file"]), "ruhe": flag_aktiv(CFG["ruhe_file"])}


# --------------------------------------------------------------------------- Tageslimits
# 2026-11-25 (fix-b8): Zähler je Tag (Datum Europe/Berlin) in tag_file:
#   {"datum": "JJJJ-MM-TT", "anrufe": int, "sekunden": float, "gewarnt": bool}
# Lesen-Ändern-Schreiben unter _TAG_LOCK (threading: gilt auch über Event-Loops/Threads), Schreiben atomar
# (Temp-Datei, fsync, rename). Nicht lesbar/schreibbar -> OSError an den Aufrufer (der weist ab: fail closed).
_TAG_LOCK = threading.Lock()
TAG_BUCHUNG_S = 10            # laufende Anrufe buchen ihre Minuten spätestens alle 10 s
_TZ = None
_TAG_FEHLER_GEMELDET = None     # Datum der letzten Meldung "Tageszähler kaputt" (einmal je Tag)


def heute(now: float | None = None) -> str:
    """Datum (ISO) in Europe/Berlin; ohne Zeitzonendaten die lokale Zeit des Servers."""
    global _TZ
    now = time.time() if now is None else now
    if _TZ is None:
        try:
            _TZ = zoneinfo.ZoneInfo("Europe/Berlin")
        except Exception as e:
            log("zeitzone_fehlt", err=type(e).__name__, nutze="lokal")
            _TZ = False
    if _TZ:
        return datetime.datetime.fromtimestamp(now, _TZ).date().isoformat()
    return time.strftime("%Y-%m-%d", time.localtime(now))


def tag_path() -> str:
    return CFG.get("tag_file") or os.path.join(os.path.dirname(CFG["pin_state"]) or ".", "tag.json")


def _tag_valid(st) -> bool:
    return (isinstance(st, dict) and isinstance(st.get("datum"), str)
            and isinstance(st.get("anrufe"), int) and not isinstance(st.get("anrufe"), bool) and st["anrufe"] >= 0
            and _num_ok(st.get("sekunden"), 0, 1e9) and isinstance(st.get("gewarnt", False), bool))


def tag_update(fn=None, now: float | None = None):
    """Tageszähler lesen (neuer Tag -> zurücksetzen), fn(st) anwenden, atomar schreiben. -> (st, Rückgabe von fn)
    Kaputter Inhalt -> der Tag gilt als ausgeschöpft (fail closed, ab dem nächsten Tag wieder normal)."""
    day = heute(now)
    path = tag_path()
    with _TAG_LOCK:
        st = None
        try:
            with open(path) as f:
                st = json.load(f)
            if not _tag_valid(st):
                raise ValueError("Format")
        except FileNotFoundError:
            st = None
        except ValueError:                # auch json.JSONDecodeError/UnicodeDecodeError
            log("tag_kaputt", gilt_als="ausgeschoepft")
            st = {"datum": day, "anrufe": int(CFG["max_calls_per_day"]),
                  "sekunden": float(CFG["max_minutes_per_day"]) * 60, "gewarnt": False, "kaputt": True}
        if st is None or st["datum"] != day:
            st = {"datum": day, "anrufe": 0, "sekunden": 0.0, "gewarnt": False}
        st.setdefault("gewarnt", False)
        res = fn(st) if fn else None
        tmp = f"{path}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(st, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return st, res


def tag_grund(st: dict):
    """Ist das Tageslimit erreicht? -> Grund (Text) oder None."""
    if st.get("kaputt"):
        return "Tageszähler war beschädigt"
    if st["anrufe"] >= CFG["max_calls_per_day"]:
        return f"{CFG['max_calls_per_day']} Anrufe"
    if st["sekunden"] >= CFG["max_minutes_per_day"] * 60:
        return f"{CFG['max_minutes_per_day']:g} Minuten"
    return None


def tag_start(now: float | None = None):
    """Am Anrufbeginn (nach Anmeldung): Limit prüfen und, wenn frei, den Anruf zählen.
    -> (angenommen, Grund|None, warnen, Sekunden heute). warnen = erstes Erreichen heute (dann gewarnt=true)."""
    def fn(st):
        why = tag_grund(st)
        if why:
            warn = not st["gewarnt"]
            st["gewarnt"] = True
            return False, why, warn
        st["anrufe"] += 1
        return True, None, False
    st, (ok, why, warn) = tag_update(fn, now)
    return ok, why, warn, float(st["sekunden"])


def tag_add(seconds: float, now: float | None = None):
    """Gesprächssekunden eines laufenden Anrufs buchen. -> (Sekunden heute gesamt, warnen)
    warnen = Minutenlimit heute zum ersten Mal erreicht (dann gewarnt=true)."""
    def fn(st):
        st["sekunden"] = float(st["sekunden"]) + max(0.0, float(seconds))
        if st["sekunden"] >= CFG["max_minutes_per_day"] * 60 and not st["gewarnt"]:
            st["gewarnt"] = True
            return True
        return False
    st, warn = tag_update(fn, now)
    return float(st["sekunden"]), warn


def dauer_text(sec: float) -> str:
    """120 -> "2 Minuten", 60 -> "1 Minute", 90 -> "90 Sekunden"."""
    s = int(round(sec))
    if s % 60:
        return f"{s} Sekunden"
    return "1 Minute" if s == 60 else f"{s // 60} Minuten"


class Phrases:
    """Feste Ansagen. Werden EINMAL erzeugt und auf Platte zwischengespeichert,
    damit Neustarts kein TTS-Kontingent verbrauchen (Rate-Limit!) und der Start
    nicht 6 s auf die Cloud wartet. Cache-Schluessel enthaelt Backend, Stimme
    und Text, damit Aenderungen automatisch neu erzeugen."""

    def __init__(self):
        self.pcm = {}
        self.dir = CFG.get("phrase_cache_dir") or "/var/lib/voice-bridge/phrases"

    def _path(self, key: str, text: str) -> str:
        # 2026-12-16: SHA-256 statt SHA-1 — reiner Cache-Schluessel (Dateiname), funktional austauschbar.
        # Alte SHA-1-Cachedateien werden ignoriert; die festen Ansagen werden einmalig neu erzeugt.
        h = hashlib.sha256(f'{CFG.get("tts_backend")}|{CFG.get("tts_voice")}|{text}'.encode()).hexdigest()[:16]
        return os.path.join(self.dir, f"{key}-{h}.pcm")

    async def load(self):
        try:
            os.makedirs(self.dir, exist_ok=True)
        except Exception:
            pass
        neu = 0
        for k, t in CFG["phrases"].items():
            path = self._path(k, t)
            try:
                data = await asyncio.to_thread(_read_bytes, path)
                if data:
                    self.pcm[k] = data
                    continue
            except FileNotFoundError:
                pass
            except Exception:
                pass
            try:
                self.pcm[k] = await tts(t)
                neu += 1
                # llmproxy hat burst_limit 5/10s -> 2,1 s Abstand haelt 5 in 10 s ein.
                # 2026-11-25 (fix-b8): nur noch für die Cloud-TTS; Piper ist lokal (kein Burst-Limit), so bleibt
                # der Start mit den neuen Ansagen unter TimeoutStartSec.
                if CFG.get("tts_backend") == "mistral":
                    await asyncio.sleep(2.1)
                try:
                    await asyncio.to_thread(_write_bytes, path, self.pcm[k])
                except Exception:
                    pass
            except Exception as e:
                log("phrase_fehlt", key=k, err=type(e).__name__, grund=str(e)[:70])
        if neu:
            log("phrasen_neu_erzeugt", anzahl=neu)

    def get(self, k):
        return self.pcm.get(k, b"")


async def hermes_stream(api_key: str, messages: list):
    """SSE von Hermes -> ("text", str) | ("tool", name) | ("status", str). Minimaler HTTP/1.1-Client."""
    body = json.dumps({"model": CFG["hermes_model"], "stream": True, "messages": messages}).encode()
    r, w = await asyncio.wait_for(asyncio.open_connection(CFG["hermes_host"], CFG["hermes_port"]), 5)
    try:
        w.write((f"POST /v1/chat/completions HTTP/1.1\r\nHost: {CFG['hermes_host']}\r\n"
                 f"Authorization: Bearer {api_key}\r\nContent-Type: application/json\r\n"
                 f"Accept: text/event-stream\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
                + body)
        await w.drain()
        status = await asyncio.wait_for(r.readline(), CFG["hermes_timeout"])
        parts = status.split()
        if len(parts) < 2 or parts[1] != b"200":
            raise RuntimeError(f"hermes status {status[:40]!r}")
        chunked = False
        while True:
            h = await r.readline()
            if h in (b"\r\n", b"\n", b""):
                break
            if h.lower().startswith(b"transfer-encoding:") and b"chunked" in h.lower():
                chunked = True

        async def raw_chunks():
            if not chunked:
                while True:
                    d = await asyncio.wait_for(r.read(4096), CFG["hermes_timeout"])
                    if not d:
                        return
                    yield d
            while True:
                size_line = await asyncio.wait_for(r.readline(), CFG["hermes_timeout"])
                size = int(size_line.split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    return
                d = await r.readexactly(size)
                await r.readexactly(2)
                yield d

        buf, event = b"", None
        async for d in raw_chunks():
            buf += d
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.strip()
                if line.startswith(b"event:"):
                    event = line[6:].strip().decode()
                    continue
                if not line.startswith(b"data:"):
                    if not line:
                        event = None
                    continue
                p = line[5:].strip()
                if p == b"[DONE]":
                    return
                try:
                    o = json.loads(p)
                except ValueError:
                    continue
                if event == "hermes.tool.progress":
                    yield ("tool", str(o.get("tool") or o.get("name") or "")[:40])
                    continue
                if event:
                    yield ("status", event)
                    continue
                if o.get("error"):
                    raise RuntimeError("hermes error")
                for ch in o.get("choices") or []:
                    t = (ch.get("delta") or {}).get("content")
                    if t:
                        yield ("text", t)
    finally:
        w.close()


# --------------------------------------------------------------------------- Anruf
class Player:
    """Spielt PCM-Stücke in Echtzeit (20-ms-Rahmen) ab; stop() bricht sofort ab."""

    def __init__(self, call):
        self.call = call
        self.q = asyncio.Queue()
        self.busy = False
        self.idle = asyncio.Event()
        self.idle.set()
        self.gen = 0
        self.playing_musik = False
        self.task = asyncio.create_task(self.run())
        self.first_audio_at = None

    def play(self, pcm: bytes, on_start=None):
        """on_start: 2026-11-25 (Übernahme aus Vergleich) — wird gerufen, wenn der erste Rahmen dieses Stücks
        ans Telefon geht (Latenzmessung "wiedergabe"; Füllsätze davor zählen nicht)."""
        if pcm:
            self.playing_musik = False          # Sprache: Barge-in wieder erlaubt
            self.idle.clear()
            self.q.put_nowait((self.gen, pcm, False, on_start))

    def play_musik(self, pcm: bytes):
        """Wartemusik: zaehlt NICHT als Sprachausgabe, loest kein Barge-in aus."""
        if pcm:
            self.playing_musik = True
            self.idle.clear()
            self.q.put_nowait((self.gen, pcm, True, None))

    def stop_music(self):
        """Wirft wartende Musik aus der Queue; laufende Rede bleibt unberuehrt.
        Wird gerufen, sobald eine echte Antwort bereitsteht."""
        behalten = []
        while not self.q.empty():
            item = self.q.get_nowait()
            if item[2]:
                continue
            behalten.append(item)
        for it in behalten:
            self.q.put_nowait(it)
        self.playing_musik = False

    def stop(self):
        self.gen += 1
        while not self.q.empty():
            self.q.get_nowait()
        self.playing_musik = False
        if not self.busy:
            self.idle.set()

    @property
    def active(self):
        return self.busy or not self.q.empty()

    async def run(self):
        while True:
            gen, pcm, musik, on_start = await self.q.get()
            if gen != self.gen:
                continue
            self.playing_musik = musik
            self.busy = True
            t = time.monotonic()
            for i in range(0, len(pcm), FRAME):
                if gen != self.gen or self.call.closed:
                    break
                fr = pcm[i:i + FRAME]
                if len(fr) < FRAME:
                    fr += b"\0" * (FRAME - len(fr))
                if self.first_audio_at is None:
                    self.first_audio_at = time.monotonic()
                if on_start is not None:
                    try:
                        on_start()
                    except Exception:           # Messung darf die Wiedergabe nie stören
                        pass
                    on_start = None
                self.call.send(T_AUDIO, fr)
                t += FRAME_S
                d = t - time.monotonic() - 0.04     # 40 ms Vorlauf gegen Jitter
                if d > 0:
                    await asyncio.sleep(d)
            await self.call.flush()
            self.busy = False
            if gen == self.gen:
                self.playing_musik = False
            if self.q.empty():
                self.idle.set()


class Call:
    def __init__(self, bridge, reader, writer):
        self.b, self.r, self.w = bridge, reader, writer
        self.id = "?"
        self.closed = False
        self.t0 = time.monotonic()
        self.history = []          # [{"role","content"}]
        self.note = []             # (frage, antwort) für die Gesprächsnotiz
        self.last_answer = ""
        self.turn_task = None
        self.player = Player(self)
        self.last_activity = time.monotonic()
        self.idle_prompted = False
        # 2026-11-25 (fix-b8): angemeldet erst, wenn PIN (+ Code) UND die Prüfung am Anrufbeginn (Notaus,
        # Tageslimit) durch sind — vorher werden Audio und Tasten nicht als Anfrage behandelt, auch ohne PIN.
        self.authed = False
        self.vad = SileroState(bridge.silero) if bridge.silero else None
        self.pin_q = asyncio.Queue()
        # 2026-11-24 (Sicherheitsreview): Fehlversuche dieses Anrufs und ob der Besitzer schon
        # benachrichtigt wurde — Grundlage für die Nachricht auch beim Auflegen.
        self.pin_fails = 0
        self.pin_notified = False
        self.pin_note_task = None
        # 2026-11-25 (fix-b8): Telefon-Code, Ergebnis für "anruf_ende", Ruhemodus, Tageslimit
        self.code_fails = 0
        self.remote_gone = False           # Asterisk-Seite hat aufgelegt (read_loop zu Ende)
        self.ergebnis = None               # ok|pin_falsch|gesperrt|code_falsch|notaus|limit|abbruch
        self.ruhemodus = False
        self.ruhe_gesagt = False
        self.ending = False                # Schluss-Ansage läuft: keine neuen Turns, kein Dazwischenreden
        self.tag_aktiv = False             # Anruf zählt (Minuten werden gebucht)
        self.tag_mark = 0.0                # monotonic: bis hier gebucht
        self.tag_total = 0.0               # Sekunden heute laut letzter Buchung (alle Anrufe)
        self.limit_hit = False
        self.limit_warn = False
        self.tag_err = None                # Zähler nicht schreibbar (einmal je Tag melden)
        # VAD
        self.noise = 300.0
        self.speaking = False
        self.run_speech = 0
        self.silence = 0
        self.utt = bytearray()
        self.pre = []
        self.spec = None           # (task, len)
        self.utt_end_at = 0.0
        # 2026-11-25 (Übernahme aus Vergleich): Smart-Turn-Auftrag der laufenden Pause (Future) und
        # Stufendauern je Turn für p50/p95 in "anruf_ende".
        self.st_job = None
        self.st_err_logged = False
        self.lat = []

    # -- senden
    def send(self, typ, data=b""):
        if not self.closed:
            try:
                self.w.write(struct.pack(">BH", typ, len(data)) + data)
            except Exception:
                self.closed = True

    async def flush(self):
        try:
            await self.w.drain()
        except Exception:
            self.closed = True

    async def say(self, key_or_text: str, wait=False, phrase=True):
        pcm = self.b.phrases.get(key_or_text) if phrase else b""
        if not pcm:
            pcm = await tts(speakable(CFG["phrases"].get(key_or_text, key_or_text)))
        self.player.play(pcm)
        if wait:
            await self.player.idle.wait()

    async def hangup(self, bye=True):
        if bye and not self.closed:
            self.cancel_turn()
            await self.say("bye", wait=True)
        self.send(T_HANGUP)
        await self.flush()
        self.closed = True

    # -- Ablauf
    async def run(self):
        reader_task = asyncio.create_task(self.read_loop())
        watchdog = asyncio.create_task(self.watchdog())
        try:
            if CFG["pin_required"]:
                self.start_wait_music(6.0)
                ok = await self.pin_gate()
                self.stop_wait_music()
                if not ok:
                    return
            # 2026-11-25 (fix-b8): nach der Anmeldung NOTAUS und Tageslimit, erst dann angemeldet
            if not await self.call_gate():
                return
            self.ergebnis = "ok"
            self.authed = True
            await self.say("hello")
            self.stop_wait_music()
            await self.ruhe_hinweis()            # 2026-11-25 (fix-b8): Ruhemodus -> einmal Hinweis
            await reader_task
        except Exception:
            self.ergebnis = "abbruch"            # 2026-11-25 (fix-b8): für "anruf_ende"
            raise
        finally:
            self.closed = True
            watchdog.cancel()
            reader_task.cancel()
            self.cancel_turn()
            self.player.task.cancel()
            try:
                self.w.close()
            except Exception:
                pass
            await self.tag_finish()              # 2026-11-25 (fix-b8): restliche Minuten buchen
            await self.finish_pin_note()
            await self.finish_note()

    def start_wait_music(self, delay: float | None = None):
        """Startet die Wartemusik-Schleife im Hintergrund (bis stop_wait_music)."""
        if not self.b.wait_music:
            return
        self.stop_wait_music()
        self.wm_task = asyncio.create_task(self._wait_music_loop(
            float(CFG.get("wait_music_s") or 3.0) if delay is None else delay))

    def stop_wait_music(self):
        t = getattr(self, "wm_task", None)
        if t and not t.done():
            t.cancel()
        self.wm_task = None

    async def _wait_music_loop(self, delay: float):
        """Spielt die Wartemusik, solange der Anrufer wartet und nichts anderes laeuft.

        Regeln (Befund 2026-11-21):
          - erst nach <delay> s Stille (der Anrufer soll nicht sofort Musik hoeren)
          - nie waehrend echter Sprachausgabe
          - endet, sobald stop_wait_music() gerufen wird (Antwort ist da)
        """
        gespielt = 0
        try:
            if delay > 0:
                await asyncio.sleep(delay)
            while not self.closed:
                # Nur spielen, wenn gerade KEINE Sprache laeuft (Antwort-Ansage).
                if not self.player.active or self.player.playing_musik:
                    if not self.player.busy:
                        self.player.play_musik(self.b.wait_music)
                        gespielt += 1
                        log("wartemusik", call=self.id, runde=gespielt,
                            sekunden=round(len(self.b.wait_music)/2/RATE, 1))
                dur = len(self.b.wait_music) / 2.0 / RATE
                await asyncio.sleep(max(0.2, dur))
        except asyncio.CancelledError:
            log("wartemusik_ende", call=self.id, runden=gespielt)
            raise


    async def read_pin(self, deadline: float | None = None):
        """Ziffern bis '#'. None = Zeitüberschreitung ohne Eingabe oder aufgelegt.
        2026-11-25 (fix-b8): deadline (monotonic) für den Telefon-Code: die erste Ziffer darf bis zum Ablauf
        dauern (der Code muss erst in Signal nachgelesen werden), gewartet wird nie über den Ablauf hinaus."""
        digits = ""
        timeout = CFG["pin_first_timeout"] if deadline is None else deadline - time.monotonic()
        while not self.closed:
            if deadline is not None:
                timeout = min(timeout, deadline - time.monotonic())
                if timeout <= 0:
                    return digits or None
            try:
                d = await asyncio.wait_for(self.pin_q.get(), timeout)
            except asyncio.TimeoutError:
                return digits or None
            if d is None:                  # 2026-11-25 (fix-b8): Anrufer hat aufgelegt (read_loop zu Ende)
                return None
            self.player.stop()
            if d == "#":
                return digits
            if d.isdigit() and len(digits) < 16:
                digits += d
            timeout = CFG["pin_digit_timeout"]
        return None

    async def refuse(self, phrase, level=None, text=None, ergebnis=None):
        """Ansage, auflegen, ggf. Besitzer benachrichtigen. 2026-11-25 (fix-b8): Methode statt lokaler Funktion
        (auch für den Telefon-Code und die Prüfung am Anrufbeginn), setzt das Ergebnis für "anruf_ende"."""
        if ergebnis:
            self.ergebnis = ergebnis
        await self.say(phrase, wait=True)
        await self.hangup(bye=False)
        if level:
            self.pin_notified = True
            await self.notify(level, text)
        return False

    async def pin_gate(self) -> bool:
        refuse = self.refuse
        hashes = pin_hashes()
        if not hashes:
            log("pin_fehlt", call=self.id)
            return await refuse("nopin", ergebnis="abbruch")
        if pin_state()["locked"]:
            log("pin_gesperrt", call=self.id)
            return await refuse("locked", "warn", "📞 Anruf abgewiesen: Telefonzugang ist gesperrt.",
                                ergebnis="gesperrt")
        for attempt in range(CFG["pin_tries"]):
            await self.say("pin" if attempt == 0 else "pin_wrong")
            pin = await self.read_pin()
            if pin is None:
                log("pin_keine_eingabe", call=self.id)
                await self.hangup(bye=False)
                return False          # Hinweis bei Fehlversuchen: finish_pin_note() im finally von run()
            res, why, n_fails = await self.pin_check(pin, hashes)
            if res == "locked":
                # 2026-11-24 (Sicherheitsreview): Sperre wurde während dieses Anrufs gesetzt (paralleler
                # Anruf). Kein Vergleich mehr, auch eine richtige PIN meldet nicht mehr an.
                log("pin_gesperrt", call=self.id, waehrend="eingabe")
                return await refuse("locked", "warn",
                                    f"📞 PIN-Eingabe abgewiesen: Telefonzugang wurde während des Anrufs gesperrt "
                                    f"({self.pin_fails} Fehlversuch(e) in diesem Anruf).", ergebnis="gesperrt")
            if res == "ok":
                log("pin_ok", call=self.id, versuch=attempt + 1)
                # 2026-11-25 (fix-b8): zweiter Faktor (Telefon-Code per Signal), falls eingeschaltet
                if CFG["pin_signal_code"] and not await self.code_gate():
                    return False
                self.t0 = self.last_activity = time.monotonic()
                if self.pin_fails or self.code_fails:
                    # 2026-11-24 (Sicherheitsreview): Anmeldung nach Fehlversuchen sofort melden, nicht erst
                    # am Gesprächsende (könnte geratene PIN sein). Als Task, damit die Begrüßung nicht wartet.
                    self.pin_notified = True
                    self.pin_note_task = asyncio.create_task(self.notify(
                        "warn", f"📞 Telefon-Anmeldung nach {self.fail_text()}."))
                return True
            log("pin_falsch", call=self.id, versuch=attempt + 1, fehl_gespeichert=n_fails)
            if why:
                log("pin_sperre", call=self.id)
                return await refuse("locked", "alarm",
                                    f"📞🚨 Telefonzugang GESPERRT: {why}. "
                                    "Entsperren: sudo privatius-voice-bridge --unlock", ergebnis="pin_falsch")
        return await refuse("pin_fail", "warn", f"📞 Anruf mit {CFG['pin_tries']}× falscher PIN beendet.",
                            ergebnis="pin_falsch")

    def fail_text(self) -> str:
        """2026-11-25 (fix-b8): "2 falscher PIN-Eingabe(n) und 1 falschem/abgelaufenem Telefon-Code" o. ä."""
        parts = []
        if self.pin_fails:
            parts.append(f"{self.pin_fails} falscher PIN-Eingabe(n)")
        if self.code_fails:
            parts.append(f"{self.code_fails} falschem/abgelaufenem Telefon-Code (PIN war richtig)")
        return " und ".join(parts) or "0 Fehlversuchen"

    async def pin_check(self, pin: str, hashes: list):
        """2026-11-24 (Sicherheitsreview): EIN PIN-Vergleich, atomar gegenüber parallelen Anrufen.
        Unter dem Bridge-Lock: Zustand frisch lesen -> gesperrt? dann KEIN Vergleich -> vergleichen ->
        Fehlversuch eintragen und Sperre prüfen. Vorher wurde die Sperre nur beim Anrufbeginn geprüft;
        ein zweiter Anruf (max_calls=2) konnte nach gesetzter Sperre weiter raten und sich anmelden.
        -> ("ok"|"locked"|"falsch", Sperrgrund|None, gespeicherte Fehlversuche)"""
        async with self.b.pin_lock:
            if pin_state()["locked"]:
                return "locked", None, 0
            if await asyncio.to_thread(pin_ok, pin, hashes):
                # Fehlversuche bleiben stehen (kein fails=[] mehr), sonst setzt jede Anmeldung das
                # Rate-Fenster zurück.
                return "ok", None, 0
            self.pin_fails += 1
            why, n = pin_fail_record()          # 2026-11-25 (fix-b8): gemeinsam mit dem Telefon-Code
            return "falsch", why, n

    async def code_gate(self) -> bool:
        """2026-11-25 (fix-b8): zweiter Faktor nach richtiger PIN. Einmal-Code (secrets) per notify an den
        Besitzer, Eingabe per Tasten bis '#', höchstens pin_tries Versuche innerhalb pin_signal_code_ttl.
        Falsch / abgelaufen / aufgelegt zählt wie eine falsche PIN (pin-state, gleiche Sperrlogik und Lock).
        notify scheitert -> keine Anmeldung (fail closed). Der Code steht nur im notify-stdin, nie im Log."""
        refuse = self.refuse
        n, ttl = int(CFG["pin_signal_code_len"]), float(CFG["pin_signal_code_ttl"])
        code = "".join(secrets.choice("0123456789") for _ in range(n))
        deadline = time.monotonic() + ttl
        while not self.pin_q.empty():      # Tasten nach der PIN-Raute gehören nicht zum Code
            if self.pin_q.get_nowait() is None:
                self.pin_q.put_nowait(None)
                break
        sent = await self.notify("info", f"📞 Telefon-Code: {code}, gültig {dauer_text(ttl)}. Nicht von dir? "
                                         "Dann kennt jemand deine PIN — PIN ändern.")
        if sent is not True:
            log("code_versand_fehler", call=self.id)
            return await refuse("code_error", ergebnis="abbruch")
        log("code_gesendet", call=self.id, gueltig_s=int(ttl), stellen=n)
        for attempt in range(CFG["pin_tries"]):
            await self.say("code" if attempt == 0 else "code_wrong")
            entry = await self.read_pin(deadline=deadline)
            res, why, n_fails = await self.code_check(entry, code, deadline)
            if res == "ok":
                log("code_ok", call=self.id, versuch=attempt + 1)
                return True
            if res == "locked":
                log("pin_gesperrt", call=self.id, waehrend="code")
                return await refuse("locked", "warn",
                                    "📞 Code-Eingabe abgewiesen: Telefonzugang wurde während des Anrufs gesperrt.",
                                    ergebnis="gesperrt")
            log("code_falsch", call=self.id, versuch=attempt + 1, grund=res, fehl_gespeichert=n_fails)
            self.ergebnis = "code_falsch"
            if why:
                log("pin_sperre", call=self.id)
                return await refuse("locked", "alarm",
                                    f"📞🚨 Telefonzugang GESPERRT: {why} (zuletzt Telefon-Code nach richtiger "
                                    "PIN — jemand kennt vermutlich deine PIN). Entsperren: sudo "
                                    "privatius-voice-bridge --unlock, danach PIN ändern.", ergebnis="code_falsch")
            if res == "aufgelegt":
                return False               # Hinweis: finish_pin_note() im finally von run()
            if res == "abgelaufen":
                return await refuse("code_expired", "warn",
                                    "📞 Telefon-Code abgelaufen oder nicht eingegeben, Anruf beendet (PIN war "
                                    "richtig). Warst du das nicht, kennt jemand deine PIN: PIN ändern.",
                                    ergebnis="code_falsch")
        return await refuse("pin_fail", "warn",
                            f"📞 Anruf mit {self.code_fails}× falschem Telefon-Code beendet (PIN war richtig). "
                            "Warst du das nicht, kennt jemand deine PIN: PIN ändern.", ergebnis="code_falsch")

    async def code_check(self, entry, code: str, deadline: float):
        """2026-11-25 (fix-b8): EIN Code-Vergleich unter dem Bridge-Lock, wie pin_check: Sperre frisch lesen ->
        gesperrt? dann kein Vergleich -> vergleichen (konstante Zeit, nur vor Ablauf) -> sonst Fehlversuch
        eintragen. -> ("ok"|"locked"|"falsch"|"abgelaufen"|"aufgelegt", Sperrgrund|None, Fehlversuche)"""
        async with self.b.pin_lock:
            if pin_state()["locked"]:
                return "locked", None, 0
            now = time.monotonic()
            if entry and now <= deadline and hmac.compare_digest(entry.encode(), code.encode()):
                return "ok", None, 0
            if entry is None and (self.closed or self.remote_gone):
                res = "aufgelegt"
            elif entry is None or now > deadline:
                res = "abgelaufen"
            else:
                res = "falsch"
            self.code_fails += 1
            why, n = pin_fail_record()
            return res, why, n

    async def finish_pin_note(self):
        """2026-11-24 (Sicherheitsreview): Nach jedem Anruf mit >= 1 PIN-Fehlversuch den Besitzer
        informieren, auch wenn der Anrufer nach 1-2 Fehlversuchen einfach auflegt (vorher: still).
        2026-11-25 (fix-b8): ebenso nach falschem/abgelaufenem Telefon-Code."""
        t = self.pin_note_task
        if t is not None and not t.done():
            try:
                await asyncio.wait_for(asyncio.shield(t), 25)
            except Exception:
                pass
        if not (self.pin_fails or self.code_fails) or self.pin_notified:
            return
        self.pin_notified = True
        hinweis = (" Warst du das nicht, kennt jemand deine PIN: PIN ändern." if self.code_fails else "")
        await self.notify("warn", f"📞 Anruf mit {self.fail_text()} beendet "
                                  f"(aufgelegt oder keine weitere Eingabe).{hinweis}")

    # -- 2026-11-25 (fix-b8): Prüfungen am Anrufbeginn und vor jeder Anfrage an Hermes
    async def call_gate(self) -> bool:
        """Nach der Anmeldung, vor der Begrüßung: NOTAUS -> Ansage, auflegen. Tageslimit (Anrufe/Minuten)
        erreicht -> Ansage, auflegen, einmal je Tag warn. Zähler nicht les-/schreibbar -> abweisen (fail
        closed). Sonst zählt der Anruf, und seine Minuten werden ab jetzt gebucht."""
        if await self.notaus_ende("anrufbeginn"):
            return False
        try:
            ok, why, warn, total = await asyncio.to_thread(tag_start)     # fsync nicht im Event-Loop
        except OSError as e:
            log("tag_fehler", call=self.id, err=type(e).__name__, folge="abgewiesen")
            await self.refuse("stoerung", ergebnis="limit")
            await self.tag_fehler_melden(e)
            return False
        if not ok:
            log("tag_limit", call=self.id, grund=why, wann="anrufbeginn")
            return await self.refuse("limit", "warn" if warn else None,
                                     f"📞 Tageslimit Telefon erreicht ({why} heute). Weitere Anrufe werden bis "
                                     "Mitternacht abgewiesen (max_calls_per_day / max_minutes_per_day).",
                                     ergebnis="limit")
        self.tag_aktiv, self.tag_mark, self.tag_total = True, time.monotonic(), total
        if total >= CFG["max_minutes_per_day"] * 60:
            self.limit_hit = True          # nicht erreichbar (tag_start prüft), nur zur Sicherheit
        return True

    async def tag_fehler_melden(self, e):
        """Zähler-Fehler einmal je Tag (Prozess) an den Besitzer."""
        global _TAG_FEHLER_GEMELDET
        day = heute()
        if _TAG_FEHLER_GEMELDET == day:
            return
        _TAG_FEHLER_GEMELDET = day
        await self.notify("warn", f"📞 Telefon: Tageszähler nicht les-/schreibbar ({type(e).__name__}, "
                                  f"{tag_path()}) — Anrufe werden abgewiesen, bis das behoben ist.")

    async def tag_tick(self, now: float, force: bool = False):
        """Minuten dieses Anrufs buchen: alle TAG_BUCHUNG_S s, sofort sobald das Tageslimit erreicht sein
        könnte, und am Anrufende (force). Schreiben (mit fsync) im Worker-Thread, damit die Audio-Ausgabe
        nicht hakt. Setzt limit_hit und limit_warn (Minutenlimit heute erstmals erreicht)."""
        if not self.tag_aktiv:
            return
        limit = CFG["max_minutes_per_day"] * 60
        delta = now - self.tag_mark
        if not force and delta < TAG_BUCHUNG_S and self.tag_total + delta < limit:
            return
        self.tag_mark = now
        try:
            self.tag_total, warn = await asyncio.to_thread(tag_add, delta)
        except OSError as e:
            log("tag_fehler", call=self.id, err=type(e).__name__, folge="ende_nach_antwort")
            self.tag_total, warn = float("inf"), False      # fail closed: wie Limit erreicht
            self.tag_err = e
        if self.tag_total >= limit and not self.limit_hit:
            self.limit_hit = True
            log("tag_limit", call=self.id, grund="minuten", wann="im_anruf")
        self.limit_warn = self.limit_warn or warn

    async def tag_finish(self):
        """Am Anrufende: restliche Sekunden buchen; Limit dabei erstmals erreicht -> einmal warn."""
        if not self.tag_aktiv:
            return
        await self.tag_tick(time.monotonic(), force=True)
        self.tag_aktiv = False
        if self.tag_err is not None:
            await self.tag_fehler_melden(self.tag_err)
        if self.limit_warn:
            self.limit_warn = False
            await self.notify("warn", f"📞 Tageslimit Telefon erreicht ({CFG['max_minutes_per_day']:g} Minuten "
                                      "heute). Weitere Anrufe werden bis Mitternacht abgewiesen.")

    async def limit_ende(self):
        """Minutenlimit im laufenden Anruf erreicht und die aktuelle Antwort ist fertig: Ansage, auflegen."""
        self.ending = True
        self.ergebnis = "limit"
        log("tag_limit_ende", call=self.id)
        await self.say("limit_end", wait=True)
        await self.hangup(bye=False)
        if self.tag_err is not None:
            await self.tag_fehler_melden(self.tag_err)
        if self.limit_warn:
            self.limit_warn = False
            await self.notify("warn", f"📞 Tageslimit Telefon erreicht ({CFG['max_minutes_per_day']:g} Minuten "
                                      "heute), laufender Anruf beendet. Weitere Anrufe werden bis Mitternacht "
                                      "abgewiesen.")

    async def notaus_ende(self, wann: str) -> bool:
        """NOTAUS aktiv? -> feste Ansage, sauber auflegen, True (statt "Entschuldige ..."-Schleifen, wenn kein
        Modell antwortet). Nur stat auf notaus_file."""
        if not flag_aktiv(CFG["notaus_file"]):
            return False
        self.ending = True
        self.ergebnis = "notaus"
        log("notaus_ansage", call=self.id, wann=wann)
        self.player.stop()
        await self.say("notaus", wait=True)
        await self.hangup(bye=False)
        return True

    async def ruhe_hinweis(self):
        """Ruhemodus aktiv? -> einmal je Anruf Hinweis "ruhe" (nach der Begrüßung bzw. vor der ersten Anfrage,
        falls er erst während des Anrufs eingeschaltet wurde). Gespräch läuft weiter."""
        if not flag_aktiv(CFG["ruhe_file"]):
            return
        self.ruhemodus = True
        if not self.ruhe_gesagt:
            self.ruhe_gesagt = True
            log("ruhemodus_hinweis", call=self.id)
            await self.say("ruhe")

    async def watchdog(self):
        while not self.closed:
            await asyncio.sleep(1)
            now = time.monotonic()
            if now - self.t0 > CFG["max_call_seconds"]:
                log("anruf_max_dauer", call=self.id)
                await self.hangup()
                return
            # 2026-11-25 (fix-b8): Anmeldung (PIN/Code) hat eigene Zeitgrenzen (Code: bis pin_signal_code_ttl,
            # sonst legte "idle" nach 75 s auf, während der Besitzer in Signal nachsieht); Schluss-Ansage läuft.
            if not self.authed or self.ending:
                self.last_activity = now
                continue
            # 2026-11-25 (fix-b8): Tagesminuten buchen; Limit erreicht -> Ende nach der aktuellen Antwort
            await self.tag_tick(now)
            if self.limit_hit and not (self.player.active or (self.turn_task and not self.turn_task.done())):
                await self.limit_ende()
                return
            if self.player.active or (self.turn_task and not self.turn_task.done()) or self.speaking:
                self.last_activity = now
                continue
            quiet = now - self.last_activity
            if quiet > CFG["idle_hangup_s"]:
                await self.hangup()
                return
            if quiet > CFG["idle_prompt_s"] and not self.idle_prompted:
                self.idle_prompted = True
                await self.say("idle")

    async def read_loop(self):
        while not self.closed:
            try:
                hdr = await asyncio.wait_for(self.r.readexactly(3), 30)
                typ, n = struct.unpack(">BH", hdr)
                data = await self.r.readexactly(n) if n else b""
            except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError):
                break
            if typ == T_AUDIO:
                self.on_audio(data)
            elif typ == T_UUID:
                self.id = str(uuid.UUID(bytes=data[:16])) if len(data) >= 16 else data.hex()
                log("anruf_start", call=self.id)
            elif typ == T_DTMF:
                await self.on_dtmf(data[:1].decode("ascii", "replace"))
            elif typ in (T_HANGUP, T_ERROR):
                break
        # 2026-11-25 (fix-b8): Anrufer weg -> eine laufende PIN-/Code-Eingabe sofort beenden (nicht erst nach
        # Ablauf von pin_first_timeout bzw. des Codes).
        self.remote_gone = True
        self.pin_q.put_nowait(None)

    # -- VAD / Segmentierung
    def on_audio(self, fr: bytes):
        if not self.authed or self.ending:      # 2026-11-25 (fix-b8): Schluss-Ansage nicht unterbrechen
            return
        rms = pcm_rms(fr) if fr else 0          # 2026-11-25 (Übernahme aus Vergleich): statt audioop.rms
        thr = max(CFG["vad_min_rms"], self.noise * CFG["vad_factor"])
        playing = self.player.active
        # Waehrend der Wartemusik kein Barge-in: die Musik wuerde sonst als
        # Sprache erkannt und den laufenden Turn abwuergen (Befund 2026-11-21).
        if self.player.playing_musik:
            playing = False
        if playing and not self.speaking:
            thr *= CFG["barge_factor"]
        if self.vad:
            # Ruhe: Silero entscheidet (Rauschen/Klicks lösen keinen Turn aus), Pegel nur Mindestschwelle.
            # Beim Abspielen (Dazwischenreden): Pegel ODER Silero — Silero springt erst nach ~150 ms an,
            # ein kurzes "Stopp." wäre sonst zu kurz; barge_factor schützt weiter vor dem eigenen Echo.
            p = self.vad.feed(fr)
            silero = rms > CFG["vad_min_rms"] and p > (CFG["silero_cont"] if self.speaking else CFG["silero_start"])
            is_speech = silero or (rms > thr if playing and not self.speaking else False)
        else:
            is_speech = rms > thr
        if not self.speaking and not is_speech:
            self.noise = 0.97 * self.noise + 0.03 * max(rms, 30)
        if not self.speaking:
            self.pre.append(fr)
            if len(self.pre) > 15:
                self.pre.pop(0)
            # undicht statt hart zurücksetzen: kurze Wörter mit Pause ("Stopp.") zählen trotzdem
            self.run_speech = self.run_speech + 20 if is_speech else max(0, self.run_speech - 10)
            denkt = bool(self.turn_task and not self.turn_task.done())
            if playing:
                need = CFG["barge_ms"]                      # 160 ms: echtes Dazwischenreden
            elif denkt:
                need = CFG["barge_think_ms"]                # 700 ms: nicht jeder Huster
            else:
                need = CFG["vad_start_ms"]                  # 120 ms: normaler Sprechbeginn
            if self.run_speech >= need:
                self.speaking = True
                self.silence = 0
                self.utt = bytearray(b"".join(self.pre))
                self.pre = []
                self.last_activity = time.monotonic()
                self.idle_prompted = False
                if playing or denkt:
                    log("barge_in", call=self.id, beim="sprechen" if playing else "denken")
                    self.cancel_turn()
            return
        self.utt += fr
        if is_speech:
            self.silence = 0
            if self.spec:
                self.spec[0].cancel()
                self.spec = None
            self.st_drop()         # 2026-11-25: Anrufer spricht weiter -> Smart-Turn-Urteil der Pause verwerfen
        else:
            self.silence += 20
        speech_ms = len(self.utt) / 16 - self.silence
        if self.silence >= CFG["vad_spec_ms"] and not self.spec and speech_ms >= CFG["vad_min_speech_ms"]:
            pcm = bytes(self.utt)
            self.spec = (asyncio.create_task(stt(pcm)), time.monotonic())
        # 2026-11-25 (Übernahme aus Vergleich): Turn-Ende. Ohne Smart Turn (oder bei zu kurzer Äußerung)
        # unverändert die feste Pause vad_end_ms; mit Smart Turn entscheidet das Modell (smart_turn_step).
        end_ms, eot = CFG["vad_end_ms"], {"ende": "vad"}
        if getattr(self.b, "smart_turn", None) is not None and speech_ms >= CFG["vad_min_speech_ms"]:
            end_ms, eot = self.smart_turn_step()
        if self.silence >= end_ms or len(self.utt) >= CFG["vad_max_utt_s"] * RATE * 2:
            self.speaking = False
            self.run_speech = 0
            spec, self.spec = self.spec, None
            self.st_drop()
            self.utt_end_at = time.monotonic() - self.silence / 1000
            if speech_ms < CFG["vad_min_speech_ms"]:
                if spec:
                    spec[0].cancel()
                return
            if self.silence < end_ms:
                eot["ende"] = "max_utt"
            eot["turn_ende"] = self.silence / 1000
            pcm = bytes(self.utt)
            self.start_turn(stt_task=spec[0] if spec else asyncio.create_task(stt(pcm)), eot=eot)

    def smart_turn_step(self):
        """2026-11-25 (Übernahme aus Vergleich): Smart Turn für die laufende Pause. -> (Stille-Schwelle ms, Info)
        - ab smart_turn_min_silence_ms Stille: einmal je Pause das Modell im Worker-Thread starten (Eingabe:
          die ganze bisherige Äußerung, höchstens die letzten 8 s; spricht der Anrufer weiter, wird das
          Urteil verworfen und in der nächsten Pause neu gerechnet — wie in der Referenz empfohlen)
        - Urteil "fertig" (p >= smart_turn_threshold): Schwelle 0 -> Turn endet sofort
        - "nicht fertig" oder Rechnung läuft noch: warten bis smart_turn_max_silence_ms
        - Fehler im Modell: feste Pause vad_end_ms wie ohne Smart Turn"""
        st, mx = self.b.smart_turn, CFG["smart_turn_max_silence_ms"]
        job = self.st_job
        if job is None:
            if self.silence >= CFG["smart_turn_min_silence_ms"]:
                pcm = bytes(self.utt[-st.MAX_PCM8K:])
                job = asyncio.get_running_loop().run_in_executor(st.pool, st.predict, pcm)
                job.add_done_callback(lambda f: f.cancelled() or f.exception())   # nie "never retrieved"
                self.st_job = job
            return mx, {"ende": "st_max"}
        if not job.done():
            return mx, {"ende": "st_max"}
        if job.cancelled() or job.exception() is not None:
            if not self.st_err_logged:
                self.st_err_logged = True
                e = None if job.cancelled() else job.exception()
                log("smart_turn_fehler", call=self.id, err=type(e).__name__ if e else "abgebrochen")
            return CFG["vad_end_ms"], {"ende": "st_fehler"}
        p, ms = job.result()
        info = {"st_p": p, "st_ms": ms}
        if p >= CFG["smart_turn_threshold"]:
            return 0, {"ende": "st", **info}
        return mx, {"ende": "st_max", **info}

    def st_drop(self):
        """Smart-Turn-Auftrag der Pause verwerfen (noch wartende Rechnung wird gar nicht erst gestartet)."""
        if self.st_job is not None:
            self.st_job.cancel()
            self.st_job = None

    async def on_dtmf(self, d: str):
        self.last_activity = time.monotonic()
        if not self.authed:
            self.pin_q.put_nowait(d)      # PIN-/Code-Ziffern nie loggen
            return
        if self.ending:                   # 2026-11-25 (fix-b8): Notaus-/Limit-Ansage läuft, gleich wird aufgelegt
            return
        log("dtmf", call=self.id, key=d)
        if d in CFG["dtmf"]:
            self.cancel_turn()
            self.utt_end_at = time.monotonic()
            self.start_turn(text=CFG["dtmf"][d])
        elif d == "0":
            self.cancel_turn()
            if self.last_answer:
                self.start_turn(replay=self.last_answer)
            else:
                await self.say("nothing")
        elif d == "#":
            self.cancel_turn()
            await self.say("cancel")
        elif d == "*":
            if self.last_answer:
                await self.notify("info", "📞 Hermes (Telefon): " + self.last_answer[:3000])
                await self.say("sent")
            else:
                await self.say("nothing")
        elif d == "9":
            await self.hangup()

    def cancel_turn(self):
        self.player.stop()
        if self.turn_task and not self.turn_task.done():
            self.turn_task.cancel()

    def start_turn(self, stt_task=None, text=None, replay=None, eot=None):
        self.cancel_turn()
        self.turn_task = asyncio.create_task(self.turn(stt_task, text, replay, eot))

    async def turn(self, stt_task, text, replay, eot=None):
        m = {"call": self.id}
        t_end = self.utt_end_at or time.monotonic()
        # 2026-11-25 (Übernahme aus Vergleich): Zeitpunkte je Stufe (monotonic) für Log und p50/p95.
        # Nur Zeiten und Zähler, keine Inhalte. "ende" = Entscheidung Turn-Ende (Pause bzw. Smart Turn).
        eot = eot or {}
        ts = {"ende": t_end + eot.get("turn_ende", 0.0)}
        if eot.get("ende"):
            m["ende"] = eot["ende"]
        if "st_p" in eot:
            m["st_p"] = f'{eot["st_p"]:.2f}'
            m["st_ms"] = int(eot["st_ms"])
        self.player.first_audio_at = None
        try:
            if replay:
                await self.speak_text(replay)
                return
            if stt_task is not None:
                try:
                    text = await stt_task
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    log("stt_fehler", err=str(e)[:80], **m)
                    if await self.notaus_ende("stt_fehler"):     # 2026-11-25 (fix-b8): statt "Entschuldige"
                        return
                    await self.say("sorry")
                    return
                ts["stt"] = time.monotonic()
            if not text or len(re.sub(r"\W", "", text)) < 2:
                await self.say("unclear")
                return
            # 2026-11-25 (fix-b8): vor JEDER Anfrage an Hermes. Tageslimit erreicht -> keine neue Anfrage (das
            # Ende kommt aus dem watchdog); NOTAUS -> feste Ansage, auflegen; Ruhemodus -> einmal Hinweis.
            if self.limit_hit or self.ending:
                log("turn_ohne_anfrage", grund="limit" if self.limit_hit else "ende", **m)
                return
            if await self.notaus_ende("anfrage"):
                return
            await self.ruhe_hinweis()
            self.history.append({"role": "user", "content": text})
            msgs = [{"role": "system", "content": CFG["system_prompt"]}] + self.history[-(2 * CFG["history_turns"] + 1):]
            answer = await self.answer(msgs, t_end, m, ts)
            self.history.append({"role": "assistant", "content": answer or "(keine Antwort)"})
            self.note.append((text, answer))
            if answer:
                self.last_answer = answer
            await self.player.idle.wait()
            if self.player.first_audio_at:
                m["erstes_audio"] = f"{self.player.first_audio_at - t_end:.2f}"
            m["gesamt"] = f"{time.monotonic() - t_end:.2f}"
            log("turn", **self.turn_times(m, ts, t_end))
        except asyncio.CancelledError:
            log("turn_abgebrochen", **self.turn_times(m, ts, t_end))
            raise
        except Exception as e:
            log("turn_fehler", err=f"{type(e).__name__}: {str(e)[:80]}", **self.turn_times(m, ts, t_end))
            # 2026-11-25 (fix-b8): Fehler wegen NOTAUS (kein Modell) -> feste Ansage und auflegen statt "Entschuldige"
            if not self.closed and not self.ending and not await self.notaus_ende("turn_fehler"):
                await self.say("sorry")

    # 2026-11-25 (Übernahme aus Vergleich): Stufen der Latenz. Log je Turn: Sekunden ab Sprechende.
    # p50/p95 je Anruf: Dauer jeder Stufe einzeln (ende, stt, hermes, tts, warte) und Ende-zu-Ende (antwort).
    _STAGES = (("ende", "turn_ende"), ("stt", "stt"), ("hermes", "hermes_erstes"), ("tts", "erster_satz"),
               ("wiedergabe", "wiedergabe"))

    def turn_times(self, m: dict, ts: dict, t_end: float) -> dict:
        """Zeiten des Turns in m eintragen (vor die übrigen Felder) und Stufendauern für anruf_ende merken."""
        out = {"call": m["call"]}
        for k, name in self._STAGES:
            if k in ts:
                out[name] = f"{ts[k] - t_end:.2f}"
        out.update({k: v for k, v in m.items() if k not in out})
        d, prev = {}, t_end
        for k, name in (("ende", "ende"), ("stt", "stt"), ("hermes", "hermes"), ("tts", "tts"), ("wiedergabe", "warte")):
            if k in ts:
                d[name] = ts[k] - prev
                prev = ts[k]
        if "wiedergabe" in ts:
            d["antwort"] = ts["wiedergabe"] - t_end
        if d and not ts.get("_gezaehlt"):
            ts["_gezaehlt"] = True
            self.lat.append(d)
        return out

    def lat_summary(self) -> dict:
        """p50/p95 der Stufendauern über alle Turns des Anrufs (Sekunden) für die Zeile anruf_ende."""
        out = {}
        for name in ("ende", "stt", "hermes", "tts", "warte", "antwort"):
            v = sorted(x[name] for x in self.lat if name in x)
            if v:
                out[f"{name}_p50"] = f"{pctl(v, 50):.2f}"
                out[f"{name}_p95"] = f"{pctl(v, 95):.2f}"
        return out

    async def speak_text(self, text):
        for s in cut_sentences(text, final=True)[0]:
            self.player.play(await tts(speakable(s)))

    async def answer(self, msgs, t_end, m, ts) -> str:
        """Hermes streamen; Sätze sofort sprechen (TTS des nächsten Satzes während des Abspielens).
        2026-11-25 (Übernahme aus Vergleich): trägt die Zeitpunkte hermes (erstes Token), tts (erstes
        TTS-Audio fertig) und wiedergabe (erstes Antwort-Audio am Telefon) in ts ein."""
        sentences = asyncio.Queue()
        spoken_any = asyncio.Event()
        filler_used = False

        async def tts_worker():
            while True:
                s = await sentences.get()
                if s is None:
                    return
                s = speakable(s)
                if s:
                    t0 = time.monotonic()
                    pcm = await tts(s)
                    on_start = None
                    if "tts" not in ts:
                        ts["tts"] = time.monotonic()
                        m["tts_synth"] = f'{ts["tts"] - t0:.2f}'     # reine Synthesedauer erster Satz
                        on_start = lambda: ts.setdefault("wiedergabe", time.monotonic())  # noqa: E731
                    self.player.stop_music()        # Wartemusik sofort beenden
                    self.stop_wait_music()
                    spoken_any.set()
                    self.player.play(pcm, on_start=on_start)

        async def think_filler():
            """Wartezeit ueberbruecken.

            Mit Wartemusik: leise Schleife ab wait_music_s (kein Füllsatz noetig,
            der Satz wuerde die Musik nur unterbrechen).
            Ohne Wartemusik: wie bisher der gesprochene Füllsatz.
            """
            nonlocal filler_used
            if self.b.wait_music:
                self.start_wait_music(float(CFG.get("wait_music_s") or 3.0))
                return
            await asyncio.sleep(CFG["think_filler_s"])
            if not spoken_any.is_set() and not filler_used:
                filler_used = True
                self.player.play(self.b.phrases.get("think"))

        worker = asyncio.create_task(tts_worker())
        filler = asyncio.create_task(think_filler())
        full, buf, tools = "", "", 0
        try:
            async for kind, val in hermes_stream(self.b.api_key, msgs):
                if kind == "tool":
                    tools += 1
                    if not filler_used and not spoken_any.is_set():
                        filler_used = True
                        self.player.play(self.b.phrases.get("tool"))
                    continue
                if kind != "text":
                    continue
                if "hermes" not in ts:
                    ts["hermes"] = time.monotonic()
                full += val
                buf += val
                done, buf = cut_sentences(buf)
                for s in done:
                    sentences.put_nowait(s)
            done, _ = cut_sentences(buf, final=True)
            for s in done:
                sentences.put_nowait(s)
            sentences.put_nowait(None)
            await worker
        finally:
            filler.cancel()
            if not worker.done():
                worker.cancel()
        m["werkzeuge"] = tools
        return full.strip()

    async def notify(self, level, text) -> bool:
        # 2026-11-24 (Sicherheitsreview): Text per stdin statt als argv. Als Argument stand die
        # Gesprächsnotiz bzw. letzte Antwort in /proc/<pid>/cmdline (für andere Prozesse lesbar) und ggf.
        # im execve-Audit. notify liest stdin, wenn kein Text-Argument kommt.
        # 2026-11-25 (fix-b8): -> True nur, wenn notify mit 0 endet (Broker hat angenommen); 1 Fehler,
        # 2 unterdrückt (Rate-Limit/Duplikat), 3 Broker nicht erreichbar -> False (Telefon-Code: fail closed).
        p = None
        try:
            p = await asyncio.create_subprocess_exec(CFG["notify"], "-l", level,
                                                     stdin=asyncio.subprocess.PIPE,
                                                     stdout=asyncio.subprocess.DEVNULL,
                                                     stderr=asyncio.subprocess.DEVNULL)
            await asyncio.wait_for(p.communicate(text[:3500].encode("utf-8", "replace")), 20)
        except Exception as e:
            log("notify_fehler", err=type(e).__name__)
            if p is not None and p.returncode is None:
                try:
                    p.kill()
                except ProcessLookupError:
                    pass
            return False
        if p.returncode != 0:
            log("notify_fehler", exit=p.returncode)
            return False
        return True

    async def finish_note(self):
        dur = int(time.monotonic() - self.t0)
        # 2026-11-25 (fix-b8): Ergebnis, Fehlversuche, Ruhemodus — keine Inhalte, keine Nummern. Ohne
        # ausdrückliches Ergebnis: Fehlversuche ohne Anmeldung -> pin_falsch/code_falsch, sonst abbruch.
        erg = self.ergebnis or ("code_falsch" if self.code_fails else "pin_falsch" if self.pin_fails else "abbruch")
        # 2026-11-25 (Übernahme aus Vergleich): p50/p95 der Latenz-Stufen dieses Anrufs (nur Zeiten)
        log("anruf_ende", call=self.id, sekunden=dur, turns=len(self.note), ergebnis=erg, pin_fehler=self.pin_fails,
            code_fehler=self.code_fails, ruhemodus=str(self.ruhemodus).lower(), **self.lat_summary())
        if not CFG["call_note"] or not self.note:
            return
        lines = [f"📞 Anruf mit Hermes, {dur // 60} min {dur % 60} s, {len(self.note)} Fragen"]
        for q, a in self.note[-8:]:
            lines.append(f"• {q[:160]}\n  → {(a or '(keine Antwort)')[:300]}")
        await self.notify("info", "\n".join(lines))


class Bridge:
    def __init__(self, api_key):
        self.api_key = api_key
        self.phrases = Phrases()
        self.calls = 0
        self.silero = load_silero()
        self.smart_turn = load_smart_turn()          # 2026-11-25 (Übernahme aus Vergleich): None = aus
        self.wait_music = load_wait_music()          # PCM 8 kHz, leer = aus
        # 2026-11-24 (Sicherheitsreview): serialisiert Sperrprüfung + PIN-Vergleich + Zählerupdate über
        # alle gleichzeitigen Anrufe (ein Prozess, ein Event-Loop -> asyncio.Lock genügt).
        self.pin_lock = asyncio.Lock()
        if self.wait_music:
            log("wait_musik_geladen", sekunden=round(len(self.wait_music) / 2 / RATE, 1))

    async def handle(self, reader, writer):
        call = Call(self, reader, writer)
        if self.calls >= CFG["max_calls"]:
            log("besetzt")
            await call.say("busy", wait=True)
            await call.hangup(bye=False)
            call.player.task.cancel()
            writer.close()
            return
        self.calls += 1
        try:
            await call.run()
        except Exception as e:
            log("anruf_fehler", err=f"{type(e).__name__}: {str(e)[:100]}")
        finally:
            self.calls -= 1


async def main():
    load_config()
    pin_startup_check()       # 2026-11-24 (Sicherheitsreview): Warnung bei schwacher PIN-Konfiguration
    key_path = os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent"), "hermes-api-key")
    api_key = os.environ.get("VOICE_BRIDGE_HERMES_KEY") or await asyncio.to_thread(_read_text, key_path)
    b = Bridge(api_key)
    t = time.monotonic()
    await b.phrases.load()
    log("phrasen_geladen", anzahl=len(b.phrases.pcm), sekunden=f"{time.monotonic() - t:.1f}")
    srv = await asyncio.start_server(b.handle, CFG["listen_host"], CFG["listen_port"])
    log(f"voice-bridge {VERSION} lauscht", adresse=f"{CFG['listen_host']}:{CFG['listen_port']}",
        vad="silero" if b.silero else "energie", smart_turn="an" if b.smart_turn else "aus",
        pcm="numpy" if np is not None else "python",
        # 2026-11-25 (fix-b8)
        zweiter_faktor="an" if CFG["pin_signal_code"] else "aus",
        tageslimit=f'{CFG["max_calls_per_day"]}_anrufe/{CFG["max_minutes_per_day"]:g}_min')
    stop = asyncio.Event()
    for sg in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sg, stop.set)
    n = os.environ.get("NOTIFY_SOCKET")
    if n:
        import socket
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect("\0" + n[1:] if n.startswith("@") else n)
            s.sendall(b"READY=1")
    await stop.wait()
    srv.close()


if __name__ == "__main__":
    asyncio.run(main())
