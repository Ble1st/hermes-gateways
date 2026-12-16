#!/usr/bin/python3
"""
selftest — simulierter Anrufer gegen die laufende voice-bridge (wie Asterisk: AudioSocket, 20-ms-Rahmen).
Ziel: /opt/privatius/voice-bridge/selftest.py. Aufruf als voicebr (braucht Piper/Voxtral-Zugang):
  setpriv --reuid=voicebr --regid=voicebr --init-groups /opt/privatius/voice-bridge/venv/bin/python3 -I /opt/privatius/voice-bridge/selftest.py
(2026-11-25, Übernahme aus Vergleich: braucht kein audioop mehr; mit /usr/bin/python3 geht es auch, die
PCM-Umrechnung läuft dann in reinem Python, langsamer.)
Fragen werden mit Piper gesprochen, Antworten der Brücke mit Voxtral zurück in Text übersetzt.
Ausgabe: Zeiten + erkannter Text; Exit 0 nur wenn alle Prüfungen ok.
PIN: VB_TEST_PIN = Test-PIN (privatius-voice-bridge --test legt dazu eine root-eigene Test-PIN-Datei an,
15 min gültig). Ohne VB_TEST_PIN wird angenommen, dass die Brücke keine PIN verlangt.
Hinweis: am Ende verschickt die Brücke eine Gesprächsnotiz per Signal (gewollt, prüft notify).

2026-11-25 (fix-b8, voice-bridge 1.5.0):
  - Telefon-Code (pin_signal_code an): fragt die Brücke nach der PIN nach dem Code, wird er im Terminal
    abgefragt (aus Signal abtippen). Ohne Terminal: VB_TEST_CODE_FILE = Datei, in die ein Testaufbau die
    notify-Nachricht schreibt (nur Tests ohne Signal; der Code wird daraus gelesen, höchstens 30 s gewartet).
  - Liest die Brücken-Konfiguration (VOICE_BRIDGE_CONFIG bzw. /etc/privatius/voice-bridge.json, falls lesbar),
    damit Fragen und Erkennung über dieselben TTS/STT-Wege laufen; VB_PORT überschreibt listen_port.
  - Klare Meldung statt "Begrüßung FEHL", wenn die Brücke NOTAUS oder das Tageslimit ansagt; Ruhemodus wird
    nur angezeigt. Der Testanruf zählt im Tageslimit (max_calls_per_day / max_minutes_per_day) mit.
"""
import asyncio
import os
import re
import struct
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import voice_bridge as vb  # noqa: E402

# 2026-11-25 (fix-b8): gleiche TTS/STT-Einstellungen wie die Brücke (Config ist ggf. nur für root lesbar)
try:
    vb.load_config()
except (OSError, ValueError) as e:
    print(f"Hinweis: Brücken-Konfiguration nicht lesbar ({type(e).__name__}), nutze Standardwerte", flush=True)

HOST, PORT = "127.0.0.1", int(os.environ.get("VB_PORT", str(vb.CFG["listen_port"])))
SIL = b"\0" * vb.FRAME


def _search_code(path: str):
    with open(path) as f:
        m = re.search(r"Telefon-Code:\s*(\d{4,10})\b", f.read())
    return m.group(1) if m else None


class Caller:
    def __init__(self):
        self.out = []              # Rahmen, die als nächstes gesendet werden (sonst Stille)
        self.rx = []               # (zeit, rahmen) von der Brücke
        self.hung_up = None
        self.closed = False

    async def connect(self):
        self.r, self.w = await asyncio.open_connection(HOST, PORT)
        self.t_connect = time.monotonic()
        self.w.write(struct.pack(">BH", vb.T_UUID, 16) + uuid.uuid4().bytes)
        self.tx_task = asyncio.create_task(self.tx())
        self.rx_task = asyncio.create_task(self.rx_loop())

    async def tx(self):
        t = time.monotonic()
        while not self.closed:
            fr = self.out.pop(0) if self.out else SIL
            try:
                self.w.write(struct.pack(">BH", vb.T_AUDIO, len(fr)) + fr)
                await self.w.drain()
            except Exception:
                return
            t += vb.FRAME_S
            await asyncio.sleep(max(0, t - time.monotonic()))

    async def rx_loop(self):
        while True:
            try:
                typ, n = struct.unpack(">BH", await self.r.readexactly(3))
                d = await self.r.readexactly(n) if n else b""
            except Exception:
                self.closed = True
                return
            if typ == vb.T_AUDIO:
                self.rx.append((time.monotonic(), d))
            elif typ == vb.T_HANGUP:
                self.hung_up = time.monotonic()
                self.closed = True
                return

    def dtmf(self, d):
        self.w.write(struct.pack(">BH", vb.T_DTMF, 1) + d.encode())

    async def keys(self, s):
        for d in s:
            self.dtmf(d)
            await asyncio.sleep(0.15)

    async def speak(self, pcm):
        """Rahmen einreihen, warten bis gesendet. -> (start, ende) der Sprache."""
        frames = [pcm[i:i + vb.FRAME].ljust(vb.FRAME, b"\0") for i in range(0, len(pcm), vb.FRAME)]
        self.out.extend(frames)
        start = time.monotonic()
        while self.out:
            await asyncio.sleep(0.01)
        return start, time.monotonic()

    def first_rx_after(self, t):
        return next((ts for ts, _ in self.rx if ts > t), None)

    def audio_between(self, t0, t1=None):
        return b"".join(d for ts, d in self.rx if ts > t0 and (t1 is None or ts <= t1))

    async def wait_quiet(self, after, quiet=1.5, timeout=60):
        """Warten bis nach `after` Audio kam und danach `quiet` s Ruhe war. -> Zeit des letzten Rahmens."""
        end = time.monotonic() + timeout
        while time.monotonic() < end and not self.closed:
            last = next((ts for ts, _ in reversed(self.rx) if ts > after), None)
            if last and time.monotonic() - last > quiet:
                return last
            await asyncio.sleep(0.05)
        return next((ts for ts, _ in reversed(self.rx) if ts > after), None)

    def gap_after(self, t, gap=0.3):
        """Erster Zeitpunkt nach t, ab dem `gap` s keine Rahmen kamen (Ende der unterbrochenen Ausgabe)."""
        prev = t
        for ts, _ in self.rx:
            if ts <= t:
                continue
            if ts - prev > gap:
                return prev
            prev = ts
        return prev


RESULTS = []


def lead_silence(pcm, thr=500):
    for i in range(0, len(pcm), vb.FRAME):
        if vb.pcm_rms(pcm[i:i + vb.FRAME]) > thr:     # 2026-11-25 (Übernahme aus Vergleich): statt audioop
            return i / 16000
    return 0.0


def check(name, ok, detail):
    RESULTS.append(ok)
    print(f"  {'ok  ' if ok else 'FEHL'}  {name}: {detail}", flush=True)


async def read_code():
    """2026-11-25 (fix-b8): Telefon-Code besorgen. VB_TEST_CODE_FILE (Testaufbau) oder Terminal-Eingabe."""
    path = os.environ.get("VB_TEST_CODE_FILE")
    if path:
        end = time.monotonic() + 30
        while time.monotonic() < end:
            try:
                m = await asyncio.to_thread(_search_code, path)
                if m:
                    return m
            except FileNotFoundError:
                pass
            await asyncio.sleep(0.2)
        return None
    if sys.stdin.isatty():
        code = await asyncio.to_thread(input, "  Telefon-Code aus Signal eintippen (Enter = abbrechen): ")
        return re.sub(r"\D", "", code) or None
    return None


async def heard(c, after, quiet=1.0, timeout=15):
    """Ausgabe der Brücke nach `after` abwarten und erkennen. -> (erstes Audio | None, Text)"""
    await c.wait_quiet(after, quiet=quiet, timeout=timeout)
    first = c.first_rx_after(after)
    return first, (await vb.stt(c.audio_between(after)) if first else "")


def finish():
    print(f"\n{sum(RESULTS)}/{len(RESULTS)} Prüfungen ok", flush=True)
    return 0 if all(RESULTS) else 1


async def main():
    print("Testanrufer: Fragen mit Piper erzeugen ...", flush=True)
    q1 = await vb.tts("Wie viel ist sieben mal sechs? Sag nur das Ergebnis.")
    q2 = await vb.tts("Erzähl mir bitte ausführlich und mit vielen Einzelheiten die Geschichte der Stadt Rom.")
    q3 = await vb.tts("Stopp. Wie viele Tage hat eine Woche?")

    c = Caller()
    await c.connect()

    t_hello = c.t_connect
    pin = os.environ.get("VB_TEST_PIN")
    if pin:
        # 0 PIN: Aufforderung, falsche PIN, richtige PIN
        await c.wait_quiet(c.t_connect, quiet=0.8, timeout=15)
        txt = await vb.stt(c.audio_between(c.t_connect))
        check("PIN-Aufforderung", "pin" in txt.lower(), f"erkannt: {txt!r}")
        t = time.monotonic()
        await c.keys("0000#")
        await c.wait_quiet(t, quiet=0.8, timeout=15)
        txt = await vb.stt(c.audio_between(t))
        check("falsche PIN", "stimmt nicht" in txt.lower() and not c.closed, f"erkannt: {txt!r}")
        # 2026-11-25 (fix-b8): Zeit VOR der Raute nehmen — keys() wartet nach jeder Taste 0,15 s; ist die
        # Prüfung schneller (Telefon-Code, schnelle PBKDF2), fehlte sonst der Anfang der Begrüßung.
        await c.keys(pin)
        t_hello = time.monotonic()
        await c.keys("#")

    # 1 Begrüßung (2026-11-25, fix-b8: davor ggf. Telefon-Code; NOTAUS/Tageslimit/Ruhemodus erkennen)
    first, txt = await heard(c, t_hello, quiet=1.0, timeout=15)
    if pin and "code" in txt.lower() and "hermes" not in txt.lower():
        check("Code-Aufforderung", not c.closed, f"erkannt: {txt!r}")
        code = await read_code()
        if not code:
            check("Telefon-Code", False, "kein Code (interaktiv starten oder VB_TEST_CODE_FILE setzen)")
            c.closed = True
            return finish()
        await c.keys(code)
        t_hello = time.monotonic()
        await c.keys("#")
        first, txt = await heard(c, t_hello, quiet=1.0, timeout=15)
    low = txt.lower()
    if "notaus" in low or "tageslimit" in low or "gestört" in low:
        await asyncio.sleep(0.5)
        grund = "NOTAUS aktiv" if "notaus" in low else "Tageslimit/Zähler"
        check("Begrüßung", False, f"Brücke weist ab ({grund}), aufgelegt: {c.hung_up is not None}, erkannt: {txt!r}")
        c.closed = True
        return finish()
    if "ruhemodus" in low:
        print("  info  Ruhemodus ist an (Hinweis nach der Begrüßung gehört)", flush=True)
    check("Begrüßung", bool(first) and "hermes" in low,
          f"erstes Audio nach {first - t_hello:.2f} s, erkannt: {txt!r}" if first else "kein Audio")
    await asyncio.sleep(0.5)

    # 2 Frage -> Antwort
    _, t_end = await c.speak(q1)
    last = await c.wait_quiet(t_end, quiet=1.8, timeout=60)
    first = c.first_rx_after(t_end)
    txt = await vb.stt(c.audio_between(t_end)) if first else ""
    check("Frage 7x6", bool(first) and ("42" in txt or "zweiundvierzig" in txt.lower().replace(" ", "")),
          f"erstes Audio {first - t_end:.2f} s nach Sprechende, Antwort fertig nach {last - t_end:.2f} s, "
          f"erkannt: {txt!r}" if first else "keine Antwort")
    await asyncio.sleep(0.5)

    # 3 Dazwischenreden
    _, t_end = await c.speak(q2)
    deadline = time.monotonic() + 30
    while c.first_rx_after(t_end) is None and time.monotonic() < deadline:
        await asyncio.sleep(0.05)
    t_ans = c.first_rx_after(t_end)
    if t_ans is None:
        check("Dazwischenreden", False, "lange Antwort kam nicht")
    else:
        # Füllsatz abwarten: erst unterbrechen, wenn die eigentliche Antwort läuft
        await asyncio.sleep(2.5)
        t_send, t_end3 = await c.speak(q3)
        t_barge = t_send + lead_silence(q3)     # ab der ersten Silbe messen (Piper beginnt mit Stille)
        stop_at = c.gap_after(t_barge)
        last = await c.wait_quiet(t_end3, quiet=1.8, timeout=60)
        txt = await vb.stt(c.audio_between(t_end3)) if c.first_rx_after(t_end3) else ""
        first3 = c.first_rx_after(t_end3)
        check("Dazwischenreden", stop_at - t_barge < 0.6 and ("sieben" in txt.lower() or "7" in txt),
              f"Ausgabe stoppte {stop_at - t_barge:.2f} s nach Beginn des Dazwischenredens, neue Antwort "
              f"{(first3 - t_end3) if first3 else -1:.2f} s nach Sprechende, erkannt: {txt!r}")
    await asyncio.sleep(0.5)

    # 4 Taste 9 = auflegen
    t9 = time.monotonic()
    c.dtmf("9")
    deadline = time.monotonic() + 15
    while c.hung_up is None and time.monotonic() < deadline:
        await asyncio.sleep(0.05)
    bye = await vb.stt(c.audio_between(t9)) if c.first_rx_after(t9) else ""
    check("Taste 9 (auflegen)", c.hung_up is not None and "tschüss" in bye.lower(),
          f"aufgelegt nach {c.hung_up - t9:.2f} s, erkannt: {bye!r}" if c.hung_up else "nicht aufgelegt")
    c.closed = True
    return finish()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
