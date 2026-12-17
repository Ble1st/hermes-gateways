"""privatius-sprache 1.0.0 (2026-12-04)

STT  privatius-voxtral: Audio -> ffmpeg (mp3, mono, 16 kHz) -> llmproxy /v1/audio/transcriptions (Voxtral).
TTS  privatius-piper:   Text -> lokaler Piper-Container (Unix-Socket, Network=none) -> ffmpeg ins gewünschte Format.
Keine Werkzeuge, kein direkter Internetzugang; Kosten und Grenzen prüft der llmproxy.
"""
from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import tempfile
import urllib.error
import urllib.request
from typing import Any, Optional

from agent.transcription_provider import TranscriptionProvider
from agent.tts_provider import TTSProvider

FFMPEG = "/usr/local/bin/ffmpeg"
PROXY = os.environ.get("OPENAI_BASE_URL", "http://127.0.0.1:8090/v1").rstrip("/")
TTS_SOCK = "/run/tts/tts.sock"
STT_MODEL = "voxtral-small-transcribe-3-0"
MAX_SEK = 15 * 60
MAX_TTS_TEXT = 4000


def _ffmpeg(args: list[str], timeout: int = 120) -> None:
    r = subprocess.run([FFMPEG, "-hide_banner", "-loglevel", "error", "-nostdin", "-y", *args],
                       capture_output=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError("ffmpeg: " + r.stderr.decode(errors="replace")[-200:])


class VoxtralSTT(TranscriptionProvider):
    @property
    def name(self) -> str:
        return "privatius-voxtral"

    @property
    def display_name(self) -> str:
        return "privatius Voxtral (über llmproxy)"

    def is_available(self) -> bool:
        return bool(os.environ.get("OPENAI_API_KEY")) and os.path.exists(FFMPEG)

    def list_models(self) -> list[dict[str, Any]]:
        return [{"id": STT_MODEL}]

    def default_model(self) -> Optional[str]:
        return STT_MODEL

    def transcribe(self, file_path: str, *, model: Optional[str] = None, language: Optional[str] = None,
                   **extra: Any) -> dict[str, Any]:
        def fehler(msg: str) -> dict[str, Any]:
            return {"success": False, "transcript": "", "provider": self.name, "error": msg}
        try:
            with tempfile.TemporaryDirectory(prefix="stt-") as tmp:
                mp3 = os.path.join(tmp, "a.mp3")
                _ffmpeg(["-i", file_path, "-t", str(MAX_SEK), "-vn", "-ac", "1", "-ar", "16000",
                         "-c:a", "libmp3lame", "-b:a", "32k", mp3])
                with open(mp3, "rb") as f:
                    audio = f.read()
            body = {"model": model or STT_MODEL, "audio_b64": base64.b64encode(audio).decode()}
            lang = (language or "de").split("-")[0].lower()
            if len(lang) == 2 and lang.isalpha():
                body["language"] = lang
            req = urllib.request.Request(PROXY + "/audio/transcriptions", data=json.dumps(body).encode(),
                                         headers={"Authorization": "Bearer " + os.environ.get("OPENAI_API_KEY", ""),
                                                  "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=300) as r:
                d = json.loads(r.read(2_000_000))
            text = str(d.get("text") or "").strip()
            if not text:
                return fehler("keine Sprache erkannt")
            return {"success": True, "transcript": text, "provider": self.name}
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read(4000)).get("error", {}).get("message", "")
            except Exception:  # noqa: BLE001
                msg = ""
            return fehler(f"llmproxy HTTP {e.code} {msg}".strip())
        except Exception as e:  # noqa: BLE001 - darf nicht werfen
            return fehler(f"{type(e).__name__}: {str(e)[:200]}")


class PiperTTS(TTSProvider):
    @property
    def name(self) -> str:
        return "privatius-piper"

    @property
    def display_name(self) -> str:
        return "privatius Piper (lokal, Thorsten)"

    @property
    def voice_compatible(self) -> bool:
        return True

    def is_available(self) -> bool:
        return os.path.exists(TTS_SOCK)

    def list_voices(self) -> list[dict[str, Any]]:
        return [{"id": "thorsten", "display": "Thorsten (deutsch)", "language": "de"}]

    def list_models(self) -> list[dict[str, Any]]:
        return [{"id": "de_DE-thorsten-high"}]

    def default_model(self) -> Optional[str]:
        return "de_DE-thorsten-high"

    # Parametername "format" ist durch das Framework-Interface (TTSProvider.synthesize,
    # keyword-only) vorgegeben; ein Umbenennen würde Aufrufer mit format=... brechen.
    def synthesize(self, text: str, output_path: str, *, voice: Optional[str] = None, model: Optional[str] = None,
                   speed: Optional[float] = None, format: str = "mp3", **extra: Any) -> str:  # pylint: disable=W0622
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(300)
        try:
            s.connect(TTS_SOCK)
            s.sendall(json.dumps({"text": text[:MAX_TTS_TEXT], "speed": speed or 1.0}).encode() + b"\n")
            antwort = json.loads(s.makefile("rb").readline(50_000_000))
        finally:
            s.close()
        if not antwort.get("ok"):
            raise RuntimeError("piper: " + str(antwort.get("error", "unbekannt")))
        wav = base64.b64decode(antwort["wav_b64"])
        fmt = (format or "mp3").lower()
        base, _ = os.path.splitext(output_path)
        if fmt == "wav":
            out = base + ".wav"
            with open(out, "wb") as f:
                f.write(wav)
            return out
        codec = {"mp3": ["-c:a", "libmp3lame", "-b:a", "64k"], "flac": ["-c:a", "flac"]}.get(
            fmt, ["-c:a", "libopus", "-b:a", "32k", "-application", "voip"])
        ext = fmt if fmt in ("mp3", "flac") else "ogg"
        out = base + "." + ext
        with tempfile.NamedTemporaryFile(suffix=".wav", delete=True) as tmp:
            tmp.write(wav)
            tmp.flush()
            _ffmpeg(["-i", tmp.name, "-ac", "1", *codec, out])
        return out


def register(ctx):
    ctx.register_transcription_provider(VoxtralSTT())
    ctx.register_tts_provider(PiperTTS())
