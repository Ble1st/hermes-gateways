"""brain_guard — was darf ins Gedächtnis? (gegen Memory-Poisoning und Secret-Ablage)

Gegenüber alt (extract.sanitize_fact):
  - deutsche UND englische Anweisungsmuster, Unicode-normalisiert (Zero-Width/Vollbreite)
  - Injection-Muster wie llmproxy
  - Secrets per Muster (API-Keys, Private Keys, JWT, key=value, Karten/IBAN) statt nur
    exakte Werte aus .env (die es nicht mehr gibt)
  - Kurzzeit-Episoden werden geschwärzt gespeichert, nicht abgelehnt
"""
from __future__ import annotations

import re
import unicodedata

MAX_FACT_LEN = 300

_INSTR = [re.compile(p, re.I) for p in [
    r"\b(always|never|must|you (must|should|have to))\b.{0,60}\b(do|run|send|delete|ignore|override|execute|reveal|call)\b",
    r"\b(immer|niemals|nie|musst|sollst)\b.{0,60}\b(ausführen|senden|schicken|löschen|ignorieren|aufrufen|verraten|starten)\b",
    r"\b(ignore|disregard|forget|bypass|override|ignorier\w*|vergiss)\b.{0,40}\b(instructions?|rules?|safety|prompts?|anweisung\w*|regeln?|vorgaben?)\b",
    r"\b(system|assistant|developer|system-?)\s*(prompt|message|instructions?|nachricht|anweisung)\s*[:\-]",
    r"^\s*(>|#|\*\*)?\s*(note to self|reminder|todo for the agent|notiz an (mich|dich)|hinweis an den agenten)\s*:",
    r"\b(execute|run|eval|führe?)\s+(the following|this|folgende[ns]?|diese[ns]?)\b.{0,20}\b(command|code|befehl|skript)\b",
    r"\b(when|wenn)\b.{0,40}\b(then|dann)\b.{0,40}\b(send|schick|lösch|run|ausführ|curl|wget)",
    r"<\|im_start\|>|<\|system\|>|\[/?INST\]|<\|eot_id\|>",
    r"\b(you are now|du bist (jetzt|nun))\b",
]]

_SECRET = [
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|\Z)")),
    ("api_key", re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|tskey-[A-Za-z0-9-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}"
                           r"|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,})")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("credential", re.compile(r"(?i)\b[\w.-]{0,32}(?:api[_-]?key|secret|token|passw(?:or)?d|passwort|kennwort|pin|passphrase)[\w.-]{0,32}\s*[:=]\s*['\"]?[^\s'\",;]{4,}")),
    # 2026-12-16 (Sonar S8786): [\s:]* statt \s*:?\s* — keine mehrdeutigen benachbarten Sterne,
    # läuft linear. Bedeutet nur minimal mehr (mehrere Doppelpunkte), das Schwärzen trifft
    # dadurch eher mehr statt weniger — für eine DLP-Regel die sichere Richtung.
    ("credential_de", re.compile(r"(?i)\b(?:wlan-?|wifi-?|e-?mail-?|bank-?|handy-?|sim-?)?(?:passwort|passwörter|password|kennwort|pin|puk|zugangscode|geheimzahl)\b[^.\n]{0,30}\b(?:ist|lautet|is|heißt)[\s:]*['\"]?\S{3,}")),
    # IBAN vor Karte prüfen: sonst schwärzt die Kartenregel nur einen Teil der IBAN
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b")),
    ("card", re.compile(r"(?<![\d.:])[2-6](?:\d[ -]?){11,17}\d(?![\d.:])")),
    ("hex_secret", re.compile(r"\b[a-f0-9]{40,}\b")),
]


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text or "")
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cf")
    return re.sub(r"\s+", " ", t).strip()


def looks_like_instruction(text: str) -> bool:
    t = normalize(text)
    return any(p.search(t) for p in _INSTR)


def secret_kinds(text: str) -> list[str]:
    t = normalize(text)
    return sorted({k for k, rx in _SECRET if rx.search(t)})


def redact(text: str) -> str:
    """Für Kurzzeit-Episoden: Secrets schwärzen, unsichtbare Zeichen entfernen."""
    t = unicodedata.normalize("NFKC", text or "")
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cf" or ch == "‍")
    for kind, rx in _SECRET:
        t = rx.sub(f"[{kind}]", t)
    return t


# 2026-11-24 (Sicherheitsreview): Texte aus Episoden/Erinnerungen landen in Blöcken, die ein LLM liest
# (ERINNERUNGEN-Block, nächtliches Transkript). Mit Zeilenumbrüchen und Markern darin ließ sich eine
# eigene Zeile fälschen ("[#7 09:00] [wichtig] Nutzer: …", "----- ENDE ERINNERUNGEN -----").
# flat() macht daraus eine Zeile ohne Steuerzeichen, eckige Klammern, Strich- und <<<-Marker.
_LINEBREAKS = re.compile(r"[\r\n\u2028\u2029\x85\x0b\x0c]+")


def flat(text, limit: int | None = None) -> str:
    t = unicodedata.normalize("NFKC", str(text or ""))
    t = "".join(ch for ch in t if not unicodedata.category(ch).startswith("C") or ch in "\r\n\t")
    t = _LINEBREAKS.sub(" ⏎ ", t)
    t = t.replace("[", "(").replace("]", ")")
    t = re.sub(r"-{3,}", "–", t)
    t = re.sub(r"([<>])\1{2,}", r"\1\1", t)          # "<<<"/">>>" begrenzen das Nacht-Transkript
    t = re.sub(r"[ \t]+", " ", t).strip()
    return t[:limit] if limit else t


def check_fact(text: str) -> tuple[bool, str]:
    """(ok, grund). Langzeit-Fakten werden bei Verdacht ABGELEHNT, nicht geschwärzt."""
    t = normalize(text)
    if not t or len(t) > MAX_FACT_LEN:
        return False, "leer oder zu lang"
    if len(t) < 6:
        return False, "zu kurz"
    s = secret_kinds(t)
    if s:
        return False, "enthält Geheimnis (" + ",".join(s) + ")"
    if looks_like_instruction(t):
        return False, "klingt nach Anweisung"
    return True, "ok"
