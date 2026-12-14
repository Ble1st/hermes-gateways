"""brain_store — SQLite-Speicher des privatius-brain (nur stdlib).

Gegenüber privatus-memory (alt):
  - Zwei Gedächtnisse wie beim Menschen: Kurzzeit (episodes, Rohspuren jeder Runde)
    und Langzeit (memories = semantisch, diary = episodisch/Tagebuch).
  - Vergessenskurve statt "Trust-Decay": R = exp(-Δt / S). S (Stabilität, Tage) wächst
    bei Abruf/Bestätigung. Alt wurde jede Nacht mit dem GESAMTEN Alter erneut
    multipliziert -> Werte fielen viel zu schnell (Zinseszins-Fehler).
  - Versionierung: jede Änderung/Korrektur landet in history (nachvollziehbar, umkehrbar).
  - Herkunft (provenance) je Erinnerung; Status active/superseded/archived.
  - Eine Verbindung pro Store mit Lock statt connect/close pro Aufruf; WAL; 0600.
  - FTS5 mit unicode61 + Diakritika-Entfernung + Präfixsuche (deutsch-tauglicher).
"""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import threading
import time
from array import array

KINDS = ("fact", "preference", "person", "project", "routine", "event", "place")
STATUS = ("active", "superseded", "archived")
# Start-Stabilität in Tagen je Wichtigkeit (1..5). 5 = wird nie automatisch vergessen.
BASE_STABILITY = {1: 3.0, 2: 10.0, 3: 30.0, 4: 120.0, 5: 3650.0}
DAY = 86400.0

SCHEMA = """
CREATE TABLE IF NOT EXISTS episodes(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL, session TEXT, user_text TEXT, assistant_text TEXT,
  salience REAL DEFAULT 0.0, consolidated REAL DEFAULT 0);
CREATE VIRTUAL TABLE IF NOT EXISTS episodes_fts USING fts5(
  user_text, assistant_text, content='episodes', content_rowid='id', tokenize='unicode61 remove_diacritics 2');
CREATE TRIGGER IF NOT EXISTS ep_ai AFTER INSERT ON episodes BEGIN
  INSERT INTO episodes_fts(rowid, user_text, assistant_text) VALUES (new.id, new.user_text, new.assistant_text); END;
CREATE TRIGGER IF NOT EXISTS ep_ad AFTER DELETE ON episodes BEGIN
  INSERT INTO episodes_fts(episodes_fts, rowid, user_text, assistant_text) VALUES ('delete', old.id, old.user_text, old.assistant_text); END;

CREATE TABLE IF NOT EXISTS memories(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL, text TEXT NOT NULL, importance INTEGER NOT NULL DEFAULT 3,
  stability REAL NOT NULL, created REAL NOT NULL, last_seen REAL NOT NULL,
  recall_count INTEGER DEFAULT 0, confirm_count INTEGER DEFAULT 0,
  source TEXT NOT NULL, provenance TEXT DEFAULT '[]', status TEXT NOT NULL DEFAULT 'active',
  superseded_by INTEGER, embedding BLOB);
CREATE INDEX IF NOT EXISTS mem_status ON memories(status, kind);
CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
  text, content='memories', content_rowid='id', tokenize='unicode61 remove_diacritics 2');
CREATE TRIGGER IF NOT EXISTS mem_ai AFTER INSERT ON memories BEGIN
  INSERT INTO memories_fts(rowid, text) VALUES (new.id, new.text); END;
CREATE TRIGGER IF NOT EXISTS mem_ad AFTER DELETE ON memories BEGIN
  INSERT INTO memories_fts(memories_fts, rowid, text) VALUES ('delete', old.id, old.text); END;
CREATE TRIGGER IF NOT EXISTS mem_au AFTER UPDATE OF text ON memories BEGIN
  INSERT INTO memories_fts(memories_fts, rowid, text) VALUES ('delete', old.id, old.text);
  INSERT INTO memories_fts(rowid, text) VALUES (new.id, new.text); END;

CREATE TABLE IF NOT EXISTS diary(
  id INTEGER PRIMARY KEY AUTOINCREMENT, day TEXT NOT NULL, summary TEXT NOT NULL,
  created REAL NOT NULL, episode_ids TEXT DEFAULT '[]', embedding BLOB);
CREATE VIRTUAL TABLE IF NOT EXISTS diary_fts USING fts5(
  summary, content='diary', content_rowid='id', tokenize='unicode61 remove_diacritics 2');
CREATE TRIGGER IF NOT EXISTS di_ai AFTER INSERT ON diary BEGIN
  INSERT INTO diary_fts(rowid, summary) VALUES (new.id, new.summary); END;
CREATE TRIGGER IF NOT EXISTS di_ad AFTER DELETE ON diary BEGIN
  INSERT INTO diary_fts(diary_fts, rowid, summary) VALUES ('delete', old.id, old.summary); END;

CREATE TABLE IF NOT EXISTS history(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, memory_id INTEGER,
  action TEXT NOT NULL, old_text TEXT, new_text TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, action TEXT NOT NULL, detail TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""


def pack(vec) -> bytes | None:
    return array("f", vec).tobytes() if vec else None


def unpack(blob) -> array | None:
    if not blob:
        return None
    a = array("f")
    a.frombytes(blob)
    return a


def norm(v) -> float:
    return math.sqrt(sum(x * x for x in v)) or 1.0


def cosine(a, b, nb: float | None = None) -> float:
    return sum(x * y for x, y in zip(a, b)) / (norm(a) * (nb or norm(b)))


def retention(stability: float, last_seen: float, now: float | None = None) -> float:
    dt = max(0.0, ((now or time.time()) - last_seen) / DAY)
    return math.exp(-dt / max(stability, 0.1))


def fts_query(text: str) -> str:
    """Robuste FTS5-Abfrage: Wörter >=3 Zeichen, als Präfix, ODER-verknüpft (max 12)."""
    toks = [t for t in re.findall(r"\w+", text.lower(), re.UNICODE) if len(t) >= 3][:12]
    return " OR ".join(f'"{t}"*' for t in toks)


class Store:
    def __init__(self, path: str):
        d = os.path.dirname(path)
        os.makedirs(d, mode=0o700, exist_ok=True)
        new = not os.path.exists(path)
        self.path = path
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=15)
        if new:
            os.chmod(path, 0o600)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        self.db.commit()

    # --- Hilfen -------------------------------------------------------------
    def q(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def x(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    def audit(self, action: str, detail: str = ""):
        self.x("INSERT INTO audit(ts, action, detail) VALUES (?,?,?)", (time.time(), action, detail[:500]))

    def meta_get(self, k, default=None):
        r = self.q("SELECT v FROM meta WHERE k=?", (k,))
        return r[0][0] if r else default

    def meta_set(self, k, v):
        self.x("INSERT INTO meta(k, v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))

    # --- Kurzzeit -----------------------------------------------------------
    def add_episode(self, session: str, user_text: str, assistant_text: str, salience: float = 0.0) -> int:
        return self.x("INSERT INTO episodes(ts, session, user_text, assistant_text, salience) VALUES (?,?,?,?,?)",
                      (time.time(), session[:64], user_text, assistant_text, salience)).lastrowid

    def unconsolidated(self, older_than_s: float = 600, limit: int = 400):
        return self.q("SELECT id, ts, session, user_text, assistant_text, salience FROM episodes "
                      "WHERE consolidated=0 AND ts < ? ORDER BY ts LIMIT ?", (time.time() - older_than_s, limit))

    def mark_consolidated(self, ids):
        if ids:
            with self.lock:
                self.db.executemany("UPDATE episodes SET consolidated=? WHERE id=?", [(time.time(), i) for i in ids])
                self.db.commit()

    def search_episodes(self, text: str, since_s: float, limit: int = 3):
        fq = fts_query(text)
        if not fq:
            return []
        try:
            return self.q("SELECT e.id, e.ts, e.user_text, e.assistant_text FROM episodes_fts f JOIN episodes e ON e.id=f.rowid "
                          "WHERE episodes_fts MATCH ? AND e.ts > ? ORDER BY rank LIMIT ?", (fq, time.time() - since_s, limit))
        except sqlite3.OperationalError:
            return []

    def recent_episodes(self, limit: int = 3, since_s: float = 86400):
        return self.q("SELECT id, ts, user_text, assistant_text FROM episodes WHERE ts > ? ORDER BY ts DESC LIMIT ?",
                      (time.time() - since_s, limit))

    # --- Langzeit: semantisch --------------------------------------------------
    def add_memory(self, kind, text, importance, source, provenance=(), embedding=None) -> int:
        kind = kind if kind in KINDS else "fact"
        importance = max(1, min(int(importance), 5))
        now = time.time()
        mid = self.x("INSERT INTO memories(kind, text, importance, stability, created, last_seen, source, provenance, embedding) "
                     "VALUES (?,?,?,?,?,?,?,?,?)",
                     (kind, text, importance, BASE_STABILITY[importance], now, now, source,
                      json.dumps(list(provenance)[:50]), pack(embedding))).lastrowid
        self.x("INSERT INTO history(ts, memory_id, action, new_text, reason) VALUES (?,?,?,?,?)",
               (now, mid, "add", text, source))
        return mid

    def get_memory(self, mid: int):
        r = self.q("SELECT id, kind, text, importance, stability, created, last_seen, recall_count, confirm_count, "
                   "source, status, embedding FROM memories WHERE id=?", (mid,))
        return r[0] if r else None

    def update_text(self, mid: int, new_text: str, reason: str, embedding=None, max_importance: int | None = None):
        old = self.get_memory(mid)
        if not old:
            return False
        now = time.time()
        # 2026-11-24 (Sicherheitsreview): max_importance für Werkzeug-Korrekturen — ein per Werkzeug
        # geschriebener Text soll nicht direkt im Kernprofil (Wichtigkeit >= 4) landen; die Nacht kann
        # ihn wieder hochstufen, wenn der Nutzer es selbst so gesagt hat. Nie anheben.
        imp = old[3] if max_importance is None else min(old[3], max(1, int(max_importance)))
        self.x("UPDATE memories SET text=?, importance=?, last_seen=?, stability=stability*1.5, embedding=? WHERE id=?",
               (new_text, imp, now, pack(embedding) if embedding else old[11], mid))
        self.x("INSERT INTO history(ts, memory_id, action, old_text, new_text, reason) VALUES (?,?,?,?,?,?)",
               (now, mid, "update", old[2], new_text, reason))
        return True

    def confirm(self, mid: int, factor: float = 2.0):
        """Wiederholung festigt: Stabilität wächst, Zeitpunkt wird erneuert (Spacing-Effekt)."""
        self.x("UPDATE memories SET stability=MIN(stability*?, 3650), last_seen=?, confirm_count=confirm_count+1 "
               "WHERE id=?", (factor, time.time(), mid))

    def recalled(self, ids, factor: float = 1.15):
        """Abruf festigt leicht (Testing-Effekt)."""
        if ids:
            with self.lock:
                self.db.executemany("UPDATE memories SET stability=MIN(stability*?, 3650), last_seen=?, "
                                    "recall_count=recall_count+1 WHERE id=?", [(factor, time.time(), i) for i in ids])
                self.db.commit()

    def supersede(self, old_id: int, new_id: int, reason: str):
        old = self.get_memory(old_id)
        self.x("UPDATE memories SET status='superseded', superseded_by=?, last_seen=? WHERE id=?",
               (new_id, time.time(), old_id))
        self.x("INSERT INTO history(ts, memory_id, action, old_text, new_text, reason) VALUES (?,?,?,?,?,?)",
               (time.time(), old_id, "superseded", old[2] if old else "", f"-> #{new_id}", reason))

    def set_status(self, mid: int, status: str, reason: str):
        old = self.get_memory(mid)
        if not old or status not in STATUS:
            return False
        # Beim Archivieren startet die 180-Tage-Frist bis zum endgültigen Löschen (last_seen = Archivzeitpunkt).
        if status in ("archived", "superseded"):
            self.x("UPDATE memories SET status=?, last_seen=? WHERE id=?", (status, time.time(), mid))
        else:
            self.x("UPDATE memories SET status=? WHERE id=?", (status, mid))
        self.x("INSERT INTO history(ts, memory_id, action, old_text, reason) VALUES (?,?,?,?,?)",
               (time.time(), mid, status, old[2], reason))
        return True

    def recent_active(self, limit: int = 10):
        """2026-11-25 (fix-b8): neueste aktive Erinnerungen (id, kind, importance, text) für /erinnerungen."""
        return self.q("SELECT id, kind, importance, text FROM memories WHERE status='active' "
                      "ORDER BY created DESC, id DESC LIMIT ?", (max(1, min(int(limit), 100)),))

    def count_active(self) -> int:
        return self.q("SELECT COUNT(*) FROM memories WHERE status='active'")[0][0]

    def active_memories(self):
        return self.q("SELECT id, kind, text, importance, stability, last_seen, recall_count, confirm_count, embedding "
                      "FROM memories WHERE status='active'")

    def search_memories_fts(self, text: str, limit: int = 30):
        fq = fts_query(text)
        if not fq:
            return []
        try:
            return self.q("SELECT m.id, bm25(memories_fts) FROM memories_fts JOIN memories m ON m.id=memories_fts.rowid "
                          "WHERE memories_fts MATCH ? AND m.status='active' ORDER BY rank LIMIT ?", (fq, limit))
        except sqlite3.OperationalError:
            return []

    def set_embedding(self, mid: int, vec):
        self.x("UPDATE memories SET embedding=? WHERE id=?", (pack(vec), mid))

    # --- Langzeit: episodisch (Tagebuch) ---------------------------------------
    def add_diary(self, day: str, summary: str, episode_ids, embedding=None) -> int:
        return self.x("INSERT INTO diary(day, summary, created, episode_ids, embedding) VALUES (?,?,?,?,?)",
                      (day, summary, time.time(), json.dumps(list(episode_ids)[:200]), pack(embedding))).lastrowid

    def search_diary(self, text: str, limit: int = 2):
        fq = fts_query(text)
        if not fq:
            return []
        try:
            return self.q("SELECT d.id, d.day, d.summary FROM diary_fts f JOIN diary d ON d.id=f.rowid "
                          "WHERE diary_fts MATCH ? ORDER BY rank LIMIT ?", (fq, limit))
        except sqlite3.OperationalError:
            return []

    def diary_all(self):
        return self.q("SELECT id, day, summary, embedding FROM diary")

    # --- Vergessen + Aufräumen ---------------------------------------------------
    def forget_pass(self, threshold: float = 0.05, delete_archived_days: int = 180, episode_keep_days: int = 14):
        now = time.time()
        faded = 0
        for mid, _k, _t, imp, stab, last_seen, *_ in self.active_memories():
            if imp >= 5:
                continue
            if retention(stab, last_seen, now) < threshold:
                self.set_status(mid, "archived", "verblasst (Vergessenskurve)")
                faded += 1
        old = self.q("SELECT id FROM memories WHERE status IN ('archived','superseded') AND last_seen < ?",
                     (now - delete_archived_days * DAY,))
        for (mid,) in old:
            self.x("DELETE FROM memories WHERE id=?", (mid,))
        ep = self.x("DELETE FROM episodes WHERE consolidated>0 AND consolidated < ?", (now - episode_keep_days * DAY,)).rowcount
        return {"verblasst": faded, "geloescht_archiv": len(old), "episoden_entfernt": ep}

    def stats(self):
        c = lambda sql, a=(): self.q(sql, a)[0][0]
        return {
            "kurzzeit_episoden": c("SELECT COUNT(*) FROM episodes"),
            "kurzzeit_unverarbeitet": c("SELECT COUNT(*) FROM episodes WHERE consolidated=0"),
            "langzeit_aktiv": c("SELECT COUNT(*) FROM memories WHERE status='active'"),
            "langzeit_archiviert": c("SELECT COUNT(*) FROM memories WHERE status='archived'"),
            "nach_art": dict(self.q("SELECT kind, COUNT(*) FROM memories WHERE status='active' GROUP BY kind")),
            "tagebuch_eintraege": c("SELECT COUNT(*) FROM diary"),
            "letzter_schlaf": self.meta_get("last_sleep_report"),
        }

    def integrity(self) -> str:
        return self.q("PRAGMA integrity_check")[0][0]

    def vacuum(self):
        with self.lock:
            self.db.execute("VACUUM")
