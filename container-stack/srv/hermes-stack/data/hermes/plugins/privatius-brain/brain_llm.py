"""brain_llm — Zugriff auf llmproxy (nur Loopback): Chat (JSON) + Embeddings. Nur stdlib."""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

BASE = os.environ.get("BRAIN_LLM_BASE", "http://127.0.0.1:8090/v1")   # nur Loopback


class LLMError(Exception):
    pass


def _post(path: str, token: str, body: dict, timeout: float):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with op.open(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("error")
        except Exception:
            msg = ""
        raise LLMError(f"llmproxy {e.code}: {str(msg)[:200]}")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise LLMError(f"llmproxy nicht erreichbar: {type(e).__name__}")


def chat_json(token: str, model: str, system: str, user: str, max_tokens: int = 1500, timeout: float = 120) -> dict:
    j = _post("/chat/completions", token, {
        "model": model, "max_tokens": max_tokens, "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}, timeout)
    try:
        content = j["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise LLMError("unerwartete Antwort")
    # 2026-12-16 (Sonar S8786): Markdown-Zäune ohne \s*-Backtracking-Stern entfernen — gleiche
    # Bedeutung (Fence optional mit json-Sprachkennung, Leerraum dazwischen), läuft linear.
    c = (content or "").strip()
    if c.startswith("```"):
        c = c[3:]
        if c[:4] == "json":
            c = c[4:]
        c = c.lstrip()
    if c.endswith("```"):
        c = c[:-3].rstrip()
    content = c
    try:
        out = json.loads(content)
    except ValueError:
        m = re.search(r"\{[\s\S]*\}", content)
        if not m:
            raise LLMError("kein JSON in der Antwort")
        out = json.loads(m.group(0))
    if not isinstance(out, dict):
        raise LLMError("JSON-Objekt erwartet")
    return out


def embed(token: str, model: str, texts: list[str], timeout: float = 30) -> list[list[float]]:
    if not texts:
        return []
    out = []
    for i in range(0, len(texts), 32):
        j = _post("/embeddings", token, {"model": model, "input": [t[:2000] for t in texts[i:i + 32]]}, timeout)
        data = sorted(j.get("data", []), key=lambda d: d.get("index", 0))
        out += [d["embedding"] for d in data]
    if len(out) != len(texts):
        raise LLMError("Embedding-Anzahl passt nicht")
    return out
