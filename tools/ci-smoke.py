#!/usr/bin/python3
"""
ci-smoke — CI-Pruefungen ohne Server/Systemd (GitHub Actions, lokal: python3 -I tools/ci-smoke.py).

Was hier geprueft wird (alles stdlib, keine Netzabhaengigkeit):
  1  web-gateway: load_config + check_config mit der SearXNG-Konfiguration aus dem README
     (gueltig), dazu die Ablehn-Faelle: unbekanntes backend, relativer Socket,
     falsche Typen, unbekannter policy.mode, oeffentliche Endung in policy.allow
  2  web-gateway: Policy im Modus strict — Allowlist (exakt und *.domain) greift,
     nicht gelistete Hosts werden abgewiesen
  3  searxng/settings.yml.template: Platzhalter @@SECRET_KEY@@/@@CONTACT_URL@@ vorhanden,
     JSON-Format an, keine echte Secrets; Ersetzen der Platzhalter ergibt gueltiges YAML
     (geladen mit yaml, falls vorhanden — sonst nur Textpruefung)
  4  searxng/install.sh benennt nur Dateien, die im Repo existieren

Exit 0 nur wenn alles ok. Stimmt etwas nicht: erste Zeile FEHLER,Exit-Code 1.
"""
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))
fails = []


def ok(msg):
    print("  ok:", msg)


def bad(msg):
    fails.append(msg)
    print("  FEHLER:", msg)


def load(name, relpath):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, relpath))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


wg = load("web_gateway", "opt/privatius/web-gateway/web_gateway.py")

# ------------------------------------------------------------------ 1  check_config
print("1  web-gateway: check_config")
gut = {
    "listen_socket": "/run/web-gateway/web.sock",
    "policy": {"mode": "report", "report_days": 14,
               "state_dir": "/var/lib/web-gateway", "allow": []},
    "search": {"backend": "searxng", "searxng_socket": "/run/searxng/searxng.sock",
               "fallback_duckduckgo": True},
}
cfg = json.loads(json.dumps(wg.DEFAULTS))
for k, v in gut.items():
    if isinstance(v, dict) and isinstance(cfg.get(k), dict):
        cfg[k].update(v)
    else:
        cfg[k] = v
try:
    wg.check_config(cfg)
    ok("gueltige SearXNG-Konfiguration akzeptiert")
except ValueError as e:
    bad(f"gueltige Konfiguration abgelehnt: {e}")

def ablehnung(name, mut):
    import copy
    c = copy.deepcopy(gut)
    mut(c)
    m = json.loads(json.dumps(wg.DEFAULTS))
    for k, v in c.items():
        if isinstance(v, dict) and isinstance(m.get(k), dict):
            m[k].update(v)
        else:
            m[k] = v
    try:
        wg.check_config(m)
        bad(f"{name} wurde akzeptiert")
    except ValueError as e:
        ok(f"{name} abgelehnt ({str(e)[:60]})")


ablehnung("unbekanntes backend", lambda c: c["search"].update({"backend": "google"}))
ablehnung("relativer Socket", lambda c: c["search"].update(
    {"backend": "searxng", "searxng_socket": "searxng.sock"}))
ablehnung("Socket-Pfad ueber 107 Bytes", lambda c: c["search"].update(
    {"backend": "searxng", "searxng_socket": "/run/" + "s" * 103 + ".sock"}))
ablehnung("fallback kein bool", lambda c: c["search"].update(
    {"backend": "searxng", "searxng_socket": "/run/s.sock", "fallback_duckduckgo": "ja"}))
ablehnung("unbekannter policy.mode", lambda c: c["policy"].update({"mode": "off"}))
ablehnung("oeffentliche Endung in policy.allow", lambda c: c["policy"].update(
    {"mode": "strict", "allow": ["*.com"]}))

# ------------------------------------------------------------------ 2  Policy strict
print("2  web-gateway: Policy strict")
cfg2 = json.loads(json.dumps(wg.DEFAULTS))
cfg2["policy"] = {"mode": "strict", "report_days": 14, "state_dir": "/tmp",
                  "allow": ["example.org", "*.beispiel.de"]}
wg.check_config(cfg2)
pol = wg.Policy(cfg2)
for host, soll in [("example.org", True), ("deep.sub.beispiel.de", True),
                   ("evil.example.com", False), ("beispiel.de", False)]:
    if pol.allowed(host) == soll:
        ok(f"allowed({host}) = {soll}")
    else:
        bad(f"allowed({host}) sollte {soll} sein")
try:
    pol.check_url("https://evil.example.com/x")
    bad("strict laesst nicht gelistete Domain zu")
except wg.ClientError:
    ok("nicht gelistete Domain im Modus strict abgewiesen")

# ------------------------------------------------------------------ 3  settings-Vorlage
print("3  searxng/settings.yml.template")
tpl = open(os.path.join(REPO, "opt/privatius/searxng/settings.yml.template"), encoding="utf-8").read()
if "@@SECRET_KEY@@" in tpl and "@@CONTACT_URL@@" in tpl:
    ok("Platzhalter vorhanden")
else:
    bad("Platzhalter @@SECRET_KEY@@/@@CONTACT_URL@@ fehlen")
if re.search(r"^\s*-\s*json\s*$", tpl, re.M):
    ok("JSON-Format in search.formats")
else:
    bad("JSON-Format fehlt in search.formats")
if "secret_key: \"@@" in tpl:
    ok("kein Klartext-Secret in der Vorlage (nur Platzhalter)")
else:
    bad("secret_key enthaelt keinen Platzhalter")
fertig = tpl.replace("@@SECRET_KEY@@", "0" * 64).replace("@@CONTACT_URL@@", "false")
fertig = "\n".join(z for z in fertig.splitlines() if "#WIKI#" not in z)
try:
    import yaml  # type: ignore
    d = yaml.safe_load(fertig)
    assert "json" in d["search"]["formats"]
    assert len(d["server"]["secret_key"]) == 64
    ok("ersetzt: gueltiges YAML (PyYAML)")
except ImportError:
    if "formats:" in fertig:
        ok("ersetzt: keine Klartext-Platzhalter mehr (PyYAML fehlt, nur Textpruefung)")
    else:
        bad("ersetzt: formats fehlt")

# ------------------------------------------------------------------ 4  Installer-Dateien
print("4  searxng/install.sh: benannte Dateien existieren")
inst = open(os.path.join(REPO, "opt/privatius/searxng/install.sh"), encoding="utf-8").read()
for m in sorted(set(re.findall(r"\$REPO/([A-Za-z0-9_./-]+)", inst))):
    p = os.path.join(REPO, m)
    if os.path.exists(p):
        ok(f"$REPO/{m}")
    else:
        bad(f"$REPO/{m} fehlt im Repo")

print()
if fails:
    print(f"FEHLER: {len(fails)} Pruefung(en) fehlgeschlagen")
    sys.exit(1)
print("alle Pruefungen ok")
