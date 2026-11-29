# hermes-gateways

Die Gateways der privatius-hermes-Installation auf `privatius-aicore`, die
Hermes Fähigkeiten nur über eng begrenzte Schnittstellen geben (Operations-Allowlists,
kein Befehlsfilter). Übernommen aus `Ble1st/privatius-hermes` (Stand 2026-11-24):

- `opt/privatius/web-gateway/web_gateway.py` — einziger Weg ins Web (uid webgw),
  SSRF-Schutz, Köder-Erkennung (v1.2); Modi `deny`/`report`/`strict` und
  Suchbackend `searxng` (v1.1)
- `opt/privatius/searxng/` — SearXNG als lokales Suchbackend (Metasuche,
  eigener uid `searxng`, nur über den Unix-Socket `/run/searxng/searxng.sock`,
  Gruppe `webgw`): `settings.yml.template` (nur Quellen ohne API-Key, JSON-Format,
  Pausen nach Sperren verkürzt), `requirements.lock` (Hash-gepinnt), `install.sh`
  (idempotent, fester Upstream-Commit, `--contact` für Wikipedia/Wikidata,
  `--start` aktiviert und testet über den Socket)
- `opt/privatius/ext-gateway/ext_gateway.py` — TrueNAS lesen (uid extgw, Phase 1),
  sieben rein lesende Operationen, Key nur im RAM
- `opt/privatius/voice-bridge/voice_bridge.py` + `selftest.py` — Telefon ↔ Hermes
  über Asterisk/AudioSocket (uid voicebr, v1.5)

Dazu die systemd-Units, Sockets und Drop-ins (`systemd/`).

Weitere Steuer- und Schaltkanäle:

- `sbin/privatius-notaus` — NOTAUS/Ruhe/Quarantäne; bearbeitet auch die Köder-Path-Unit
- `sbin/privatius-reboot-go` + `opt/privatius/reboot/privatius_reboot.py` — Reboot per Signal mit TOTP, ohne Hermes
- `sbin/privatius-telefon-pin` — Telefon-PIN (SIP-Bremse) für die Voice-Bridge
- Köder: `systemd/privatius-koeder.service`/`.path`, sysusers/tmpfiles
- Notaus-Verzeichnis: `systemd/mounts/run-privatius\x2dnotaus.mount`

Keine Secrets: Zugangsdaten liegen nur auf dem Server (systemd-creds bzw.
`/etc/privatius/`). Hintergrund und Hardening: `privatius-hermes/docs/03-dienste.md`.

## SearXNG als Suchbackend (Empfehlung aus `docs/13-vergleich.md`, Abschnitt 2)

Ersetzt das DuckDuckGo-HTML-Scraping (brüchig, Bot-Blocking) durch eine lokale
Metasuche — Hermes fragt aber weiterhin NUR über das web-gateway an, damit DLP,
Köder-Prüfung und Audit erhalten bleiben:

    sudo bash opt/privatius/searxng/install.sh                    # installieren, nicht starten
    sudo bash opt/privatius/searxng/install.sh --start            # aktivieren + Socket-Test
    /etc/privatius/web-gateway.json:  "search": {"backend": "searxng"}   (+ optional
                                       "fallback_duckduckgo": true), dann
    systemctl restart web-gateway

Dazu `systemd/searxng.service` (kein TCP-Listener, granian nur UDS, `egress_web`
über nft `meta skuid "searxng"`, Memory 256M/CPU 50 %) und
`systemd/sysusers/privatius-searxng.conf`.

Zusätzlich die Modi `policy.mode` im web-gateway (Smokescreen-Vorbild):
`deny` (bisher, Standard), `report` (neue registrierbare Domains einmal ins
Audit, Übersicht in `<policy.state_dir>/domains-neu.json`), `strict` (nur
Domains aus `policy.allow`). Mit `report` neue Domains einige Wochen sammeln,
dann die Liste nach `policy.allow` übernehmen und `strict` setzen.
