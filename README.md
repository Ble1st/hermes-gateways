# hermes-gateways

Die Gateways der privatius-hermes-Installation auf `privatius-aicore`, die
Hermes Fähigkeiten nur über eng begrenzte Schnittstellen geben (Operations-Allowlists,
kein Befehlsfilter). Übernommen aus `Ble1st/privatius-hermes` (Stand 2026-11-24):

- `opt/privatius/web-gateway/web_gateway.py` — einziger Weg ins Web (uid webgw),
  SSRF-Schutz, Köder-Erkennung (v1.2)
- `opt/privatius/ext-gateway/ext_gateway.py` — TrueNAS lesen (uid extgw, Phase 1),
  sieben rein lesende Operationen, Key nur im RAM
- `opt/privatius/voice-bridge/voice_bridge.py` + `selftest.py` — Telefon ↔ Hermes
  über Asterisk/AudioSocket (uid voicebr, v1.5)

Dazu die systemd-Units, Sockets und Drop-ins (`systemd/`).

Keine Secrets: Zugangsdaten liegen nur auf dem Server (systemd-creds bzw.
`/etc/privatius/`). Hintergrund und Hardening: `privatius-hermes/docs/03-dienste.md`.
