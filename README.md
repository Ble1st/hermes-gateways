# hermes-gateways

Die Gateways der privatius-hermes-Installation auf `privatius-aicore`, die
Hermes Fähigkeiten nur über eng begrenzte Schnittstellen geben (Operations-Allowlists,
kein Befehlsfilter). Übernommen aus `Ble1st/privatius-hermes` (Stand 2026-11-24):

- `opt/privatius/web-gateway/web_gateway.py` — einziger Weg ins Web (uid webgw),
  SSRF-Schutz, Köder-Erkennung (v1.2.2: Optionen `socket_mode`, `notify_spool`)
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

## Stand 2026-12-02: web-gateway läuft im Container

`web_gateway.py` 1.2.1 läuft auf privatius-aicore als eigener rootless Container unter dem Benutzer
`webgw`, getrennt von Hermes und mit eigener Firewall (nur öffentliches Web, Port 80/443). Quadlet,
Config und nft-Regeln: `privatius-hermes/container-stack/`. Für die übrigen Teile gilt weiter der
folgende Abschnitt.

## Stand 2026-11-30: im Container-Betrieb noch nicht aktiv

Seit dem 30.11. läuft Hermes auf privatius-aicore als rootless Podman-Stack (siehe
`privatius-hermes/container-stack/`). Die Gateways hier (web-gateway, ext-gateway, voice-bridge)
und die Host-Kanäle (privatius-notaus, privatius-reboot, Köder, Telefon-PIN) sind dort **noch
nicht** installiert. Der Code ist der Stand der früheren Host-Installation.

Ersatz im Container-Stack:
- NOTAUS/Ruhe: `/notaus`, `/ruhe` (privatius-guard), Aufheben mit `/weiter`. Den Code schickt der
  root-Dienst `privatius-seal` per Signal (ersetzt `/an` bzw. `/zurück` mit Einmal-Code).
- Egress: Alle Container laufen unter uid `hermes`, eine Positivliste (`privatius-egress`) lässt nur
  Signal, Mistral und IONOS-Mail zu. Ein web-gateway bräuchte dort einen eigenen Eintrag.
