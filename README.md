# hermes-gateways

Die Gateways der privatius-hermes-Installation auf `privatius-aicore` und die Hermes-Seite dazu. Hermes
([NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent)) bekommt Fähigkeiten nur über eng
begrenzte Unix-Sockets (Peer-uid geprüft, Operations-Positivlisten, kein Befehlsfilter). Jedes Gateway läuft als
eigener rootless Container unter eigenem Nutzer mit eigener Egress-Firewall.

**Aktueller Stand: `container-stack/`** — Dateiliste mit Kurzbeschreibung in **`container-stack/INHALT.md`**.
Host-Skripte, Menü und Units: [privatius-tui](https://github.com/Ble1st/privatius-tui). Modellzugang:
[llm-gateway](https://github.com/Ble1st/llm-gateway). Signal/Mail: [notification-gateway](https://github.com/Ble1st/notification-gateway).
Private Angaben sind durch Platzhalter ersetzt (`<BESITZER_NUMMER>`, `<SERVER_IP>`, …).

## Gateways (Stand 2026-12-14)

| Gateway | Nutzer | Was Hermes darf |
|---|---|---|
| web-gateway (`opt/privatius/web-gateway/`) + SearXNG | webgw 991 | Suche, Seitenauszüge, Wetter, amtliche Warnungen; SSRF-Schutz, Köder-Erkennung, nur Port 80/443 |
| ext-gateway (`opt/privatius/ext-gateway/`) | extgw 990 | TrueNAS nur lesend; angebundene Server: Status/Logs, feste Aktionen erst nach `/serverok <code>` |
| pentest-gateway (`opt/privatius/pentest-gateway/`, `images/pentest/`) | pentest 984 | Scans nur eigener, freigegebener Ziele nach `/pentestok <code>` |
| sandbox-gateway (`opt/privatius/sandbox-gateway/`, `images/sandbox/`) | sandbox 983 | Terminal + Datei-Werkzeuge in Wegwerf-Containern ohne Netz; `/arbeit` = Arbeitsordner des Besitzers, `/opt/wheelhouse` = freigegebene Python-Pakete |
| groupalarm-gateway (`images/galarm/`, Rust) | galarm 987 | meldet GroupAlarm-Alarme direkt per Signal (nicht über Hermes) und lässt anrufen; Zu-/Absage nur mit `/ja <code>` bzw. `/nein <code>` oder Taste 1/2 am Telefon |
| Telefon (`images/telefon/`, `images/asterisk/`, `etc/privatius/telefon/`) | telefon 986 | Alarm- und Hermes-Anrufe über Asterisk/AudioSocket, nur an die fest eingestellte Nummer, Tageslimit |
| Sprachbrücke (`images/sprachbruecke/`, Rust) | voicebr 985 | Gespräch Telefon ↔ Hermes (STT/TTS über llmproxy) |

Quadlets: `etc/containers/systemd/users/<uid>/`; Firewall je Nutzer: `etc/privatius/*.nft`; SELinux-Modul für den
Sandbox-Socket: `etc/selinux-privatius/`.

## Hermes-Seite (`srv/hermes-stack/data/hermes/`)

- `plugins/privatius-guard/` — **Guard**: jede Werkzeug-Anfrage läuft hindurch. Positivliste, gesperrte Präfixe,
  „nur mit Mensch im Chat“ (nicht aus Zeitplänen), Bestätigungen, Cron-Regeln, Ruhemodus, Bremsen.
- `plugins/privatius-*` — Clients der Gateways (web, ext, pentest, alarm, anruf, mail, calendar, brain, docs, bild,
  sprache, notify, signal-attach, skills, pakete); `plugins/dispatch/privatius_sandbox.py` — Client der Sandbox.
- `config.yaml`, `SOUL.md`, `skills/informatik/` (Algorithmen, Code-Review, Fehlersuche, Regex, SQL, Git, Projekte,
  Diagramme, Übungsaufgaben), `cron/morgenbriefing.json` (Beispiel-Zeitplan).
- `home/hermes/.config/containers/systemd/hermes-agent.container` — Quadlet des Agenten (Plugins, Skills, Konfig
  read-only).

## Älterer Stand (bis Ende November 2026, Host-Installation)

Die Ordner `opt/`, `sbin/` und `systemd/` auf oberster Ebene sind der Stand **vor** dem Umbau auf Container und
werden nicht mehr verwendet. Sie bleiben zur Nachvollziehbarkeit erhalten; der folgende Text beschreibt diesen Stand.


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
