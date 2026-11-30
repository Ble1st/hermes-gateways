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

Weitere Steuer- und Schaltkanäle:

- `sbin/privatius-notaus` — NOTAUS/Ruhe/Quarantäne; bearbeitet auch die Köder-Path-Unit
- `sbin/privatius-reboot-go` + `opt/privatius/reboot/privatius_reboot.py` — Reboot per Signal mit TOTP, ohne Hermes
- `sbin/privatius-telefon-pin` — Telefon-PIN (SIP-Bremse) für die Voice-Bridge
- Köder: `systemd/privatius-koeder.service`/`.path`, sysusers/tmpfiles
- Notaus-Verzeichnis: `systemd/mounts/run-privatius\x2dnotaus.mount`

Keine Secrets: Zugangsdaten liegen nur auf dem Server (systemd-creds bzw.
`/etc/privatius/`). Hintergrund und Hardening: `privatius-hermes/docs/03-dienste.md`.

---

## Rust-Portierung (Stand 2026-11-30)

Die restlichen Gateways sind nach dem Vorbild von `llm-gateway` (llmproxy v2.6.0) und
`notification-gateway` (v1.2.0) nach Rust portiert — als Cargo-Workspace im Repo:

- `crates/web-gateway` — Portierung von `opt/privatius/web-gateway/web_gateway.py` (v1.2.0):
  fetch/search/weather über Unix-Socket (systemd-Activation oder `listen_socket`),
  SSRF-Pinning (DNS durch das Gateway, Verbindung auf geprüfte öffentliche IP,
  Redirect-Prüfung), Sperrlisten/Exfil-Bremsen (Länge + Entropie), DLP-Muster,
  Köder-Erkennung (fix-b8), Modi deny/report/strict, SearXNG über Unix-Socket,
  DuckDuckGo-Fallback, Open-Meteo, gzip/deflate mit Obergrenze, Rate-Limits, Audit.
- `crates/ext-gateway` — Portierung von `opt/privatius/ext-gateway/ext_gateway.py` (v1.3.0):
  TrueNAS lesend über WebSocket (RFC 6455 mit Protokollprüfung) mit TLS-Fingerprint-Pin,
  `auth.login_ex` mit SCRAM-SHA-512 + Channel-Binding (tls-server-end-point, eigener
  DER-Lauf) oder API_KEY_PLAIN/legacy, `auth.me`-Leserechte-Prüfung, Whitelist-Queries
  mit Typprüfung und Schwärzung, Hintergrund-Poller mit status.json, Alarmen,
  Backup-Kette und Erinnerungen, query/call-Deadlines.
- `crates/voice-bridge` — Portierung von `opt/privatius/voice-bridge/voice_bridge.py` (v1.5.0):
  AudioSocket-Server (127.0.0.1:9092), PIN-Gate (PBKDF2, zwei Sperrfenster,
  Telefon-Code als zweiter Faktor, fail closed), NOTAUS/Ruhemodus per stat-Datei,
  Tageslimits (Anrufe/Minuten), Energie-VAD mit Barge-in, DTMF-Menü (1/2/3, 0, \\#, \\*, 9),
  STT/TTS über die Unix-Sockets, Hermes-SSE satzweise vorgelesen, Phrasen-Cache,
  Latenz-p50/p95, Gesprächsnotiz per notify.
- `crates/common` — Köder-Baustein (fix-b8, wie im Python-Original eingebettet),
  Audit (JSONL), SO_PEERCRED/notify-Hilfen.

Bauen und Testen: `cargo build --workspace`, `cargo test --workspace` (Unit-Tests für
URL-Policy, DLP, SCRAM-Roundtrip, PCM/audioop-Semantik, PIN-Sperrlogik, speakable/Text).

Bewusste Lücken der Portierung (dokumentiert, Verhalten = Python-Fallback):
- voice-bridge: Silero-VAD und Smart Turn (ONNX) sind nicht portiert; `vad_engine: silero`
  und `smart_turn_model` fallen wie das Python-Original ohne venv/ohne ladbares Modell
  auf Energie-VAD bzw. die feste Pause `vad_end_ms` zurück (Log: `silero_aus`/`smart_turn_aus`).
- voice-bridge: spekulative STT (vad_spec_ms) entfällt — erkannt wird erst am Turn-Ende;
  Wartemusik wird geladen, aber nicht in Warteschleifen eingespielt.
- Die Python-Fassungen bleiben als Referenz unter `opt/` unverändert erhalten; die
  systemd-Units zeigen weiterhin auf die Python-Dienste. Umzustellen ist ExecStart
  auf die gebauten Binaries (z. B. `cargo build --release`, Ziel:
  `/opt/privatius/<gateway>/<gateway>`), Konfiguration, Sockets und Pfade bleiben gleich.
