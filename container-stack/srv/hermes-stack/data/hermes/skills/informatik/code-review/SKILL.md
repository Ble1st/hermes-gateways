---
name: code-review
description: "Wenn Besitzer Code geprüft, verbessert oder erklärt haben will (Datei in /arbeit, eingefügter Code oder ein Git-Projekt)."
metadata:
  privatius:
    quelle: besitzer
---
# Code-Review

1. **Verstehen**: Zweck klären (README, Tests, Aufrufer). Bei Git-Projekten `git log --oneline -15`, `git status`,
   `git diff` lesen.
2. **Werkzeuge laufen lassen** (Sandbox, ohne Netz):
   - Python: `ruff check .`, `ruff format --diff .`, `mypy --ignore-missing-imports .`, `pytest -q`
   - Shell: `shellcheck *.sh`
   - C/C++: `gcc -Wall -Wextra -fsanitize=address,undefined -g`, ggf. `valgrind --leak-check=full`
   - Rust: `cargo build --offline`, `cargo test --offline` (nur ohne fremde Crates); Go: `go vet ./...`
3. **Befunde nach Gewicht**: 1) Fehler (falsches Ergebnis, Absturz, Sicherheitslücke) mit konkretem Eingabebeispiel,
   2) Robustheit (Randfälle, Fehlerbehandlung), 3) Lesbarkeit/Stil. Jeweils: Stelle (Datei:Zeile), Problem, Vorschlag.
   Nichts behaupten, was nicht geprüft ist — lieber einen kleinen Test schreiben, der es zeigt.
4. **Änderungen nur auf Wunsch**. Dann in kleinen Schritten, Tests danach grün, lokal committen
   (Skill git-arbeitsablauf). Nie pushen.
5. Zusammenfassung: 3–6 Zeilen, wichtigstes zuerst.
