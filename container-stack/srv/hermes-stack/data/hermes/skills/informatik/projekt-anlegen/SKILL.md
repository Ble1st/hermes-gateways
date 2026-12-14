---
name: projekt-anlegen
description: "Wenn Besitzer ein neues Programmierprojekt (Python, C, Rust, Go, Java, Node) in /arbeit/projekte starten will."
metadata:
  privatius:
    quelle: besitzer
---
# Projekt anlegen

Ohne Netz: nur Standardbibliotheken bzw. vorinstallierte Python-Pakete; Fremdpakete per `paket_beantragen`.
Rust/Go/Node-Abhängigkeiten aus dem Netz gehen nicht — darauf hinweisen und mit Standardmitteln bauen.

Python (Standard):
```
/arbeit/projekte/<name>/
  pyproject.toml   (name, version, requires-python = ">=3.13", [tool.ruff], [tool.pytest.ini_options])
  src/<paket>/__init__.py, src/<paket>/__main__.py
  tests/test_<paket>.py
  README.md, .gitignore
```
Prüfen ohne Installation (setuptools fehlt, kein Netz): `PYTHONPATH=src pytest -q`, `PYTHONPATH=src python3 -m <paket>`,
`ruff check .`.

C: `src/main.c`, `Makefile` mit `CFLAGS=-Wall -Wextra -O2 -g`, Ziel `test`. Rust: `cargo new --vcs none <name>`.
Go: `go mod init <name>`. Java: einfache Ordnerstruktur, `javac -d out src/*.java`.

Danach: erster Lauf + Test zeigen, Skill git-arbeitsablauf (init + erster Commit), Besitzer den Startbefehl nennen.
