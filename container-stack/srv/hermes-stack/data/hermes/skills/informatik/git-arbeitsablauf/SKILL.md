---
name: git-arbeitsablauf
description: "Wenn in /arbeit/projekte mit Git gearbeitet wird: Projekt anlegen, Änderungen committen, Branches, Verlauf, Konflikte, git erklären."
metadata:
  privatius:
    quelle: besitzer
---
# Git-Arbeitsablauf (lokal)

Regeln: Projekte liegen in /arbeit/projekte/<name>. **Nie pushen, keine Remotes anlegen/ändern, keine Hooks, keine
Einträge in .git/config** (Besitzers git verweigert sonst das Repo). Pushen macht Besitzer selbst.

- Neues Projekt: `git init`, `.gitignore` passend (Python: `__pycache__/`, `.venv/`, `*.pyc`; Rust: `target/`;
  Node: `node_modules/`), README mit Zweck und Startbefehl, erster Commit.
- Vor jedem Commit: `git status`, `git diff --stat`, Tests/Linter laufen lassen. Kleine, zusammenhängende Commits;
  Nachricht im Imperativ, 1. Zeile ≤ 60 Zeichen („Parser: leere Zeilen überspringen“), bei Bedarf Leerzeile + Warum.
- Größere Änderung: eigener Branch (`git switch -c thema`), am Ende Besitzer fragen, ob gemergt werden soll.
- Nie `git reset --hard`, `git clean -fd`, Force-Operationen oder Verlauf umschreiben ohne ausdrücklichen Auftrag.
- Erklären auf Wunsch: Arbeitsverzeichnis → Index → Commit; Branch = Zeiger; Merge vs. Rebase; Konflikt lösen
  (Marker lesen, beide Seiten verstehen, testen, `git add`, `git commit`).
- Am Ende kurz melden: welche Commits (`git log --oneline -5`), was Besitzer zum Pushen tun muss
  (`cd ~/hermes/projekte/<name> && git push`).
