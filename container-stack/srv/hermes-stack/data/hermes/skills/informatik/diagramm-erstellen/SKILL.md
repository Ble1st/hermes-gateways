---
name: diagramm-erstellen
description: "Wenn Besitzer ein Diagramm, einen Graphen, Automaten, Baum, Ablauf- oder Klassendiagramm oder ein Messdiagramm als Bild haben will."
metadata:
  privatius:
    quelle: besitzer
---
# Diagramm erstellen und schicken

- Strukturen (Graphen, Bäume, Automaten, Abläufe, Klassen): **graphviz**. DOT-Datei schreiben, dann
  `dot -Tpng -Gdpi=150 x.dot -o /arbeit/ausgang/x.png`. Automaten: `rankdir=LR`, Endzustände `shape=doublecircle`.
  Graphen aus networkx: pydot/pygraphviz fehlen → DOT-Text selbst aus `G.edges()` erzeugen.
- Daten/Messungen: **matplotlib** (Backend Agg ist gesetzt), Achsen beschriften, Einheit nennen,
  `plt.savefig("/arbeit/ausgang/x.png", dpi=150, bbox_inches="tight")`.
- Dokumente: **pandoc** (Markdown → HTML/DOCX), z. B. `pandoc notiz.md -o /arbeit/ausgang/notiz.docx`.
  PDF geht nicht (kein LaTeX) — HTML oder DOCX anbieten.
- Schicken: in der Antwort eine eigene Zeile `MEDIA:/arbeit/ausgang/<name>`. Nur Dateien aus /arbeit/ausgang
  werden verschickt (max. 25 MB). Quell-Dateien (.dot, .py) bei Bedarf in /arbeit/dateien oder im Projekt aufheben.
