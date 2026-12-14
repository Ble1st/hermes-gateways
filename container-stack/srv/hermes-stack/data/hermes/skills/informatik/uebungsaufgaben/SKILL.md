---
name: uebungsaufgaben
description: "Wenn Besitzer Informatik üben will: Aufgabe stellen (Algorithmen, Datenstrukturen, Rekursion, SQL, Regex, Python, C …), seine Lösung testen und Rückmeldung geben."
metadata:
  privatius:
    quelle: besitzer
---
# Übungsaufgaben mit Prüfung

1. **Thema und Niveau** klären (Anfänger/mittel/fortgeschritten, Sprache). Ohne Angabe: mittel, Python.
2. **Aufgabe stellen**: klare Beschreibung, Signatur (z. B. `def ist_palindrom(s: str) -> bool`), 2–3 Beispiele.
   Lösung NICHT verraten. Aufgabe + verdeckte Tests speichern unter
   /arbeit/projekte/uebungen/<datum>-<thema>/ (aufgabe.md, tests_verdeckt.py), damit es später weitergeht.
3. **Lösung prüfen**: Besitzers Code in loesung.py speichern, mit `pytest -q` gegen die verdeckten Tests laufen lassen
   (inkl. Randfälle: leer, eins, sehr groß, negative Zahlen, Unicode). Bei Laufzeit-Aufgaben mit großer Eingabe
   messen (`timeout 10`).
4. **Rückmeldung**: was klappt, welcher Test scheitert (Eingabe, erwartet, bekommen), **Tipp statt Lösung**. Erst auf
   Nachfrage oder nach dem 3. Versuch die Musterlösung mit Erklärung und Laufzeit.
5. Fortschritt in /arbeit/projekte/uebungen/fortschritt.md festhalten (Datum, Thema, Ergebnis), nächste Aufgabe etwas
   schwerer oder gezielt dort, wo es hakte. Lokal committen (git-arbeitsablauf).
