---
name: sql-ueben
description: "Wenn Besitzer SQL lernen, eine Abfrage schreiben/erklären lassen oder Daten (CSV, Tabellen) mit SQL auswerten will."
metadata:
  privatius:
    quelle: besitzer
---
# SQL üben und auswerten

Werkzeuge in der Sandbox: `sqlite3` (CLI) und `duckdb` (Python; liest CSV/Parquet direkt:
`duckdb.sql("SELECT * FROM 'datei.csv'")`).

1. **Daten**: Besitzers Datei aus /arbeit/dateien oder eine kleine Beispiel-DB erzeugen (Kunden/Bestellungen/Produkte,
   10–30 Zeilen) — als Skript in /arbeit/projekte/sql-uebungen/, damit sie bleibt.
2. **Abfrage** schreiben, ausführen, Ergebnis zeigen (wenige Zeilen). Nie Ergebnisse erfinden.
3. **Erklären** in Auswertungsreihenfolge: FROM/JOIN → WHERE → GROUP BY → HAVING → SELECT → ORDER BY → LIMIT.
   Typische Fallen: NULL-Vergleiche, LEFT JOIN + WHERE, doppelte Zeilen durch JOINs, GROUP BY ohne Aggregat.
4. Zum Üben: Aufgabe stellen, Besitzers Lösung ausführen, mit Musterlösung vergleichen (gleiches Ergebnis? auch bei
   Randdaten?), Tipp statt Lösung, wenn er hängt (Skill uebungsaufgaben).
5. Bei Bedarf `EXPLAIN QUERY PLAN` (SQLite) bzw. `EXPLAIN` (DuckDB) und Indizes erklären.
