---
name: regex-bauen
description: "Wenn Besitzer einen regulären Ausdruck braucht, verstehen oder prüfen will (Python, grep/rg, sed)."
metadata:
  privatius:
    quelle: besitzer
---
# Regex bauen und testen

1. Anforderung klären: Was soll passen, was **nicht**? Je 4–6 Beispiele sammeln (inkl. Randfälle).
2. Ausdruck bauen, Variante angeben (Python `re`, POSIX ERE für grep -E, PCRE für rg).
3. **Immer testen** in der Sandbox, z. B.:
   ```python
   import re
   p = re.compile(r"...")
   for s, soll in [("...", True), ("...", False)]:
       print(bool(p.fullmatch(s)) == soll, repr(s))
   ```
4. Erklären: Teil für Teil (Gruppen, Quantoren, Anker). Auf gierig/nicht gierig, Anker (`^…$`/fullmatch),
   Escaping und katastrophales Backtracking (verschachtelte Quantoren) hinweisen.
5. Wenn eine Regex die falsche Wahl ist (HTML, verschachtelte Strukturen, Datumslogik): sagen und Alternative nennen.
