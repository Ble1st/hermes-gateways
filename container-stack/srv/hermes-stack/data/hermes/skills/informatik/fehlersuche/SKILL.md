---
name: fehlersuche
description: "Wenn ein Programm abstürzt, falsch rechnet, hängt oder eine Fehlermeldung zeigt und Besitzer die Ursache finden will."
metadata:
  privatius:
    quelle: besitzer
---
# Fehlersuche (systematisch)

1. **Reproduzieren**: kleinster Aufruf, der den Fehler zeigt. Vollständige Fehlermeldung/Traceback lesen.
2. **Hypothesen** aufschreiben (2–3), jeweils mit einem Test, der sie bestätigt oder verwirft.
3. **Eingrenzen**:
   - Python: `python3 -X dev`, `breakpoint()`/`pdb`, gezielte `print`/`logging`, `pytest -x --pdb`
   - C/C++: mit `-g -O0 -fsanitize=address,undefined` bauen, `gdb -batch -ex run -ex bt ./prog`, `valgrind`
   - Hänger: `timeout 10`, `strace -f -e trace=file,process`, `py-spy` gibt es nicht → `faulthandler`
   - Regression in Git-Projekten: `git bisect` (lokal) mit einem Testskript
4. **Ursache benennen** (nicht nur Symptom), dann kleinste Korrektur + Test, der vorher scheitert und danach klappt.
5. Kurz berichten: Ursache, Korrektur, wie geprüft. Unsicherheiten offen sagen.
