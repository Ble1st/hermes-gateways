"""privatius-calendar 2.2.0 (2.1.0: Einkaufsliste, 2.2.0: Müllabfuhr) — Kalender, Aufgaben und Kontakte über Radicale (CalDAV/CardDAV).

2026-12-04 Container-Port: Radicale läuft als Container im Pod hermes-gateway (127.0.0.1:5232),
Plugin-Ordner read-only in den Hermes-Container gemountet.

- Feste Operationen statt rohem HTTP: Hermes kann nur /besitzer/kalender, /besitzer/aufgaben
  (lesen/schreiben) und /besitzer/kontakte (nur lesen) erreichen — durchgesetzt von
  Radicale-Rechten (User hermes), nicht von diesem Code.
- Keine Versionierung im Container: Löschen ist endgültig (deshalb mit Rückfrage über den Guard).
- Zeiten: Eingabe als lokale Zeit Europe/Berlin ("2026-11-14T15:00", "2026-11-14"),
  gespeichert in UTC; Ausgabe lokal.
- Nur stdlib. Zugang: http://127.0.0.1:5232, Passwort aus $RADICALE_PASSWORD
  (EnvironmentFile /srv/hermes-stack/.env, nur root/hermes lesbar).
"""
from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.request
import uuid
# Antworten kommen ausschließlich vom lokalen Radicale im selben Pod (127.0.0.1, eigene
# Instanz mit User-Rechten); dieses Plugin ist bewusst nur-stdlib, defusedxml ist im
# read-only gemounteten Hermes-Container nicht nachinstallierbar.
import xml.etree.ElementTree as ET  # nosemgrep: use-defused-xml # nosec B405
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

BASE = "http://127.0.0.1:5232"
USER = "hermes"
OWNER = "besitzer"
CAL = f"/{OWNER}/kalender/"
TODO = f"/{OWNER}/aufgaben/"
# 2.1.0 (2026-12-14): Einkaufsliste als eigene Aufgabenliste (VTODO-Sammlung /besitzer/einkauf, per DAVx5 auf dem Handy)
LISTEN = {"aufgaben": TODO, "einkauf": f"/{OWNER}/einkauf/"}


def _liste(a) -> str:
    n = str((a or {}).get("liste") or "aufgaben").strip().lower()
    n = {"einkaufsliste": "einkauf", "einkaufen": "einkauf"}.get(n, n)
    if n not in LISTEN:
        raise CalError("liste muss 'aufgaben' oder 'einkauf' sein")
    return LISTEN[n]
CARD = f"/{OWNER}/kontakte/"
TZ = ZoneInfo("Europe/Berlin")
NS = {"d": "DAV:", "c": "urn:ietf:params:xml:ns:caldav", "card": "urn:ietf:params:xml:ns:carddav"}
WEEKDAY = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]
MAX_RESULTS = 50


class CalError(Exception):
    pass


# ---------------------------------------------------------------- HTTP ------

def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _req(method: str, path: str, body: bytes | None = None, headers: dict | None = None):
    pw = os.environ.get("RADICALE_PASSWORD", "")
    if not pw:
        raise CalError("RADICALE_PASSWORD nicht gesetzt")
    h = {"Authorization": "Basic " + base64.b64encode(f"{USER}:{pw}".encode()).decode()}
    h.update(headers or {})
    r = urllib.request.Request(BASE + path, data=body, method=method, headers=h)
    try:
        with _opener().open(r, timeout=15) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers or {})
    except urllib.error.URLError as e:
        raise CalError(f"Radicale nicht erreichbar: {e.reason}")


def _check_path_part(s: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9@._-]{1,128}", s or ""):
        raise CalError("ungültige uid")
    return s


# ------------------------------------------------------------ iCalendar -----

def _esc(s: str) -> str:
    return (s or "").replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\r", "").replace("\n", "\\n")


def _unesc(s: str) -> str:
    return re.sub(r"\\([\\;,nN])", lambda m: "\n" if m.group(1) in "nN" else m.group(1), s or "")


def _fold(line: str) -> str:
    b = line.encode()
    if len(b) <= 75:
        return line
    out, cur = [], b""
    for ch in line:
        e = ch.encode()
        if len(cur) + len(e) > (75 if not out else 74):
            out.append(cur.decode())
            cur = b""
        cur += e
    out.append(cur.decode())
    return "\r\n ".join(out)


def _unfold(text: str) -> list[str]:
    return re.sub(r"\r?\n[ \t]", "", text).splitlines()


def _parse_components(text: str, kind: str) -> list[dict]:
    """Liste von {NAME: (params, value)} für jede Komponente kind (VEVENT/VTODO/VCARD)."""
    comps, cur, depth = [], None, 0
    for line in _unfold(text):
        if line == f"BEGIN:{kind}":
            cur, depth = {}, 1
            continue
        if cur is None:
            continue
        if line.startswith("BEGIN:"):
            depth += 1
        elif line.startswith("END:"):
            depth -= 1
            if line == f"END:{kind}" and depth == 0:
                comps.append(cur)
                cur = None
            continue
        if depth != 1 or ":" not in line:
            continue
        head, value = line.split(":", 1)
        name, *params = head.split(";")
        p = dict(x.split("=", 1) for x in params if "=" in x)
        cur.setdefault(name.upper(), []).append((p, value))
    return comps


def _first(comp: dict, name: str) -> tuple[dict, str] | None:
    v = comp.get(name)
    return v[0] if v else None


def _parse_dt(prop: tuple[dict, str] | None):
    """-> (datetime|date, all_day)"""
    if not prop:
        return None, False
    params, v = prop
    v = v.strip()
    if params.get("VALUE") == "DATE" or re.fullmatch(r"\d{8}", v):
        return datetime.strptime(v[:8], "%Y%m%d").date(), True
    if v.endswith("Z"):
        return datetime.strptime(v, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).astimezone(TZ), False
    try:
        tz = ZoneInfo(params.get("TZID", "Europe/Berlin"))
    except Exception:
        tz = TZ
    return datetime.strptime(v[:15], "%Y%m%dT%H%M%S").replace(tzinfo=tz).astimezone(TZ), False


def _fmt(d, all_day=False) -> str:
    if d is None:
        return ""
    if all_day or isinstance(d, date) and not isinstance(d, datetime):
        return f"{WEEKDAY[d.weekday()]} {d:%d.%m.%Y} (ganztägig)"
    return f"{WEEKDAY[d.weekday()]} {d:%d.%m.%Y %H:%M}"


def _parse_input_time(s: str):
    """'2026-11-14T15:00' / '2026-11-14 15:00' (lokal) oder '2026-11-14' (ganztägig)."""
    if not isinstance(s, str) or not s.strip():
        raise CalError("Zeitangabe fehlt")
    s = s.strip().replace(" ", "T")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return date.fromisoformat(s), True
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        raise CalError(f"Zeit nicht erkannt: {s} (Format 2026-11-14T15:00 oder 2026-11-14)")
    if d.tzinfo is None:
        d = d.replace(tzinfo=TZ)
    return d, False


def _ics_dt(name: str, d, all_day: bool) -> str:
    if all_day:
        return f"{name};VALUE=DATE:{d:%Y%m%d}"
    return f"{name}:{d.astimezone(timezone.utc):%Y%m%dT%H%M%SZ}"


def _now_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _wrap(lines: list[str]) -> bytes:
    body = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//privatius//hermes-calendar//DE", *lines, "END:VCALENDAR"]
    return ("\r\n".join(_fold(l) for l in body) + "\r\n").encode()


# --------------------------------------------------------------- Kalender --

def _report(path: str, comp: str, start=None, end=None, expand=True) -> list[tuple[str, str]]:
    tr = ""
    if start and end:
        s = start.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        e = end.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        tr = f'<c:time-range start="{s}" end="{e}"/>'
        exp = f'<c:expand start="{s}" end="{e}"/>' if expand else ""
    else:
        exp = ""
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop><d:getetag/><c:calendar-data>{exp}</c:calendar-data></d:prop>
  <c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="{comp}">{tr}</c:comp-filter></c:comp-filter></c:filter>
</c:calendar-query>""".encode()
    st, data, _ = _req("REPORT", path, body, {"Depth": "1", "Content-Type": "application/xml; charset=utf-8"})
    if st != 207:
        raise CalError(f"Radicale REPORT {st}")
    out = []
    for resp in ET.fromstring(data).findall("d:response", NS):
        href = resp.findtext("d:href", default="", namespaces=NS)
        cd = resp.find(".//c:calendar-data", NS)
        if cd is not None and cd.text:
            out.append((href, cd.text))
    return out


def calendar_list(args, **kw):
    a = args or {}
    try:
        start, _ = _parse_input_time(a.get("from") or datetime.now(TZ).date().isoformat())
        if isinstance(start, date) and not isinstance(start, datetime):
            start = datetime.combine(start, datetime.min.time(), TZ)
        days = max(1, min(int(a.get("days") or 7), 92))
        end = start + timedelta(days=days)
        events = []
        for href, ics in _report(CAL, "VEVENT", start, end):
            for c in _parse_components(ics, "VEVENT"):
                ds, ad = _parse_dt(_first(c, "DTSTART"))
                de, _ = _parse_dt(_first(c, "DTEND"))
                status = (_first(c, "STATUS") or ({}, ""))[1]
                events.append({
                    "uid": (_first(c, "UID") or ({}, ""))[1],
                    "titel": _unesc((_first(c, "SUMMARY") or ({}, ""))[1]),
                    "start": _fmt(ds, ad), "ende": _fmt(de, ad) if de else "",
                    "ort": _unesc((_first(c, "LOCATION") or ({}, ""))[1]) or None,
                    "wiederholt": bool(c.get("RRULE") or c.get("RECURRENCE-ID")) or None,
                    "abgesagt": True if status == "CANCELLED" else None,
                    "_sort": (ds if isinstance(ds, datetime) else datetime.combine(ds, datetime.min.time(), TZ)).isoformat() if ds else "",
                })
        events.sort(key=lambda e: e.pop("_sort"))
        events = [{k: v for k, v in e.items() if v is not None} for e in events][:MAX_RESULTS]
        return json.dumps({"zeitraum": f"{_fmt(start)} – {_fmt(end)}", "termine": events}, ensure_ascii=False)
    except CalError as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


def calendar_create(args, **kw):
    a = args or {}
    try:
        title = str(a.get("title") or "").strip()
        if not title or len(title) > 200:
            raise CalError("title fehlt oder zu lang")
        start, all_day = _parse_input_time(a.get("start"))
        if a.get("end"):
            end, _ = _parse_input_time(a["end"])
        elif all_day:
            end = start + timedelta(days=1)
        else:
            end = start + timedelta(minutes=max(5, min(int(a.get("duration_min") or 60), 24 * 60)))
        if all_day and isinstance(end, datetime):
            end = end.date()
        if end <= start:
            raise CalError("Ende liegt vor dem Beginn")
        uid = f"{uuid.uuid4()}@privatius"
        lines = ["BEGIN:VEVENT", f"UID:{uid}", f"DTSTAMP:{_now_stamp()}", f"CREATED:{_now_stamp()}",
                 _ics_dt("DTSTART", start, all_day), _ics_dt("DTEND", end, all_day), f"SUMMARY:{_esc(title)}"]
        if a.get("location"):
            lines.append(f"LOCATION:{_esc(str(a['location'])[:300])}")
        if a.get("description"):
            lines.append(f"DESCRIPTION:{_esc(str(a['description'])[:2000])}")
        if a.get("reminder_min") is not None:
            m = max(0, min(int(a["reminder_min"]), 7 * 24 * 60))
            lines += ["BEGIN:VALARM", "ACTION:DISPLAY", f"DESCRIPTION:{_esc(title)}", f"TRIGGER:-PT{m}M", "END:VALARM"]
        lines.append("END:VEVENT")
        st, data, _ = _req("PUT", CAL + uid + ".ics", _wrap(lines),
                           {"Content-Type": "text/calendar; charset=utf-8", "If-None-Match": "*"})
        if st not in (201, 204):
            raise CalError(f"Anlegen fehlgeschlagen ({st})")
        return json.dumps({"ok": True, "uid": uid, "titel": title, "start": _fmt(start, all_day),
                           "ende": _fmt(end, all_day)}, ensure_ascii=False)
    except (CalError, ValueError, TypeError) as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


def _get_item(path: str, uid: str):
    st, data, h = _req("GET", path + _check_path_part(uid) + ".ics")
    if st == 404:
        # Fremd angelegte Termine haben andere Dateinamen -> per UID suchen
        for href, ics in _report(path, "VEVENT" if path == CAL else "VTODO", expand=False):
            if f"UID:{uid}" in ics.replace("\r\n ", ""):
                st, data, h = _req("GET", href)
                return href, data.decode(), h.get("ETag") or h.get("Etag")
        raise CalError("nicht gefunden")
    if st != 200:
        raise CalError(f"Lesen fehlgeschlagen ({st})")
    return path + uid + ".ics", data.decode(), h.get("ETag") or h.get("Etag")


def _replace_props(ics: str, kind: str, new: dict[str, str | None]) -> str:
    """Ersetzt/entfernt Properties der ersten Komponente kind (ohne RECURRENCE-ID)."""
    lines, out, inside, done = _unfold(ics), [], False, False
    for line in lines:
        if line == f"BEGIN:{kind}" and not done:
            inside = True
            out.append(line)
            continue
        if inside and line == f"END:{kind}":
            for k, v in new.items():
                if v is not None:
                    out.append(v)
            inside, done = False, True
            out.append(line)
            continue
        if inside:
            name = re.split(r"[;:]", line, 1)[0].upper()
            if name in new:
                continue
        out.append(line)
    return "\r\n".join(_fold(l) for l in out) + "\r\n"


def calendar_update(args, **kw):
    a = args or {}
    try:
        href, ics, etag = _get_item(CAL, str(a.get("uid") or ""))
        if "RRULE:" in ics and (a.get("start") or a.get("end")):
            raise CalError("Serientermin: Zeit bitte in der Kalender-App ändern")
        new: dict[str, str | None] = {"DTSTAMP": f"DTSTAMP:{_now_stamp()}", "LAST-MODIFIED": f"LAST-MODIFIED:{_now_stamp()}"}
        if a.get("title"):
            new["SUMMARY"] = f"SUMMARY:{_esc(str(a['title'])[:200])}"
        if a.get("location") is not None:
            new["LOCATION"] = f"LOCATION:{_esc(str(a['location'])[:300])}" if a["location"] else None
        if a.get("description") is not None:
            new["DESCRIPTION"] = f"DESCRIPTION:{_esc(str(a['description'])[:2000])}" if a["description"] else None
        if a.get("start"):
            s, ad = _parse_input_time(a["start"])
            new["DTSTART"] = _ics_dt("DTSTART", s, ad)
            if a.get("end"):
                e, _ = _parse_input_time(a["end"])
            else:
                old = _parse_components(ics, "VEVENT")[0]
                os_, _ = _parse_dt(_first(old, "DTSTART"))
                oe, _ = _parse_dt(_first(old, "DTEND"))
                e = s + ((oe - os_) if os_ and oe else timedelta(hours=1))
            new["DTEND"] = _ics_dt("DTEND", e, ad)
            new["DURATION"] = None
        body = _replace_props(ics, "VEVENT", new).encode()
        hdr = {"Content-Type": "text/calendar; charset=utf-8"}
        if etag:
            hdr["If-Match"] = etag
        st, _, _ = _req("PUT", href, body, hdr)
        if st not in (201, 204):
            raise CalError(f"Ändern fehlgeschlagen ({st})")
        return json.dumps({"ok": True, "uid": a.get("uid")}, ensure_ascii=False)
    except (CalError, ValueError, TypeError, IndexError) as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


def _delete(path, uid):
    href, _, etag = _get_item(path, uid)
    st, _, _ = _req("DELETE", href, headers={"If-Match": etag} if etag else {})
    if st not in (200, 204):
        raise CalError(f"Löschen fehlgeschlagen ({st})")


def calendar_delete(args, **kw):
    try:
        _delete(CAL, str((args or {}).get("uid") or ""))
        return json.dumps({"ok": True, "hinweis": "gelöscht (endgültig)"},
                          ensure_ascii=False)
    except CalError as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


# --------------------------------------------------------------- Aufgaben --

def todo_list(args, **kw):
    a = args or {}
    try:
        items = []
        for href, ics in _report(_liste(a), "VTODO", expand=False):
            for c in _parse_components(ics, "VTODO"):
                status = (_first(c, "STATUS") or ({}, "NEEDS-ACTION"))[1]
                done = status == "COMPLETED"
                if done and not a.get("include_done"):
                    continue
                due, ad = _parse_dt(_first(c, "DUE"))
                prio = int((_first(c, "PRIORITY") or ({}, "0"))[1] or 0)
                items.append({"uid": (_first(c, "UID") or ({}, ""))[1],
                              "titel": _unesc((_first(c, "SUMMARY") or ({}, ""))[1]),
                              "faellig": _fmt(due, ad) or None, "prioritaet": prio or None,
                              "erledigt": done or None,
                              "_s": (0 if due else 1, due.isoformat() if due else "", -prio)})
        items.sort(key=lambda x: x.pop("_s"))
        return json.dumps({"aufgaben": [{k: v for k, v in i.items() if v is not None} for i in items][:MAX_RESULTS]},
                          ensure_ascii=False)
    except CalError as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


def todo_create(args, **kw):
    a = args or {}
    try:
        title = str(a.get("title") or "").strip()
        if not title or len(title) > 200:
            raise CalError("title fehlt oder zu lang")
        uid = f"{uuid.uuid4()}@privatius"
        lines = ["BEGIN:VTODO", f"UID:{uid}", f"DTSTAMP:{_now_stamp()}", f"CREATED:{_now_stamp()}",
                 f"SUMMARY:{_esc(title)}", "STATUS:NEEDS-ACTION"]
        if a.get("due"):
            d, ad = _parse_input_time(a["due"])
            lines.append(_ics_dt("DUE", d, ad))
        if a.get("priority"):
            lines.append(f"PRIORITY:{max(1, min(int(a['priority']), 9))}")
        if a.get("description"):
            lines.append(f"DESCRIPTION:{_esc(str(a['description'])[:2000])}")
        lines.append("END:VTODO")
        st, _, _ = _req("PUT", _liste(a) + uid + ".ics", _wrap(lines),
                        {"Content-Type": "text/calendar; charset=utf-8", "If-None-Match": "*"})
        if st not in (201, 204):
            raise CalError(f"Anlegen fehlgeschlagen ({st})")
        return json.dumps({"ok": True, "uid": uid, "titel": title}, ensure_ascii=False)
    except (CalError, ValueError, TypeError) as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


def todo_complete(args, **kw):
    try:
        href, ics, etag = _get_item(_liste(args), str((args or {}).get("uid") or ""))
        now = _now_stamp()
        body = _replace_props(ics, "VTODO", {"STATUS": "STATUS:COMPLETED", "COMPLETED": f"COMPLETED:{now}",
                                              "PERCENT-COMPLETE": "PERCENT-COMPLETE:100",
                                              "DTSTAMP": f"DTSTAMP:{now}", "LAST-MODIFIED": f"LAST-MODIFIED:{now}"})
        st, _, _ = _req("PUT", href, body.encode(), {"Content-Type": "text/calendar; charset=utf-8",
                                                      **({"If-Match": etag} if etag else {})})
        if st not in (201, 204):
            raise CalError(f"Abhaken fehlgeschlagen ({st})")
        return json.dumps({"ok": True}, ensure_ascii=False)
    except CalError as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


def todo_delete(args, **kw):
    try:
        _delete(_liste(args), str((args or {}).get("uid") or ""))
        return json.dumps({"ok": True}, ensure_ascii=False)
    except CalError as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


# --------------------------------------------------------------- Kontakte --

def contacts_search(args, **kw):
    q = str((args or {}).get("query") or "").strip().lower()
    if len(q) < 2:
        return json.dumps({"error": "Suchbegriff mit mindestens 2 Zeichen"}, ensure_ascii=False)
    body = b"""<?xml version="1.0" encoding="utf-8"?>
<card:addressbook-query xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop><card:address-data/></d:prop></card:addressbook-query>"""
    try:
        st, data, _ = _req("REPORT", CARD, body, {"Depth": "1", "Content-Type": "application/xml; charset=utf-8"})
        if st != 207:
            raise CalError(f"Radicale REPORT {st}")
        hits = []
        for ad in ET.fromstring(data).iter("{urn:ietf:params:xml:ns:carddav}address-data"):
            for c in _parse_components(ad.text or "", "VCARD"):
                fn = _unesc((_first(c, "FN") or ({}, ""))[1])
                hay = " ".join(_unesc(v) for k in ("FN", "N", "ORG", "EMAIL", "NICKNAME") for _, v in c.get(k, [])).lower()
                if q in hay:
                    hits.append({"name": fn,
                                 "telefon": [v for _, v in c.get("TEL", [])][:3] or None,
                                 "email": [v for _, v in c.get("EMAIL", [])][:3] or None,
                                 "geburtstag": (_first(c, "BDAY") or ({}, None))[1],
                                 "organisation": _unesc((_first(c, "ORG") or ({}, ""))[1]) or None})
        return json.dumps({"kontakte": [{k: v for k, v in h.items() if v} for h in hits][:20]}, ensure_ascii=False)
    except (CalError, ET.ParseError) as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


# ------------------------------------------------------------- Müllabfuhr --
# 2.2.0 (2026-12-14): Abfuhrtermine Abfallbetrieb <REGION>, von root (privatius-muell) abgelegt; hier nur lesen.
MUELL = "/opt/data/privatius/muell.json"


def muell_termine(args, **kw):
    try:
        tage = max(1, min(int((args or {}).get("tage") or 14), 366))
    except (TypeError, ValueError):
        tage = 14
    try:
        d = json.load(open(MUELL, encoding="utf-8"))
    except (OSError, ValueError):
        return json.dumps({"error": "Keine Abfuhrtermine — am Server eintragen: sudo privatius-muell adresse"},
                          ensure_ascii=False)
    heute = date.today()
    bis = (heute + timedelta(days=tage)).isoformat()
    wt = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]
    out = []
    for t in d.get("termine", []):
        if heute.isoformat() <= t.get("datum", "") <= bis:
            x = date.fromisoformat(t["datum"])
            out.append({"datum": f"{wt[x.weekday()]} {x.strftime('%d.%m.%Y')}", "art": t.get("art")})
    return json.dumps({"termine": out, "stand": d.get("stand"),
                       "hinweis": "Erinnerung am Vorabend kommt automatisch per Signal (18 Uhr)."}, ensure_ascii=False)


# --------------------------------------------------------------- Register --

def _t(ctx, name, fn, desc, props, req=()):
    ctx.register_tool(name=name, toolset="privatius-calendar", handler=fn, schema={
        "name": name, "description": desc,
        "parameters": {"type": "object", "properties": props, "required": list(req)}})


def register(ctx):
    T = {"type": "string", "description": "Lokale Zeit Europe/Berlin: 2026-11-14T15:00, oder 2026-11-14 für ganztägig"}
    _t(ctx, "calendar_list", calendar_list, "Termine im Kalender auflisten (Serien werden aufgelöst).",
       {"from": {"type": "string", "description": "Startdatum (Standard: heute)"},
        "days": {"type": "integer", "description": "Anzahl Tage (Standard 7, max 92)"}})
    _t(ctx, "calendar_create", calendar_create, "Termin anlegen.",
       {"title": {"type": "string"}, "start": T, "end": T,
        "duration_min": {"type": "integer", "description": "Dauer in Minuten, wenn kein end (Standard 60)"},
        "location": {"type": "string"}, "description": {"type": "string"},
        "reminder_min": {"type": "integer", "description": "Erinnerung X Minuten vorher"}}, ("title", "start"))
    _t(ctx, "calendar_update", calendar_update, "Termin ändern (uid aus calendar_list).",
       {"uid": {"type": "string"}, "title": {"type": "string"}, "start": T, "end": T,
        "location": {"type": "string"}, "description": {"type": "string"}}, ("uid",))
    _t(ctx, "calendar_delete", calendar_delete, "Termin löschen (endgültig). Vorher beim Nutzer rückfragen.",
       {"uid": {"type": "string"}}, ("uid",))
    # Name "tasks_list": Hermes hat ein eingebautes todo_list (interne Arbeitsliste); gleicher Name wurde
    # beim Laden verworfen ("tried to shadow global tool todo_list"), Besitzers Aufgaben waren nicht lesbar.
    L = {"type": "string", "enum": ["aufgaben", "einkauf"],
         "description": "aufgaben (Standard) oder einkauf (Einkaufsliste, je Artikel ein Eintrag)"}
    _t(ctx, "tasks_list", todo_list, "Besitzers Aufgaben oder Einkaufsliste aus Radicale/DAVx5 auflisten (standardmäßig "
       "nur offene). NICHT die interne Arbeitsliste todo_list.",
       {"include_done": {"type": "boolean"}, "liste": L})
    _t(ctx, "todo_create", todo_create, "Aufgabe oder Artikel auf der Einkaufsliste anlegen (liste=einkauf; "
       "je Artikel ein Eintrag, Menge in den Titel, z. B. '2 l Milch').",
       {"title": {"type": "string"}, "due": T, "priority": {"type": "integer", "description": "1 (hoch) bis 9"},
        "description": {"type": "string"}, "liste": L}, ("title",))
    _t(ctx, "todo_complete", todo_complete, "Aufgabe/Einkaufsartikel als erledigt markieren.",
       {"uid": {"type": "string"}, "liste": L}, ("uid",))
    _t(ctx, "todo_delete", todo_delete, "Aufgabe/Einkaufsartikel löschen (endgültig). Vorher rückfragen.",
       {"uid": {"type": "string"}, "liste": L}, ("uid",))
    _t(ctx, "muell_termine", muell_termine, "Abfuhrtermine (Restmüll, Bio, Papier, Wertstoff) der Wohnadresse, "
       "Landkreis <REGION>. Nur lesen.", {"tage": {"type": "integer", "description": "Zeitraum ab heute (Standard 14)"}})
    _t(ctx, "contacts_search", contacts_search, "Kontakte suchen (nur lesen): Name, Telefon, E-Mail, Geburtstag.",
       {"query": {"type": "string"}}, ("query",))
