#!/usr/bin/python3 -I
"""privatius sandbox-gateway 1.1.0 — Shell-Sandbox für Hermes (Plugin dispatch, Terminal-Backend).

Läuft auf dem Host als Benutzer `sandbox` (SELinux-Typ privatius_sandboxgw_t, eigenes Modul: nur dieser
Socket ist für Container erreichbar). Hermes' Terminal-Befehle laufen damit NICHT mehr im Hermes-Container,
sondern je Sitzung in einem rootless Wegwerf-Container: kein Netz, keine Capabilities, kein Zugriff auf
Hermes-Daten, Sockets, Notaus-Ordner oder Geheimnisse; RAM/CPU/Prozesse begrenzt; festes Image.

Protokoll (Unix-Socket, nur Peer-uid aus der Konfiguration, d. h. Hermes = Host-uid 109999):
  Client -> eine JSON-Zeile {"op": spawn|exec|pause|delete, "id": str, "argv": [..], "env": {NAME: wert}}
  danach Rahmen: 1 Byte Typ + 4 Byte Länge (big endian) + Daten
    Client -> Gateway: b"I" stdin-Daten, b"E" stdin-Ende
    Gateway -> Client: b"O" stdout, b"R" stderr, b"X" Exit-Code (4 Byte, signed) = Ende
"""
import json
import os
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import hashlib

VERSION = "1.2.0"   # 1.2.0 (2026-12-14): feste Bind-Mounts aus der Konfig (/arbeit, Wheelhouse)
# 1.1.0   # 1.1.0 (2026-12-14): Notaus/Ruhemodus halten alle Sandboxen an und sperren neue Befehle
CFG_PATH = os.environ.get("SANDBOX_GATEWAY_CONFIG", "/opt/privatius/sandbox-gateway/sandbox-gateway.json")
DEFAULTS = {
    "socket": "/srv/hermes-stack/run/sandbox/sandbox.sock",
    "allowed_peer_uids": [109999],
    "image": "localhost/privatius-sandbox:1",
    "memory_mb": 768,
    "cpus": 1.0,
    "pids": 256,
    "max_running": 2,
    "max_sandboxes": 6,
    "exec_max_s": 3600,
    "spawn_timeout_s": 120,
    "idle_delete_days": 3,
    "tmp_mb": 256,
}
ID_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,160}$")
ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
LABEL = "privatius.sandbox=1"
SPERR_DATEIEN = ["/srv/hermes-stack/run/killswitch/llmproxy.disabled",   # Notaus
                 "/srv/hermes-stack/run/guard/hermes-ruhemodus"]          # Ruhemodus
# Konfig "sperr_dateien_test": zusätzliche Dateien NUR zum Testen (echter Notaus wird nie zum Testen ausgelöst)


def gesperrt():
    """Notaus oder Ruhemodus aktiv? Im Zweifel (Ordner nicht lesbar) gesperrt."""
    try:
        return any(os.path.lexists(p) for p in SPERR_DATEIEN)
    except OSError:
        return True


def log(msg, **kw):
    kw = {k: (str(v)[:200]) for k, v in kw.items()}
    print(json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "msg": msg, **kw}, ensure_ascii=False), flush=True)


def load_cfg():
    cfg = dict(DEFAULTS)
    try:
        with open(CFG_PATH) as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    return cfg


def cname(sid):
    """Containername: lesbar + Hash (Sandbox-ID kommt vom Client)."""
    short = re.sub(r"[^a-z0-9]+", "-", sid.lower()).strip("-")[:30] or "x"
    return f"hsb-{short}-{hashlib.sha256(sid.encode()).hexdigest()[:12]}"


def podman(*args, timeout=60, **kw):
    return subprocess.run(["podman", *args], capture_output=True, text=True, timeout=timeout, **kw)


def send(conn, typ, data=b""):
    conn.sendall(typ + struct.pack(">I", len(data)) + data)


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def finish(conn, code, err=""):
    if err:
        send(conn, b"R", (err.rstrip() + "\n").encode()[:4000])
    send(conn, b"X", struct.pack(">i", int(code)))


class Gateway:
    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.Lock()

    # ---------- Verwaltung ----------
    def list_sandboxes(self):
        r = podman("ps", "-a", "--filter", f"label={LABEL}", "--format", "{{.Names}}\t{{.State}}")
        out = []
        for line in r.stdout.splitlines():
            name, _, state = line.partition("\t")
            out.append((name, state))
        return out

    def last_used(self, name):
        try:
            return os.path.getmtime(os.path.join(self.stamp_dir(), name))
        except OSError:
            return 0

    def stamp_dir(self):
        d = os.path.join(os.environ.get("HOME", "/var/lib/sandbox"), "benutzt")
        os.makedirs(d, mode=0o700, exist_ok=True)
        return d

    def touch(self, name):
        p = os.path.join(self.stamp_dir(), name)
        with open(p, "a"):
            pass
        os.utime(p)

    def notaus_wache(self):
        """Alle 3 s: bei Notaus/Ruhemodus jede laufende Sandbox sofort anhalten (Hintergrundprozesse inklusive)."""
        while True:
            time.sleep(3)
            try:
                if not gesperrt():
                    continue
                for name, state in self.list_sandboxes():
                    if state.lower().startswith("running"):
                        podman("stop", "-t", "1", name, timeout=30)
                        log("angehalten (Notaus/Ruhemodus)", name=name)
            except Exception as e:  # noqa: BLE001
                log("notaus_wache fehler", fehler=f"{type(e).__name__}: {e}")

    def cleanup(self):
        """Alte Sandboxen löschen; bei zu vielen laufenden die am längsten unbenutzten anhalten."""
        now = time.time()
        boxes = self.list_sandboxes()
        for name, _ in boxes:
            if now - self.last_used(name) > self.cfg["idle_delete_days"] * 86400:
                podman("rm", "-f", name)
                try:
                    os.unlink(os.path.join(self.stamp_dir(), name))
                except OSError:
                    pass
                log("geloescht (alt)", name=name)
        boxes = self.list_sandboxes()
        if len(boxes) > self.cfg["max_sandboxes"]:
            for name, _ in sorted(boxes, key=lambda b: self.last_used(b[0]))[: len(boxes) - self.cfg["max_sandboxes"]]:
                podman("rm", "-f", name)
                log("geloescht (zu viele)", name=name)
        running = [n for n, s in self.list_sandboxes() if s.lower().startswith("running")]
        if len(running) > self.cfg["max_running"]:
            for name in sorted(running, key=self.last_used)[: len(running) - self.cfg["max_running"]]:
                podman("stop", "-t", "3", name)
                log("angehalten (zu viele laufend)", name=name)

    # ---------- Operationen ----------
    def spawn(self, name):
        with self.lock:
            r = podman("start", name, timeout=self.cfg["spawn_timeout_s"])
            if r.returncode != 0:
                c = self.cfg
                r = podman(
                    "run", "-d", "--init", "--name", name, "--label", LABEL,
                    "--network=none", "--cap-drop=all", "--security-opt=no-new-privileges",
                    f"--pids-limit={int(c['pids'])}", f"--memory={int(c['memory_mb'])}m",
                    f"--memory-swap={int(c['memory_mb']) * 2}m", f"--cpus={float(c['cpus'])}",
                    f"--tmpfs=/tmp:rw,size={int(c['tmp_mb'])}m,mode=1777",
                    "--hostname=sandbox", "--workdir=/root", "--pull=never",
                    "--log-driver=none",
                    *[a for v in c.get("volumes", []) for a in ("-v", v)],
                    c["image"], "sleep", "infinity",
                    timeout=c["spawn_timeout_s"])
            self.touch(name)
            self.cleanup()
            return r.returncode, r.stderr

    def exec(self, conn, name, argv, env):
        self.touch(name)
        # vom Gateway angehalten (zu viele laufend)? dann wieder starten — Hermes weiß davon nichts
        podman("start", name, timeout=self.cfg["spawn_timeout_s"])
        cmd = ["podman", "exec", "-i"]
        child_env = {k: os.environ[k] for k in ("PATH", "HOME", "XDG_RUNTIME_DIR", "LANG") if k in os.environ}
        for k, v in env.items():
            cmd += ["-e", k]                # Wert nur über die Umgebung, nie in argv
            child_env[k] = v
        cmd += [name, *argv]
        # argv ist bewusst client-kontrolliert (das Terminal der Sandbox ist genau dafür da): Ausführung
        # ohne Shell als "podman exec" im isolierten Container, Zugang nur über den SO_PEERCRED-geprüften
        # Unix-Socket (allowed_peer_uids) und gesperrt bei Notaus/Ruhemodus.
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,  # nosemgrep: dangerous-subprocess-use-audit # nosec B603
                             env=child_env, start_new_session=True)
        deadline = time.monotonic() + self.cfg["exec_max_s"]
        sel = selectors.DefaultSelector()
        sel.register(p.stdout, selectors.EVENT_READ, b"O")
        sel.register(p.stderr, selectors.EVENT_READ, b"R")
        sel.register(conn, selectors.EVENT_READ, b"C")
        open_streams = 2
        buf = b""
        try:
            while open_streams:
                if time.monotonic() > deadline:
                    raise TimeoutError
                for key, _ in sel.select(timeout=1):
                    tag = key.data
                    if tag == b"C":
                        chunk = conn.recv(65536)
                        if not chunk:
                            raise EOFError          # Client weg (Hermes-Timeout) -> abbrechen
                        buf += chunk
                        while len(buf) >= 5:
                            typ, n = buf[:1], struct.unpack(">I", buf[1:5])[0]
                            if n > 1 << 20:
                                raise ValueError("Rahmen zu groß")
                            if len(buf) < 5 + n:
                                break
                            data, buf = buf[5:5 + n], buf[5 + n:]
                            if typ == b"I" and p.stdin:
                                try:
                                    p.stdin.write(data)
                                    p.stdin.flush()
                                except BrokenPipeError:
                                    pass
                            elif typ == b"E" and p.stdin:
                                try:
                                    p.stdin.close()
                                except BrokenPipeError:
                                    pass
                                p.stdin = None
                    else:
                        data = os.read(key.fileobj.fileno(), 65536)
                        if not data:
                            sel.unregister(key.fileobj)
                            open_streams -= 1
                        else:
                            send(conn, tag, data)
            code = p.wait(timeout=30)
            finish(conn, code)
        except (EOFError, ConnectionError, TimeoutError, ValueError) as e:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            # Prozesse in der Sandbox laufen sonst weiter: Sandbox anhalten (Dateien bleiben)
            podman("stop", "-t", "2", name)
            log("exec abgebrochen", name=name, grund=type(e).__name__)
            try:
                finish(conn, 124, f"sandbox-gateway: abgebrochen ({type(e).__name__})")
            except OSError:
                pass
        finally:
            sel.close()
            try:
                p.kill()
            except ProcessLookupError:
                pass

    # ---------- Verbindung ----------
    def handle(self, conn):
        try:
            _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid not in self.cfg["allowed_peer_uids"]:
                log("abgelehnt", peer=uid)
                return
            conn.settimeout(30)
            line = b""
            while not line.endswith(b"\n"):
                ch = conn.recv(1)
                if not ch or len(line) > 256 * 1024:
                    return
                line += ch
            conn.settimeout(None)
            req = json.loads(line)
            op, sid = req.get("op"), str(req.get("id", ""))
            if not ID_RE.match(sid):
                return finish(conn, 2, "sandbox-gateway: ungültige Sandbox-ID")
            name = cname(sid)
            argv = req.get("argv") or []
            env = req.get("env") or {}
            if not (isinstance(argv, list) and all(isinstance(a, str) for a in argv) and isinstance(env, dict)):
                return finish(conn, 2, "sandbox-gateway: ungültige Anfrage")
            env = {k: str(v) for k, v in env.items() if isinstance(k, str) and ENV_RE.match(k)}
            log(op or "?", name=name, argv=" ".join(argv)[:160] if op == "exec" else "")
            if op in ("spawn", "exec") and gesperrt():
                log("gesperrt (Notaus/Ruhemodus)", name=name)
                return finish(conn, 126, "sandbox-gateway: Notaus oder Ruhemodus aktiv — Terminal gesperrt.")
            if op == "spawn":
                rc, err = self.spawn(name)
                return finish(conn, rc, err if rc else "")
            if op == "exec":
                if not argv:
                    return finish(conn, 2, "sandbox-gateway: argv fehlt")
                return self.exec(conn, name, argv, env)
            if op == "pause":
                r = podman("stop", "-t", "3", name)
                return finish(conn, 0 if r.returncode == 0 or "no such container" in r.stderr.lower() else 1, "")
            if op == "delete":
                podman("rm", "-f", name)
                return finish(conn, 0)
            return finish(conn, 2, f"sandbox-gateway: unbekannte Operation {op!r}")
        except Exception as e:  # noqa: BLE001 - Verbindung darf den Dienst nicht beenden
            log("fehler", fehler=f"{type(e).__name__}: {e}")
        finally:
            try:
                conn.close()
            except OSError:
                pass


def main():
    cfg = load_cfg()
    path = cfg["socket"]
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    # Unix-Socket bewusst mit 0o666 (umask 0o111): Der Zugriff entscheidet SO_PEERCRED (uid-Prüfung gegen
    # allowed_peer_uids im Gateway), nicht der Datei-Modus — alle Teilsysteme (Hermes, dispatch) verbinden
    # sich mit unterschiedlichen uids, ein engerer Modus würde die Funktion brechen.
    old = os.umask(0o111)   # NOSONAR - bewusst: Socket soll mit 0o666 entstehen
    srv.bind(path)
    os.umask(old)
    os.chmod(path, 0o666)   # Zugriff entscheidet SO_PEERCRED, nicht der Modus  # nosec B103  # nosemgrep: insecure-file-permissions  # NOSONAR
    srv.listen(8)
    for v in cfg.get("volumes", []):   # nur feste Einträge aus root-eigener Konfig: "quelle:ziel[:ro]"
        teile = str(v).split(":")
        if not (2 <= len(teile) <= 3 and teile[0].startswith("/") and teile[1].startswith("/")
                and (len(teile) == 2 or teile[2] == "ro") and "," not in str(v)):
            raise SystemExit(f"volumes: ungültiger Eintrag {v!r}")
    SPERR_DATEIEN.extend(str(x) for x in cfg.get("sperr_dateien_test") or [])
    gw = Gateway(cfg)
    log("start", version=VERSION, image=cfg["image"], peers=cfg["allowed_peer_uids"])
    threading.Thread(target=lambda: [time.sleep(3600) or gw.cleanup() for _ in iter(int, 1)], daemon=True).start()
    threading.Thread(target=gw.notaus_wache, daemon=True).start()
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=gw.handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
