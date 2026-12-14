#!/usr/bin/env python3
"""privatius: dispatch-Programm (Plugin dispatch) -> sandbox-gateway auf dem Host.

Hermes ruft `python3 -I .../privatius_sandbox.py spawn|exec|pause|delete <id> [argv...]`.
Dieses Programm führt selbst nichts aus, es reicht die Anfrage über /run/sandbox/sandbox.sock weiter.
Die Grenzen (kein Netz, festes Image, Limits) setzt allein das Gateway."""
import json
import os
import socket
import struct
import sys
import threading

SOCK = "/run/sandbox/sandbox.sock"


def send(s, typ, data=b""):
    s.sendall(typ + struct.pack(">I", len(data)) + data)


def main():
    if len(sys.argv) < 3:
        print("usage: privatius_sandbox.py <op> <id> [argv...]", file=sys.stderr)
        return 2
    op, sid, argv = sys.argv[1], sys.argv[2], sys.argv[3:]
    env = {}
    if op == "exec":
        for n in os.environ.get("HERMES_SANDBOX_ENV", "").split():
            if n in os.environ:
                env[n] = os.environ[n]
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(SOCK)
    except OSError as e:
        print(f"sandbox-gateway nicht erreichbar ({e.__class__.__name__}): Terminal ist abgeschaltet", file=sys.stderr)
        return 125
    s.sendall(json.dumps({"op": op, "id": sid, "argv": argv, "env": env}).encode() + b"\n")

    if op == "exec":
        def pump():
            try:
                while True:
                    data = os.read(0, 65536)
                    if not data:
                        break
                    send(s, b"I", data)
                send(s, b"E")
            except OSError:
                pass
        threading.Thread(target=pump, daemon=True).start()

    out, err = sys.stdout.buffer, sys.stderr.buffer
    buf = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            print("sandbox-gateway: Verbindung abgebrochen", file=sys.stderr)
            return 125
        buf += chunk
        while len(buf) >= 5:
            typ, n = buf[:1], struct.unpack(">I", buf[1:5])[0]
            if len(buf) < 5 + n:
                break
            data, buf = buf[5:5 + n], buf[5 + n:]
            if typ == b"O":
                out.write(data); out.flush()
            elif typ == b"R":
                err.write(data); err.flush()
            elif typ == b"X":
                return struct.unpack(">i", data)[0]


if __name__ == "__main__":
    sys.exit(main())
