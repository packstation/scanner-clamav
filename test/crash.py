#!/usr/bin/env python3
"""Stops clamd while it has a file: crash.py ADDRESS PORT COMMAND... with a command that kills clamd.

If clamd had all of the file, the file can be the reason, and the connection has to end without a response. Otherwise the
response is 503.
"""

import os
import socket
import subprocess
import sys
import time

SIZE = 300 << 20  # takes some seconds to scan
address, port, command = sys.argv[1], int(sys.argv[2]), sys.argv[3:]


def upload(before_kill):
    with socket.create_connection((address, port), timeout=60) as connection:
        connection.sendall(b"POST /v1/scan HTTP/1.1\r\nHost: scanner\r\nContent-Length: %d\r\n\r\n" % SIZE)
        block = os.urandom(1 << 20)
        for i in range(SIZE >> 20):
            if i == before_kill:
                subprocess.run(command, check=True)
            connection.sendall(block)
        if before_kill == SIZE >> 20:
            time.sleep(1)  # the last part arrives
            subprocess.run(command, check=True)
        try:
            return connection.recv(100).split(b"\r\n")[0].decode()
        except ConnectionResetError:
            return ""


when, want = {"middle": (10, "HTTP/1.1 503 Service Unavailable"), "end": (SIZE >> 20, "")}[os.environ["WHEN"]]
got = upload(when)
if got != want:
    sys.exit(f"FAIL  clamd stopped at the {os.environ['WHEN']} of a file: the response is {got!r}, expected {want!r}")
print(f"ok    clamd stopped at the {os.environ['WHEN']} of a file: {got or 'no response'}")
