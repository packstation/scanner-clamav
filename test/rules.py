#!/usr/bin/env python3
"""Removes packstation.yar while ClamAV runs: rules.py ADDRESS PORT COMMAND... with a command that removes it and lets ClamAV load
its signatures again.

Only this file notices that ClamAV does not look into the archive used here. So it must never be CLEAN afterwards.
"""

import http.client
import io
import json
import secrets
import subprocess
import sys
import time
import zipfile


class Stream(io.RawIOBase):
    """The sizes in the archive follow after the content, because this cannot go back."""

    def __init__(self):
        self.data = b""

    def writable(self):
        return True

    def write(self, part):
        self.data += bytes(part)
        return len(part)


def scan():
    stream = Stream()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("a", secrets.token_bytes(64))
    body = bytes(257) + b"ustar\x00" + stream.data  # it begins like a tar file
    connection = http.client.HTTPConnection(sys.argv[1], int(sys.argv[2]), timeout=120)
    connection.request("POST", "/v1/scan", body)
    response = connection.getresponse()
    text = response.read().decode()
    return json.loads(text)["verdict"] if response.status == 200 else f"{response.status} {text}"


first = scan()
if first != "UNKNOWN":
    sys.exit(f"FAIL  with packstation.yar, the archive is {first}")
subprocess.run(sys.argv[3:], check=True)
end = time.monotonic() + 90
while (result := scan()) == "UNKNOWN" and time.monotonic() < end:
    time.sleep(0.05)
if not result.startswith("503") or "packstation.yar" not in result:
    sys.exit(f"FAIL  without packstation.yar, the archive is {result}")
print(f"ok    without packstation.yar: {result}")
