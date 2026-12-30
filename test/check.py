#!/usr/bin/env python3
"""Checks a running scanner against api/scanner.yaml: check.py http://127.0.0.1:8000

It sends the same kinds of files as a Packstation worker before the first real one. They are harmless.
"""

import datetime
import http.client
import io
import json
import secrets
import socket
import struct
import sys
import urllib.parse
import zipfile
from pathlib import Path

import jsonschema
import yaml

CONTRACT = yaml.safe_load((Path(__file__).parent.parent / "api" / "scanner.yaml").read_text())
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
LARGE = 101 << 20  # zeros in front of the last file
ALL = {"CLEAN", "MALICIOUS", "SUSPICIOUS", "UNKNOWN"}


def follows(name, body):
    """Checks an object against its schema. null in an optional field is the same as leaving it out."""
    if not isinstance(body, dict):
        raise ValueError(f"the response must be a JSON object, but it is {json.dumps(body)[:200]}")
    body = {key: value for key, value in body.items() if value is not None}
    schema = {"$ref": f"#/components/schemas/{name}", "components": CONTRACT["components"]}
    jsonschema.Draft202012Validator(schema).validate(body)
    return body


def request(address, method, path, body=None, size=0):
    connection = http.client.HTTPConnection(address.hostname, address.port or 80, timeout=300)
    headers = {"Connection": "close"}
    if method == "POST":
        headers |= {"Content-Type": "application/octet-stream", "Content-Length": str(size)}
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    data = response.read()
    if response.status != 200:
        raise ValueError(f"status {response.status}: {data[:200]!r}")
    return json.loads(data)


def rules(result, size):
    """The rules between the fields, which a schema can't express."""
    verdict, count = result["verdict"], result["bytes"]
    malware = [f for f in result.get("findings", []) if f["type"] == "malware"]
    gaps = result.get("coverage_gaps", [])
    if count > size or (count < size and verdict != "MALICIOUS" and not gaps):
        raise ValueError(f"bytes is {count}, but the file has {size}")
    if verdict in ("MALICIOUS", "SUSPICIOUS") and not malware:
        raise ValueError(f"{verdict} needs a malware finding")
    if verdict in ("CLEAN", "UNKNOWN") and malware:
        raise ValueError(f"{verdict} can't have a malware finding")
    if verdict == "UNKNOWN" and not gaps or verdict == "CLEAN" and gaps:
        raise ValueError(f"{verdict} with {len(gaps)} coverage gaps")


def zipped(content, encrypted=False):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED if encrypted else zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(secrets.token_hex(8), content)
    data = bytearray(out.getvalue())
    if encrypted:  # the flag in both headers. Nobody knows the password: the content is random.
        data[6] |= 1
        data[data.rindex(b"PK\x01\x02") + 8] |= 1
    return bytes(data)


def large(end):
    for _ in range(LARGE >> 20):
        yield bytes(1 << 20)
    yield end


def main():
    if sys.version_info < (3, 11):
        sys.exit("check.py needs Python 3.11 or newer")
    address = urllib.parse.urlsplit(sys.argv[1])
    virus = zipped(EICAR)
    files = [  # name, content, size, expected verdicts
        ("a text", f"A text without malware, {secrets.token_hex(8)}\n".encode(), None, {"CLEAN"}),
        ("the EICAR test file", EICAR, None, {"MALICIOUS"}),
        ("a ZIP file with the EICAR test file", virus, None, ALL - {"CLEAN"}),
        ("an encrypted ZIP file", zipped(secrets.token_bytes(64), encrypted=True), None, {"UNKNOWN", "SUSPICIOUS"}),
        ("an empty file", b"", None, ALL - {"MALICIOUS"}),
        ("a file of 101 MB with a ZIP file at the end", large(virus), LARGE + len(virus), ALL - {"CLEAN"}),
    ]
    failed = 0

    def step(name, check):
        nonlocal failed
        try:
            print(f"ok    {name}: {check()}")
        except (ValueError, OSError, http.client.HTTPException, jsonschema.ValidationError) as error:
            failed += 1
            print(f"FAIL  {name}: {getattr(error, 'message', None) or error}")

    def scan(content, size, expected):
        size = len(content) if size is None else size
        result = follows("Result", request(address, "POST", "/v1/scan", content, size))
        rules(result, size)
        if result["verdict"] not in expected:
            raise ValueError(f"the verdict is {result['verdict']}, expected {' or '.join(sorted(expected))}")
        return result["verdict"]

    def version():
        body = follows("Version", request(address, "GET", "/v1/version"))
        if "signature_time" in body and datetime.datetime.fromisoformat(body["signature_time"]).tzinfo is None:
            raise ValueError("signature_time has no time zone")
        return body["engine_version"]

    def interrupted():
        with socket.create_connection((address.hostname, address.port or 80), timeout=10) as connection:
            connection.sendall(b"POST /v1/scan HTTP/1.1\r\nHost: scanner\r\nContent-Length: 10000000\r\n\r\n" + bytes(1000))
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # ends at once
        return version()

    step("the version", version)
    for name, content, size, expected in files:
        step(name, lambda: scan(content, size, expected))
    step("the version after an interrupted upload", interrupted)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
