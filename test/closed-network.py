"""A mirror with HTTPS on port 8443, and an HTTP proxy with a password on port 3128, for test-signatures.sh."""

import base64
import functools
import http.server
import socket
import ssl
import threading

LOGIN = "Basic " + base64.b64encode(b"scan:a#b c%d").decode()


def copy(source, target):
    try:
        while data := source.recv(65536):
            target.sendall(data)
        target.shutdown(socket.SHUT_WR)
    except OSError:
        pass


class Proxy(http.server.BaseHTTPRequestHandler):
    def do_CONNECT(self):
        if self.headers.get("Proxy-Authorization") != LOGIN:
            self.send_response(407)
            self.send_header("Proxy-Authenticate", 'Basic realm="proxy"')
            self.end_headers()
            return
        host, port = self.path.rsplit(":", 1)
        with socket.create_connection((host, int(port)), 20) as server:
            self.send_response(200)
            self.end_headers()
            up = threading.Thread(target=copy, args=(self.connection, server))
            up.start()
            copy(server, self.connection)
            up.join()


mirror = http.server.ThreadingHTTPServer(
    ("", 8443), functools.partial(http.server.SimpleHTTPRequestHandler, directory="/mirror")
)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/certs/mirror.crt", "/certs/mirror.key")
mirror.socket = context.wrap_socket(mirror.socket, server_side=True)
threading.Thread(target=mirror.serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("", 3128), Proxy).serve_forever()
