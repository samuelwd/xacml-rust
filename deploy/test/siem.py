"""Receives the audit log for kubernetes.sh, and appends the ID of each decision's record to a file.

A POST request with the right token to /spooled adds to /tmp/spooled, and one to /direct to /tmp/direct.
"""

import gzip
import http.server
import json
import ssl

with open("/keys/token", encoding="ascii") as file:
    TOKEN = file.read().strip()


class Receiver(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        is_known = self.headers.get("Authorization") == f"Bearer {TOKEN}" and self.path in ("/spooled", "/direct")
        if is_known:
            records = [json.loads(line) for line in body.splitlines()]
            with open("/tmp" + self.path, "a", encoding="ascii") as out:
                out.writelines(one["id"] + "\n" for one in records if one["type"] == "access.request.decide")
        self.send_response(200 if is_known else 401)
        self.send_header("Content-Length", "0")
        self.end_headers()


server = http.server.ThreadingHTTPServer(("", 8443), Receiver)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("/keys/tls.crt", "/keys/tls.key")
server.socket = tls.wrap_socket(server.socket, server_side=True)
server.serve_forever()
