"""An application that asks the PDP before it shows a report: GET /report?user=alice"""

import http.server
import json
import ssl
import urllib.parse
import urllib.request

PDP = "https://pdp:8080/pdp"
TEAMS = {"alice": "payments", "bob": "sales"}
TLS = ssl.create_default_context(cafile="/keys/ca.crt")


def is_permitted(team, action):
    body = {"Request": {
        "AccessSubject": [{"Attribute": [
            {"AttributeId": "urn:example:team", "Value": team}]}],
        "Action": [{"Attribute": [
            {"AttributeId": "urn:oasis:names:tc:xacml:1.0:action:action-id", "Value": action}]}],
    }}
    try:
        with open("/keys/token", encoding="ascii") as file:
            token = file.read().strip()
        request = urllib.request.Request(PDP, json.dumps(body).encode(), {
            "Content-Type": "application/xacml+json", "Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(request, timeout=2, context=TLS) as answer:
            results = json.load(answer)["Response"]
    except (OSError, ValueError, KeyError) as error:
        print(f"no decision: {error}", flush=True)
        return False
    return (len(results) == 1 and results[0]["Decision"] == "Permit"
            and not results[0].get("Obligations"))


class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        # Keeps the example short. A real application takes the user from its session.
        user = urllib.parse.parse_qs(url.query).get("user", [""])[0]
        if url.path != "/report":
            status, text = 404, "not found\n"
        elif is_permitted(TEAMS.get(user, ""), "read"):
            status, text = 200, "the report\n"
        else:
            status, text = 403, "forbidden\n"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text.encode())


http.server.ThreadingHTTPServer(("0.0.0.0", 8000), App).serve_forever()
