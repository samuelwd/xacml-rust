"""The client of kubernetes.sh.

python client.py ask <url> <team> <action>    prints the status and the decision
python client.py load <url> <file>            requests decisions until the file exists, prints the results

The URL is http://<host>:<port>, https://<host>:<port>, or unix: followed by the path of a socket. The
environment variable AT is an IP address to connect to instead of looking up the host name. TOKEN=none
leaves out the token. If the status isn't 200, ask prints "-" as the decision. If the connection fails,
it prints only the name of the error.
"""

import collections
import http.client
import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.parse

CA, TOKEN = "/keys/ca.crt", "/keys/token"
TLS = ssl.create_default_context(cafile=CA) if os.path.exists(CA) else None


def body(team, action):
    return json.dumps({"Request": {
        "AccessSubject": [{"Attribute": [{"AttributeId": "urn:example:team", "Value": team}]}],
        "Action": [{"Attribute": [
            {"AttributeId": "urn:oasis:names:tc:xacml:1.0:action:action-id", "Value": action}]}],
    }})


def connect(url):
    parts = urllib.parse.urlsplit(url)
    connection = http.client.HTTPConnection(parts.hostname or "localhost", parts.port, timeout=5)
    if parts.scheme == "unix":
        connection.sock = socket.socket(socket.AF_UNIX)
        connection.sock.connect(parts.path)
        return connection
    connection.sock = socket.create_connection((os.environ.get("AT", parts.hostname), parts.port), 5)
    if parts.scheme == "https":
        connection.sock = TLS.wrap_socket(connection.sock, server_hostname=parts.hostname)
    return connection


def ask(connection, team, action):
    headers = {"Content-Type": "application/xacml+json"}
    if os.environ.get("TOKEN") != "none" and os.path.exists(TOKEN):
        with open(TOKEN, encoding="ascii") as file:
            headers["Authorization"] = "Bearer " + file.read().strip()
    connection.request("POST", "/pdp", body(team, action), headers)
    answer = connection.getresponse()
    text = answer.read()
    decision = json.loads(text)["Response"][0]["Decision"] if answer.status == 200 else "-"
    return f"{answer.status} {decision}", answer.will_close


def load(url, stop, results, keep):
    connection = None
    while not os.path.exists(stop):
        reused = connection is not None
        kind = "reused" if reused else "new"
        try:
            connection = connection or connect(url)
            result, closes = ask(connection, "payments", "read")
            if closes or not keep:
                connection.close()
                connection = None
        except (OSError, http.client.HTTPException) as error:
            result = type(error).__name__
            connection = None
        results[f"{kind} connection: {result}"] += 1
        time.sleep(0.01)


if sys.argv[1] == "ask":
    try:
        print(ask(connect(sys.argv[2]), *sys.argv[3:])[0])
    except OSError as error:
        print(type(error).__name__)
else:
    counts = collections.Counter()
    threads = [threading.Thread(target=load, args=(*sys.argv[2:], counts, n % 2 == 0)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    for name, count in sorted(counts.items()):
        print(count, name)
