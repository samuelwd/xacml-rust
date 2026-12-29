"""Records OPA's own decision log lines and uploads, for tests/it/opa.rs.

    OPA=<opa 1.22.2> python3 record.py <folder for the results>

Runs `opa run --server` twice with the policies beside this file: with
`decision_logs.console`, and with a decision log service, which is this script.
"""
import gzip, http.client, http.server, json, os, subprocess, sys, tempfile, threading, time

HERE, OUT = os.path.dirname(os.path.abspath(__file__)), sys.argv[1]
TRACE = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
ASKS = [
    ("POST", "/v1/data/app/authz/allow", {"input": {"user": "alice", "action": "read"}}),
    ("POST", "/v1/data/app/authz/allow", {"input": {"user": "bob", "action": "read"}}),
    ("POST", "/v1/data/app/authz/roles", {"input": {"user": "alice"}}),
    ("POST", "/v1/data/app/authz/missing", {"input": {"user": "alice"}}),
    ("POST", "/v1/data/app/authz/allow", {"input": {"user": "alice", "password": "hunter2", "email": "a@example.com"}}),
    ("POST", "/v1/data/app/authz/allow", {"input": {"user": "alice", "hide": True}}),
    ("POST", "/v1/data/app/authz/allow", {}),
]
uploads = []


class Service(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        headers = {k.lower(): v for k, v in self.headers.items() if k.lower() not in ("host", "content-length")}
        uploads.append({"path": self.path, "headers": headers, "events": json.loads(gzip.decompress(body))})
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


def ask(port):
    for method, path, body in ASKS:
        for _ in range(50):
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request(method, path, json.dumps(body), {"Content-Type": "application/json", "traceparent": TRACE})
                c.getresponse().read()
                break
            except OSError:
                time.sleep(0.2)


def run(port, *settings):
    log = tempfile.TemporaryFile("w+")
    files = [os.path.join(HERE, "policy.rego"), os.path.join(HERE, "mask.rego")]
    sets = [part for s in settings for part in ("--set", s)]
    opa = subprocess.Popen([os.environ["OPA"], "run", "--server", "--addr", f"127.0.0.1:{port}", *sets, *files],
                           stdout=log, stderr=log)
    ask(port)
    time.sleep(3)
    opa.terminate()
    opa.wait()
    log.seek(0)
    return log.read().splitlines()


lines = [l for l in run(18181, "decision_logs.console=true", "labels.app=example") if "decision_logs" in l and "decision_id" in l]
with open(os.path.join(OUT, "console.jsonl"), "w") as out:
    out.write("".join(l + "\n" for l in lines))
server = http.server.HTTPServer(("127.0.0.1", 18182), Service)
threading.Thread(target=server.serve_forever, daemon=True).start()
run(18183, "services.audit.url=http://127.0.0.1:18182/base", "decision_logs.service=audit", "labels.app=example",
    "decision_logs.reporting.min_delay_seconds=1", "decision_logs.reporting.max_delay_seconds=2")
with open(os.path.join(OUT, "uploads.json"), "w") as out:
    json.dump(uploads, out, indent=1)
