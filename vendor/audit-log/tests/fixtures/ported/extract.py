"""Takes the cases of Go tests into JSON, so that they can be read without Go.

    python3 -I extract.py <clone of go-syslog> <clone of opa> <ECS's generated/csv/fields.csv> \
        <clone of cefevent>

Sources, whose licences are in the crate's NOTICE:

- https://github.com/leodido/go-syslog, commit 3fd54b1cd30355a667471a294fa4eb981c4eaea1:
  rfc5424/machine_test.go and octetcounting/parser_test.go
- https://github.com/open-policy-agent/opa, commit 229de47370d1f7b118a06d6cf7108cccdaef9edf:
  v1/plugins/logs/mask_test.go
- https://github.com/elastic/ecs, tag v9.6.0, commit 275f65aabcd2c9ffbb6d6fd47b4e8f60d3145662:
  generated/csv/fields.csv, of which the sets that the format uses are taken
- https://github.com/kamushadenes/cefevent, commit c85e51dfac47a78544e8e6d78168bfaff4d5c72c:
  cefevent/extensions.py

`ecs-logging-spec.json` and `otlp-logs.json` are whole files:

- https://github.com/elastic/ecs-logging, commit eabe5290f66632aa3cd7b275907570b1f1d19988:
  spec/spec.json
- https://github.com/open-telemetry/opentelemetry-proto, commit
  0373fe874d44dc914aff4d7e9bc1e064d4a10a50: examples/logs.json

A case whose input isn't made of literals alone is left out, and counted.
"""

import ast
import csv
import json
import pathlib
import re
import sys

LITERAL = r'(?:`[^`]*`|"(?:[^"\\]|\\.)*"|BOM)'
ESCAPES = {"n": 10, "t": 9, "r": 13, "\\": 92, '"': 34, "0": 0, "a": 7, "b": 8, "f": 12, "v": 11}


def literal(text):
    """The bytes of string literals of Go, joined with +."""
    out = bytearray()
    parts = re.findall(LITERAL, text)
    if re.sub(LITERAL, "", text).replace("+", "").strip():
        return None
    for part in parts:
        if part == "BOM":
            out += b"\xef\xbb\xbf"
        elif part[0] == "`":
            out += part[1:-1].encode()
        else:
            at, body = 0, part[1:-1]
            while at < len(body):
                if body[at] != "\\":
                    out += body[at].encode()
                    at += 1
                elif body[at + 1] == "x":
                    out.append(int(body[at + 2 : at + 4], 16))
                    at += 4
                elif body[at + 1] == "u":
                    out += chr(int(body[at + 2 : at + 6], 16)).encode()
                    at += 6
                else:
                    out.append(ESCAPES[body[at + 1]])
                    at += 2
    return bytes(out)


def write(name, source, cases, skipped):
    # Bytes that aren't UTF-8 have to survive, so an input is in Latin-1.
    cases = {"source": source, "left out": skipped, "cases": cases}
    text = json.dumps(cases, indent=1, ensure_ascii=True)
    pathlib.Path(__file__).with_name(name).write_text(text + "\n")
    print(name, len(cases["cases"]), "left out", skipped)


def machine(clone):
    text = (clone / "rfc5424/machine_test.go").read_text()
    text = text[text.index("var testCases = []testCase{") :]
    text = text[: text.index("\n}\n")]
    cases, skipped = [], 0
    for found in re.finditer(r"\n\t\{\n\t\t\[\]byte\((.*?)\),(?: *//[^\n]*)?\n\t\t(true|false),", text, re.S):
        value = literal(found[1])
        if value is None:
            skipped += 1
        else:
            cases.append({"input": value.decode("latin-1"), "valid": found[2] == "true"})
    skipped += len(re.findall(r"\n\t\{\n", text)) - len(cases) - skipped
    write("rfc5424.json", "go-syslog rfc5424/machine_test.go", cases, skipped)


def frames(clone):
    text = (clone / "octetcounting/parser_test.go").read_text()
    text = text[text.index("return []testCase{") :]
    text = text[: text.index("\n\t}\n}")]
    cases, skipped = [], 0
    for case in re.split(r"\n\t\t\{\n", text)[1:]:
        found = re.search(r"descr: +(%s),.*?\n\t\t\tinput: +(.*?),(?: *//[^\n]*)?\n.*?results: \[\]syslog.Result\{(.*?)\n\t\t\t\}," % LITERAL, case, re.S)
        value = found and literal(found[2])
        if value is None or "maxMessageLength" in case:
            skipped += 1
            continue
        results = re.split(r"\n\t\t\t\t\{", found[3])[1:]
        whole = ["Error:" not in result for result in results]
        cases.append({"descr": literal(found[1]).decode(), "input": value.decode("latin-1"), "messages": whole})
    write("octetcounting.json", "go-syslog octetcounting/parser_test.go", cases, skipped)


def masks(clone):
    text = (clone / "v1/plugins/logs/mask_test.go").read_text()
    text = text[text.index("func TestMaskRuleMask") : text.index("for _, tc := range tests", text.index("func TestMaskRuleMask"))]
    cases, skipped = [], 0
    for case in re.split(r"\n\t\t\{\n", text)[1:]:
        found = {name: re.search(name + r": +(?:`([^`]*)`|\"([^\"]*)\")", case) for name in ["note", "Path", "event", "exp"]}
        if not all(found.values()):
            skipped += 1
            continue
        text_of = {name: one[1] or one[2] for name, one in found.items()}
        cases.append({
            "note": text_of["note"],
            "erase": "maskOPRemove" in case,
            "path": text_of["Path"],
            "event": json.loads(text_of["event"]),
            "expected": json.loads(text_of["exp"]),
        })
    write("opa-mask.json", "opa v1/plugins/logs/mask_test.go", cases, skipped)


SETS = "base client ecs event host http log related rule service span trace transaction user".split()


def ecs(path):
    with path.open(newline="") as file:
        rows = [row for row in csv.DictReader(file) if row["Field_Set"] in SETS]
    # Its type, and whether it's a list.
    fields = {row["Field"]: [row["Type"], row["Normalization"] == "array"] for row in rows}
    text = json.dumps({"source": "elastic/ecs generated/csv/fields.csv", "fields": fields}, indent=None)
    pathlib.Path(__file__).with_name("ecs-fields.json").write_text(text.replace("], ", "],\n") + "\n")
    print("ecs-fields.json", len(fields))


def cef(clone):
    tree = ast.parse((clone / "cefevent/extensions.py").read_text())
    found = next(node.value for node in tree.body if isinstance(node, ast.Assign) and node.targets[0].id == "extension_dictionary")
    # The longest value, 0 for no bound, and the types.
    keys = {key: [value["length"], value["data_type"]] for key, value in ast.literal_eval(found).items()}
    text = json.dumps({"source": "cefevent/extensions.py", "keys": keys})
    pathlib.Path(__file__).with_name("cef-extensions.json").write_text(text.replace("]], ", "]],\n") + "\n")
    print("cef-extensions.json", len(keys))


syslog, opa, fields, event = map(pathlib.Path, sys.argv[1:])
machine(syslog)
frames(syslog)
masks(opa)
ecs(fields)
cef(event)
