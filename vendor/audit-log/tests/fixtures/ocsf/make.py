"""Joins OCSF's JSON schemas of the classes that audit-log writes into one file.

    python3 make.py <folder> > schema.json

The folder has, as api_activity.json, entity_management.json, base_event.json and
application_lifecycle.json, what these addresses gave on 2026-12-24 (OCSF 1.10.0,
Apache-2.0, https://github.com/ocsf/ocsf-schema):

    https://schema.ocsf.io/schema/1.10.0/classes/<class>?profiles=

and for api_activity with the profile security_control.

Titles are left out, and so are the definitions that no class here reaches.
"""
import json, sys

CLASSES = {6003: "api_activity", 3004: "entity_management", 6002: "application_lifecycle", 0: "base_event"}


def bare(value):
    if isinstance(value, dict):
        # A property may be called "title": only a text is one.
        return {k: bare(v) for k, v in value.items() if not (k in ("title", "description") and isinstance(v, str))}
    return [bare(v) for v in value] if isinstance(value, list) else value


def names(value):
    if isinstance(value, dict):
        for key, inner in value.items():
            if key == "$ref":
                yield inner.removeprefix("#/$defs/")
            else:
                yield from names(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from names(inner)


definitions, classes = {}, {}
for uid, name in CLASSES.items():
    schema = json.load(open(f"{sys.argv[1]}/{name}.json"))
    definitions |= schema.pop("$defs")
    classes[str(uid)] = bare({k: v for k, v in schema.items() if k not in ("$id", "$schema")})
wanted, more = set(), set(names(classes))
while more:
    wanted |= more
    more = {inner for name in more for inner in names(definitions[name])} - wanted
json.dump({"$defs": {k: bare(definitions[k]) for k in sorted(wanted)}, "classes": classes}, sys.stdout, separators=(",", ":"), sort_keys=True)
