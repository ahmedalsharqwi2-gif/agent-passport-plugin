#!/usr/bin/env python3
"""Check the package against the marketplace's submission checklist.

    python3 tests/check_package.py

Covers what docs.grok.com lists for a plugin submission: valid manifests, a
unique kebab-case name, relative paths that exist, skill frontmatter, a README,
a committed logo, and the schemas. No network.
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*[a-z0-9]$")
problems = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        problems.append(msg)


def load(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return json.load(f)


manifests = ["plugin.json", ".cursor-plugin/plugin.json", ".grok-plugin/plugin.json",
             ".claude-plugin/plugin.json"]
name = None
for rel in manifests:
    try:
        data = load(rel)
    except FileNotFoundError:
        check(False, "%s exists" % rel)
        continue
    check(True, "%s parses" % rel)
    name = name or data.get("name")
    check(data.get("name") == name, "%s name matches" % rel)
    check(bool(NAME_RE.match(data.get("name", ""))), "%s name is kebab-case" % rel)
    check(len(data.get("name", "")) <= 64, "%s name length" % rel)
    for key in ("skills", "mcpServers", "logo", "homepage", "repository", "license", "variables"):
        val = data.get(key)
        if isinstance(val, str) and not val.startswith("http") and key in ("skills", "mcpServers", "logo"):
            check(not os.path.isabs(val), "%s %s is relative" % (rel, key))
            check(".." not in val, "%s %s has no .." % (rel, key))
            check(os.path.exists(os.path.join(ROOT, val)), "%s %s exists (%s)" % (rel, key, val))

for rel in ("mcp.json", ".mcp.json"):
    data = load(rel)
    servers = data.get("mcpServers") or {}
    check(len(servers) >= 1, "%s declares a server" % rel)
    for sname, srv in servers.items():
        check(srv.get("type", "stdio") == "stdio", "%s/%s is stdio" % (rel, sname))
        for arg in srv.get("args", []):
            if arg.startswith("/"):
                check(False, "%s/%s has an absolute arg %s" % (rel, sname, arg))
        check(any("${" in a for a in srv.get("args", [])), "%s/%s uses a plugin root variable" % (rel, sname))
        env = srv.get("env") or {}
        check(env.get("AGENT_PASSPORT_TOKEN", "").startswith("${"), "%s/%s passes the agent token from a variable" % (rel, sname))
        check(not os.path.isabs(srv.get("command", "")), "%s/%s command is not absolute" % (rel, sname))

skill = os.path.join(ROOT, "skills", "agent-passport-approvals", "SKILL.md")
text = open(skill, encoding="utf-8").read()
check(text.startswith("---\n"), "SKILL.md has frontmatter")
front = text.split("---", 2)[1]
check("name:" in front and "description:" in front, "SKILL.md declares name and description")

for rel in ("README.md", "LICENSE", "assets/logo.svg", "assets/icon.png", "server/passport_mcp.py"):
    check(os.path.exists(os.path.join(ROOT, rel)), "%s is committed" % rel)

try:
    from jsonschema import Draft202012Validator
    import urllib.request  # noqa: F401
except ImportError:
    print("skip schema check (jsonschema not installed)")
else:
    here = os.path.dirname(os.path.abspath(__file__))
    for schema_file, instance in (("plugin.schema.json", "plugin.json"), ("mcp.schema.json", "mcp.json")):
        path = os.path.join(here, schema_file)
        if not os.path.exists(path):
            print("skip %s (not vendored)" % schema_file)
            continue
        schema = json.load(open(path, encoding="utf-8"))
        errs = list(Draft202012Validator(schema).iter_errors(load(instance)))
        check(not errs, "%s validates against %s" % (instance, schema_file))

print()
if problems:
    print("%d problem(s)" % len(problems))
    sys.exit(1)
print("package ok")
