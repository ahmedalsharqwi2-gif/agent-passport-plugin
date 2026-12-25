#!/usr/bin/env python3
"""MCP protocol test against the live API, with the human approving mid-call.

Needs:
  AGENT_PASSPORT_URL    base URL
  AGENT_PASSPORT_TOKEN  an agent token
  OWNER_PASS            the owner passphrase, so this test can play the phone

    python3 tests/test_mcp.py
"""
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(os.path.dirname(HERE), "server", "passport_mcp.py")
BASE = os.environ.get("AGENT_PASSPORT_URL", "https://agent-passport-api.alsharqwi4.workers.dev").rstrip("/")
TOKEN = os.environ.get("AGENT_PASSPORT_TOKEN", "")
PASS = os.environ.get("OWNER_PASS", "")
UA = {"user-agent": "AgentPassport-test/2.0"}
FAILS = []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def http(method, path, body=None, form=None, cookie=None):
    headers = dict(UA)
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["content-type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["content-type"] = "application/json"
    if cookie:
        headers["cookie"] = cookie
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with OPENER.open(req, timeout=25) as r:
            return r.status, r.read().decode("utf-8", "replace"), r.headers.get("set-cookie")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), e.headers.get("set-cookie")


def check(cond, label, detail=""):
    print(("ok   " if cond else "FAIL ") + label + ("" if cond else "  " + str(detail)[:300]))
    if not cond:
        FAILS.append(label)


class Mcp(object):
    def __init__(self, token=None):
        env = dict(os.environ, AGENT_PASSPORT_URL=BASE, AGENT_PASSPORT_TOKEN=TOKEN if token is None else token)
        self.p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True, env=env)
        self.n = 0

    def rpc(self, method, params=None):
        self.n += 1
        msg = {"jsonrpc": "2.0", "id": self.n, "method": method}
        if params is not None:
            msg["params"] = params
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def call(self, name, args):
        return self.rpc("tools/call", {"name": name, "arguments": args})["result"]

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=5)
        except Exception:
            self.p.kill()


def phone(delay=5.0, decision="approve", reason=""):
    """A person on their phone: sign in, open the approvals page, tap a button."""
    def run():
        time.sleep(delay)
        status, _, cookie = http("POST", "/login", form={"pass": PASS})
        if status != 303 or not cookie:
            print("     phone: could not sign in (%s)" % status)
            return
        cookie = cookie.split(";")[0]
        for _ in range(20):
            status, html, _ = http("GET", "/o", cookie=cookie)
            ids = re.findall(r'href="/o/r/([A-Za-z0-9_]+)"', html)
            if ids:
                rid = ids[0]
                s, _, _ = http("POST", "/o/r/%s/decide" % rid, form={"decision": decision, "reason": reason},
                               cookie=cookie)
                print("     phone: %s %s -> HTTP %s" % (decision, rid, s))
                return
            time.sleep(0.5)
        print("     phone: nothing waiting on the page")
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def main():
    print("API:", BASE)
    m = Mcp()
    init = m.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "grok-build", "version": "test"}})["result"]
    check(init["serverInfo"]["name"] == "agent-passport", "initialize names the server", init)
    check(init["protocolVersion"] == "2025-06-18", "protocol version agreed")

    listed = m.rpc("tools/list")["result"]["tools"]
    names = [t["name"] for t in listed]
    check(names == ["request_approval", "check_approval", "log_audit", "verify_audit"], "four tools listed", names)

    print("\n-- request_approval, with the phone approving during the wait")
    holder = {}

    def ask():
        holder["res"] = m.call("request_approval", {
            "action": "Send the signed quote to Omar at Acme",
            "scopes": ["email.send:to=omar@acme.example"],
            "risk": "medium", "ttl_minutes": 10,
            "context": "He asked for the renewal quote this morning.",
            "wait_seconds": 30,
        })

    ph = phone(delay=5.0)
    t = threading.Thread(target=ask)
    t.start()
    t.join(timeout=45)
    ph.join(timeout=30)
    res = holder.get("res") or {}
    sc = res.get("structuredContent") or {}
    print("   agent saw:", (res.get("content") or [{}])[0].get("text", "")[:200].replace("\n", " | "))
    check(sc.get("status") == "approved", "the human's approval came back to the agent", sc)
    grant = sc.get("grant_id")
    rid = sc.get("request_id")

    print("\n-- check_approval")
    ok = m.call("check_approval", {"request_id": rid, "scope": "email.send:to=omar@acme.example"})
    check((ok.get("structuredContent") or {}).get("allowed") is True, "the granted scope is allowed", ok)
    bad = m.call("check_approval", {"request_id": rid, "scope": "email.send:to=all@acme.example"})
    check((bad.get("structuredContent") or {}).get("allowed") is False, "a different recipient is refused", bad)

    print("\n-- log_audit and verify_audit")
    logged = m.call("log_audit", {"action": "Sent the quote to omar@acme.example", "outcome": "done",
                                  "detail": "SMTP id 4Xy12", "grant_id": grant})
    check(not logged.get("isError"), "the action is logged", logged)
    verified = m.call("verify_audit", {})
    chain = (verified.get("structuredContent") or {}).get("chain") or {}
    check(chain.get("valid") is True, "the audit chain verifies", verified)
    print("   agent saw:", (verified.get("content") or [{}])[0].get("text", ""))

    print("\n-- an agent with no token")
    bare = Mcp(token="")
    out = bare.call("request_approval", {"action": "x", "scopes": ["a.b:c"], "wait_seconds": 0})
    bare.close()
    check(out.get("isError") is True and "NO_TOKEN" in out["content"][0]["text"], "a missing token is refused", out)

    print("\n-- an agent with a made-up token")
    fake = Mcp(token="ap_agent_not_a_real_token")
    out = fake.call("request_approval", {"action": "x", "scopes": ["a.b:c"], "wait_seconds": 0})
    fake.close()
    check(out.get("isError") is True and "UNAUTHORIZED" in out["content"][0]["text"],
          "a made-up token is refused", out)

    m.close()
    print()
    if FAILS:
        print("%d failure(s): %s" % (len(FAILS), FAILS))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
