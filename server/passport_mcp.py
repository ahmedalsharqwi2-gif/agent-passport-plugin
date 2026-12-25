#!/usr/bin/env python3
"""AgentPassport: a thin MCP client for the approval API.

The agent asks before a sensitive step. The decision is made by a human on their
own approvals page; the owner key never exists on this machine, and this process
holds only a scoped agent token.

Tools:
  request_approval  ask for a scoped, time-limited approval and wait for the answer
  check_approval    ask whether a scope is allowed right now
  log_audit         record what was done, with the outcome and the grant
  verify_audit      check the server's hash chain

Environment:
  AGENT_PASSPORT_URL    base URL of the API (default: the hosted one)
  AGENT_PASSPORT_TOKEN  the agent token, from the owner
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

SERVER_NAME = "agent-passport"
SERVER_VERSION = "2.0.0"
PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_BASE = "https://agent-passport-api.alsharqwi4.workers.dev"
DEFAULT_WAIT_SECONDS = 45
MAX_WAIT_SECONDS = 300
TIMEOUT = 20
UA = "AgentPassport-plugin/2.0 (+https://github.com/ahmedalsharqwi2-gif/agent-passport-plugin)"

TOOLS = [
    {
        "name": "request_approval",
        "title": "Ask a human to approve a sensitive step",
        "description": (
            "Ask the human for a scoped, short-lived approval before a sensitive action: sending a message, "
            "spending money, deleting or publishing files, changing an account, calling an outside service, "
            "or anything you are not certain they want. Give one sentence on what you are about to do and the "
            "exact scopes you need, for example ['email.send:to=client@example.com', 'fs.delete:/home/me/backups/*']. "
            "Returns approved with a grant id, denied with a reason, or pending after waiting wait_seconds. "
            "The human approves on their own page; you cannot approve for them. Never act on a sensitive step "
            "without an approved grant, and never invent a grant id."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "One sentence: what you want to do."},
                "scopes": {"type": "array", "items": {"type": "string"},
                           "description": "capability:resource strings, e.g. 'email.send:to=client@example.com'."},
                "risk": {"type": "string", "enum": ["low", "medium", "high"], "default": "medium"},
                "ttl_minutes": {"type": "integer", "minimum": 1, "maximum": 120, "default": 15,
                                "description": "How long the approval should last."},
                "context": {"type": "string", "description": "Why this step is needed, for the human."},
                "wait_seconds": {"type": "integer", "minimum": 0, "maximum": MAX_WAIT_SECONDS,
                                 "default": DEFAULT_WAIT_SECONDS,
                                 "description": "How long to wait for the human before returning pending."},
            },
            "required": ["action", "scopes"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Ask a human to approve a sensitive step", "readOnlyHint": False,
                        "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "check_approval",
        "title": "Check a grant before acting",
        "description": (
            "Ask whether one scope is allowed right now under a grant: approved, not expired, not revoked, "
            "and covering exactly this scope. Call it immediately before the sensitive step."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "request_id": {"type": "string", "description": "The request id from request_approval."},
                "scope": {"type": "string", "description": "The single scope you are about to use."},
            },
            "required": ["request_id", "scope"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Check a grant before acting", "readOnlyHint": True,
                        "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "log_audit",
        "title": "Record what was done",
        "description": (
            "Append one entry to the server's hash-chained audit log after acting: what you did, the outcome "
            "(done, failed or skipped) and the grant you used."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "What was done, in one line."},
                "outcome": {"type": "string", "enum": ["done", "failed", "skipped"], "default": "done"},
                "detail": {"type": "string", "description": "Result, reference or error. No secrets."},
                "grant_id": {"type": "string", "description": "The grant this action used."},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Record what was done", "readOnlyHint": False,
                        "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "verify_audit",
        "title": "Verify the audit log",
        "description": "Check the server's audit chain link by link and report how many decisions it holds.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"title": "Verify the audit log", "readOnlyHint": True,
                        "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
]

INSTRUCTIONS = (
    "You are talking to a human who wants control over what you do. Before any sensitive step, call "
    "request_approval with one sentence and the exact scopes. If it returns approved, call check_approval "
    "for the scope right before acting, do the step, then call log_audit. If it returns denied, do not do "
    "the step and tell the human. If it returns pending, tell them to open their approvals page and wait: "
    "do not act, and never try to approve or deny on their behalf. Approvals are scoped and expire; a grant "
    "for one scope does not cover another."
)


def log(msg):
    sys.stderr.write("[%s] %s\n" % (SERVER_NAME, msg))
    sys.stderr.flush()


def config():
    base = (os.environ.get("AGENT_PASSPORT_URL") or DEFAULT_BASE).rstrip("/")
    token = (os.environ.get("AGENT_PASSPORT_TOKEN") or "").strip()
    return base, token


def api(method, path, body=None):
    base, token = config()
    if not token:
        raise RuntimeError("NO_TOKEN: set AGENT_PASSPORT_TOKEN to the token your owner created for this agent")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method, headers={
        "authorization": "Bearer " + token,
        "content-type": "application/json",
        "user-agent": UA,
    })
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        if e.code == 401:
            raise RuntimeError("UNAUTHORIZED: the agent token is wrong or was revoked")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"error": "HTTP_%d" % e.code, "message": raw[:300]}
        if e.code == 400:
            raise RuntimeError(payload.get("message") or payload.get("error") or "BAD_REQUEST")
        return payload
    except urllib.error.URLError as e:
        raise RuntimeError("UNREACHABLE: cannot reach %s (%s)" % (base, e.reason))


def _error(message):
    return {"content": [{"type": "text", "text": "AgentPassport: %s" % message}], "isError": True}


def _ok(text, structured=None):
    out = {"content": [{"type": "text", "text": text}], "isError": False}
    if structured is not None:
        out["structuredContent"] = structured
    return out


def tool_request_approval(args):
    wait = args.get("wait_seconds", DEFAULT_WAIT_SECONDS)
    try:
        wait = max(0, min(MAX_WAIT_SECONDS, int(wait)))
    except (TypeError, ValueError):
        wait = DEFAULT_WAIT_SECONDS
    try:
        created = api("POST", "/v1/requests", {
            "action": args.get("action"),
            "scopes": args.get("scopes"),
            "risk": args.get("risk") or "medium",
            "ttl_minutes": args.get("ttl_minutes", 15),
            "context": args.get("context") or "",
        })
    except RuntimeError as exc:
        return _error(str(exc))

    rid = created.get("request_id")
    if not rid:
        return _error("the server did not return a request id: %s" % json.dumps(created)[:300])

    deadline = time.time() + wait
    state = created
    while True:
        if state.get("status") != "pending" or time.time() >= deadline:
            break
        time.sleep(2.0)
        try:
            state = api("GET", "/v1/requests/" + rid)
        except RuntimeError as exc:
            return _error(str(exc))

    status = state.get("status", "pending")
    structured = {
        "request_id": rid,
        "status": status,
        "action": state.get("action"),
        "scopes": state.get("scopes"),
        "risk": state.get("risk"),
        "grant_id": state.get("grant_id"),
        "grant_expires_at": state.get("grant_expires_at"),
        "granted_scopes": state.get("granted_scopes"),
        "reason": state.get("reason"),
        "approvals_page": created.get("approvals_page"),
    }

    if status == "approved":
        return _ok(
            "Approved: %s\nGrant %s covers %s until %s.\nCall check_approval for the exact scope right "
            "before you act, then log_audit when it is done."
            % (rid, structured["grant_id"], ", ".join(structured["granted_scopes"] or []),
               structured["grant_expires_at"]), structured)
    if status == "denied":
        return _ok("Denied: %s. The human said no%s. Do not do this step; ask what they want instead."
                   % (rid, (" (%s)" % structured["reason"]) if structured["reason"] else ""), structured)
    if status == "expired":
        return _ok("Request %s expired unanswered. Nothing was approved." % rid, structured)
    return _ok(
        "Waiting for a human: %s\n%s\nAsk them to open %s and approve or deny. Do not act until "
        "check_approval says allowed." % (rid, state.get("action"), created.get("approvals_page")), structured)


def tool_check_approval(args):
    try:
        res = api("POST", "/v1/requests/%s/check" % args.get("request_id"),
                  {"scope": args.get("scope")})
    except RuntimeError as exc:
        return _error(str(exc))
    if res.get("allowed"):
        text = "Allowed: %s under %s, %d seconds left." % (
            res.get("scope"), res.get("grant_id"), res.get("remaining_seconds") or 0)
    else:
        text = "Not allowed (%s): %s. Do not do this step." % (res.get("reason"), res.get("detail") or "")
    return _ok(text, res)


def tool_log_audit(args):
    try:
        res = api("POST", "/v1/audit", {
            "action": args.get("action"),
            "outcome": args.get("outcome") or "done",
            "detail": args.get("detail") or "",
            "grant_id": args.get("grant_id") or "",
        })
    except RuntimeError as exc:
        return _error(str(exc))
    return _ok("Logged as entry %s (hash %s)." % (res.get("entry"), str(res.get("hash"))[:16]), res)


def tool_verify_audit(args):
    try:
        res = api("GET", "/v1/audit/verify")
    except RuntimeError as exc:
        return _error(str(exc))
    chain = res.get("chain") or {}
    text = "Audit log %s: %s events, %s requests, %s grants, %s actions." % (
        "intact" if chain.get("valid") else "BROKEN (%s at #%s)" % (chain.get("reason"), chain.get("at")),
        chain.get("events"), res.get("requests"), res.get("grants"), res.get("actions"))
    return _ok(text, res)


HANDLERS = {
    "request_approval": tool_request_approval,
    "check_approval": tool_check_approval,
    "log_audit": tool_log_audit,
    "verify_audit": tool_verify_audit,
}


def handle(msg):
    if not isinstance(msg, dict):
        return _err(None, -32600, "Invalid Request")
    method = msg.get("method")
    mid = msg.get("id")
    params = msg.get("params") or {}
    if method is None or mid is None:
        return None
    if method == "initialize":
        asked = params.get("protocolVersion")
        version = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
        return _ok_rpc(mid, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": INSTRUCTIONS,
        })
    if method == "ping":
        return _ok_rpc(mid, {})
    if method == "tools/list":
        return _ok_rpc(mid, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        handler = HANDLERS.get(name)
        if not handler:
            return _err(mid, -32602, "Unknown tool: %s" % name)
        try:
            return _ok_rpc(mid, handler(params.get("arguments") or {}))
        except Exception as exc:
            log("tool error: %s" % exc)
            return _ok_rpc(mid, _error("INTERNAL_ERROR: %s" % exc))
    if method in ("resources/list", "prompts/list"):
        return _ok_rpc(mid, {method.split("/")[0]: []})
    return _err(mid, -32601, "Method not found: %s" % method)


def _ok_rpc(mid, result):
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _err(mid, code, message):
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def main():
    base, token = config()
    log("ready (v%s, api %s, token %s)" % (SERVER_VERSION, base, "set" if token else "MISSING"))
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps(_err(None, -32700, "Parse error")) + "\n")
            sys.stdout.flush()
            continue
        try:
            resp = handle(msg)
        except Exception as exc:
            log("fatal: %s" % exc)
            resp = _err(msg.get("id") if isinstance(msg, dict) else None, -32603, "Internal error: %s" % exc)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
