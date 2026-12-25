# AgentPassport

**Make your agent ask before it acts.**

AgentPassport is an approval gate for AI agents: a plugin for Grok Build, Cursor and any Agent Plugins client, plus a small API on Cloudflare Workers. The agent asks for a scoped, short-lived approval; you approve from your phone; the agent must check the grant right before the step; every decision is signed and chained on the server.

## Why it is built this way

A prompt that says "always ask first" is a suggestion the model can drift away from. A key stored on the agent's machine is not a gate either: whoever runs the agent can read it. So the pieces that decide sit where the agent cannot reach them:

| Piece | Where it lives | Can the agent touch it? |
|---|---|---|
| Owner passphrase | Only as a keyed hash in the database | No |
| Signing key for decisions | Worker secret | No |
| Approvals page | Behind the owner's passphrase | No |
| Audit log | D1, hash-chained and re-verified on every check | No |
| Agent token | On the agent's machine | Yes, and it can only ask, check and log |

## How it works

1. The agent calls `request_approval` with one sentence and the exact scopes, for example `email.send:to=omar@acme.example`, for 10 minutes.
2. The API stores the request as pending, waits up to 30 minutes for an answer, and returns its id. It does **not** return an approval link: an agent that could open one could approve itself.
3. You open your approvals page, see the request with its scopes, risk and context, and tap Approve or Deny. The decision is signed with the server's key and stored.
4. The agent calls `check_approval` right before acting. The scope must match, the grant must be unexpired and unrevoked, the decision signature must verify, or the answer is no.
5. The agent calls `log_audit` when it is done. Every request, decision, revocation and action is in one hash chain you can verify at any time.

## Set it up (once, about a minute)

1. **Your approvals page.** Ask your agent to create a setup link (`POST /v1/admin/setup-link` with the admin token), open it on your phone, and set a passphrase. That page is now the only place an approval can be given.
2. **An agent token.** Create one per agent (`POST /v1/agents`). It can ask for approvals, check them and log actions. It cannot approve, revoke or read the log's decisions.
3. **The plugin.** Install it in Grok Build, Cursor or any MCP client and set `AGENT_PASSPORT_TOKEN` (and `AGENT_PASSPORT_URL` if you self-host).

## Tools

| Tool | What it does |
|---|---|
| `request_approval` | Ask for a scoped, time-limited approval; waits for the human's answer |
| `check_approval` | Ask whether one scope is allowed right now |
| `log_audit` | Record what the agent did, with the outcome and the grant |
| `verify_audit` | Check the server's chain link by link |

## The API

Base: `https://agent-passport-api.alsharqwi4.workers.dev`

| Endpoint | Who | What |
|---|---|---|
| `POST /v1/requests` | agent token | ask for an approval |
| `GET /v1/requests/:id` | agent token | read the status and the grant |
| `POST /v1/requests/:id/check` | agent token | is this scope allowed now |
| `POST /v1/audit` | agent token | log an action |
| `GET /v1/audit/verify` | agent token | verify the chain |
| `POST /v1/agents` | admin token | create an agent token |
| `POST /v1/admin/setup-link` | admin token | one-time link to set the owner passphrase |
| `/o`, `/o/r/:id`, `/o/audit` | owner session | the approvals page, a request, the audit log |
| `/setup/:code`, `/login`, `/logout` | owner | passphrase setup and sign-in |

## What it protects, honestly

| Threat | What stops it |
|---|---|
| The agent decides a sensitive step is fine and does it | No approval, no grant: `check_approval` has nothing to say yes to |
| The agent approves itself | The approvals page needs the owner passphrase, and no approval link is ever returned to the agent |
| The agent widens what it asked for | The scope must match the signed grant exactly, or by an approved prefix |
| The agent keeps using an old approval | Grants expire in minutes, and the expiry is inside the signed decision |
| Someone edits the database | Every audit row hashes the one before it, and every decision carries a signature; `check_approval` fails closed when either breaks |
| The agent's machine is compromised | The owner passphrase, the signing key and the audit log are not on it |

Limits, stated plainly:

- This is a gate and a record, not a sandbox. Whoever controls the Cloudflare account controls the service; the chain is tamper-evident, not tamper-proof against the account owner.
- Approving without reading approves anything. The page shows the scopes, not the agent's intentions.
- One owner per deployment, no teams or multiple approvers yet.
- No push notifications yet: you open the approvals page to see what is waiting (Telegram delivery is the next step).
- Rate limiting is Cloudflare's, not ours.

## Self-host

The API source is in `api/` (one Worker file, one schema file, no npm dependencies).

```bash
npm i -g wrangler
wrangler d1 create agent-passport
# put the database_id in wrangler.toml, then
wrangler d1 execute agent-passport --remote --file schema.sql
wrangler secret put SIGNING_KEY     # any 32+ random bytes
wrangler secret put ADMIN_TOKEN     # a long random string
wrangler deploy
```

## Tests

```bash
python3 tests/test_mcp.py          # MCP protocol against the live API, with a phone approving mid-call
python3 tests/check_package.py     # the marketplace submission checklist
```

The API itself is tested end to end by `../tests/e2e.py` (setup, login, request, approve, revoke, deny, tamper).

## License

Apache-2.0.
