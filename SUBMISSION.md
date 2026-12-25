# Submission pack: AgentPassport

Nothing has been pushed, submitted or published.

## 1. The shape, from the official sources

| Question | Answer | Source |
|---|---|---|
| What is a plugin? | A bundle with a manifest and components. Two formats load in Grok Build: **Agent Plugins** (root `plugin.json`, skills + MCP servers) and **Grok Build Plugins** (`.cursor-plugin/plugin.json`, adds rules/agents/commands/hooks/variables). | docs.grok.com/build/agents-window/reference/plugins |
| Where is the tool? | An **MCP server over stdio**, declared in `mcp.json` at the plugin root. This one is a thin client for the AgentPassport API. | same |
| Schema | `agent-plugins.org/schemas/1.1.0/plugin.schema.json` and `.../mcp.schema.json`. Both files validate (`tests/check_package.py`). | agent-plugins.org |
| Path variables | The standard expands `${PLUGIN_ROOT}`; Grok Build expands `${CURSOR_PLUGIN_ROOT}` and not `${PLUGIN_ROOT}`. Hence `mcp.json` and `.mcp.json`. | same |
| Configuration | `variables` in the Grok Build manifest declares `AGENT_PASSPORT_TOKEN` (required) and `AGENT_PASSPORT_URL` (optional). No secret is in the repo; the token is set in the dashboard. | same |
| Server name in the approval prompt | `plugin-agent-passport-gate`. | same |
| Submission | Public Git repository plus the Marketplace publish page. Reviewed by hand, re-reviewed on every update. | same |

## 2. What it is

An approval gate for agents. The plugin is thin: it holds an agent token and talks to an API the agent cannot administer. The API holds the owner passphrase hash, the signing key and the hash-chained audit log; the human approves from a phone page.

- Tools: `request_approval`, `check_approval`, `log_audit`, `verify_audit`.
- Human side: a passphrase-protected approvals page with pending requests, active grants, revoke, and an audit log that verifies itself.
- The API source ships in `api/` (one Worker file, one SQL schema, no npm dependencies) so a reviewer can read the whole system.

## 3. Listing copy

**Name:** AgentPassport

**One line (EN):** Make your agent ask before it acts: scoped, short-lived approvals you give from your phone, checked right before the step, with every decision in a hash-chained audit log.

**One line (AR):** خلّي الوكيل يستأذنك قبل أي خطوة حساسة: موافقة بنطاق محدد ومدة قصيرة تدّيها من موبايلك، بتتأكد قبل التنفيذ، وكل قرار في سجل تدقيق متسلسل بالهاش.

**Description (EN):**
> Your agent can send email, delete files, pay invoices and publish pages. AgentPassport puts one gate in front of those steps. The agent asks for the exact scopes it needs, for a few minutes; you approve or deny from a page on your phone; the agent must check the grant right before acting, and anything outside the grant, expired or revoked is denied. Every request, decision, revocation and action is appended to a hash-chained log on a server the agent cannot edit.
> The plugin itself holds only an agent token: it can ask, check and log, and it cannot approve anything or read the decisions.

**Keywords:** `agent-passport`, `approval`, `approval gate`, `human-in-the-loop`, `agent authorization`, `audit log`, `mcp`
**Category:** `security`
**Homepage:** https://agent-passport-api.alsharqwi4.workers.dev

## 4. Test steps for the reviewer

1. Clone the repo. Nothing to install: Python 3.8+ and the standard library.
2. `python3 tests/check_package.py` checks the manifests against both schemas and the submission checklist.
3. `python3 tests/test_mcp.py` needs a running API and an agent token (see README); it drives the real MCP protocol while a phone approves mid-call.
4. In the app: ask the agent to email someone or delete a folder, and watch it call `request_approval` and stop until the approval appears on the page.

## 5. What publishing still needs

1. **A public repository** named `ahmedalsharqwi2-gif/agent-passport-plugin` (the manifests point at that name). Nothing has been pushed.
2. **A real run inside Grok Build** before ticking "tested in the app".
3. **Decisions only Ahmed can make:** license (Apache-2.0 is filled in), organization handle, listing surfaces (Grok Bot, Cursor), and whether it stays free.
4. **Hosting:** Cloudflare Workers + D1 free tier on his own account. No card, no paid plan. If usage grows past the free limits, requests fail until the daily reset rather than billing.

## 6. For the security reviewer

- The plugin makes HTTPS calls to one API and nothing else: no shell, no `eval`, no subprocess, no files written, no local secrets beyond the agent token in its environment.
- The API: no npm dependencies, secrets in Worker secrets, agent tokens stored as SHA-256 hashes, decisions signed with the server key, every audit row hashing the previous one, and `check_approval` failing closed when the chain or a signature does not verify.
- Known limits, stated in the README rather than hidden: one owner per deployment, no push notifications yet, the chain is tamper-evident rather than tamper-proof against the Cloudflare account owner, and approving without reading approves anything.
