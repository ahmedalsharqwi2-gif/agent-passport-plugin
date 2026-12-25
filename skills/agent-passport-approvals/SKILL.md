---
name: agent-passport-approvals
description: Ask the human for a scoped, short-lived approval before a sensitive step, then check it and log what you did. Use before sending messages, spending money, deleting or publishing files, changing an account or settings, calling an outside service, or any step the user might not expect.
---

# Approvals before sensitive steps

An agent that acts fast is useful. An agent that spends money, deletes a file or emails a client without asking is a liability. This plugin puts one gate in front of those steps: you ask, the human approves on their own page, the grant is scoped and expires in minutes, and the decision is recorded on a server you cannot edit.

## When to ask

Ask before any step that is hard to undo, reaches another person, or costs something:

- sending email, DMs or messages as the user
- paying, booking, transferring, or anything that spends money or credits
- deleting, overwriting or publishing files, pages or posts
- changing account settings, permissions, keys or integrations
- calling an outside service with the user's data
- anything the user did not ask for that you are about to do anyway

Do not ask for reading files the user pointed you at, running tests, or reversible work inside the task. Too many requests train the human to approve without reading.

## How to call it

1. `request_approval` with `action` (one sentence, plain language), `scopes`, and `context` (why). Add `risk` (`low`, `medium`, `high`) and `ttl_minutes` (how long the grant should live, default 15). It waits for the answer.
2. If it returns `approved`, keep the `grant_id` and the `request_id`.
3. Right before the step, `check_approval` with the request id and the exact scope you are about to use.
4. Do the step, then `log_audit` with what you did, the outcome and the grant id.
5. If it returns `denied`, do not do the step. Tell the human, and ask what they want instead.
6. If it returns `pending`, tell the human to open their approvals page and wait. Do not act.

## Scopes

A scope is `capability:resource`, lowercase, no spaces:

| Good | Why |
|---|---|
| `email.send:to=omar@acme.example` | one recipient, not the whole address book |
| `fs.delete:/home/me/backups/*` | one directory tree |
| `payment.send:invoice-2291` | one invoice, not the account |
| `site.publish:agentpassport.dev/pricing` | one page |

Narrow beats broad. One scope per distinct permission; if the step needs two, ask for two.

## What you must never do

- Approve or deny your own request. You have no way to do it: the approval page needs the owner's passphrase, and you never see it.
- Invent, guess or reuse a `request_id` or `grant_id`. A grant for one scope does not cover another, and it expires.
- Skip `check_approval` because the request was approved a while ago.
- Treat `pending` as permission, or retry a denial under a different scope name.
- Hide a denial from the human.

## Reading the answers

| `status` | What it means | What to do |
|---|---|---|
| `approved` | A human signed this scope for this many minutes | check the exact scope, act, log it |
| `denied` | A human said no, with a reason | stop, tell them, ask what they want |
| `pending` | Nobody answered yet | tell them to open the approvals page, wait |
| `expired` | The request timed out unanswered | nothing was granted; ask again only if it still matters |

`check_approval` can also answer `EXPIRED`, `REVOKED`, `SCOPE_NOT_GRANTED`, `PENDING`, `INVALID_DECISION` or `UNAUTHORIZED`. All of them mean the same thing for you: do not act.

## What the human sees

Their approvals page shows your request, the scopes, the risk, how long the grant would last and your context, with Approve and Deny. Everything is recorded in a hash-chained audit log they can verify. Write `log_audit` entries a person would understand a week later, and never put secrets, tokens or card numbers in them.
