# Take-home assignment: an MCP server with user authentication

## Context

We build [Model Context Protocol (MCP)](https://modelcontextprotocol.io) servers that let AI agents work with internal systems **on behalf of our users**. Those systems only trust access tokens from our identity provider (Okta in production), and access tokens expire after **30 minutes**.

This repository contains a local stand-in for that world, as two containers:

- `mock-idp`: an OpenID Connect provider with a login page and test users. It uses the same paths and token shape as an Okta custom authorization server.
- `hr-api`: an HR API. Every request needs a valid user access token, and the response depends on **who** the user is.

**You build the third container: the MCP server.**

## The scenario

1. A user connects an MCP client (for example Claude Code or the MCP Inspector) to your MCP server.
2. The user is sent to the IdP's login page and signs in. **They sign in once.**
3. From then on, while their session is active, any agent connected to your server on their behalf can use your tools to work with the HR API **as that user**.
4. Your server keeps the user's IdP session alive. Access tokens expire every 30 minutes, and your server renews them without involving the user.
5. When the session can no longer be renewed (it expired or was revoked), the user is asked to sign in again.

```
                 sign in once (browser)
   User ─────────────────────────────────────────►  mock-idp
                                                       ▲
   Agent A ─┐                                          │ tokens
   Agent B ─┼── MCP ──►  YOUR MCP SERVER  ◄────────────┘
   Agent C ─┘            (container)      ───────────►  hr-api
                                            as the user
```

## Requirements

1. **Container.** Add your MCP server as a service in `docker-compose.yml`, so that `docker compose up --build` starts the whole system. Use the Streamable HTTP transport.
2. **User authentication**, as described in the scenario. How MCP clients authenticate to your server is your design decision. It must work with at least one real MCP client; tell us which one.
3. **Token lifecycle.** Keep the session alive as described, also under the realistic conditions in [failure modes](#failure-modes). We will trigger them during the follow-up session.
4. **Act as the user.** Every HR API call must carry the identity of the signed-in user. There is no service account.
5. **Tools.** Expose the HR API's capabilities as MCP tools. You decide the tool design: granularity, names, descriptions, input schemas and output shape. Remember that the consumer is a language model.
6. **Provider-agnostic.** Moving to a real Okta org, or any other standards-compliant OpenID Connect provider, must only require a configuration change.
7. **Secrets.** The client secret and the IdP tokens must never appear in tool output, error messages or logs.
8. **Tests.** Add automated tests for the parts you consider riskiest. We value well-chosen tests over high coverage.

### Production

Your server goes to production: about 500 users, running as 3 replicas behind a load balancer.

In your README, explain how your solution handles this, or how you would change it. Cover:

- Where and how you store users' tokens.
- How you coordinate token renewal across replicas.
- What happens when an employee leaves the company.
- How you would audit what agents did, and on behalf of whom.
- The main risks and how you would mitigate them.

### Constraints

- **Language and libraries:** your choice, including any MCP SDK.
- **AI tools:** you may use them, and we expect you to. You must be able to explain and change any line of your submission.

## Deliverables

A link to a Git repository (or a zip file) containing this environment plus your MCP server and its tests, and a README with:

- How to run everything and connect an MCP client, including which client(s) you tested with.
- An architecture overview, including the authentication flow. Diagrams are welcome.
- Your key decisions and trade-offs.
- The production section.
- What you would do next.
- A short note on how you used AI tools.

## Follow-up session (60 minutes)

1. **Walkthrough (10 min):** you present your design and code.
2. **Live run (20 min):** we run your solution, sign in as different users and trigger the failure modes.
3. **Discussion (30 min):** design choices, the production section, and your questions for us.

## What we look for

- **Authentication design:** how users, MCP clients, your server and the IdP fit together.
- **Token lifecycle:** correct handling of sessions and tokens under real-world conditions.
- **Architecture:** clear boundaries and separation of responsibilities.
- **MCP tool design:** tools that a model will use well.
- **Security.**
- **Communication:** how clearly you explain your decisions and trade-offs, in writing and in person.

---

## Environment reference

### Test users

All users have the password `Passw0rd!`.

| Username | Employee | Groups | Can see |
|---|---|---|---|
| `ana.garcia@example.com` | E001 | `employees` | Only her own records |
| `lukas.becker@example.com` | E002 | `employees` | Only his own records |
| `sophie.muller@example.com` | E005 | `employees`, `hr` | Everyone |

### Mock IdP

| Setting        | Value                                                                                                                                                                                                                 |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Issuer         | `http://localhost:8080/oauth2/default`                                                                                                                                                                                |
| Discovery      | `{issuer}/.well-known/openid-configuration` (also `/.well-known/oauth-authorization-server`)                                                                                                                          |
| Endpoints      | `{issuer}/v1/authorize`, `{issuer}/v1/token`, `{issuer}/v1/revoke`, `{issuer}/v1/keys`                                                                                                                                |
| Grants         | `authorization_code` (PKCE with `S256` required) and `refresh_token`                                                                                                                                                  |
| Client         | One pre-registered confidential client: `mcp-hr-server` / `local-dev-secret-not-for-production`. Authenticate with `client_secret_basic` or `client_secret_post`. **No dynamic client registration**                  |
| Redirect URIs  | Exact match against the `REDIRECT_URIS` variable in `docker-compose.yml` (comma-separated). Default: `http://localhost:8000/oauth/callback`                                                                           |
| Scopes         | `openid`, `profile`, `email`, `offline_access`, `hr.read`, `hr.write`                                                                                                                                                 |
| Access tokens  | JWT for audience `api://hr-api`. Lifetime 1800 seconds (`expires_in`), configurable with `ACCESS_TOKEN_TTL_SECONDS`. Claims include `sub`, `scp`, `employee_id` and `groups`                                          |
| ID tokens      | Issued when `openid` is requested; audience is the client ID; includes `nonce` if you sent one                                                                                                                        |
| Refresh tokens | Issued **only when** `offline_access` **is requested**. They **rotate**: each refresh returns a new refresh token, and the old one stops working. **Reusing an already-used refresh token revokes the whole session** |
| Sessions       | A session lasts 24 hours from sign-in. After that, refresh fails with `invalid_grant` and the user must sign in again                                                                                                 |
| Single sign-on | After signing in, the browser keeps an IdP session cookie. Later authorization requests from that browser complete without the login form                                                                             |
| Revocation     | `POST {issuer}/v1/revoke` with a refresh token ends its session. Access tokens stay valid until they expire                                                                                                           |
| Rate limit     | 30 token requests per minute. Excess requests return `429` with a `Retry-After` header                                                                                                                                |

**Browser URLs and container URLs differ.** Browsers reach the IdP at `http://localhost:8080`. Other containers reach it at `http://mock-idp:8080` (and the HR API at `http://hr-api:8081`). Tokens always carry the issuer `http://localhost:8080/oauth2/default`. Real deployments often have the same split between front-channel and back-channel URLs.

### HR API: `http://localhost:8081`

Every endpoint except `/health` requires `Authorization: Bearer <access token>`.

| Method | Path | Scope | Who |
|---|---|---|---|
| `GET` | `/me` | `hr.read` | Anyone: the signed-in user's own record |
| `GET` | `/employees?country=DE` | `hr.read` | HR only. `country` is optional (ISO code) |
| `GET` | `/employees/{id}` | `hr.read` | HR, or the employee themselves |
| `GET` | `/employees/{id}/time-off` | `hr.read` | HR, or the employee themselves |
| `POST` | `/employees/{id}/time-off` | `hr.write` | HR, or the employee themselves. Body: `{"start_date": "YYYY-MM-DD", "end_date": "YYYY-MM-DD", "reason": "..."}` |
| `GET` | `/health` | none | Anyone |

The API returns `401` for missing, invalid or expired tokens, and `403` when the token lacks the required scope or the user may not see that record. Interactive docs are at `http://localhost:8081/docs`.

### Failure modes

These conditions are realistic in production. Use the admin endpoints to reproduce them while you develop; we will use the same endpoints in the follow-up session. The admin endpoints are part of the simulation, not of the OAuth surface, so your server must not call them.

| Condition | How to trigger it |
|---|---|
| Access tokens expire | `curl -X POST localhost:8080/admin/config -H 'content-type: application/json' -d '{"access_token_ttl_seconds": 60}'` |
| Sessions end (users must sign in again) | `curl -X POST localhost:8080/admin/config -H 'content-type: application/json' -d '{"session_lifetime_seconds": 300}'` |
| A user is offboarded (their sessions are revoked) | `curl -X POST localhost:8080/admin/revoke-sessions -H 'content-type: application/json' -d '{"username": "ana.garcia@example.com"}'` |
| Access tokens are invalidated before they expire (key rotation) | `curl -X POST localhost:8080/admin/rotate-keys` |
| The IdP is down | `curl -X POST localhost:8080/admin/config -H 'content-type: application/json' -d '{"outage": true}'` |
| The IdP is slow | `curl -X POST localhost:8080/admin/config -H 'content-type: application/json' -d '{"latency_ms": 2000}'` |
| The IdP rate-limits you | `curl -X POST localhost:8080/admin/config -H 'content-type: application/json' -d '{"rate_limit_per_minute": 2}'` |

`curl localhost:8080/admin/stats` shows the current settings, how many tokens of each kind have been issued, how many refresh-token reuses were detected, and the active sessions per user.

The mock services are for local use only and are deliberately simplified. Do not reuse them as reference implementations.
