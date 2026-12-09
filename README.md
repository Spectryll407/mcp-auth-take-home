# HR MCP server with user authentication

An MCP server that lets AI agents use the HR API **as the signed-in user**. Users sign in once through the
company OpenID Connect provider. The server keeps their IdP session alive, renews the 30-minute access tokens
without involving the user, and asks them to sign in again only when the session really ends.

The original assignment is in [docs/ASSIGNMENT.md](docs/ASSIGNMENT.md).

## Design in one minute

1. **The server is a token broker.** MCP clients sign in to *this server* and get our own opaque token. The
   server signs in to the IdP on the user's behalf and keeps the IdP tokens to itself. With one confidential
   IdP client and no dynamic registration, this lets any standard MCP client connect without sharing the
   client secret, and it keeps IdP tokens away from agents.
2. **One IdP session per user, shared by all agents.** The user signs in once; every agent they connect uses the
   same session. When that session ends, all of their agents stop together.
3. **Refresh only when needed, and only once.** Tokens are refreshed lazily on use, under a per-user lock in
   Redis. Rotating refresh tokens punish any duplicate refresh with a revoked session, so preventing duplicates
   is the core of the token lifecycle.
4. **Every IdP failure is classified.** "Session ended" signs the user out; "IdP down or slow" keeps them signed
   in; "rate-limited" backs off for everyone. Mixing these up either signs users out for no reason or keeps
   revoked users in.
5. **Tools are written for a model.** Few task-shaped tools, typed inputs, and error messages that say what to
   do next. The HR API stays the only authority on who may see what.

The hardest problems were not in the happy path: the refresh-token reuse trap, the confused-deputy risk of a
consent-less proxy, and behaving correctly while the IdP or Redis is down.

- [Quick start](#quick-start)
- [Architecture](#architecture)
- [Authentication flow](#authentication-flow)
- [Token lifecycle and failure modes](#token-lifecycle-and-failure-modes)
- [Tools](#tools)
- [Security](#security)
- [Key decisions and trade-offs](#key-decisions-and-trade-offs)
- [Alternatives I considered](#alternatives-i-considered)
- [Assumptions and open questions](#assumptions-and-open-questions)
- [Tests](#tests)
- [Production: 500 users, 3 replicas](#production-500-users-3-replicas)
- [Known limitations](#known-limitations)
- [What I would do next](#what-i-would-do-next)
- [How I used AI tools](#how-i-used-ai-tools)

## Quick start

```bash
docker compose up --build
```

This starts four containers:

| Service | Port | Role |
|---|---|---|
| `mock-idp` | 8080 | OpenID Connect provider (given) |
| `hr-api` | 8081 | HR API (given) |
| `mcp-server` | 8000 | **This submission**: MCP server, Streamable HTTP at `/mcp` |
| `redis` | internal | Session store and refresh lock |

### Connect Claude Code (tested with Claude Code 2.1.339)

The repository contains a project-scoped [.mcp.json](.mcp.json), so from the repository root:

```bash
claude                 # approve the "hr" server when asked
/mcp                   # select "hr", then "Authenticate"
```

The browser opens a consent page. Click **Allow**, then sign in at the mock IdP, for example as
`ana.garcia@example.com` / `Passw0rd!`. Then ask, for example:

- "What is my employee profile and what time off do I have?"
- "List all employees in Germany." (refused for Ana, allowed for `sophie.muller@example.com`)
- "Book me a day off next Friday for a doctor appointment."

Without the `.mcp.json`: `claude mcp add --transport http hr http://localhost:8000/mcp`.

Any MCP client that supports the MCP authorization spec (OAuth 2.1 with dynamic client registration and PKCE)
should work the same way. I tested end to end with Claude Code only.

### Run the tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r mcp-server/requirements-dev.txt
cd mcp-server
../.venv/bin/pytest            # 86 tests, about 4 seconds, no Docker needed
../.venv/bin/pytest -m e2e     # 5 tests against the running docker compose stack, about 11 seconds
```

## Architecture

```mermaid
flowchart LR
    subgraph Laptop["User's machine"]
        A1[Claude Code]
        A2[Other MCP client]
        B[Browser]
    end
    subgraph Server["mcp-server (this submission)"]
        T[tools.py<br/>MCP tools]
        O[oauth.py + app.py<br/>authorization server<br/>for MCP clients]
        S[sessions.py<br/>TokenManager<br/>refresh + lock]
        I[idp.py<br/>OIDC client]
        H[hr_api.py<br/>HR API client]
    end
    R[(Redis<br/>encrypted IdP sessions<br/>key cards, locks)]
    IDP[mock-idp / Okta]
    HR[hr-api]

    A1 -- "MCP + our token" --> T
    A2 -- "MCP + our token" --> T
    B -- "consent, callback" --> O
    B -- "sign in" --> IDP
    T --> H --> HR
    H --> S
    O --> S
    S --> I --> IDP
    S --> R
    O --> R
```

The server plays **two OAuth roles**:

1. **Authorization server for MCP clients.** The IdP has one pre-registered confidential client and no dynamic
   client registration, while MCP clients expect to register themselves. So MCP clients register with *this*
   server and receive **our own opaque token**, called the "key card" below.
2. **Confidential OIDC client of the IdP.** Behind the scenes the server runs the authorization code flow with
   PKCE against the IdP, using the one registered client. It keeps the IdP tokens server-side and never gives
   them to an MCP client.

| Module | Responsibility |
|---|---|
| [config.py](mcp-server/hr_mcp/config.py) | All settings from environment variables; secrets are `SecretStr` |
| [idp.py](mcp-server/hr_mcp/idp.py) | OIDC discovery, PKCE, code exchange, ID token validation, refresh, revoke. **Classifies every IdP failure** into four types |
| [sessions.py](mcp-server/hr_mcp/sessions.py) | Encrypted per-user session store; `TokenManager` decides when to refresh and serialises refreshes with a Redis lock |
| [oauth.py](mcp-server/hr_mcp/oauth.py) | The MCP SDK's `OAuthAuthorizationServerProvider`: client registration, consent, IdP hand-off, key cards |
| [hr_api.py](mcp-server/hr_mcp/hr_api.py) | Calls the HR API with the user's access token; on 401 refreshes once and retries once |
| [tools.py](mcp-server/hr_mcp/tools.py) | The five MCP tools, model-facing error messages and the audit log |
| [app.py](mcp-server/hr_mcp/app.py), [pages.py](mcp-server/hr_mcp/pages.py) | Wiring, consent and callback routes, storage outage guard, log hygiene |

### Provider-agnostic configuration

All IdP endpoints come from OIDC discovery. Moving to a real Okta org (or any standards-compliant OIDC provider)
is a configuration change only:

| Variable | Local value | Real Okta |
|---|---|---|
| `OIDC_ISSUER` | `http://localhost:8080/oauth2/default` | `https://<org>.okta.com/oauth2/default` |
| `OIDC_INTERNAL_BASE_URL` | `http://mock-idp:8080` | unset |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | mock values | from Okta, secret from a vault |
| `OIDC_SCOPES` | `openid profile email offline_access hr.read hr.write` | same, if the scopes exist |
| `PUBLIC_URL` | `http://localhost:8000` | the server's public HTTPS URL |
| `HR_API_URL`, `REDIS_URL`, `TOKEN_ENCRYPTION_KEY` | compose values | per environment |

`OIDC_INTERNAL_BASE_URL` handles the front-channel / back-channel split: the browser reaches the IdP at
`localhost:8080`, the container at `mock-idp:8080`, and tokens always carry the public issuer. The server keeps
the authorization endpoint public and rewrites only back-channel endpoints (token, revoke, JWKS).

## Authentication flow

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP client
    participant B as Browser
    participant M as mcp-server
    participant I as IdP
    C->>M: POST /mcp (no token)
    M-->>C: 401 + resource metadata
    C->>M: POST /register (dynamic client registration)
    C->>B: open /authorize (PKCE, state)
    B->>M: GET /authorize
    M-->>B: consent page (client X wants HR access as you)
    B->>M: Allow (CSRF cookie checked)
    M-->>B: redirect to IdP /authorize (our PKCE, state, nonce)
    B->>I: sign in (skipped if IdP SSO cookie exists)
    I-->>B: redirect to /oauth/callback?code
    B->>M: GET /oauth/callback
    M->>I: exchange code (client secret + PKCE verifier)
    I-->>M: access, refresh and ID token
    M->>M: verify ID token, store tokens encrypted (one session per user)
    M-->>B: redirect to client with OUR code
    C->>M: POST /token (code + PKCE verifier)
    M-->>C: key card (opaque access + refresh token)
    C->>M: tools/call with key card
    M->>M: key card -> user -> valid IdP access token
```

**Sign in once, many agents.** There is one IdP session per user, shared by all of that user's MCP clients. A
second client in the same browser goes through the same flow, but the IdP's SSO cookie skips the password.
The server then replaces the user's previous IdP session with the new one and revokes the old one, so the user
always has exactly one live refresh token. A key card is valid only while its user's IdP session exists, so
when that session ends every agent of that user stops at the same time.

## Token lifecycle and failure modes

**When to refresh.** A token is refreshed when it has less than 60 seconds left, **capped at a quarter of its
lifetime**. Without the cap, a 60-second token (one of the failure modes) would be "about to expire" from the
start and every call would refresh it. Refresh happens lazily on use, so idle users cost nothing.

**One refresh at a time.** Refresh tokens rotate, and reusing one revokes the whole session. Every refresh runs
under a per-user Redis lock, and the session is re-read after taking the lock. A request that waited for the
lock finds a fresh token and does not refresh again. Because the lock is in Redis, this also holds across
replicas. A dedicated path handles HR API 401 responses: if another request already replaced the rejected
token, it uses the new one instead of refreshing again.

**IdP failure classification** ([idp.py](mcp-server/hr_mcp/idp.py)):

| IdP response | Type | Server behaviour |
|---|---|---|
| `invalid_grant` | `SessionEnded` | Delete the session; the user must sign in again |
| 5xx, timeout, connection error | `IdpUnavailable` | **Keep the session**; use the current token if still valid, otherwise "try again later" |
| 429 | `IdpRateLimited` | Store a shared cooldown in Redis for `Retry-After` so no replica hammers the IdP |
| anything else (`invalid_client`, ...) | `IdpMisconfigured` | Log it; it is our bug or config |

**The failure modes from the assignment**, each verified live with Claude Code and in the e2e tests:

| Condition | What happens |
|---|---|
| Access tokens expire (TTL 60 s) | Silent refresh; no refresh storm thanks to the margin cap |
| Session ends | Next refresh gets `invalid_grant`; session deleted; the model is told to ask the user to re-authenticate; the next MCP request gets 401, which makes the client start the sign-in |
| User offboarded | Same as above. The current access token keeps working until it expires (the IdP cannot tell us earlier); see [production](#production-500-users-3-replicas) |
| Key rotation | HR API returns 401; one refresh, one retry; invisible to the user. Five parallel calls cause one refresh |
| IdP down | Valid token: nothing changes. Expired token: "temporarily unavailable, you stay signed in". When the IdP returns, the same session continues |
| IdP slow | 15-second IdP timeout. A short timeout is dangerous here: the IdP may still consume the refresh token after we give up (see [known limitations](#known-limitations)) |
| IdP rate-limits | Shared cooldown; the model gets "try again in about N seconds" |

Redis being unavailable returns `503` with `Retry-After` instead of a 500 or a misleading 401.

## Tools

| Tool | Notes |
|---|---|
| `get_my_profile` | The user's own record **plus today's date**, so the model can resolve "next Friday" |
| `list_employees(country?)` | Description says HR only, so the model does not try it for regular employees |
| `get_employee(employee_id)` | |
| `list_time_off(employee_id?)` | Empty ID means "me"; the model does not need to look the ID up first |
| `request_time_off(start_date, end_date, reason, employee_id?)` | Marked not read-only and not idempotent; the description tells the model to confirm the dates first because each call creates a request |

Design choices:

- **Few, task-shaped tools** that mirror what a user asks for, not a generic HTTP proxy.
- **Typed inputs** (ISO dates, two-letter country code, bounded reason) so bad input fails before the HR API.
- **The HR API stays the authority.** The server never decides who may see what. It forwards the user's token
  and turns 403 into a clear message.
- **Errors tell the model what to do next**, for example "Not allowed ... do not retry with other arguments",
  or "temporarily unavailable, the user stays signed in, do not ask them to sign in again". In testing, Claude
  followed these: it did not retry a 403, it told the user to re-authenticate only when the session had really
  ended, and it asked which Friday before booking.

## Security

- **IdP tokens never leave the server.** MCP clients only hold opaque key cards. IdP tokens are encrypted at rest
  (Fernet). Key cards and codes are stored only as SHA-256 hashes.
- **No secrets in output or logs.** Secrets are `SecretStr`; token dataclasses hide tokens in `repr`; error paths
  log only error codes and exception type names; the access log strips query strings (the IdP callback carries
  the authorization code). Tests assert this, and I grepped all container logs from the live runs.
- **Consent page against the confused-deputy attack.** With a static IdP client, dynamic registration and an IdP
  SSO cookie, a malicious client could otherwise get a key card for a signed-in user without them noticing. The
  MCP security best practices require per-client consent in this setup. The page shows the client name and where
  the browser will be sent back to. It is protected by a `SameSite=Strict` CSRF cookie, `X-Frame-Options: DENY`
  and a CSP whose `form-action` allows only this server, the IdP and the client's redirect origin.
- **Redirect URIs** must be HTTPS or loopback.
- **Single use and binding.** Authorization codes and refresh key cards are single use and rotated; codes are
  bound to the client that requested them; PKCE on both legs; `state` and `nonce` checked; ID token signature,
  issuer, audience and expiry verified with JWKS refetch on unknown `kid`.
- **Least privilege at runtime.** The container runs as a non-root user.

## Key decisions and trade-offs

| Decision | Why | Trade-off |
|---|---|---|
| Our server is the OAuth authorization server for MCP clients (token broker) | The IdP has no dynamic registration and one confidential client; IdP tokens stay server-side | More code than passing IdP tokens through; we own a small authorization server |
| One IdP session per user, shared by all agents | Matches "sign in once"; one refresh token per user keeps the lock simple; fewer IdP calls | A new sign-in replaces the previous IdP session (the old one is revoked) |
| Redis for sessions, key cards and the lock | Shared state is required for replicas; atomic lock and TTLs built in | One more dependency; it must be highly available (see production) |
| Opaque key cards instead of JWTs | Instant revocation; validity tied to the IdP session | One Redis lookup per request |
| Official `mcp` Python SDK 2.3 | Standard; I write and can explain the auth logic myself | More code than libraries with a ready-made OAuth proxy |
| Lazy refresh on use, no background refresher | Idle users cost no IdP calls; fewer moving parts | The first call after expiry pays one refresh round trip |
| Keep the session on IdP outage | Outages are temporary; deleting would force every user to sign in again | A revoked user is only detected once the IdP answers again |

## Alternatives I considered

| Alternative | Why I did not choose it |
|---|---|
| Give the IdP tokens to the MCP client (pass-through) | Needs dynamic registration or the shared client secret at the IdP; IdP tokens would sit in every agent and could leak into prompts or logs; each agent would refresh on its own and trigger reuse detection |
| One IdP session per agent instead of per user | Every agent would cost its own sign-in and refresh traffic; offboarding would have to find and end many sessions; harder to reason about |
| A background job that refreshes all sessions before they expire | Spends the IdP rate limit on idle users; with 500 users it refreshes many tokens nobody uses; lazy refresh plus the lock is simpler |
| A ready-made OAuth proxy (for example in `fastmcp`) | Less code, but the refresh, lock and failure handling would be hidden in a library; the assignment asks to be able to explain every line |
| Self-contained JWTs as our MCP tokens | No lookup per request, but they cannot be revoked before expiry, so a leaver's agents would keep working |
| Skip the consent page | Simpler, but with a static IdP client, open registration and an IdP SSO cookie, a malicious client could obtain access silently (confused deputy) |
| Decide access in the MCP server (for example hide `list_employees` from non-HR users) | Duplicates the HR API's rules and can drift from them; the server forwards the user's identity and the HR API decides |

## Assumptions and open questions

Where the assignment left room, I made these assumptions. In a real project I would confirm them first.

| Assumption | Question I would ask |
|---|---|
| A consent page in the sign-in flow is acceptable | Is an extra click acceptable, or should known clients be pre-approved by an allow-list? |
| A new sign-in by the same user replaces their previous IdP session | Should a user be able to keep separate sessions, for example per device? |
| Lazy refresh is enough; a user's first call after a long idle period may pay one refresh round trip | Is there a latency target for tool calls? |
| Keeping a session during an IdP outage is preferred over failing closed | During an outage, is it acceptable that a just-revoked user keeps access until the IdP answers again? |
| Up to one access-token lifetime (30 minutes) of access after offboarding is acceptable for now | Is there a requirement for immediate revocation, and does the org use Okta Event Hooks or CAEP? |
| Users connect from local MCP clients (Claude Code), so loopback and HTTPS redirect URIs are enough | Which MCP clients must be supported, including web-based ones? |
| Agents may create time-off requests, but not approve or cancel them | Should writes need extra confirmation or a separate scope beyond `hr.write`? |

## Tests

91 tests, chosen for where a bug would log users out or leak a token:

| File | Count | Focus |
|---|---|---|
| [test_idp.py](mcp-server/tests/test_idp.py) | 22 | Failure classification, PKCE, ID token checks, key rotation, no secrets in errors |
| [test_sessions.py](mcp-server/tests/test_sessions.py) | 15 | **20 concurrent calls on two replicas refresh once**, outage, shared rate-limit cooldown, encryption |
| [test_oauth.py](mcp-server/tests/test_oauth.py) | 15 | Callback replay, code binding, key card dies with the IdP session, hashed storage |
| [test_hr_api.py](mcp-server/tests/test_hr_api.py) | 9 | 401 retried exactly once, 403 never retried |
| [test_tools.py](mcp-server/tests/test_tools.py) | 14 | Every failure becomes a clear model message; audit log without tokens |
| [test_app.py](mcp-server/tests/test_app.py) | 11 | Consent CSP and CSRF, double submit, 503 on storage outage, log hygiene |
| [test_e2e.py](mcp-server/tests/test_e2e.py) | 5 | Real stack: users, shared sign-in, key rotation, outage, offboarding |

I checked that the important tests fail when the protected behaviour is removed: without the lock the two
concurrency tests fail; without the retry the two retry tests fail; and each of the four bugs found during
live testing is caught by its own test.

## Production: 500 users, 3 replicas

The code is already stateless per replica: sessions, key cards, pending logins, the refresh lock and the
rate-limit cooldown all live in Redis. Three replicas behind a load balancer need no sticky sessions for auth.
The MCP SDK keeps Streamable HTTP session state in memory, so I would run it in stateless HTTP mode or use
sticky routing on the `mcp-session-id` header.

### Where and how users' tokens are stored

- A managed, highly available Redis (for example Azure Cache for Redis or ElastiCache) with TLS, authentication,
  private networking and **persistence enabled**. The local Redis is in-memory, so a restart signs everyone out.
- IdP tokens encrypted with a key from a KMS or vault, loaded at startup. `MultiFernet` would allow key rotation
  without signing everyone out.
- Key cards hashed. One record per user (about 2 KB), so 500 users is trivial.
- Records expire after 7 days of inactivity; the IdP's own session lifetime (24 h) is enforced by the IdP.

### How token renewal is coordinated across replicas

- The per-user Redis lock (`SET NX PX` with a token, released with compare-and-delete) serialises refreshes
  across all replicas, with a re-read after taking the lock. This is tested with two `TokenManager` instances
  sharing one Redis.
- The lock timeout (30 s) is longer than the IdP timeout (15 s), so a lock cannot expire during a normal refresh.
- A single-primary Redis lock can be lost during a failover. The worst case is a duplicate refresh, which the IdP
  treats as reuse and revokes the session. That is a **safe** failure: the user signs in again, and nothing leaks.
- The 429 cooldown is shared, so three replicas back off together.
- Load: refresh is lazy, so only active users cost anything. 500 active users with 30-minute tokens average about
  17 refreshes per minute, which I would check against the org's Okta rate limits; idle users cost nothing.

### What happens when an employee leaves

1. HR deactivates the user in Okta, which ends their sessions and revokes refresh tokens.
2. The next refresh for that user gets `invalid_grant`. The server deletes the session, and all of the user's key
   cards stop working at once (each key card checks that its session exists).
3. The gap is the remaining lifetime of the current access token, at most 30 minutes, because the HR API accepts
   a valid JWT until it expires. To close the gap:
   - subscribe to Okta Event Hooks (`user.lifecycle.deactivate`) or Shared Signals (CAEP) and delete the session
     immediately;
   - and/or shorten the access token lifetime for this API;
   - an internal admin endpoint to end a user's session on demand.

### Auditing what agents did, and on behalf of whom

- Every tool call writes one structured audit line: tool, user, **MCP client ID** (which agent), arguments that
  matter (employee ID, dates, country), outcome and duration. No tokens.
- In production: JSON logs shipped to the central log platform or SIEM, with retention per company policy. The
  user ID maps to the IdP subject; the client ID maps to the registered client name.
- Correlation: the HR API sees the real user (`sub`, and `requested_by` on writes), and Okta's system log shows
  sign-ins and refreshes for the `mcp-hr-server` client, so the three sources can be joined.
- Next step: add a request ID to the HR API call, and record the client's user-visible name at registration.

### Main risks and mitigations

| Risk | Mitigation |
|---|---|
| Redis is a single point of failure for auth | Managed HA Redis with persistence; 503 + `Retry-After` instead of signing people out |
| Redis data leak | Encrypted IdP tokens, hashed key cards, network isolation, TLS |
| Encryption key leak | Key in KMS or vault, rotation via `MultiFernet`, never in images or compose files |
| Lost refresh token (Redis write fails right after rotation, or a timed-out refresh that the IdP still processed) | Rare; results in a revoked session and a new sign-in, never in access for the wrong user. Alert on `refresh_token_reuse_detected` |
| IdP rate limits under load | Lazy refresh, refresh margin cap, shared cooldown, per-user lock |
| Malicious MCP client (confused deputy) | Consent page with redirect origin, CSRF and framing protection; HTTPS or loopback redirect URIs; in production an allow-list of known clients |
| Open dynamic registration abused to fill Redis | Registrations expire after 90 days; rate-limit `/register` at the gateway |
| Prompt injection makes an agent misuse a tool | The HR API enforces authorization per user; writes are explicit and audited; the description asks for confirmation |
| Leaver keeps access for up to one token lifetime | Okta event hooks or CAEP; shorter access token lifetime |

## Known limitations

- **Timed-out refresh.** If the IdP is slower than the 15-second timeout, it may still consume the refresh token.
  The next refresh then counts as reuse and the session is revoked. I verified this behaviour live. The long
  timeout makes it unlikely; the outcome is a new sign-in, not a security problem.
- **Client status after a session ends.** The failing tool call tells the model to re-authenticate, but the
  client's own status (for example `/mcp` in Claude Code) still says "authenticated" until its next request,
  which gets 401.
- **Consent page client name** is provided by the client itself and can be faked; the page therefore also shows
  the redirect origin.
- **DNS rebinding protection** in the SDK is off because the server binds to `0.0.0.0` in the container. All
  MCP endpoints require a key card anyway; in production I would set the allowed `Host` values.
- **Local setup only:** HTTP instead of HTTPS, in-memory Redis, and a development encryption key default in
  `docker-compose.yml` (override with `TOKEN_ENCRYPTION_KEY`).
- Tested with one real MCP client (Claude Code).

## What I would do next

1. Okta Event Hooks or CAEP to end sessions immediately when a user is deactivated.
2. Run the MCP transport in stateless mode and add a load test with three replicas and concurrent agents.
3. Structured JSON logging with request IDs propagated to the HR API; metrics for refreshes, reuse detections,
   IdP latency and tool outcomes, with alerts.
4. Remember consent per user and client, so a reconnecting known client does not see the page again; an
   allow-list of approved MCP clients.
5. A `sign_out` path that a user can trigger, and an admin endpoint to end a user's session.
6. Test with more MCP clients (MCP Inspector, Claude Desktop).
7. Encryption key rotation with `MultiFernet`, and the encryption key from a vault.

## How I used AI tools

I built this with Claude Code as a pair programmer, in ten small steps: read the given services, skeleton,
OIDC client, session store and lock, authorization server, HR API client, tools, real-client testing, tests,
README. I made the design decisions, and after each step the code was tested live against the containers,
reviewed for bugs, and committed only once I understood it.

What worked well: quickly reading the unfamiliar MCP SDK 2.3 source, generating focused tests, and writing
scripted live checks for each failure mode.

What needed care: several important bugs were not caught by the AI-written unit tests at first, and only showed
up through deliberate review of the failure modes or testing with a real browser and client:

- the refresh margin caused a refresh on every call with 60-second tokens;
- the consent page's own CSP blocked the redirect to the IdP, which only a real browser enforces;
- the IdP authorization code appeared in the access log;
- a Redis outage produced a 500 instead of a 503.

Each of these now has a regression test. I also checked that the important tests really fail when the code
they protect is removed.
