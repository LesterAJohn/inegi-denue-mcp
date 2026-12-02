---
name: Build And Deploy Apify MCP Proxy
description: "Build and privately deploy an Apify Server Actor that proxies an external HTTPS MCP server with OAuth and PPE billing."
argument-hint: "Provide UPSTREAM_MCP_URL, the environment-variable name containing the upstream OAuth token, and the target Apify Actor when deploying."
---

Implement and deploy the standalone Apify MCP proxy in this repository.

OBJECTIVE

Create and validate `apify/` as an isolated Node.js Apify Server Actor. It must
expose Streamable HTTP MCP at `/mcp`, proxy to an external HTTPS MCP server,
authenticate upstream with an OAuth bearer token stored in Apify secrets, and
support multi-tenant pay-per-event billing.

SCOPE

- Keep all implementation under `apify/` except this prompt and directly
  required repository integration.
- Do not change the existing root MCP server runtime.
- Use Node.js 22 or 24 and ESM.
- Keep the initial Actor private with limited permissions.
- Do not publish publicly without explicit approval.

IMPLEMENTATION

- Add a standalone package, lockfile, Dockerfile, README, and `.actor`
  metadata.
- Add configuration validation for an absolute HTTPS upstream URL, secret
  OAuth token, Apify port, body limits, and request timeout.
- Bind to `0.0.0.0`; handle Apify readiness probes at `/`.
- Proxy POST, GET, and DELETE `/mcp` requests while preserving MCP session,
  protocol-version, accept, content-type, and streaming headers.
- Send the configured upstream OAuth bearer token only to the configured
  upstream. Never forward the caller's Apify Authorization header.
- Reject redirects and URL credentials so the upstream token cannot leak.
- Apply body limits, request timeouts, sanitized errors, and graceful
  SIGTERM/SIGINT shutdown.
- Treat `X-Apify-User-ID` as trusted only inside the Apify request boundary.

BILLING

- Define custom PPE events for `tools/call`, `resources/read`, and
  `prompts/get`.
- Require a `MCP_PROXY_TOOL_BILLING` JSON map from each `tools/call`
  `params.name` to a PPE event. Exact tool names take precedence over `*`.
  Reject a tool before upstream execution when it has no configured event.
- Read `X-Actor-Request-ID` for multi-tenant requests.
- Call `POST /v2/actor-runs/{ACTOR_RUN_ID}/charge` with the request ID and a
  stable idempotency key before completing the billable response.
- Use the run's `APIFY_TOKEN` for the charge call.
- Fail explicitly on missing request IDs, incomplete charges, spending-limit
  failures, or charging API errors.
- Bound charge API requests with `MCP_PROXY_BILLING_TIMEOUT_MS`.
- Do not charge readiness, initialization, notifications, or discovery.
- Do not defer charging beyond the lifetime of the inbound request.

VALIDATION

Add and run focused tests for configuration, OAuth forwarding, redirect
protection, non-forwarding of caller credentials, MCP headers and sessions,
streaming, timeouts, readiness, billing selection, idempotency, failures, and
shutdown.

Run:

- `npm test` in `apify/`
- root `npm test`
- Docker build for `apify/`
- Local readiness and MCP smoke tests

DEPLOYMENT

Before deployment, require:

- `UPSTREAM_MCP_URL`
- An environment-variable name resolving to the upstream OAuth token
- Apify CLI authentication
- The target Apify Actor or permission to create it
- Authorized access to the upstream tenancy administration tools, with
  permission to provision the `apify` tenant and its principal

Never request literal token values in the prompt. Resolve token environment
variable names at runtime, keep them secret, and never print or persist them.

If deployment inputs are available:

1. Build and test the proxy.
2. Provision the active `apify` tenant in the upstream MCP tenancy directory.
   For a skeleton-based upstream, use `tenancy_tenant_get` and, if absent,
   `tenancy_tenant_create` with `tenantId: "apify"` using an authorized
   administrator. Reuse an existing active tenant only after confirming it is
   the intended tenant; stop on conflicts or a disabled tenant, rather than
   changing existing records without approval. Use the upstream's documented
   equivalent for other servers; if tenant creation is unavailable, stop and
   report the blocker.
3. Ensure the upstream token authenticates as an active user or account in
   the `apify` tenant with only the required scopes. Create the principal
   through the upstream's authorized tenancy tools if necessary; obtain or
   seed the token securely through the supported upstream mechanism. Verify
   the token's effective tenant and principal, not merely its scope claims.
   Do not use the tenancy administrator credential as the proxy token.
4. Configure `UPSTREAM_MCP_URL`.
5. Store the upstream OAuth token as an Apify secret.
6. Push a private Actor from `apify/`.
7. Enable Server Actor mode with `/mcp`.
8. Verify readiness, MCP initialization, tool listing, and a tool call using
   the `apify` tenant identity.
9. Verify exactly one intended PPE event for a successful billed call.
10. Leave multi-tenant mode and publication disabled until explicitly approved.

The `apify` upstream tenant is shared by the proxy token; creating it does not
isolate individual Apify callers or enable Apify multi-tenant mode.

If deployment credentials or identifiers are unavailable, stop after
producing a verified private-build-ready template and report the exact missing
inputs. Never fabricate or expose credentials.

COMPLETION REPORT

Report added and modified files, tests, Docker and smoke-test results, private
Actor/MCP URLs when deployed, upstream tenant and principal verification
without token values, billing verification, and whether multi-tenant mode and
publication remain disabled.
