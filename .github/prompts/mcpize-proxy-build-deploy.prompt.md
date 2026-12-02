---
name: Build And Deploy MCPize MCP Proxy
description: "Build and privately deploy an MCPize HTTP proxy for an external HTTPS MCP server with OAuth."
argument-hint: "Provide UPSTREAM_MCP_URL, the environment-variable name containing the upstream OAuth token, and target MCPize server details."
---

Implement and deploy the standalone MCPize OAuth MCP proxy in this repository.

OBJECTIVE

Maintain `mcpize/` as an isolated Node.js MCPize HTTP server. It exposes
Streamable HTTP MCP at `/mcp`, proxies to an external HTTPS MCP server, and
uses a publisher-managed OAuth bearer token from MCPize secrets.

SCOPE

- Keep implementation isolated under `mcpize/`.
- Do not alter the root MCP server or `apify/`.
- Use Node.js 22 or 24 and ESM.
- Keep the server private/unpublished until deployment checks pass.

IMPLEMENTATION

- Maintain the standalone package, lockfile, Dockerfile, `mcpize.yaml`, and
  focused tests.
- Listen on `PORT` and expose `GET /health` plus POST/GET/DELETE `/mcp`.
- Validate that `UPSTREAM_MCP_URL` is absolute HTTPS and has no embedded
  credentials or fragment.
- Store `UPSTREAM_OAUTH_TOKEN` as a required MCPize secret.
- Add the upstream OAuth bearer header, but never forward caller
  `Authorization`.
- Preserve MCP session, protocol, accept, content-type, last-event, retry,
  and streaming headers.
- Reject redirects, apply request/response limits and upstream timeouts, and
  sanitize errors.
- Do not automatically forward `X-MCPize-*` identity headers; forwarding is
  allowed only when `FORWARD_MCPIZE_IDENTITY=true`.
- Handle SIGTERM gracefully for MCPize Cloud.

BILLING

MCPize owns caller authentication, subscriptions, usage reporting, and
marketplace billing. Do not implement an Apify-style charge API.

For x402 per-tool pricing, add a `pricing` section to `mcpize.yaml` only when a
real EIP-55 payout wallet and exact upstream `tools/list` names are provided.
Never invent a wallet address, tool list, or price. Treat marketplace
subscription pricing as a publish-time dashboard/CLI decision.

VALIDATION

Run `npm test` in `mcpize/`, the root `npm test`, Docker build, and local
health/MCP smoke tests. Test URL validation, OAuth forwarding, redirect
protection, header/session preservation, streaming, timeout, limits, and
identity forwarding opt-in.

DEPLOYMENT

Require authenticated MCPize CLI access, `UPSTREAM_MCP_URL`, a secret
environment-variable name containing the OAuth token, and target server
details. Require authorized upstream tenancy administration access with
permission to provision the `mcpize` tenant and its principal. Never accept,
print, or persist a literal token in prompt text.

1. Provision the active `mcpize` tenant in the upstream MCP tenancy directory.
   For a skeleton-based upstream, use `tenancy_tenant_get` and, if absent,
   `tenancy_tenant_create` with `tenantId: "mcpize"` using an authorized
   administrator. Reuse an existing active tenant only after confirming it is
   the intended tenant; stop on conflicts or a disabled tenant, rather than
   changing existing records without approval. Use the upstream's documented
   equivalent for other servers; if tenant creation is unavailable, stop and
   report the blocker.
2. Ensure the upstream token authenticates as an active user or account in
   the `mcpize` tenant with only the required scopes. Create the principal
   through the upstream's authorized tenancy tools if necessary; obtain or
   seed the token securely through the supported upstream mechanism. Verify
   the token's effective tenant and principal, not merely its scope claims.
   Do not use the tenancy administrator credential as the proxy token.
3. Configure `UPSTREAM_MCP_URL` using `mcpize secrets set`.
4. Set `UPSTREAM_OAUTH_TOKEN` using `mcpize secrets set`.
5. Run `mcpize doctor`.
6. Run `mcpize deploy`.
7. Verify `/health`, MCP initialization, tool listing, and one upstream tool
   call using the `mcpize` tenant identity.
8. Verify MCPize usage/analytics.
9. Configure and verify pricing only with approved wallet/tool data.
10. Keep the listing unpublished until explicit approval.

The `mcpize` upstream tenant is shared by the proxy token; creating it does
not isolate individual MCPize subscribers. Report upstream tenant and
principal verification without exposing token values.

If credentials or identifiers are unavailable, stop after a verified
deployment-ready package and report the exact missing inputs.
