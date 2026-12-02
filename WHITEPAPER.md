# INEGI DENUE MCP: Service Architecture

This repository exposes the documented INEGI DENUE v1 establishment directory through a multi-user Model Context Protocol (MCP) server. It is adapted from [https://github.com/LesterAJohn/skeleton-mcp](https://github.com/LesterAJohn/skeleton-mcp) at source commit `bfbf26a6939a3c3c387a34bd2461f1bb5d0b8eec`.

The authoritative API reference is the supplied [DENUE HTML snapshot](docs/denue-api-documentation.html), linked from [API-DOCS.md](API-DOCS.md). INEGI documents seven callable query operations and no write operations. The checked-in inventory and endpoint-to-tool mapping are [inventory/denue-api.json](inventory/denue-api.json) and [docs/API-COVERAGE.md](docs/API-COVERAGE.md).

## Trust boundaries

- **MCP clients** connect through stdio or the authenticated HTTP `/mcp` endpoint. HTTP authentication supports the skeleton's bearer-token index, OAuth2 introspection, or both, with body-size, rate, origin, and IP controls.
- **Identity** resolves to a tenant and user or account. DENUE query tools never accept caller-selected identity; a token is resolved from the authenticated principal's Vault path. The default user is used only when there is no authenticated identity, such as a local stdio session.
- **INEGI** receives one token-bearing HTTPS GET query. The token must be present in the URL path because the upstream API documents it there. The adapter does not return the full request URL, include the token in errors, retry, or accept arbitrary URLs/headers.
- **Vault** stores DENUE API tokens and all other secrets. Credential set/rotate/revoke tools are admin-only and report metadata without returning token values.
- **Postgres** stores non-secret configuration and namespaced agent, task, schedule, and audit records. Configuration includes no DENUE token.

## Service tools

Each documented API operation has a dedicated read-only MCP tool:

1. `denue_search_nearby` maps to `Buscar` with a maximum radius of 5,000 meters.
2. `denue_get_establishment` maps to `Ficha`.
3. `denue_search_by_name` maps to `Nombre`.
4. `denue_search_by_entity` maps to `BuscarEntidad`.
5. `denue_search_by_area_activity` maps to `BuscarAreaAct`.
6. `denue_search_by_area_activity_stratum` maps to `BuscarAreaActEstr`.
7. `denue_quantify` maps to `Cuantificar`.

Input validation preserves geography/activity code strings (including leading zeroes), checks documented geographic widths and strata, validates record ranges, and bounds coordinates and radius. The adapter enforces a positive timeout and response-size limit. The supplied document does not define an OpenAPI schema or full error catalog; response details beyond its examples remain explicitly unspecified.

## Runtime and persistence

`MCP_SERVER_NAME=inegi-denue-mcp` is the current namespace and MCP identity. It determines Vault and Postgres names through the skeleton's namespace helpers. Changing it changes the persistence namespace and requires an explicit migration plan. `APP_NAME` remains a legacy migration input only.

Both `docker-compose.yml` and `docker-compose.external.yml` preserve the Raft-backed Vault startup ordering and separate MCP/agent-worker processes. Postgres and Vault may be external; the agent worker and server must share the same Postgres database for transactional task dispatch. The Vault production runbook describes TLS, least-privilege authentication, Raft snapshots, recovery, and managed unseal key resolution.

## Transport security

Native MCP TLS is explicitly disabled by default (`MCP_HTTP_TLS_ENABLED=false`). Local HTTP examples are loopback-only; remote deployments should terminate TLS at a trusted proxy/load balancer or explicitly enable Node TLS with externally provisioned certificate/key files mounted read-only. Native TLS startup fails closed if certificate material is missing or unreadable. The upstream DENUE client uses HTTPS independently of the MCP listener setting.

## Agent, A2A, and scheduling

The inherited LangGraph worker, authenticated A2A endpoint, Postgres checkpoints, scoped memory, pg-boss queues, revocable grants, and schedule reconciliation remain available. No inference provider is configured by default. Configuration and inference credentials are provisioned after deployment through the documented MCP agent configuration tools; DENUE read access does not imply autonomous agent permission to call every tool.

## Validation and known boundaries

Run `npm run inventory:generate`, `npm run inventory:check`, and `npm test`. The pre-push hook can be installed with `npm run hooks:install`. Mocked adapter tests are deterministic; live Postgres agent/scheduler integration tests are opt-in using `MCP_AGENT_TEST_DATABASE_URL`. No live INEGI call or paid inference provider is required for the base validation.

No undocumented DENUE operations, upstream OAuth scopes, or health route are claimed. `service_health_check` verifies local adapter configuration only.

---

The MIT license and upstream skeleton attribution are retained in [LICENSE](LICENSE).
