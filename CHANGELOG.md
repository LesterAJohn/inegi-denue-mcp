# Changelog

## Unreleased

- Added delegated `mcp:tenancy:admin` and `mcp:agent-config:admin` scopes with global `mcp:admin` compatibility. The MCP server now manages explicit tenant/user activation, restricts delegated scopes to authenticated or claimed tenant IDs, blocks disabled identities during HTTP authentication, provides cross-user agent-config tools, and atomically audits administrative actor/target metadata.

- Added native TLS termination for the HTTP transport via `node:https`: `MCP_HTTP_TLS_ENABLED`, `MCP_HTTP_TLS_CERT_PATH`, `MCP_HTTP_TLS_KEY_PATH`, optional `MCP_HTTP_TLS_KEY_PASSPHRASE` and `MCP_HTTP_TLS_MIN_VERSION` (default `TLSv1.2`). Startup fails fast on missing/unreadable cert or key; the A2A public URL fallback and startup log use the active scheme; Compose services pass the TLS variables through. Reverse-proxy TLS termination remains the recommended default.

- Added named OAuth2 introspection providers with issuer routing, audience/scope checks, provider-specific scope mapping, bounded expiry-aware caches, and legacy single-provider compatibility.
- Added `MCP_AUTHZ_MODE` (`auto`, `admin-key`, `oauth-scopes`): OAuth callers can use `mcp:write`/`mcp:admin` instead of `MCP_ADMIN_AUTH_KEY` across service/config/pg-boss, Vault, agent, composition, and scheduling capabilities. Durable tasks retain verified authorization method/scopes; local and index-token callers preserve legacy key behavior in `auto`.
- Documented OAuth scope capabilities, provider configuration, deployment trust boundaries, and Compose server/worker configuration.

- Preserve the root project as the executable MCP reference application while extracting reusable workspace contracts.
- Add `@fortisai/mcp-runtime` for namespace, scope, authenticated context, and redaction primitives.
- Add `@fortisai/mcp-agent-runtime` for explicit durable-worker activation and prerequisite validation.
- Add `@fortisai/mcp-conformance` for portable package-contract checks.
- Run workspace package tests and the complete application suite through `npm test`.

- Added bounded durable agent schedules: namespaced migration v3, owner-scoped revisioned cron/timezone/skip and future one-shot schedules, run history, independently revocable admin-managed capability grants, and 15 always-discoverable scheduling/grant MCP tools with admin-gated mutations/manual runs/previews.
- Made task insertion/resume and enqueue atomic using the installed pg-boss transactional API; added unique occurrence/task mapping, stable job identities, legacy unqueued task repair, serialized overlap skipping and task delivery replay protection. Supersedes the earlier fail-closed-only queue prerequisite behavior.
- Added supervised dedicated trigger/task workers, startup/periodic reconciliation, graceful drain, grant rechecks at triggers/inference/tool calls, retry/error logging, schedule run retention controls, local/external Compose wiring and scheduling examples.
- Added scheduling fake end-to-end/crash/replay/auth/ownership/timezone tests and opt-in real Postgres/pg-boss integration tests; no stored bearer tokens or cancellation of prior tasks on schedule disable.
- Restored tenant/principal identity for agent tool execution.
- Added MCP-namespaced Postgres/Vault application data with normalized identifier and collision checks, versioned schema metadata, automatic legacy config copying, and an explicit non-destructive Vault KV namespace copy helper.
- Added optional LangGraph JS execution with isolated Postgres checkpoint schema, revisioned tenant/principal-scoped configuration, Vault credential references, durable pg-boss tasks/worker, Postgres full-text memory retrieval, cancellation/resume, and declarative composition registration.
- Added admin-authorized agent configuration, HTTP bearer/OAuth A2A JSON-RPC endpoint and Agent Card, plus MCP config/task/memory/composition tools. Added tool input validation, scope/permission checks, audit events, redaction, and dynamic composition discovery through the scoped list/run tools.
- Added MCP tools for bearer/OAuth token seeding and Vault token lifecycle operations. Raw token output is limited to the one-time bearer seed or explicit admin-authorized `includeToken=true`.
- Added local and external Compose agent workers, MCP namespace and A2A env wiring, and opt-in Postgres agent integration coverage.
- Added A2A/agent behavior documentation and updated Vault production, onboarding, and service-spec namespace guidance.
- Added pg-boss (Postgres-backed job queue and cron/rrule scheduler) integration:
	- New `pg-boss` dependency and `PgBossService` adapter in `src/services/pgBoss.js` with lazy start/stop, healthcheck, and redacted connection info.
	- 28 new `pgboss_*` MCP tools covering queue management, job submission (send/sendAfter/sendThrottled/sendDebounced/bulk insert), cron/rrule scheduling (schedule/unschedule/getSchedules/previewSchedule), manual job lifecycle (fetch/cancel/resume/retry/delete/complete/fail), and ops (health/status/queue counts/stats/supervise).
	- All mutating pg-boss tools are gated behind the existing `MCP_ADMIN_AUTH_KEY` `authorizationKey` check; read-only tools remain open.
	- New environment variables: `PGBOSS_ENABLED`, `PGBOSS_CONNECTION_STRING`, `PGBOSS_SCHEMA`, `PGBOSS_SUPERVISE`, `PGBOSS_MIGRATE`, `PGBOSS_CREATE_SCHEMA`, `PGBOSS_MAX_POOL_SIZE` (falls back to the shared `POSTGRES_*` settings).
	- Compose stacks pass pg-boss settings to the MCP HTTP container; the `pgboss` schema is auto-created in the app Postgres database on first use.
	- Tests in `tests/pgboss.test.js` (fake boss, no live Postgres required) covering registration, auth gating, redaction, scheduling passthrough, and error paths.
- Updated application dependencies, Node.js runtime, PostgreSQL patch release, Vault image, and GitHub Actions.
- Documented core skeleton requirements: multi-user support is mandatory, secrets must be persisted in Vault, and configuration must be persisted in Postgres.
