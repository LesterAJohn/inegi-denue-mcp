import assert from "node:assert/strict";
import test from "node:test";

import { createMcpServer } from "../src/mcp/server.js";
import { withAuthenticatedContext } from "../src/auth/context.js";

function createHarness() {
  const vaultValues = new Map();
  const secretReads = [];
  const calls = [];
  const scope = {
    tenantId: "tenant-a",
    principalType: "user",
    principalId: "user-1",
    userId: "user-1",
    accountId: ""
  };
  const configStore = {
    defaultScope: scope,
    normalizeScope(value = {}) {
      return {
        ...scope,
        ...value,
        tenantId: value.tenantId ?? scope.tenantId,
        principalType: "user",
        principalId: value.userId ?? value.principalId ?? scope.principalId,
        userId: value.userId ?? value.principalId ?? scope.principalId
      };
    }
  };
  const vaultService = {
    async getSecret(path) {
      secretReads.push(path);
      return vaultValues.get(path) ?? null;
    },
    async setSecret(path, value) {
      vaultValues.set(path, value);
      return { ok: true };
    },
    async deleteSecret(path) {
      vaultValues.delete(path);
      return { ok: true };
    }
  };
  const serviceClient = {
    getConnectionInfo() {
      return { baseUrl: "https://www.inegi.org.mx/app/api/denue/v1/consulta" };
    },
    listKnownEndpoints() {
      return [{ method: "GET", path: "/app/api/denue/v1/consulta/Ficha/{id}/{token}", classification: "read-only" }];
    },
    async healthCheck() {
      return { ok: true, networkCheck: false };
    },
    async searchNearby(args, token) {
      calls.push({ operation: "nearby", args, token });
      return { status: 200, data: [{ Id: "34185" }] };
    },
    async getEstablishment(args, token) {
      calls.push({ operation: "ficha", args, token });
      return { status: 200, data: [{ Id: args.establishmentId, apiToken: token }] };
    },
    async searchByName(args, token) {
      calls.push({ operation: "name", args, token });
      return { status: 200, data: [] };
    },
    async searchByEntity(args, token) {
      calls.push({ operation: "entity", args, token });
      return { status: 200, data: [] };
    },
    async searchByAreaActivity(args, token) {
      calls.push({ operation: "area", args, token });
      return { status: 200, data: [] };
    },
    async searchByAreaActivityAndStratum(args, token) {
      calls.push({ operation: "stratum", args, token });
      return { status: 200, data: [] };
    },
    async quantify(args, token) {
      calls.push({ operation: "quantify", args, token });
      return { status: 200, data: [{ AE: "111", AG: "01001", Total: "4" }] };
    }
  };
  const server = createMcpServer({
    name: "inegi-denue-mcp",
    version: "0.1.0",
    serviceClient,
    configStore,
    vaultService
  });
  return { server, vaultValues, calls, secretReads };
}

async function invokeTool(server, name, args = {}) {
  const registered = server._registeredTools[name];
  assert.ok(registered, `Expected tool ${name} to be registered`);
  const result = await registered.handler(args);
  return { result, payload: JSON.parse(result.content[0].text) };
}

test("DENUE tools expose the documented read-only operations and healthcheck is non-networking", async () => {
  const { server } = createHarness();
  const { payload } = await invokeTool(server, "service_list_endpoints");
  assert.equal(payload.data.endpoints[0].path, "/app/api/denue/v1/consulta/Ficha/{id}/{token}");

  const health = await invokeTool(server, "service_health_check");
  assert.equal(health.payload.data.networkCheck, false);

  const tools = Object.keys(server._registeredTools);
  for (const name of [
    "denue_search_nearby",
    "denue_get_establishment",
    "denue_search_by_name",
    "denue_search_by_entity",
    "denue_search_by_area_activity",
    "denue_search_by_area_activity_stratum",
    "denue_quantify"
  ]) {
    assert.ok(tools.includes(name));
  }
  assert.equal(tools.includes("service_api_request"), false);
  assert.equal(tools.includes("service_suspend_logging"), false);
});

test("DENUE read tool resolves the default-principal Vault token and validates bounded inputs", async () => {
  const { server, vaultValues, calls } = createHarness();
  const path = "inegi-denue-mcp/tenants/tenant-a/users/user-1/credentials/denue-api";
  vaultValues.set(path, { token: "private-denue-token" });

  const { payload } = await invokeTool(server, "denue_search_nearby", {
    condition: "restaurantes",
    latitude: 21.857,
    longitude: -102.284,
    distanceMeters: 5000
  });
  assert.equal(payload.ok, true);
  assert.deepEqual(calls[0].args, {
    condition: "restaurantes",
    latitude: 21.857,
    longitude: -102.284,
    distanceMeters: 5000
  });
  assert.equal(calls[0].token, "private-denue-token");
  assert.equal(JSON.stringify(payload).includes("private-denue-token"), false);

  const invalidSchema = server._registeredTools.denue_search_nearby.inputSchema.safeParse({
    condition: "all",
    latitude: 120,
    longitude: -102,
    distanceMeters: 5001
  });
  assert.equal(invalidSchema.success, false);
  assert.equal(calls.length, 1);
});

test("DENUE credentials are isolated to the authenticated tenant and principal", async () => {
  const { server, vaultValues, calls, secretReads } = createHarness();
  const path = "inegi-denue-mcp/tenants/tenant-b/users/user-2/credentials/denue-api";
  vaultValues.set(path, { token: "user-two-token" });
  const result = await withAuthenticatedContext({
    metadata: {
      authMethod: "oauth2",
      tenantId: "tenant-b",
      principalType: "user",
      principalId: "user-2",
      userId: "user-2",
      scopes: ["mcp:invoke"]
    }
  }, () => invokeTool(server, "denue_get_establishment", { establishmentId: "34185" }));
  assert.equal(result.payload.ok, true);
  assert.deepEqual(secretReads, [path]);
  assert.equal(calls[0].token, "user-two-token");
  assert.equal(result.payload.data.data[0].apiToken, "[REDACTED]");
});

test("DENUE credential mutations require admin authorization and never echo secrets", async () => {
  const previous = process.env.MCP_ADMIN_AUTH_KEY;
  process.env.MCP_ADMIN_AUTH_KEY = "admin-key";
  const { server, vaultValues } = createHarness();
  const path = "inegi-denue-mcp/tenants/tenant-a/users/user-1/credentials/denue-api";

  try {
    const denied = await invokeTool(server, "denue_credential_set", { token: "private-denue-token" });
    assert.equal(denied.result.isError, true);
    assert.equal(denied.payload.status, 401);

    const stored = await invokeTool(server, "denue_credential_set", {
      token: "private-denue-token",
      authorizationKey: "admin-key"
    });
    assert.equal(stored.payload.ok, true);
    assert.equal(JSON.stringify(stored.payload).includes("private-denue-token"), false);
    assert.equal(vaultValues.get(path).token, "private-denue-token");

    const status = await invokeTool(server, "denue_credential_status");
    assert.deepEqual(status.payload.data, {
      configured: true,
      credentialRef: "denue-api",
      vaultPath: path
    });
    assert.equal(JSON.stringify(status.payload).includes("private-denue-token"), false);

    const revoked = await invokeTool(server, "denue_credential_revoke", {
      authorizationKey: "admin-key"
    });
    assert.equal(revoked.payload.data.configured, false);
    assert.equal(vaultValues.has(path), false);
  } finally {
    if (previous === undefined) delete process.env.MCP_ADMIN_AUTH_KEY;
    else process.env.MCP_ADMIN_AUTH_KEY = previous;
  }
});

test("DENUE tool discovery recommends specific documented tools", async () => {
  const { server } = createHarness();
  const { payload } = await invokeTool(server, "service_query_suggestion", {
    intent: "Search establishments around a nearby coordinate radius"
  });
  const recommended = payload.data.recommendedOrder.map(({ tool }) => tool);
  assert.ok(recommended.includes("denue_search_nearby"));
  const listed = payload.data.toolSchemas.map(({ name }) => name);
  assert.ok(listed.includes("denue_quantify"));
  assert.ok(listed.includes("denue_credential_set"));
});
